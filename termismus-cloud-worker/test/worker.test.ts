import { createExecutionContext, createScheduledController, reset, applyD1Migrations, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";

beforeEach(async () => {
  await reset();
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
});

interface Options {
  token?: string;
  ip?: string;
  headers?: Record<string, string>;
  env?: Partial<Env>;
}

async function call(method: string, path: string, body?: unknown, o: Options = {}) {
  const headers: Record<string, string> = { "cf-connecting-ip": o.ip ?? "192.0.2.1", ...o.headers };
  if (body !== undefined) headers["content-type"] ??= "application/json";
  if (o.token) headers.authorization = `Bearer ${o.token}`;
  const ctx = createExecutionContext();
  const request = new Request<unknown, IncomingRequestCfProperties>(`https://test${path}`, {
    method, headers, body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });
  const res = await worker.fetch(request, { ...env, ...o.env }, ctx);
  const text = await res.text();
  await waitOnExecutionContext(ctx);
  return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
}

const PASSWORD = "correct horse";
let ipCounter = 0;
async function signUp(email: string): Promise<{ token: string; id: string }> {
  const r = await call("POST", "/api/auth/register", { email, password: PASSWORD, device_name: "pc" },
    { ip: `198.51.100.${++ipCounter}` });
  expect(r.status).toBe(201);
  return { token: r.body.token, id: r.body.user.id };
}
const pushBlob = (token: string, blob: string, o: Options = {}) =>
  call("POST", "/api/vault/push", { encrypted_blob: blob, device_name: "pc" }, { token, ...o });

/** Every object has exactly one version row and the queue is empty. */
async function expectConsistent(count: number) {
  const objects = (await env.VAULTS.list()).objects.map((o) => o.key).sort();
  const rows = (await env.DB.prepare("SELECT r2_key FROM vault_versions ORDER BY r2_key").all()).results.map((r) => r.r2_key);
  expect(objects).toEqual(rows);
  expect(rows.length).toBe(count);
  expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM blob_queue").first("n")).toBe(0);
}

async function runCron() {
  const ctx = createExecutionContext();
  await worker.scheduled(createScheduledController({ cron: "*/10 * * * *" }), env);
  await waitOnExecutionContext(ctx);
}

/** env.DB whose batch() misbehaves whenever a commit goes through it. */
function brokenCommit(mode: "before" | "after"): D1Database {
  let broken = false;
  return new Proxy(env.DB, {
    get(db, prop) {
      if (prop === "batch") {
        return async (statements: D1PreparedStatement[]) => {
          if (statements.length === 4 && !broken) {
            broken = true;
            if (mode === "after") await db.batch(statements);
            throw new Error("D1_ERROR: network connection lost");
          }
          return db.batch(statements);
        };
      }
      const value = Reflect.get(db, prop);
      return typeof value === "function" ? value.bind(db) : value;
    },
  });
}

describe("configuration", () => {
  it("refuses to serve without a 32-byte JWT_SECRET", async () => {
    for (const JWT_SECRET of [undefined, "", "x".repeat(31)]) {
      for (const [m, p] of [["POST", "/api/auth/login"], ["POST", "/api/auth/register"], ["GET", "/api/auth/me"]] as const) {
        const r = await call(m, p, m === "POST" ? { email: "a@b", password: PASSWORD } : undefined, { env: { JWT_SECRET }, token: "x" });
        expect(r.status).toBe(503);
        expect(r.body.error).toBeTruthy();
      }
    }
  });

  it("honours ALLOW_REGISTRATION", async () => {
    for (const v of ["0", "false", " No ", "OFF"]) {
      const r = await call("POST", "/api/auth/register", { email: "a@b", password: PASSWORD }, { env: { ALLOW_REGISTRATION: v } });
      expect(r).toMatchObject({ status: 403, body: { error: "registration is disabled on this server" } });
    }
  });

  it("answers unknown paths, methods and preflights", async () => {
    expect((await call("GET", "/nope")).status).toBe(404);
    expect((await call("GET", "/api/vault/version/")).status).toBe(404);
    const r = await call("GET", "/api/auth/login");
    expect([r.status, r.headers.get("allow")]).toEqual([405, "POST"]);
    const o = await call("OPTIONS", "/api/vault/push");
    expect([o.status, o.headers.get("access-control-allow-origin")]).toEqual([200, "*"]);
  });
});

describe("auth", () => {
  it("validates registration", async () => {
    const reg = (body: unknown, o?: Options) => call("POST", "/api/auth/register", body, o);
    const cases: [unknown, number, string?][] = [
      [{ email: "nope", password: PASSWORD }, 400, "invalid email"],
      [{ email: " ", password: PASSWORD }, 400, "invalid email"],
      [{ email: "a@" + "b".repeat(253), password: PASSWORD }, 400, "invalid email"],
      [{ email: "a@b", password: "1234567" }, 400, "password must be at least 8 characters"],
      [{ email: "a@b", password: "x".repeat(1025) }, 400, "password too long"],
      [{ email: "a@b" }, 422], [{ email: 1, password: PASSWORD }, 422], ["{", 400], ["[]", 422],
      [{ email: "a@b", password: PASSWORD, x: "y".repeat(70_000) }, 413],
    ];
    for (const [body, status, error] of cases) {
      const r = await reg(body);
      expect(r.status, JSON.stringify(body).slice(0, 80)).toBe(status);
      if (error) expect(r.body.error).toBe(error);
    }
    expect((await reg("{}", { headers: { "content-type": "text/plain" } })).status).toBe(415);
  });

  it("registers, logs in, identifies and logs out", async () => {
    const r = await call("POST", "/api/auth/register", { email: "  Me@Example.COM ", password: PASSWORD });
    expect(r.status).toBe(201);
    expect(r.body.user.email).toBe("me@example.com");
    expect(r.body.user.created_at).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    expect(await call("POST", "/api/auth/register", { email: "me@example.com", password: PASSWORD }))
      .toMatchObject({ status: 409, body: { error: "email already registered" } });

    const l = await call("POST", "/api/auth/login", { email: "ME@example.com", password: PASSWORD });
    expect(l).toMatchObject({ status: 200, body: { user: r.body.user } });
    expect(await call("GET", "/api/auth/me", undefined, { token: l.body.token })).toMatchObject({ status: 200, body: r.body.user });
    expect(await call("POST", "/api/auth/logout", undefined, { token: l.body.token })).toMatchObject({ status: 200, body: { ok: true } });
    expect(await call("GET", "/api/auth/me", undefined, { token: l.body.token }))
      .toMatchObject({ status: 401, body: { error: "session expired or revoked" } });
    expect((await call("GET", "/api/auth/me", undefined, { token: r.body.token })).status).toBe(200);
  });

  it("keeps device names to 64 characters", async () => {
    await call("POST", "/api/auth/register", { email: "a@b", password: PASSWORD, device_name: " " + "😀".repeat(80) });
    await call("POST", "/api/auth/login", { email: "a@b", password: PASSWORD });
    const { results } = await env.DB.prepare("SELECT device_name FROM sessions ORDER BY rowid").all();
    expect(results.map((r) => r.device_name)).toEqual(["😀".repeat(64), "unknown"]);
  });

  it("rejects missing, forged, altered and expired tokens", async () => {
    const { token } = await signUp("a@b");
    const me = (t?: string) => call("GET", "/api/auth/me", undefined, { token: t });
    expect((await me()).body.error).toBe("missing or invalid authorization header");
    const [h, p, s] = token.split(".") as [string, string, string];
    const none = btoa(JSON.stringify({ alg: "none", typ: "JWT" })).replace(/=+$/, "");
    for (const t of ["x", "a.b.c", `${h}.${p}.`, `${none}.${p}.`, `${none}.${p}.${s}`, `${h}.${p}x.${s}`, `${token}.x`]) {
      expect(await me(t), t).toMatchObject({ status: 401, body: { error: "invalid or expired token" } });
    }
    expect((await call("GET", "/api/auth/me", undefined, { token, env: { JWT_SECRET: "y".repeat(40) } })).status).toBe(401);
    await env.DB.prepare("UPDATE sessions SET expires_at = '2020-01-01T00:00:00Z'").run();
    expect((await me(token)).body.error).toBe("session expired or revoked");
  });

  it("verifies hashes in the format the Rust server stores", async () => {
    await signUp("a@b");
    const hash = await env.DB.prepare("SELECT password_hash FROM users").first<string>("password_hash");
    expect(hash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
  });

  it("does not report a broken hash as a wrong password", async () => {
    await signUp("a@b");
    await env.DB.prepare("UPDATE users SET password_hash = 'garbage'").run();
    expect((await call("POST", "/api/auth/login", { email: "a@b", password: PASSWORD })).status).toBe(500);
  });
});

describe("rate limits", () => {
  const login = (password: string, o?: Options, email = "a@b") => call("POST", "/api/auth/login", { email, password }, o);

  it("blocks an account after 10 failures, even in parallel and from many IPs", async () => {
    await signUp("a@b");
    const rs = await Promise.all(Array.from({ length: 16 }, (_, i) => login("wrong password", { ip: `203.0.113.${i}` })));
    expect(rs.filter((r) => r.status === 401).length).toBe(10);
    const blocked = rs.filter((r) => r.status === 429);
    expect(blocked.length).toBe(6);
    expect(blocked[0]!.headers.get("retry-after")).toBe("900");
    expect((await login(PASSWORD)).status).toBe(429);
    await env.DB.prepare("UPDATE rate_limits SET window_start = window_start - 901").run();
    expect((await login(PASSWORD)).status).toBe(200);
  });

  it("blocks an IP after 30 failures but does not count successes", async () => {
    await signUp("a@b");
    for (let i = 0; i < 12; i++) expect((await login(PASSWORD)).status).toBe(200);
    for (let i = 0; i < 30; i++) expect((await login("wrong", {}, `u${i}@b`)).status).toBe(401);
    expect((await login(PASSWORD)).status).toBe(429);
    expect((await login(PASSWORD, { ip: "192.0.2.9" })).status).toBe(200);
  });

  it("allows 5 registrations per IP and hour", async () => {
    const reg = (i: number) => call("POST", "/api/auth/register", { email: `u${i}@b`, password: PASSWORD });
    for (let i = 0; i < 5; i++) expect((await reg(i)).status).toBe(201);
    expect((await reg(5)).status).toBe(429);
  });
});

describe("vault", () => {
  it("pushes, pulls, lists and deletes", async () => {
    const { token } = await signUp("a@b");
    const get = (p: string) => call("GET", p, undefined, { token });
    expect(await get("/api/vault/pull")).toMatchObject({ status: 404, body: { error: "no vault found, push one first" } });
    expect((await get("/api/vault/history")).body).toEqual({ versions: [] });

    const blob = crypto.getRandomValues(new Uint8Array(65_000)).toBase64();
    const p1 = await pushBlob(token, "AAEC");
    const p2 = await pushBlob(token, blob);
    expect([p1.status, p1.body.version, p2.body.version]).toEqual([201, 1, 2]);

    const pulled = await get("/api/vault/pull");
    expect(pulled.body).toEqual({
      version_id: p2.body.version_id, version: 2, encrypted_blob: blob, device_name: "pc",
      created_at: expect.stringMatching(/Z$/),
    });
    const { versions } = (await get("/api/vault/history")).body;
    expect(versions.map((v: any) => [v.version_id, v.version, v.blob_size, v.device_name]))
      .toEqual([[p2.body.version_id, 2, 65_000, "pc"], [p1.body.version_id, 1, 3, "pc"]]);

    const del = () => call("DELETE", `/api/vault/version/${p2.body.version_id}`, undefined, { token });
    expect(await del()).toMatchObject({ status: 200, body: { deleted: true } });
    expect((await del()).status).toBe(404);
    expect((await get("/api/vault/pull")).body.version).toBe(1);
    await expectConsistent(1);
  });

  it("isolates users", async () => {
    const a = await signUp("a@b");
    const b = await signUp("b@b");
    const { body } = await pushBlob(a.token, "AAEC");
    expect(await call("DELETE", `/api/vault/version/${body.version_id}`, undefined, { token: b.token }))
      .toMatchObject({ status: 404, body: { error: "version not found or not owned by you" } });
    expect((await call("GET", "/api/vault/pull", undefined, { token: b.token })).status).toBe(404);
    expect((await call("GET", "/api/vault/history", undefined, { token: b.token })).body.versions).toEqual([]);
    expect((await call("GET", "/api/vault/pull", undefined, { token: a.token })).status).toBe(200);
  });

  it("rejects bad input without leaving anything behind", async () => {
    const { token } = await signUp("a@b");
    expect(await pushBlob(token, "")).toMatchObject({ status: 400, body: { error: "encrypted_blob is required" } });
    expect(await pushBlob(token, "%%%%")).toMatchObject({ status: 400, body: { error: "encrypted_blob must be valid base64" } });
    // Long enough that a multipart upload has started by the time the error shows.
    expect((await pushBlob(token, "A".repeat(9_000_000) + "!")).status).toBe(400);
    expect((await call("POST", "/api/vault/push", { encrypted_blob: "AAEC" })).status).toBe(401);
    await expectConsistent(0);
  });

  it("numbers concurrent pushes uniquely", async () => {
    const { token } = await signUp("a@b");
    const rs = await Promise.all(Array.from({ length: 20 }, () => pushBlob(token, "AAEC")));
    expect(rs.map((r) => r.body.version).sort((x, y) => x - y)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
    await expectConsistent(20);
  });

  it("keeps the newest 50 versions", async () => {
    const { token } = await signUp("a@b");
    for (let i = 0; i < 53; i++) await pushBlob(token, "AAEC");
    const { versions } = (await call("GET", "/api/vault/history", undefined, { token })).body;
    expect([versions.length, versions[0].version, versions[49].version]).toEqual([50, 53, 4]);
    await expectConsistent(50);
  });

  it("leaves no orphan when the commit fails", async () => {
    const { token } = await signUp("a@b");
    expect(await pushBlob(token, "AAEC", { env: { DB: brokenCommit("before") } }))
      .toMatchObject({ status: 500, body: { error: "failed to store vault" } });
    await expectConsistent(0);
  });

  it("keeps the blob when the commit succeeded but its reply was lost", async () => {
    const { token } = await signUp("a@b");
    expect(await pushBlob(token, "AAEC", { env: { DB: brokenCommit("after") } })).toMatchObject({ status: 201, body: { version: 1 } });
    expect((await call("GET", "/api/vault/pull", undefined, { token })).body.encrypted_blob).toBe("AAEC");
    await expectConsistent(1);
  });

  it("reports a blob missing from R2 as an error", async () => {
    const { token } = await signUp("a@b");
    await pushBlob(token, "AAEC");
    await env.VAULTS.delete((await env.VAULTS.list()).objects.map((o) => o.key));
    expect((await call("GET", "/api/vault/pull", undefined, { token })).status).toBe(500);
  });

  it("a database outage is not a 401", async () => {
    const { token } = await signUp("a@b");
    await env.DB.prepare("DROP TABLE sessions").run();
    expect((await call("GET", "/api/vault/history", undefined, { token })).status).toBe(500);
  });
});

describe("cron", () => {
  it("removes expired rows and abandoned uploads only", async () => {
    const { token } = await signUp("a@b");
    await pushBlob(token, "AAEC");
    const now = Math.floor(Date.now() / 1000);
    const queue = env.DB.prepare("INSERT INTO blob_queue VALUES (?, ?, ?)");
    await env.DB.batch([
      queue.bind("vaults/x/stale", "uploading", now - 3700), queue.bind("vaults/x/active", "uploading", now - 60),
      queue.bind("vaults/x/deleting", "deleting", now),
      env.DB.prepare("INSERT INTO rate_limits VALUES ('old', 1, ?)").bind(now - 3600),
      env.DB.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at) SELECT 'old', id, 'h', '2020-01-01T00:00:00Z' FROM users"),
    ]);
    for (const k of ["stale", "active", "deleting"]) await env.VAULTS.put(`vaults/x/${k}`, "x");
    await runCron();
    const left = (await env.VAULTS.list()).objects.map((o) => o.key).filter((k) => k.startsWith("vaults/x/"));
    expect(left).toEqual(["vaults/x/active"]);
    expect(await env.DB.prepare("SELECT COUNT(*) n FROM sessions").first("n")).toBe(1);
    expect(await env.DB.prepare("SELECT COUNT(*) n FROM rate_limits WHERE key = 'old'").first("n")).toBe(0);
    expect((await call("GET", "/api/vault/pull", undefined, { token })).status).toBe(200);
  });
});

it("never logs credentials, tokens or blobs", async () => {
  const lines: string[] = [];
  const spies = (["log", "error", "warn"] as const).map((m) =>
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void lines.push(a.join(" "))));
  const { token } = await signUp("secret@mail");
  const blob = crypto.getRandomValues(new Uint8Array(60)).toBase64();
  await pushBlob(token, blob);
  await pushBlob(token, blob, { env: { DB: brokenCommit("before") } });
  spies.forEach((s) => s.mockRestore());
  expect(lines.length).toBeGreaterThan(1);
  for (const secret of [token, blob, PASSWORD, "secret@mail"]) expect(lines.join("\n")).not.toContain(secret);
});
