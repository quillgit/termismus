// End-to-end check against a running server:
//   pnpm dev            (in one terminal)
//   pnpm e2e [url]      (in another; default http://127.0.0.1:8787)
// It creates two throwaway accounts and pushes up to 50 MiB, so point it at local servers.
// Each run uses 3 of the 5 registrations an IP gets per hour; delete .wrangler/state to rerun sooner.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";

const base = (process.argv[2] ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const MIB = 1024 * 1024;
const run = randomBytes(4).toString("hex");
const password = randomBytes(12).toString("hex");
const sha = (b) => createHash("sha256").update(b).digest("hex");

async function call(method, path, { token, body } = {}) {
  const headers = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: res.status, headers: res.headers, body: await res.json() };
}
const push = (token, blob) =>
  call("POST", "/api/vault/push", { token, body: { encrypted_blob: blob.toString("base64"), device_name: "e2e" } });

async function step(name, fn) {
  const start = performance.now();
  await fn();
  console.log(`ok  ${name} (${Math.round(performance.now() - start)} ms)`);
}

let alice, bob, first;
const email = (n) => `${n}-${run}@example.test`;

await step("register", async () => {
  for (const n of ["alice", "bob"]) {
    const r = await call("POST", "/api/auth/register", { body: { email: email(n), password, device_name: "e2e" } });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    if (n === "bob") bob = r.body.token;
  }
  assert.equal((await call("POST", "/api/auth/register", { body: { email: email("bob"), password } })).status, 409);
});
await step("login", async () => {
  assert.equal((await call("POST", "/api/auth/login", { body: { email: email("alice"), password: "wrong-password" } })).status, 401);
  const r = await call("POST", "/api/auth/login", { body: { email: email("alice"), password } });
  assert.equal(r.status, 200);
  alice = r.body.token;
});
await step("me", async () => {
  assert.equal((await call("GET", "/api/auth/me", { token: alice })).body.email, email("alice"));
});
await step("pull before any push is 404", async () => {
  assert.equal((await call("GET", "/api/vault/pull", { token: alice })).status, 404);
});
let version = 0;
for (const size of [1, 1000, 5 * MIB, 5 * MIB + 1, 12 * MIB + 7, 50 * MIB]) {
  await step(`push and pull ${size} bytes, identical`, async () => {
    const blob = randomBytes(size);
    const p = await push(alice, blob);
    assert.deepEqual([p.status, p.body.version], [201, ++version], JSON.stringify(p.body));
    first ??= p.body.version_id;
    const g = await call("GET", "/api/vault/pull", { token: alice });
    assert.equal(g.status, 200);
    assert.equal(g.body.version_id, p.body.version_id);
    const got = Buffer.from(g.body.encrypted_blob, "base64");
    assert.equal(got.length, size);
    assert.equal(sha(got), sha(blob));
  });
}
await step("oversized uploads get a readable 413", async () => {
  const over = await push(alice, Buffer.alloc(50 * MIB + 1));
  assert.deepEqual([over.status, over.body.error], [413, "vault blob exceeds 50 MB limit"]);
  const huge = await push(alice, Buffer.alloc(54 * MIB));
  assert.deepEqual([huge.status, huge.body.error], [413, "request body exceeds 70 MB limit"]);
});
await step("a large upload with a bad token gets a readable 401", async () => {
  assert.equal((await push("bad", Buffer.alloc(30 * MIB))).status, 401);
});
await step("history", async () => {
  const { versions } = (await call("GET", "/api/vault/history", { token: alice })).body;
  assert.deepEqual(versions.map((v) => v.version), [6, 5, 4, 3, 2, 1]);
  assert.equal(versions[0].blob_size, 50 * MIB);
});
await step("another user's version is inaccessible", async () => {
  assert.equal((await call("DELETE", `/api/vault/version/${first}`, { token: bob })).status, 404);
  assert.equal((await call("GET", "/api/vault/pull", { token: bob })).status, 404);
  assert.deepEqual((await call("GET", "/api/vault/history", { token: bob })).body.versions, []);
});
await step("version delete", async () => {
  assert.deepEqual((await call("DELETE", `/api/vault/version/${first}`, { token: alice })).body, { deleted: true });
  assert.equal((await call("DELETE", `/api/vault/version/${first}`, { token: alice })).status, 404);
  assert.equal((await call("GET", "/api/vault/history", { token: alice })).body.versions.length, 5);
});
await step("12 concurrent pushes get unique versions", async () => {
  const blobs = Array.from({ length: 12 }, () => randomBytes(200_000));
  const rs = await Promise.all(blobs.map((b) => push(bob, b)));
  assert.deepEqual(rs.map((r) => r.status), blobs.map(() => 201));
  assert.deepEqual(rs.map((r) => r.body.version).sort((a, b) => a - b), blobs.map((_, i) => i + 1));
  const last = blobs[rs.findIndex((r) => r.body.version === 12)];
  const g = await call("GET", "/api/vault/pull", { token: bob });
  assert.equal(sha(Buffer.from(g.body.encrypted_blob, "base64")), sha(last));
});
await step("4 concurrent 50 MiB pushes", async () => {
  const blob = randomBytes(50 * MIB);
  const rs = await Promise.all([1, 2, 3, 4].map(() => push(bob, blob)));
  assert.deepEqual(rs.map((r) => r.body.version).sort((a, b) => a - b), [13, 14, 15, 16]);
});
await step("logout, then the token is rejected", async () => {
  assert.deepEqual((await call("POST", "/api/auth/logout", { token: alice })).body, { ok: true });
  assert.equal((await call("GET", "/api/auth/me", { token: alice })).status, 401);
  assert.equal((await push(alice, Buffer.from("x"))).status, 401);
  assert.equal((await call("GET", "/api/auth/me", { token: bob })).status, 200);
});
console.log("all steps passed");
