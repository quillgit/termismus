import { cleanDevice, HttpError, json, logError, readSmallJson, stringField, timestamp } from "./http";
import { hashPassword, verifyPassword } from "./password";
import { limitKey, refund, reset, take } from "./rate_limit";

const MIN_PASSWORD_BYTES = 8;
const MAX_PASSWORD_BYTES = 1024;
const MAX_EMAIL_BYTES = 254;
const LOGIN_WINDOW_SECS = 15 * 60;
const REGISTER_WINDOW_SECS = 60 * 60;
const SESSION_SECS = 30 * 24 * 60 * 60;

const encoder = new TextEncoder();
const byteLength = (s: string) => encoder.encode(s).length;
const HMAC = { name: "HMAC", hash: "SHA-256" };

export interface AuthUser {
  userId: string;
  sessionId: string;
}

/** The secret, or a 503. Never a 401: that would make clients drop their saved session. */
export function jwtSecret(env: Env): string {
  const secret = env.JWT_SECRET;
  if (!secret || byteLength(secret) < 32) {
    console.error("JWT_SECRET is missing or shorter than 32 bytes; refusing to serve");
    throw new HttpError(503, "server is not configured");
  }
  return secret;
}

function registrationAllowed(env: Env): boolean {
  return !["0", "false", "no", "off"].includes((env.ALLOW_REGISTRATION ?? "").trim().toLowerCase());
}

// ── Tokens ──

const b64url = { alphabet: "base64url", omitPadding: true } as const;

async function sha256Hex(s: string): Promise<string> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(s))).toHex();
}

async function signToken(secret: string, claims: object): Promise<string> {
  const part = (o: object) => encoder.encode(JSON.stringify(o)).toBase64(b64url);
  const input = `${part({ typ: "JWT", alg: "HS256" })}.${part(claims)}`;
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), HMAC, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(input));
  return `${input}.${new Uint8Array(mac).toBase64(b64url)}`;
}

async function verifyToken(secret: string, token: string): Promise<AuthUser | null> {
  try {
    const [header, payload, signature, ...rest] = token.split(".");
    if (!header || !payload || !signature || rest.length) return null;
    const key = await crypto.subtle.importKey("raw", encoder.encode(secret), HMAC, false, ["verify"]);
    const mac = Uint8Array.fromBase64(signature, { alphabet: "base64url" });
    if (!(await crypto.subtle.verify("HMAC", key, mac, encoder.encode(`${header}.${payload}`)))) return null;

    const decode = (s: string) =>
      JSON.parse(new TextDecoder().decode(Uint8Array.fromBase64(s, { alphabet: "base64url" })));
    const claims = decode(payload);
    if (decode(header).alg !== "HS256") return null;
    if (typeof claims.sub !== "string" || typeof claims.session_id !== "string") return null;
    if (typeof claims.exp !== "number" || claims.exp <= Date.now() / 1000) return null;
    return { userId: claims.sub, sessionId: claims.session_id };
  } catch {
    return null;
  }
}

async function createSession(env: Env, userId: string, device: string): Promise<string> {
  const sessionId = crypto.randomUUID();
  const exp = Math.floor(Date.now() / 1000) + SESSION_SECS;
  const token = await signToken(jwtSecret(env), { sub: userId, session_id: sessionId, exp });
  await env.DB.prepare(
    "INSERT INTO sessions (id, user_id, token_hash, device_name, expires_at) VALUES (?, ?, ?, ?, ?)",
  ).bind(sessionId, userId, await sha256Hex(token), device, timestamp(exp * 1000)).run();
  return token;
}

export async function authenticate(request: Request, env: Env): Promise<AuthUser> {
  const secret = jwtSecret(env);
  const header = request.headers.get("authorization");
  if (!header?.startsWith("Bearer ")) throw new HttpError(401, "missing or invalid authorization header");
  const token = header.slice("Bearer ".length);
  const user = await verifyToken(secret, token);
  if (!user) throw new HttpError(401, "invalid or expired token");

  // A database error propagates as a 500, so an outage does not log clients out.
  const session = await env.DB.prepare(
    "SELECT 1 FROM sessions WHERE id = ? AND user_id = ? AND token_hash = ? AND expires_at > ?",
  ).bind(user.sessionId, user.userId, await sha256Hex(token), timestamp()).first();
  if (!session) throw new HttpError(401, "session expired or revoked");
  return user;
}

// ── Handlers ──

function tooMany(): HttpError {
  return new HttpError(429, "too many attempts, try again later", { "retry-after": "900" });
}

function clientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "unknown";
}

async function readCredentials(request: Request) {
  const body = await readSmallJson(request);
  return {
    email: stringField(body, "email").trim().toLowerCase(),
    password: stringField(body, "password"),
    device: stringField(body, "device_name", true),
  };
}

export async function register(request: Request, env: Env): Promise<Response> {
  const secret = jwtSecret(env);
  const { email, password, device } = await readCredentials(request);
  if (!registrationAllowed(env)) throw new HttpError(403, "registration is disabled on this server");
  if (!email.includes("@") || byteLength(email) > MAX_EMAIL_BYTES) throw new HttpError(400, "invalid email");
  const passwordBytes = byteLength(password);
  if (passwordBytes < MIN_PASSWORD_BYTES) throw new HttpError(400, "password must be at least 8 characters");
  if (passwordBytes > MAX_PASSWORD_BYTES) throw new HttpError(400, "password too long");

  try {
    const key = await limitKey(secret, "register-ip", clientIp(request));
    if (!(await take(env.DB, [{ key, max: 5, windowSecs: REGISTER_WINDOW_SECS }]))) throw tooMany();

    // The 409 allows account enumeration; the per-IP limit above mitigates it.
    const conflict = () => new HttpError(409, "email already registered");
    if (await env.DB.prepare("SELECT 1 FROM users WHERE email = ?").bind(email).first()) throw conflict();

    const id = crypto.randomUUID();
    const createdAt = timestamp();
    const inserted = await env.DB.prepare(
      `INSERT INTO users (id, email, password_hash, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)
       ON CONFLICT (email) DO NOTHING RETURNING id`,
    ).bind(id, email, await hashPassword(password), createdAt).first();
    if (!inserted) throw conflict();

    const token = await createSession(env, id, cleanDevice(device, "registration"));
    return json(201, { token, user: { id, email, created_at: createdAt } });
  } catch (e) {
    if (e instanceof HttpError) throw e;
    logError("register failed", e);
    throw new HttpError(500, "registration failed");
  }
}

export async function login(request: Request, env: Env): Promise<Response> {
  const secret = jwtSecret(env);
  const { email, password, device } = await readCredentials(request);
  const invalid = () => new HttpError(401, "invalid email or password");

  try {
    const ipKey = await limitKey(secret, "login-ip", clientIp(request));
    const emailKey = await limitKey(secret, "login-email", email);
    const allowed = await take(env.DB, [
      { key: ipKey, max: 30, windowSecs: LOGIN_WINDOW_SECS },
      { key: emailKey, max: 10, windowSecs: LOGIN_WINDOW_SECS },
    ]);
    if (!allowed) throw tooMany();

    if (byteLength(password) > MAX_PASSWORD_BYTES) throw invalid();
    const user = await env.DB.prepare("SELECT id, email, password_hash, created_at FROM users WHERE email = ?")
      .bind(email)
      .first<{ id: string; email: string; password_hash: string; created_at: string }>();
    if (!user || !(await verifyPassword(password, user.password_hash))) throw invalid();

    // Only failures count: give the IP its attempt back and clear the account's.
    await env.DB.batch([refund(env.DB, ipKey), reset(env.DB, emailKey)]);

    const token = await createSession(env, user.id, cleanDevice(device, "unknown"));
    return json(200, { token, user: { id: user.id, email: user.email, created_at: user.created_at } });
  } catch (e) {
    if (e instanceof HttpError) throw e;
    logError("login failed", e);
    throw new HttpError(500, "login failed");
  }
}

export async function me(user: AuthUser, env: Env): Promise<Response> {
  const row = await env.DB.prepare("SELECT id, email, created_at FROM users WHERE id = ?")
    .bind(user.userId)
    .first();
  if (!row) throw new HttpError(404, "user not found");
  return json(200, row);
}

export async function logout(user: AuthUser, env: Env): Promise<Response> {
  await env.DB.prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?")
    .bind(user.sessionId, user.userId)
    .run();
  return json(200, { ok: true });
}
