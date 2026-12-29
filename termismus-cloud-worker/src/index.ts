import { authenticate, login, logout, me, register, type AuthUser } from "./auth";
import { cleanup } from "./blobs";
import { HttpError, logError } from "./http";
import { deleteVersion, history, pull, push } from "./vault_sync";

interface Route {
  method: string;
  failure: string;
  run: () => Promise<Response>;
}

function route(request: Request, env: Env, ctx: ExecutionContext): Route | null {
  const { pathname } = new URL(request.url);
  const authed = (handler: (user: AuthUser) => Promise<Response>) => async () =>
    handler(await authenticate(request, env));

  switch (pathname) {
    case "/api/auth/register":
      return { method: "POST", failure: "registration failed", run: () => register(request, env) };
    case "/api/auth/login":
      return { method: "POST", failure: "login failed", run: () => login(request, env) };
    case "/api/auth/me":
      return { method: "GET", failure: "failed to load user", run: authed((u) => me(u, env)) };
    case "/api/auth/logout":
      return { method: "POST", failure: "logout failed", run: authed((u) => logout(u, env)) };
    case "/api/vault/push":
      return { method: "POST", failure: "failed to store vault", run: authed((u) => push(request, u, env, ctx)) };
    case "/api/vault/pull":
      return { method: "GET", failure: "failed to retrieve vault", run: authed((u) => pull(u, env)) };
    case "/api/vault/history":
      return { method: "GET", failure: "failed to retrieve history", run: authed((u) => history(u, env)) };
  }
  const version = /^\/api\/vault\/version\/([^/]+)$/.exec(pathname)?.[1];
  if (version === undefined) return null;
  return { method: "DELETE", failure: "delete failed", run: authed((u) => deleteVersion(u, version, env, ctx)) };
}

/** Reads the rest of a rejected upload, so the client sees our error and not a broken connection. */
async function drain(request: Request): Promise<void> {
  if (!request.body || request.body.locked) return;
  try {
    const reader = request.body.getReader();
    while (!(await reader.read()).done);
  } catch {
    // The client went away.
  }
}

async function handle(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, {
      headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "*",
        "access-control-allow-headers": "*",
      },
    });
  }
  const match = route(request, env, ctx);
  if (!match) return new HttpError(404, "not found").toResponse();
  if (request.method !== match.method) {
    return new HttpError(405, "method not allowed", { allow: match.method }).toResponse();
  }
  try {
    return await match.run();
  } catch (e) {
    if (e instanceof HttpError) return e.toResponse();
    logError(match.failure, e);
    return new HttpError(500, match.failure).toResponse();
  }
}

export default {
  async fetch(request, env, ctx) {
    const response = await handle(request, env, ctx);
    if (!response.ok) await drain(request);
    return response;
  },

  async scheduled(_controller, env) {
    await cleanup(env);
  },
} satisfies ExportedHandler<Env>;
