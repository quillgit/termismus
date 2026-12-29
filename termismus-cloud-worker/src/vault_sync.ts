import type { AuthUser } from "./auth";
import { encodeBase64, encodedLength } from "./base64";
import { BlobWriter, deleteQueued, nowSecs } from "./blobs";
import { cleanDevice, HttpError, json, logError, requireJsonContentType } from "./http";
import { PushBodyParser } from "./push_body";

export const MAX_BLOB_BYTES = 50 * 1024 * 1024;
/** Covers the base64 overhead of a 50 MiB blob. */
const MAX_BODY_BYTES = 70 * 1024 * 1024;
const KEEP_VERSIONS = 50;
const HISTORY_LIMIT = 50;
/** A multiple of 3, so each piece encodes to base64 on its own. */
const PULL_CHUNK_BYTES = 192 * 1024;

interface VersionRow {
  id: string;
  version: number;
  r2_key: string;
  blob_size: number;
  device_name: string;
  created_at: string;
}

export async function push(
  request: Request, user: AuthUser, env: Env, ctx: ExecutionContext,
): Promise<Response> {
  requireJsonContentType(request);
  const bodyTooLarge = () => new HttpError(413, "request body exceeds 70 MB limit");
  if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY_BYTES) throw bodyTooLarge();

  const versionId = crypto.randomUUID();
  const blob = new BlobWriter(env, `vaults/${user.userId}/${versionId}`);
  try {
    const parser = new PushBodyParser();
    let received = 0;
    let blobBytes = 0;
    const store = async (bytes: Uint8Array) => {
      blobBytes += bytes.length;
      if (blobBytes <= MAX_BLOB_BYTES) await blob.write(bytes);
    };
    if (request.body) {
      // preventCancel: on an error the router still has to drain the body.
      const chunks = (request.body as ReadableStream<Uint8Array>).values({ preventCancel: true });
      for await (const chunk of chunks) {
        received += chunk.length;
        if (received > MAX_BODY_BYTES) throw bodyTooLarge();
        await parser.write(chunk, store);
      }
    }
    const { tail, device } = parser.finish();
    await store(tail);
    if (blobBytes > MAX_BLOB_BYTES) throw new HttpError(413, "vault blob exceeds 50 MB limit");

    await blob.finish();
    const version = await commit(env, ctx, user, versionId, blob, cleanDevice(device, "unknown"));
    console.log(`vault pushed: user_id=${user.userId} version=${version} size=${blob.size}`);
    return json(201, { version_id: versionId, version });
  } catch (e) {
    ctx.waitUntil(blob.discard().catch((err) => logError("discard deferred to cron", err)));
    if (e instanceof HttpError) throw e;
    logError("vault push failed", e);
    throw new HttpError(500, "failed to store vault");
  }
}

/** Publishes an uploaded blob as the user's next version and prunes old ones, in one transaction. */
async function commit(
  env: Env, ctx: ExecutionContext, user: AuthUser, versionId: string, blob: BlobWriter, device: string,
): Promise<number> {
  const db = env.DB;
  // D1 runs batches one at a time, so MAX(version) + 1 cannot be handed out twice; the
  // unique index backs that up.
  const obsolete = `user_id = ?1 AND version <=
    (SELECT version FROM vault_versions WHERE user_id = ?1 ORDER BY version DESC LIMIT 1 OFFSET ${KEEP_VERSIONS})`;
  try {
    const [inserted, , queued] = await db.batch<{ version: number; r2_key: string }>([
      db.prepare(
        `INSERT INTO vault_versions (id, user_id, r2_key, blob_size, device_name, version)
         SELECT ?1, ?2, q.r2_key, ?4, ?5,
                (SELECT COALESCE(MAX(version), 0) + 1 FROM vault_versions WHERE user_id = ?2)
         FROM blob_queue q WHERE q.r2_key = ?3 AND q.state = 'uploading'
         RETURNING version`,
      ).bind(versionId, user.userId, blob.key, blob.size, device),
      db.prepare("DELETE FROM blob_queue WHERE r2_key = ? AND state = 'uploading'").bind(blob.key),
      db.prepare(
        `INSERT INTO blob_queue (r2_key, state, created_at)
         SELECT r2_key, 'deleting', ?2 FROM vault_versions WHERE ${obsolete} RETURNING r2_key`,
      ).bind(user.userId, nowSecs()),
      db.prepare(`DELETE FROM vault_versions WHERE ${obsolete}`).bind(user.userId),
    ]);
    const row = inserted!.results[0];
    if (!row) throw new Error("upload expired before it was committed");
    ctx.waitUntil(deleteQueued(env, queued!.results.map((r) => r.r2_key)));
    return row.version;
  } catch (e) {
    // The transaction may have committed even though its reply was lost. Revoke the
    // upload first, so the answer to "is it there?" cannot change afterwards.
    const [, found] = await db.batch<{ version: number }>([
      db.prepare("UPDATE blob_queue SET state = 'deleting' WHERE r2_key = ?").bind(blob.key),
      db.prepare("SELECT version FROM vault_versions WHERE id = ?").bind(versionId),
    ]);
    const row = found!.results[0];
    if (row) return row.version;
    throw e;
  }
}

export async function pull(user: AuthUser, env: Env): Promise<Response> {
  let missing: string | undefined;
  for (;;) {
    const row = await env.DB.prepare(
      `SELECT id, version, r2_key, blob_size, device_name, created_at
       FROM vault_versions WHERE user_id = ? ORDER BY version DESC LIMIT 1`,
    ).bind(user.userId).first<VersionRow>();
    if (!row) throw new HttpError(404, "no vault found, push one first");

    const object = await env.VAULTS.get(row.r2_key);
    if (object && object.size === row.blob_size) return pullResponse(row, object);

    // Deleted between the two reads? Then the next look finds a different version.
    if (object || missing === row.id) {
      logError("vault pull failed", new Error(`blob of version ${row.id} is missing or has the wrong size`));
      throw new HttpError(500, "failed to retrieve vault");
    }
    missing = row.id;
  }
}

/** Streams the JSON document, so memory use does not depend on the vault's size. */
function pullResponse(row: VersionRow, object: R2ObjectBody): Response {
  const encoder = new TextEncoder();
  const head = encoder.encode(
    `{"version_id":${JSON.stringify(row.id)},"version":${row.version},"encrypted_blob":"`,
  );
  const foot = encoder.encode(
    `","device_name":${JSON.stringify(row.device_name)},"created_at":${JSON.stringify(row.created_at)}}`,
  );
  async function* document(): AsyncGenerator<Uint8Array> {
    yield head;
    const reader = object.body.getReader({ mode: "byob" });
    let buffer = new Uint8Array(PULL_CHUNK_BYTES);
    try {
      for (;;) {
        const { value, done } = await reader.readAtLeast(PULL_CHUNK_BYTES, buffer);
        if (value?.length) yield encodeBase64(value);
        if (done) break;
        buffer = new Uint8Array(value.buffer);
      }
    } finally {
      await reader.cancel();
    }
    yield foot;
  }
  const pieces = document();
  // A fixed length gives the client a Content-Length, so it notices a cut-off transfer.
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      const { value, done } = await pieces.next();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    cancel: async () => void (await pieces.return(undefined)),
  }).pipeThrough(new FixedLengthStream(head.length + encodedLength(row.blob_size) + foot.length));
  return new Response(body, {
    headers: { "content-type": "application/json", "access-control-allow-origin": "*" },
  });
}

export async function history(user: AuthUser, env: Env): Promise<Response> {
  const { results } = await env.DB.prepare(
    `SELECT id AS version_id, version, device_name, blob_size, created_at
     FROM vault_versions WHERE user_id = ? ORDER BY version DESC LIMIT ?`,
  ).bind(user.userId, HISTORY_LIMIT).all();
  return json(200, { versions: results });
}

export async function deleteVersion(
  user: AuthUser, versionId: string, env: Env, ctx: ExecutionContext,
): Promise<Response> {
  const [queued] = await env.DB.batch<{ r2_key: string }>([
    env.DB.prepare(
      `INSERT INTO blob_queue (r2_key, state, created_at)
       SELECT r2_key, 'deleting', ? FROM vault_versions WHERE id = ? AND user_id = ? RETURNING r2_key`,
    ).bind(nowSecs(), versionId, user.userId),
    env.DB.prepare("DELETE FROM vault_versions WHERE id = ? AND user_id = ?").bind(versionId, user.userId),
  ]);
  const keys = queued!.results.map((r) => r.r2_key);
  if (keys.length === 0) throw new HttpError(404, "version not found or not owned by you");
  ctx.waitUntil(deleteQueued(env, keys));
  console.log(`vault version deleted: user_id=${user.userId} version_id=${versionId}`);
  return json(200, { deleted: true });
}
