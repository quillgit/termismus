import { logError } from "./http";

// R2 and D1 cannot share a transaction. blob_queue closes the gap: a row is written
// before the first byte reaches R2 and leaves only in the same D1 transaction that
// makes a version refer to the object, or after the object has been deleted.

/** R2 wants equal parts of at least 5 MiB (the last may be smaller). */
export const PART_BYTES = 5 * 1024 * 1024;

const STALE_UPLOAD_SECS = 60 * 60;
const DELETE_BATCH = 500;

export const nowSecs = (): number => Math.floor(Date.now() / 1000);

/** Writes an object of unknown length while buffering at most one part. */
export class BlobWriter {
  size = 0;
  private readonly part = new Uint8Array(PART_BYTES);
  private used = 0;
  private queued = false;
  private upload: R2MultipartUpload | undefined;
  private readonly parts: R2UploadedPart[] = [];

  constructor(
    private readonly env: Env,
    readonly key: string,
  ) {}

  async write(bytes: Uint8Array): Promise<void> {
    this.size += bytes.length;
    while (bytes.length > 0) {
      if (this.used === PART_BYTES) await this.flushPart();
      const n = Math.min(bytes.length, PART_BYTES - this.used);
      this.part.set(bytes.subarray(0, n), this.used);
      this.used += n;
      bytes = bytes.subarray(n);
    }
  }

  async finish(): Promise<void> {
    if (!this.upload) {
      await this.enqueue();
      await this.env.VAULTS.put(this.key, this.part.subarray(0, this.used));
      return;
    }
    await this.flushPart();
    await this.upload.complete(this.parts);
  }

  /** Drops whatever was written. Safe to call at any point, including after finish(). */
  async discard(): Promise<void> {
    if (!this.queued) return;
    try {
      await this.upload?.abort();
    } catch {
      // Already completed; the queue entry below deletes the object.
    }
    // A commit whose reply was lost may have published the object: then it must stay.
    const revoked = await this.env.DB.prepare(
      `INSERT INTO blob_queue (r2_key, state, created_at)
       SELECT ?1, 'deleting', ?2 WHERE NOT EXISTS (SELECT 1 FROM vault_versions WHERE r2_key = ?1)
       ON CONFLICT (r2_key) DO UPDATE SET state = 'deleting'
       RETURNING r2_key`,
    ).bind(this.key, nowSecs()).first();
    if (revoked) await deleteQueued(this.env, [this.key]);
  }

  private async enqueue(): Promise<void> {
    await this.env.DB.prepare("INSERT INTO blob_queue (r2_key, state, created_at) VALUES (?, 'uploading', ?)")
      .bind(this.key, nowSecs())
      .run();
    this.queued = true;
  }

  private async flushPart(): Promise<void> {
    if (!this.upload) {
      await this.enqueue();
      this.upload = await this.env.VAULTS.createMultipartUpload(this.key);
    }
    this.parts.push(await this.upload.uploadPart(this.parts.length + 1, this.part.subarray(0, this.used)));
    this.used = 0;
  }
}

/** Removes objects already queued as 'deleting'. Anything that fails stays queued for the cron. */
export async function deleteQueued(env: Env, keys: string[]): Promise<void> {
  if (keys.length === 0) return;
  try {
    await env.VAULTS.delete(keys);
    const remove = env.DB.prepare("DELETE FROM blob_queue WHERE r2_key = ? AND state = 'deleting'");
    await env.DB.batch(keys.map((k) => remove.bind(k)));
  } catch (e) {
    logError("blob deletion deferred to cron", e);
  }
}

export async function cleanup(env: Env): Promise<void> {
  const now = nowSecs();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now')"),
    // One hour is the longest rate-limit window.
    env.DB.prepare("DELETE FROM rate_limits WHERE window_start <= ?").bind(now - 3600),
    // Pushes that died half-way. Once marked, their commit can no longer succeed.
    env.DB.prepare("UPDATE blob_queue SET state = 'deleting' WHERE state = 'uploading' AND created_at <= ?")
      .bind(now - STALE_UPLOAD_SECS),
  ]);
  const { results } = await env.DB.prepare("SELECT r2_key FROM blob_queue WHERE state = 'deleting' LIMIT ?")
    .bind(DELETE_BATCH)
    .all<{ r2_key: string }>();
  await deleteQueued(env, results.map((r) => r.r2_key));
}
