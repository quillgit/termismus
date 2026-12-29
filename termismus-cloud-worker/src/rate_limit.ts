// Fixed-window counters in D1. The Workers rate-limit binding only supports 10 s and
// 60 s windows and counts per location, which cannot express these limits.

const encoder = new TextEncoder();

export interface Limit {
  key: string;
  max: number;
  windowSecs: number;
}

export async function limitKey(secret: string, scope: string, value: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(`rate-limit:${scope}:${value}`));
  return `${scope}:${new Uint8Array(mac).toHex()}`;
}

/**
 * Atomically counts one attempt against every limit; false when any is exhausted.
 * Counting before the password check means parallel requests cannot slip past it.
 */
export async function take(db: D1Database, limits: Limit[]): Promise<boolean> {
  const now = Math.floor(Date.now() / 1000);
  const results = await db.batch(
    limits.map((l) =>
      db.prepare(
        `INSERT INTO rate_limits (key, count, window_start) VALUES (?1, 1, ?2)
         ON CONFLICT (key) DO UPDATE SET
           count = CASE WHEN window_start <= ?2 - ?3 THEN 1 ELSE count + 1 END,
           window_start = CASE WHEN window_start <= ?2 - ?3 THEN ?2 ELSE window_start END
         WHERE window_start <= ?2 - ?3 OR count < ?4
         RETURNING count`,
      ).bind(l.key, now, l.windowSecs, l.max),
    ),
  );
  const taken = limits.filter((_, i) => results[i]!.results.length > 0);
  if (taken.length === limits.length) return true;
  if (taken.length > 0) await db.batch(taken.map((l) => refund(db, l.key)));
  return false;
}

export function refund(db: D1Database, key: string): D1PreparedStatement {
  return db.prepare("UPDATE rate_limits SET count = count - 1 WHERE key = ? AND count > 0").bind(key);
}

export function reset(db: D1Database, key: string): D1PreparedStatement {
  return db.prepare("DELETE FROM rate_limits WHERE key = ?").bind(key);
}
