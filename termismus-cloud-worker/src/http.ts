const CORS = { "access-control-allow-origin": "*" };

/** An error whose status and message are safe to show to the client. */
export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
  }

  toResponse(): Response {
    return json(this.status, { error: this.message }, this.headers);
  }
}

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...CORS, ...headers },
  });
}

export function requireJsonContentType(request: Request): void {
  const type = (request.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (!/^application\/([^/\s]+\+)?json$/.test(type)) {
    throw new HttpError(415, "expected content-type: application/json");
  }
}

/** Same rules as serde: unknown fields are ignored, a present field must be a string. */
export function stringField(body: Record<string, unknown>, name: string, optional = false): string {
  const value = body[name];
  if (value === undefined && optional) return "";
  if (typeof value !== "string") {
    throw new HttpError(422, value === undefined ? `missing field ${name}` : `${name} must be a string`);
  }
  return value;
}

export function parseJsonObject(bytes: Uint8Array): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    throw new HttpError(400, "invalid JSON body");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HttpError(422, "expected a JSON object");
  }
  return value as Record<string, unknown>;
}

/** Growable byte buffer with a hard cap. */
export class ByteBuffer {
  private buf = new Uint8Array(1024);
  length = 0;

  constructor(
    private readonly max: number,
    private readonly tooLarge: string,
  ) {}

  append(bytes: Uint8Array): void {
    const needed = this.length + bytes.length;
    if (needed > this.max) throw new HttpError(413, this.tooLarge);
    if (needed > this.buf.length) {
      const grown = new Uint8Array(Math.min(this.max, Math.max(needed, this.buf.length * 2)));
      grown.set(this.buf.subarray(0, this.length));
      this.buf = grown;
    }
    this.buf.set(bytes, this.length);
    this.length = needed;
  }

  bytes(from = 0): Uint8Array {
    return this.buf.subarray(from, this.length);
  }
}

const MAX_SMALL_BODY = 64 * 1024;

export async function readSmallJson(request: Request): Promise<Record<string, unknown>> {
  requireJsonContentType(request);
  const buf = new ByteBuffer(MAX_SMALL_BODY, "request body too large");
  if (request.body) {
    for await (const chunk of request.body as ReadableStream<Uint8Array>) buf.append(chunk);
  }
  return parseJsonObject(buf.bytes());
}

/** RFC 3339 UTC with second precision, as the Rust server and SQLite's strftime write it. */
export function timestamp(ms = Date.now()): string {
  return new Date(ms).toISOString().slice(0, 19) + "Z";
}

export function cleanDevice(raw: string, fallback: string): string {
  // Cut in code units first, so a huge string is never spread into an array.
  return [...raw.trim().slice(0, 128)].slice(0, 64).join("") || fallback;
}

/** Logs the error type and message only, never request data. */
export function logError(what: string, e: unknown): void {
  console.error(`${what}: ${e instanceof Error ? `${e.name}: ${e.message}` : "unknown error"}`);
}
