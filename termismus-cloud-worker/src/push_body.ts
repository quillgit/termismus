import { Base64Decoder } from "./base64";
import { ByteBuffer, HttpError, parseJsonObject, stringField } from "./http";

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const BLOB_FIELD = "encrypted_blob";
const MAX_OTHER_BYTES = 64 * 1024;

/**
 * Parses `{"encrypted_blob": "<base64>", ...}` without ever holding the blob: a 50 MiB
 * vault arrives as ~67 MB of base64, too much for a 128 MB isolate to buffer.
 *
 * The blob's characters go to the decoder as they arrive. Everything else is collected,
 * with the blob replaced by "", and handed to JSON.parse, which then checks the syntax
 * of the whole document.
 */
export class PushBodyParser {
  private readonly rest = new ByteBuffer(MAX_OTHER_BYTES, "request body has too much data besides encrypted_blob");
  private readonly decoder = new Base64Decoder();
  private depth = 0;
  private inString = false;
  private escaped = false;
  private inBlob = false;
  private blobEscape: string | null = null;
  private blobSeen = false;
  private blobChars = 0;
  private stringStart = 0;
  /** Last string that ended at depth 1, and whether a ':' followed it. */
  private lastString: string | null = null;
  private afterColon = false;

  /** Feeds one chunk; onData gets decoded blob bytes. */
  async write(chunk: Uint8Array, onData: (bytes: Uint8Array) => Promise<void>): Promise<void> {
    let i = 0;
    while (i < chunk.length) {
      if (this.inBlob) {
        i = await this.readBlob(chunk, i, onData);
      } else {
        i = this.readOther(chunk, i);
      }
    }
  }

  private async readBlob(
    chunk: Uint8Array, start: number, onData: (bytes: Uint8Array) => Promise<void>,
  ): Promise<number> {
    if (this.blobEscape !== null) {
      this.blobEscape += String.fromCharCode(chunk[start]!);
      const char = unescape(this.blobEscape);
      if (char !== undefined) {
        this.blobEscape = null;
        await this.emit(Uint8Array.of(char), onData);
      }
      return start + 1;
    }
    const quote = chunk.indexOf(QUOTE, start);
    let end = quote === -1 ? chunk.length : quote;
    const run = chunk.subarray(start, end);
    const slash = run.indexOf(BACKSLASH);
    if (slash !== -1) {
      end = start + slash;
      this.blobEscape = "";
    } else if (quote !== -1) {
      this.inBlob = false;
      this.rest.append(Uint8Array.of(QUOTE));
    }
    await this.emit(chunk.subarray(start, end), onData);
    return end + (slash !== -1 || quote !== -1 ? 1 : 0);
  }

  private async emit(chars: Uint8Array, onData: (bytes: Uint8Array) => Promise<void>): Promise<void> {
    if (chars.length === 0) return;
    this.blobChars += chars.length;
    const bytes = this.decoder.decode(chars);
    if (bytes.length > 0) await onData(bytes);
  }

  /** Consumes bytes outside the blob, up to the end of the chunk or the start of the blob. */
  private readOther(chunk: Uint8Array, start: number): number {
    for (let i = start; i < chunk.length; i++) {
      const c = chunk[i]!;
      if (this.inString) {
        if (this.escaped) this.escaped = false;
        else if (c === BACKSLASH) this.escaped = true;
        else if (c === QUOTE) {
          this.inString = false;
          if (this.depth === 1 && !this.afterColon) {
            this.rest.append(chunk.subarray(start, i + 1));
            start = i + 1;
            this.lastString = parseString(this.rest.bytes(this.stringStart));
          }
        }
        continue;
      }
      switch (c) {
        case QUOTE:
          this.rest.append(chunk.subarray(start, i + 1));
          start = i + 1;
          if (this.depth === 1 && this.afterColon && this.lastString === BLOB_FIELD) {
            if (this.blobSeen) throw new HttpError(422, `duplicate field ${BLOB_FIELD}`);
            this.blobSeen = this.inBlob = true;
            return start;
          }
          this.inString = true;
          this.stringStart = this.rest.length - 1;
          break;
        case 0x7b: // {
        case 0x5b: // [
          this.depth++;
          break;
        case 0x7d: // }
        case 0x5d: // ]
          this.depth--;
          break;
        case 0x3a: // :
          if (this.depth === 1) this.afterColon = true;
          break;
        case 0x2c: // ,
          if (this.depth === 1) {
            this.afterColon = false;
            this.lastString = null;
          }
          break;
      }
    }
    this.rest.append(chunk.subarray(start));
    return chunk.length;
  }

  /** Validates the document; returns the blob's last bytes and the device name. */
  finish(): { tail: Uint8Array; device: string } {
    const body = parseJsonObject(this.rest.bytes());
    stringField(body, BLOB_FIELD);
    const device = stringField(body, "device_name", true);
    if (this.blobChars === 0) throw new HttpError(400, "encrypted_blob is required");
    const tail = this.decoder.finish();
    if (!tail) throw new HttpError(400, "encrypted_blob must be valid base64");
    return { tail, device };
  }
}

function parseString(bytes: Uint8Array): string | null {
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null; // The full parse in finish() reports it.
  }
}

/** Byte for a JSON escape without its backslash; undefined while incomplete. 0 is never valid base64. */
function unescape(escape: string): number | undefined {
  if (escape === "/") return 0x2f;
  if (!escape.startsWith("u")) return 0;
  if (escape.length < 5) return undefined;
  const code = /^u[0-9a-fA-F]{4}$/.test(escape) ? parseInt(escape.slice(1), 16) : 0;
  return code < 128 ? code : 0;
}
