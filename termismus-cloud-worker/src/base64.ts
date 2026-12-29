const ALPHABET = new TextEncoder().encode("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
const INVALID = 255;
const PAD = 61;
const DECODE = new Uint8Array(256).fill(INVALID);
ALPHABET.forEach((c, i) => (DECODE[c] = i));

/**
 * Incremental strict decoder: standard alphabet, canonical padding, no whitespace and
 * zero trailing bits, like Rust's base64 STANDARD engine.
 */
export class Base64Decoder {
  private acc = 0;
  private count = 0;
  private pad = 0;
  private bad = false;

  decode(input: Uint8Array): Uint8Array {
    const out = new Uint8Array(Math.ceil((input.length + 3) / 4) * 3);
    if (this.bad) return out.subarray(0, 0);
    let { acc, count, pad } = this;
    let o = 0;
    for (let i = 0; i < input.length; i++) {
      const c = input[i]!;
      const v = DECODE[c]!;
      if (v !== INVALID && pad === 0) {
        acc = (acc << 6) | v;
        if (++count === 4) {
          out[o++] = acc >> 16;
          out[o++] = acc >> 8;
          out[o++] = acc;
          acc = count = 0;
        }
      } else if (c === PAD && ++pad <= 2) {
        continue;
      } else {
        this.bad = true;
        break;
      }
    }
    this.acc = acc;
    this.count = count;
    this.pad = pad;
    return out.subarray(0, o);
  }

  /** The last bytes, or null if the input as a whole was not valid base64. */
  finish(): Uint8Array | null {
    const { acc, count, pad } = this;
    if (this.bad) return null;
    if (count === 0 && pad === 0) return new Uint8Array(0);
    if (count === 2 && pad === 2 && (acc & 15) === 0) return Uint8Array.of(acc >> 4);
    if (count === 3 && pad === 1 && (acc & 3) === 0) return Uint8Array.of(acc >> 10, acc >> 2);
    return null;
  }
}

/** Padded base64 length of n bytes. */
export const encodedLength = (n: number): number => Math.ceil(n / 3) * 4;

/** Pads the end, so every piece of a longer stream but the last must be a multiple of 3 bytes. */
export function encodeBase64(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(encodedLength(data.length));
  let o = 0;
  for (let i = 0; i < data.length; i += 3) {
    // Reading past the end yields undefined, which the shifts turn into 0.
    const v = (data[i]! << 16) | (data[i + 1]! << 8) | data[i + 2]!;
    out[o++] = ALPHABET[v >> 18]!;
    out[o++] = ALPHABET[(v >> 12) & 63]!;
    out[o++] = ALPHABET[(v >> 6) & 63]!;
    out[o++] = ALPHABET[v & 63]!;
  }
  const padding = (3 - (data.length % 3)) % 3;
  if (padding > 0) out.fill(PAD, out.length - padding);
  return out;
}
