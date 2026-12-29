import { describe, expect, it } from "vitest";
import { Base64Decoder, encodeBase64, encodedLength } from "../src/base64";
import { PushBodyParser } from "../src/push_body";

const enc = new TextEncoder();

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) out.set(p, o), (o += p.length);
  return out;
}

function chunks(data: Uint8Array, size: number): Uint8Array[] {
  const out = [];
  for (let i = 0; i < data.length; i += size) out.push(data.slice(i, i + size));
  return out;
}

function decode(text: string, size: number): Uint8Array | null {
  const d = new Base64Decoder();
  const parts = chunks(enc.encode(text), size).map((c) => d.decode(c));
  const tail = d.finish();
  return tail && concat([...parts, tail]);
}

async function parse(text: string, size: number) {
  const p = new PushBodyParser();
  const parts: Uint8Array[] = [];
  for (const c of chunks(enc.encode(text), size)) await p.write(c, async (b) => void parts.push(b));
  const { tail, device } = p.finish();
  return { blob: concat([...parts, tail]).toBase64(), device };
}

describe("base64", () => {
  it("round-trips every length and chunking like the native codec", () => {
    for (let n = 0; n <= 40; n++) {
      const data = crypto.getRandomValues(new Uint8Array(n));
      const text = new TextDecoder().decode(encodeBase64(data));
      expect(text).toBe(data.toBase64());
      expect(text.length).toBe(encodedLength(n));
      for (const size of [1, 2, 3, 4, 5, 7, 64]) expect(decode(text, size)).toEqual(data);
    }
  });

  it("rejects what Rust's STANDARD engine rejects", () => {
    for (const bad of ["A", "AA", "AAA", "AA=", "AAAA=", "AAAA====", "AA==AAAA", "AB==", "AAB=", "=", "====",
      "AA A", "AAAA\n", "AA-_", "A===", "AA===", "AAA=="]) {
      for (const size of [1, 3, 64]) expect(decode(bad, size), bad).toBeNull();
    }
  });
});

describe("push body parser", () => {
  const cases: [string, { blob: string; device: string }][] = [
    [`{"encrypted_blob":"AAEC","device_name":"pc"}`, { blob: "AAEC", device: "pc" }],
    [` { "device_name" : "p\\"c\\\\" , "encrypted_blob" : "+/+/AA==" } `, { blob: "+/+/AA==", device: 'p"c\\' }],
    [`{"encrypted_blob":"+\\/+\\u002fAA=="}`, { blob: "+/+/AA==", device: "" }],
    [`{"\\u0065ncrypted_blob":"AAEC"}`, { blob: "AAEC", device: "" }],
    [`{"x":{"encrypted_blob":"!!","y":[1,"encrypted_blob"]},"z":"encrypted_blob","encrypted_blob":"AAEC"}`,
      { blob: "AAEC", device: "" }],
    [`{"device_name":"é😀","encrypted_blob":"AAEC"}`, { blob: "AAEC", device: "é😀" }],
  ];
  it("extracts the blob for any chunking", async () => {
    for (const [text, want] of cases)
      for (const size of [1, 2, 3, 5, 16, 999]) expect(await parse(text, size), text).toEqual(want);
  });

  it("reports the right error", async () => {
    const bad: [string, number][] = [
      [`{"encrypted_blob":"AAEC"`, 400], [`{"encrypted_blob":"AAEC`, 400], [``, 400], [`{"encrypted_blob" "AAEC"}`, 400],
      [`{"encrypted_blob":"AAEC"}}`, 400], [`{"encrypted_blob":"AAEC",}`, 400],
      [`{"encrypted_blob":""}`, 400], [`{"encrypted_blob":"A\\nAA"}`, 400], [`{"encrypted_blob":"AA\\"A"}`, 400],
      [`{}`, 422], [`["encrypted_blob","AAEC"]`, 422], [`"encrypted_blob"`, 422], [`{"encrypted_blob":5}`, 422],
      [`{"encrypted_blob":"AAEC","device_name":null}`, 422],
      [`{"encrypted_blob":"AAEC","encrypted_blob":"AAEC"}`, 422],
      [`{"encrypted_blob":"AAEC","x":"${"y".repeat(70_000)}"}`, 413],
    ];
    for (const [text, status] of bad)
      for (const size of [1, 7, 99999]) await expect(parse(text, size), text.slice(0, 60)).rejects.toMatchObject({ status });
  });
});
