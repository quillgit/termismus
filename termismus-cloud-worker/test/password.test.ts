import { expect, it } from "vitest";
import { hashPassword, verifyPassword } from "../src/password";

it("verifies a hash made by another Argon2 implementation with the Rust server's parameters", async () => {
  // Generated with hash-wasm 4.13.0.
  const hash =
    "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$CUMOSUkBJyOI7Hvm5zTpvxeWxsY4qcBZys6cUq+EU7Y";
  expect(await verifyPassword("correct horse battery é", hash)).toBe(true);
  expect(await verifyPassword("correct horse battery e", hash)).toBe(false);
});

it("salts every hash", async () => {
  const [a, b] = [await hashPassword("same password"), await hashPassword("same password")];
  expect(a).not.toBe(b);
  expect(await verifyPassword("same password", a)).toBe(true);
});
