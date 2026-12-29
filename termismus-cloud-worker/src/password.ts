import Argon2, { Argon2Type, Argon2Version } from "@phi-ag/argon2";
import wasm from "@phi-ag/argon2/argon2.wasm";

// Defaults of the Rust `argon2` crate (Argon2id v19, 19 MiB, t=2, p=1), so hashes
// are interchangeable with the ones termismus-cloud wrote.
const PARAMS = {
  type: Argon2Type.Argon2id,
  version: Argon2Version.Version13,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
};
const MISMATCH = "The password does not match the supplied hash";

// One instance per isolate. Calls are synchronous, so hashes never overlap and the
// isolate holds at most one 19 MiB work area.
let instance: Promise<Argon2> | undefined;

function argon2(): Promise<Argon2> {
  instance ??= WebAssembly.instantiate(wasm, {}).then((i) => new Argon2(i));
  return instance;
}

export async function hashPassword(password: string): Promise<string> {
  return (await argon2()).hash(password, PARAMS).encoded;
}

/** Throws when verification could not run, so that is never reported as a wrong password. */
export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  const result = (await argon2()).tryVerify(hash, password);
  if (result.success) return true;
  if (result.error === MISMATCH) return false;
  throw new Error(`argon2: ${result.error}`);
}
