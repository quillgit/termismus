interface Env {
  DB: D1Database;
  VAULTS: R2Bucket;
  JWT_SECRET?: string;
  ALLOW_REGISTRATION?: string;
}

declare module "*.wasm" {
  const module: WebAssembly.Module;
  export default module;
}
