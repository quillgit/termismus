declare namespace Cloudflare {
  interface Env {
    DB: D1Database;
    VAULTS: R2Bucket;
    JWT_SECRET: string;
    ALLOW_REGISTRATION: string;
    TEST_MIGRATIONS: { name: string; queries: string[] }[];
  }
}
