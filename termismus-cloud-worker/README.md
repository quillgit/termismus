# termismus-cloud-worker

The TERMISMUS vault sync server for Cloudflare Workers. It serves the same API as
`termismus-cloud`, for the same unmodified client. D1 holds users, sessions and version
metadata; R2 holds the vaults, which the client has already encrypted.

## Requirements

- **Workers Paid.** Passwords are hashed with Argon2id (19 MiB, t=2, p=1, as in the Rust
  server), which takes tens of milliseconds of CPU; the Free plan allows 10 ms per request.
- **R2 enabled** on the account.
- **A custom domain** on a zone you control, with Browser Integrity Check off for it. The
  client sends no `User-Agent`, which that check
  [challenges](https://developers.cloudflare.com/waf/tools/browser-integrity-check/), and on
  `*.workers.dev` it cannot be turned off.

## Local development

```sh
pnpm install
node -e "console.log('JWT_SECRET='+require('crypto').randomBytes(48).toString('base64url'))" > .dev.vars
pnpm migrate:local
pnpm dev                     # http://127.0.0.1:8787
pnpm typecheck && pnpm test  # no server needed
pnpm e2e                     # against the running `pnpm dev`
```

## Deploy

1. `pnpm exec wrangler login`
2. `pnpm exec wrangler d1 create termismus-cloud`, then put the printed id in
   `database_id` in `wrangler.jsonc`.
3. `pnpm exec wrangler r2 bucket create termismus-vaults` (leave public access off)
4. In `wrangler.jsonc`, set `"workers_dev": false` and add
   `"routes": [{ "pattern": "sync.example.com", "custom_domain": true }]`.
5. `pnpm migrate:remote`
6. First deploy, together with the secret. Keep the file outside the repository:
   ```sh
   node -e "console.log('JWT_SECRET='+require('crypto').randomBytes(48).toString('base64url'))" > ../../termismus.secrets
   pnpm exec wrangler deploy --secrets-file ../../termismus.secrets
   rm ../../termismus.secrets
   ```
   Later deploys are just `pnpm exec wrangler deploy`. Changing the secret signs everyone out.
7. In the zone, add a Configuration Rule for that hostname with Browser Integrity Check off.
8. Check it the way the client connects, without a `User-Agent`:
   ```sh
   curl -i -H "User-Agent:" https://sync.example.com/api/auth/me
   ```
   Expect a 401 with `{"error":"missing or invalid authorization header"}`. A 403, a
   challenge page or error 1010 means step 7 is not in effect.
9. Register your account in the app, then set `ALLOW_REGISTRATION` to `"false"` in
   `wrangler.jsonc` and deploy again. Otherwise anyone can store data on your bill.

## Design notes

- **Uploads and downloads are streamed.** A 50 MiB vault is about 67 MB of JSON, too much
  to buffer in a 128 MB isolate, so a push holds one 5 MiB part at a time.
- **D1 and R2 stay consistent** through `blob_queue`: every object that no version refers to
  is listed there before it is written, and until it is deleted. The cron trigger (every 10
  minutes) finishes interrupted deletions, and drops uploads abandoned for over an hour.
- **Rate limits** are D1 counters, exact across locations, keyed by an HMAC of the IP or email.
