# Vault — corporate password manager

End-to-end encrypted password vault for a small team, running on Cloudflare Workers + D1 at **https://pass.jsqrt.com**.

- **No master password.** Every device has its own key file (ECDSA/ECDH P-256). The owner generates key files for members and hands them over outside the app. Any key can be blocked.
- **Zero-knowledge server.** Folder names, tree structure, order, timestamps, templates and secrets are encrypted in the browser (AES-256-GCM). D1 stores only ciphertext plus the minimum metadata needed for access control.
- **MITM warning.** Every API response is signed by the server; the key file pins the server's public key. A mismatch blocks unlocking and shows a red warning with both fingerprints.
- **Folders and templates.** Nested folders with inherited access, drag & drop, templates for entries (FTP, SSH, database, …) built in a template builder. Templates are versioned.
- **History.** Full edit history per entry, merged into 30-minute windows per author, rendered with the template version that was in force.
- **Roles.** Owner (you) · Admin · Editor. Request-access flow for folders you can see but not open.
- **No server cache.** `Cache-Control: no-store` on every response, no KV, no Cache API.

```
web/        Preact SPA (Vite) — all crypto happens here
  src/crypto.ts    key files, AES-GCM, ECDH key wrapping, certificates, TOTP
  src/api.ts       signed requests, response-signature verification (MITM check)
  src/vault.ts     decrypted data model, folders/entries/templates/grants/rotation
worker/     Cloudflare Worker — API + static assets + security headers
shared/     protocol helpers used by both sides
migrations/ D1 schema
test/       end-to-end protocol test (46 checks) against `wrangler dev`
docs/       SECURITY.md (crypto & threat model) · DEPLOY.md (first deploy & operations)
```

## Develop

```bash
npm install
npm run gen:server-key > /tmp/k.json         # prints fingerprint to stderr
printf 'SERVER_SIGNING_JWK=%s\nSETUP_TOKEN=dev-setup-token\nAPP_ORIGIN=http://localhost:8787\n' "$(cat /tmp/k.json)" > .dev.vars
npm run db:migrate:local
npm run dev                                   # http://localhost:8787
npm run test:e2e                              # on a fresh local DB
```

## Deploy

See [docs/DEPLOY.md](docs/DEPLOY.md). Short version: `wrangler secret put SERVER_SIGNING_JWK`, `SETUP_TOKEN`, `RESEND_API_KEY`, then `npm run deploy`, then open `/#/setup` once to create the owner and recovery keys.

## Feature flags

`PASSPHRASE_UI` in `web/src/crypto.ts` — off. When on, the unlock screen always shows a passphrase field and the owner can protect generated key files with a passphrase (PBKDF2-SHA256, 600k iterations). Loading a passphrase-protected key file already works with the flag off.
