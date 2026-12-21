# Vault — team password manager

[![Deployed build verified](https://github.com/jsqrt/jsqrt-pass-vault/actions/workflows/verify-deploy.yml/badge.svg)](https://github.com/jsqrt/jsqrt-pass-vault/actions/workflows/verify-deploy.yml)
[![Live site matches repository](https://github.com/jsqrt/jsqrt-pass-vault/actions/workflows/verify-live.yml/badge.svg)](https://github.com/jsqrt/jsqrt-pass-vault/actions/workflows/verify-live.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

End-to-end encrypted password vault for small teams, running on Cloudflare Workers + D1.
Hosted instance: **https://vault.jsqrt.com** — anyone can create a workspace there, or you can [run your own](docs/DEPLOY.md).

> Vault has not been audited by an independent security firm. Read the [disclaimer](https://vault.jsqrt.com/#/disclaimer) before relying on it.

- **Workspaces.** Anyone can create a workspace and becomes its owner. People can belong to several workspaces and switch between them; each workspace is isolated from the others.
- **No master password.** Every device has its own key file (ECDSA/ECDH P-256) per workspace. The owner generates key files for members and hands them over outside the app. Any key can be blocked.
- **Zero-knowledge server.** Folder names, tree structure, order, timestamps, templates and secrets are encrypted in the browser (AES-256-GCM). D1 stores only ciphertext plus the minimum metadata needed for access control. The one exception is opt-in and marked: entries shared by email (below).
- **MITM warning.** Every API response is signed by the server; the key file pins the server's public key. A mismatch blocks unlocking and shows a red warning with both fingerprints.
- **Folders and templates.** Nested folders with inherited access, drag & drop, templates for entries (FTP, SSH, database, …) built in a template builder. Templates are versioned.
- **History.** Full edit history per entry, merged into 30-minute windows per author, rendered with the template version that was in force.
- **Roles.** Owner · Admin · Editor. Request-access flow for folders you can see but not open.
- **Sharing by email, for people outside the workspace.** An admin shares one entry or a folder with an email address for 1 hour, 1 day, 7 days or 30 days. The recipient needs no account and no key file: they open the link, enter a 6-digit code sent to that address on every visit, and can only read. Every secret they open is a counted request, shown to the workspace. What is shared this way is marked, because it is **not** zero-knowledge: see [docs/SECURITY.md](docs/SECURITY.md#sharing-by-email).
- **Secure tunnels, for receiving.** Any member opens a tunnel for an email address and a fixed time, and sends its link to a client. The client needs no account: they see who will read, type passwords or attach files, and everything is encrypted in their browser. Only that address reads it, with a 6-digit code on every visit; when the time is up it is deleted. See [docs/SECURITY.md](docs/SECURITY.md#secure-tunnels).
- **Password generator.** Length, character kinds, look-alike characters left out by default; made in the browser from the system's random source.
- **Revocation.** Blocking a key queues its folders for re-keying, which runs automatically the next time an admin unlocks.
- **No server cache, no cookies, no third-party requests.**

## Is the site running this code?

The hosted instance is built and deployed by Cloudflare Workers Builds, connected to this repository through Cloudflare's GitHub App: every push to `main` goes live, and nothing else does. Each build embeds its commit; the site shows it in the footer and publishes [`/version.json`](https://vault.jsqrt.com/version.json) with the SHA-384 of every file it serves. After each push, and again every day, GitHub Actions — which holds no Cloudflare credentials — rebuilds that commit independently and compares the live files byte for byte. That is what the two badges above report.

Check it yourself:

```bash
git checkout "$(curl -s https://vault.jsqrt.com/version.json | jq -r .commit)"
npm ci && npm run build
npm run verify:live -- https://vault.jsqrt.com
```

[docs/VERIFY.md](docs/VERIFY.md) explains what this proves and what it cannot.

**Server signing key of vault.jsqrt.com:** `2CCE FC78 DF68 AFA5 BF26 48CF EFB9 A6B6`
The "Create a workspace" screen shows the fingerprint the server presents; it should be this one. It is a public key fingerprint, safe to publish — its value is that you can compare it with a source the server does not control, such as this file.

## Layout

```
web/        Preact SPA (Vite) — all crypto happens here
  src/crypto.ts    key files, AES-GCM, ECDH key wrapping, certificates, TOTP
  src/api.ts       signed requests, response-signature verification (MITM check)
  src/vault.ts     decrypted data model, folders/entries/templates/grants/rotation
  src/prefs.ts     interface preferences in localStorage (no secrets)
worker/     Cloudflare Worker — API + static assets + security headers + rate limits
shared/     protocol helpers used by both sides
migrations/ D1 schema
test/       end-to-end protocol test (147 checks) and browser test of the interface (104 checks), against `wrangler dev`
scripts/    server key generation, local test runner, live-site verification
docs/       SECURITY.md (crypto & threat model) · DEPLOY.md (self-hosting) · VERIFY.md
```

## Develop

```bash
npm install
npm test          # fresh local D1 + wrangler dev + 147 protocol checks
npm run test:ui   # the whole interface in a browser (Playwright, uses installed Edge or Chrome)
npm run dev       # http://localhost:8787
```

`npm test` creates `.dev.vars` with a throwaway server key on first run (see `.dev.vars.example`).

## Self-host

See [docs/DEPLOY.md](docs/DEPLOY.md). Short version: create a D1 database, put its id and your domain into `wrangler.jsonc`, `wrangler secret put SERVER_SIGNING_JWK` (and optionally onboard your domain to Cloudflare Email Sending), then `npm run deploy`.

## Security

Design and threat model: [docs/SECURITY.md](docs/SECURITY.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). The bundled fonts, Inter and JetBrains Mono, are under the SIL Open Font License 1.1.
