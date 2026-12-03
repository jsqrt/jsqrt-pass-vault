# Deploy and operate

## 1. Prerequisites

- Cloudflare account with the `jsqrt.com` zone.
- D1 database `jsqrt-pass-vault` (already created, id in `wrangler.jsonc`).
- API token for `wrangler` (My Profile → API Tokens → Custom token):
  - Account · Workers Scripts · Edit
  - Account · D1 · Edit
  - Zone (jsqrt.com) · Workers Routes · Edit
  - Zone (jsqrt.com) · DNS · Edit
  - User · Memberships · Read
- Resend account with `jsqrt.com` verified as a sending domain (or change `MAIL_FROM` in `wrangler.jsonc`). Without `RESEND_API_KEY` invites still work: the app shows the link to send manually.

## 2. Secrets

```bash
export CLOUDFLARE_API_TOKEN=…            # never commit
npm run gen:server-key > /tmp/srv.json   # stderr prints the FINGERPRINT — write it down
npx wrangler secret put SERVER_SIGNING_JWK < /tmp/srv.json && shred -u /tmp/srv.json
openssl rand -base64 32 | tee /dev/stderr | npx wrangler secret put SETUP_TOKEN
npx wrangler secret put RESEND_API_KEY
```

Rotating `SERVER_SIGNING_JWK` invalidates every key file (they pin the old key) — treat it as permanent.

## 3. Deploy

```bash
npm ci
npm run deploy      # typecheck → build → D1 migrations (remote) → wrangler deploy
```

`wrangler.jsonc` binds the Worker to the custom domain `pass.jsqrt.com` (DNS record and certificate are created automatically), disables `workers.dev` and preview URLs.

Check:
```bash
curl -sI https://pass.jsqrt.com | grep -iE 'content-security|strict-transport|cache-control'
curl -s https://pass.jsqrt.com/api/hello -H 'X-Nonce: 00000000000000000000000000000000'
```

## 4. First run (owner ceremony)

1. Open `https://pass.jsqrt.com/#/setup` on the owner's laptop.
2. Compare the **server signing key fingerprint** on screen with the one from step 2. Tick the box only if they match.
3. Enter `SETUP_TOKEN`, name, email, device name → **Create owner keys**.
4. Download `owner.vaultkey` (this laptop) and `recovery.vaultkey`. Move the recovery key offline (USB in a safe / password-protected archive kept away from the laptop).
5. Setup is closed forever after this. Optionally delete the secret: `npx wrangler secret delete SETUP_TOKEN`.

## 5. Day-to-day

- **Invite:** Members & keys → Invite (email, role, folders) or Share on a folder. The person gets a single-use 24 h link and registers with their name.
- **Issue key:** Members & keys → "Needs your attention" → Generate key. The browser downloads `<name>-<id>.vaultkey`. Hand it over in person / USB / E2E messenger, then delete your copy.
- **Second device:** key menu → Generate another device key.
- **Block a key:** key menu → Block key. The folders it could open are re-keyed automatically the next time an admin who holds them unlocks Vault; the banner with the countdown lists whatever is still waiting.
- **Lost owner laptop:** unlock with `recovery.vaultkey` on another machine, block the lost key, generate a new owner device key. The folders are re-keyed automatically at your next unlock.
- **Audit:** Members & keys → Audit log (write operations, IPs).

## 6. Local development

See README. `npm run test:e2e` runs 46 protocol checks (setup, inheritance, revisions, templates, invites, replay, MITM detection, blocking, rotation, recovery, rate limits) against `wrangler dev` with a fresh local DB.
