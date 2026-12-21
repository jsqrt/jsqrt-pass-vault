# Deploy and operate

This is how to run your own instance. The hosted instance at vault.jsqrt.com is deployed the same way, by CI (section 4).

## 1. Prerequisites

- A Cloudflare account with a zone for your domain.
- A D1 database: `npx wrangler d1 create jsqrt-pass-vault`.
- In `wrangler.jsonc`: put the new `database_id`, your hostname in `routes` and in `vars.APP_ORIGIN`, and your sender in `vars.MAIL_FROM`. If the instance moves to a new hostname, keep the old one in `routes` and list it in `vars.OLD_HOSTS`: requests to it are redirected, and key files made at the old address keep working because they pin the same server key. The values in the repository belong to the hosted instance.
- Optional: email through Cloudflare Email Service, sent by the worker's `EMAIL` binding (no API key). Onboard the domain of `vars.MAIL_FROM` with `npx wrangler email sending enable <domain>` (it adds the SPF and DKIM records), put your sender address into `send_email[0].allowed_sender_addresses`, and keep `vars.MAIL_SEND` at `"1"`. Sending to addresses outside your account needs the Workers Paid plan; on Workers Free only verified destination addresses receive mail. If you do not set mail up, remove `MAIL_SEND`: invites still work (the app shows the link to send by hand), but sharing by email with people outside the workspace is not offered, because the codes can only be mailed; the same goes for secure tunnels. A workspace can send 200 emails a day (UTC) and the whole server 1,000, counted in the `mail_quota` table; set `vars.MAIL_DAILY_TOTAL` to change the server's number. Past the limit an invite or a link is shown to the member to hand over, and codes are not mailed until the next day. Do not put a provider that rewrites links for click tracking in front of these emails: the links carry one-time tokens and, after `#`, secrets that must not reach a server. The hourly cron trigger in `wrangler.jsonc` ends shares and tunnels that are past their time. Files sent through tunnels are stored in D1 (up to 50 MB per tunnel), so watch the database size if tunnels are used heavily.

## 2. Secrets

```bash
npx wrangler login                       # or export CLOUDFLARE_API_TOKEN=…
npm run gen:server-key > srv.json        # stderr prints the FINGERPRINT — publish it where your users can see it
npx wrangler secret put SERVER_SIGNING_JWK < srv.json && rm srv.json
npx wrangler email sending enable example.com   # optional: your MAIL_FROM domain
```

`SERVER_SIGNING_JWK` signs every API response, and every key file pins it. Rotating it invalidates every key file in every workspace — treat it as permanent and keep no copy outside the Worker secret.

There is no setup token: creating a workspace is open to anyone who can reach the site. To run a private instance, put the hostname behind Cloudflare Access or a similar gate.

## 3. Deploy

```bash
npm ci
npm run deploy      # typecheck → build → D1 migrations (remote) → wrangler deploy
```

`wrangler.jsonc` binds the Worker to a custom domain (DNS record and certificate are created automatically), disables `workers.dev` and preview URLs, and declares two rate-limit bindings.

Check:
```bash
curl -sI https://your.host | grep -iE 'content-security|strict-transport|cache-control'
curl -s https://your.host/api/hello -H 'X-Nonce: 00000000000000000000000000000000'
npm run verify:live -- https://your.host
```

For protection of the account's request quota, add a rate limiting rule for the hostname in the Cloudflare dashboard (Security → WAF); it runs before the Worker, which the in-Worker limits cannot do.

## 4. Continuous deployment

Deployment is done by Cloudflare Workers Builds, authorised through Cloudflare's GitHub App. No Cloudflare token is stored in GitHub.

Connect it once, after the Worker exists (section 3):

1. Cloudflare dashboard → Workers & Pages → `jsqrt-pass-vault` → Settings → Builds → **Connect**. Install the Cloudflare GitHub App for this repository only and select it.
2. Production branch: `main`. Turn off builds for other branches.
3. Build command: `npm run typecheck && npm run build`
4. Deploy command: `npm run deploy:ci` (applies pending D1 migrations, then `wrangler deploy`).
5. API token: the token Cloudflare creates for builds does not include D1. Open My Profile → API Tokens, edit that token and add **Account · D1 · Edit**, otherwise the migration step fails.

The build image reads the Node.js version from `.node-version`, and the commit from `WORKERS_CI_COMMIT_SHA`, which `vite.config.ts` embeds into the bundle.

GitHub Actions then only observes. `verify-deploy.yml` runs the tests on every push to `main`, waits until the site reports that commit and compares the served files with its own build; `verify-live.yml` repeats the comparison daily. Cloudflare does not wait for those tests, so make the `CI` check required on `main` (Settings → Branches) and merge through pull requests.

If you fork, change `SITE` in `verify-deploy.yml` and `verify-live.yml` to your hostname. A deployment from a laptop with uncommitted changes is marked `local build` and fails the verification. See [VERIFY.md](VERIFY.md).

## 5. First workspace

1. Open the site and choose **Create a workspace**.
2. Compare the **server signing key fingerprint** on screen with the one from step 2.
3. Enter the workspace name, your name, email and a device label → **Create workspace and keys**.
4. Download both key files. Move the recovery key offline (USB in a safe / encrypted archive kept away from the laptop).

## 6. Day-to-day

- **Invite:** Members & keys → Invite (email, role, folders) or Share on a folder. The person gets a single-use 24 h link and registers with their name.
- **Issue key:** Members & keys → "Needs your attention" → Generate key. The browser downloads `<name>-<id>.vaultkey`. Hand it over in person / USB / E2E messenger, then delete your copy.
- **Second device:** key menu → Generate another device key.
- **Several workspaces:** each workspace has its own key file. The unlock screen lists the workspaces this browser has opened; the menu next to the workspace name in the sidebar switches between them.
- **Block a key:** key menu → Block key. The folders it could open are re-keyed automatically the next time an admin who holds them unlocks Vault; the banner with the countdown lists whatever is still waiting.
- **Lost owner laptop:** unlock with the recovery key on another machine, block the lost key, generate a new owner device key. The folders are re-keyed automatically at your next unlock.
- **Audit:** Members & keys → Audit log (write operations, IPs).

## 7. Local development

`npm test` runs 62 protocol checks (workspaces and their isolation, inheritance, revisions, templates, invites, replay, MITM detection, blocking, rotation, recovery, rate limits) against `wrangler dev` with a fresh local database.
