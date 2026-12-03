# Verifying that the site runs this repository

## How the link is made

1. **One way in.** The hosted instance is built and deployed by Cloudflare Workers Builds, which is connected to this repository through Cloudflare's GitHub App and builds every push to `main`. No deploy credentials are stored in the repository or in GitHub.
2. **The build knows its commit.** `vite.config.ts` embeds the git commit into the bundle and writes `dist/version.json`: the commit, the repository URL and the SHA-384 of every built file. The build time is deliberately left out, so the same commit always produces the same bytes.
3. **The site says what it runs.** The footer shows `build <commit>` linking to that commit, and `/version.json` is served next to the app.
4. **A second, independent build checks the claim.** Cloudflare builds what it deploys; GitHub Actions builds the same commit separately and compares. `verify-deploy.yml` does this after every push to `main` (it waits until the site reports that commit), and `verify-live.yml` does it once a day for whatever commit the site reports, after confirming that commit is on `main`. Any difference fails the workflow and turns a README badge red. The two builds run on different infrastructure, so a match also shows the build is reproducible.

## Do it yourself

```bash
git clone https://github.com/jsqrt/jsqrt-pass-vault && cd jsqrt-pass-vault
git checkout "$(curl -s https://vault.jsqrt.com/version.json | jq -r .commit)"
npm ci
npm run build
npm run verify:live -- https://vault.jsqrt.com
```

`OK — all N files served by the site are byte-identical to this build` means the HTML, JavaScript, CSS and fonts you were sent are exactly what this commit produces. In the browser you can cross-check a single file: the `integrity="sha384-…"` attribute of the script tag in the page source equals the hash listed for that file in `version.json` and in your local `dist/version.json`.

Builds are reproducible across machines because dependencies are pinned by `package-lock.json` and line endings are fixed by `.gitattributes`. Use the Node.js major version from `.node-version`.

## What this proves

- The **client** — the code that generates keys, encrypts, decrypts and checks server signatures — is the published source. This is the part that protects your data, because the server only ever receives ciphertext.

## What it does not prove

- **The Worker code.** Server-side code cannot be inspected from outside. Cloudflare's build log shows it was uploaded from the same commit, but only the operator can see that log; it is not something you can measure. The design assumes the server may be hostile: it stores ciphertext and cannot forge key certificates (see [SECURITY.md](SECURITY.md)).
- **Every response to every visitor.** The comparison checks what the site serves at the moment you run it, to you. A compromised server could serve different files to a chosen visitor. If that matters to you, run the check from your own machine before unlocking, or self-host.
- **The operator's Cloudflare account settings**, such as zone-level rules that sit in front of the Worker.
