# Contributing

Thanks for looking into Vault.

## Getting started

```bash
npm install
npm test         # fresh local database, local server, 62 protocol checks
npm run dev      # http://localhost:8787
```

Node.js 22 is what CI uses. No Cloudflare account is needed for local work.

## Before you open a pull request

- `npm run typecheck` and `npm test` pass; for anything that touches the interface, `npm run test:ui` too (add a step to `test/ui.mjs` for new behaviour).
- A change to the protocol, to access checks or to anything in `web/src/crypto.ts`, `web/src/api.ts`, `shared/proto.ts` or `worker/index.ts` comes with a check in `test/e2e.ts` that fails without the change.
- A change to what the server can see, or to the threat model, updates `docs/SECURITY.md` in the same pull request.
- Every query in the Worker that takes an id from the request is scoped to the caller's workspace. Look at the existing routes for the pattern.
- No new runtime dependencies in the client without discussion first: everything shipped to the browser is part of the trusted code.
- Never put secrets, key files or real credentials into the repository, tests or issues.

## What gets deployed

Merging to `main` deploys to the hosted instance and CI then verifies the live site against the build (see `docs/VERIFY.md`). Keep the build reproducible: nothing time- or machine-dependent may end up in the bundle.

## Conduct

Be kind and stay on topic; see the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security issues

See [SECURITY.md](SECURITY.md) — please report them privately.
