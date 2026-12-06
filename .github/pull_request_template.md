## What and why

## Checks

- [ ] `npm run typecheck` and `npm test` pass; `npm run test:ui` too if the interface changed
- [ ] A protocol or access change comes with a check in `test/e2e.ts` that fails without it
- [ ] A change to what the server can see updates `docs/SECURITY.md`
- [ ] No secrets, key files or real data in the diff
