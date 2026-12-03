// Compares a running Vault site with the build in ./dist.
//
//   git checkout <commit shown on the site>   # see <site>/version.json
//   npm ci && npm run build
//   node scripts/verify-live.mjs https://vault.jsqrt.com
//
// Every file the build produced is downloaded from the site and its SHA-384 is compared with the local one.
// Exit code 0 means the site serves exactly this build. See docs/VERIFY.md for what this does and does not prove.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const site = (process.argv[2] || process.env.SITE || 'https://vault.jsqrt.com').replace(/\/+$/, '');
const attempts = Number(process.env.VERIFY_ATTEMPTS || 1); // a fresh deployment can take a moment to reach every location
const sha384 = (buf) => 'sha384-' + createHash('sha384').update(buf).digest('base64');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let local;
try { local = JSON.parse(readFileSync(new URL('../dist/version.json', import.meta.url), 'utf8')); }
catch { console.error('dist/version.json not found — run `npm run build` first.'); process.exit(2); }

async function get(path) {
  const res = await fetch(site + path, { cache: 'no-store', redirect: 'follow' });
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

async function compare() {
  const live = JSON.parse((await get('/version.json')).toString('utf8'));
  const problems = [];
  if (live.commit !== local.commit) problems.push(`commit: site says ${live.commit}, local build is ${local.commit}`);
  for (const [name, want] of Object.entries(local.files)) {
    try {
      const got = sha384(await get(name === 'index.html' ? '/' : `/${name}`));
      if (got !== want) problems.push(`${name}: served file differs from the build`);
    } catch (e) { problems.push(String(e.message || e)); }
  }
  for (const name of Object.keys(live.files)) if (!(name in local.files)) problems.push(`${name}: listed by the site, not produced by the build`);
  return { live, problems };
}

let result;
for (let i = 1; i <= attempts; i++) {
  result = await compare().catch((e) => ({ live: {}, problems: [String(e.message || e)] }));
  if (!result.problems.length) break;
  if (i < attempts) await sleep(15_000);
}

console.log(`site:   ${site}`);
console.log(`commit: ${result.live.commit ?? 'unknown'} (site) / ${local.commit} (local build)`);
if (result.problems.length) {
  console.error(`\nMISMATCH — the site does not serve this build:`);
  for (const p of result.problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log(`\nOK — all ${Object.keys(local.files).length} files served by the site are byte-identical to this build.`);
