// Runs the end-to-end protocol test against a throwaway local instance:
// fresh local D1, a one-off server signing key, `wrangler dev`, then test/e2e.ts.
// Used by `npm test` and by CI. Nothing outside ./.wrangler and ./.dev.vars is touched.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, rmSync, writeFileSync, readFileSync } from 'node:fs';

const PORT = process.env.PORT || '8787';
const BASE = `http://localhost:${PORT}`;
const win = process.platform === 'win32';
const npx = win ? 'npx.cmd' : 'npx';
const run = (args, opts = {}) => spawnSync(npx, args, { stdio: 'inherit', shell: win, ...opts });

rmSync('.wrangler/state', { recursive: true, force: true });
if (!existsSync('.dev.vars') || !readFileSync('.dev.vars', 'utf8').includes('SERVER_SIGNING_JWK=')) {
  const key = spawnSync(process.execPath, ['scripts/gen-server-key.mjs'], { encoding: 'utf8' }).stdout.trim();
  writeFileSync('.dev.vars', `SERVER_SIGNING_JWK=${key}\nAPP_ORIGIN=${BASE}\n`);
}
// Sharing by email needs a way to deliver codes; locally they are returned in the response instead of mailed.
if (!readFileSync('.dev.vars', 'utf8').includes('OTP_ECHO=')) writeFileSync('.dev.vars', readFileSync('.dev.vars', 'utf8').trimEnd() + '\nOTP_ECHO=1\n');
// No mail from a test run: wrangler.jsonc turns sending on for the deployed worker, .dev.vars overrides it here.
if (!readFileSync('.dev.vars', 'utf8').includes('MAIL_SEND=')) writeFileSync('.dev.vars', readFileSync('.dev.vars', 'utf8').trimEnd() + '\nMAIL_SEND=0\n');
if (run(['wrangler', 'd1', 'migrations', 'apply', 'jsqrt-pass-vault', '--local']).status !== 0) process.exit(1);
if (run(['vite', 'build']).status !== 0) process.exit(1); // the server serves ./dist: always test the current source

const server = spawn(npx, ['wrangler', 'dev', '--port', PORT], { stdio: 'ignore', shell: win, detached: !win });
const stop = () => {
  if (win) spawnSync('taskkill', ['/PID', String(server.pid), '/T', '/F'], { stdio: 'ignore' });
  else { try { process.kill(-server.pid, 'SIGTERM'); } catch { /* already gone */ } }
};

let up = false;
for (let i = 0; i < 90 && !up; i++) {
  await new Promise((r) => setTimeout(r, 1000));
  up = await fetch(`${BASE}/api/hello`, { headers: { 'X-Nonce': '0'.repeat(32) } }).then((r) => r.ok, () => false);
}
if (!up) { stop(); console.error('wrangler dev did not start'); process.exit(1); }

// `node scripts/e2e-local.mjs ui` runs the browser test instead of the protocol test.
const env = { ...process.env, BASE };
const test = process.argv[2] === 'ui'
  ? spawnSync(process.execPath, ['test/ui.mjs'], { stdio: 'inherit', env })
  : run(['tsx', 'test/e2e.ts'], { env });
stop();
process.exit(test.status ?? 1);
