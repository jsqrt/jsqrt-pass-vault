// Browser test of the whole interface with Playwright, against a local instance (see scripts/e2e-local.mjs).
// Usage: npm run test:ui      (uses an installed Edge or Chrome; set PW_CHANNEL=chrome|msedge|chromium to choose,
//        or PW_BROWSER=firefox after npx playwright-core install firefox)
import { chromium, firefox } from 'playwright-core';
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const BASE = process.env.BASE || 'http://localhost:8787';
const dir = mkdtempSync(join(tmpdir(), 'vault-ui-'));
let passed = 0;
const failures = [];
let current = null; // the page to screenshot when a step fails (set SHOTS=<dir> to keep screenshots)
const ok = (cond, msg, detail = '') => {
  if (cond) { passed++; console.log('✓', msg); } else { failures.push(msg); console.error('✗', msg, detail); }
};
const step = async (msg, fn) => {
  try { await fn(); passed++; console.log('✓', msg); }
  catch (e) {
    const lines = String(e.message || e).split('\n');
    failures.push(msg); console.error('✗', msg, '—', lines[0], (lines.find((l) => l.includes('waiting for')) || '').trim());
    if (process.env.SHOTS && current) await current.screenshot({ path: join(process.env.SHOTS, `fail-${failures.length}.png`) }).catch(() => {});
  }
};

const FIREFOX = process.env.PW_BROWSER === 'firefox';
async function launch() {
  if (FIREFOX) return firefox.launch({ headless: true });
  // Any other Chromium browser, e.g. PW_EXECUTABLE="%LOCALAPPDATA%\Programs\Opera GX\<version>\opera.exe"
  if (process.env.PW_EXECUTABLE) return chromium.launch({ executablePath: process.env.PW_EXECUTABLE, headless: !process.env.PW_HEADED, args: ['--no-first-run'] });
  const channels = process.env.PW_CHANNEL ? [process.env.PW_CHANNEL] : ['msedge', 'chrome', 'chromium'];
  for (const channel of channels) {
    try { return await chromium.launch({ channel: channel === 'chromium' ? undefined : channel, headless: true }); } catch { /* try the next one */ }
  }
  throw new Error('No browser found: install Edge or Chrome, or run `npx playwright install chromium` and set PW_CHANNEL=chromium');
}

const browser = await launch();
const problems = [];
async function newPage(viewport = { width: 1440, height: 900 }) {
  const ctx = await browser.newContext({ viewport, acceptDownloads: true, permissions: FIREFOX ? [] : ['clipboard-read', 'clipboard-write'] });
  // The native file picker cannot be driven by a test: fall back to <input type=file>, as Firefox and Safari do.
  await ctx.addInitScript(() => { window.showOpenFilePicker = undefined; window.showSaveFilePicker = undefined; });
  // Playwright's Firefox fires `cancel` on a file input the moment it intercepts the dialog, before the test
  // supplies the file (a real Firefox fires it only when the user dismisses the dialog). Ignore it here.
  if (FIREFOX) await ctx.addInitScript(() => { Object.defineProperty(HTMLInputElement.prototype, 'oncancel', { set() {}, get() { return null; } }); });
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') problems.push(`console: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  page.on('dialog', (d) => d.accept());
  return page;
}
const save = async (page, click) => {
  const [d] = await Promise.all([page.waitForEvent('download'), click()]);
  const p = join(dir, d.suggestedFilename());
  await d.saveAs(p);
  return p;
};
const toast = (page, text) => page.locator('.toast', { hasText: text }).waitFor({ timeout: 8000 });
const label = (page, l) => page.getByLabel(l, { exact: true });
const treeRow = (page, name) => page.locator('.tree-row', { has: page.locator('.name', { hasText: new RegExp(`^${name}$`) }) });
const erow = (page, title) => page.locator('.erow', { hasText: title });
const hash = (page, h) => page.evaluate((x) => { location.hash = x; }, h);

/** Fails unless the element is entirely inside the viewport: a click alone does not prove the user can see it. */
async function onScreen(page, locator, what) {
  await locator.waitFor();
  // measure where it ends up, not a frame of its entrance animation
  await locator.evaluate((el) => Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished.catch(() => {}))));
  const b = await locator.boundingBox();
  const vp = page.viewportSize();
  if (!b) throw new Error(`${what}: not rendered`);
  const out = [];
  if (b.x < -0.5) out.push(`${Math.round(-b.x)}px off the left`);
  if (b.y < -0.5) out.push(`${Math.round(-b.y)}px off the top`);
  if (b.x + b.width > vp.width + 0.5) out.push(`${Math.round(b.x + b.width - vp.width)}px off the right`);
  if (b.y + b.height > vp.height + 0.5) out.push(`${Math.round(b.y + b.height - vp.height)}px off the bottom`);
  if (out.length) throw new Error(`${what} is not fully on screen at ${vp.width}×${vp.height}: ${out.join(', ')}`);
}
/** Opens a "…" menu inside `scope` and checks that the whole menu is visible. */
async function openMenu(page, scope, name) {
  await scope.getByRole('button', { name, exact: true }).first().click();
  await onScreen(page, page.locator('.menu'), `the “${name}” menu`);
}

async function createWorkspace(page, ws, name, email) {
  if (await page.locator('.side').isVisible().catch(() => false)) {
    await openMenu(page, page.locator('.side'), 'Switch workspace');
    await page.getByRole('menuitem', { name: 'Create a workspace' }).click();
  } else await page.goto(`${BASE}/#/new`);
  await label(page, 'Workspace name').fill(ws);
  await label(page, 'Your name').fill(name);
  await label(page, 'Email').fill(email);
  await page.getByRole('button', { name: 'Create workspace and keys' }).click();
  await page.getByText('Save your keys').waitFor();
  const owner = await save(page, () => page.locator('.keypick', { hasText: '-owner.vaultkey' }).click());
  const recovery = await save(page, () => page.locator('.keypick', { hasText: '-recovery.vaultkey' }).click());
  await page.getByRole('button', { name: `Open ${ws}` }).click();
  await page.locator('.side').waitFor();
  return { owner, recovery };
}
async function unlockWith(page, file) {
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.getByRole('button', { name: /^Unlock/ }).click()]);
  await chooser.setFiles(file);
  await page.locator('.side, .topbar').first().waitFor();
}
async function newFolder(page, name) {
  await page.getByRole('button', { name: 'New folder' }).click();
  await label(page, 'Name').fill(name);
  await page.getByRole('button', { name: 'Save' }).click();
  await treeRow(page, name).waitFor();
}
/** Left edge of the content column, sampled every frame for `ms`: a stable layout has min === max. */
const trackLeft = (page, ms = 700) => page.evaluate((dur) => new Promise((res) => {
  const xs = []; const t0 = performance.now();
  const tick = () => {
    const el = document.querySelector('main.main'); if (el) xs.push(Math.round(el.getBoundingClientRect().left));
    if (performance.now() - t0 < dur) requestAnimationFrame(tick); else res({ min: Math.min(...xs), max: Math.max(...xs), last: xs[xs.length - 1], n: xs.length });
  };
  tick();
}), ms);

// =====================================================================================================
const page = await newPage();
current = page;

// ---- landing, static pages
await page.goto(BASE);
await step('landing shows the unlock screen with a way to create a workspace', async () => {
  await page.getByRole('link', { name: 'Create a workspace' }).waitFor();
  await page.getByRole('link', { name: 'Disclaimer' }).waitFor();
});
await step('disclaimer page opens and returns', async () => {
  await page.getByRole('link', { name: 'Disclaimer' }).click();
  await page.getByRole('heading', { name: 'No warranty' }).waitFor();
  await page.getByRole('link', { name: 'Back' }).click();
  await page.getByRole('link', { name: 'Create a workspace' }).waitFor();
});

// ---- workspace
let acme;
await step('create a workspace, download both key files, open it', async () => {
  acme = await createWorkspace(page, 'Acme', 'Alice A.', 'alice@example.com');
  await page.locator('.side .name', { hasText: 'Acme' }).first().waitFor();
});
if (!acme) { console.error('Cannot continue without a workspace.'); await browser.close(); process.exit(1); }

// ---- folders
await step('create top-level folders and a subfolder', async () => {
  await newFolder(page, 'Alpha');
  await hash(page, '#/');
  await newFolder(page, 'Beta');
  await treeRow(page, 'Alpha').click();
  await newFolder(page, 'Inner');
});

// ---- entries
await step('create an entry from a template', async () => {
  await treeRow(page, 'Alpha').click();
  await page.getByRole('button', { name: 'New entry', exact: true }).first().click();
  await label(page, 'Entry name').fill('Site login');
  if ((await page.locator('main .btn.sm.primary').innerText()) !== 'Web login') throw new Error('Web login should be the preselected type');
  await page.getByRole('button', { name: 'API key' }).click();
  await label(page, 'Service').waitFor();
  await page.getByRole('button', { name: 'Web login' }).click();
  await label(page, 'URL').fill('https://example.com/login');
  await label(page, 'Username').fill('admin');
  await label(page, 'Password').fill('s3cret-pass');
  await page.getByRole('button', { name: 'Create entry' }).click();
  await page.getByRole('heading', { name: 'Site login' }).waitFor();
});
await step('the sidebar tree lists entries with their type tag', async () => {
  const row = page.locator('.side .tree-row.entry', { hasText: 'Site login' });
  await row.waitFor();
  if ((await row.locator('.ttag').innerText()) !== 'PASS') throw new Error('expected the PASS tag for a web login');
  await treeRow(page, 'Alpha').click();
  await page.getByRole('heading', { name: 'Alpha' }).waitFor();
  await row.click();
  await page.getByRole('heading', { name: 'Site login' }).waitFor();
});
await step('secret is hidden until revealed, and can be copied', async () => {
  const row = page.locator('.frow', { hasText: 'Password' });
  ok(!(await row.innerText()).includes('s3cret-pass'), 'password is not in the page text before reveal');
  await row.hover();
  await row.getByRole('button', { name: 'Reveal' }).click();
  await row.getByText('s3cret-pass').waitFor();
  await row.getByRole('button', { name: 'Copy Password' }).click();
  await toast(page, 'Password copied');
  if (!FIREFOX) ok((await page.evaluate(() => navigator.clipboard.readText())) === 's3cret-pass', 'clipboard holds the copied password');
});
await step('a click on the hidden value is what reveals it; Hide puts it back', async () => {
  const row = page.locator('.frow', { hasText: 'Password' });
  if (await row.getByRole('button', { name: 'Reveal' }).count()) throw new Error('the value should still be revealed from the step before');
  await row.getByRole('button', { name: 'Hide Password' }).click();
  await row.locator('button.val.blur').waitFor();
  ok(!(await row.innerText()).includes('s3cret-pass'), 'the password leaves the page text when hidden again');
  ok((await row.locator('.act').getByRole('button').count()) === 1, 'no separate reveal button is left next to the hidden value');
});
await step('password generator: length and character kinds, then the password goes into the field', async () => {
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await page.getByRole('button', { name: 'Generate password' }).click();
  const dlg = page.getByRole('dialog', { name: 'Password generator' });
  await onScreen(page, dlg, 'the generator');
  const out = dlg.locator('[data-generated]');
  const first = await out.innerText();
  if (first.length !== 20) throw new Error(`default length is ${first.length}, expected 20`);
  if (/[0Oo1IiLl]/.test(first)) throw new Error(`look-alike characters by default: ${first}`);
  await dlg.getByRole('button', { name: 'New password' }).click();
  if ((await out.innerText()) === first) throw new Error('New password gave the same password');
  await dlg.getByLabel('Length', { exact: true }).fill('32');
  await dlg.getByLabel('Length', { exact: true }).blur();
  await page.waitForFunction(() => document.querySelector('[data-generated]').textContent.length === 32);
  await dlg.getByRole('button', { name: 'Symbols' }).click();
  await dlg.getByRole('button', { name: 'Capital letters' }).click();
  const plain = await out.innerText();
  if (!/^[a-z0-9]{32}$/.test(plain) || !/[a-z]/.test(plain) || !/[0-9]/.test(plain)) throw new Error(`expected 32 small letters and digits, got ${plain}`);
  await dlg.getByRole('button', { name: 'Small letters' }).click();
  await dlg.getByRole('button', { name: 'Digits' }).click();
  ok(/^[0-9]{32}$/.test(await out.innerText()) || /^[a-z]{32}$/.test(await out.innerText()) === false, 'the last kind of character cannot be switched off');
  if (!(await out.innerText()).length) throw new Error('the generator produced nothing');
  await dlg.getByRole('button', { name: 'Small letters' }).click();
  await dlg.getByRole('button', { name: 'Capital letters' }).click();
  await dlg.getByRole('button', { name: 'Symbols' }).click();
  await dlg.getByLabel('Length', { exact: true }).fill('20');
  await dlg.getByLabel('Length', { exact: true }).blur();
  await page.waitForFunction(() => document.querySelector('[data-generated]').textContent.length === 20);
  const chosen = await out.innerText();
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'generator.png') });
  await dlg.getByRole('button', { name: 'Use password' }).click();
  await dlg.waitFor({ state: 'detached' });
  if ((await label(page, 'Password').inputValue()) !== chosen) throw new Error('the generated password did not reach the field');
  await page.getByRole('button', { name: 'Cancel' }).click();
  await page.getByRole('heading', { name: 'Site login' }).waitFor();
  await page.getByRole('button', { name: 'Password generator' }).click();
  await page.getByRole('dialog', { name: 'Password generator' }).getByRole('button', { name: 'Done' }).click();
});
/** Drops the console errors a step caused on purpose (a refused request), so the final check still means "none unexpected". */
const expectedErrors = async (p, mark) => { await p.waitForTimeout(300); problems.length = mark; };
let shareLink = '';
let guest;
await step('share an entry by email: a time limit is chosen, the entry is marked', async () => {
  await openMenu(page, page.locator('main'), 'More actions');
  await page.getByRole('menuitem', { name: 'Share by email…' }).click();
  const dlg = page.getByRole('dialog', { name: /Share “Site login” by email/ });
  await onScreen(page, dlg, 'the share dialog');
  ok((await dlg.getByRole('group', { name: 'Access for' }).getByRole('button').allInnerTexts()).join('|') === '1 hour|1 day|7 days|30 days', 'access always has an end: 1 hour, 1 day, 7 days or 30 days');
  ok(await dlg.getByRole('button', { name: 'Share', exact: true }).isDisabled(), 'Share waits for an email address');
  await dlg.getByLabel('Recipient email').fill('client@example.org');
  await dlg.getByRole('button', { name: '1 day' }).click();
  await dlg.getByRole('button', { name: 'Share', exact: true }).click();
  shareLink = (await dlg.locator('[data-share-link]').innerText()).trim();
  if (!/#\/s\/[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$/.test(shareLink)) throw new Error(`unexpected link: ${shareLink}`);
  await dlg.locator('[data-share="client@example.org"]', { hasText: 'nothing opened yet' }).waitFor();
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'share-dialog.png') });
  await dlg.getByRole('button', { name: 'Close' }).click();
  await page.locator('main').getByRole('button', { name: 'Shared by email' }).waitFor();
});
await step('the guest opens the link with a code, sees the entry, and the password only on a click', async () => {
  guest = await newPage({ width: 390, height: 844 });
  current = guest;
  await guest.goto(shareLink);
  await guest.getByRole('heading', { name: /shared a password with you/ }).waitFor();
  await guest.getByRole('button', { name: 'Send a code to c•••@example.org' }).click();
  const mark = problems.length; // the wrong code is refused with a 400, which the browser logs
  await guest.getByLabel('Code').fill('000000');
  await guest.getByRole('button', { name: 'Open' }).click();
  await guest.getByRole('alert').filter({ hasText: 'Wrong code' }).waitFor();
  await expectedErrors(guest, mark);
  await guest.getByLabel('Code').fill(await guest.locator('[data-echo]').getAttribute('data-echo'));
  await guest.getByRole('button', { name: 'Open' }).click();
  const card = guest.locator('[data-entry="Site login"]');
  await card.waitFor();
  ok(!(await guest.locator('body').innerText()).includes('s3cret-pass'), 'the password is not on the guest page before it is asked for');
  await card.getByRole('button', { name: 'Reveal Password' }).click();
  await card.getByText('s3cret-pass').waitFor();
  const over = await guest.evaluate(() => document.scrollingElement.scrollWidth - window.innerWidth);
  if (over > 1) throw new Error(`the guest page overflows a phone screen by ${over}px`);
  if (process.env.SHOTS) await guest.screenshot({ path: join(process.env.SHOTS, 'guest-open.png'), fullPage: true });
  current = page;
});
await step('the sharer sees the view counted, revokes, and the link stops working', async () => {
  await page.locator('main').getByRole('button', { name: 'Shared by email' }).click();
  const dlg = page.getByRole('dialog', { name: /Share “Site login” by email/ });
  await dlg.locator('[data-share="client@example.org"]', { hasText: 'secrets opened 1 time' }).waitFor();
  await dlg.getByRole('button', { name: 'Revoke' }).click();
  await toast(page, 'Access ended');
  await dlg.getByText('Nobody.').waitFor();
  await dlg.getByRole('button', { name: 'Close' }).click();
  const mark = problems.length; // a dead link answers 404
  await guest.reload();
  await guest.getByRole('heading', { name: 'This link no longer works' }).waitFor();
  await expectedErrors(guest, mark);
  await guest.context().close();
  const note = page.locator('.banner.warn', { hasText: 'client@example.org opened a secret here' });
  await note.waitFor();
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'seen-banner.png') });
  if (await page.locator('main').getByRole('button', { name: 'Shared by email' }).count()) throw new Error('the entry is still marked as shared');
  await note.getByRole('button', { name: 'Done, dismiss' }).click();
  await note.waitFor({ state: 'detached' });
});
// ---- secure tunnel: a client sends text and a file in, the tunnel's address reads them with a code
let tunnelLink = '';
const beforeTunnels = await page.evaluate(() => location.hash);
await step('open a secure tunnel: reader address, time limit, a link to hand out', async () => {
  await page.getByRole('link', { name: 'Secure tunnels' }).click();
  await page.getByRole('heading', { name: 'Secure tunnels' }).waitFor();
  await page.getByRole('button', { name: 'New tunnel' }).click();
  const dlg = page.getByRole('dialog', { name: 'New secure tunnel' });
  await onScreen(page, dlg, 'the new tunnel dialog');
  ok((await dlg.getByRole('group', { name: 'Open for' }).getByRole('button').allInnerTexts()).join('|') === '1 hour|1 day|7 days|30 days', 'a tunnel always has an end: 1 hour, 1 day, 7 days or 30 days');
  ok(await dlg.getByRole('button', { name: 'Open tunnel' }).isDisabled(), 'Open tunnel waits for the reader address');
  await dlg.getByLabel('Reader email').fill('team@example.org');
  await dlg.getByLabel('What you are asking for').fill('Hosting access');
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'tunnel-new.png') });
  await dlg.getByRole('button', { name: 'Open tunnel' }).click();
  const made = page.getByRole('dialog', { name: 'Tunnel is open' });
  tunnelLink = (await made.locator('[data-tunnel-link]').innerText()).trim();
  if (!/#\/t\/[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$/.test(tunnelLink)) throw new Error(`unexpected link: ${tunnelLink}`);
  await made.getByRole('button', { name: 'Done' }).click();
  await page.locator('[data-tunnel="team@example.org"]', { hasText: 'nothing sent yet' }).waitFor();
});
let client;
await step('the client sees who will read, an example typing itself, and sends text with a file', async () => {
  client = await newPage({ width: 390, height: 844 });
  current = client;
  await client.goto(tunnelLink);
  await client.getByRole('heading', { name: 'Secure sharing with team@example.org' }).waitFor();
  ok((await client.locator('.tun h1 mark').innerText()) === 'team@example.org', 'the reader address is highlighted in the title');
  ok(await client.getByRole('button', { name: 'Encrypt and send' }).isDisabled(), 'nothing can be sent while the form is empty');
  const ghost = client.locator('.tun-ghost');
  await client.waitForTimeout(700);
  const a = await ghost.innerText();
  await client.waitForFunction(() => /Password: \S{6}/.test(document.querySelector('.tun-ghost')?.textContent || ''), null, { timeout: 15000 });
  const b = await ghost.innerText();
  await client.waitForFunction((was) => { const t = document.querySelector('.tun-ghost')?.textContent || ''; return /Password: \S{6}/.test(t) && t !== was && t.length === was.length; }, b, { timeout: 8000 }).catch(() => {});
  const c = await ghost.innerText();
  ok(a.length > 0 && b.length > a.length, 'the example types itself into the empty field');
  ok(/Password: \S+/.test(c) && c !== b, 'and its password keeps changing', `${b} → ${c}`);
  if (process.env.SHOTS) await client.screenshot({ path: join(process.env.SHOTS, 'tunnel-client-empty.png'), fullPage: true });
  const field = client.getByLabel('Passwords, access details or any text');
  await field.fill('Login: admin\nPassword: tunnel-s3cret');
  if (await ghost.count()) throw new Error('the example stays over what the client typed');
  await client.getByLabel('Files to attach').setInputFiles({ name: 'access.txt', mimeType: 'text/plain', buffer: Buffer.from('ftp-key-contents') });
  await client.locator('[data-file="access.txt"]').waitFor();
  let over = await client.evaluate(() => document.scrollingElement.scrollWidth - window.innerWidth);
  if (over > 1) throw new Error(`the tunnel page overflows a phone screen by ${over}px`);
  if (process.env.SHOTS) await client.screenshot({ path: join(process.env.SHOTS, 'tunnel-client-filled.png'), fullPage: true });
  const [how] = await Promise.all([client.context().waitForEvent('page'), client.getByRole('link', { name: 'How it works and why it is safe' }).click()]);
  await how.getByRole('heading', { name: 'How a secure tunnel works' }).waitFor();
  over = await how.evaluate(() => document.scrollingElement.scrollWidth - window.innerWidth);
  if (over > 1) throw new Error(`the how-it-works page overflows a phone screen by ${over}px`);
  if (process.env.SHOTS) await how.screenshot({ path: join(process.env.SHOTS, 'tunnel-how.png'), fullPage: true });
  await how.close();
  ok((await field.inputValue()).includes('tunnel-s3cret'), 'reading how it works does not lose what was typed');
  await client.getByRole('button', { name: 'Encrypt and send' }).click();
  await client.getByRole('heading', { name: 'Sent securely' }).waitFor();
  ok(!(await client.locator('body').innerText()).includes('tunnel-s3cret'), 'after sending, nothing of it stays on the page');
  if (process.env.SHOTS) await client.screenshot({ path: join(process.env.SHOTS, 'tunnel-client-sent.png') });
  current = page;
});
await step('the tunnel address reads with a code: text on a click, the file downloads intact', async () => {
  current = client;
  await client.goto(`${tunnelLink}/open`);
  await client.getByRole('heading', { name: 'Read what was sent to team@example.org' }).waitFor();
  await client.getByRole('button', { name: 'Send a code to this address' }).click();
  const mark = problems.length; // the wrong code is refused with a 400, which the browser logs
  await client.getByLabel('Code').fill('000000');
  await client.getByRole('button', { name: 'Open' }).click();
  await client.getByRole('alert').filter({ hasText: 'Wrong code' }).waitFor();
  await expectedErrors(client, mark);
  await client.getByLabel('Code').fill(await client.locator('[data-echo]').getAttribute('data-echo'));
  await client.getByRole('button', { name: 'Open' }).click();
  const drop = client.locator('[data-drop]');
  await drop.waitFor();
  ok(!(await client.locator('body').innerText()).includes('tunnel-s3cret'), 'the text is not on the page before it is asked for');
  await drop.getByRole('button', { name: 'Reveal the text' }).click();
  await drop.getByText('Password: tunnel-s3cret').waitFor();
  const saved = await save(client, () => drop.locator('[data-file="access.txt"]').getByRole('button', { name: 'Download' }).click());
  ok(saved.endsWith('access.txt') && readFileSync(saved, 'utf8') === 'ftp-key-contents', 'the downloaded file is what the client attached');
  const over = await client.evaluate(() => document.scrollingElement.scrollWidth - window.innerWidth);
  if (over > 1) throw new Error(`the reading page overflows a phone screen by ${over}px`);
  if (process.env.SHOTS) await client.screenshot({ path: join(process.env.SHOTS, 'tunnel-read.png'), fullPage: true });
  current = page;
});
await step('the member reads the tunnel inside Vault and saves the delivery as an entry, fields filled from the text', async () => {
  await hash(page, '#/'); // leaving and coming back is what reads the list again
  await hash(page, '#/tunnels');
  await page.locator('[data-tunnel="team@example.org"]').getByRole('button', { name: 'Read and save' }).click();
  await page.getByRole('button', { name: 'Send a code to this address' }).click();
  await page.getByLabel('Code').fill(await page.locator('[data-echo]').getAttribute('data-echo'));
  await page.getByRole('button', { name: 'Open', exact: true }).click();
  const drop = page.locator('[data-drop]');
  await drop.waitFor();
  ok(!(await page.locator('main').innerText()).includes('tunnel-s3cret'), 'the text stays hidden in Vault too until it is asked for');
  await drop.getByRole('button', { name: 'Save to vault' }).click();
  const dlg = page.getByRole('dialog', { name: 'Save to vault' });
  await onScreen(page, dlg, 'the save dialog');
  ok((await dlg.getByLabel('Template', { exact: true }).locator('option:checked').innerText()) === 'Web login', 'a login and a password suggest the Web login template');
  ok((await dlg.getByLabel('Username', { exact: true }).inputValue()) === 'admin' && (await dlg.getByLabel('Password', { exact: true }).inputValue()) === 'tunnel-s3cret', 'Username and Password are filled from the client’s text');
  ok((await dlg.getByLabel('Title', { exact: true }).inputValue()) === 'Hosting access', 'the title is what was asked for');
  await dlg.getByLabel('URL from the text').selectOption({ label: 'Login: admin' });
  ok((await dlg.getByLabel('URL', { exact: true }).inputValue()) === 'admin', '“From the text” puts another line into a field');
  await dlg.getByLabel('URL', { exact: true }).fill('https://example.org/admin');
  await dlg.getByLabel('Folder', { exact: true }).selectOption({ label: 'Beta' });
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'tunnel-import.png') });
  await dlg.getByRole('button', { name: 'Save entry' }).click();
  // the toast is centred from its first frame: it used to start half its width to the right and jump back
  const t = page.locator('.toast', { hasText: 'Saved to the vault' });
  await t.waitFor();
  const xs = [];
  for (let i = 0; i < 6; i++) { const b = await t.boundingBox(); if (b) xs.push(Math.round(b.x + b.width / 2)); await page.waitForTimeout(60); }
  ok(xs.length === 6 && Math.max(...xs) - Math.min(...xs) <= 1, 'a toast appears where it stays: it does not move sideways', xs.join(','));
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'tunnel-reader.png') });
  await drop.getByRole('link', { name: 'Saved · open entry' }).click();
  await page.locator('main h1.title', { hasText: 'Hosting access' }).waitFor();
  await page.locator('main').getByText('https://example.org/admin').waitFor();
  await page.locator('main').getByRole('button', { name: 'Reveal Password' }).click();
  await page.locator('main').getByText('tunnel-s3cret').waitFor();
  await treeRow(page, 'Beta').waitFor();
});
await step('the member sees a delivery and a reading counted, closes the tunnel, and the link is dead', async () => {
  await hash(page, '#/'); // leaving and coming back is what reads the list again
  await hash(page, '#/tunnels');
  const row = page.locator('[data-tunnel="team@example.org"]');
  await row.filter({ hasText: '1 delivery waiting' }).filter({ hasText: 'read 2 times' }).waitFor();
  if (process.env.SHOTS) await page.screenshot({ path: join(process.env.SHOTS, 'tunnel-list.png') });
  await row.getByRole('button', { name: 'Close' }).click();
  await toast(page, 'Tunnel closed');
  await row.filter({ hasText: '1 delivery received, now deleted' }).waitFor();
  const mark = problems.length; // a dead link answers 404
  await client.goto(tunnelLink);
  await client.getByRole('heading', { name: 'This tunnel is closed' }).waitFor();
  await expectedErrors(client, mark);
  await client.context().close();
  await row.getByRole('button', { name: 'Dismiss' }).click();
  await page.getByText('No tunnels yet').waitFor();
  await hash(page, beforeTunnels);
  await page.locator('main h1.title', { hasText: 'Site login' }).waitFor();
});

await step('edit the entry and see it in history', async () => {
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await label(page, 'Username').fill('root');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await toast(page, 'Saved');
  await page.getByRole('button', { name: 'Edit history' }).click();
  await page.locator('.hist-item').first().waitFor();
  await page.locator('.hist-item').first().click();
  await page.locator('.kv', { hasText: 'root' }).waitFor();
  await page.getByRole('button', { name: 'Close history' }).click();
});
await step('report as not working, then mark up to date', async () => {
  await openMenu(page, page.locator('main'), 'More actions');
  await page.getByRole('menuitem', { name: 'Report as not working' }).click();
  await page.locator('.chip.broken', { hasText: 'Not working' }).waitFor();
  await openMenu(page, page.locator('main'), 'More actions');
  await page.getByRole('menuitem', { name: 'Mark as up to date' }).click();
  await page.locator('.chip.ok', { hasText: 'Up to date' }).waitFor();
});

// ---- drag and drop
await step('drag an entry onto a folder in the sidebar', async () => {
  await treeRow(page, 'Alpha').click();
  await erow(page, 'Site login').waitFor();
  await erow(page, 'Site login').dragTo(treeRow(page, 'Beta'));
  await toast(page, 'Moved to');
  await treeRow(page, 'Beta').click();
  await erow(page, 'Site login').waitFor();
});
await step('drag an entry onto a subfolder row in the folder list', async () => {
  await treeRow(page, 'Beta').click();
  await erow(page, 'Site login').dragTo(treeRow(page, 'Alpha'));
  await toast(page, 'Moved to');
  await treeRow(page, 'Alpha').click();
  await erow(page, 'Site login').dragTo(page.locator('main .erow', { hasText: 'Inner' }));
  await toast(page, 'Moved to “Inner”');
  await page.locator('main .erow', { hasText: 'Inner' }).click();
  await erow(page, 'Site login').waitFor();
});
await step('drag an entry from the sidebar tree onto another folder', async () => {
  await page.locator('.side .tree-row.entry', { hasText: 'Site login' }).dragTo(treeRow(page, 'Beta'));
  await toast(page, 'Moved to “Beta”');
  await treeRow(page, 'Beta').click();
  await page.locator('.side .tree-row.entry', { hasText: 'Site login' }).dragTo(treeRow(page, 'Inner'));
  await toast(page, 'Moved to “Inner”');
  await treeRow(page, 'Inner').click();
  await erow(page, 'Site login').waitFor();
});
await step('moved entry keeps its history and stays editable', async () => {
  await erow(page, 'Site login').click();
  await page.getByRole('button', { name: 'Edit history' }).click();
  await page.locator('.hist-item').first().waitFor();
  await page.getByRole('button', { name: 'Close history' }).click();
});
await step('drag a folder into another folder', async () => {
  await treeRow(page, 'Beta').dragTo(treeRow(page, 'Alpha'));
  await toast(page, 'Moved “Beta”');
});

// ---- search
await step('search finds folders and entries', async () => {
  await label(page, 'Search').fill('site');
  await page.locator('.tree .tree-row', { hasText: 'Site login' }).click();
  await page.getByRole('heading', { name: 'Site login' }).waitFor();
});

// ---- templates
await step('template builder saves a new version', async () => {
  await page.getByRole('link', { name: 'Templates' }).click();
  await page.getByRole('heading', { name: 'Templates' }).waitFor();
  await page.getByRole('button', { name: 'API key' }).click();
  await page.getByRole('button', { name: '+ Add field' }).click();
  await page.getByLabel('Field label').last().fill('Owner');
  await page.getByRole('button', { name: 'Save as v2' }).click();
  await toast(page, 'Template saved');
});

await step('a template change applies to existing entries at once, and a removed field keeps its value', async () => {
  const tplRow = async (lbl) => {
    await page.waitForFunction((l) => [...document.querySelectorAll('.trow input[aria-label="Field label"]')].some((e) => e.value === l), lbl);
    const i = await page.locator('.trow input[aria-label="Field label"]').evaluateAll((els, l) => els.findIndex((e) => e.value === l), lbl);
    if (i < 0) throw new Error(`no template field “${lbl}”`);
    return page.locator('.trow', { has: page.locator('input[aria-label="Field label"]') }).nth(i);
  };
  const openTpl = async () => { await hash(page, '#/templates'); await page.getByRole('heading', { name: 'Templates' }).waitFor(); await page.locator('main').getByRole('button', { name: 'Web login', exact: true }).click(); };
  const saveTpl = async () => { await page.getByRole('button', { name: /^Save as v\d+$/ }).click(); await toast(page, 'Template saved'); };
  const openEntry = async () => { await label(page, 'Search').fill('site login'); await page.locator('.tree .tree-row', { hasText: 'Site login' }).first().click(); await page.getByRole('heading', { name: 'Site login' }).waitFor(); };
  const frow = (lbl) => page.locator('.frow', { has: page.locator('.lab', { hasText: new RegExp(`^${lbl}$`) }) });

  await openEntry();
  ok((await frow('Username').locator('.val').innerText()) === 'root', 'before the change the Username is shown openly');

  // text → secret: hidden in the entry without saving the entry again
  await openTpl();
  await (await tplRow('Username')).getByLabel('Field type').selectOption('secret');
  await page.locator('[data-impact]', { hasText: '“Username” becomes a secret' }).waitFor();
  await saveTpl();
  await openEntry();
  await page.getByRole('button', { name: 'Reveal Username' }).waitFor();
  ok(!(await frow('Username').innerText()).includes('root'), 'after the type became secret the value is hidden in an entry nobody re-saved');

  // a field is removed: the value stays in the entry, marked, and the editor keeps it on save
  await openTpl();
  await (await tplRow('Username')).getByRole('button', { name: 'Remove Username' }).click();
  await page.locator('[data-impact]', { hasText: 'Removing “Username”' }).waitFor();
  await saveTpl();
  await openEntry();
  await page.locator('.frow-sep', { hasText: 'No longer in the template' }).waitFor();
  await page.getByRole('button', { name: 'Reveal Username' }).click();
  ok((await frow('Username').locator('.val').innerText()) === 'root', 'the value of a removed field is still in the entry');
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await page.locator('[data-gone-field="Username"]').waitFor();
  await label(page, 'URL').fill('https://example.com/signin');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await toast(page, 'Saved');
  await page.locator('.frow-sep').waitFor();
  ok(await frow('Username').count() === 1, 'editing another field of the entry does not drop the removed field’s value');

  // the field is put back: the value is in its place again
  await openTpl();
  await page.getByLabel('Put back a removed field').selectOption(await page.getByLabel('Put back a removed field').locator('option', { hasText: /^Username/ }).getAttribute('value'));
  await (await tplRow('Username')).getByLabel('Field type').selectOption('text');
  await saveTpl();
  await openEntry();
  ok((await page.locator('.frow-sep').count()) === 0 && (await frow('Username').locator('.val').innerText()) === 'root', 'putting the field back shows the value in place again');
  await label(page, 'Search').fill('');
  await hash(page, '#/templates'); // the next step starts from here
  await page.getByRole('heading', { name: 'Templates' }).waitFor();
});

// ---- members: invite → register → key → second person unlocks
let inviteLink = '', bobKey = '';
await step('owner creates an invite and gets a link', async () => {
  await page.getByRole('button', { name: 'Back to vault' }).click();
  await newFolder(page, 'Private'); // not shared: the member must not see even its name
  await page.getByRole('link', { name: 'Members & keys' }).click();
  await page.getByRole('button', { name: 'Invite' }).click();
  await label(page, 'Email').fill('bob@example.com');
  await label(page, 'Add folder').selectOption({ label: 'Alpha' });
  await page.getByRole('button', { name: 'Send invite' }).click();
  inviteLink = await label(page, 'Invite link').inputValue();
  if (!inviteLink.includes('/#/invite/')) throw new Error('no invite link');
  await page.getByRole('button', { name: 'Close' }).click();
});
const bob = await newPage();
await step('invited person registers through the link', async () => {
  await bob.goto(inviteLink);
  await bob.getByRole('heading', { name: 'Join Acme' }).waitFor();
  await label(bob, 'Your full name').fill('Bob B.');
  ok(await bob.getByRole('button', { name: 'Register' }).isDisabled(), 'Register waits for a device name');
  await label(bob, 'Device name').fill('Bob laptop');
  await bob.getByRole('button', { name: 'Register' }).click();
  await bob.getByText("You're registered").waitFor();
});
await step('owner generates a key file for the new member', async () => {
  await page.reload();
  await unlockWith(page, acme.owner);
  await hash(page, '#/members');
  await page.getByText('registered on “Bob laptop”').waitFor();
  await page.getByRole('button', { name: 'Generate key' }).click();
  ok((await page.getByLabel('Device name').count()) === 0, 'the owner does not name the member\'s device');
  await page.locator('.modal').getByText('Bob laptop').waitFor();
  bobKey = await save(page, () => page.getByRole('button', { name: 'Generate and download' }).click());
  await page.getByRole('button', { name: 'Done' }).click();
  await page.locator('.list-row', { hasText: 'Bob B.' }).waitFor();
});
await step('audit log lists the actions', async () => {
  await page.getByRole('tab', { name: 'Audit log' }).click();
  await page.locator('.list-row', { hasText: 'key.create' }).first().waitFor();
});
await step('member unlocks with the key file: sees shared folders, no admin pages', async () => {
  await bob.goto(BASE);
  await unlockWith(bob, bobKey);
  await treeRow(bob, 'Alpha').waitFor();
  ok((await bob.locator('.side').getByText('Private').count()) === 0, 'a folder the member has no access to is not shown, name included');
  ok((await bob.getByRole('link', { name: 'Members & keys' }).count()) === 0, 'editor has no Members link');
  ok((await bob.getByRole('button', { name: 'New folder' }).count()) === 0, 'editor has no New folder button');
  await treeRow(bob, 'Alpha').click();
  await bob.getByRole('heading', { name: 'Alpha' }).waitFor();
});

// ---- preferences, lock, workspace switcher
await step('lock and unlock returns to the last place', async () => {
  await hash(page, '#/');
  await treeRow(page, 'Alpha').click();
  await page.getByRole('heading', { name: 'Alpha' }).waitFor();
  const before = await page.evaluate(() => location.hash);
  await page.getByRole('button', { name: 'Lock now' }).click();
  await page.locator('.keypick[aria-pressed]', { hasText: 'Acme' }).waitFor();
  await page.waitForTimeout(1200);
  ok(!(await page.locator('.side').isVisible()), 'a locked tab stays locked until the user unlocks it');
  await page.getByRole('button', { name: 'Unlock Acme' }).waitFor();
  await unlockWith(page, acme.owner);
  await page.getByRole('heading', { name: 'Alpha' }).waitFor();
  ok((await page.evaluate(() => location.hash)) === before, 'hash restored after unlock');
});
await step('sidebar state survives a reload', async () => {
  await page.getByRole('button', { name: 'Hide folders' }).click();
  await page.reload();
  await unlockWith(page, acme.owner);
  await page.getByRole('button', { name: 'Show folders' }).waitFor();
  await page.getByRole('button', { name: 'Show folders' }).click();
  await page.locator('.side').waitFor();
});
await step('sidebar: rows keep their height in a short window; closing a folder closes its subfolders', async () => {
  const vp = page.viewportSize();
  const chev = (state) => page.locator(`.side .tree-row .chev[aria-expanded="${state}"]`).filter({ visible: true });
  for (let i = 0; i < 40 && await chev(false).count(); i++) await chev(false).first().click();
  await page.setViewportSize({ width: vp.width, height: 380 });
  const m = await page.evaluate(() => { const t = document.querySelector('.side .tree'); return { hs: [...t.querySelectorAll('.tree-row')].map((r) => Math.round(r.getBoundingClientRect().height)), scroll: t.scrollHeight > t.clientHeight }; });
  await page.setViewportSize(vp);
  if (!m.scroll) throw new Error('the tree did not overflow, the check proves nothing');
  ok(m.hs.every((h) => h === 34), 'every row of an overflowing tree is 34px high and the tree scrolls');
  const all = await chev(true).count();
  const top = page.locator('.side .tree-row .chev').filter({ visible: true }).first();
  await top.click(); await top.click();
  const after = await chev(true).count();
  ok(after === 1 || all === 1, `reopening a closed folder shows its subfolders closed (${all} open before, ${after} after)`);
});
let other;
/** Picks a workspace in the switcher. This browser keeps no file locations, so the file dialog must open in that same click. */
async function switchVia(page, item, file) {
  await openMenu(page, page.locator('.side'), 'Switch workspace');
  const [chooser] = await Promise.all([page.waitForEvent('filechooser', { timeout: 5000 }), page.getByRole('menuitem', { name: item }).click()]);
  await chooser.setFiles(file);
}
await step('second workspace; the switcher asks for the file in the same click and opens the workspace', async () => {
  other = await createWorkspace(page, 'Other Co', 'Alice A.', 'alice@example.com');
  ok((await page.locator('.tree .tree-row').count()) === 0, 'the new workspace starts with no folders');
  await switchVia(page, /^Acme/, acme.owner);
  await treeRow(page, 'Alpha').waitFor();
  ok((await page.getByRole('button', { name: /^Unlock/ }).count()) === 0, 'no unlock screen and no second click on the way');
});
await step('"Open another key file" opens that workspace straight away', async () => {
  await switchVia(page, 'Open another key file', other.owner);
  await page.locator('.side .name', { hasText: 'Other Co' }).first().waitFor();
  await switchVia(page, /^Acme/, acme.owner);
  await treeRow(page, 'Alpha').waitFor();
});
await step('after a switch the unlock screen lists both workspaces', async () => {
  await page.getByRole('button', { name: 'Lock now' }).click();
  await page.getByRole('button', { name: 'Unlock Acme' }).waitFor();
  if ((await page.locator('.keypick[aria-pressed]').count()) !== 2) throw new Error('expected two remembered workspaces');
  await unlockWith(page, acme.owner);
  await treeRow(page, 'Alpha').waitFor();
});
await step('a key file made at the old address opens here; one pinned to another server is refused', async () => {
  const kf = JSON.parse(readFileSync(acme.owner, 'utf8'));
  const moved = join(dir, 'moved.vaultkey'), foreign = join(dir, 'foreign.vaultkey');
  writeFileSync(moved, JSON.stringify({ ...kf, origin: 'https://pass.example' }));
  writeFileSync(foreign, JSON.stringify({ ...kf, origin: 'https://pass.example', serverKey: kf.trustRoot.publicJwk }));
  await page.getByRole('button', { name: 'Lock now' }).click();
  const [c1] = await Promise.all([page.waitForEvent('filechooser'), page.getByRole('button', { name: /^Unlock/ }).click()]);
  await c1.setFiles(foreign);
  await page.getByText('This key belongs to https://pass.example.').waitFor();
  ok(!(await page.locator('.side').isVisible()), 'a key file pinned to another server does not unlock');
  const [c2] = await Promise.all([page.waitForEvent('filechooser'), page.locator('.keypick:not([aria-pressed])').click()]);
  await c2.setFiles(moved);
  await page.getByRole('button', { name: /^Unlock/ }).click();
  await treeRow(page, 'Alpha').waitFor();
});

// ---- remembered key file: unlock without choosing a file (Chromium only: needs the File System Access API)
if (!FIREFOX) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  // The native save/open dialogs cannot be driven by a test. Handles from the origin-private file system are
  // real FileSystemFileHandle objects (storable, readable without a prompt), so they stand in for a saved file.
  // The open dialog is counted (sessionStorage survives reloads) and must not be needed once a file is remembered.
  await ctx.addInitScript(() => {
    window.showSaveFilePicker = async (o) => (await navigator.storage.getDirectory()).getFileHandle(o.suggestedName, { create: true });
    window.showOpenFilePicker = async () => { sessionStorage.setItem('pickerCalls', String(+(sessionStorage.getItem('pickerCalls') || 0) + 1)); throw new DOMException('dismissed', 'AbortError'); };
  });
  const auto = await ctx.newPage();
  auto.on('console', (m) => { if (m.type() === 'error') problems.push(`console: ${m.text()}`); });
  auto.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  current = auto;
  const createSaved = async (p, ws) => {
    if (await p.locator('.side').isVisible().catch(() => false)) {
      await openMenu(p, p.locator('.side'), 'Switch workspace');
      await p.getByRole('menuitem', { name: 'Create a workspace' }).click();
    } else await p.goto(`${BASE}/#/new`);
    await label(p, 'Workspace name').fill(ws);
    await label(p, 'Your name').fill('Carol C.');
    await label(p, 'Email').fill('carol@example.com');
    await p.getByRole('button', { name: 'Create workspace and keys' }).click();
    await p.locator('.keypick', { hasText: '-owner.vaultkey' }).click();
    await p.locator('.keypick', { hasText: '-recovery.vaultkey' }).click();
    await p.getByRole('button', { name: `Open ${ws}` }).click();
    await p.locator('.side .name', { hasText: ws }).first().waitFor();
  };
  const pickerCalls = (p) => p.evaluate(() => +(sessionStorage.getItem('pickerCalls') || 0));
  await step('key file saved through the save dialog is remembered: the next visit unlocks by itself', async () => {
    await createSaved(auto, 'Auto Co');
    await auto.goto('about:blank');
    await auto.goto(BASE); // a new visit: no click, no file dialog
    await auto.locator('.side .name', { hasText: 'Auto Co' }).first().waitFor({ timeout: 10000 });
  });
  await step('after "Lock now" it waits for a click, then opens without asking for the file', async () => {
    await auto.getByRole('button', { name: 'Lock now' }).click();
    await auto.getByRole('button', { name: 'Unlock Auto Co' }).waitFor();
    await auto.waitForTimeout(1200);
    if (await auto.locator('.side').isVisible()) throw new Error('unlocked by itself right after locking');
    await auto.getByRole('button', { name: 'Unlock Auto Co' }).click();
    await auto.locator('.side').waitFor();
  });
  await step('switching to a workspace with a remembered file takes one click and no file dialog', async () => {
    await createSaved(auto, 'Auto Two');
    const before = await pickerCalls(auto);
    await openMenu(auto, auto.locator('.side'), 'Switch workspace');
    await auto.getByRole('menuitem', { name: /^Auto Co/ }).click();
    await auto.locator('.side .name', { hasText: 'Auto Co' }).first().waitFor({ timeout: 10000 });
    if ((await pickerCalls(auto)) !== before) throw new Error('a file dialog was opened');
    await openMenu(auto, auto.locator('.side'), 'Switch workspace');
    await auto.getByRole('menuitem', { name: /^Auto Two/ }).click();
    await auto.locator('.side .name', { hasText: 'Auto Two' }).first().waitFor({ timeout: 10000 });
  });
  await step('"Forget on this device" removes the workspace from the unlock screen', async () => {
    await auto.getByRole('button', { name: 'Lock now' }).click();
    await auto.locator('.keypick[aria-pressed]', { hasText: 'Auto Co' }).click();
    await auto.getByRole('button', { name: 'Forget Auto Co on this device' }).click();
    await auto.locator('.keypick[aria-pressed]', { hasText: 'Auto Co' }).waitFor({ state: 'detached', timeout: 5000 });
    await auto.locator('.keypick[aria-pressed]', { hasText: 'Auto Two' }).waitFor();
  });
  await step('a workspace created twice under one name is listed once (the second key file was saved over the first)', async () => {
    await createSaved(auto, 'Twin Co');
    await createSaved(auto, 'Twin Co');
    await auto.getByRole('button', { name: 'Lock now' }).click();
    await auto.getByRole('button', { name: 'Unlock Twin Co' }).waitFor();
    const n = await auto.locator('.keypick[aria-pressed]', { hasText: 'Twin Co' }).count();
    if (n !== 1) throw new Error(`listed ${n} times`);
    await auto.getByRole('button', { name: 'Unlock Twin Co' }).click();
    await auto.locator('.side .name', { hasText: 'Twin Co' }).first().waitFor({ timeout: 10000 });
  });
  await ctx.close();

  // ---- a browser that keeps the file location but never re-grants access to it (what Opera GX does)
  const octx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  await octx.addInitScript(() => {
    if (!self.FileSystemHandle) return; // about:blank is not a secure context and has no file system API
    FileSystemHandle.prototype.queryPermission = async () => 'prompt';
    FileSystemHandle.prototype.requestPermission = async () => 'prompt';
    window.showSaveFilePicker = async (o) => (await navigator.storage.getDirectory()).getFileHandle(o.suggestedName, { create: true });
    // "The user picks the file in the folder the dialog opened in": return the handle passed as startIn.
    window.showOpenFilePicker = async (o) => {
      sessionStorage.setItem('pickerCalls', String(+(sessionStorage.getItem('pickerCalls') || 0) + 1));
      sessionStorage.setItem('startIn', o?.startIn?.name ?? '');
      if (!o?.startIn) throw new DOMException('dismissed', 'AbortError');
      return [o.startIn];
    };
  });
  const op = await octx.newPage();
  op.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  current = op;
  await step('no re-grant (Opera GX): one click on Unlock opens the file dialog in the key file’s folder and unlocks', async () => {
    await createSaved(op, 'Opera Co');
    await op.goto('about:blank');
    await op.goto(BASE);
    await op.getByRole('button', { name: 'Unlock Opera Co' }).waitFor({ timeout: 10000 });
    const before = await pickerCalls(op);
    await op.getByRole('button', { name: 'Unlock Opera Co' }).click();
    await op.locator('.side .name', { hasText: 'Opera Co' }).first().waitFor({ timeout: 10000 });
    if ((await pickerCalls(op)) !== before + 1) throw new Error('expected exactly one file dialog');
    if (!(await op.evaluate(() => sessionStorage.getItem('startIn'))).endsWith('-owner.vaultkey')) throw new Error('the dialog did not start at the key file');
  });
  await step('no re-grant (Opera GX): switching workspace opens the dialog in the same click and switches', async () => {
    await createSaved(op, 'Opera Two');
    await openMenu(op, op.locator('.side'), 'Switch workspace');
    await op.getByRole('menuitem', { name: /^Opera Co/ }).click();
    await op.locator('.side .name', { hasText: 'Opera Co' }).first().waitFor({ timeout: 10000 });
    if ((await op.getByRole('button', { name: /^Unlock/ }).count())) throw new Error('fell back to the unlock screen');
  });
  await octx.close();
  current = page;
}

// ---- every menu, modal and panel fits on screen
for (const size of [{ width: 1440, height: 900 }, { width: 1000, height: 700 }, { width: 390, height: 844 }]) await step(`menus, modals and panels are fully on screen at ${size.width}px`, async () => {
  await page.setViewportSize(size);
  const side = page.locator('.side');
  const ensureSide = async () => { if (!(await side.isVisible())) await page.getByRole('button', { name: 'Show folders' }).click(); await side.waitFor(); };
  const closeMenu = () => page.keyboard.press('Escape');
  await hash(page, '#/'); await page.waitForTimeout(300);
  await ensureSide();
  await openMenu(page, side, 'Switch workspace'); await closeMenu();
  await page.getByRole('button', { name: 'New folder' }).click();
  await onScreen(page, page.locator('.modal'), 'the New folder dialog'); await page.locator('.modal').getByRole('button', { name: 'Close' }).click();
  await treeRow(page, 'Alpha').click();
  await page.getByRole('heading', { name: 'Alpha' }).waitFor();
  if (size.width < 861 && await side.isVisible()) await page.getByRole('button', { name: 'Hide folders' }).click();
  await openMenu(page, page.locator('main'), 'More actions'); await closeMenu();
  await page.locator('main').getByRole('button', { name: 'Share folder' }).click();
  await onScreen(page, page.locator('.modal'), 'the Share dialog'); await page.locator('.modal').getByRole('button', { name: 'Close' }).click();
  await page.locator('main .erow', { hasText: 'Inner' }).click();
  await erow(page, 'Site login').click();
  await page.getByRole('heading', { name: 'Site login' }).waitFor();
  await openMenu(page, page.locator('main'), 'More actions'); await closeMenu();
  await page.getByRole('button', { name: 'Edit history' }).click();
  await onScreen(page, page.locator('.drawer'), 'the History panel');
  await page.getByRole('button', { name: 'Close history' }).click();
  await hash(page, '#/members');
  await page.getByRole('heading', { name: 'Members & keys' }).waitFor();
  const keyRow = page.locator('.list-row', { hasText: 'Bob B.' });
  await keyRow.hover();
  await openMenu(page, keyRow, 'Key actions'); await closeMenu();
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  await onScreen(page, page.locator('.modal'), 'the Invite dialog'); await page.locator('.modal').getByRole('button', { name: 'Close' }).click();
  // every control on these screens is reachable horizontally
  for (const h of ['#/', '#/members', '#/templates', '#/tunnels']) {
    await hash(page, h); await page.waitForTimeout(350);
    const off = await page.evaluate(() => [...document.querySelectorAll('button, a, input, select')]
      .filter((el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden'; })
      .filter((el) => { const r = el.getBoundingClientRect(); return r.left < -1 || r.right > document.documentElement.clientWidth + 1; })
      .map((el) => (el.getAttribute('aria-label') || el.textContent || el.tagName).trim().slice(0, 30)));
    if (off.length) throw new Error(`${h}: off screen horizontally: ${off.join(', ')}`);
  }
  await page.screenshot({ path: join(process.env.SHOTS || dir, `overlays-${size.width}.png`) });
});
await page.setViewportSize({ width: 1440, height: 900 });
await hash(page, '#/');
if (!(await page.locator('.side').isVisible())) await page.getByRole('button', { name: 'Show folders' }).click();

// ---- layout stability
const visit = async (name, go, sel) => {
  await go();
  const track = await trackLeft(page);
  if (sel) await page.locator(sel).first().waitFor();
  const width = await page.evaluate(() => document.documentElement.clientWidth);
  return { name, ...track, width };
};
for (const size of [{ width: 1440, height: 900 }, { width: 1180, height: 800 }, { width: 1000, height: 800 }]) await step(`layout measured at ${size.width}px`, async () => {
  await page.setViewportSize(size);
  await hash(page, '#/');
  await page.waitForTimeout(500);
  const seen = [];
  seen.push(await visit('home', () => hash(page, '#/')));
  seen.push(await visit('folder', () => treeRow(page, 'Alpha').click(), 'h1.title'));
  seen.push(await visit('entry', () => page.locator('main .erow', { hasText: 'Inner' }).click().then(() => erow(page, 'Site login').click()), 'h1.title'));
  seen.push(await visit('edit entry', () => page.getByRole('button', { name: 'Edit', exact: true }).click()));
  seen.push(await visit('back to folder', () => treeRow(page, 'Alpha').click(), 'h1.title'));
  seen.push(await visit('templates', () => page.getByRole('link', { name: 'Templates' }).click(), 'h1.title'));
  seen.push(await visit('members', () => page.getByRole('link', { name: 'Members & keys' }).click(), 'h1.title'));
  seen.push(await visit('folder again', () => treeRow(page, 'Alpha').click(), 'h1.title'));
  const moving = seen.filter((s) => s.max - s.min > 1);
  ok(moving.length === 0, `${size.width}px: content does not slide sideways while a screen opens`, moving.map((s) => `${s.name} ${s.min}→${s.max}`).join(', '));
  const lefts = [...new Set(seen.map((s) => s.last))];
  ok(lefts.length === 1, `${size.width}px: content column starts at the same x on every screen`, seen.map((s) => `${s.name}=${s.last}`).join(', '));
  const widths = [...new Set(seen.map((s) => s.width))];
  ok(widths.length === 1, `${size.width}px: page width does not change with the scrollbar`, seen.map((s) => `${s.name}=${s.width}`).join(', '));
  await page.screenshot({ path: join(process.env.SHOTS || dir, `layout-${size.width}.png`) });
});

// ---- small screen
await step('phone-size screen: no horizontal overflow on the main screens', async () => {
  await page.setViewportSize({ width: 390, height: 844 });
  for (const h of ['#/', '#/members', '#/templates', '#/tunnels']) {
    await hash(page, h);
    await page.waitForTimeout(500);
    const over = await page.evaluate(() => document.scrollingElement.scrollWidth - window.innerWidth);
    if (over > 1) throw new Error(`${h} overflows by ${over}px`);
  }
});

ok(problems.length === 0, 'no console errors or CSP violations during the whole run', '\n  ' + [...new Set(problems)].slice(0, 8).join('\n  '));

await browser.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} checks passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log('  ✗', f); process.exit(1); }
