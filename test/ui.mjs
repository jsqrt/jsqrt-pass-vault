// Browser test of the whole interface with Playwright, against a local instance (see scripts/e2e-local.mjs).
// Usage: npm run test:ui      (uses an installed Edge or Chrome; set PW_CHANNEL=chrome|msedge|chromium to choose,
//        or PW_BROWSER=firefox after npx playwright-core install firefox)
import { chromium, firefox } from 'playwright-core';
import { mkdtempSync, rmSync } from 'node:fs';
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
    failures.push(msg); console.error('✗', msg, '—', String(e.message || e).split('\n')[0]);
    if (process.env.SHOTS && current) await current.screenshot({ path: join(process.env.SHOTS, `fail-${failures.length}.png`) }).catch(() => {});
  }
};

const FIREFOX = process.env.PW_BROWSER === 'firefox';
async function launch() {
  if (FIREFOX) return firefox.launch({ headless: true });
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

async function createWorkspace(page, ws, name, email) {
  if (await page.locator('.side').isVisible().catch(() => false)) {
    await page.getByRole('button', { name: 'Switch workspace' }).click();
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
  await page.locator('main').getByRole('button', { name: 'More actions' }).click();
  await page.getByRole('menuitem', { name: 'Report as not working' }).click();
  await page.locator('.chip.broken', { hasText: 'Not working' }).waitFor();
  await page.locator('main').getByRole('button', { name: 'More actions' }).click();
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

// ---- members: invite → register → key → second person unlocks
let inviteLink = '', bobKey = '';
await step('owner creates an invite and gets a link', async () => {
  await page.getByRole('button', { name: 'Back to vault' }).click();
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
  await bob.getByRole('button', { name: 'Register' }).click();
  await bob.getByText("You're registered").waitFor();
});
await step('owner generates a key file for the new member', async () => {
  await page.reload();
  await unlockWith(page, acme.owner);
  await hash(page, '#/members');
  await page.getByRole('button', { name: 'Generate key' }).click();
  await label(page, 'Device name').fill('Bob laptop');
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
let other;
await step('second workspace and the switcher', async () => {
  other = await createWorkspace(page, 'Other Co', 'Alice A.', 'alice@example.com');
  ok((await page.locator('.tree .tree-row').count()) === 0, 'the new workspace starts with no folders');
  await page.getByRole('button', { name: 'Switch workspace' }).click();
  await page.getByRole('menuitem', { name: /Acme/ }).click();
  await page.getByRole('button', { name: 'Unlock Acme' }).waitFor();
  ok((await page.locator('.keypick[aria-pressed]').count()) === 2, 'unlock screen lists both workspaces');
  await unlockWith(page, acme.owner);
  await treeRow(page, 'Alpha').waitFor();
});
await step('a key file from another workspace opens that workspace', async () => {
  await page.getByRole('button', { name: 'Lock now' }).click();
  await page.locator('.keypick[aria-pressed]', { hasText: 'Other Co' }).click();
  await page.getByRole('button', { name: 'Unlock Other Co' }).waitFor();
  await unlockWith(page, other.owner);
  await page.locator('.side .name', { hasText: 'Other Co' }).first().waitFor();
  await page.getByRole('button', { name: 'Switch workspace' }).click();
  await page.getByRole('menuitem', { name: /Acme/ }).click();
  await unlockWith(page, acme.owner);
});

// ---- remembered key file: unlock without choosing a file (Chromium only: needs the File System Access API)
if (!FIREFOX) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  // The native save/open dialogs cannot be driven by a test. Handles from the origin-private file system are
  // real FileSystemFileHandle objects (storable, readable without a prompt), so they stand in for a saved file.
  await ctx.addInitScript(() => {
    window.showSaveFilePicker = async (o) => (await navigator.storage.getDirectory()).getFileHandle(o.suggestedName, { create: true });
    window.showOpenFilePicker = async () => { throw new DOMException('dismissed', 'AbortError'); };
  });
  const auto = await ctx.newPage();
  auto.on('console', (m) => { if (m.type() === 'error') problems.push(`console: ${m.text()}`); });
  auto.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  current = auto;
  await step('key file saved through the save dialog is remembered: the next visit unlocks by itself', async () => {
    await auto.goto(`${BASE}/#/new`);
    await label(auto, 'Workspace name').fill('Auto Co');
    await label(auto, 'Your name').fill('Carol C.');
    await label(auto, 'Email').fill('carol@example.com');
    await auto.getByRole('button', { name: 'Create workspace and keys' }).click();
    await auto.locator('.keypick', { hasText: '-owner.vaultkey' }).click();
    await auto.locator('.keypick', { hasText: '-recovery.vaultkey' }).click();
    await auto.getByRole('button', { name: 'Open Auto Co' }).click();
    await auto.locator('.side').waitFor();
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
  await step('"Forget on this device" removes the workspace from the unlock screen', async () => {
    await auto.getByRole('button', { name: 'Lock now' }).click();
    await auto.getByRole('button', { name: 'Forget Auto Co on this device' }).click();
    await auto.getByRole('button', { name: 'Choose key file' }).waitFor();
    if (await auto.locator('.keypick[aria-pressed]').count()) throw new Error('still listed');
  });
  await ctx.close();
  current = page;
}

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
  for (const h of ['#/', '#/members', '#/templates']) {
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
