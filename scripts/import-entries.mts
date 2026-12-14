// Adds entries from a JSON list to a workspace, creating a top-level folder per project when it does not exist.
// It runs the same browser code as the app (web/src), so everything is encrypted here with the key file's key
// and the server receives ciphertext only.
//
//   npx tsx scripts/import-entries.mts <key file> <data.json> ["Expected workspace name"]            (shows the plan)
//   npx tsx scripts/import-entries.mts <key file> <data.json> ["Expected workspace name"] --apply    (writes)
//   --under "Folder" puts new project folders inside that folder instead of the top level
//
// data.json: [{ "folder", "title", "url", "user", "pass", "notes"?, "assumedUser"?, "source"?, "page"? }]
// Entries use the “Web login” template. A folder is reused when one with the same name exists; an entry is
// skipped when its folder already has one with the same title, so the command can be run again safely.
import { readFileSync } from 'node:fs';

const args = process.argv.slice(2), apply = args.includes('--apply');
const ui = args.indexOf('--under'), under = ui >= 0 ? args[ui + 1] : '';
const [keyPath, dataPath, expectWs] = args.filter((a, n) => a !== '--apply' && (ui < 0 || (n !== ui && n !== ui + 1)));
if (!keyPath || !dataPath) { console.error('usage: npx tsx scripts/import-entries.mts <key file> <data.json> ["workspace name"] [--apply]'); process.exit(2); }

const kfRaw = JSON.parse(readFileSync(keyPath, 'utf8'));
const BASE = process.env.BASE || kfRaw.origin;
(globalThis as any).location = { origin: BASE };
const realFetch = globalThis.fetch;
globalThis.fetch = ((p: any, init?: any) => realFetch(typeof p === 'string' && p.startsWith('/') ? BASE + p : p, init)) as any;

const api = await import('../web/src/api');
const C = await import('../web/src/crypto');
const V = await import('../web/src/vault');

const kf = C.parseKeyFile(JSON.stringify(kfRaw));
await api.pinServerKey(kf.serverKey);
await api.hello(); // refuses to go on unless the server proves it holds the key pinned in the key file
const id = await C.openIdentity(kf);
api.setIdentity(id);
const v = new V.Vault(id);
await v.load();
console.log(`Server ${BASE} · workspace “${v.workspace.name}” · ${v.me.name} (${v.me.role}) · key ${v.me.keyId.slice(0, 8)}`);
if (expectWs && v.workspace.name !== expectWs) { console.error(`This key opens “${v.workspace.name}”, not “${expectWs}”. Nothing was written.`); process.exit(1); }

type Item = { folder: string; title: string; url?: string; user?: string; pass: string; notes?: string; assumedUser?: boolean; page?: number; source?: string };
const items: Item[] = JSON.parse(readFileSync(dataPath, 'utf8'));
const tpl = [...v.templates.values()].find((t) => t.name.toLowerCase() === 'web login');
if (!tpl) { console.error('This workspace has no “Web login” template. Nothing was written.'); process.exit(1); }
const tv = tpl.versions[tpl.versions.length - 1];
const field = (...labels: string[]) => tv.fields.find((f) => labels.includes(f.label.toLowerCase()))?.id;
const F = { url: field('url'), user: field('username', 'login', 'user'), pass: field('password'), notes: field('notes') };
if (!F.pass || !F.user) { console.error('The “Web login” template has no Username or Password field. Nothing was written.'); process.exit(1); }

const same = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();
const findFolder = (name: string) => [...v.folders.values()].filter((f) => same(f.name, name)).sort((a, b) => v.path(a.id).length - v.path(b.id).length)[0];
const notesOf = (i: Item) => [
  i.notes,
  i.assumedUser ? 'The login is not written in the source; the one here is an assumption.' : '',
  i.source ? `Imported from ${i.source}${i.page ? `, page ${i.page}` : ''}.` : '',
].filter(Boolean).join('\n');

const parent = under ? findFolder(under) : null;
if (under && !parent) { console.error(`There is no folder “${under}”. Nothing was written.`); process.exit(1); }
const kids = (pid: string | null) => [...v.folders.values()].filter((f) => (f.parentId ?? null) === pid).map((f) => f.name).sort();
console.log(`Top-level folders: ${kids(null).join(', ') || '—'}`);
if (parent) console.log(`New folders go under “${parent.name}”, which now holds: ${kids(parent.id).join(', ') || '—'}`);

let madeFolders = 0, madeEntries = 0, skipped = 0;
for (const name of [...new Set(items.map((i) => i.folder))]) {
  let folder = findFolder(name);
  const list = items.filter((i) => i.folder === name);
  console.log(`\n${folder ? 'folder exists ' : 'new folder    '} ${folder ? v.path(folder.id).map((f) => f.name).join(' / ') : name}`);
  if (!folder && apply) {
    const fid = await v.createFolder(name, parent ? parent.id : null);
    await v.load();
    folder = v.folders.get(fid)!;
    madeFolders++;
  }
  for (const i of list) {
    const exists = folder && v.folderEntries(folder.id).some((e) => same(e.title, i.title));
    console.log(`  ${exists ? 'skip (exists)' : 'add          '} ${i.title}  ·  ${i.url || 'no address'}  ·  login ${i.user || '—'}${i.assumedUser ? ' (assumed)' : ''}  ·  password ${i.pass.length} chars`);
    if (exists) { skipped++; continue; }
    if (!apply) continue;
    const values: Record<string, string> = { [F.user!]: i.user ?? '', [F.pass!]: i.pass };
    if (F.url && i.url) values[F.url] = i.url;
    if (F.notes) values[F.notes] = notesOf(i);
    await v.saveEntry({
      id: '', folderId: folder!.id, title: i.title, templateId: tpl.id, templateVersion: tv.v,
      values: Object.fromEntries(Object.entries(values).filter(([, x]) => x !== '')),
      status: { state: 'ok', by: v.me.userId, at: Date.now() }, order: v.folderEntries(folder!.id).length,
    }, []);
    await v.load();
    madeEntries++;
  }
}
console.log(apply
  ? `\nDone: ${madeFolders} folders and ${madeEntries} entries created, ${skipped} already there.`
  : `\nPlan only, nothing was written (${items.length} entries, ${skipped} already there). Add --apply to write.`);
