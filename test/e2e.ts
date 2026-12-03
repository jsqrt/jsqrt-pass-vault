// End-to-end protocol test: runs the real browser crypto/vault code in Node against `wrangler dev`.
// Usage: BASE=http://localhost:8787 npx tsx test/e2e.ts   (on a fresh local DB)
const BASE = process.env.BASE || 'http://localhost:8787';
(globalThis as any).location = { origin: BASE };
const realFetch = globalThis.fetch;
let lastReq: { path: string; init: any } | null = null;
globalThis.fetch = ((p: any, init?: any) => { lastReq = { path: p, init }; return realFetch(typeof p === 'string' && p.startsWith('/') ? BASE + p : p, init); }) as any;

const api = await import('../web/src/api');
const C = await import('../web/src/crypto');
const V = await import('../web/src/vault');

let passed = 0;
const ok = (cond: unknown, msg: string) => { if (!cond) { console.error('✗', msg); process.exit(1); } passed++; console.log('✓', msg); };
const rejects = async (p: Promise<unknown>, msg: string, match?: RegExp | Function) => {
  try { await p; } catch (e: any) {
    if (match instanceof RegExp && !match.test(e.message)) { console.error('✗', msg, '— wrong error:', e.message); process.exit(1); }
    if (typeof match === 'function' && !(e instanceof match)) { console.error('✗', msg, '— wrong error type:', e); process.exit(1); }
    passed++; console.log('✓', msg, `(${e.message})`); return;
  }
  console.error('✗', msg, '— did not throw'); process.exit(1);
};
const as = async (kf: any) => { const id = await C.openIdentity(kf); api.setIdentity(id); await api.pinServerKey(kf.serverKey); const v = new V.Vault(id); await v.load(); return v; };

// ---- anyone can create a workspace
const h = await api.hello();
await api.pinServerKey(h.serverKey);

async function createWorkspace(workspaceName: string, name: string, email: string) {
  const userId = C.randomId(16), workspace = { id: C.randomId(16), name: workspaceName };
  const owner = await C.generateKeyPair(), recovery = await C.generateKeyPair();
  const common = { workspace, userId, name, role: 'owner' as const, serverKey: h.serverKey, trustRoot: { keyId: owner.keyId, publicJwk: owner.publicJwk } };
  const ownerKf = await C.buildKeyFile({ ...common, isRecovery: false, label: 'Laptop', pair: owner });
  const recKf = await C.buildKeyFile({ ...common, isRecovery: true, label: 'Recovery', pair: recovery });
  const ownerId = await C.openIdentity(ownerKf);
  const dir = await C.newScopeKey(C.randomId(16));
  const nodes = [];
  for (const t of V.DEFAULT_TEMPLATES) { const id = C.randomId(16); nodes.push({ id, kind: 'template', ct: await C.seal(dir, `node:${id}`, V.templateNode(t.name, t.fields, userId)) }); }
  const body = {
    workspaceId: workspace.id, workspaceName, name, email, userId, label: 'Laptop',
    owner: { publicJwk: owner.publicJwk, cert: await C.issueCert(ownerId, userId, owner.keyId, 'owner', false) },
    recovery: { publicJwk: recovery.publicJwk, cert: await C.issueCert(ownerId, userId, recovery.keyId, 'owner', true) },
    dir: { id: dir.id, grants: { [owner.keyId]: await C.wrapFor(dir, owner), [recovery.keyId]: await C.wrapFor(dir, recovery) }, nodes },
  };
  return { body, ownerKf, recKf };
}
const first = await createWorkspace('Acme', 'Alice A.', 'alice@example.com');
const { ownerKf, recKf } = first;
await rejects(api.call('POST', '/api/workspaces', { ...first.body, workspaceName: ' ' }, { auth: false }), 'a workspace needs a name', /name required/i);
await api.call('POST', '/api/workspaces', first.body, { auth: false });
await rejects(api.call('POST', '/api/workspaces', first.body, { auth: false }), 'the same workspace cannot be created twice', /Could not create/);

// ---- owner works with folders and entries
let gv = await as(ownerKf);
ok(gv.me.role === 'owner' && gv.templates.size === 6 && gv.workspace.name === 'Acme', 'owner unlocks; 6 default templates decrypted');
ok(gv.untrustedKeys.length === 0, 'all keys chain to the trust root');
const clients = await gv.createFolder('Clients', null); await gv.load();
const atlantic = await gv.createFolder('Atlantic Foods', clients); await gv.load();
const hosting = await gv.createFolder('Hosting', atlantic); await gv.load();
const finance = await gv.createFolder('Finance', null); await gv.load();
ok(gv.path(hosting).map((f) => f.name).join('/') === 'Clients/Atlantic Foods/Hosting', 'nested folders decrypt with correct parents');
const ftp = [...gv.templates.values()].find((t) => t.name === 'FTP access')!;
const f = ftp.versions[0].fields;
const val = (label: string) => f.find((x) => x.label === label)!.id;
const eid = await gv.saveEntry({ id: '', folderId: hosting, title: 'Production FTP', templateId: ftp.id, templateVersion: 1, values: { [val('Host')]: 'ftp.example.net', [val('Port')]: '21', [val('Protocol')]: 'FTPS', [val('Username')]: 'prod', [val('Password')]: 's3cret!' }, status: { state: 'ok', by: gv.me.userId, at: Date.now() }, order: 0 }, []);
await gv.load();
let e = gv.entries.get(eid)!;
ok(e.values[val('Password')] === 's3cret!', 'entry round-trips through AES-256-GCM');
await gv.saveEntry({ ...e, values: { ...e.values, [val('Password')]: 'n3w' } }, ['Password']); await gv.load();
e = gv.entries.get(eid)!;
await gv.saveEntry({ ...e, values: { ...e.values, [val('Port')]: '990' } }, ['Port']); await gv.load();
let revs = await gv.revisions(eid);
ok(revs.length === 1 && revs[0].edits === 3 && revs[0].changed.includes('Port'), 'edits by same author within 30 min merge into one revision');
const raw = await api.call('GET', '/api/sync');
ok(!JSON.stringify(raw).includes('s3cret') && !JSON.stringify(raw).includes('Hosting') && !JSON.stringify(raw).includes('ftp.example'), 'server payload contains no plaintext names or secrets');

// ---- a second workspace is isolated from the first
const second = await createWorkspace('Other Co', 'Alice A.', 'alice@example.com');
await api.call('POST', '/api/workspaces', second.body, { auth: false });
const ov = await as(second.ownerKf);
ok(ov.workspace.name === 'Other Co' && ov.folders.size === 0 && ov.entries.size === 0 && ov.directory.users.length === 1, 'a new workspace starts empty and lists only its own members (same email allowed)');
const acmeScope = gv.folders.get(hosting)!.scopeId;
await rejects(api.call('GET', `/api/scopes/${acmeScope}/holders`), 'another workspace cannot list who holds a folder', /Not found/);
await rejects(api.call('GET', `/api/nodes/${eid}/revisions`), 'another workspace cannot read an entry history', /Not found/);
await rejects(api.call('POST', '/api/requests', { scopeId: acmeScope, ct: 'AAAA' }), 'another workspace cannot request access to a foreign folder', /Folder not found/);
await rejects(api.call('POST', `/api/keys/${ownerKf.keyId}/block`, {}), 'another workspace cannot block a foreign key', /Not found/);
{
  const otherDir = ov.keys.get(ov.dirScope)!;
  await rejects(api.call('POST', '/api/grants', { grants: [{ scope_id: ov.dirScope, key_id: ownerKf.keyId, key_version: otherDir.version, wrapped: 'AAAA' }] }), 'a folder cannot be shared with a key from another workspace', /not active/);
  await rejects(api.call('POST', '/api/nodes/batch', { ops: [{ op: 'delete', id: eid, ver: 1 }] }), 'another workspace cannot delete a foreign entry', /No access/);
}
ok((await ov.rotations()).length === 0 && (await ov.auditLog()).every((a: any) => a.action === 'workspace.create'), 'rotations and audit log are per workspace');
gv = await as(ownerKf);

// ---- stale write
const stale = new V.Vault(gv.id); await stale.load();
e = gv.entries.get(eid)!;
await gv.saveEntry({ ...e, title: 'Production FTP' }, ['Title']); await gv.load();
const se = stale.entries.get(eid)!;
await rejects(stale.saveEntry({ ...se, title: 'Other tab' }, ['Title']), 'optimistic concurrency rejects a write from a stale tab', /Changed by someone else/);

// ---- template schema change
const fields2 = ftp.versions[0].fields.map((x) => (x.label === 'Username' ? { ...x, label: 'Login' } : x)).filter((x) => x.label !== 'Root path');
await gv.saveTemplate(gv.templates.get(ftp.id)!, 'FTP access', [...fields2, { id: C.randomId(8), label: 'Passive mode', type: 'text', required: false }]);
await gv.load();
ok(gv.templates.get(ftp.id)!.versions.length === 2, 'template save appends version 2');
ok(gv.template(ftp.id, 1)!.tv.fields.some((x) => x.label === 'Username') && gv.template(ftp.id)!.tv.fields.some((x) => x.label === 'Login'), 'old revisions still resolve v1 labels');

// ---- invite → register → owner generates key
const inv = await gv.invite('bob@example.com', 'editor', [clients]);
ok(inv.link && !inv.sent, 'invite without Resend returns a link');
const token = inv.link.split('/').pop();
api.setIdentity(null);
const chk = await api.call('GET', `/api/invite/check?t=${token}`, undefined, { auth: false });
ok(chk.valid && chk.email === 'bob@example.com', 'invite link validates');
await api.call('POST', '/api/invite/redeem', { token, name: 'Bob M.', device: 'Bob laptop' }, { auth: false });
await rejects(api.call('POST', '/api/invite/redeem', { token, name: 'Eve' }, { auth: false }), 'invite link is single-use', /invalid|used/i);
gv = await as(ownerKf);
await gv.loadDirectory();
const bobUser = gv.directory.users.find((u) => u.email === 'bob@example.com')!;
ok(bobUser.status === 'pending_key', 'registered user waits for a key');
ok(bobUser.device_label === 'Bob laptop', 'the device name comes from the person who registered');
const bobKf = await gv.generateKey(bobUser, bobUser.device_label!);
ok(!JSON.stringify(await api.call('GET', '/api/directory')).includes('"d"'), 'server never receives private key material');

// ---- Bob
let bv = await as(bobKf);
ok(bv.entries.get(eid)?.values[val('Password')] === 'n3w', 'Bob decrypts entries in inherited subfolder');
ok(!bv.canOpen(finance) && !bv.folders.has(finance), 'Bob does not see Finance at all');
{
  const fn = (await api.call('GET', '/api/sync')).nodes.find((n: any) => n.id === finance);
  const d = await C.open(bv.keys.get(bv.dirScope)!, `node:${finance}`, fn.ct);
  ok(d.sealedName && d.name === undefined && !JSON.stringify(d).includes('Finance'), "Finance's name cannot be read with the directory key every member holds");
}
await rejects(bv.createFolder('Hack', null), 'editor cannot create folders', /Insufficient role/);
e = bv.entries.get(eid)!;
await bv.saveEntry({ ...e, title: 'Production FTP (main)' }, ['Title']); await bv.load();
revs = await bv.revisions(eid);
ok(revs.length === 2 && revs[0].by === bv.me.userId, 'another author starts a new revision');
await rejects(api.call('POST', '/api/requests', { scopeId: C.randomId(16), ct: 'AAAA' }), 'access request for a folder that does not exist is refused', /Folder not found/);
gv = await as(ownerKf);

// ---- history: only the author's latest revision can be merged into
e = gv.entries.get(eid)!;
const oldOwnRev = (await gv.revisions(eid)).find((r) => r.author === gv.me.userId)!;
const hostingKey = gv.keys.get(e.scopeId)!;
{
  const { id, ver, scopeId, ...data } = e;
  await rejects(api.call('POST', '/api/nodes/batch', { ops: [{ op: 'put', id, scope_id: scopeId, kind: 'entry', ver, kv: hostingKey.version, ct: await C.seal(hostingKey, `node:${id}`, data),
    rev: { id: C.randomId(16), mergeInto: oldOwnRev.id, ct: await C.seal(hostingKey, `rev:${oldOwnRev.id}`, { rewritten: true }) } }] }),
    'an older revision cannot be rewritten', /latest revision/);
}

// ---- a second invite for someone who already registered is not burned
const carol1 = (await gv.invite('carol@example.com', 'editor', [])).link.split('/').pop();
const carol2 = (await gv.invite('carol@example.com', 'editor', [])).link.split('/').pop();
api.setIdentity(null);
await api.call('POST', '/api/invite/redeem', { token: carol1, name: 'Carol' }, { auth: false });
await rejects(api.call('POST', '/api/invite/redeem', { token: carol2, name: 'Carol again' }, { auth: false }), 'second invite for a registered email is refused', /already exists/);
ok((await api.call('GET', `/api/invite/check?t=${carol2}`, undefined, { auth: false })).valid, 'the refused invite stays unused');
gv = await as(ownerKf);
const payroll = await gv.createFolder('Payroll', finance); await gv.load();
await gv.grantFolder(payroll, bobUser.id);
bv = await as(bobKf);
ok(bv.folders.get(payroll)?.name === 'Payroll' && bv.folders.get(payroll)?.parentId === null && !bv.folders.has(finance),
  'a subfolder shared without its parent shows at the top level, the parent stays hidden');
gv = await as(ownerKf);
await gv.grantFolder(finance, bobUser.id);
bv = await as(bobKf);
ok(bv.canOpen(finance) && bv.folders.get(finance)?.name === 'Finance' && bv.folders.get(payroll)?.parentId === finance, 'after Finance is shared Bob sees it, with Payroll inside');

// ---- folders stored before names were sealed per folder are re-sealed at the next admin unlock
gv = await as(ownerKf);
{
  const id = C.randomId(16), sk = await C.newScopeKey(C.randomId(16)), dk = gv.keys.get(gv.dirScope)!;
  const grants: Record<string, string> = {};
  for (const k of gv.ownerKeys()) grants[k.keyId] = await C.wrapFor(sk, k);
  const ct = await C.seal(dk, `node:${id}`, { name: 'Legacy', parentId: null, order: 9, scopeId: sk.id, createdAt: Date.now() });
  await api.call('POST', '/api/nodes/batch', { newScopes: [{ id: sk.id, grants }], ops: [{ op: 'put', id, scope_id: gv.dirScope, kind: 'folder', ver: 0, kv: dk.version, ct }] });
  await gv.load();
  ok(gv.folders.get(id)?.name === 'Legacy' && (await gv.sealFolderNames()) === 1, 'an old-format folder is found and re-sealed');
  const raw = (await api.call('GET', '/api/sync')).nodes.find((n: any) => n.id === id);
  ok(!JSON.stringify(await C.open(dk, `node:${id}`, raw.ct)).includes('Legacy') && gv.folders.get(id)?.name === 'Legacy', 'after re-sealing the name is gone from the directory and still readable by the owner');
  await api.call('POST', '/api/nodes/batch', { ops: [{ op: 'delete', id, ver: gv.folders.get(id)!.ver }] });
}

// ---- replay & tampering
api.setIdentity(await C.openIdentity(bobKf));
await api.call('GET', '/api/me');
const replay = await realFetch(BASE + lastReq!.path, lastReq!.init);
ok(replay.status === 401, 'replayed signed request is rejected');
const forged = await realFetch(BASE + '/api/me', { headers: { ...lastReq!.init.headers, 'X-Nonce': C.randomId(16) } });
ok(forged.status === 401, 'signature bound to nonce: forged nonce rejected');

// ---- MITM detection
const fake = await C.generateKeyPair();
await api.pinServerKey(fake.publicJwk);
await rejects(api.hello(), 'hello detects a server key that differs from the pinned one', api.MitmError);
await rejects(api.call('GET', '/api/me'), 'signed call detects response signed by another key', api.MitmError);

// ---- block + rotation
gv = await as(ownerKf);
await gv.blockKey(bobKf.keyId);
api.setIdentity(await C.openIdentity(bobKf)); await api.pinServerKey(bobKf.serverKey);
await rejects(api.call('GET', '/api/sync'), 'blocked key is refused', /blocked/i);
gv = await as(ownerKf);
const rot = await gv.rotations();
ok(rot.length >= 4 && rot.every((r) => r.due_at - Date.now() > 13.9 * 86400000), 'blocking schedules rotations with 14-day grace');
const staleTab = new V.Vault(gv.id); await staleTab.load();
for (const r of rot) await gv.rotateScope(r.scope_id);
await gv.load();
ok((await gv.rotations()).length === 0, 'rotation clears the queue');
await rejects(staleTab.saveEntry({ id: '', folderId: hosting, title: 'Written with the old key', templateId: ftp.id, templateVersion: 1, values: {}, status: { state: 'ok', by: gv.me.userId, at: Date.now() }, order: 1 }, []),
  'a tab that still holds the old folder key cannot write', /rotated/);
ok(gv.entries.get(eid)?.values[val('Password')] === 'n3w' && gv.keys.get(gv.folders.get(hosting)!.scopeId)!.version === 2, 'data re-encrypted under key version 2');
ok(gv.path(hosting).map((f) => f.name).join('/') === 'Clients/Atlantic Foods/Hosting', 'folder names are re-sealed with the new folder keys');
ok((await gv.revisions(eid)).length === 2, 'revisions survive rotation');

// ---- recovery key
const rv = await as(recKf);
ok(rv.entries.get(eid)?.title === 'Production FTP (main)', 'offline recovery key opens everything');
await rejects(rv.blockKey(rv.me.keyId), 'cannot block the key in use', /cannot block/);

// ---- lost owner laptop: blocking the owner's device key queues rotation too
await rv.blockKey(ownerKf.keyId);
const ownerRot = await rv.rotations();
ok(ownerRot.length >= 5 && ownerRot.every((r) => r.reason_key_id === ownerKf.keyId), 'blocking an owner key schedules rotation of every folder it held');
const rv2 = await as(recKf); // next sign-in of an admin: pending folders are re-keyed automatically
ok((await rv2.rotatePending()) === new Set(ownerRot.map((r) => r.scope_id)).size, 'pending rotations run automatically at the next admin sign-in');
await rv.load();
ok((await rv.rotations()).length === 0 && rv.entries.get(eid)?.values[val('Password')] === 'n3w' && rv.keys.get(rv.folders.get(hosting)!.scopeId)!.version === 3 && rv.folders.get(hosting)?.name === 'Hosting',
  'recovery key re-keys the folders; data readable under key version 3');
api.setIdentity(await C.openIdentity(ownerKf));
await rejects(api.call('GET', '/api/sync'), 'blocked owner key is refused', /blocked/i);

// ---- the old hostname redirects to the new one, keeping path and query (vars.OLD_HOSTS)
{
  // wrangler dev rewrites every request to the first route's host, so the decision is tested directly.
  const { movedTo } = await import('../worker/index');
  const env = { OLD_HOSTS: 'pass.jsqrt.com', APP_ORIGIN: 'https://vault.jsqrt.com' };
  const r = movedTo(new URL('https://pass.jsqrt.com/some/page?x=1'), 'GET', env);
  ok(r?.status === 301 && r.location === 'https://vault.jsqrt.com/some/page?x=1', `old hostname redirects with path and query (${r?.status} → ${r?.location})`);
  ok(movedTo(new URL('https://PASS.jsqrt.com/api/keys'), 'POST', env)?.status === 308, 'a non-GET request to the old hostname keeps its method (308)');
  ok(movedTo(new URL('https://vault.jsqrt.com/'), 'GET', env) === null && movedTo(new URL('https://pass.jsqrt.com/'), 'GET', { APP_ORIGIN: env.APP_ORIGIN }) === null, 'the new hostname, or an instance without OLD_HOSTS, is not redirected');
  const here = await realFetch(BASE + '/api/hello', { headers: { 'X-Nonce': C.randomId(16) }, redirect: 'manual' });
  ok(here.status === 200, 'the current hostname is not redirected');
}

// ---- limits (last: they use up this IP's allowance)
const big = await realFetch(BASE + '/api/workspaces', { method: 'POST', headers: { 'X-Nonce': C.randomId(16), 'Content-Type': 'application/json' }, body: 'a'.repeat(9_000_000) });
ok(big.status === 413, 'oversized body is refused');
api.setIdentity(null);
let limited: any = null, allowed = 0;
for (let i = 0; i < 15 && !limited; i++) {
  try { await api.call('GET', '/api/invite/check?t=x', undefined, { auth: false }); allowed++; } catch (err) { limited = err; }
}
ok(limited instanceof api.ApiError && limited.status === 429 && allowed <= 10, `token endpoints are rate limited per IP (429 after ${allowed} more calls, response signed)`);
const other = await realFetch(BASE + '/api/hello', { headers: { 'X-Nonce': C.randomId(16) } });
ok(other.status === 200, 'other endpoints keep working while one is limited');

console.log(`\n${passed} checks passed`);
