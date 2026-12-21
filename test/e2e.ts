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
ok(inv.link && !inv.sent, 'invite without mail set up returns a link');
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

const payrollEarly = await gv.createFolder('Old payroll', finance); await gv.load();
// ---- sharing by email: a guest without a key file reads chosen entries after a code sent to their address
{
  const P = await import('../shared/proto');
  const { execSync } = await import('node:child_process');
  const post = (path: string, body: unknown) => api.call('POST', path, body, { auth: false });
  const parse = async (link: string) => { const [id, secret] = link.split('/#/s/')[1].split('.'); return { id, secret, auth: await P.shareAuthToken(secret) }; };
  const signIn = async (g: { id: string; secret: string; auth: string }) => {
    const c = await post('/api/share/code', { id: g.id, auth: g.auth });
    const r = await post('/api/share/verify', { id: g.id, auth: g.auth, code: c.echo });
    const key = await C.importScopeKey(g.id, 1, await P.openWithSecret(g.secret, g.id, r.inner));
    const items: { id: string; head: any }[] = [];
    for (const i of r.items) items.push({ id: i.node_id, head: await C.open(key, `item:${i.node_id}`, i.head) });
    return { session: r.session as string, key, items, fields: r.fields as any[] };
  };
  const reveal = async (s: { session: string; key: any }, node: string, field: string) =>
    (await C.open(s.key, `secret:${node}:${field}`, (await post('/api/share/reveal', { session: s.session, node, field })).ct)).value;
  const pw = val('Password');

  ok(gv.sharing, 'the server says sharing by email is available');
  await rejects(gv.createShare('folder', atlantic, 'client@example.org', 'forever' as any), 'a share without an end is refused', /how long/);
  await rejects(gv.createShare('folder', atlantic, 'not-an-address', '7d'), 'a share needs an email address', /Bad share/);
  const made = await gv.createShare('folder', atlantic, 'Client@Example.org', '7d');
  ok(made.link && !made.sent && made.expiresAt > Date.now() + 6 * 86400000, 'without mail set up the link comes back to the sharer; the share lasts 7 days');
  await gv.load();
  const sh = gv.shares[0];
  ok(gv.shares.length === 1 && sh.email === 'client@example.org' && sh.key && sh.scopes.length === 2 && gv.sharesOfEntry(gv.entries.get(eid)!).length === 1 && gv.sharesOfFolder(gv.folders.get(hosting)!).length === 1,
    'the share covers the folder and its subfolder; members who hold them can open the share key');
  const stored = JSON.stringify(await api.call('GET', '/api/shares'));
  ok(!stored.includes('n3w') && !stored.includes('Production FTP') && !stored.includes(made.link!.split('.').pop()!), 'what the server keeps of a share has no plaintext and no link secret');

  const g = await parse(made.link!);
  await rejects(post('/api/share/info', { id: g.id, auth: 'a'.repeat(64) }), 'a link with the wrong secret is refused', /not valid/);
  const info = await post('/api/share/info', { id: g.id, auth: g.auth });
  ok(info.workspace === 'Acme' && info.entries === 1 && info.email === 'c•••@example.org' && info.by === 'Alice A.', 'the guest is told who shared how much, with the address masked');
  await rejects(post('/api/share/verify', { id: g.id, auth: g.auth, code: '000000' }), 'no entry without a code having been sent', /expired/);
  const c1 = await post('/api/share/code', { id: g.id, auth: g.auth });
  ok(/^\d{6}$/.test(c1.echo), 'a 6-digit code is issued (echoed only because this local server has OTP_ECHO)');
  await rejects(post('/api/share/code', { id: g.id, auth: g.auth }), 'a second code cannot be requested right away', /moment ago/);
  await rejects(post('/api/share/verify', { id: g.id, auth: g.auth, code: c1.echo === '000000' ? '000001' : '000000' }), 'a wrong code is refused', /Wrong code/);
  const v1 = await post('/api/share/verify', { id: g.id, auth: g.auth, code: c1.echo });
  await rejects(post('/api/share/verify', { id: g.id, auth: g.auth, code: c1.echo }), 'a code works once', /expired/);
  const key = await C.importScopeKey(g.id, 1, await P.openWithSecret(g.secret, g.id, v1.inner));
  const head = await C.open(key, `item:${eid}`, v1.items[0].head);
  ok(v1.items.length === 1 && head.title === 'Production FTP (main)' && head.folder === 'Atlantic Foods / Hosting' && head.type === 'FTP access', 'the guest decrypts the entry with the secret from the link');
  ok(head.fields.find((x: any) => x.id === pw).value === undefined && !JSON.stringify(head).includes('n3w') && head.fields.find((x: any) => x.id === val('Host')).value === 'ftp.example.net',
    'the listing has the plain fields; the password is not in it');
  await rejects(P.openWithSecret(P.b64url(crypto.getRandomValues(new Uint8Array(32))), g.id, v1.inner), 'what the server hands over is useless without the secret from the link');
  const s1 = { session: v1.session, key };
  ok((await reveal(s1, eid, pw)) === 'n3w', 'the password comes on request');
  await gv.loadShares();
  ok(gv.viewsOf(gv.shares[0]) === 1 && gv.viewsOf(gv.shares[0], eid) === 1, 'that request is counted for the sharer');
  await rejects(post('/api/share/reveal', { session: C.randomId(32), node: eid, field: pw }), 'a secret is not served without a session', /session has ended/);

  // the copy follows the entry
  e = gv.entries.get(eid)!;
  await gv.saveEntry({ ...e, values: { ...e.values, [pw]: 'r0tated' } }, ['Password']); await gv.load();
  ok((await reveal(s1, eid, pw)) === 'r0tated', 'after the owner changes the password the guest gets the new one');
  bv = await as(bobKf);
  e = bv.entries.get(eid)!;
  ok(bv.sharesOfEntry(e).length === 1 && !!bv.shares[0].key, 'an editor who holds the folder can keep the copy current');
  await bv.saveEntry({ ...e, title: 'Production FTP' }, ['Title']); await bv.load();
  await rejects(bv.createShare('entry', eid, 'x@example.org', '1d'), 'an editor cannot share by email', /Insufficient role/);
  await rejects(bv.revokeShare(sh.id), 'an editor cannot end a share', /Insufficient role/);
  gv = await as(ownerKf);
  e = gv.entries.get(eid)!;
  {
    const { id, ver, scopeId, ...data } = e, hk = gv.keys.get(scopeId)!;
    await rejects(api.call('POST', '/api/nodes/batch', { ops: [{ op: 'put', id, scope_id: scopeId, kind: 'entry', ver, kv: hk.version, ct: await C.seal(hk, `node:${id}`, { ...data, title: 'No copy' }) }] }),
      'a shared entry cannot be saved without its copy for the share', /shared by email/);
  }
  const api2 = [...gv.templates.values()].find((t) => t.name === 'API key')!;
  const kf = api2.versions[0].fields.find((x) => x.label === 'Key')!.id;
  const eid2 = await gv.saveEntry({ id: '', folderId: hosting, title: 'CDN token', templateId: api2.id, templateVersion: 1, values: { [kf]: 'tok-1' }, status: { state: 'ok', by: gv.me.userId, at: Date.now() }, order: 1 }, []);
  await gv.load();
  let s2 = await signIn(g);
  ok(s2.items.length === 2 && s2.items.some((i) => i.head.title === 'Production FTP') && s2.items.some((i) => i.id === eid2), "an entry added to the shared folder is shared too; the editor's rename arrived");
  ok(!(await api.call('GET', '/api/audit')).audit.some((a: any) => a.action.startsWith('share.') && JSON.stringify(a).includes('tok-1')) && (await api.call('GET', '/api/audit')).audit.some((a: any) => a.action === 'share.reveal'),
    'opening a secret is written to the audit log');

  // folder key rotation keeps the share readable for members
  const atlanticScope = gv.folders.get(atlantic)!.scopeId;
  await gv.rotateScope(atlanticScope); await gv.load();
  {
    const w = (await api.call('GET', '/api/shares')).wraps.find((x: any) => x.scope_id === atlanticScope), ak = gv.keys.get(atlanticScope)!;
    ok(ak.version === 2 && w.key_version === 2 && (await C.open(ak, `share:${g.id}`, w.wrapped)).k === P.b64(gv.shares[0].key!.raw), 'after a folder key is rotated the share key is sealed with the new one');
  }
  e = gv.entries.get(eid2)!;
  await gv.saveEntry({ ...e, values: { [kf]: 'tok-2' } }, ['Key']); await gv.load();
  ok((await reveal(s2, eid2, kf)) === 'tok-2', 'and edits keep reaching the guest');

  // an entry moved out of the shared folder leaves the share
  await gv.moveEntry(gv.entries.get(eid2)!, finance); await gv.load();
  await rejects(reveal(s2, eid2, kf), 'an entry moved out of the shared folder is no longer served', /Not found/);
  s2 = await signIn(g);
  ok(s2.items.length === 1 && s2.items[0].id === eid, 'and is gone from the listing');

  // one entry shared on its own
  const one = await gv.createShare('entry', eid2, 'auditor@example.org', '1h'); await gv.load();
  const g2 = await parse(one.link!);
  let s3 = await signIn(g2);
  ok(s3.items.length === 1 && s3.items[0].head.title === 'CDN token' && s3.items[0].head.folder === 'Finance' && (await reveal(s3, eid2, kf)) === 'tok-2', 'a single entry can be shared; the guest sees only that entry');
  await rejects(reveal(s3, eid, pw), "one share's session does not open another share's entries", /Not found/);
  await gv.moveEntry(gv.entries.get(eid2)!, payrollEarly); await gv.load();
  const moved = gv.shares.find((x) => x.id === g2.id)!;
  ok(moved.scopeId === gv.folders.get(payrollEarly)!.scopeId && !!moved.key && (await reveal(s3, eid2, kf)) === 'tok-2', 'the share follows its entry to another folder');
  await gv.deleteEntry(gv.entries.get(eid2)!); await gv.load();
  await rejects(post('/api/share/info', { id: g2.id, auth: g2.auth }), 'deleting the entry ends its share', /not valid/);
  const gone = gv.shares.find((x) => x.id === g2.id)!;
  ok(gone.endReason === 'deleted' && gv.viewsOf(gone) === 2 && gv.seenThroughEnded(eid2).length === 1, 'the ended share keeps its view count, so the sharer knows what to change');
  await gv.forgetShare(g2.id); await gv.load();
  ok(!gv.shares.some((x) => x.id === g2.id), 'an ended share can be dismissed');

  // isolation, revocation, expiry
  await as(second.ownerKf);
  await rejects(api.call('POST', `/api/shares/${g.id}/revoke`, {}), 'another workspace cannot end a foreign share', /Not found/);
  ok((await api.call('GET', '/api/shares')).shares.length === 0, 'another workspace does not see it either');
  gv = await as(ownerKf);
  const temp = await gv.createShare('entry', eid, 'temp@example.org', '1h');
  const g3 = await parse(temp.link!);
  const s4 = await signIn(g3);
  // time cannot be waited out in a test: the row is aged in the local database, as the clock would
  execSync(`npx wrangler d1 execute jsqrt-pass-vault --local --command "UPDATE shares SET expires_at = 1000 WHERE id = '${g3.id}'"`, { stdio: 'ignore' });
  await rejects(reveal(s4, eid, pw), 'a share past its time serves nothing, even to an open session', /session has ended/);
  await rejects(post('/api/share/info', { id: g3.id, auth: g3.auth }), 'and its link stops working', /not valid/);
  await gv.load();
  ok(gv.shares.find((x) => x.id === g3.id)?.endReason === 'expired' && !gv.sharesOfEntry(gv.entries.get(eid)!).some((x) => x.id === g3.id), 'the expired share is ended and its ciphertext removed');
  await gv.revokeShare(g.id); await gv.load();
  await rejects(reveal(s2, eid, pw), 'after revoking, an open session gets nothing', /session has ended/);
  await rejects(post('/api/share/info', { id: g.id, auth: g.auth }), 'and the link is dead', /not valid/);
  ok(gv.sharesOfEntry(gv.entries.get(eid)!).length === 0 && gv.seenThroughEnded(eid).length === 1, 'the entry is no longer shared; that its password was seen stays on record');
  e = gv.entries.get(eid)!;
  await gv.saveEntry({ ...e, title: 'Production FTP (main)', values: { ...e.values, [pw]: 'n3w' } }, ['Title', 'Password']); await gv.load();
  for (const x of gv.shares) await gv.forgetShare(x.id);
  await gv.load();
}

// ---- secure tunnel: someone outside sends text and files in; one address reads them after a code
{
  const P = await import('../shared/proto');
  const T = await import('../web/src/tunnel');
  const { execSync } = await import('node:child_process');
  const post = (path: string, body: unknown) => api.call('POST', path, body, { auth: false });
  const enc = (s: string) => P.enc.encode(s), dec = (u: Uint8Array) => P.dec.decode(u);
  const forgetCode = () => execSync(`npx wrangler d1 execute jsqrt-pass-vault --local --command "DELETE FROM tunnel_codes"`, { stdio: 'ignore' }); // skips the 30 s between codes
  const parse = (link: string) => { const [id, secret] = link.split('/#/t/')[1].split('.'); return T.tunnelLink(id, secret); };
  const file = (name: string, bytes: Uint8Array<ArrayBuffer>) => ({ name, type: 'text/plain', size: bytes.length, read: async (a: number, b: number) => bytes.slice(a, b) });
  const read = async (l: any) => T.readTunnel(l, (await T.requestCode(l)).echo!);

  await rejects(gv.createTunnel('team@example.org', 'Hosting', 'forever' as any), 'a tunnel without an end is refused', /how long/);
  await rejects(gv.createTunnel('nobody', '', '7d'), 'a tunnel needs a reader address', /Bad tunnel/);
  const made = await gv.createTunnel('Team@Example.org', 'Hosting access', '7d');
  const l = await parse(made.link);
  let mine = await gv.loadTunnels();
  ok(mine.length === 1 && mine[0].email === 'team@example.org' && mine[0].link === made.link && mine[0].drops === 0 && made.expiresAt > Date.now() + 6 * 86400000,
    'a member opens a tunnel for 7 days and can copy its link again later');
  const stored = JSON.stringify(await api.call('GET', '/api/tunnels'));
  ok(!stored.includes(l.secret), 'the server keeps the link secret only sealed');

  await rejects(post('/api/tunnel/info', { id: l.id, auth: 'a'.repeat(64) }), 'a tunnel link with the wrong secret is refused', /not valid/);
  const info = await T.tunnelInfo(l);
  ok(info.email === 'team@example.org' && info.label === 'Hosting access' && info.workspace === 'Acme' && info.by === 'Alice A.' && !info.full,
    'the sender is shown, in full, the address that will read');

  await rejects(T.sendDrop(l, info.serverKey, '  ', []), 'an empty delivery is not sent', /Type something/);
  await T.sendDrop(l, info.serverKey, 'Login: admin\nPassword: tunnel-pass-1', []);
  const big = crypto.getRandomValues(new Uint8Array(65536));
  const two = new Uint8Array(P.TUNNEL_CHUNK + 1000); for (let i = 0; i < two.length; i += 65536) two.set(big.subarray(0, Math.min(65536, two.length - i)), i);
  let steps = 0;
  await T.sendDrop(l, info.serverKey, '', [file('keys.txt', enc('ssh-private-key')), file('dump.bin', two)], () => steps++);
  ok(steps === 5, 'a file larger than one piece is sent in pieces, with progress');
  const raw = execSync(`npx wrangler d1 execute jsqrt-pass-vault --local --json --command "SELECT head, escrow, (SELECT group_concat(substr(ct,1,2000)) FROM tunnel_chunks) c FROM tunnel_drops"`, { encoding: 'utf8' });
  ok(!raw.includes('tunnel-pass-1') && !raw.includes('keys.txt') && !raw.includes(P.b64(enc('ssh-private-key'))), 'what the server stores of a delivery has no plaintext: text, file names and file contents are ciphertext');

  await rejects(post('/api/tunnel/verify', { id: l.id, auth: l.auth, code: '000000' }), 'the link alone does not read a tunnel', /expired/);
  const c1 = await T.requestCode(l);
  await rejects(T.readTunnel(l, c1.echo === '000000' ? '000001' : '000000'), 'a wrong code is refused', /Wrong code/);
  const r1 = await T.readTunnel(l, c1.echo!);
  await rejects(T.readTunnel(l, c1.echo!), 'a tunnel code works once', /expired/);
  const textDrop = r1.drops.find((d) => d.head.text)!, fileDrop = r1.drops.find((d) => d.head.files.length)!;
  ok(r1.drops.length === 2 && textDrop.head.text === 'Login: admin\nPassword: tunnel-pass-1', 'after the code the reader decrypts the text');
  const back = await T.readFile(r1.session, fileDrop, 1);
  ok(fileDrop.head.files.map((f) => f.name).join() === 'keys.txt,dump.bin' && dec(await T.readFile(r1.session, fileDrop, 0)) === 'ssh-private-key'
    && back.length === two.length && back.every((x, i) => x === two[i]), 'and downloads the files byte for byte');
  await rejects(T.readFile(C.randomId(32), fileDrop, 0), 'a file is not served without a session', /session has ended/);
  forgetCode();
  const handed = await post('/api/tunnel/verify', { id: l.id, auth: l.auth, code: (await T.requestCode(l)).echo });
  await rejects(P.openWithSecret(P.b64url(crypto.getRandomValues(new Uint8Array(32))), handed.drops[0].id, handed.drops[0].inner), 'what the server hands over after a code still needs the secret from the link');

  // what was received is placed into a template's fields and saved as an entry
  {
    const M = await import('../web/src/mapping');
    const tpls = [...gv.templates.values()].sort((x, y) => (y.name === 'Web login' ? 1 : 0) - (x.name === 'Web login' ? 1 : 0));
    const byName = (n: string) => tpls.find((t) => t.name === n)!;
    const fid = (t: any, label: string) => t.versions[t.versions.length - 1].fields.find((f: any) => f.label === label).id;
    const pairs = M.parsePairs(textDrop.head.text);
    const web = byName('Web login'), m = M.autoMap(web.versions[web.versions.length - 1].fields, pairs);
    ok(pairs.length === 2 && m.values[fid(web, 'Username')] === 'admin' && m.values[fid(web, 'Password')] === 'tunnel-pass-1' && m.used === 2,
      'a login and a password from the client land in the Username and Password fields');
    const ftp = M.parsePairs('FTP host: ftp.site.com\nProtocol: sftp\nPort = 2222\nUser: deploy\nPassword: p:w=1\nhttps://site.com/admin\nCall me before you start'), ft = byName('FTP access');
    const fm = M.autoMap(ft.versions[ft.versions.length - 1].fields, ftp);
    ok(M.bestTemplate(tpls, ftp) === ft && fm.values[fid(ft, 'Host')] === 'ftp.site.com' && fm.values[fid(ft, 'Port')] === '2222' && fm.values[fid(ft, 'Login')] === 'deploy' && fm.values[fid(ft, 'Password')] === 'p:w=1',
      'host, port, user and password choose the FTP template; a password with ":" and "=" stays whole');
    ok(fm.values[fid(ft, 'Notes')] === 'https://site.com/admin\nCall me before you start' && fm.unused.length === 0, 'lines that fit no field go to the notes, as written');
    const api = byName('API key'), am = M.autoMap(api.versions[api.versions.length - 1].fields, M.parsePairs('Stripe API key: sk_live_1\nполе: значення'));
    ok(am.values[fid(api, 'Key')] === 'sk_live_1' && am.values[fid(api, 'Notes')] === 'поле: значення', 'a key is recognised inside a longer label');
    const before = gv.entries.size;
    const newId = await gv.saveEntry({ id: '', folderId: finance, title: 'Hosting access', templateId: web.id, templateVersion: web.versions[web.versions.length - 1].v, values: m.values,
      status: { state: 'ok', by: gv.me.userId, at: Date.now() }, order: 0 }, []);
    await gv.load();
    ok(gv.entries.size === before + 1 && gv.entries.get(newId)!.values[fid(web, 'Password')] === 'tunnel-pass-1' && gv.entries.get(newId)!.folderId === finance, 'the mapped delivery is saved as an ordinary entry in the chosen folder');
    await gv.deleteEntry(gv.entries.get(newId)!); await gv.load();
  }

  // a delivery that was started and not finished is not shown; pieces outside what was declared are refused
  const half = C.randomId(16), hk = await C.importScopeKey(half, 1, crypto.getRandomValues(new Uint8Array(32)));
  await post('/api/tunnel/drop', { id: l.id, auth: l.auth, drop: half, files: [2], size: 10, head: await C.seal(hk, 'head', { text: '', files: [] }), escrow: await P.sealToServer(info.serverKey, half, await P.sealWithSecret(l.secret, half, hk.raw)) });
  await post('/api/tunnel/chunk', { id: l.id, auth: l.auth, drop: half, file: 0, seq: 0, ct: await C.sealBytes(hk, 'file:0:0', enc('x')) });
  await rejects(post('/api/tunnel/chunk', { id: l.id, auth: l.auth, drop: half, file: 0, seq: 2, ct: 'AAAA' }), 'a piece beyond what was declared is refused', /Bad piece/);
  await rejects(post('/api/tunnel/done', { id: l.id, auth: l.auth, drop: half }), 'a delivery with missing pieces cannot be finished', /did not arrive/);
  forgetCode();
  ok((await read(l)).drops.length === 2, 'an unfinished delivery is not shown to the reader');
  await rejects(post('/api/tunnel/drop', { id: l.id, auth: l.auth, drop: C.randomId(16), files: [], size: P.TUNNEL_TOTAL_MAX, head: 'AAAA', escrow: 'AAAA' }), 'a delivery cannot declare more than a tunnel holds', /Too large/);

  mine = await gv.loadTunnels();
  ok(mine[0].drops === 2 && mine[0].dropsTotal === 2 && mine[0].opens === 3 && mine[0].bytes === two.length + 15, 'the member sees how much arrived and how often it was read, not the content');
  const audit = (await api.call('GET', '/api/audit')).audit;
  ok(audit.some((a: any) => a.action === 'tunnel.drop') && audit.some((a: any) => a.action === 'tunnel.open') && audit.some((a: any) => a.action === 'tunnel.badcode'), 'deliveries, readings and wrong codes are in the audit log');

  // an editor opens tunnels too, and sees only their own; another workspace sees neither
  const bv2 = await as(bobKf);
  ok((await bv2.loadTunnels()).length === 0, "an editor does not see another member's tunnel");
  await rejects(bv2.revokeTunnel(l.id), "nor can they close it", /Insufficient role/);
  const bobs = await bv2.createTunnel('bob-inbox@example.org', '', '1h');
  ok((await bv2.loadTunnels()).length === 1, 'any member with an account can open a tunnel');
  gv = await as(ownerKf);
  ok((await gv.loadTunnels()).length === 2, "an admin sees the workspace's tunnels");

  // time limit and closing
  const bl = await parse(bobs.link);
  await T.sendDrop(bl, info.serverKey, 'for bob', []);
  const bs = await read(bl);
  execSync(`npx wrangler d1 execute jsqrt-pass-vault --local --command "UPDATE tunnels SET expires_at = 1000 WHERE id = '${bl.id}'"`, { stdio: 'ignore' });
  await rejects(T.tunnelInfo(bl), 'a tunnel past its time accepts nothing', /not valid/);
  await rejects(post('/api/tunnel/file', { session: bs.session, drop: bs.drops[0].id, file: 0, seq: 0 }), 'and serves nothing, even to an open session', /session has ended/);
  const ended = (await gv.loadTunnels()).find((t) => t.id === bl.id)!;
  ok(ended.endReason === 'expired' && ended.drops === 0 && ended.dropsTotal === 1 && !ended.link, 'the expired tunnel is ended and what it held is deleted');
  await gv.revokeTunnel(l.id);
  await rejects(T.sendDrop(l, info.serverKey, 'late', []), 'a closed tunnel accepts nothing', /not valid/);
  const left = JSON.parse(execSync(`npx wrangler d1 execute jsqrt-pass-vault --local --json --command "SELECT (SELECT COUNT(*) FROM tunnel_drops) d, (SELECT COUNT(*) FROM tunnel_chunks) c, (SELECT COUNT(*) FROM tunnel_sessions) s"`, { encoding: 'utf8' }))[0].results[0];
  ok(left.d === 0 && left.c === 0 && left.s === 0, 'closing deletes the deliveries, the file pieces and the sessions');
  await rejects(gv.forgetTunnel(C.randomId(16)), 'an unknown tunnel cannot be dismissed', /Not found/);
  for (const t of await gv.loadTunnels()) await gv.forgetTunnel(t.id);
  ok((await gv.loadTunnels()).length === 0, 'ended tunnels can be dismissed');
}

// ---- an invite can be withdrawn before it is used
{
  const tok = (await gv.invite('dave@example.com', 'editor', [])).link.split('/').pop();
  const row = (await gv.invites()).find((i: any) => i.email === 'dave@example.com');
  await gv.revokeInvite('dave@example.com', row.created_at);
  const after = await api.call('GET', `/api/invite/check?t=${tok}`, undefined, { auth: false });
  ok(!after.valid && !(await gv.invites()).some((i: any) => i.email === 'dave@example.com'), 'a withdrawn invite is gone from the list and its link no longer validates');
  await rejects(api.call('POST', '/api/invite/redeem', { token: tok, name: 'Dave' }, { auth: false }), 'a withdrawn invite cannot be used to register', /invalid|expired/i);
  await rejects(gv.revokeInvite('dave@example.com', row.created_at), 'withdrawing it twice is refused', /already used or withdrawn/);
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
ok((await gv.revisions(eid)).length === 5, 'revisions survive rotation');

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
  const { movedTo, mailFrom, mailText } = await import('../worker/index');
  ok(JSON.stringify(mailFrom('Vault <vault@jsqrt.com>')) === '{"email":"vault@jsqrt.com","name":"Vault"}' && mailFrom(' a@b.co ') === 'a@b.co', 'the sender is read as a name with an address, or a bare address');
  ok(mailText('<p>A &#38; B invited you.</p><p><a href="https://vault.jsqrt.com/#/invite/tok_1" style="x">Accept invite</a></p><p style="c">Works once.</p>') === 'A & B invited you.\n\nAccept invite: https://vault.jsqrt.com/#/invite/tok_1\n\nWorks once.', 'the plain-text part of an email keeps the link exactly as written');
  ok(mailText('<p>Link: <a href="https://v.example/#/t/a.b">https://v.example/#/t/a.b</a></p>') === 'Link: https://v.example/#/t/a.b', 'a link shown as its own address is written once');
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
ok(big.status === 413, `oversized body is refused (${big.status})`);
api.setIdentity(null);
let limited: any = null, allowed = 0;
for (let i = 0; i < 15 && !limited; i++) {
  try { await api.call('GET', '/api/invite/check?t=x', undefined, { auth: false }); allowed++; } catch (err) { limited = err; }
}
ok(limited instanceof api.ApiError && limited.status === 429 && allowed <= 10, `token endpoints are rate limited per IP (429 after ${allowed} more calls, response signed)`);
const other = await realFetch(BASE + '/api/hello', { headers: { 'X-Nonce': C.randomId(16) } });
ok(other.status === 200, 'other endpoints keep working while one is limited');

console.log(`\n${passed} checks passed`);
