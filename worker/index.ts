/// <reference types="@cloudflare/workers-types" />
import {
  enc, dec, b64, unb64, sha256Hex, randomId, importVerifyKey, importSignKey, sign, verify, keyIdOf,
  reqString, resString, certString, GRACE_MS, INVITE_TTL_MS, REQ_SKEW_MS, type PubJwk,
} from '../shared/proto';

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  SERVER_SIGNING_JWK: string; // secret: private ECDSA P-256 JWK used to sign every API response
  SETUP_TOKEN: string;        // secret: one-time token for creating the owner
  RESEND_API_KEY?: string;    // secret
  MAIL_FROM: string;
  APP_ORIGIN: string;
  RL_GENERAL: RateLimit;   // per IP, every request
  RL_SENSITIVE: RateLimit; // per IP and path, unauthenticated token endpoints
}

type Role = 'owner' | 'admin' | 'editor';
interface Ctx {
  env: Env;
  req: Request;
  url: URL;
  ip: string;
  nonce: string;
  body: string;
  me?: { keyId: string; userId: string; role: Role; name: string };
}
class HttpError extends Error {
  constructor(public status: number, msg: string) { super(msg); }
}
const fail = (status: number, msg: string): never => { throw new HttpError(status, msg); };
const now = () => Date.now();
const ROLE_RANK: Record<Role, number> = { editor: 1, admin: 2, owner: 3 };
const need = (c: Ctx, role: Role) => {
  if (!c.me || ROLE_RANK[c.me.role] < ROLE_RANK[role]) fail(403, 'Insufficient role');
};

// ---------- security headers (applied to every response, API and static) ----------
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  'upgrade-insecure-requests',
  "require-trusted-types-for 'script'",
].join('; ');

function harden(res: Response): Response {
  const r = new Response(res.body, res);
  const h = r.headers;
  h.set('Content-Security-Policy', CSP);
  h.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  h.set('X-Content-Type-Options', 'nosniff');
  h.set('X-Frame-Options', 'DENY');
  h.set('Referrer-Policy', 'no-referrer');
  h.set('Cross-Origin-Opener-Policy', 'same-origin');
  h.set('Cross-Origin-Embedder-Policy', 'require-corp');
  h.set('Cross-Origin-Resource-Policy', 'same-origin');
  h.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()');
  h.set('Cache-Control', 'no-store, max-age=0');
  h.set('Pragma', 'no-cache');
  h.delete('ETag');
  h.delete('Last-Modified');
  return r;
}

// ---------- response signing ----------
let serverKeyCache: { sign: CryptoKey; pub: PubJwk } | null = null; // per-isolate, in memory only
async function serverKey(env: Env) {
  if (!serverKeyCache) {
    const jwk = JSON.parse(env.SERVER_SIGNING_JWK);
    serverKeyCache = { sign: await importSignKey(jwk), pub: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } };
  }
  return serverKeyCache;
}
async function signedJson(c: Ctx, status: number, data: unknown): Promise<Response> {
  const body = JSON.stringify(data);
  const sk = await serverKey(c.env);
  const sig = await sign(sk.sign, resString(c.nonce, status, await sha256Hex(body)));
  return new Response(body, { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Vault-Sig': sig } });
}

// ---------- auth ----------
async function audit(c: Ctx, action: string, target = '') {
  await c.env.DB.prepare('INSERT INTO audit (ts,user_id,key_id,ip,action,target) VALUES (?,?,?,?,?,?)')
    .bind(now(), c.me?.userId ?? null, c.me?.keyId ?? null, c.ip, action, target).run();
}

async function authenticate(c: Ctx) {
  const h = c.req.headers;
  const keyId = h.get('X-Key-Id'), ts = h.get('X-Ts'), sig = h.get('X-Sig');
  if (!keyId || !ts || !sig) fail(401, 'Missing signature');
  if (!/^[0-9a-f]{24}$/.test(keyId!) || !/^[0-9a-f]{32}$/.test(c.nonce)) fail(401, 'Bad headers');
  if (Math.abs(now() - Number(ts)) > REQ_SKEW_MS) fail(401, 'Clock skew');
  const row = await c.env.DB.prepare(
    `SELECT k.id, k.public_jwk, k.status kstatus, k.last_ip, k.last_seen, k.first_ip, u.id uid, u.role, u.name, u.status ustatus
     FROM keys k JOIN users u ON u.id = k.user_id WHERE k.id = ?`).bind(keyId).first<any>();
  if (!row) fail(401, 'Unknown key');
  if (row.kstatus !== 'active' || row.ustatus === 'blocked') fail(403, 'Key blocked');
  const pub = await importVerifyKey(JSON.parse(row.public_jwk));
  const msg = reqString(c.req.method, c.url.pathname + c.url.search, ts!, c.nonce, await sha256Hex(c.body));
  if (!(await verify(pub, sig!, msg))) fail(401, 'Bad signature');
  // replay protection
  const ins = await c.env.DB.prepare('INSERT OR IGNORE INTO nonces (nonce, exp) VALUES (?, ?)')
    .bind(c.nonce, now() + 2 * REQ_SKEW_MS).run();
  if (!ins.meta.changes) fail(401, 'Replay');
  if (Math.random() < 0.05) await c.env.DB.prepare('DELETE FROM nonces WHERE exp < ?').bind(now()).run();
  if (row.last_ip !== c.ip || !row.last_seen || now() - row.last_seen > 60_000 || !row.first_ip) {
    await c.env.DB.prepare('UPDATE keys SET last_ip = ?, last_seen = ?, first_ip = COALESCE(first_ip, ?) WHERE id = ?')
      .bind(c.ip, now(), c.ip, keyId).run();
  }
  c.me = { keyId: keyId!, userId: row.uid, role: row.role, name: row.name };
}

// ---------- helpers ----------
const json = <T = any>(c: Ctx): T => { try { return JSON.parse(c.body || '{}'); } catch { return fail(400, 'Bad JSON'); } };
const isId = (s: unknown) => typeof s === 'string' && /^[0-9a-f]{16,64}$/.test(s);
const isB64 = (s: unknown, max = 2_000_000) => typeof s === 'string' && s.length <= max && /^[A-Za-z0-9+/=]*$/.test(s);
const isPub = (j: any): j is PubJwk => j && j.kty === 'EC' && j.crv === 'P-256' && typeof j.x === 'string' && typeof j.y === 'string';
const emailOk = (e: unknown) => typeof e === 'string' && e.length < 200 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

async function holdsScope(c: Ctx, scopeId: string): Promise<boolean> {
  const r = await c.env.DB.prepare('SELECT 1 FROM grants WHERE scope_id = ? AND key_id = ?').bind(scopeId, c.me!.keyId).first();
  return !!r;
}
async function activeOwnerKeys(env: Env): Promise<string[]> {
  const r = await env.DB.prepare(`SELECT k.id FROM keys k JOIN users u ON u.id = k.user_id WHERE u.role = 'owner' AND k.status = 'active'`).all<any>();
  return r.results.map((x) => x.id);
}
async function verifyCert(env: Env, cert: string, userId: string, keyId: string, role: string, isRecovery: boolean, issuerKeyId: string) {
  const iss = await env.DB.prepare(`SELECT k.public_jwk FROM keys k JOIN users u ON u.id=k.user_id WHERE k.id=? AND u.role='owner' AND k.status='active'`).bind(issuerKeyId).first<any>();
  if (!iss) fail(400, 'Issuer is not an active owner key');
  const ok = await verify(await importVerifyKey(JSON.parse(iss.public_jwk)), cert, certString(userId, keyId, role, isRecovery));
  if (!ok) fail(400, 'Bad certificate');
}

const escHtml = (s: string) => s.replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);

async function sendInviteEmail(env: Env, to: string, link: string, inviter: string) {
  if (!env.RESEND_API_KEY) return false;
  const html = `<div style="font-family:system-ui,sans-serif;font-size:15px;color:#0D0D0D;line-height:1.6">
<p>${escHtml(inviter)} invited you to the Vault workspace.</p>
<p><a href="${link}" style="display:inline-block;background:#0D0D0D;color:#fff;padding:12px 20px;border-radius:999px;text-decoration:none">Accept invite</a></p>
<p style="color:#6B6B6B;font-size:13px">The link works once and expires in 24 hours. After you register, the workspace owner will hand you your key file directly.</p></div>`;
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject: 'Your invite to Vault', html }),
  });
  return r.ok;
}

// ---------- routes ----------
type Handler = (c: Ctx, p: Record<string, string>) => Promise<unknown>;
const routes: { m: string; re: RegExp; keys: string[]; auth: boolean; h: Handler }[] = [];
function route(m: string, path: string, auth: boolean, h: Handler) {
  const keys: string[] = [];
  const re = new RegExp('^' + path.replace(/:(\w+)/g, (_, k) => (keys.push(k), '([0-9a-f]{16,64})')) + '$');
  routes.push({ m, re, keys, auth, h });
}

route('GET', '/api/hello', false, async (c) => {
  const setup = await c.env.DB.prepare(`SELECT v FROM meta WHERE k='setup_done'`).first();
  return { setup: !!setup, serverKey: (await serverKey(c.env)).pub, time: now() };
});

route('POST', '/api/setup', false, async (c) => {
  const b = json(c);
  const t1 = enc.encode(String(b.token ?? '')), t2 = enc.encode(c.env.SETUP_TOKEN || '');
  if (!c.env.SETUP_TOKEN || t1.length !== t2.length || !(crypto.subtle as any).timingSafeEqual(t1, t2)) fail(403, 'Invalid setup token');
  if (await c.env.DB.prepare(`SELECT 1 FROM meta WHERE k='setup_done'`).first()) fail(409, 'Already set up');
  if (!emailOk(b.email) || typeof b.name !== 'string' || !b.name.trim()) fail(400, 'Name and email required');
  const { owner, recovery, dir } = b;
  if (!isPub(owner?.publicJwk) || !isPub(recovery?.publicJwk) || !isId(dir?.id)) fail(400, 'Bad keys');
  if (!isId(b.userId)) fail(400, 'Bad user id');
  const userId: string = b.userId;
  const ownerKid = await keyIdOf(owner.publicJwk), recKid = await keyIdOf(recovery.publicJwk);
  const ownerPub = await importVerifyKey(owner.publicJwk);
  if (!(await verify(ownerPub, owner.cert, certString(userId, ownerKid, 'owner', false)))) fail(400, 'Bad owner cert (userId must match)');
  if (!(await verify(ownerPub, recovery.cert, certString(userId, recKid, 'owner', true)))) fail(400, 'Bad recovery cert');
  const wraps: Record<string, string> = dir.grants ?? {};
  if (!isB64(wraps[ownerKid]) || !isB64(wraps[recKid]) || !isB64(dir.templatesCt ?? '')) fail(400, 'Dir grants missing');
  const db = c.env.DB, t = now();
  const stmts = [
    db.prepare(`INSERT INTO meta (k,v) VALUES ('setup_done', ?)`).bind(String(t)),
    db.prepare(`INSERT INTO meta (k,v) VALUES ('dir_scope', ?)`).bind(dir.id),
    db.prepare(`INSERT INTO users (id,email,name,role,status,created_at) VALUES (?,?,?,?,?,?)`).bind(userId, b.email.toLowerCase(), b.name.trim().slice(0, 80), 'owner', 'active', t),
    db.prepare(`INSERT INTO keys (id,user_id,public_jwk,cert,issuer_key_id,label,is_recovery,status,created_at) VALUES (?,?,?,?,?,?,0,'active',?)`)
      .bind(ownerKid, userId, JSON.stringify(owner.publicJwk), owner.cert, ownerKid, String(b.label || 'Owner device').slice(0, 60), t),
    db.prepare(`INSERT INTO keys (id,user_id,public_jwk,cert,issuer_key_id,label,is_recovery,status,created_at) VALUES (?,?,?,?,?,?,1,'active',?)`)
      .bind(recKid, userId, JSON.stringify(recovery.publicJwk), recovery.cert, ownerKid, 'Recovery key', t),
    db.prepare(`INSERT INTO scopes (id,kind,key_version) VALUES (?, 'dir', 1)`).bind(dir.id),
    db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) VALUES (?,?,1,?)`).bind(dir.id, ownerKid, wraps[ownerKid]),
    db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) VALUES (?,?,1,?)`).bind(dir.id, recKid, wraps[recKid]),
  ];
  for (const n of dir.nodes ?? []) {
    if (!isId(n.id) || !['folder', 'template'].includes(n.kind) || !isB64(n.ct)) fail(400, 'Bad node');
    stmts.push(db.prepare(`INSERT INTO nodes (id,scope_id,kind,ver,ct) VALUES (?,?,?,1,?)`).bind(n.id, dir.id, n.kind, n.ct));
  }
  await db.batch(stmts);
  c.me = { keyId: ownerKid, userId, role: 'owner', name: b.name };
  await audit(c, 'setup');
  return { userId, keyId: ownerKid, recoveryKeyId: recKid };
});

route('GET', '/api/invite/check', false, async (c) => {
  const t = c.url.searchParams.get('t') || '';
  const inv = await c.env.DB.prepare('SELECT email, expires_at, used_at FROM invites WHERE token_hash = ?').bind(await sha256Hex(t)).first<any>();
  return { valid: !!inv && !inv.used_at && inv.expires_at > now(), email: inv?.email ?? null };
});

route('POST', '/api/invite/redeem', false, async (c) => {
  const b = json(c);
  const name = String(b.name || '').trim().slice(0, 80);
  if (!name) fail(400, 'Name required');
  const th = await sha256Hex(String(b.token || ''));
  const inv = await c.env.DB.prepare('SELECT * FROM invites WHERE token_hash = ?').bind(th).first<any>();
  if (!inv || inv.used_at || inv.expires_at < now()) fail(410, 'Invite is invalid or expired');
  const existing = await c.env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(inv.email).first<any>();
  if (existing) fail(409, 'User already exists');
  const used = await c.env.DB.prepare('UPDATE invites SET used_at = ? WHERE token_hash = ? AND used_at IS NULL').bind(now(), th).run();
  if (!used.meta.changes) fail(410, 'Invite already used');
  const id = randomId();
  await c.env.DB.prepare(`INSERT INTO users (id,email,name,role,status,initial_scopes,created_at) VALUES (?,?,?,?, 'pending_key', ?, ?)`)
    .bind(id, inv.email, name, inv.role, inv.scopes, now()).run();
  await audit(c, 'invite.redeem', inv.email);
  return { ok: true };
});

route('GET', '/api/me', true, async (c) => {
  const owners = await c.env.DB.prepare(
    `SELECT k.id, k.public_jwk, k.cert, k.is_recovery, k.issuer_key_id, k.user_id FROM keys k JOIN users u ON u.id=k.user_id WHERE u.role='owner'`).all<any>();
  const dir = await c.env.DB.prepare(`SELECT v FROM meta WHERE k='dir_scope'`).first<any>();
  return { me: c.me, dirScope: dir?.v, ownerKeys: owners.results };
});

route('GET', '/api/sync', true, async (c) => {
  const db = c.env.DB;
  const scopes = await db.prepare(
    `SELECT s.id, s.kind, s.key_version, g.wrapped, g.key_version gver FROM grants g JOIN scopes s ON s.id = g.scope_id WHERE g.key_id = ?`).bind(c.me!.keyId).all<any>();
  const nodes = await db.prepare(
    `SELECT n.id, n.scope_id, n.kind, n.ver, n.ct FROM nodes n JOIN grants g ON g.scope_id = n.scope_id AND g.key_id = ? WHERE n.deleted = 0`).bind(c.me!.keyId).all<any>();
  const users = await db.prepare(`SELECT id, name, role FROM users`).all<any>();
  return { scopes: scopes.results, nodes: nodes.results, users: users.results };
});

route('POST', '/api/nodes/batch', true, async (c) => {
  const b = json(c);
  const db = c.env.DB, me = c.me!;
  const stmts: D1PreparedStatement[] = [];
  const held = new Map<string, boolean>();
  const holds = async (s: string) => { if (!held.has(s)) held.set(s, await holdsScope(c, s)); return held.get(s)!; };
  const ownerKeys = await activeOwnerKeys(c.env);
  const dirScope = (await db.prepare(`SELECT v FROM meta WHERE k='dir_scope'`).first<any>())?.v;

  for (const s of b.newScopes ?? []) {
    need(c, 'admin');
    if (!isId(s.id)) fail(400, 'Bad scope id');
    const grants: Record<string, string> = s.grants ?? {};
    if (!grants[me.keyId]) fail(400, 'Creator must hold the new scope');
    for (const ok of ownerKeys) if (!isB64(grants[ok])) fail(400, 'Every scope must be wrapped for all owner keys');
    stmts.push(db.prepare(`INSERT INTO scopes (id,kind,key_version) VALUES (?, 'folder', 1)`).bind(s.id));
    for (const [kid, w] of Object.entries(grants)) {
      if (!isId(kid) || !isB64(w)) fail(400, 'Bad grant');
      stmts.push(db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) SELECT ?,?,1,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=? AND status='active')`).bind(s.id, kid, w, kid));
    }
    held.set(s.id, true);
  }

  const keyVer = new Map<string, number>();
  const touched: string[] = [];
  for (const op of b.ops ?? []) {
    if (!isId(op.id)) fail(400, 'Bad id');
    const cur = await db.prepare('SELECT scope_id, kind, ver, deleted FROM nodes WHERE id = ?').bind(op.id).first<any>();
    if (op.op === 'put') {
      if (!isId(op.scope_id) || !isB64(op.ct) || !['folder', 'entry', 'template'].includes(op.kind)) fail(400, 'Bad node');
      if (op.kind !== 'entry') { need(c, 'admin'); if (op.scope_id !== dirScope) fail(400, 'Folders and templates live in the directory scope'); }
      if (op.kind === 'entry' && op.scope_id === dirScope) fail(400, 'Entries live in folder scopes');
      if (!(await holds(op.scope_id))) fail(403, 'No access to target folder');
      // A tab that still holds the pre-rotation key must not write ciphertext nobody else can open.
      if (!keyVer.has(op.scope_id)) keyVer.set(op.scope_id, (await db.prepare('SELECT key_version FROM scopes WHERE id=?').bind(op.scope_id).first<any>())?.key_version ?? 1);
      if (op.kv !== keyVer.get(op.scope_id)) fail(409, 'Folder key was rotated — reload');
      if (cur) {
        if (cur.kind !== op.kind) fail(400, 'Kind mismatch');
        if (cur.ver !== op.ver) fail(409, 'Changed by someone else — reload');
        if (cur.scope_id !== op.scope_id && !(await holds(cur.scope_id))) fail(403, 'No access to source folder');
        stmts.push(db.prepare('UPDATE nodes SET scope_id=?, ct=?, ver=ver+1, deleted=0 WHERE id=? AND ver=?').bind(op.scope_id, op.ct, op.id, op.ver));
        if (cur.scope_id !== op.scope_id) {
          // moving an entry: client re-encrypted its revisions for the new scope
          for (const r of op.movedRevisions ?? []) {
            if (!isId(r.id) || !isB64(r.ct)) fail(400, 'Bad revision');
            stmts.push(db.prepare('UPDATE revisions SET scope_id=?, ct=? WHERE id=? AND node_id=?').bind(op.scope_id, r.ct, r.id, op.id));
          }
        }
      } else {
        if (op.ver !== 0) fail(409, 'Node does not exist');
        stmts.push(db.prepare('INSERT INTO nodes (id,scope_id,kind,ver,ct) VALUES (?,?,?,1,?)').bind(op.id, op.scope_id, op.kind, op.ct));
      }
      if (op.rev) {
        const r = op.rev;
        if (!isId(r.id) || !isB64(r.ct)) fail(400, 'Bad revision');
        if (r.mergeInto) {
          const last = await db.prepare('SELECT id, author_user FROM revisions WHERE node_id=? ORDER BY seq DESC LIMIT 1').bind(op.id).first<any>();
          if (!last || last.id !== r.mergeInto || last.author_user !== me.userId) fail(400, 'Can only merge into your own latest revision');
          stmts.push(db.prepare('UPDATE revisions SET ct=?, scope_id=? WHERE id=?').bind(r.ct, op.scope_id, r.mergeInto));
        } else {
          stmts.push(db.prepare(`INSERT INTO revisions (id,node_id,scope_id,author_user,seq,ct) VALUES (?,?,?,?, COALESCE((SELECT MAX(seq) FROM revisions WHERE node_id=?),0)+1, ?)`)
            .bind(r.id, op.id, op.scope_id, me.userId, op.id, r.ct));
        }
      }
      touched.push(`${op.kind}:${op.id}`);
    } else if (op.op === 'delete') {
      if (!cur) fail(404, 'Not found');
      if (cur.kind !== 'entry') need(c, 'admin');
      if (!(await holds(cur.scope_id))) fail(403, 'No access');
      if (cur.ver !== op.ver) fail(409, 'Changed by someone else — reload');
      stmts.push(db.prepare('UPDATE nodes SET deleted=1, ver=ver+1 WHERE id=?').bind(op.id));
      touched.push(`delete:${cur.kind}:${op.id}`);
    } else fail(400, 'Bad op');
  }
  if (stmts.length) await db.batch(stmts);
  for (const t of touched) await audit(c, 'node.write', t);
  return { ok: true };
});

route('GET', '/api/nodes/:id/revisions', true, async (c, p) => {
  const n = await c.env.DB.prepare('SELECT scope_id FROM nodes WHERE id=?').bind(p.id).first<any>();
  if (!n || !(await holdsScope(c, n.scope_id))) fail(404, 'Not found');
  const r = await c.env.DB.prepare('SELECT id, seq, author_user, scope_id, ct FROM revisions WHERE node_id=? ORDER BY seq DESC').bind(p.id).all<any>();
  return { revisions: r.results };
});

route('GET', '/api/directory', true, async (c) => {
  const users = await c.env.DB.prepare('SELECT id, email, name, role, status, initial_scopes, created_at FROM users ORDER BY created_at').all<any>();
  const keys = await c.env.DB.prepare(
    'SELECT id, user_id, public_jwk, cert, issuer_key_id, label, is_recovery, status, first_ip, last_ip, created_at, last_seen, blocked_at FROM keys ORDER BY created_at').all<any>();
  const showIps = ROLE_RANK[c.me!.role] >= ROLE_RANK.admin;
  return {
    users: users.results.map((u) => (showIps ? u : { id: u.id, name: u.name, role: u.role, status: u.status })),
    keys: keys.results.map((k) => (showIps ? k : { id: k.id, user_id: k.user_id, public_jwk: k.public_jwk, cert: k.cert, issuer_key_id: k.issuer_key_id, is_recovery: k.is_recovery, status: k.status })),
  };
});

route('GET', '/api/scopes/:id/holders', true, async (c, p) => {
  need(c, 'admin');
  const r = await c.env.DB.prepare(
    `SELECT g.key_id, k.user_id, k.status FROM grants g JOIN keys k ON k.id=g.key_id WHERE g.scope_id=?`).bind(p.id).all<any>();
  return { holders: r.results };
});

route('POST', '/api/grants', true, async (c) => {
  need(c, 'admin');
  const b = json(c);
  const stmts: D1PreparedStatement[] = [];
  for (const g of b.grants ?? []) {
    if (!isId(g.scope_id) || !isId(g.key_id) || !isB64(g.wrapped) || !Number.isInteger(g.key_version)) fail(400, 'Bad grant');
    if (!(await holdsScope(c, g.scope_id))) fail(403, 'You do not hold this folder');
    const s = await c.env.DB.prepare('SELECT key_version FROM scopes WHERE id=?').bind(g.scope_id).first<any>();
    if (!s || s.key_version !== g.key_version) fail(409, 'Folder key was rotated — reload');
    const k = await c.env.DB.prepare(`SELECT status FROM keys WHERE id=?`).bind(g.key_id).first<any>();
    if (!k || k.status !== 'active') fail(400, 'Target key not active');
    stmts.push(c.env.DB.prepare('INSERT OR REPLACE INTO grants (scope_id,key_id,key_version,wrapped) VALUES (?,?,?,?)').bind(g.scope_id, g.key_id, g.key_version, g.wrapped));
  }
  if (b.requestId && isId(b.requestId)) stmts.push(c.env.DB.prepare(`UPDATE access_requests SET status='granted' WHERE id=?`).bind(b.requestId));
  if (stmts.length) await c.env.DB.batch(stmts);
  await audit(c, 'grant.add', `${(b.grants ?? []).length} grants`);
  return { ok: true };
});

route('POST', '/api/grants/revoke', true, async (c) => {
  need(c, 'admin');
  const b = json(c);
  if (!isId(b.userId) || !Array.isArray(b.scopeIds)) fail(400, 'Bad request');
  const u = await c.env.DB.prepare('SELECT role FROM users WHERE id=?').bind(b.userId).first<any>();
  if (!u || u.role === 'owner') fail(400, 'Cannot revoke owner access');
  const keys = (await c.env.DB.prepare('SELECT id FROM keys WHERE user_id=?').bind(b.userId).all<any>()).results.map((k) => k.id);
  const stmts: D1PreparedStatement[] = [];
  for (const s of b.scopeIds) {
    if (!isId(s) || !(await holdsScope(c, s))) fail(403, 'You do not hold this folder');
    for (const k of keys) {
      stmts.push(c.env.DB.prepare('DELETE FROM grants WHERE scope_id=? AND key_id=?').bind(s, k));
      stmts.push(c.env.DB.prepare('INSERT OR IGNORE INTO rotations (scope_id,reason_key_id,due_at) VALUES (?,?,?)').bind(s, k, now() + GRACE_MS));
    }
  }
  if (stmts.length) await c.env.DB.batch(stmts);
  await audit(c, 'grant.revoke', b.userId);
  return { ok: true };
});

route('GET', '/api/rotations', true, async (c) => {
  const r = await c.env.DB.prepare(
    `SELECT r.scope_id, r.reason_key_id, r.due_at, k.user_id FROM rotations r LEFT JOIN keys k ON k.id=r.reason_key_id WHERE r.done_at IS NULL ORDER BY r.due_at`).all<any>();
  return { rotations: r.results };
});

route('GET', '/api/scopes/:id/dump', true, async (c, p) => {
  need(c, 'admin');
  if (!(await holdsScope(c, p.id))) fail(403, 'You do not hold this folder');
  const nodes = await c.env.DB.prepare('SELECT id, kind, ver, ct FROM nodes WHERE scope_id=?').bind(p.id).all<any>();
  const revs = await c.env.DB.prepare('SELECT id, node_id, ct FROM revisions WHERE scope_id=?').bind(p.id).all<any>();
  const holders = await c.env.DB.prepare(`SELECT g.key_id FROM grants g JOIN keys k ON k.id=g.key_id WHERE g.scope_id=? AND k.status='active'`).bind(p.id).all<any>();
  const s = await c.env.DB.prepare('SELECT key_version FROM scopes WHERE id=?').bind(p.id).first<any>();
  return { keyVersion: s?.key_version, nodes: nodes.results, revisions: revs.results, holders: holders.results.map((h) => h.key_id) };
});

route('POST', '/api/scopes/:id/rotate', true, async (c, p) => {
  need(c, 'admin');
  const b = json(c);
  const db = c.env.DB;
  if (!(await holdsScope(c, p.id))) fail(403, 'You do not hold this folder');
  const s = await db.prepare('SELECT key_version FROM scopes WHERE id=?').bind(p.id).first<any>();
  if (!s || b.fromVersion !== s.key_version) fail(409, 'Rotated by someone else — reload');
  const nodeCount = (await db.prepare('SELECT COUNT(*) n FROM nodes WHERE scope_id=?').bind(p.id).first<any>()).n;
  const revCount = (await db.prepare('SELECT COUNT(*) n FROM revisions WHERE scope_id=?').bind(p.id).first<any>()).n;
  if ((b.nodes ?? []).length !== nodeCount || (b.revisions ?? []).length !== revCount) fail(409, 'Content changed — reload and retry');
  const grants: Record<string, string> = b.grants ?? {};
  for (const ok of await activeOwnerKeys(c.env)) if (!isB64(grants[ok])) fail(400, 'Missing owner grant');
  const v = s.key_version + 1;
  const stmts: D1PreparedStatement[] = [
    db.prepare('UPDATE scopes SET key_version=? WHERE id=?').bind(v, p.id),
    db.prepare('DELETE FROM grants WHERE scope_id=?').bind(p.id),
  ];
  for (const [kid, w] of Object.entries(grants)) {
    if (!isId(kid) || !isB64(w)) fail(400, 'Bad grant');
    stmts.push(db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=? AND status='active')`).bind(p.id, kid, v, w, kid));
  }
  for (const n of b.nodes) { if (!isId(n.id) || !isB64(n.ct)) fail(400, 'Bad node'); stmts.push(db.prepare('UPDATE nodes SET ct=?, ver=ver+1 WHERE id=? AND scope_id=?').bind(n.ct, n.id, p.id)); }
  for (const r of b.revisions) { if (!isId(r.id) || !isB64(r.ct)) fail(400, 'Bad revision'); stmts.push(db.prepare('UPDATE revisions SET ct=? WHERE id=? AND scope_id=?').bind(r.ct, r.id, p.id)); }
  stmts.push(db.prepare('UPDATE rotations SET done_at=? WHERE scope_id=? AND done_at IS NULL').bind(now(), p.id));
  await db.batch(stmts);
  await audit(c, 'scope.rotate', p.id);
  return { ok: true, keyVersion: v };
});

route('POST', '/api/invites', true, async (c) => {
  need(c, 'owner');
  const b = json(c);
  if (!emailOk(b.email) || !['admin', 'editor'].includes(b.role)) fail(400, 'Email and role required');
  const scopes = (Array.isArray(b.scopes) ? b.scopes : []).filter(isId).slice(0, 500);
  const email = b.email.toLowerCase();
  if (await c.env.DB.prepare('SELECT 1 FROM users WHERE email=?').bind(email).first()) fail(409, 'This person is already a member');
  const token = b64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  await c.env.DB.prepare('INSERT INTO invites (token_hash,email,role,scopes,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?)')
    .bind(await sha256Hex(token), email, b.role, JSON.stringify(scopes), c.me!.userId, now(), now() + INVITE_TTL_MS).run();
  const link = `${c.env.APP_ORIGIN}/#/invite/${token}`;
  const sent = await sendInviteEmail(c.env, email, link, c.me!.name);
  await audit(c, 'invite.create', email);
  return { ok: true, sent, link: sent ? null : link };
});

route('GET', '/api/invites', true, async (c) => {
  need(c, 'owner');
  const r = await c.env.DB.prepare('SELECT email, role, created_at, expires_at, used_at FROM invites WHERE used_at IS NULL AND expires_at > ? ORDER BY created_at DESC').bind(now()).all<any>();
  return { invites: r.results };
});

route('POST', '/api/keys', true, async (c) => {
  need(c, 'owner');
  const b = json(c);
  if (!isId(b.userId) || !isPub(b.publicJwk) || !isB64(b.cert, 200)) fail(400, 'Bad key');
  const u = await c.env.DB.prepare('SELECT role, status FROM users WHERE id=?').bind(b.userId).first<any>();
  if (!u || u.status === 'blocked') fail(400, 'User not found or blocked');
  const kid = await keyIdOf(b.publicJwk);
  await verifyCert(c.env, b.cert, b.userId, kid, u.role, false, c.me!.keyId);
  const db = c.env.DB;
  const stmts: D1PreparedStatement[] = [
    db.prepare(`INSERT INTO keys (id,user_id,public_jwk,cert,issuer_key_id,label,is_recovery,status,created_at) VALUES (?,?,?,?,?,?,0,'active',?)`)
      .bind(kid, b.userId, JSON.stringify(b.publicJwk), b.cert, c.me!.keyId, String(b.label || '').slice(0, 60), now()),
    db.prepare(`UPDATE users SET status='active' WHERE id=?`).bind(b.userId),
  ];
  for (const g of b.grants ?? []) {
    if (!isId(g.scope_id) || !isB64(g.wrapped)) fail(400, 'Bad grant');
    if (!(await holdsScope(c, g.scope_id))) fail(403, 'You do not hold a folder you tried to share');
    const s = await db.prepare('SELECT key_version FROM scopes WHERE id=?').bind(g.scope_id).first<any>();
    if (!s) fail(400, 'Unknown folder');
    stmts.push(db.prepare('INSERT OR REPLACE INTO grants (scope_id,key_id,key_version,wrapped) VALUES (?,?,?,?)').bind(g.scope_id, kid, s.key_version, g.wrapped));
  }
  await db.batch(stmts);
  await audit(c, 'key.create', `${b.userId}:${kid}`);
  return { ok: true, keyId: kid };
});

route('POST', '/api/keys/:id/block', true, async (c, p) => {
  need(c, 'owner');
  if (p.id === c.me!.keyId) fail(400, 'You cannot block the key you are using');
  const k = await c.env.DB.prepare('SELECT k.user_id, k.status, u.role FROM keys k JOIN users u ON u.id=k.user_id WHERE k.id=?').bind(p.id).first<any>();
  if (!k) fail(404, 'Not found');
  const scopes = (await c.env.DB.prepare('SELECT scope_id FROM grants WHERE key_id=?').bind(p.id).all<any>()).results;
  const stmts: D1PreparedStatement[] = [
    c.env.DB.prepare(`UPDATE keys SET status='blocked', blocked_at=? WHERE id=?`).bind(now(), p.id),
    c.env.DB.prepare('DELETE FROM grants WHERE key_id=?').bind(p.id),
  ];
  // Every blocked key, the owner's included, may have kept folder keys: queue a 14-day rotation window.
  for (const s of scopes) stmts.push(c.env.DB.prepare('INSERT OR IGNORE INTO rotations (scope_id,reason_key_id,due_at) VALUES (?,?,?)').bind(s.scope_id, p.id, now() + GRACE_MS));
  const others = await c.env.DB.prepare(`SELECT COUNT(*) n FROM keys WHERE user_id=? AND status='active' AND id<>?`).bind(k.user_id, p.id).first<any>();
  if (!others.n && k.role !== 'owner') stmts.push(c.env.DB.prepare(`UPDATE users SET status='blocked' WHERE id=?`).bind(k.user_id));
  await c.env.DB.batch(stmts);
  await audit(c, 'key.block', p.id);
  return { ok: true };
});

route('POST', '/api/requests', true, async (c) => {
  const b = json(c);
  if (!isId(b.scopeId) || !isB64(b.ct, 20000)) fail(400, 'Bad request');
  const scope = await c.env.DB.prepare('SELECT kind FROM scopes WHERE id=?').bind(b.scopeId).first<any>();
  if (!scope || scope.kind !== 'folder') fail(404, 'Folder not found');
  const open = await c.env.DB.prepare(`SELECT 1 FROM access_requests WHERE user_id=? AND scope_id=? AND status='open'`).bind(c.me!.userId, b.scopeId).first();
  if (open) fail(409, 'Request already pending');
  const mine = await c.env.DB.prepare(`SELECT COUNT(*) n FROM access_requests WHERE user_id=? AND status='open'`).bind(c.me!.userId).first<any>();
  if (mine.n >= MAX_OPEN_REQUESTS) fail(409, 'Too many pending requests');
  await c.env.DB.prepare(`INSERT INTO access_requests (id,user_id,scope_id,ct,status,created_at) VALUES (?,?,?,?, 'open', ?)`)
    .bind(randomId(), c.me!.userId, b.scopeId, b.ct, now()).run();
  await audit(c, 'request.create', b.scopeId);
  return { ok: true };
});

route('GET', '/api/requests', true, async (c) => {
  const admin = ROLE_RANK[c.me!.role] >= ROLE_RANK.admin;
  const r = await c.env.DB.prepare(
    `SELECT id, user_id, scope_id, ct, status, created_at FROM access_requests WHERE status='open' ${admin ? '' : 'AND user_id=?'} ORDER BY created_at`)
    .bind(...(admin ? [] : [c.me!.userId])).all<any>();
  return { requests: r.results };
});

route('POST', '/api/requests/:id/decline', true, async (c, p) => {
  need(c, 'admin');
  await c.env.DB.prepare(`UPDATE access_requests SET status='declined' WHERE id=?`).bind(p.id).run();
  await audit(c, 'request.decline', p.id);
  return { ok: true };
});

route('GET', '/api/audit', true, async (c) => {
  need(c, 'owner');
  const r = await c.env.DB.prepare('SELECT a.ts, a.ip, a.action, a.target, a.key_id, u.name FROM audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 300').all<any>();
  return { audit: r.results };
});

// ---------- limits ----------
const MAX_BODY = 8_000_000;
const MAX_OPEN_REQUESTS = 50;
const SENSITIVE = new Set(['/api/setup', '/api/invite/check', '/api/invite/redeem']);

/** Reads the body with a hard cap, so an oversized upload is dropped without being buffered. */
async function readBody(req: Request): Promise<string> {
  if (Number(req.headers.get('Content-Length') || 0) > MAX_BODY) fail(413, 'Too large');
  if (!req.body) return '';
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY) { await reader.cancel(); fail(413, 'Too large'); }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const ch of chunks) { all.set(ch, at); at += ch.byteLength; }
  return dec.decode(all);
}

// ---------- entry ----------
export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.protocol === 'http:' && env.APP_ORIGIN.startsWith('https://')) {
      url.protocol = 'https:';
      return harden(Response.redirect(url.toString(), 301));
    }
    const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
    const general = await env.RL_GENERAL.limit({ key: ip });
    if (!url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') return harden(new Response('Method not allowed', { status: 405 }));
      if (!general.success) return harden(new Response('Too many requests', { status: 429, headers: { 'Retry-After': '60' } }));
      return harden(await env.ASSETS.fetch(req));
    }
    const nonce = req.headers.get('X-Nonce') || '';
    const c: Ctx = { env, req, url, nonce, ip, body: '' };
    try {
      // The 429 is signed like any other answer, otherwise the client would read it as a MITM.
      if (!general.success) fail(429, 'Too many requests — wait a minute and try again');
      if (SENSITIVE.has(url.pathname) && !(await env.RL_SENSITIVE.limit({ key: `${ip}|${url.pathname}` })).success) fail(429, 'Too many attempts — wait a minute and try again');
      if (!/^[0-9a-f]{32}$/.test(nonce)) fail(400, 'Missing nonce');
      if (req.method !== 'GET') c.body = await readBody(req);
      if (req.method !== 'GET') {
        const origin = req.headers.get('Origin');
        // Same-origin only. (wrangler dev rewrites Origin to the route host, so compare hosts too.)
        if (origin && origin !== env.APP_ORIGIN && (() => { try { return new URL(origin).host !== url.host; } catch { return true; } })()) fail(403, 'Bad origin');
      }
      for (const r of routes) {
        if (r.m !== req.method) continue;
        const m = url.pathname.match(r.re);
        if (!m) continue;
        const params: Record<string, string> = {};
        r.keys.forEach((k, i) => (params[k] = m[i + 1]));
        if (r.auth) await authenticate(c);
        return harden(await signedJson(c, 200, await r.h(c, params)));
      }
      fail(404, 'Not found');
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      const msg = e instanceof HttpError ? e.message : 'Server error';
      if (!(e instanceof HttpError)) console.error(e);
      const res = await signedJson(c, status, { error: msg });
      if (status === 429) res.headers.set('Retry-After', '60');
      return harden(res);
    }
    return harden(new Response('unreachable', { status: 500 }));
  },
};
