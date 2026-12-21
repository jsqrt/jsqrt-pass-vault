/// <reference types="@cloudflare/workers-types" />
import {
  enc, dec, b64, unb64, sha256Hex, randomId, importVerifyKey, importSignKey, sign, verify, keyIdOf,
  reqString, resString, certString, GRACE_MS, INVITE_TTL_MS, REQ_SKEW_MS, type PubJwk,
  shareAuthToken, openAsServer, SHARE_TTLS, SHARE_CODE_TTL_MS, SHARE_CODE_RESEND_MS, MAIL_DAILY_PER_WS, MAIL_DAILY_TOTAL, SHARE_CODE_TRIES, SHARE_SESSION_MS,
  TUNNEL_CHUNK, TUNNEL_MAX_FILES, TUNNEL_FILE_MAX, TUNNEL_DROP_MAX, TUNNEL_TOTAL_MAX, TUNNEL_MAX_DROPS, TUNNEL_LABEL_MAX,
} from '../shared/proto';

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  SERVER_SIGNING_JWK: string; // secret: private ECDSA P-256 JWK used to sign every API response
  EMAIL?: SendEmail;       // Cloudflare Email Service binding (wrangler.jsonc, send_email)
  MAIL_SEND?: string;      // "1" when MAIL_FROM's domain is onboarded to Email Sending; anything else: no mail is sent
  MAIL_DAILY_TOTAL?: string; // emails the whole server may send in a day (UTC); default in shared/proto.ts
  OTP_ECHO?: string;          // local development only: "1" returns a share's sign-in code in the response instead of mailing it
  MAIL_FROM: string;
  APP_ORIGIN: string;
  OLD_HOSTS?: string;      // comma-separated former hostnames: every request to them is redirected to APP_ORIGIN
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
  me?: { keyId: string; userId: string; wsId: string; role: Role; name: string };
}
class HttpError extends Error {
  constructor(public status: number, msg: string, public retryAfter?: number) { super(msg); }
}
const fail = (status: number, msg: string, retryAfter?: number): never => { throw new HttpError(status, msg, retryAfter); };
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
  await c.env.DB.prepare('INSERT INTO audit (ws_id,ts,user_id,key_id,ip,action,target) VALUES (?,?,?,?,?,?,?)')
    .bind(c.me?.wsId ?? null, now(), c.me?.userId ?? null, c.me?.keyId ?? null, c.ip, action, target).run();
}

async function authenticate(c: Ctx) {
  const h = c.req.headers;
  const keyId = h.get('X-Key-Id'), ts = h.get('X-Ts'), sig = h.get('X-Sig');
  if (!keyId || !ts || !sig) fail(401, 'Missing signature');
  if (!/^[0-9a-f]{24}$/.test(keyId!) || !/^[0-9a-f]{32}$/.test(c.nonce)) fail(401, 'Bad headers');
  if (Math.abs(now() - Number(ts)) > REQ_SKEW_MS) fail(401, 'Clock skew');
  const row = await c.env.DB.prepare(
    `SELECT k.id, k.public_jwk, k.status kstatus, k.last_ip, k.last_seen, k.first_ip, k.ws_id, u.id uid, u.role, u.name, u.status ustatus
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
  c.me = { keyId: keyId!, userId: row.uid, wsId: row.ws_id, role: row.role, name: row.name };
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
/** Every workspace-scoped lookup goes through the caller's own workspace id; ids from another workspace simply do not exist. */
const ws = (c: Ctx) => c.me!.wsId;
async function dirScopeOf(c: Ctx): Promise<string> {
  return (await c.env.DB.prepare('SELECT dir_scope FROM workspaces WHERE id=?').bind(ws(c)).first<any>())!.dir_scope;
}
async function activeOwnerKeys(c: Ctx): Promise<string[]> {
  const r = await c.env.DB.prepare(`SELECT k.id FROM keys k JOIN users u ON u.id = k.user_id WHERE k.ws_id = ? AND u.role = 'owner' AND k.status = 'active'`).bind(ws(c)).all<any>();
  return r.results.map((x) => x.id);
}
async function verifyCert(c: Ctx, cert: string, userId: string, keyId: string, role: string, isRecovery: boolean, issuerKeyId: string) {
  const env = c.env;
  const iss = await env.DB.prepare(`SELECT k.public_jwk FROM keys k JOIN users u ON u.id=k.user_id WHERE k.id=? AND k.ws_id=? AND u.role='owner' AND k.status='active'`).bind(issuerKeyId, ws(c)).first<any>();
  if (!iss) fail(400, 'Issuer is not an active owner key');
  const ok = await verify(await importVerifyKey(JSON.parse(iss.public_jwk)), cert, certString(userId, keyId, role, isRecovery));
  if (!ok) fail(400, 'Bad certificate');
}

const escHtml = (s: string) => s.replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);

const mailBody = (inner: string) => `<div style="font-family:system-ui,sans-serif;font-size:15px;color:#0D0D0D;line-height:1.6">${inner}</div>`;
const mailButton = (link: string, text: string) => `<p><a href="${link}" style="display:inline-block;background:#0D0D0D;color:#fff;padding:12px 20px;border-radius:999px;text-decoration:none">${text}</a></p>`;
const mailNote = (text: string) => `<p style="color:#6B6B6B;font-size:13px">${text}</p>`;
const oneLine = (s: string) => s.replace(/[\r\n]+/g, ' ');

/** Returns null when the email went out, otherwise why it did not (shown to the sender next to the manual link). */
const mailOn = (env: Env) => !!env.EMAIL && env.MAIL_SEND === '1';
/** "Vault <vault@example.com>" → the address with its display name; a bare address stays a string. */
export function mailFrom(s: string): string | { email: string; name: string } {
  const m = /^\s*"?([^"<]*?)"?\s*<([^<>\s]+)>\s*$/.exec(s);
  return m ? (m[1] ? { email: m[2], name: m[1] } : m[2]) : s.trim();
}
/** The plain-text part of a message built with the helpers above: a button becomes "label: address". */
export function mailText(html: string): string {
  return html
    .replace(/<a\s[^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/g, (_, href, label) => (label === href ? href : `${label}: ${href}`))
    .replace(/<\/p>|<br\s*\/?>/g, '\n\n').replace(/<[^>]+>/g, '')
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}
/**
 * Counts one email against the workspace's day and the server's day (UTC) and says why it may not go out.
 * Anyone can create a workspace, and every workspace can mail addresses of its choosing, so without a ceiling the
 * sender domain could be used to flood strangers. An email is counted when it is attempted, sent or not.
 */
async function mailOverLimit(env: Env, wsId: string): Promise<string | null> {
  const day = new Date().toISOString().slice(0, 10);
  const total = Math.max(1, Number(env.MAIL_DAILY_TOTAL) || MAIL_DAILY_TOTAL);
  // the row is created or raised only while it is under the limit; no row back means the limit is reached
  const take = (id: string, max: number) => env.DB.prepare(
    'INSERT INTO mail_quota (ws_id,day,n) VALUES (?,?,1) ON CONFLICT(ws_id,day) DO UPDATE SET n = n + 1 WHERE n < ? RETURNING n').bind(id, day, max).first<any>();
  if (!(await take(wsId, MAIL_DAILY_PER_WS))) return `${MAIL_LIMIT_NOTE} This workspace has sent its ${MAIL_DAILY_PER_WS} emails for today; the count starts again at 00:00 UTC.`;
  if (!(await take('*', total))) return `${MAIL_LIMIT_NOTE} This server has sent all the emails it allows in a day; the count starts again at 00:00 UTC.`;
  return null;
}
const MAIL_LIMIT_NOTE = 'The daily email limit is reached.';
const MAIL_ERRORS: Record<string, string> = {
  E_SENDER_DOMAIN_NOT_AVAILABLE: 'the sender domain is not set up for Email Sending in Cloudflare',
  E_SENDER_DOMAIN_NOT_CONFIGURED: 'the sender domain is not set up for Email Sending in Cloudflare',
  E_EMAIL_SENDING_NOT_READY: 'Email Sending is still being set up for the sender domain — try again in a few minutes',
  E_SENDER_NOT_VERIFIED: 'the sender address is not allowed by this server’s mail binding',
  E_RECIPIENT_PLAN_RESTRICTED: 'this Cloudflare plan only sends to verified addresses (Workers Paid sends to anyone)',
  E_RECIPIENT_NOT_ALLOWED: 'this address is not allowed as a recipient',
  E_RECIPIENT_SUPPRESSED: 'this address is on the suppression list after an earlier bounce or complaint',
  E_RATE_LIMIT_EXCEEDED: 'too many emails in a short time — try again in a minute',
  E_DAILY_LIMIT_EXCEEDED: 'the daily email limit is reached',
  E_ACCOUNT_SUSPENDED: 'email sending is paused for this Cloudflare account',
  E_DELIVERY_FAILED: 'the recipient’s mail server refused the message',
};
/**
 * Sends through Cloudflare Email Service (the EMAIL binding): no API key, and the links in a message are delivered
 * as written — nothing rewrites them for click tracking, which matters because they carry one-time tokens and secrets.
 */
async function sendMail(env: Env, wsId: string, to: string, subject: string, html: string): Promise<string | null> {
  if (!mailOn(env)) return 'Email sending is not configured on this server.';
  const over = await mailOverLimit(env, wsId);
  if (over) return over;
  try {
    await env.EMAIL!.send({ from: mailFrom(env.MAIL_FROM), to, subject: oneLine(subject), html: mailBody(html), text: mailText(html) });
    return null;
  } catch (e: any) {
    const code = typeof e?.code === 'string' ? e.code : '';
    console.error(`Email Service refused an email: ${code} ${e?.message ?? e}`); // visible in `wrangler tail`
    return `The email was not sent: ${MAIL_ERRORS[code] ?? `the mail service failed${code ? ` (${code})` : ''}`}.`;
  }
}
const sendInviteEmail = (env: Env, wsId: string, to: string, link: string, inviter: string, workspace: string) => sendMail(env, wsId, to, `Your invite to ${workspace} on Vault`,
  `<p>${escHtml(inviter)} invited you to the Vault workspace “${escHtml(workspace)}”.</p>${mailButton(link, 'Accept invite')}${mailNote('The link works once and expires in 24 hours. After you register, the workspace owner will hand you your key file directly.')}`);

// ---------- sharing by email: what ends a share, and what keeps its copies in step with the entries ----------
const SHARE_MAX_SCOPES = 100, SHARE_MAX_ITEMS = 500, SHARE_MAX_ACTIVE = 300;
const sharingReady = (env: Env) => mailOn(env) || env.OTP_ECHO === '1';

/** Ending a share removes everything a guest could still be served; the view counters stay, without ciphertext. */
function endShareStmts(db: D1Database, id: string, reason: 'revoked' | 'expired' | 'deleted'): D1PreparedStatement[] {
  return [
    db.prepare(`UPDATE shares SET ended_at=?, end_reason=?, escrow='' WHERE id=? AND ended_at IS NULL`).bind(now(), reason, id),
    db.prepare('DELETE FROM share_scopes WHERE share_id=?').bind(id),
    db.prepare('DELETE FROM share_items WHERE share_id=?').bind(id),
    db.prepare('DELETE FROM share_codes WHERE share_id=?').bind(id),
    db.prepare('DELETE FROM share_sessions WHERE share_id=?').bind(id),
    db.prepare('DELETE FROM share_secrets WHERE share_id=? AND views=0').bind(id),
    db.prepare(`UPDATE share_secrets SET ct='' WHERE share_id=?`).bind(id),
  ];
}
/** Runs every hour and before a member's list is read: a share past its time is ended, not merely refused. */
async function expireShares(db: D1Database) {
  const due = await db.prepare('SELECT id FROM shares WHERE ended_at IS NULL AND expires_at <= ? LIMIT 50').bind(now()).all<any>();
  if (due.results.length) await db.batch(due.results.flatMap((r) => endShareStmts(db, r.id, 'expired')));
}

type ShareCopy = { id: string; head: string; secrets?: Record<string, string>; wrapped?: string };
/**
 * An entry written into a folder that is shared by email (or an entry shared on its own) must come with its copy
 * for every such share, sealed by the writer's browser: the server cannot make the copy, only insist on it.
 */
async function shareCopyStmts(db: D1Database, op: any, cur: { scope_id: string } | null, scopeKeyVersion: number): Promise<D1PreparedStatement[]> {
  const required = (await db.prepare(
    `SELECT s.id, s.kind, ss.scope_id cur FROM shares s JOIN share_scopes ss ON ss.share_id = s.id
     WHERE s.ended_at IS NULL AND s.expires_at > ?2 AND ((s.kind='folder' AND ss.scope_id = ?1) OR (s.kind='entry' AND s.target_id = ?3))`)
    .bind(op.scope_id, now(), op.id).all<any>()).results;
  const out: D1PreparedStatement[] = [];
  const given: ShareCopy[] = Array.isArray(op.shares) ? op.shares : [];
  for (const r of required) {
    const g = given.find((x) => x?.id === r.id);
    if (!g || !isB64(g.head, 200_000)) fail(409, 'This entry is shared by email — reload and save again');
    const secrets = Object.entries(g!.secrets ?? {});
    if (secrets.length > 60 || secrets.some(([k, v]) => !isId(k) || !isB64(v, 200_000))) fail(400, 'Bad shared copy');
    if (r.kind === 'entry' && r.cur !== op.scope_id) {
      // The shared entry moves to another folder: the share key is re-sealed with that folder's key.
      if (!isB64(g!.wrapped, 400) || !g!.wrapped) fail(409, 'This entry is shared by email — reload and move it again');
      out.push(db.prepare('UPDATE share_scopes SET scope_id=?, key_version=?, wrapped=? WHERE share_id=?').bind(op.scope_id, scopeKeyVersion, g!.wrapped, r.id));
      out.push(db.prepare('UPDATE shares SET scope_id=? WHERE id=?').bind(op.scope_id, r.id));
    }
    out.push(db.prepare(`INSERT INTO share_items (share_id,node_id,scope_id,head) VALUES (?,?,?,?)
      ON CONFLICT(share_id,node_id) DO UPDATE SET head=excluded.head, scope_id=excluded.scope_id`).bind(r.id, op.id, op.scope_id, g!.head));
    const had = (await db.prepare('SELECT field_id FROM share_secrets WHERE share_id=? AND node_id=?').bind(r.id, op.id).all<any>()).results;
    for (const h of had) if (!secrets.some(([k]) => k === h.field_id)) out.push(db.prepare('DELETE FROM share_secrets WHERE share_id=? AND node_id=? AND field_id=?').bind(r.id, op.id, h.field_id));
    for (const [k, v] of secrets) out.push(db.prepare(`INSERT INTO share_secrets (share_id,node_id,field_id,ct) VALUES (?,?,?,?)
      ON CONFLICT(share_id,node_id,field_id) DO UPDATE SET ct=excluded.ct`).bind(r.id, op.id, k, v));
  }
  if (cur && cur.scope_id !== op.scope_id) {
    // Moved out of a shared folder: its copy leaves the shares it no longer belongs to.
    const keep = required.map((r) => r.id);
    const not = keep.length ? ` AND share_id NOT IN (${keep.map(() => '?').join(',')})` : '';
    out.push(db.prepare(`DELETE FROM share_items WHERE node_id=?${not}`).bind(op.id, ...keep));
    out.push(db.prepare(`DELETE FROM share_secrets WHERE node_id=? AND views=0${not}`).bind(op.id, ...keep));
    out.push(db.prepare(`UPDATE share_secrets SET ct='' WHERE node_id=?${not}`).bind(op.id, ...keep));
  }
  return out;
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
  return { serverKey: (await serverKey(c.env)).pub, time: now() };
});

// Anyone can create a workspace. The creator becomes its owner and trust root; the server only stores public keys.
route('POST', '/api/workspaces', false, async (c) => {
  const b = json(c);
  const wsName = typeof b.workspaceName === 'string' ? b.workspaceName.trim().slice(0, 60) : '';
  if (!wsName) fail(400, 'Workspace name required');
  if (!emailOk(b.email) || typeof b.name !== 'string' || !b.name.trim()) fail(400, 'Name and email required');
  const { owner, recovery, dir } = b;
  if (!isPub(owner?.publicJwk) || !isPub(recovery?.publicJwk) || !isId(dir?.id)) fail(400, 'Bad keys');
  if (!isId(b.userId) || !isId(b.workspaceId)) fail(400, 'Bad ids');
  const userId: string = b.userId, wsId: string = b.workspaceId;
  const ownerKid = await keyIdOf(owner.publicJwk), recKid = await keyIdOf(recovery.publicJwk);
  const ownerPub = await importVerifyKey(owner.publicJwk);
  if (!(await verify(ownerPub, owner.cert, certString(userId, ownerKid, 'owner', false)))) fail(400, 'Bad owner cert (userId must match)');
  if (!(await verify(ownerPub, recovery.cert, certString(userId, recKid, 'owner', true)))) fail(400, 'Bad recovery cert');
  const wraps: Record<string, string> = dir.grants ?? {};
  if (!isB64(wraps[ownerKid]) || !isB64(wraps[recKid])) fail(400, 'Dir grants missing');
  const nodes: any[] = Array.isArray(dir.nodes) ? dir.nodes : [];
  if (nodes.length > 50) fail(400, 'Too many initial nodes');
  const db = c.env.DB, t = now();
  const stmts = [
    db.prepare('INSERT INTO workspaces (id,name,dir_scope,created_at) VALUES (?,?,?,?)').bind(wsId, wsName, dir.id, t),
    db.prepare(`INSERT INTO users (id,ws_id,email,name,role,status,created_at) VALUES (?,?,?,?,?,?,?)`).bind(userId, wsId, b.email.toLowerCase(), b.name.trim().slice(0, 80), 'owner', 'active', t),
    db.prepare(`INSERT INTO keys (id,ws_id,user_id,public_jwk,cert,issuer_key_id,label,is_recovery,status,created_at) VALUES (?,?,?,?,?,?,?,0,'active',?)`)
      .bind(ownerKid, wsId, userId, JSON.stringify(owner.publicJwk), owner.cert, ownerKid, String(b.label || 'Owner device').slice(0, 60), t),
    db.prepare(`INSERT INTO keys (id,ws_id,user_id,public_jwk,cert,issuer_key_id,label,is_recovery,status,created_at) VALUES (?,?,?,?,?,?,?,1,'active',?)`)
      .bind(recKid, wsId, userId, JSON.stringify(recovery.publicJwk), recovery.cert, ownerKid, 'Recovery key', t),
    db.prepare(`INSERT INTO scopes (id,ws_id,kind,key_version) VALUES (?, ?, 'dir', 1)`).bind(dir.id, wsId),
    db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) VALUES (?,?,1,?)`).bind(dir.id, ownerKid, wraps[ownerKid]),
    db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) VALUES (?,?,1,?)`).bind(dir.id, recKid, wraps[recKid]),
  ];
  for (const n of nodes) {
    if (!isId(n.id) || !['folder', 'template'].includes(n.kind) || !isB64(n.ct)) fail(400, 'Bad node');
    stmts.push(db.prepare(`INSERT INTO nodes (id,scope_id,kind,ver,ct) VALUES (?,?,?,1,?)`).bind(n.id, dir.id, n.kind, n.ct));
  }
  // Ids are client-generated: a clash with an existing row fails the whole batch and nothing is written.
  try { await db.batch(stmts); } catch { fail(409, 'Could not create the workspace — reload and try again'); }
  c.me = { keyId: ownerKid, userId, wsId, role: 'owner', name: b.name };
  await audit(c, 'workspace.create');
  return { workspaceId: wsId, userId, keyId: ownerKid, recoveryKeyId: recKid };
});

route('GET', '/api/invite/check', false, async (c) => {
  const t = c.url.searchParams.get('t') || '';
  const inv = await c.env.DB.prepare(
    'SELECT i.email, i.expires_at, i.used_at, w.name ws_name FROM invites i JOIN workspaces w ON w.id = i.ws_id WHERE i.token_hash = ?').bind(await sha256Hex(t)).first<any>();
  const valid = !!inv && !inv.used_at && inv.expires_at > now();
  return { valid, email: valid ? inv.email : null, workspace: valid ? inv.ws_name : null };
});

route('POST', '/api/invite/redeem', false, async (c) => {
  const b = json(c);
  const name = String(b.name || '').trim().slice(0, 80);
  if (!name) fail(400, 'Name required');
  const device = String(b.device || '').trim().slice(0, 60);
  const th = await sha256Hex(String(b.token || ''));
  const inv = await c.env.DB.prepare('SELECT * FROM invites WHERE token_hash = ?').bind(th).first<any>();
  if (!inv || inv.used_at || inv.expires_at < now()) fail(410, 'Invite is invalid or expired');
  const existing = await c.env.DB.prepare('SELECT id FROM users WHERE ws_id = ? AND email = ?').bind(inv.ws_id, inv.email).first<any>();
  if (existing) fail(409, 'User already exists');
  const used = await c.env.DB.prepare('UPDATE invites SET used_at = ? WHERE token_hash = ? AND used_at IS NULL').bind(now(), th).run();
  if (!used.meta.changes) fail(410, 'Invite already used');
  const id = randomId();
  await c.env.DB.prepare(`INSERT INTO users (id,ws_id,email,name,role,status,initial_scopes,device_label,created_at) VALUES (?,?,?,?,?, 'pending_key', ?, ?, ?)`)
    .bind(id, inv.ws_id, inv.email, name, inv.role, inv.scopes, device, now()).run();
  await c.env.DB.prepare('INSERT INTO audit (ws_id,ts,user_id,key_id,ip,action,target) VALUES (?,?,?,?,?,?,?)').bind(inv.ws_id, now(), id, null, c.ip, 'invite.redeem', inv.email).run();
  return { ok: true };
});

route('GET', '/api/me', true, async (c) => {
  const owners = await c.env.DB.prepare(
    `SELECT k.id, k.public_jwk, k.cert, k.is_recovery, k.issuer_key_id, k.user_id FROM keys k JOIN users u ON u.id=k.user_id WHERE k.ws_id=? AND u.role='owner'`).bind(ws(c)).all<any>();
  const w = await c.env.DB.prepare('SELECT id, name, dir_scope FROM workspaces WHERE id=?').bind(ws(c)).first<any>();
  const { wsId, ...me } = c.me!;
  return { me, dirScope: w.dir_scope, workspace: { id: w.id, name: w.name }, ownerKeys: owners.results };
});

route('GET', '/api/sync', true, async (c) => {
  const db = c.env.DB;
  const scopes = await db.prepare(
    `SELECT s.id, s.kind, s.key_version, g.wrapped, g.key_version gver FROM grants g JOIN scopes s ON s.id = g.scope_id WHERE g.key_id = ?`).bind(c.me!.keyId).all<any>();
  const nodes = await db.prepare(
    `SELECT n.id, n.scope_id, n.kind, n.ver, n.ct FROM nodes n JOIN grants g ON g.scope_id = n.scope_id AND g.key_id = ? WHERE n.deleted = 0`).bind(c.me!.keyId).all<any>();
  const users = await db.prepare(`SELECT id, name, role FROM users WHERE ws_id = ?`).bind(ws(c)).all<any>();
  return { scopes: scopes.results, nodes: nodes.results, users: users.results, shares: await sharesFor(c) };
});

route('POST', '/api/nodes/batch', true, async (c) => {
  const b = json(c);
  const db = c.env.DB, me = c.me!;
  const stmts: D1PreparedStatement[] = [];
  const held = new Map<string, boolean>();
  const holds = async (s: string) => { if (!held.has(s)) held.set(s, await holdsScope(c, s)); return held.get(s)!; };
  const ownerKeys = await activeOwnerKeys(c);
  const dirScope = await dirScopeOf(c);

  for (const s of b.newScopes ?? []) {
    need(c, 'admin');
    if (!isId(s.id)) fail(400, 'Bad scope id');
    const grants: Record<string, string> = s.grants ?? {};
    if (!grants[me.keyId]) fail(400, 'Creator must hold the new scope');
    for (const ok of ownerKeys) if (!isB64(grants[ok])) fail(400, 'Every scope must be wrapped for all owner keys');
    stmts.push(db.prepare(`INSERT INTO scopes (id,ws_id,kind,key_version) VALUES (?, ?, 'folder', 1)`).bind(s.id, ws(c)));
    for (const [kid, w] of Object.entries(grants)) {
      if (!isId(kid) || !isB64(w)) fail(400, 'Bad grant');
      stmts.push(db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) SELECT ?,?,1,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=? AND ws_id=? AND status='active')`).bind(s.id, kid, w, kid, ws(c)));
    }
    held.set(s.id, true);
  }

  const keyVer = new Map<string, number>();
  const touched: string[] = [];
  let inserts = 0;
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
        inserts++;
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
      if (op.kind === 'entry') stmts.push(...await shareCopyStmts(db, op, cur, keyVer.get(op.scope_id)!));
      touched.push(`${op.kind}:${op.id}`);
    } else if (op.op === 'delete') {
      if (!cur) fail(404, 'Not found');
      if (cur.kind !== 'entry') need(c, 'admin');
      if (!(await holds(cur.scope_id))) fail(403, 'No access');
      if (cur.ver !== op.ver) fail(409, 'Changed by someone else — reload');
      stmts.push(db.prepare('UPDATE nodes SET deleted=1, ver=ver+1 WHERE id=?').bind(op.id));
      if (cur.kind === 'entry') {
        const own = await db.prepare(`SELECT id FROM shares WHERE kind='entry' AND target_id=? AND ended_at IS NULL`).bind(op.id).all<any>();
        for (const s of own.results) stmts.push(...endShareStmts(db, s.id, 'deleted'));
        stmts.push(db.prepare('DELETE FROM share_items WHERE node_id=?').bind(op.id));
        stmts.push(db.prepare('DELETE FROM share_secrets WHERE node_id=? AND views=0').bind(op.id));
        stmts.push(db.prepare(`UPDATE share_secrets SET ct='' WHERE node_id=?`).bind(op.id));
      }
      touched.push(`delete:${cur.kind}:${op.id}`);
    } else fail(400, 'Bad op');
  }
  if (inserts) {
    const have = await db.prepare('SELECT COUNT(*) n FROM nodes n JOIN scopes s ON s.id = n.scope_id WHERE s.ws_id = ?').bind(ws(c)).first<any>();
    if (have.n + inserts > MAX_NODES_PER_WORKSPACE) fail(409, 'This workspace has reached its size limit');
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
  const users = await c.env.DB.prepare('SELECT id, email, name, role, status, initial_scopes, device_label, created_at FROM users WHERE ws_id = ? ORDER BY created_at').bind(ws(c)).all<any>();
  const keys = await c.env.DB.prepare(
    'SELECT id, user_id, public_jwk, cert, issuer_key_id, label, is_recovery, status, first_ip, last_ip, created_at, last_seen, blocked_at FROM keys WHERE ws_id = ? ORDER BY created_at').bind(ws(c)).all<any>();
  const showIps = ROLE_RANK[c.me!.role] >= ROLE_RANK.admin;
  return {
    users: users.results.map((u) => (showIps ? u : { id: u.id, name: u.name, role: u.role, status: u.status })),
    keys: keys.results.map((k) => (showIps ? k : { id: k.id, user_id: k.user_id, public_jwk: k.public_jwk, cert: k.cert, issuer_key_id: k.issuer_key_id, is_recovery: k.is_recovery, status: k.status })),
  };
});

route('GET', '/api/scopes/:id/holders', true, async (c, p) => {
  need(c, 'admin');
  if (!(await c.env.DB.prepare('SELECT 1 FROM scopes WHERE id=? AND ws_id=?').bind(p.id, ws(c)).first())) fail(404, 'Not found');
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
    const k = await c.env.DB.prepare(`SELECT status FROM keys WHERE id=? AND ws_id=?`).bind(g.key_id, ws(c)).first<any>();
    if (!k || k.status !== 'active') fail(400, 'Target key not active');
    stmts.push(c.env.DB.prepare('INSERT OR REPLACE INTO grants (scope_id,key_id,key_version,wrapped) VALUES (?,?,?,?)').bind(g.scope_id, g.key_id, g.key_version, g.wrapped));
  }
  if (b.requestId && isId(b.requestId)) stmts.push(c.env.DB.prepare(`UPDATE access_requests SET status='granted' WHERE id=? AND ws_id=?`).bind(b.requestId, ws(c)));
  if (stmts.length) await c.env.DB.batch(stmts);
  await audit(c, 'grant.add', `${(b.grants ?? []).length} grants`);
  return { ok: true };
});

route('POST', '/api/grants/revoke', true, async (c) => {
  need(c, 'admin');
  const b = json(c);
  if (!isId(b.userId) || !Array.isArray(b.scopeIds)) fail(400, 'Bad request');
  const u = await c.env.DB.prepare('SELECT role FROM users WHERE id=? AND ws_id=?').bind(b.userId, ws(c)).first<any>();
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
    `SELECT r.scope_id, r.reason_key_id, r.due_at, k.user_id FROM rotations r JOIN scopes s ON s.id=r.scope_id LEFT JOIN keys k ON k.id=r.reason_key_id WHERE s.ws_id=? AND r.done_at IS NULL ORDER BY r.due_at`).bind(ws(c)).all<any>();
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
  await expireShares(db);
  const s = await db.prepare('SELECT key_version FROM scopes WHERE id=?').bind(p.id).first<any>();
  if (!s || b.fromVersion !== s.key_version) fail(409, 'Rotated by someone else — reload');
  const nodeCount = (await db.prepare('SELECT COUNT(*) n FROM nodes WHERE scope_id=?').bind(p.id).first<any>()).n;
  const revCount = (await db.prepare('SELECT COUNT(*) n FROM revisions WHERE scope_id=?').bind(p.id).first<any>()).n;
  if ((b.nodes ?? []).length !== nodeCount || (b.revisions ?? []).length !== revCount) fail(409, 'Content changed — reload and retry');
  const grants: Record<string, string> = b.grants ?? {};
  for (const ok of await activeOwnerKeys(c)) if (!isB64(grants[ok])) fail(400, 'Missing owner grant');
  const v = s.key_version + 1;
  const stmts: D1PreparedStatement[] = [
    db.prepare('UPDATE scopes SET key_version=? WHERE id=?').bind(v, p.id),
    db.prepare('DELETE FROM grants WHERE scope_id=?').bind(p.id),
  ];
  // The folder's name is sealed with the key being replaced, so its tree node is re-written in the same batch.
  if (b.folder) {
    const fo = b.folder, dirScope = await dirScopeOf(c);
    if (!isId(fo.id) || !isB64(fo.ct)) fail(400, 'Bad folder');
    const cur = await db.prepare('SELECT scope_id, kind, ver FROM nodes WHERE id=?').bind(fo.id).first<any>();
    if (!cur || cur.kind !== 'folder' || cur.scope_id !== dirScope) fail(400, 'Bad folder');
    if (cur.ver !== fo.ver) fail(409, 'Changed by someone else — reload');
    const dv = await db.prepare('SELECT key_version FROM scopes WHERE id=?').bind(dirScope).first<any>();
    if (fo.kv !== dv?.key_version) fail(409, 'Folder key was rotated — reload');
    stmts.push(db.prepare('UPDATE nodes SET ct=?, ver=ver+1 WHERE id=? AND ver=?').bind(fo.ct, fo.id, fo.ver));
  }
  for (const [kid, w] of Object.entries(grants)) {
    if (!isId(kid) || !isB64(w)) fail(400, 'Bad grant');
    stmts.push(db.prepare(`INSERT INTO grants (scope_id,key_id,key_version,wrapped) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=? AND ws_id=? AND status='active')`).bind(p.id, kid, v, w, kid, ws(c)));
  }
  // A share key sealed with the old folder key is re-sealed with the new one by the same browser.
  const shareWraps: Record<string, string> = b.shareWraps ?? {};
  const sealed = await db.prepare('SELECT ss.share_id FROM share_scopes ss JOIN shares s ON s.id=ss.share_id WHERE ss.scope_id=? AND s.ended_at IS NULL').bind(p.id).all<any>();
  for (const r of sealed.results) {
    if (!shareWraps[r.share_id] || !isB64(shareWraps[r.share_id], 400)) fail(409, 'A share by email changed — reload and retry');
    stmts.push(db.prepare('UPDATE share_scopes SET wrapped=?, key_version=? WHERE share_id=? AND scope_id=?').bind(shareWraps[r.share_id], v, r.share_id, p.id));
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
  if (await c.env.DB.prepare('SELECT 1 FROM users WHERE ws_id=? AND email=?').bind(ws(c), email).first()) fail(409, 'This person is already a member');
  const token = b64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  await c.env.DB.prepare('INSERT INTO invites (token_hash,ws_id,email,role,scopes,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)')
    .bind(await sha256Hex(token), ws(c), email, b.role, JSON.stringify(scopes), c.me!.userId, now(), now() + INVITE_TTL_MS).run();
  const link = `${c.env.APP_ORIGIN}/#/invite/${token}`;
  const wsName = (await c.env.DB.prepare('SELECT name FROM workspaces WHERE id=?').bind(ws(c)).first<any>())!.name;
  const mailError = await sendInviteEmail(c.env, ws(c), email, link, c.me!.name, wsName);
  await audit(c, 'invite.create', email);
  return { ok: true, sent: !mailError, link: mailError ? link : null, mailError };
});

route('GET', '/api/invites', true, async (c) => {
  need(c, 'owner');
  const r = await c.env.DB.prepare('SELECT email, role, created_at, expires_at, used_at FROM invites WHERE ws_id = ? AND used_at IS NULL AND expires_at > ? ORDER BY created_at DESC').bind(ws(c), now()).all<any>();
  return { invites: r.results };
});

/** Withdraws an invite nobody used yet: its link stops working at once. Named by address and creation time, the token is never stored. */
route('POST', '/api/invites/revoke', true, async (c) => {
  need(c, 'owner');
  const b = json(c);
  if (!emailOk(b.email) || !Number.isInteger(b.createdAt)) fail(400, 'Bad invite');
  const r = await c.env.DB.prepare('DELETE FROM invites WHERE ws_id=? AND email=? AND created_at=? AND used_at IS NULL').bind(ws(c), b.email.toLowerCase(), b.createdAt).run();
  if (!r.meta.changes) fail(404, 'This invite was already used or withdrawn');
  await audit(c, 'invite.revoke', b.email.toLowerCase());
  return { ok: true };
});

route('POST', '/api/keys', true, async (c) => {
  need(c, 'owner');
  const b = json(c);
  if (!isId(b.userId) || !isPub(b.publicJwk) || !isB64(b.cert, 200)) fail(400, 'Bad key');
  const u = await c.env.DB.prepare('SELECT role, status FROM users WHERE id=? AND ws_id=?').bind(b.userId, ws(c)).first<any>();
  if (!u || u.status === 'blocked') fail(400, 'User not found or blocked');
  const kid = await keyIdOf(b.publicJwk);
  await verifyCert(c, b.cert, b.userId, kid, u.role, false, c.me!.keyId);
  const db = c.env.DB;
  const stmts: D1PreparedStatement[] = [
    db.prepare(`INSERT INTO keys (id,ws_id,user_id,public_jwk,cert,issuer_key_id,label,is_recovery,status,created_at) VALUES (?,?,?,?,?,?,?,0,'active',?)`)
      .bind(kid, ws(c), b.userId, JSON.stringify(b.publicJwk), b.cert, c.me!.keyId, String(b.label || '').slice(0, 60), now()),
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
  const k = await c.env.DB.prepare('SELECT k.user_id, k.status, u.role FROM keys k JOIN users u ON u.id=k.user_id WHERE k.id=? AND k.ws_id=?').bind(p.id, ws(c)).first<any>();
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
  const scope = await c.env.DB.prepare('SELECT kind FROM scopes WHERE id=? AND ws_id=?').bind(b.scopeId, ws(c)).first<any>();
  if (!scope || scope.kind !== 'folder') fail(404, 'Folder not found');
  const open = await c.env.DB.prepare(`SELECT 1 FROM access_requests WHERE user_id=? AND scope_id=? AND status='open'`).bind(c.me!.userId, b.scopeId).first();
  if (open) fail(409, 'Request already pending');
  const mine = await c.env.DB.prepare(`SELECT COUNT(*) n FROM access_requests WHERE user_id=? AND status='open'`).bind(c.me!.userId).first<any>();
  if (mine.n >= MAX_OPEN_REQUESTS) fail(409, 'Too many pending requests');
  await c.env.DB.prepare(`INSERT INTO access_requests (id,ws_id,user_id,scope_id,ct,status,created_at) VALUES (?,?,?,?,?, 'open', ?)`)
    .bind(randomId(), ws(c), c.me!.userId, b.scopeId, b.ct, now()).run();
  await audit(c, 'request.create', b.scopeId);
  return { ok: true };
});

route('GET', '/api/requests', true, async (c) => {
  const admin = ROLE_RANK[c.me!.role] >= ROLE_RANK.admin;
  const r = await c.env.DB.prepare(
    `SELECT id, user_id, scope_id, ct, status, created_at FROM access_requests WHERE ws_id=? AND status='open' ${admin ? '' : 'AND user_id=?'} ORDER BY created_at`)
    .bind(ws(c), ...(admin ? [] : [c.me!.userId])).all<any>();
  return { requests: r.results };
});

route('POST', '/api/requests/:id/decline', true, async (c, p) => {
  need(c, 'admin');
  await c.env.DB.prepare(`UPDATE access_requests SET status='declined' WHERE id=? AND ws_id=?`).bind(p.id, ws(c)).run();
  await audit(c, 'request.decline', p.id);
  return { ok: true };
});

route('GET', '/api/audit', true, async (c) => {
  need(c, 'owner');
  const r = await c.env.DB.prepare('SELECT a.ts, a.ip, a.action, a.target, a.key_id, u.name FROM audit a LEFT JOIN users u ON u.id=a.user_id WHERE a.ws_id=? ORDER BY a.id DESC LIMIT 300').bind(ws(c)).all<any>();
  return { audit: r.results };
});

// ---------- sharing by email: the member's side ----------
const shareLink = (env: Env, id: string, secret: string) => `${env.APP_ORIGIN}/#/s/${id}.${secret}`;
const isSecret = (s: unknown) => typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s);
const maskEmail = (e: string) => e.replace(/^(.)[^@]*(@.*)$/, '$1•••$2');

/** The shares a member can see: those of folders their key opens. Sent with every sync, so it costs no request. */
async function sharesFor(c: Ctx) {
  const db = c.env.DB, k = c.me!.keyId;
  await expireShares(db);
  const mine = `(EXISTS (SELECT 1 FROM grants g WHERE g.scope_id = s.scope_id AND g.key_id = ?1)
    OR EXISTS (SELECT 1 FROM share_scopes ss JOIN grants g ON g.scope_id = ss.scope_id AND g.key_id = ?1 WHERE ss.share_id = s.id))`;
  const shares = await db.prepare(
    `SELECT s.id, s.email, s.kind, s.target_id, s.scope_id, s.created_by, s.created_at, s.expires_at, s.ended_at, s.end_reason
     FROM shares s WHERE s.ws_id = ?2 AND ${mine} ORDER BY s.created_at DESC LIMIT 500`).bind(k, ws(c)).all<any>();
  const wraps = await db.prepare(
    `SELECT ss.share_id, ss.scope_id, ss.key_version, ss.wrapped FROM share_scopes ss JOIN shares s ON s.id = ss.share_id
     JOIN grants g ON g.scope_id = ss.scope_id AND g.key_id = ?1 WHERE s.ws_id = ?2`).bind(k, ws(c)).all<any>();
  const views = await db.prepare(
    `SELECT x.share_id, x.node_id, x.field_id, x.views, x.last_view FROM share_secrets x JOIN shares s ON s.id = x.share_id
     WHERE s.ws_id = ?2 AND x.views > 0 AND ${mine}`).bind(k, ws(c)).all<any>();
  return { enabled: sharingReady(c.env), shares: shares.results, wraps: wraps.results, views: views.results };
}
route('GET', '/api/shares', true, sharesFor);

route('POST', '/api/shares', true, async (c) => {
  need(c, 'admin');
  if (!sharingReady(c.env)) fail(400, 'Email is not set up on this server, so sharing by email is off');
  const b = json(c), db = c.env.DB;
  if (!isId(b.id) || !emailOk(b.email) || !['entry', 'folder'].includes(b.kind) || !isId(b.targetId) || !isId(b.scopeId)) fail(400, 'Bad share');
  const ttl = SHARE_TTLS[String(b.ttl)];
  if (!ttl) fail(400, 'Choose how long the access lasts');
  if (!isSecret(b.secret) || !isB64(b.escrow, 2000) || !b.escrow) fail(400, 'Bad share key');
  const scopes: any[] = Array.isArray(b.scopes) ? b.scopes : [], items: any[] = Array.isArray(b.items) ? b.items : [];
  if (!scopes.length || scopes.length > SHARE_MAX_SCOPES || (b.kind === 'entry' && scopes.length !== 1)) fail(400, 'Too many folders for one share');
  if (items.length > SHARE_MAX_ITEMS) fail(400, `One share holds at most ${SHARE_MAX_ITEMS} entries`);
  if (!scopes.some((s) => s?.scope_id === b.scopeId)) fail(400, 'Bad share');
  const dirScope = await dirScopeOf(c);
  const scopeIds = new Set<string>();
  for (const s of scopes) {
    if (!isId(s?.scope_id) || !Number.isInteger(s.key_version) || !isB64(s.wrapped, 400) || !s.wrapped || scopeIds.has(s.scope_id)) fail(400, 'Bad share');
    if (s.scope_id === dirScope || !(await holdsScope(c, s.scope_id))) fail(403, 'You do not hold a folder you tried to share');
    const row = await db.prepare(`SELECT key_version FROM scopes WHERE id=? AND ws_id=? AND kind='folder'`).bind(s.scope_id, ws(c)).first<any>();
    if (!row || row.key_version !== s.key_version) fail(409, 'Folder key was rotated — reload');
    scopeIds.add(s.scope_id);
  }
  // What is shared is decided by the server's own list of entries, not by what the browser chose to send.
  const target = await db.prepare('SELECT kind, scope_id, deleted FROM nodes WHERE id=?').bind(b.targetId).first<any>();
  if (!target || target.deleted || target.kind !== b.kind) fail(404, 'Not found');
  let expected: string[];
  if (b.kind === 'entry') {
    if (target.scope_id !== b.scopeId) fail(409, 'The entry was moved — reload');
    expected = [b.targetId];
  } else {
    if (target.scope_id !== dirScope) fail(404, 'Not found');
    expected = [];
    for (const sid of scopeIds) {
      const r = await db.prepare(`SELECT id FROM nodes WHERE scope_id=? AND kind='entry' AND deleted=0`).bind(sid).all<any>();
      for (const n of r.results) expected.push(n.id);
    }
  }
  const sent = new Map<string, any>(items.map((i) => [i?.node_id, i]));
  if (sent.size !== items.length || expected.length !== items.length || expected.some((id) => !sent.has(id))) fail(409, 'The folder changed — reload and share again');
  const active = await db.prepare('SELECT COUNT(*) n FROM shares WHERE ws_id=? AND ended_at IS NULL').bind(ws(c)).first<any>();
  if (active.n >= SHARE_MAX_ACTIVE) fail(409, 'Too many active shares in this workspace');

  const t = now(), email = b.email.toLowerCase();
  const stmts: D1PreparedStatement[] = [
    db.prepare(`INSERT INTO shares (id,ws_id,email,kind,target_id,scope_id,auth_hash,escrow,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
      .bind(b.id, ws(c), email, b.kind, b.targetId, b.scopeId, await sha256Hex(await shareAuthToken(b.secret)), b.escrow, c.me!.userId, t, t + ttl),
  ];
  for (const s of scopes) stmts.push(db.prepare('INSERT INTO share_scopes (share_id,scope_id,key_version,wrapped) VALUES (?,?,?,?)').bind(b.id, s.scope_id, s.key_version, s.wrapped));
  for (const i of items) {
    const secrets = Object.entries(i.secrets ?? {});
    if (!isId(i.scope_id) || !scopeIds.has(i.scope_id) || !isB64(i.head, 200_000) || !i.head || secrets.length > 60) fail(400, 'Bad shared copy');
    stmts.push(db.prepare('INSERT INTO share_items (share_id,node_id,scope_id,head) VALUES (?,?,?,?)').bind(b.id, i.node_id, i.scope_id, i.head));
    for (const [k, v] of secrets) {
      if (!isId(k) || !isB64(v, 200_000)) fail(400, 'Bad shared copy');
      stmts.push(db.prepare('INSERT INTO share_secrets (share_id,node_id,field_id,ct) VALUES (?,?,?,?)').bind(b.id, i.node_id, k, v));
    }
  }
  try { await db.batch(stmts); } catch (e) { console.error(e); fail(409, 'Could not create the share — reload and try again'); }
  const me = c.me!, link = shareLink(c.env, b.id, b.secret);
  const wsName = (await db.prepare('SELECT name FROM workspaces WHERE id=?').bind(ws(c)).first<any>())!.name;
  const until = new Date(t + ttl).toUTCString();
  const mailError = await sendMail(c.env, ws(c), email, `${me.name} shared ${items.length === 1 ? 'a password' : `${items.length} passwords`} with you on Vault`,
    `<p>${escHtml(me.name)} from “${escHtml(wsName)}” shared ${items.length === 1 ? 'an entry' : `${items.length} entries`} with you.</p>${mailButton(link, 'Open')}`
    + mailNote(`You will be asked for a 6-digit code, sent to this address each time you open the link. Access ends on ${until}. Keep this email private: together with your mailbox it is all that is needed to read what was shared.`));
  await audit(c, 'share.create', `${b.id}:${email}`);
  // The link goes back only when the email did not: then the sender passes it on by hand.
  return { ok: true, sent: !mailError, link: mailError ? link : null, mailError, expiresAt: t + ttl };
});

async function shareOfMine(c: Ctx, id: string) {
  const s = await c.env.DB.prepare('SELECT id, scope_id, created_by, ended_at, email FROM shares WHERE id=? AND ws_id=?').bind(id, ws(c)).first<any>();
  if (!s) fail(404, 'Not found');
  if (s.created_by !== c.me!.userId && !(await holdsScope(c, s.scope_id))) fail(403, 'You do not hold this folder');
  return s;
}
route('POST', '/api/shares/:id/revoke', true, async (c, p) => {
  need(c, 'admin');
  const s = await shareOfMine(c, p.id);
  if (!s.ended_at) await c.env.DB.batch(endShareStmts(c.env.DB, p.id, 'revoked'));
  await audit(c, 'share.revoke', `${p.id}:${s.email}`);
  return { ok: true };
});
/** Removes the record of an ended share, once the passwords it showed have been dealt with. */
route('POST', '/api/shares/:id/forget', true, async (c, p) => {
  need(c, 'admin');
  const s = await shareOfMine(c, p.id);
  if (!s.ended_at) fail(400, 'Revoke the share first');
  await c.env.DB.batch([
    c.env.DB.prepare('DELETE FROM share_secrets WHERE share_id=?').bind(p.id),
    c.env.DB.prepare('DELETE FROM shares WHERE id=?').bind(p.id),
  ]);
  await audit(c, 'share.forget', p.id);
  return { ok: true };
});

// ---------- sharing by email: the guest's side (no key file, no account) ----------
async function guestShare(c: Ctx, b: any) {
  if (!isId(b.id) || typeof b.auth !== 'string' || !/^[0-9a-f]{64}$/.test(b.auth)) fail(404, 'This link is not valid any more');
  const s = await c.env.DB.prepare(
    `SELECT s.id, s.ws_id, s.email, s.auth_hash, s.escrow, s.expires_at, s.ended_at, w.name ws_name, u.name by_name
     FROM shares s JOIN workspaces w ON w.id = s.ws_id LEFT JOIN users u ON u.id = s.created_by WHERE s.id = ?`).bind(b.id).first<any>();
  if (!s || s.ended_at || s.expires_at <= now() || s.auth_hash !== (await sha256Hex(b.auth))) fail(404, 'This link is not valid any more');
  return s;
}
const guestAudit = (c: Ctx, wsId: string, action: string, target: string) =>
  c.env.DB.prepare('INSERT INTO audit (ws_id,ts,user_id,key_id,ip,action,target) VALUES (?,?,?,?,?,?,?)').bind(wsId, now(), null, null, c.ip, action, target).run();

route('POST', '/api/share/info', false, async (c) => {
  const s = await guestShare(c, json(c));
  const n = await c.env.DB.prepare('SELECT COUNT(*) n FROM share_items WHERE share_id=?').bind(s.id).first<any>();
  return { workspace: s.ws_name, by: s.by_name ?? '', email: maskEmail(s.email), expiresAt: s.expires_at, entries: n.n };
});

route('POST', '/api/share/code', false, async (c) => {
  const s = await guestShare(c, json(c)), db = c.env.DB, t = now();
  const last = await db.prepare('SELECT sent_at FROM share_codes WHERE share_id=?').bind(s.id).first<any>();
  if (last && t - last.sent_at < SHARE_CODE_RESEND_MS) fail(429, 'A code was sent a moment ago — wait before asking for another', Math.ceil((SHARE_CODE_RESEND_MS - (t - last.sent_at)) / 1000) + 15);
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, '0');
  await db.prepare('INSERT OR REPLACE INTO share_codes (share_id,code_hash,sent_at,expires_at,tries) VALUES (?,?,?,?,0)')
    .bind(s.id, await sha256Hex(`${s.id}|${code}`), t, t + SHARE_CODE_TTL_MS).run();
  if (c.env.OTP_ECHO === '1') return { ok: true, echo: code };
  const err = await sendMail(c.env, s.ws_id, s.email, `${code} is your Vault code`,
    `<p>Your code to open what ${escHtml(s.by_name ?? 'a Vault member')} shared with you:</p><p style="font-size:28px;font-weight:600;letter-spacing:4px;font-family:ui-monospace,monospace">${code}</p>`
    + mailNote('It works once, for 10 minutes. If you did not ask for it, somebody has your link: tell the person who shared it with you.'));
  if (err) { await db.prepare('DELETE FROM share_codes WHERE share_id=?').bind(s.id).run(); fail(err.startsWith(MAIL_LIMIT_NOTE) ? 429 : 502, err.startsWith(MAIL_LIMIT_NOTE) ? 'No more codes can be emailed today — try again tomorrow, or ask the person who gave you this link' : 'The code could not be sent — try again in a minute'); }
  return { ok: true };
});

route('POST', '/api/share/verify', false, async (c) => {
  const b = json(c), s = await guestShare(c, b), db = c.env.DB;
  const code = await db.prepare('SELECT code_hash, expires_at, tries FROM share_codes WHERE share_id=?').bind(s.id).first<any>();
  if (!code || code.expires_at <= now()) fail(400, 'The code has expired — ask for a new one');
  if (code.tries >= SHARE_CODE_TRIES) fail(400, 'Too many wrong codes — ask for a new one');
  await db.prepare('UPDATE share_codes SET tries = tries + 1 WHERE share_id=?').bind(s.id).run();
  if (typeof b.code !== 'string' || !/^\d{6}$/.test(b.code) || (await sha256Hex(`${s.id}|${b.code}`)) !== code.code_hash) {
    await guestAudit(c, s.ws_id, 'share.badcode', s.id);
    fail(400, code.tries + 1 >= SHARE_CODE_TRIES ? 'Wrong code. Ask for a new one' : 'Wrong code');
  }
  const session = randomId(32);
  await db.batch([
    db.prepare('DELETE FROM share_codes WHERE share_id=?').bind(s.id),
    db.prepare('INSERT INTO share_sessions (token_hash,share_id,ip,expires_at) VALUES (?,?,?,?)').bind(await sha256Hex(session), s.id, c.ip, now() + SHARE_SESSION_MS),
  ]);
  // The server's layer comes off here; what is returned still needs the secret from the link, which never left the browser.
  const inner = await openAsServer(JSON.parse(c.env.SERVER_SIGNING_JWK), s.id, s.escrow);
  const items = await db.prepare('SELECT node_id, head FROM share_items WHERE share_id=?').bind(s.id).all<any>();
  const fields = await db.prepare(`SELECT node_id, field_id FROM share_secrets WHERE share_id=? AND ct<>''`).bind(s.id).all<any>();
  await guestAudit(c, s.ws_id, 'share.open', s.id);
  return { session, inner, items: items.results, fields: fields.results, expiresAt: s.expires_at, sessionMs: SHARE_SESSION_MS };
});

/** One secret field per request: this is what the view counter counts, and a guest has no other way to the value. */
route('POST', '/api/share/reveal', false, async (c) => {
  const b = json(c), db = c.env.DB;
  if (!isId(b.session) || !isId(b.node) || !isId(b.field)) fail(400, 'Bad request');
  const th = await sha256Hex(b.session);
  const s = await db.prepare(
    `SELECT x.share_id, s.ws_id FROM share_sessions x JOIN shares s ON s.id = x.share_id
     WHERE x.token_hash=?1 AND x.expires_at > ?2 AND s.ended_at IS NULL AND s.expires_at > ?2`).bind(th, now()).first<any>();
  if (!s) fail(401, 'The session has ended — open the link again');
  const row = await db.prepare(`SELECT ct FROM share_secrets WHERE share_id=? AND node_id=? AND field_id=? AND ct<>''`).bind(s.share_id, b.node, b.field).first<any>();
  if (!row) fail(404, 'Not found');
  await db.batch([
    db.prepare('UPDATE share_secrets SET views = views + 1, last_view=?, last_ip=? WHERE share_id=? AND node_id=? AND field_id=?').bind(now(), c.ip, s.share_id, b.node, b.field),
    db.prepare('UPDATE share_sessions SET expires_at=? WHERE token_hash=?').bind(now() + SHARE_SESSION_MS, th),
  ]);
  await guestAudit(c, s.ws_id, 'share.reveal', `${s.share_id}:${b.node}`);
  return { ct: row.ct };
});

// ---------- secure tunnel: the member's side ----------
const TUNNEL_MAX_ACTIVE = 100;
const tunnelLink = (env: Env, id: string, secret: string, open = false) => `${env.APP_ORIGIN}/#/t/${id}.${secret}${open ? '/open' : ''}`;

/** Ending a tunnel deletes everything that was sent into it; the row stays, with its counters, until dismissed. */
function endTunnelStmts(db: D1Database, id: string, reason: 'revoked' | 'expired'): D1PreparedStatement[] {
  return [
    db.prepare(`UPDATE tunnels SET ended_at=?, end_reason=?, link_sealed='' WHERE id=? AND ended_at IS NULL`).bind(now(), reason, id),
    db.prepare('DELETE FROM tunnel_chunks WHERE drop_id IN (SELECT id FROM tunnel_drops WHERE tunnel_id=?)').bind(id),
    db.prepare('DELETE FROM tunnel_drops WHERE tunnel_id=?').bind(id),
    db.prepare('DELETE FROM tunnel_codes WHERE tunnel_id=?').bind(id),
    db.prepare('DELETE FROM tunnel_sessions WHERE tunnel_id=?').bind(id),
  ];
}
async function expireTunnels(db: D1Database) {
  const due = await db.prepare('SELECT id FROM tunnels WHERE ended_at IS NULL AND expires_at <= ? LIMIT 50').bind(now()).all<any>();
  if (due.results.length) await db.batch(due.results.flatMap((r) => endTunnelStmts(db, r.id, 'expired')));
}
/** A delivery that was started and never finished (a closed tab) is removed after an hour. */
async function sweepTunnels(db: D1Database) {
  const old = now() - 3600_000;
  await db.batch([
    db.prepare('DELETE FROM tunnel_chunks WHERE drop_id IN (SELECT id FROM tunnel_drops WHERE complete=0 AND created_at < ?)').bind(old),
    db.prepare('DELETE FROM tunnel_drops WHERE complete=0 AND created_at < ?').bind(old),
    db.prepare('DELETE FROM tunnel_sessions WHERE expires_at < ?').bind(now()),
    db.prepare('DELETE FROM tunnel_codes WHERE expires_at < ?').bind(now()),
  ]);
}

/** A member sees the tunnels they opened; an admin sees the workspace's. What was sent is not here: it is read with a code. */
route('GET', '/api/tunnels', true, async (c) => {
  const db = c.env.DB;
  await expireTunnels(db);
  const all = ROLE_RANK[c.me!.role] >= ROLE_RANK.admin ? 1 : 0;
  const r = await db.prepare(
    `SELECT t.id, t.email, t.label, t.link_sealed, t.created_by, t.created_at, t.expires_at, t.ended_at, t.end_reason, t.drops_total, t.opens, t.last_open,
       (SELECT COUNT(*) FROM tunnel_drops d WHERE d.tunnel_id = t.id AND d.complete = 1) drops,
       (SELECT COALESCE(SUM(d.size), 0) FROM tunnel_drops d WHERE d.tunnel_id = t.id AND d.complete = 1) bytes,
       (SELECT MAX(d.created_at) FROM tunnel_drops d WHERE d.tunnel_id = t.id AND d.complete = 1) last_drop
     FROM tunnels t WHERE t.ws_id = ?1 AND (?2 = 1 OR t.created_by = ?3) ORDER BY t.created_at DESC LIMIT 300`).bind(ws(c), all, c.me!.userId).all<any>();
  return { enabled: sharingReady(c.env), tunnels: r.results };
});

route('POST', '/api/tunnels', true, async (c) => {
  if (!sharingReady(c.env)) fail(400, 'Email is not set up on this server, so tunnels are off');
  const b = json(c), db = c.env.DB;
  const label = typeof b.label === 'string' ? oneLine(b.label).trim() : '';
  if (!isId(b.id) || !emailOk(b.email) || label.length > TUNNEL_LABEL_MAX) fail(400, 'Bad tunnel');
  if (b.clientEmail != null && b.clientEmail !== '' && !emailOk(b.clientEmail)) fail(400, 'Bad client address');
  const ttl = SHARE_TTLS[String(b.ttl)];
  if (!ttl) fail(400, 'Choose how long the tunnel stays open');
  if (!isSecret(b.secret) || !isB64(b.linkSealed, 600) || !b.linkSealed) fail(400, 'Bad tunnel key');
  const active = await db.prepare('SELECT COUNT(*) n FROM tunnels WHERE ws_id=? AND ended_at IS NULL').bind(ws(c)).first<any>();
  if (active.n >= TUNNEL_MAX_ACTIVE) fail(409, 'Too many open tunnels in this workspace');
  const t = now(), email = b.email.toLowerCase(), me = c.me!;
  try {
    await db.prepare(`INSERT INTO tunnels (id,ws_id,email,label,auth_hash,link_sealed,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)`)
      .bind(b.id, ws(c), email, label, await sha256Hex(await shareAuthToken(b.secret)), b.linkSealed, me.userId, t, t + ttl).run();
  } catch (e) { console.error(e); fail(409, 'Could not open the tunnel — try again'); }
  const until = new Date(t + ttl).toUTCString(), about = label ? ` (“${escHtml(label)}”)` : '';
  // The address that will read gets the link, so it can open what arrives; the sender's copy goes out only if asked.
  const mailError = await sendMail(c.env, ws(c), email, `A secure tunnel to ${email} is open`,
    `<p>${escHtml(me.name)} opened a secure tunnel${about}. What is sent into it can be read only from this address.</p>${mailButton(tunnelLink(c.env, b.id, b.secret, true), 'Open what was sent')}`
    + `<p>The link to give to the person who will send: <a href="${tunnelLink(c.env, b.id, b.secret)}">${tunnelLink(c.env, b.id, b.secret)}</a></p>`
    + mailNote(`Reading asks for a 6-digit code, sent to this address each time. The tunnel closes on ${until} and what it holds is deleted then.`));
  let clientMailError: string | null = null;
  if (b.clientEmail) {
    clientMailError = await sendMail(c.env, ws(c), b.clientEmail, `${me.name} asks you to send access details securely`,
      `<p>${escHtml(me.name)} asks you to send passwords, access details or files${about} through a secure tunnel. Only ${escHtml(email)} can read what you send.</p>${mailButton(tunnelLink(c.env, b.id, b.secret), 'Open the tunnel')}`
      + mailNote(`Everything is encrypted in your browser before it leaves your device. The tunnel is open until ${until}.`));
  }
  await audit(c, 'tunnel.create', `${b.id}:${email}`);
  return { ok: true, expiresAt: t + ttl, mailError, clientMailError };
});

async function tunnelOfMine(c: Ctx, id: string) {
  const t = await c.env.DB.prepare('SELECT id, created_by, ended_at, email FROM tunnels WHERE id=? AND ws_id=?').bind(id, ws(c)).first<any>();
  if (!t) fail(404, 'Not found');
  if (t.created_by !== c.me!.userId) need(c, 'admin');
  return t;
}
route('POST', '/api/tunnels/:id/revoke', true, async (c, p) => {
  const t = await tunnelOfMine(c, p.id);
  if (!t.ended_at) await c.env.DB.batch(endTunnelStmts(c.env.DB, p.id, 'revoked'));
  await audit(c, 'tunnel.revoke', `${p.id}:${t.email}`);
  return { ok: true };
});
route('POST', '/api/tunnels/:id/forget', true, async (c, p) => {
  const t = await tunnelOfMine(c, p.id);
  if (!t.ended_at) fail(400, 'Close the tunnel first');
  await c.env.DB.prepare('DELETE FROM tunnels WHERE id=?').bind(p.id).run();
  await audit(c, 'tunnel.forget', p.id);
  return { ok: true };
});

// ---------- secure tunnel: the link's side (no key file, no account) ----------
async function guestTunnel(c: Ctx, b: any) {
  if (!isId(b.id) || typeof b.auth !== 'string' || !/^[0-9a-f]{64}$/.test(b.auth)) fail(404, 'This link is not valid any more');
  const t = await c.env.DB.prepare(
    `SELECT t.id, t.ws_id, t.email, t.label, t.auth_hash, t.expires_at, t.ended_at, w.name ws_name, u.name by_name
     FROM tunnels t JOIN workspaces w ON w.id = t.ws_id LEFT JOIN users u ON u.id = t.created_by WHERE t.id = ?`).bind(b.id).first<any>();
  if (!t || t.ended_at || t.expires_at <= now() || t.auth_hash !== (await sha256Hex(b.auth))) fail(404, 'This link is not valid any more');
  return t;
}
const tunnelUsed = (db: D1Database, id: string) =>
  db.prepare('SELECT COUNT(*) n, COALESCE(SUM(size), 0) bytes FROM tunnel_drops WHERE tunnel_id=?').bind(id).first<any>();

/** The address is given in full on purpose: the sender has to see who will read before typing anything. */
route('POST', '/api/tunnel/info', false, async (c) => {
  const t = await guestTunnel(c, json(c));
  const used = await tunnelUsed(c.env.DB, t.id);
  return {
    email: t.email, label: t.label, workspace: t.ws_name, by: t.by_name ?? '', expiresAt: t.expires_at,
    serverKey: (await serverKey(c.env)).pub, full: used.n >= TUNNEL_MAX_DROPS || used.bytes >= TUNNEL_TOTAL_MAX,
  };
});

/** A finished delivery is counted and the reading address is told that something arrived (never what). */
async function dropArrived(c: Ctx, t: any, dropId: string) {
  await c.env.DB.batch([
    c.env.DB.prepare('UPDATE tunnel_drops SET complete=1 WHERE id=?').bind(dropId),
    c.env.DB.prepare('UPDATE tunnels SET drops_total = drops_total + 1 WHERE id=?').bind(t.id),
  ]);
  await guestAudit(c, t.ws_id, 'tunnel.drop', t.id);
  await sendMail(c.env, t.ws_id, t.email, `Something arrived in your secure tunnel`,
    `<p>New data was sent into the tunnel${t.label ? ` “${escHtml(t.label)}”` : ''} opened by ${escHtml(t.by_name ?? 'a Vault member')}.</p>`
    + `<p>Open it with the link from the email “A secure tunnel to ${escHtml(t.email)} is open”, or copy that link in Vault under Secure tunnels.</p>`
    + mailNote(`It stays readable until ${new Date(t.expires_at).toUTCString()}.`));
}

route('POST', '/api/tunnel/drop', false, async (c) => {
  const b = json(c), t = await guestTunnel(c, b), db = c.env.DB;
  const files: unknown[] = Array.isArray(b.files) ? b.files : [];
  const maxPieces = Math.ceil(TUNNEL_FILE_MAX / TUNNEL_CHUNK);
  if (!isId(b.drop) || !isB64(b.escrow, 2000) || !b.escrow || !isB64(b.head, 200_000) || !b.head) fail(400, 'Bad delivery');
  if (files.length > TUNNEL_MAX_FILES || files.some((n) => !Number.isInteger(n) || (n as number) < 1 || (n as number) > maxPieces)) fail(400, 'Too many or too large files');
  if (!Number.isInteger(b.size) || b.size < 0 || b.size > TUNNEL_DROP_MAX || (files.length === 0 && b.size !== 0)) fail(400, 'Too large');
  const used = await tunnelUsed(db, t.id);
  if (used.n >= TUNNEL_MAX_DROPS || used.bytes + b.size > TUNNEL_TOTAL_MAX) fail(409, 'This tunnel is full — ask for a new one');
  try {
    await db.prepare('INSERT INTO tunnel_drops (id,tunnel_id,created_at,ip,escrow,head,files,size,complete) VALUES (?,?,?,?,?,?,?,?,0)')
      .bind(b.drop, t.id, now(), c.ip, b.escrow, b.head, JSON.stringify(files), b.size).run();
  } catch (e) { console.error(e); fail(409, 'Could not start the delivery — try again'); }
  if (!files.length) await dropArrived(c, t, b.drop);
  return { ok: true, complete: !files.length };
});

const openDrop = (db: D1Database, tunnelId: string, dropId: unknown) => isId(dropId)
  ? db.prepare('SELECT id, files FROM tunnel_drops WHERE id=? AND tunnel_id=? AND complete=0').bind(dropId, tunnelId).first<any>() : null;

route('POST', '/api/tunnel/chunk', false, async (c) => {
  const b = json(c), t = await guestTunnel(c, b), db = c.env.DB;
  const d = await openDrop(db, t.id, b.drop);
  if (!d) fail(404, 'The delivery was not found — start again');
  const pieces: number[] = JSON.parse(d.files);
  if (!Number.isInteger(b.file) || !Number.isInteger(b.seq) || b.file < 0 || b.file >= pieces.length || b.seq < 0 || b.seq >= pieces[b.file]) fail(400, 'Bad piece');
  // 12 bytes of nonce and 16 of tag on top of a piece, in base64
  if (!isB64(b.ct, Math.ceil((TUNNEL_CHUNK + 28) / 3) * 4) || !b.ct) fail(400, 'Bad piece');
  await db.prepare('INSERT OR REPLACE INTO tunnel_chunks (drop_id,file_no,seq,ct) VALUES (?,?,?,?)').bind(d.id, b.file, b.seq, b.ct).run();
  return { ok: true };
});

route('POST', '/api/tunnel/done', false, async (c) => {
  const b = json(c), t = await guestTunnel(c, b), db = c.env.DB;
  const d = await openDrop(db, t.id, b.drop);
  if (!d) fail(404, 'The delivery was not found — start again');
  const want = (JSON.parse(d.files) as number[]).reduce((a, n) => a + n, 0);
  const have = await db.prepare('SELECT COUNT(*) n FROM tunnel_chunks WHERE drop_id=?').bind(d.id).first<any>();
  if (have.n !== want) fail(409, 'Some of the files did not arrive — send again');
  await dropArrived(c, t, d.id);
  return { ok: true };
});

route('POST', '/api/tunnel/code', false, async (c) => {
  const t = await guestTunnel(c, json(c)), db = c.env.DB, at = now();
  const last = await db.prepare('SELECT sent_at FROM tunnel_codes WHERE tunnel_id=?').bind(t.id).first<any>();
  if (last && at - last.sent_at < SHARE_CODE_RESEND_MS) fail(429, 'A code was sent a moment ago — wait before asking for another', Math.ceil((SHARE_CODE_RESEND_MS - (at - last.sent_at)) / 1000) + 15);
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, '0');
  await db.prepare('INSERT OR REPLACE INTO tunnel_codes (tunnel_id,code_hash,sent_at,expires_at,tries) VALUES (?,?,?,?,0)')
    .bind(t.id, await sha256Hex(`${t.id}|${code}`), at, at + SHARE_CODE_TTL_MS).run();
  if (c.env.OTP_ECHO === '1') return { ok: true, echo: code };
  const err = await sendMail(c.env, t.ws_id, t.email, `${code} is your Vault code`,
    `<p>Your code to read what was sent into your secure tunnel:</p><p style="font-size:28px;font-weight:600;letter-spacing:4px;font-family:ui-monospace,monospace">${code}</p>`
    + mailNote('It works once, for 10 minutes. If you did not ask for it, somebody else has the tunnel link and tried to read: nothing was shown to them.'));
  if (err) { await db.prepare('DELETE FROM tunnel_codes WHERE tunnel_id=?').bind(t.id).run(); fail(err.startsWith(MAIL_LIMIT_NOTE) ? 429 : 502, err.startsWith(MAIL_LIMIT_NOTE) ? 'No more codes can be emailed today — try again tomorrow, or ask the person who gave you this link' : 'The code could not be sent — try again in a minute'); }
  return { ok: true };
});

route('POST', '/api/tunnel/verify', false, async (c) => {
  const b = json(c), t = await guestTunnel(c, b), db = c.env.DB;
  const code = await db.prepare('SELECT code_hash, expires_at, tries FROM tunnel_codes WHERE tunnel_id=?').bind(t.id).first<any>();
  if (!code || code.expires_at <= now()) fail(400, 'The code has expired — ask for a new one');
  if (code.tries >= SHARE_CODE_TRIES) fail(400, 'Too many wrong codes — ask for a new one');
  await db.prepare('UPDATE tunnel_codes SET tries = tries + 1 WHERE tunnel_id=?').bind(t.id).run();
  if (typeof b.code !== 'string' || !/^\d{6}$/.test(b.code) || (await sha256Hex(`${t.id}|${b.code}`)) !== code.code_hash) {
    await guestAudit(c, t.ws_id, 'tunnel.badcode', t.id);
    fail(400, code.tries + 1 >= SHARE_CODE_TRIES ? 'Wrong code. Ask for a new one' : 'Wrong code');
  }
  const session = randomId(32);
  await db.batch([
    db.prepare('DELETE FROM tunnel_codes WHERE tunnel_id=?').bind(t.id),
    db.prepare('INSERT INTO tunnel_sessions (token_hash,tunnel_id,ip,expires_at) VALUES (?,?,?,?)').bind(await sha256Hex(session), t.id, c.ip, now() + SHARE_SESSION_MS),
    db.prepare('UPDATE tunnels SET opens = opens + 1, last_open=? WHERE id=?').bind(now(), t.id),
  ]);
  // The server's layer of every delivery's key comes off here; each still needs the secret from the link.
  const rows = await db.prepare('SELECT id, created_at, escrow, head, files, size FROM tunnel_drops WHERE tunnel_id=? AND complete=1 ORDER BY created_at DESC').bind(t.id).all<any>();
  const priv = JSON.parse(c.env.SERVER_SIGNING_JWK), drops = [];
  for (const d of rows.results) drops.push({ id: d.id, at: d.created_at, inner: await openAsServer(priv, d.id, d.escrow), head: d.head, files: JSON.parse(d.files), size: d.size });
  await guestAudit(c, t.ws_id, 'tunnel.open', t.id);
  return { session, drops, expiresAt: t.expires_at, sessionMs: SHARE_SESSION_MS };
});

/** One piece of one file, for a reader with a session. */
route('POST', '/api/tunnel/file', false, async (c) => {
  const b = json(c), db = c.env.DB;
  if (!isId(b.session) || !isId(b.drop) || !Number.isInteger(b.file) || !Number.isInteger(b.seq)) fail(400, 'Bad request');
  const th = await sha256Hex(b.session);
  const s = await db.prepare(
    `SELECT x.tunnel_id FROM tunnel_sessions x JOIN tunnels t ON t.id = x.tunnel_id
     WHERE x.token_hash=?1 AND x.expires_at > ?2 AND t.ended_at IS NULL AND t.expires_at > ?2`).bind(th, now()).first<any>();
  if (!s) fail(401, 'The session has ended — open the link again');
  const row = await db.prepare(
    `SELECT ch.ct FROM tunnel_chunks ch JOIN tunnel_drops d ON d.id = ch.drop_id
     WHERE d.id=? AND d.tunnel_id=? AND d.complete=1 AND ch.file_no=? AND ch.seq=?`).bind(b.drop, s.tunnel_id, b.file, b.seq).first<any>();
  if (!row) fail(404, 'Not found');
  await db.prepare('UPDATE tunnel_sessions SET expires_at=? WHERE token_hash=?').bind(now() + SHARE_SESSION_MS, th).run();
  return { ct: row.ct };
});

// ---------- limits ----------
const MAX_BODY = 8_000_000;
const MAX_OPEN_REQUESTS = 50;
const GENERAL_WINDOW_S = 10;   // must match RL_GENERAL.simple.period in wrangler.jsonc
const SENSITIVE_WINDOW_S = 60; // must match RL_SENSITIVE.simple.period
const MAX_NODES_PER_WORKSPACE = 20_000;
const SENSITIVE = new Set(['/api/workspaces', '/api/invite/check', '/api/invite/redeem', '/api/share/info', '/api/share/code', '/api/share/verify',
  '/api/tunnel/info', '/api/tunnel/code', '/api/tunnel/verify', '/api/tunnel/drop']);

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

/**
 * The site moved: a request to a former hostname goes to the same path and query on APP_ORIGIN (the browser keeps
 * the #fragment, so invite links keep working). 308 keeps the method of a non-GET request.
 */
export function movedTo(url: URL, method: string, env: Pick<Env, 'OLD_HOSTS' | 'APP_ORIGIN'>): { location: string; status: number } | null {
  const old = (env.OLD_HOSTS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!old.includes(url.hostname.toLowerCase())) return null;
  return { location: new URL(url.pathname + url.search, env.APP_ORIGIN).toString(), status: method === 'GET' || method === 'HEAD' ? 301 : 308 };
}

// ---------- entry ----------
export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const moved = movedTo(url, req.method, env);
    if (moved) return harden(Response.redirect(moved.location, moved.status));
    if (url.protocol === 'http:' && env.APP_ORIGIN.startsWith('https://')) {
      url.protocol = 'https:';
      return harden(Response.redirect(url.toString(), 301));
    }
    const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
    const general = await env.RL_GENERAL.limit({ key: ip });
    if (!url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') return harden(new Response('Method not allowed', { status: 405 }));
      if (!general.success) return harden(new Response('Too many requests', { status: 429, headers: { 'Retry-After': String(GENERAL_WINDOW_S) } }));
      return harden(await env.ASSETS.fetch(req));
    }
    const nonce = req.headers.get('X-Nonce') || '';
    const c: Ctx = { env, req, url, nonce, ip, body: '' };
    try {
      // The 429 is signed like any other answer, otherwise the client would read it as a MITM.
      if (!general.success) fail(429, 'Too many requests — wait a few seconds and try again', GENERAL_WINDOW_S);
      if (SENSITIVE.has(url.pathname) && !(await env.RL_SENSITIVE.limit({ key: `${ip}|${url.pathname}` })).success) fail(429, 'Too many attempts — wait a minute and try again', SENSITIVE_WINDOW_S);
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
      if (e instanceof HttpError && e.retryAfter) res.headers.set('Retry-After', String(e.retryAfter));
      return harden(res);
    }
    return harden(new Response('unreachable', { status: 500 }));
  },
  /** Hourly (see "triggers" in wrangler.jsonc): shares and tunnels past their time are ended even if nobody opens Vault. */
  async scheduled(_event: ScheduledController, env: Env): Promise<void> {
    await expireShares(env.DB);
    await env.DB.prepare('DELETE FROM share_sessions WHERE expires_at < ?').bind(now()).run();
    await env.DB.prepare('DELETE FROM share_codes WHERE expires_at < ?').bind(now()).run();
    await expireTunnels(env.DB);
    await sweepTunnels(env.DB);
    await env.DB.prepare('DELETE FROM mail_quota WHERE day < ?').bind(new Date(now() - 7 * 86400000).toISOString().slice(0, 10)).run();
  },
};
