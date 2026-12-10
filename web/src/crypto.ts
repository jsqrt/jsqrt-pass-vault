import {
  enc, dec, b64, unb64, randomId, keyIdOf, fingerprint, importSignKey, importVerifyKey, sign, verify,
  certString, pubOnly, ECDSA, type PubJwk,
} from '../../shared/proto';

export { randomId, fingerprint, keyIdOf, certString, verify, importVerifyKey, sign };

/** Off until the team decides to protect key files with a passphrase. Loading an encrypted key file always works. */
export const PASSPHRASE_UI = false;

export type Role = 'owner' | 'admin' | 'editor';

export interface KeyFile {
  format: 'jsqrt-vault-key';
  v: 1;
  origin: string;
  workspace: { id: string; name: string };
  userId: string;
  keyId: string;
  name: string;
  role: Role;
  isRecovery: boolean;
  label: string;
  publicJwk: PubJwk;
  privateJwk?: JsonWebKey;
  encPrivate?: { kdf: 'PBKDF2-SHA256'; iter: number; salt: string; iv: string; ct: string };
  serverKey: PubJwk;
  trustRoot: { keyId: string; publicJwk: PubJwk };
  issuedAt: string;
}

export interface Identity {
  file: KeyFile;
  signKey: CryptoKey;
  ecdhKey: CryptoKey;
  privateJwk: JsonWebKey;
}

export async function generateKeyPair(): Promise<{ publicJwk: PubJwk; privateJwk: JsonWebKey; keyId: string }> {
  const kp = await crypto.subtle.generateKey(ECDSA, true, ['sign', 'verify']);
  const privateJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const publicJwk = pubOnly(privateJwk);
  return { publicJwk, privateJwk: { kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y, d: privateJwk.d }, keyId: await keyIdOf(publicJwk) };
}

async function passKey(pass: string, salt: Uint8Array<ArrayBuffer>, iter: number) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
export async function protectPrivate(privateJwk: JsonWebKey, pass: string): Promise<KeyFile['encPrivate']> {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12)), iter = 600_000;
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await passKey(pass, salt, iter), enc.encode(JSON.stringify(privateJwk)));
  return { kdf: 'PBKDF2-SHA256', iter, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}

export function parseKeyFile(text: string): KeyFile {
  let f: any;
  try { f = JSON.parse(text); } catch { throw new Error('This is not a Vault key file.'); }
  if (f?.format !== 'jsqrt-vault-key' || f.v !== 1 || !f.publicJwk || !f.serverKey || !f.trustRoot || !f.workspace?.id) throw new Error('This is not a Vault key file.');
  return f as KeyFile;
}

export async function openIdentity(file: KeyFile, pass?: string): Promise<Identity> {
  let jwk = file.privateJwk;
  if (!jwk && file.encPrivate) {
    if (!pass) throw new Error('PASSPHRASE_REQUIRED');
    const e = file.encPrivate;
    try {
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(e.iv) }, await passKey(pass, unb64(e.salt), e.iter), unb64(e.ct));
      jwk = JSON.parse(dec.decode(pt));
    } catch { throw new Error('Wrong passphrase.'); }
  }
  if (!jwk?.d) throw new Error('Key file has no private key.');
  if ((await keyIdOf(file.publicJwk)) !== file.keyId) throw new Error('Key file is corrupted (key id mismatch).');
  const { kty, crv, x, y, d } = jwk;
  const ecdhKey = await crypto.subtle.importKey('jwk', { kty, crv, x, y, d, ext: false }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  return { file, signKey: await importSignKey(jwk), ecdhKey, privateJwk: jwk };
}

// ---------- symmetric layer: AES-256-GCM, AAD binds ciphertext to its record ----------
export interface ScopeKey { id: string; version: number; raw: Uint8Array<ArrayBuffer>; key: CryptoKey }

export async function newScopeKey(id: string, version = 1): Promise<ScopeKey> {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return importScopeKey(id, version, raw);
}
export async function importScopeKey(id: string, version: number, raw: Uint8Array<ArrayBuffer>): Promise<ScopeKey> {
  return { id, version, raw, key: await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']) };
}
export async function seal(sk: ScopeKey, aad: string, obj: unknown): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(`${sk.id}|${aad}`) }, sk.key, enc.encode(JSON.stringify(obj))));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return b64(out);
}
export async function open<T = any>(sk: ScopeKey, aad: string, data: string): Promise<T> {
  const u = unb64(data);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12), additionalData: enc.encode(`${sk.id}|${aad}`) }, sk.key, u.subarray(12));
  return JSON.parse(dec.decode(pt));
}

/** The same sealing for raw bytes (pieces of a file): nothing is turned into JSON on the way. */
export async function sealBytes(sk: ScopeKey, aad: string, data: Uint8Array<ArrayBuffer>): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(`${sk.id}|${aad}`) }, sk.key, data));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return b64(out);
}
export async function openBytes(sk: ScopeKey, aad: string, data: string): Promise<Uint8Array<ArrayBuffer>> {
  const u = unb64(data);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12), additionalData: enc.encode(`${sk.id}|${aad}`) }, sk.key, u.subarray(12)));
}

// ---------- key wrapping: ECDH-ES (P-256) + HKDF-SHA256 + AES-256-GCM ----------
async function wrapKey(shared: ArrayBuffer, info: string) {
  const base = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const wrapInfo = (keyId: string, scopeId: string, v: number) => `vault-wrap|${keyId}|${scopeId}|${v}`;

export async function wrapFor(sk: ScopeKey, recipient: { keyId: string; publicJwk: PubJwk }): Promise<string> {
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = await crypto.subtle.importKey('jwk', { ...recipient.publicJwk, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, eph.privateKey, 256);
  const k = await wrapKey(shared, wrapInfo(recipient.keyId, sk.id, sk.version));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, sk.raw);
  const epk = pubOnly(await crypto.subtle.exportKey('jwk', eph.publicKey));
  return b64(enc.encode(JSON.stringify({ epk: { x: epk.x, y: epk.y }, iv: b64(iv), ct: b64(ct) })));
}
export async function unwrap(id: Identity, scopeId: string, version: number, wrapped: string): Promise<ScopeKey> {
  const w = JSON.parse(dec.decode(unb64(wrapped)));
  const epk = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: w.epk.x, y: w.epk.y, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: epk }, id.ecdhKey, 256);
  const k = await wrapKey(shared, wrapInfo(id.file.keyId, scopeId, version));
  const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(w.iv) }, k, unb64(w.ct)));
  return importScopeKey(scopeId, version, raw);
}

// ---------- certificates ----------
export async function issueCert(issuer: Identity, userId: string, keyId: string, role: Role, isRecovery: boolean) {
  return sign(issuer.signKey, certString(userId, keyId, role, isRecovery));
}

export async function buildKeyFile(p: {
  workspace: { id: string; name: string }; userId: string; name: string; role: Role; isRecovery: boolean; label: string;
  pair: { publicJwk: PubJwk; privateJwk: JsonWebKey; keyId: string };
  serverKey: PubJwk; trustRoot: { keyId: string; publicJwk: PubJwk }; passphrase?: string;
}): Promise<KeyFile> {
  const f: KeyFile = {
    format: 'jsqrt-vault-key', v: 1, origin: location.origin, workspace: p.workspace, userId: p.userId, keyId: p.pair.keyId,
    name: p.name, role: p.role, isRecovery: p.isRecovery, label: p.label, publicJwk: p.pair.publicJwk,
    serverKey: p.serverKey, trustRoot: p.trustRoot, issuedAt: new Date().toISOString(),
  };
  if (p.passphrase) f.encPrivate = await protectPrivate(p.pair.privateJwk, p.passphrase);
  else f.privateJwk = p.pair.privateJwk;
  return f;
}

export function downloadKeyFile(f: KeyFile, filename: string) {
  const blob = new Blob([JSON.stringify(f, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

// ---------- TOTP (RFC 6238) for template fields of type "totp" ----------
function base32(s: string): Uint8Array<ArrayBuffer> {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = s.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, val = 0; const out: number[] = [];
  for (const ch of clean) { val = (val << 5) | A.indexOf(ch); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
export async function totp(seed: string, t = Date.now()): Promise<string> {
  const key = await crypto.subtle.importKey('raw', base32(seed), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const ctr = new DataView(new ArrayBuffer(8));
  ctr.setUint32(4, Math.floor(t / 30000));
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, ctr.buffer));
  const o = h[h.length - 1] & 15;
  const n = (((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6;
  return String(n).padStart(6, '0');
}
