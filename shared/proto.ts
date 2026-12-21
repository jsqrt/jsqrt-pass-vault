// Protocol helpers shared by the Worker and the browser. Pure WebCrypto.

export const enc = new TextEncoder();
export const dec = new TextDecoder();

export function b64(buf: ArrayBuffer | Uint8Array): string {
  const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
export function hex(buf: ArrayBuffer | Uint8Array): string {
  const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
}
export async function sha256Hex(data: string | Uint8Array<ArrayBuffer>): Promise<string> {
  const d = typeof data === 'string' ? enc.encode(data) : data;
  return hex(await crypto.subtle.digest('SHA-256', d));
}
export function randomId(bytes = 16): string {
  return hex(crypto.getRandomValues(new Uint8Array(bytes)));
}

export const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' } as const;
export const ECDSA_SIG = { name: 'ECDSA', hash: 'SHA-256' } as const;

export type PubJwk = { kty: 'EC'; crv: 'P-256'; x: string; y: string };

export function pubOnly(j: JsonWebKey): PubJwk {
  return { kty: 'EC', crv: 'P-256', x: j.x!, y: j.y! };
}

/** Key id = first 24 hex chars of SHA-256 over "x.y" of the public key. */
export async function keyIdOf(pub: PubJwk): Promise<string> {
  return (await sha256Hex(`${pub.x}.${pub.y}`)).slice(0, 24);
}

/** Human fingerprint: 8 groups of 4 hex chars of SHA-256 over the public key. */
export async function fingerprint(pub: PubJwk): Promise<string> {
  const h = (await sha256Hex(`${pub.x}.${pub.y}`)).slice(0, 32).toUpperCase();
  return h.match(/.{4}/g)!.join(' ');
}

export async function importVerifyKey(pub: PubJwk): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', { ...pub, ext: true }, ECDSA, false, ['verify']);
}
export async function importSignKey(priv: JsonWebKey): Promise<CryptoKey> {
  const { kty, crv, x, y, d } = priv;
  return crypto.subtle.importKey('jwk', { kty, crv, x, y, d, ext: true }, ECDSA, false, ['sign']);
}
export async function sign(key: CryptoKey, msg: string): Promise<string> {
  return b64(await crypto.subtle.sign(ECDSA_SIG, key, enc.encode(msg)));
}
export async function verify(key: CryptoKey, sigB64: string, msg: string): Promise<boolean> {
  try {
    return await crypto.subtle.verify(ECDSA_SIG, key, unb64(sigB64), enc.encode(msg));
  } catch {
    return false;
  }
}

export const reqString = (method: string, path: string, ts: string, nonce: string, bodyHash: string) =>
  `VAULT-REQ\n${method.toUpperCase()}\n${path}\n${ts}\n${nonce}\n${bodyHash}`;
export const resString = (nonce: string, status: number, bodyHash: string) =>
  `VAULT-RES\n${nonce}\n${status}\n${bodyHash}`;
export const certString = (userId: string, keyId: string, role: string, isRecovery: boolean) =>
  `VAULT-CERT\n${userId}\n${keyId}\n${role}\n${isRecovery ? 1 : 0}`;

export const GRACE_MS = 14 * 24 * 3600 * 1000;
export const INVITE_TTL_MS = 24 * 3600 * 1000;
export const REQ_SKEW_MS = 120 * 1000;

// ---------- sharing by email ----------
export const SHARE_TTLS: Record<string, number> = { '1h': 3600_000, '1d': 24 * 3600_000, '7d': 7 * 24 * 3600_000, '30d': 30 * 24 * 3600_000 };
export const SHARE_CODE_TTL_MS = 10 * 60 * 1000;
export const SHARE_CODE_RESEND_MS = 30 * 1000;
export const SHARE_CODE_TRIES = 5;
export const SHARE_SESSION_MS = 5 * 60 * 1000;
/** Emails per day (UTC): one workspace, and the whole server unless the MAIL_DAILY_TOTAL variable says otherwise. */
export const MAIL_DAILY_PER_WS = 200;
export const MAIL_DAILY_TOTAL = 1000;
/** Field types whose value a guest gets only on request, one counted request per field. */
export const isSecretType = (t: string) => t === 'secret' || t === 'totp';

export const b64url = (buf: ArrayBuffer | Uint8Array) => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64url = (s: string) => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));

/** What the server is shown instead of the link secret: enough to find the share, useless for decrypting it. */
export const shareAuthToken = (secret: string) => sha256Hex(`vault-share-auth\n${secret}`);

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const;
async function hkdfAes(material: ArrayBuffer | Uint8Array<ArrayBuffer>, info: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function gcmSeal(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return out;
}
async function gcmOpen(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(0, 12) }, key, data.subarray(12)));
}

/** Layer 1 of the escrow: the share key under a key derived from the link secret. Only a browser with the link opens it. */
export async function sealWithSecret(secret: string, shareId: string, data: Uint8Array<ArrayBuffer>): Promise<string> {
  return b64(await gcmSeal(await hkdfAes(unb64url(secret), `vault-share-enc|${shareId}`), data));
}
export async function openWithSecret(secret: string, shareId: string, sealed: string): Promise<Uint8Array<ArrayBuffer>> {
  return gcmOpen(await hkdfAes(unb64url(secret), `vault-share-enc|${shareId}`), unb64(sealed));
}

/** Layer 2: ECDH-ES to the server key (the one pinned in every key file). Only the server removes it, after a code. */
export async function sealToServer(serverKey: PubJwk, shareId: string, inner: string): Promise<string> {
  const eph = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']);
  const pub = await crypto.subtle.importKey('jwk', { ...serverKey, ext: true }, ECDH, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, eph.privateKey, 256);
  const ct = await gcmSeal(await hkdfAes(shared, `vault-share-escrow|${shareId}`), enc.encode(inner));
  const epk = pubOnly(await crypto.subtle.exportKey('jwk', eph.publicKey));
  return b64(enc.encode(JSON.stringify({ x: epk.x, y: epk.y, ct: b64(ct) })));
}
export async function openAsServer(serverPrivate: JsonWebKey, shareId: string, escrow: string): Promise<string> {
  const w = JSON.parse(dec.decode(unb64(escrow)));
  const { kty, crv, x, y, d } = serverPrivate;
  const priv = await crypto.subtle.importKey('jwk', { kty, crv, x, y, d, ext: true }, ECDH, false, ['deriveBits']);
  const epk = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: w.x, y: w.y, ext: true }, ECDH, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256);
  return dec.decode(await gcmOpen(await hkdfAes(shared, `vault-share-escrow|${shareId}`), unb64(w.ct)));
}

// ---------- secure tunnel: text and files sent in by someone outside, read by one address ----------
export const TUNNEL_CHUNK = 1024 * 1024;            // bytes of a file per stored piece
export const TUNNEL_MAX_FILES = 10;
export const TUNNEL_FILE_MAX = 10 * 1024 * 1024;
export const TUNNEL_DROP_MAX = 25 * 1024 * 1024;    // all files of one delivery
export const TUNNEL_TOTAL_MAX = 50 * 1024 * 1024;   // everything one tunnel holds
export const TUNNEL_MAX_DROPS = 20;
export const TUNNEL_TEXT_MAX = 20_000;
export const TUNNEL_LABEL_MAX = 120;
