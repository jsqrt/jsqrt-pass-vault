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
