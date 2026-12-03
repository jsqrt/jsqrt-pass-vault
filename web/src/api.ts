import { enc, sha256Hex, randomId, reqString, resString, importVerifyKey, sign, verify, fingerprint, type PubJwk } from '../../shared/proto';
import type { Identity } from './crypto';

export class MitmError extends Error {
  constructor(public expected: string, public received: string) { super('Server signature mismatch'); }
}
export class ApiError extends Error {
  constructor(public status: number, msg: string) { super(msg); }
}

let identity: Identity | null = null;
let pinned: { jwk: PubJwk; key: CryptoKey } | null = null;
const listeners = new Set<(e: MitmError) => void>();
export const onMitm = (f: (e: MitmError) => void) => { listeners.add(f); return () => listeners.delete(f); };

export async function pinServerKey(jwk: PubJwk) {
  pinned = { jwk, key: await importVerifyKey(jwk) };
}
export function setIdentity(id: Identity | null) { identity = id; }

/** Every API call: random nonce, request signed with the device key, response signature checked against the pinned server key. */
export async function call<T = any>(method: 'GET' | 'POST', path: string, body?: unknown, opts: { auth?: boolean } = {}): Promise<T> {
  const auth = opts.auth ?? true;
  const nonce = randomId(16);
  const text = body === undefined ? '' : JSON.stringify(body);
  const headers: Record<string, string> = { 'X-Nonce': nonce };
  if (text) headers['Content-Type'] = 'application/json';
  if (auth) {
    if (!identity) throw new ApiError(401, 'Locked');
    const ts = String(Date.now());
    headers['X-Key-Id'] = identity.file.keyId;
    headers['X-Ts'] = ts;
    headers['X-Sig'] = await sign(identity.signKey, reqString(method, path, ts, nonce, await sha256Hex(text)));
  }
  const res = await fetch(path, { method, headers, body: text || undefined, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' });
  const raw = await res.text();
  const sig = res.headers.get('X-Vault-Sig') || '';
  if (pinned) {
    const ok = sig && (await verify(pinned.key, sig, resString(nonce, res.status, await sha256Hex(raw))));
    if (!ok) {
      const e = new MitmError(await fingerprint(pinned.jwk), sig ? 'signature does not verify' : 'no signature');
      listeners.forEach((f) => f(e));
      throw e;
    }
  }
  let data: any;
  try { data = JSON.parse(raw); } catch { throw new ApiError(res.status, 'Unexpected server response'); }
  if (!res.ok) throw new ApiError(res.status, data?.error || `Error ${res.status}`);
  return data as T;
}

/** First contact: fetch server key (TOFU during setup) and, if a key is pinned, prove the server holds the pinned key. */
export async function hello(): Promise<{ setup: boolean; serverKey: PubJwk; time: number; serverFp: string }> {
  const nonce = randomId(16);
  const res = await fetch('/api/hello', { headers: { 'X-Nonce': nonce }, cache: 'no-store', credentials: 'omit' });
  const raw = await res.text();
  const data = JSON.parse(raw);
  const sig = res.headers.get('X-Vault-Sig') || '';
  const serverFp = await fingerprint(data.serverKey);
  // The key the server claims must sign this very response…
  const claimed = await importVerifyKey(data.serverKey);
  const selfOk = sig && (await verify(claimed, sig, resString(nonce, res.status, await sha256Hex(raw))));
  // …and must equal the key pinned in the user's key file.
  if (pinned) {
    const pinnedFp = await fingerprint(pinned.jwk);
    if (!selfOk || pinnedFp !== serverFp) {
      const e = new MitmError(pinnedFp, selfOk ? serverFp : 'invalid signature');
      listeners.forEach((f) => f(e));
      throw e;
    }
  } else if (!selfOk) throw new MitmError('—', 'invalid signature');
  return { ...data, serverFp };
}

export { enc };
