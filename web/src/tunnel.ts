import { call } from './api';
import { importScopeKey, seal, open, sealBytes, openBytes, randomId, type ScopeKey } from './crypto';
import {
  shareAuthToken, sealWithSecret, openWithSecret, sealToServer, type PubJwk,
  TUNNEL_CHUNK, TUNNEL_MAX_FILES, TUNNEL_FILE_MAX, TUNNEL_DROP_MAX, TUNNEL_TEXT_MAX,
} from '../../shared/proto';

/**
 * The link's side of a secure tunnel, without any screen: sending text and files in, and reading them back.
 * Neither side has a key file. The sender's browser makes a key per delivery and locks it twice, with the secret
 * from the link and for the server key; the reader's browser gets the server's layer removed after a code.
 */
export interface TunnelLink { id: string; secret: string; auth: string }
export interface TunnelInfo { email: string; label: string; workspace: string; by: string; expiresAt: number; serverKey: PubJwk; full: boolean }
/** A file to send: read in slices, so a large one is never held in memory twice. */
export interface Outgoing { name: string; type: string; size: number; read: (from: number, to: number) => Promise<Uint8Array<ArrayBuffer>> }
export interface DropHead { text: string; files: { name: string; type: string; size: number }[] }
export interface Drop { id: string; at: number; size: number; key: ScopeKey; head: DropHead; pieces: number[] }

const post = <T = any>(path: string, body: unknown) => call<T>('POST', path, body, { auth: false });

export async function tunnelLink(id: string, secret: string): Promise<TunnelLink> {
  return { id, secret, auth: await shareAuthToken(secret) };
}
export const tunnelInfo = (l: TunnelLink) => post<TunnelInfo>('/api/tunnel/info', { id: l.id, auth: l.auth });

/** Says why something cannot be sent, or null. The server checks the same limits. */
export function dropProblem(text: string, files: Pick<Outgoing, 'name' | 'size'>[]): string | null {
  const mb = (n: number) => `${Math.round(n / 1024 / 1024)} MB`;
  if (!text.trim() && !files.length) return 'Type something or attach a file.';
  if (text.length > TUNNEL_TEXT_MAX) return `The text is too long (${TUNNEL_TEXT_MAX.toLocaleString('en-GB')} characters at most).`;
  if (files.length > TUNNEL_MAX_FILES) return `At most ${TUNNEL_MAX_FILES} files at a time.`;
  const empty = files.find((f) => f.size === 0);
  if (empty) return `“${empty.name}” is empty.`;
  const big = files.find((f) => f.size > TUNNEL_FILE_MAX);
  if (big) return `“${big.name}” is larger than ${mb(TUNNEL_FILE_MAX)}.`;
  if (files.reduce((a, f) => a + f.size, 0) > TUNNEL_DROP_MAX) return `The files together are larger than ${mb(TUNNEL_DROP_MAX)}.`;
  return null;
}

/** Encrypts and sends one delivery. `progress` gets a number from 0 to 1. */
export async function sendDrop(l: TunnelLink, serverKey: PubJwk, text: string, files: Outgoing[], progress: (done: number) => void = () => {}) {
  const problem = dropProblem(text, files);
  if (problem) throw new Error(problem);
  const drop = randomId(16);
  const key = await importScopeKey(drop, 1, crypto.getRandomValues(new Uint8Array(32)));
  const head: DropHead = { text, files: files.map((f) => ({ name: f.name, type: f.type, size: f.size })) };
  const pieces = files.map((f) => Math.ceil(f.size / TUNNEL_CHUNK));
  const total = pieces.reduce((a, n) => a + n, 0) + 1;
  let done = 0;
  progress(0);
  await post('/api/tunnel/drop', {
    id: l.id, auth: l.auth, drop, files: pieces, size: files.reduce((a, f) => a + f.size, 0),
    escrow: await sealToServer(serverKey, drop, await sealWithSecret(l.secret, drop, key.raw)),
    head: await seal(key, 'head', head),
  });
  progress(++done / total);
  for (let f = 0; f < files.length; f++) {
    for (let seq = 0; seq < pieces[f]; seq++) {
      const bytes = await files[f].read(seq * TUNNEL_CHUNK, Math.min(files[f].size, (seq + 1) * TUNNEL_CHUNK));
      await post('/api/tunnel/chunk', { id: l.id, auth: l.auth, drop, file: f, seq, ct: await sealBytes(key, `file:${f}:${seq}`, bytes) });
      progress(++done / total);
    }
  }
  if (files.length) await post('/api/tunnel/done', { id: l.id, auth: l.auth, drop });
  return drop;
}

export const requestCode = (l: TunnelLink) => post<{ echo?: string }>('/api/tunnel/code', { id: l.id, auth: l.auth });

/** After the code: every delivery's key loses the server's layer there and the link's layer here. */
export async function readTunnel(l: TunnelLink, code: string) {
  const r = await post('/api/tunnel/verify', { id: l.id, auth: l.auth, code });
  const drops: Drop[] = [];
  for (const d of r.drops) {
    const key = await importScopeKey(d.id, 1, await openWithSecret(l.secret, d.id, d.inner));
    drops.push({ id: d.id, at: d.at, size: d.size, key, pieces: d.files, head: await open<DropHead>(key, 'head', d.head) });
  }
  return { session: r.session as string, sessionMs: r.sessionMs as number, expiresAt: r.expiresAt as number, drops };
}

export async function readFile(session: string, d: Drop, file: number): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Uint8Array(d.head.files[file].size);
  let at = 0;
  for (let seq = 0; seq < d.pieces[file]; seq++) {
    const r = await post('/api/tunnel/file', { session, drop: d.id, file, seq });
    const part = await openBytes(d.key, `file:${file}:${seq}`, r.ct);
    out.set(part, at); at += part.length;
  }
  if (at !== out.length) throw new Error('The file is incomplete.');
  return out;
}
