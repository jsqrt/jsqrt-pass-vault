// Remembers *where* each key file is (a File System Access handle per key id), never its contents.
// Supported in Chromium browsers; elsewhere the user picks the file each time.

import { forgetKey } from './prefs';

const DB = 'vault-local', STORE = 'handles';

function idb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function tx<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await idb();
  return new Promise((res, rej) => {
    const r = f(db.transaction(STORE, mode).objectStore(STORE));
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}

export const fsSupported = () => typeof (window as any).showOpenFilePicker === 'function';

export async function handleFor(keyId: string): Promise<any | null> {
  if (!fsSupported()) return null;
  try { return (await tx('readonly', (s) => s.get(keyId))) ?? null; } catch { return null; }
}
export async function saveHandle(keyId: string, handle: any) { cache.set(keyId, handle); try { await tx('readwrite', (s) => s.put(handle, keyId)); } catch { /* ignore */ } }
export async function forgetHandle(keyId: string) { cache.delete(keyId); try { await tx('readwrite', (s) => s.delete(keyId)); } catch { /* ignore */ } }

/**
 * Remembers the file of this key and forgets every other key remembered at the same file: that file now holds
 * this key, so those entries are stale. Typical case: a workspace created twice under the same name, where the
 * second key file was saved over the first. Returns the key ids that were forgotten.
 */
export async function claimHandle(keyId: string, handle: any): Promise<string[]> {
  const stale: string[] = [];
  if (typeof handle?.isSameEntry === 'function') {
    let ids: IDBValidKey[] = [];
    try { ids = await tx('readonly', (s) => s.getAllKeys()); } catch { /* ignore */ }
    for (const id of ids) {
      if (typeof id !== 'string' || id === keyId) continue;
      const h = await handleFor(id);
      try { if (h && (await handle.isSameEntry(h))) stale.push(id); } catch { /* not comparable: keep it */ }
    }
  }
  await saveHandle(keyId, handle);
  for (const id of stale) { await forgetHandle(id); forgetKey(id); }
  return stale;
}

// Handles loaded ahead of time, so a click can ask for file access at once: browsers only show that prompt
// while the click is still "fresh", and reading IndexedDB first could take longer than they allow.
const cache = new Map<string, any>();
export async function preloadHandles(keyIds: string[]) {
  for (const id of keyIds) if (!cache.has(id)) cache.set(id, await handleFor(id));
}
export const cachedHandle = (keyId: string): any | undefined => cache.get(keyId);

/** The browser refused to open a file dialog because the click that asked for it is no longer "fresh". */
export class NeedsClick extends Error { constructor() { super('Press the button once more to choose your key file.'); } }
const activationLost = () => (navigator as any).userActivation ? !(navigator as any).userActivation.isActive : false;

/**
 * Opens the file dialog. `startIn` is a remembered handle: the dialog then opens in the folder of that file.
 * Throws NeedsClick instead of failing silently when the browser no longer counts this as a user action.
 */
export async function pickKeyFile(startIn?: any): Promise<{ text: string; name: string; handle?: any } | null> {
  if (fsSupported()) {
    const open = (opts: object) => (window as any).showOpenFilePicker({
      types: [{ description: 'Vault key', accept: { 'application/json': ['.vaultkey', '.json'] } }],
      excludeAcceptAllOption: false, multiple: false, ...opts,
    });
    let handle;
    try { [handle] = await open(startIn ? { startIn } : {}); }
    catch (e: any) {
      if (e?.name === 'AbortError') return null;
      if (e?.name === 'SecurityError' || e?.name === 'NotAllowedError' || activationLost()) throw new NeedsClick();
      if (!startIn) throw e;
      try { [handle] = await open({}); } // the remembered location was not accepted: an ordinary dialog
      catch (e2: any) { if (e2?.name === 'AbortError') return null; throw activationLost() ? new NeedsClick() : e2; }
    }
    const file = await handle.getFile();
    return { text: await file.text(), name: file.name, handle };
  }
  if (activationLost()) throw new NeedsClick(); // input.click() would do nothing, and nothing would ever resolve
  return new Promise((resolve) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.vaultkey,.json,application/json';
    input.oncancel = () => resolve(null); // without this a dismissed dialog would leave the caller waiting forever
    input.onchange = async () => {
      const f = input.files?.[0];
      resolve(f ? { text: await f.text(), name: f.name } : null);
    };
    input.click();
  });
}

/** True when the browser will let us read the file right now, without a click (permission kept from an earlier visit). */
export async function canReadSilently(handle: any): Promise<boolean> {
  try { return (await handle.queryPermission({ mode: 'read' })) === 'granted'; } catch { return false; }
}

/**
 * Saves a key file where the user chooses and returns a handle to that place, so later unlocks can read it
 * without asking for the file. Returns null when the browser has no save dialog or the user dismissed it.
 */
export async function saveKeyFileAs(json: string, suggestedName: string): Promise<{ handle: any; name: string } | null> {
  const picker = (window as any).showSaveFilePicker;
  if (typeof picker !== 'function') return null;
  try {
    const handle = await picker({ suggestedName, types: [{ description: 'Vault key', accept: { 'application/json': ['.vaultkey'] } }] });
    const w = await handle.createWritable();
    await w.write(json);
    await w.close();
    return { handle, name: handle.name };
  } catch (e: any) {
    if (e?.name === 'AbortError') return null;
    throw e;
  }
}
export const canSaveAs = () => typeof (window as any).showSaveFilePicker === 'function';

export class HandleError extends Error {
  /** denied: the browser refuses this file until asked again; dismissed: the prompt was closed; missing: the file is gone. */
  constructor(public reason: 'denied' | 'dismissed' | 'missing') { super(reason); }
}

/**
 * Reads the remembered key file. With `ask`, a missing permission is requested — that prompt only appears when
 * called directly from a click, so call this first thing in the click handler with a preloaded handle.
 */
export async function readHandle(handle: any, ask = true): Promise<{ text: string; name: string }> {
  let perm = 'prompt';
  try {
    perm = await handle.queryPermission({ mode: 'read' });
    if (perm !== 'granted' && ask) perm = await handle.requestPermission({ mode: 'read' });
  } catch { perm = 'denied'; } // e.g. no user activation left, or the browser blocks prompts for this site
  if (perm !== 'granted') throw new HandleError(perm === 'denied' ? 'denied' : 'dismissed');
  try {
    const f = await handle.getFile();
    return { text: await f.text(), name: f.name };
  } catch { throw new HandleError('missing'); }
}
