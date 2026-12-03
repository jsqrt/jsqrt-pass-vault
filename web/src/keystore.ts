// Remembers *where* each key file is (a File System Access handle per key id), never its contents.
// Supported in Chromium browsers; elsewhere the user picks the file each time.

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
export async function saveHandle(keyId: string, handle: any) { try { await tx('readwrite', (s) => s.put(handle, keyId)); } catch { /* ignore */ } }
export async function forgetHandle(keyId: string) { try { await tx('readwrite', (s) => s.delete(keyId)); } catch { /* ignore */ } }

export async function pickKeyFile(): Promise<{ text: string; name: string; handle?: any } | null> {
  if (fsSupported()) {
    try {
      const [handle] = await (window as any).showOpenFilePicker({
        types: [{ description: 'Vault key', accept: { 'application/json': ['.vaultkey', '.json'] } }],
        excludeAcceptAllOption: false, multiple: false,
      });
      const file = await handle.getFile();
      return { text: await file.text(), name: file.name, handle };
    } catch (e: any) {
      if (e?.name === 'AbortError') return null;
    }
  }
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
 * Reads the remembered key file. The permission prompt must be requested directly from a click, so call this
 * first thing in the click handler, with a handle that was loaded beforehand.
 */
export async function readHandle(handle: any): Promise<{ text: string; name: string }> {
  let perm = 'prompt';
  try {
    perm = await handle.queryPermission({ mode: 'read' });
    if (perm !== 'granted') perm = await handle.requestPermission({ mode: 'read' });
  } catch { perm = 'denied'; } // e.g. no user activation left, or the browser blocks prompts for this site
  if (perm !== 'granted') throw new HandleError(perm === 'denied' ? 'denied' : 'dismissed');
  try {
    const f = await handle.getFile();
    return { text: await f.text(), name: f.name };
  } catch { throw new HandleError('missing'); }
}
