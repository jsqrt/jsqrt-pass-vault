// Remembers *where* the key file is (a File System Access handle), never its contents.
// Supported in Chromium browsers; elsewhere the user picks the file each time.

const DB = 'vault-local', STORE = 'handles', KEY = 'keyfile';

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

export async function rememberedHandle(): Promise<any | null> {
  if (!fsSupported()) return null;
  try { return (await tx('readonly', (s) => s.get(KEY))) ?? null; } catch { return null; }
}
export async function forgetHandle() { try { await tx('readwrite', (s) => s.delete(KEY)); } catch { /* ignore */ } }

export async function pickKeyFile(): Promise<{ text: string; name: string; handle?: any } | null> {
  if (fsSupported()) {
    try {
      const [handle] = await (window as any).showOpenFilePicker({
        types: [{ description: 'Vault key', accept: { 'application/json': ['.vaultkey', '.json'] } }],
        excludeAcceptAllOption: false, multiple: false,
      });
      const file = await handle.getFile();
      await tx('readwrite', (s) => s.put(handle, KEY));
      return { text: await file.text(), name: file.name, handle };
    } catch (e: any) {
      if (e?.name === 'AbortError') return null;
    }
  }
  return new Promise((resolve) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.vaultkey,.json,application/json';
    input.onchange = async () => {
      const f = input.files?.[0];
      resolve(f ? { text: await f.text(), name: f.name } : null);
    };
    input.click();
  });
}

export async function readHandle(handle: any): Promise<{ text: string; name: string }> {
  let perm = await handle.queryPermission({ mode: 'read' });
  if (perm !== 'granted') perm = await handle.requestPermission({ mode: 'read' });
  if (perm !== 'granted') throw new Error('Permission to read the key file was not granted.');
  const f = await handle.getFile();
  return { text: await f.text(), name: f.name };
}
