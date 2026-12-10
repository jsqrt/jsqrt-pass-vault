// Interface preferences kept in localStorage. Nothing here is secret: no keys, no decrypted names of folders
// or entries. It holds which workspaces this browser has opened (their names come from the key files),
// the sidebar state and, per workspace, the opaque ids of expanded folders and of the last place visited.

import type { KeyFile } from './crypto';

export interface KnownKey {
  keyId: string;
  workspaceId: string;
  workspaceName: string;
  userName: string;
  role: string;
  fileName: string;
  lastUsed: number;
}
interface WorkspacePrefs { open?: string[]; last?: string }
/** How the password generator was last set up. */
export interface GenOptions { length: number; upper: boolean; lower: boolean; digits: boolean; symbols: boolean; similar: boolean }
interface Prefs {
  side?: boolean;
  lastKeyId?: string;
  /**
   * Set once this browser has shown that asking to re-read a remembered file uses up the click without showing
   * anything (seen in Opera GX). From then on a click goes straight to the file dialog.
   */
  noRegrant?: boolean;
  gen?: GenOptions;
  known: KnownKey[];
  ws: Record<string, WorkspacePrefs>;
}

const KEY = 'vault-prefs-v1';
const SWITCH_KEY = 'vault-switch';
const LOCKED_KEY = 'vault-locked';
const MAX_KNOWN = 20;

function read(): Prefs {
  try {
    const p = JSON.parse(localStorage.getItem(KEY) || '{}');
    return { ...p, known: Array.isArray(p.known) ? p.known : [], ws: p.ws && typeof p.ws === 'object' ? p.ws : {} };
  } catch { return { known: [], ws: {} }; }
}
function write(p: Prefs) {
  try { localStorage.setItem(KEY, JSON.stringify(p)); } catch { /* storage disabled or full: preferences are optional */ }
}

export const getPrefs = read;
export function setSide(side: boolean) { write({ ...read(), side }); }
export function setNoRegrant() { write({ ...read(), noRegrant: true }); }
export function setGen(gen: GenOptions) { write({ ...read(), gen }); }

export function knownKeys(): KnownKey[] {
  return [...read().known].sort((a, b) => b.lastUsed - a.lastUsed);
}
/** Short key id, as shown in the sidebar. */
export const keyTag = (keyId: string) => `${keyId.slice(0, 4)}·${keyId.slice(4, 8)}`;
/** Another remembered key that would look the same in a list (e.g. two workspaces with the same name). */
export const lookalike = (all: KnownKey[], k: KnownKey) =>
  all.some((o) => o.keyId !== k.keyId && o.workspaceName === k.workspaceName && o.userName === k.userName && o.role === k.role);
export function rememberKey(kf: KeyFile, fileName: string) {
  const p = read();
  const entry: KnownKey = {
    keyId: kf.keyId, workspaceId: kf.workspace.id, workspaceName: kf.workspace.name, userName: kf.name, role: kf.role, fileName, lastUsed: Date.now(),
  };
  clearSwitch();
  try { sessionStorage.removeItem(LOCKED_KEY); } catch { /* ignore */ }
  write({ ...p, lastKeyId: kf.keyId, known: [entry, ...p.known.filter((k) => k.keyId !== kf.keyId)].slice(0, MAX_KNOWN) });
}
export function forgetKey(keyId: string) {
  const p = read();
  const gone = p.known.find((k) => k.keyId === keyId);
  const known = p.known.filter((k) => k.keyId !== keyId);
  const ws = { ...p.ws };
  if (gone && !known.some((k) => k.workspaceId === gone.workspaceId)) delete ws[gone.workspaceId];
  write({ ...p, known, ws, lastKeyId: p.lastKeyId === keyId ? undefined : p.lastKeyId });
}

export function wsPrefs(workspaceId: string): WorkspacePrefs { return read().ws[workspaceId] ?? {}; }
export function setWsPrefs(workspaceId: string, patch: WorkspacePrefs) {
  const p = read();
  write({ ...p, ws: { ...p.ws, [workspaceId]: { ...p.ws[workspaceId], ...patch } } });
}

/**
 * Set when the user (or the idle timer) locks this tab. The unlock screen then waits for a click instead of
 * opening the remembered key file by itself — otherwise locking would do nothing. A new tab starts without it.
 */
export function markLocked() { try { sessionStorage.setItem(LOCKED_KEY, '1'); } catch { /* ignore */ } }
export function wasLocked(): boolean { try { return sessionStorage.getItem(LOCKED_KEY) === '1'; } catch { return false; } }

/** Switching workspaces locks the tab (a reload drops every decrypted value); the choice survives it in sessionStorage. */
export function requestSwitch(keyId: string) { try { sessionStorage.setItem(SWITCH_KEY, keyId); } catch { /* ignore */ } }
/** Read without consuming: the unlock screen can mount more than once before the reload happens. Cleared once a key is used. */
export function pendingSwitch(): string | null {
  try { return sessionStorage.getItem(SWITCH_KEY); } catch { return null; }
}
export function clearSwitch() { try { sessionStorage.removeItem(SWITCH_KEY); } catch { /* ignore */ } }
