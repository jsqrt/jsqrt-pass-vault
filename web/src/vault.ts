import { call, ApiError } from './api';
import {
  type Identity, type ScopeKey, type Role, type KeyFile, seal, open, unwrap, wrapFor, newScopeKey, randomId,
  generateKeyPair, issueCert, buildKeyFile, certString, verify, importVerifyKey, keyIdOf,
} from './crypto';
import type { PubJwk } from '../../shared/proto';

export const MERGE_WINDOW_MS = 30 * 60 * 1000;
export const REVIEW_AFTER_MS = 90 * 24 * 3600 * 1000;

export type FieldType = 'text' | 'secret' | 'url' | 'host' | 'port' | 'email' | 'multiline' | 'totp';
export const FIELD_TYPES: FieldType[] = ['text', 'secret', 'url', 'host', 'port', 'email', 'multiline', 'totp'];
export interface Field { id: string; label: string; type: FieldType; required: boolean }
export interface TemplateVersion { v: number; at: number; by: string; fields: Field[] }
export interface Template { id: string; ver: number; name: string; versions: TemplateVersion[] }
export interface Folder { id: string; ver: number; name: string; parentId: string | null; order: number; scopeId: string; createdAt: number }
export type StatusState = 'ok' | 'review' | 'broken';
export interface EntryStatus { state: StatusState; by: string; at: number; note?: string }
export interface Entry {
  id: string; ver: number; scopeId: string; folderId: string; title: string; templateId: string; templateVersion: number;
  values: Record<string, string>; status: EntryStatus; order: number; createdAt: number; updatedAt: number; updatedBy: string;
}
export interface Revision {
  id: string; seq: number; author: string; at: number; endAt: number; by: string; edits: number; changed: string[];
  snapshot: { title: string; templateId: string; templateVersion: number; values: Record<string, string>; status: EntryStatus };
}
export interface DirUser { id: string; name: string; role: Role; status: string; email?: string; initial_scopes?: string; device_label?: string; created_at?: number }
export interface DirKey {
  id: string; user_id: string; public_jwk: string; cert: string; issuer_key_id: string; label?: string; is_recovery: number;
  status: string; first_ip?: string; last_ip?: string; created_at?: number; last_seen?: number; blocked_at?: number; verified?: boolean;
}

const uid = () => randomId(16);

export const DEFAULT_TEMPLATES: { name: string; fields: [string, FieldType, boolean][] }[] = [
  { name: 'FTP access', fields: [['Host', 'host', true], ['Port', 'port', true], ['Protocol', 'text', true], ['Username', 'text', true], ['Password', 'secret', true], ['Root path', 'text', false], ['Notes', 'multiline', false]] },
  { name: 'Web login', fields: [['URL', 'url', true], ['Username', 'text', true], ['Password', 'secret', true], ['2FA seed', 'totp', false], ['Notes', 'multiline', false]] },
  { name: 'SSH', fields: [['Host', 'host', true], ['Port', 'port', true], ['User', 'text', true], ['Password or private key', 'secret', true], ['Passphrase', 'secret', false], ['Notes', 'multiline', false]] },
  { name: 'Database', fields: [['Host', 'host', true], ['Port', 'port', true], ['Database', 'text', true], ['User', 'text', true], ['Password', 'secret', true], ['Notes', 'multiline', false]] },
  { name: 'API key', fields: [['Service', 'text', true], ['Key', 'secret', true], ['Scope', 'text', false], ['Notes', 'multiline', false]] },
  { name: 'Email account', fields: [['Address', 'email', true], ['Password', 'secret', true], ['IMAP / SMTP', 'host', false], ['Notes', 'multiline', false]] },
];

export function templateNode(name: string, fields: [string, FieldType, boolean][], by: string): Omit<Template, 'id' | 'ver'> {
  return { name, versions: [{ v: 1, at: Date.now(), by, fields: fields.map(([label, type, required]) => ({ id: randomId(8), label, type, required })) }] };
}

export class Vault {
  me!: { keyId: string; userId: string; role: Role; name: string };
  dirScope!: string;
  workspace!: { id: string; name: string };
  keys = new Map<string, ScopeKey>();
  folders = new Map<string, Folder>();
  templates = new Map<string, Template>();
  entries = new Map<string, Entry>();
  users = new Map<string, DirUser>();
  directory: { users: DirUser[]; keys: DirKey[] } = { users: [], keys: [] };
  untrustedKeys: string[] = [];
  allScopes = new Map<string, { kind: string }>();
  /** Every folder's real place in the tree, including folders this device cannot open (their names stay unknown). */
  private tree = new Map<string, { parentId: string | null; scopeId: string }>();
  /** Folders still stored the old way, with the name readable by every member; re-sealed at an admin's next unlock. */
  private legacyFolders = new Set<string>();

  constructor(public id: Identity) {}

  get isAdmin() { return this.me.role === 'owner' || this.me.role === 'admin'; }
  get isOwner() { return this.me.role === 'owner'; }
  userName(id: string) { return this.users.get(id)?.name ?? 'Unknown'; }

  async load() {
    const me = await call('GET', '/api/me');
    this.me = me.me; this.dirScope = me.dirScope; this.workspace = me.workspace;
    const sync = await call('GET', '/api/sync');
    this.keys.clear(); this.folders.clear(); this.templates.clear(); this.entries.clear(); this.users.clear();
    this.tree.clear(); this.legacyFolders.clear();
    for (const u of sync.users) this.users.set(u.id, u);
    for (const s of sync.scopes) {
      try { this.keys.set(s.id, await unwrap(this.id, s.id, s.gver, s.wrapped)); } catch { console.warn('cannot unwrap scope', s.id); }
    }
    for (const n of sync.nodes) {
      const sk = this.keys.get(n.scope_id);
      if (!sk) continue;
      try {
        const d = await open(sk, `node:${n.id}`, n.ct);
        if (n.kind === 'folder') {
          this.tree.set(n.id, { parentId: d.parentId ?? null, scopeId: d.scopeId });
          // The name is sealed with the folder's own key: without access the folder stays out of the tree entirely.
          const fk = this.keys.get(d.scopeId);
          if (!fk) continue;
          let name: string;
          if (d.sealedName) name = (await open(fk, `fname:${n.id}`, d.sealedName)).name;
          else { name = d.name; this.legacyFolders.add(n.id); }
          this.folders.set(n.id, { id: n.id, ver: n.ver, name, parentId: d.parentId ?? null, order: d.order, scopeId: d.scopeId, createdAt: d.createdAt });
        } else if (n.kind === 'template') this.templates.set(n.id, { ...d, id: n.id, ver: n.ver });
        else this.entries.set(n.id, { ...d, id: n.id, ver: n.ver, scopeId: n.scope_id });
      } catch { console.warn('cannot decrypt node', n.id); }
    }
    // A folder whose parent this device cannot open is shown under its nearest visible ancestor (or at the top).
    for (const f of this.folders.values()) {
      let p = f.parentId, hops = 0;
      while (p && !this.folders.has(p) && hops++ < 1000) p = this.tree.get(p)?.parentId ?? null;
      f.parentId = p && this.folders.has(p) ? p : null;
    }
    await this.loadDirectory();
  }

  /** Verify every device key's certificate back to the trust root pinned in the key file. */
  async loadDirectory() {
    const d = await call('GET', '/api/directory');
    const root = this.id.file.trustRoot;
    const users = new Map<string, DirUser>(d.users.map((u: DirUser) => [u.id, u]));
    const trusted = new Map<string, PubJwk>([[root.keyId, root.publicJwk]]);
    const keys: DirKey[] = d.keys;
    let progress = true;
    while (progress) {
      progress = false;
      for (const k of keys) {
        if (k.verified) continue;
        const issuer = trusted.get(k.issuer_key_id);
        const u = users.get(k.user_id);
        if (!issuer || !u) continue;
        const pub = JSON.parse(k.public_jwk);
        const ok = (await keyIdOf(pub)) === k.id &&
          (await verify(await importVerifyKey(issuer), k.cert, certString(k.user_id, k.id, u.role, !!k.is_recovery)));
        if (ok) {
          k.verified = true; progress = true;
          if (u.role === 'owner') trusted.set(k.id, pub);
        }
      }
    }
    this.untrustedKeys = keys.filter((k) => !k.verified).map((k) => k.id);
    this.directory = { users: d.users, keys };
    for (const u of d.users) this.users.set(u.id, { ...(this.users.get(u.id) || {}), ...u });
  }

  trustedKeys(filter: (k: DirKey) => boolean = () => true) {
    return this.directory.keys.filter((k) => k.verified && k.status === 'active' && filter(k))
      .map((k) => ({ keyId: k.id, userId: k.user_id, publicJwk: JSON.parse(k.public_jwk) as PubJwk }));
  }
  ownerKeys() { return this.trustedKeys((k) => this.users.get(k.user_id)?.role === 'owner'); }

  // ---------- tree helpers ----------
  children(parentId: string | null) {
    return [...this.folders.values()].filter((f) => f.parentId === parentId).sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));
  }
  descendants(folderId: string): Folder[] {
    const out: Folder[] = [];
    const walk = (id: string) => { for (const c of this.children(id)) { out.push(c); walk(c.id); } };
    walk(folderId);
    return out;
  }
  path(folderId: string | null): Folder[] {
    const out: Folder[] = [];
    let f = folderId ? this.folders.get(folderId) : undefined;
    while (f) { out.unshift(f); f = f.parentId ? this.folders.get(f.parentId) : undefined; }
    return out;
  }
  canOpen(folderId: string) { const f = this.folders.get(folderId); return !!f && this.keys.has(f.scopeId); }
  folderEntries(folderId: string) {
    return [...this.entries.values()].filter((e) => e.folderId === folderId).sort((a, b) => a.order - b.order || a.title.localeCompare(b.title));
  }
  folderByScope(scopeId: string) { return [...this.folders.values()].find((f) => f.scopeId === scopeId); }
  template(id: string, v?: number) {
    const t = this.templates.get(id);
    if (!t) return null;
    const tv = v ? t.versions.find((x) => x.v === v) : t.versions[t.versions.length - 1];
    return { t, tv: tv ?? t.versions[t.versions.length - 1] };
  }
  effectiveStatus(e: Entry): StatusState {
    if (e.status.state === 'ok' && Date.now() - e.status.at > REVIEW_AFTER_MS) return 'review';
    return e.status.state;
  }

  // ---------- writes ----------
  private dirKey() { const k = this.keys.get(this.dirScope); if (!k) throw new Error('No directory key'); return k; }

  private async putDir(kind: 'folder' | 'template', id: string, ver: number, data: object) {
    const ct = await seal(this.dirKey(), `node:${id}`, data);
    return { op: 'put', id, scope_id: this.dirScope, kind, ver, kv: this.dirKey().version, ct };
  }
  /** A folder's place in the tree is readable by every member; its name only with the folder's own key. */
  private async putFolder(id: string, ver: number, f: Omit<Folder, 'id' | 'ver'>, fk = this.keys.get(f.scopeId)) {
    if (!fk) throw new Error('No access to this folder.');
    const { name, ...rest } = f;
    return this.putDir('folder', id, ver, { ...rest, sealedName: await seal(fk, `fname:${id}`, { name }) });
  }
  /** Where a folder really is; `Folder.parentId` is where this device shows it. */
  private realParent(id: string) { return this.tree.get(id)?.parentId ?? null; }

  async holders(scopeId: string): Promise<string[]> {
    const r = await call('GET', `/api/scopes/${scopeId}/holders`);
    return r.holders.filter((h: any) => h.status === 'active').map((h: any) => h.key_id);
  }

  async createFolder(name: string, parentId: string | null) {
    const id = uid();
    const sk = await newScopeKey(uid());
    const recipients = new Map<string, { keyId: string; publicJwk: PubJwk }>();
    for (const k of this.ownerKeys()) recipients.set(k.keyId, k);
    recipients.set(this.id.file.keyId, { keyId: this.id.file.keyId, publicJwk: this.id.file.publicJwk });
    if (parentId) {
      // inheritance: everyone who can open the parent can open the new subfolder
      const parent = this.folders.get(parentId)!;
      const hs = new Set(await this.holders(parent.scopeId));
      for (const k of this.trustedKeys((k) => hs.has(k.id))) recipients.set(k.keyId, k);
    }
    const grants: Record<string, string> = {};
    for (const r of recipients.values()) grants[r.keyId] = await wrapFor(sk, r);
    const order = this.children(parentId).length;
    const op = await this.putFolder(id, 0, { name, parentId, order, scopeId: sk.id, createdAt: Date.now() }, sk);
    await call('POST', '/api/nodes/batch', { newScopes: [{ id: sk.id, grants }], ops: [op] });
    return id;
  }

  async updateFolder(f: Folder, patch: Partial<Pick<Folder, 'name' | 'parentId' | 'order'>>) {
    const next = { ...f, parentId: this.realParent(f.id), ...patch };
    if (patch.parentId !== undefined && patch.parentId) {
      if (patch.parentId === f.id || this.descendants(f.id).some((d) => d.id === patch.parentId)) throw new Error('A folder cannot be moved into itself.');
    }
    const { id, ver, ...data } = next;
    await call('POST', '/api/nodes/batch', { ops: [await this.putFolder(id, ver, data)] });
  }

  async deleteFolder(f: Folder) {
    if (this.children(f.id).length || this.folderEntries(f.id).length) throw new Error('Folder is not empty.');
    if ([...this.tree.values()].some((t) => t.parentId === f.id)) throw new Error('Folder contains subfolders you cannot open.');
    await call('POST', '/api/nodes/batch', { ops: [{ op: 'delete', id: f.id, ver: f.ver }] });
  }

  async revisions(entryId: string): Promise<Revision[]> {
    const e = this.entries.get(entryId);
    const r = await call('GET', `/api/nodes/${entryId}/revisions`);
    const out: Revision[] = [];
    for (const x of r.revisions) {
      const sk = this.keys.get(x.scope_id) ?? (e ? this.keys.get(e.scopeId) : undefined);
      if (!sk) continue;
      try { out.push({ ...(await open(sk, `rev:${x.id}`, x.ct)), id: x.id, seq: x.seq, author: x.author_user }); } catch { /* skip */ }
    }
    return out;
  }

  /** Save an entry. Edits by the same person within 30 minutes are merged into one revision. */
  async saveEntry(e: Omit<Entry, 'ver' | 'scopeId' | 'createdAt' | 'updatedAt' | 'updatedBy'> & Partial<Entry>, changed: string[]) {
    const folder = this.folders.get(e.folderId)!;
    const sk = this.keys.get(folder.scopeId);
    if (!sk) throw new Error('No access to this folder.');
    const now = Date.now();
    const existing = e.id ? this.entries.get(e.id) : undefined;
    const id = existing?.id ?? uid();
    const data = {
      folderId: e.folderId, title: e.title, templateId: e.templateId, templateVersion: e.templateVersion, values: e.values,
      status: e.status, order: e.order, createdAt: existing?.createdAt ?? now, updatedAt: now, updatedBy: this.me.userId,
    };
    const snapshot = { title: data.title, templateId: data.templateId, templateVersion: data.templateVersion, values: data.values, status: data.status };
    let rev: any;
    const last = existing ? (await this.revisions(id))[0] : undefined;
    if (last && last.author === this.me.userId && now - last.endAt < MERGE_WINDOW_MS) {
      const merged = { ...last, endAt: now, edits: last.edits + 1, changed: [...new Set([...last.changed, ...changed])], snapshot };
      delete (merged as any).id; delete (merged as any).seq; delete (merged as any).author;
      rev = { id: uid(), mergeInto: last.id, ct: await seal(sk, `rev:${last.id}`, merged) };
    } else {
      const rid = uid();
      rev = { id: rid, ct: await seal(sk, `rev:${rid}`, { at: now, endAt: now, by: this.me.userId, edits: 1, changed: existing ? changed : ['created'], snapshot }) };
    }
    const op = { op: 'put', id, scope_id: sk.id, kind: 'entry', ver: existing?.ver ?? 0, kv: sk.version, ct: await seal(sk, `node:${id}`, data), rev };
    await call('POST', '/api/nodes/batch', { ops: [op] });
    return id;
  }

  async moveEntry(e: Entry, folderId: string) {
    const to = this.folders.get(folderId)!;
    const sk = this.keys.get(to.scopeId);
    if (!sk) throw new Error('No access to the target folder.');
    if (to.scopeId === e.scopeId) return;
    const revs = await this.revisions(e.id);
    const movedRevisions = [];
    for (const r of revs) {
      const { id, seq, author, ...data } = r;
      movedRevisions.push({ id, ct: await seal(sk, `rev:${id}`, data) });
    }
    const { id, ver, scopeId, ...data } = e;
    const order = this.folderEntries(folderId).length;
    const ct = await seal(sk, `node:${id}`, { ...data, folderId, order });
    await call('POST', '/api/nodes/batch', { ops: [{ op: 'put', id, scope_id: sk.id, kind: 'entry', ver, kv: sk.version, ct, movedRevisions }] });
  }

  async deleteEntry(e: Entry) {
    await call('POST', '/api/nodes/batch', { ops: [{ op: 'delete', id: e.id, ver: e.ver }] });
  }

  async saveTemplate(t: Template | null, name: string, fields: Field[]) {
    const now = Date.now();
    if (!t) {
      const id = uid();
      await call('POST', '/api/nodes/batch', { ops: [await this.putDir('template', id, 0, { name, versions: [{ v: 1, at: now, by: this.me.userId, fields }] })] });
      return id;
    }
    const last = t.versions[t.versions.length - 1];
    const versions = JSON.stringify(last.fields) === JSON.stringify(fields) ? t.versions : [...t.versions, { v: last.v + 1, at: now, by: this.me.userId, fields }];
    await call('POST', '/api/nodes/batch', { ops: [await this.putDir('template', t.id, t.ver, { name, versions })] });
    return t.id;
  }

  // ---------- access ----------
  private async grantScopes(scopeIds: string[], userId: string, requestId?: string) {
    const targets = this.trustedKeys((k) => k.user_id === userId);
    if (!targets.length) throw new Error('This person has no active verified key yet.');
    const grants = [];
    for (const s of scopeIds) {
      const sk = this.keys.get(s);
      if (!sk) continue;
      for (const t of targets) grants.push({ scope_id: s, key_id: t.keyId, key_version: sk.version, wrapped: await wrapFor(sk, t) });
    }
    await call('POST', '/api/grants', { grants, requestId });
  }
  folderScopesWithChildren(folderId: string) {
    return [this.folders.get(folderId)!, ...this.descendants(folderId)].map((f) => f.scopeId).filter((s) => this.keys.has(s));
  }
  grantFolder(folderId: string, userId: string, requestId?: string) {
    return this.grantScopes(this.folderScopesWithChildren(folderId), userId, requestId);
  }
  async revokeFolder(folderId: string, userId: string) {
    await call('POST', '/api/grants/revoke', { userId, scopeIds: this.folderScopesWithChildren(folderId) });
  }
  async accessList(folderId: string) {
    const f = this.folders.get(folderId)!;
    const hs = new Set(await this.holders(f.scopeId));
    const parent = f.parentId ? this.folders.get(f.parentId) : null;
    const ph = parent ? new Set(await this.holders(parent.scopeId)) : new Set<string>();
    const byUser = new Map<string, { user: DirUser; inherited: boolean }>();
    for (const k of this.directory.keys) {
      if (!hs.has(k.id)) continue;
      const u = this.users.get(k.user_id);
      if (!u) continue;
      const inherited = ph.has(k.id);
      const prev = byUser.get(u.id);
      byUser.set(u.id, { user: u, inherited: prev ? prev.inherited && inherited : inherited });
    }
    return [...byUser.values()].sort((a, b) => ['owner', 'admin', 'editor'].indexOf(a.user.role) - ['owner', 'admin', 'editor'].indexOf(b.user.role));
  }
  async requests() {
    const r = await call('GET', '/api/requests');
    const out = [];
    for (const x of r.requests) {
      let message = '';
      try { message = (await open(this.dirKey(), `req:${x.scope_id}:${x.user_id}`, x.ct)).message; } catch { /* ignore */ }
      out.push({ ...x, message, folder: this.folderByScope(x.scope_id) });
    }
    return out as { id: string; user_id: string; scope_id: string; message: string; folder?: Folder; created_at: number }[];
  }
  async approve(req: { id: string; user_id: string; folder?: Folder }) {
    if (!req.folder) throw new Error('Folder not found');
    await this.grantFolder(req.folder.id, req.user_id, req.id);
  }
  decline(id: string) { return call('POST', `/api/requests/${id}/decline`, {}); }

  /** Re-key one folder: new AES key, every node and revision re-encrypted in this browser, wrapped for current holders. */
  async rotateScope(scopeId: string) {
    await this.load(); // fresh directory key and folder versions: an earlier rotation may have changed both
    const old = this.keys.get(scopeId);
    if (!old) throw new Error('You do not hold this folder.');
    const dump = await call('GET', `/api/scopes/${scopeId}/dump`);
    const sk = await newScopeKey(scopeId, dump.keyVersion + 1);
    const nodes = [], revisions = [];
    for (const n of dump.nodes) nodes.push({ id: n.id, ct: await seal(sk, `node:${n.id}`, await open(old, `node:${n.id}`, n.ct)) });
    for (const r of dump.revisions) revisions.push({ id: r.id, ct: await seal(sk, `rev:${r.id}`, await open(old, `rev:${r.id}`, r.ct)) });
    const holders = new Set<string>([...dump.holders, ...this.ownerKeys().map((k) => k.keyId)]);
    const grants: Record<string, string> = {};
    for (const k of this.trustedKeys((k) => holders.has(k.id))) grants[k.keyId] = await wrapFor(sk, k);
    // The folder's name is sealed with this key, so it is re-sealed in the same write.
    const f = scopeId === this.dirScope ? undefined : this.folderByScope(scopeId);
    let folder;
    if (f) { const { id, ver, ...data } = f; const op = await this.putFolder(id, ver, { ...data, parentId: this.realParent(id) }, sk); folder = { id, ver, kv: op.kv, ct: op.ct }; }
    await call('POST', `/api/scopes/${scopeId}/rotate`, { fromVersion: dump.keyVersion, nodes, revisions, grants, folder });
  }

  /** Folders created before names were sealed per folder: re-seal the ones this admin can open. Returns how many. */
  async sealFolderNames(): Promise<number> {
    if (!this.isAdmin) return 0;
    const ops = [];
    for (const id of this.legacyFolders) {
      const f = this.folders.get(id);
      if (!f) continue;
      const { ver, id: _id, ...data } = f;
      ops.push(await this.putFolder(id, ver, { ...data, parentId: this.realParent(id) }));
    }
    if (ops.length) { await call('POST', '/api/nodes/batch', { ops }); await this.load(); }
    return ops.length;
  }

  /**
   * Re-keys every folder that is waiting for rotation and that this admin can open. Called right after unlock,
   * so a blocked key is rotated around the next time any admin signs in. Returns how many folders were re-keyed.
   */
  async rotatePending(): Promise<number> {
    if (!this.isAdmin) return 0;
    const due = [...new Set((await this.rotations()).map((r) => r.scope_id))].filter((s) => this.keys.has(s));
    let done = 0;
    for (const s of due) {
      // 409 = another admin rotated or wrote at the same moment; the folder stays queued for the next sign-in.
      try { await this.rotateScope(s); done++; } catch (e) { if (!(e instanceof ApiError)) throw e; }
    }
    if (done) await this.load();
    return done;
  }

  // ---------- members (owner) ----------
  async invite(email: string, role: 'admin' | 'editor', folderIds: string[]) {
    const scopes = new Set<string>();
    for (const f of folderIds) for (const s of this.folderScopesWithChildren(f)) scopes.add(s);
    return call('POST', '/api/invites', { email, role, scopes: [...scopes] });
  }

  /** Owner generates a device key for a member; returns the key file to hand over outside Vault. */
  async generateKey(user: DirUser, label: string, passphrase?: string): Promise<KeyFile> {
    const pair = await generateKeyPair();
    const cert = await issueCert(this.id, user.id, pair.keyId, user.role, false);
    const scopes = new Set<string>([this.dirScope]);
    for (const s of JSON.parse(user.initial_scopes || '[]')) scopes.add(s);
    // a second device gets everything the person's other devices can open
    const theirKeys = new Set(this.directory.keys.filter((k) => k.user_id === user.id && k.status === 'active').map((k) => k.id));
    if (theirKeys.size) {
      await Promise.all([...this.keys.keys()].map(async (s) => {
        const hs = await this.holders(s);
        if (hs.some((h) => theirKeys.has(h))) scopes.add(s);
      }));
    }
    const grants = [];
    for (const s of scopes) {
      const sk = this.keys.get(s);
      if (sk) grants.push({ scope_id: s, wrapped: await wrapFor(sk, { keyId: pair.keyId, publicJwk: pair.publicJwk }) });
    }
    await call('POST', '/api/keys', { userId: user.id, publicJwk: pair.publicJwk, cert, label, grants });
    return buildKeyFile({
      workspace: this.id.file.workspace, userId: user.id, name: user.name, role: user.role, isRecovery: false, label, pair,
      serverKey: this.id.file.serverKey, trustRoot: this.id.file.trustRoot, passphrase,
    });
  }
  blockKey(keyId: string) { return call('POST', `/api/keys/${keyId}/block`, {}); }
  rotations() { return call('GET', '/api/rotations').then((r) => r.rotations as { scope_id: string; reason_key_id: string; due_at: number; user_id: string }[]); }
  invites() { return call('GET', '/api/invites').then((r) => r.invites as any[]); }
  auditLog() { return call('GET', '/api/audit').then((r) => r.audit as any[]); }
}

export { seal, open, uid };
