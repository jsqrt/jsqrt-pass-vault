import { call, ApiError } from './api';
import {
  type Identity, type ScopeKey, type Role, type KeyFile, seal, open, unwrap, wrapFor, newScopeKey, randomId,
  generateKeyPair, issueCert, buildKeyFile, certString, verify, importVerifyKey, keyIdOf, importScopeKey,
} from './crypto';
import { b64, unb64, b64url, isSecretType, sealWithSecret, sealToServer, type PubJwk } from '../../shared/proto';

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

/** Access by email for someone outside the workspace: a copy of chosen entries under the share's own key. */
export interface Share {
  id: string; email: string; kind: 'entry' | 'folder'; targetId: string; scopeId: string; createdBy: string;
  createdAt: number; expiresAt: number; endedAt: number | null; endReason: string | null;
  /** Folder keys the share key is sealed with; the key itself is there for whoever holds one of them. */
  scopes: string[]; key?: ScopeKey;
  views: { nodeId: string; fieldId: string; views: number; lastView: number }[];
}
/** What a guest is shown for one entry. Secret values are not here: each is fetched on its own, and counted. */
export interface SharedHead { title: string; type: string; folder: string; updatedAt: number; fields: { id: string; label: string; type: FieldType; value?: string }[] }
export type ShareTtl = '1h' | '1d' | '7d' | '30d';
/** A way in for someone outside: what they send through the link is read only by `email`, after a code. */
export interface Tunnel {
  id: string; email: string; label: string; createdBy: string; createdAt: number; expiresAt: number; endedAt: number | null; endReason: string | null;
  /** Deliveries waiting to be read, their size, and when the last one came; `dropsTotal` also counts deleted ones. */
  drops: number; bytes: number; lastDrop: number | null; dropsTotal: number; opens: number; lastOpen: number | null;
  /** The link to hand to the sender, when this device can still open it. */
  link?: string; secret?: string;
}
/** A field as an entry shows it; `gone` marks a value whose field the template no longer has. */
export type LiveField = Field & { gone?: boolean };
export const SHARE_MAX_ENTRIES = 500;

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
  shares: Share[] = [];
  /** False when the server has no way to send email: sharing by email is then not offered. */
  sharing = false;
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
    await this.loadShares(sync.shares);
  }

  async loadShares(r?: any) {
    r ??= await call('GET', '/api/shares');
    this.sharing = !!r.enabled;
    const out: Share[] = [];
    for (const x of r.shares) {
      const sh: Share = {
        id: x.id, email: x.email, kind: x.kind, targetId: x.target_id, scopeId: x.scope_id, createdBy: x.created_by, createdAt: x.created_at,
        expiresAt: x.expires_at, endedAt: x.ended_at ?? null, endReason: x.end_reason ?? null, scopes: [],
        views: r.views.filter((w: any) => w.share_id === x.id).map((w: any) => ({ nodeId: w.node_id, fieldId: w.field_id, views: w.views, lastView: w.last_view })),
      };
      for (const w of r.wraps) {
        if (w.share_id !== x.id) continue;
        sh.scopes.push(w.scope_id);
        const fk = this.keys.get(w.scope_id);
        if (sh.key || !fk) continue;
        try { sh.key = await importScopeKey(x.id, 1, unb64((await open(fk, `share:${x.id}`, w.wrapped)).k)); } catch { console.warn('cannot open share key', x.id); }
      }
      out.push(sh);
    }
    this.shares = out;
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
  /** The last definition a field had before it was removed from the template. */
  pastField(t: Template, id: string): Field | undefined {
    for (let i = t.versions.length - 1; i >= 0; i--) { const f = t.versions[i].fields.find((x) => x.id === id); if (f) return f; }
    return undefined;
  }
  /**
   * The fields an entry is shown and edited with: always the template as it is now, so a renamed field or a changed
   * type (text → secret) applies to every entry at once, without anybody saving it again. A value whose field was
   * removed from the template is not dropped: it follows as a `gone` field with the label and type it last had.
   */
  entryFields(e: Pick<Entry, 'templateId' | 'templateVersion' | 'values'>): LiveField[] {
    const t = this.templates.get(e.templateId);
    // a template this device does not have: nothing says which values are secrets, so all of them are hidden
    if (!t) return Object.keys(e.values).map((id) => ({ id, label: id, type: 'secret', required: false } as Field));
    const now = t.versions[t.versions.length - 1].fields;
    const out: LiveField[] = [...now];
    for (const id of Object.keys(e.values)) {
      if (!e.values[id] || now.some((f) => f.id === id)) continue;
      // an id no version knows is treated as a secret: hiding too much is the safe mistake
      out.push({ ...(this.pastField(t, id) ?? { id, label: 'Removed field', type: 'secret' as const }), required: false, gone: true });
    }
    return out;
  }
  /** History: the fields of the version a revision was saved with, except that what is a secret today is hidden there too. */
  fieldsAt(e: Pick<Entry, 'templateId' | 'templateVersion' | 'values'>): Field[] {
    const tpl = this.template(e.templateId, e.templateVersion);
    if (!tpl) return this.entryFields(e);
    const now = this.template(e.templateId)!.tv.fields;
    return tpl.tv.fields.map((f) => (now.find((x) => x.id === f.id)?.type === 'secret' ? { ...f, type: 'secret' as const } : f));
  }
  /** How many entries this device can read hold a value in each field of a template. */
  fieldUse(templateId: string): Record<string, number> {
    const n: Record<string, number> = {};
    for (const e of this.entries.values()) if (e.templateId === templateId) for (const [id, x] of Object.entries(e.values)) if (x) n[id] = (n[id] ?? 0) + 1;
    return n;
  }
  /**
   * After a template changed: entries of it that are shared by email get their copies written again, so a field that
   * became a secret is a secret for the outside reader too. Returns how many were rewritten.
   */
  async resyncShared(templateId: string) {
    const tv = this.template(templateId)?.tv;
    if (!tv) return 0;
    let n = 0;
    for (const e of [...this.entries.values()]) {
      if (e.templateId !== templateId || !this.sharesOfEntry(e).length || !this.canOpen(e.folderId)) continue;
      await this.saveEntry({ ...e, templateVersion: tv.v }, [`template v${tv.v}`]);
      n++;
    }
    return n;
  }

  // ---------- sharing by email ----------
  private live(s: Share) { return !s.endedAt && s.expiresAt > Date.now(); }
  /** Live shares an entry in that folder key belongs to: its folder's (or an ancestor's) share, or its own. */
  sharesOfEntry(e: { id: string; scopeId: string }) {
    return this.shares.filter((s) => this.live(s) && (s.kind === 'folder' ? s.scopes.includes(e.scopeId) : s.targetId === e.id));
  }
  sharesOfFolder(f: Folder) { return this.shares.filter((s) => this.live(s) && s.kind === 'folder' && s.scopes.includes(f.scopeId)); }
  /** Ended shares through which somebody outside saw this entry's secrets: a reason to change them at the source. */
  seenThroughEnded(entryId: string) {
    return this.shares.filter((s) => !this.live(s) && s.views.some((w) => w.nodeId === entryId));
  }
  viewsOf(s: Share, entryId?: string) { return s.views.filter((w) => !entryId || w.nodeId === entryId).reduce((n, w) => n + w.views, 0); }

  private sealShareKey(sh: { id: string; key?: ScopeKey }, folderKey: ScopeKey) { return seal(folderKey, `share:${sh.id}`, { k: b64(sh.key!.raw) }); }

  private async copyFor(sh: Share, id: string, e: Pick<Entry, 'title' | 'templateId' | 'templateVersion' | 'values' | 'folderId' | 'updatedAt'>) {
    const names = this.path(e.folderId).map((f) => f.name);
    const from = sh.kind === 'folder' ? this.path(e.folderId).findIndex((f) => f.id === sh.targetId) : -1;
    const head: SharedHead = {
      title: e.title, type: this.templates.get(e.templateId)?.name ?? '', folder: (from >= 0 ? names.slice(from) : names.slice(-1)).join(' / '), updatedAt: e.updatedAt,
      fields: this.entryFields(e).filter((f) => e.values[f.id]).map((f) => ({ id: f.id, label: f.label, type: f.type, ...(isSecretType(f.type) ? {} : { value: e.values[f.id] }) })),
    };
    const secrets: Record<string, string> = {};
    for (const f of head.fields) if (isSecretType(f.type)) secrets[f.id] = await seal(sh.key!, `secret:${id}:${f.id}`, { value: e.values[f.id] });
    return { head: await seal(sh.key!, `item:${id}`, head), secrets };
  }
  /** Every write of a shared entry carries its fresh copy for each share; the server refuses the write without it. */
  private async shareCopies(id: string, scopeId: string, e: Parameters<Vault['copyFor']>[2]) {
    const out = [];
    for (const sh of this.sharesOfEntry({ id, scopeId })) {
      if (!sh.key) throw new Error('This entry is shared by email — reload and try again.');
      out.push({
        id: sh.id, ...(await this.copyFor(sh, id, e)),
        ...(sh.kind === 'entry' && !sh.scopes.includes(scopeId) ? { wrapped: await this.sealShareKey(sh, this.keys.get(scopeId)!) } : {}),
      });
    }
    return out;
  }

  /** Shares one entry, or a folder with the subfolders this device can open, with an address outside the workspace. */
  async createShare(kind: 'entry' | 'folder', targetId: string, email: string, ttl: ShareTtl) {
    const id = uid(), key = await newScopeKey(id);
    let scopeId: string, scopeIds: string[], list: Entry[];
    if (kind === 'entry') {
      const e = this.entries.get(targetId)!;
      scopeId = e.scopeId; scopeIds = [scopeId]; list = [e];
    } else {
      scopeId = this.folders.get(targetId)!.scopeId;
      scopeIds = [...new Set(this.folderScopesWithChildren(targetId))];
      list = [...this.entries.values()].filter((e) => scopeIds.includes(e.scopeId));
    }
    if (list.length > SHARE_MAX_ENTRIES) throw new Error(`One share holds at most ${SHARE_MAX_ENTRIES} entries.`);
    const sh: Share = { id, email, kind, targetId, scopeId, createdBy: this.me.userId, createdAt: Date.now(), expiresAt: 0, endedAt: null, endReason: null, scopes: scopeIds, key, views: [] };
    const scopes = [], items = [];
    for (const s of scopeIds) { const fk = this.keys.get(s)!; scopes.push({ scope_id: s, key_version: fk.version, wrapped: await this.sealShareKey(sh, fk) }); }
    for (const e of list) items.push({ node_id: e.id, scope_id: e.scopeId, ...(await this.copyFor(sh, e.id, e)) });
    // The secret goes to the server once, to be put into the email, and is not stored there; the escrow needs both
    // that secret and the server's own key.
    const secret = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const escrow = await sealToServer(this.id.file.serverKey, id, await sealWithSecret(secret, id, key.raw));
    return call<{ sent: boolean; link: string | null; mailError: string | null; expiresAt: number }>('POST', '/api/shares',
      { id, email, kind, targetId, scopeId, ttl, secret, escrow, scopes, items });
  }
  revokeShare(id: string) { return call('POST', `/api/shares/${id}/revoke`, {}); }
  forgetShare(id: string) { return call('POST', `/api/shares/${id}/forget`, {}); }

  // ---------- secure tunnels ----------
  /** The tunnels this member opened (an admin gets the workspace's). Read on the tunnels page, not with every sync. */
  async loadTunnels() {
    const r = await call('GET', '/api/tunnels');
    this.sharing = !!r.enabled;
    const out: Tunnel[] = [];
    for (const x of r.tunnels) {
      const t: Tunnel = {
        id: x.id, email: x.email, label: x.label, createdBy: x.created_by, createdAt: x.created_at, expiresAt: x.expires_at, endedAt: x.ended_at ?? null,
        endReason: x.end_reason ?? null, drops: x.drops, bytes: x.bytes, lastDrop: x.last_drop ?? null, dropsTotal: x.drops_total, opens: x.opens, lastOpen: x.last_open ?? null,
      };
      // Sealed with the directory key of the day; after that key is rotated the link has to come from the email.
      if (x.link_sealed) try { t.secret = (await open(this.dirKey(), `tunnel:${x.id}`, x.link_sealed)).secret; t.link = this.tunnelUrl(x.id, t.secret!); } catch { /* no link on this device */ }
      out.push(t);
    }
    return out;
  }
  tunnelUrl(id: string, secret: string) { return `${location.origin}/#/t/${id}.${secret}`; }
  /**
   * Opens a tunnel to `email`. The link secret is made here; the server sees it once, to put it into the emails,
   * and keeps only a copy sealed with the directory key so the link can be copied again from this page.
   */
  async createTunnel(email: string, label: string, ttl: ShareTtl, clientEmail = '') {
    const id = uid(), secret = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const r = await call<{ expiresAt: number; mailError: string | null; clientMailError: string | null }>('POST', '/api/tunnels',
      { id, email, label, ttl, secret, clientEmail, linkSealed: await seal(this.dirKey(), `tunnel:${id}`, { secret }) });
    return { ...r, id, link: this.tunnelUrl(id, secret) };
  }
  revokeTunnel(id: string) { return call('POST', `/api/tunnels/${id}/revoke`, {}); }
  forgetTunnel(id: string) { return call('POST', `/api/tunnels/${id}/forget`, {}); }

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
    const op = { op: 'put', id, scope_id: sk.id, kind: 'entry', ver: existing?.ver ?? 0, kv: sk.version, ct: await seal(sk, `node:${id}`, data), rev, shares: await this.shareCopies(id, sk.id, data) };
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
    const shares = await this.shareCopies(id, sk.id, { ...data, folderId });
    await call('POST', '/api/nodes/batch', { ops: [{ op: 'put', id, scope_id: sk.id, kind: 'entry', ver, kv: sk.version, ct, movedRevisions, shares }] });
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
    const shareWraps: Record<string, string> = {};
    for (const sh of this.shares) {
      if (sh.endedAt || !sh.scopes.includes(scopeId)) continue;
      if (!sh.key) throw new Error('A share by email could not be read — reload and retry.');
      shareWraps[sh.id] = await this.sealShareKey(sh, sk);
    }
    await call('POST', `/api/scopes/${scopeId}/rotate`, { fromVersion: dump.keyVersion, nodes, revisions, grants, folder, shareWraps });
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
  revokeInvite(email: string, createdAt: number) { return call('POST', '/api/invites/revoke', { email, createdAt }); }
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
