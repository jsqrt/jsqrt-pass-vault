import { Fragment } from 'preact';
import { useEffect, useMemo, useState } from 'preact/hooks';
import { Icon, Menu, Modal, toast, copyText, initials, ago, when, errMsg } from './ui';
import { totp } from './crypto';
import type { Vault, Entry, Folder, Field, Revision, StatusState, DirUser } from './vault';
import { knownKeys, wsPrefs, setWsPrefs, keyTag, lookalike } from './prefs';
import { preloadHandles } from './keystore';
import { Generator } from './Generator';
import { EmailShareModal, type ShareTarget } from './EmailShare';

export type Route = { page: 'vault'; folder?: string; entry?: string; mode?: 'new' | 'edit' } | { page: 'members' } | { page: 'templates' } | { page: 'tunnels' };
export const go = (hash: string) => { location.hash = hash; };
const STATUS: Record<StatusState, string> = { ok: 'Up to date', review: 'Needs review', broken: 'Not working' };

/** Moves whatever is being dragged (an entry or, for admins, a folder) into `target`; null is the top level. */
async function dropInto(v: Vault, target: string | null, e: DragEvent, refresh: () => Promise<void>) {
  e.preventDefault();
  const [kind, id] = (e.dataTransfer?.getData('text/vault') || '').split(':');
  // The confirmation appears only after the lists show the new place, so nothing moves under the pointer afterwards.
  try {
    if (kind === 'folder') {
      if (!v.isAdmin) throw new Error('Only admins can move folders.');
      const f = v.folders.get(id); if (!f || f.parentId === target || f.id === target) return;
      await v.updateFolder(f, { parentId: target, order: v.children(target).length });
      await refresh();
      toast(`Moved “${f.name}”`);
    } else if (kind === 'entry' && target) {
      const en = v.entries.get(id); if (!en || en.folderId === target) return;
      await v.moveEntry(en, target);
      await refresh();
      toast(`Moved to “${v.folders.get(target)!.name}”`);
    }
  } catch (err) { toast(errMsg(err), true); }
}
const startDrag = (e: DragEvent, what: string) => { e.dataTransfer!.setData('text/vault', what); e.dataTransfer!.effectAllowed = 'move'; };

/** Short type label shown next to an entry: the built-in templates get fixed tags, others the start of their name. */
const TYPE_TAGS: Record<string, string> = { 'web login': 'PASS', 'api key': 'API', 'ssh': 'SSH', 'database': 'DB', 'ftp access': 'FTP', 'email account': 'MAIL' };
export function typeTag(v: Vault, e: Pick<Entry, 'templateId'>): string {
  const name = v.templates.get(e.templateId)?.name ?? '';
  return TYPE_TAGS[name.toLowerCase()] ?? (name.replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(' ')[0] || '?').slice(0, 4).toUpperCase();
}

// ---------------------------------------------------------------- sidebar
export function Sidebar({ v, route, refresh, onHide, onLock, onSwitch, onOpenFile }: { v: Vault; route: Route; refresh: () => Promise<void>; onHide: () => void; onLock: () => void; onSwitch: (keyId: string) => void; onOpenFile: () => void }) {
  const [open, setOpenState] = useState<Record<string, boolean>>(() => {
    const o: Record<string, boolean> = {};
    for (const id of wsPrefs(v.workspace.id).open ?? []) if (v.folders.has(id)) o[id] = true;
    if (route.page === 'vault' && route.folder) for (const f of v.path(route.folder)) o[f.id] = true;
    return o;
  });
  const setOpen = (o: Record<string, boolean>) => { setOpenState(o); setWsPrefs(v.workspace.id, { open: Object.keys(o).filter((id) => o[id]) }); };
  /** Closing a folder closes everything inside it too, so it opens tidy next time; opening shows one level. */
  const toggle = (id: string) => {
    if (!open[id]) return setOpen({ ...open, [id]: true });
    const o = { ...open, [id]: false };
    const close = (pid: string) => { for (const c of v.children(pid)) { o[c.id] = false; close(c.id); } };
    close(id);
    setOpen(o);
  };
  const others = knownKeys().filter((k) => k.keyId !== v.me.keyId);
  useEffect(() => { preloadHandles(others.map((k) => k.keyId)); }, []);
  const [q, setQ] = useState('');
  const [drop, setDrop] = useState<string | null>(null);
  const [newFolder, setNewFolder] = useState(false);
  const [gen, setGen] = useState(false);
  const cur = route.page === 'vault' ? route.folder : undefined;
  const curEntry = route.page === 'vault' ? route.entry : undefined;
  // Keep the path to the current folder expanded, so the selected entry is visible in the tree.
  useEffect(() => {
    if (!cur) return;
    const need = [...v.path(cur).map((f) => f.id), ...(curEntry ? [cur] : [])].filter((id) => !open[id]);
    if (need.length) setOpen({ ...open, ...Object.fromEntries(need.map((id) => [id, true])) });
  }, [cur, curEntry]);

  const dz = (target: string | null) => ({
    onDragOver: (e: DragEvent) => { e.preventDefault(); setDrop(target ?? '__root'); },
    onDragLeave: () => setDrop(null),
    onDrop: (e: DragEvent) => { setDrop(null); dropInto(v, target, e, refresh); },
  });

  const rows: any[] = [];
  const walk = (parent: string | null, depth: number) => {
    for (const f of v.children(parent)) {
      const can = v.canOpen(f.id);
      const ents = can ? v.folderEntries(f.id) : [];
      const kids = v.children(f.id).length > 0 || ents.length > 0;
      rows.push(
        // A link, not a button: links are draggable in every browser.
        <a key={f.id} href={`#/f/${f.id}`} class={`tree-row${cur === f.id && !curEntry ? ' on' : ''}${can ? '' : ' locked'}${drop === f.id ? ' drop' : ''}`} style={{ paddingLeft: `${6 + depth * 14}px` }}
          draggable={v.isAdmin} onDragStart={(e) => startDrag(e, `folder:${f.id}`)} {...(can ? dz(f.id) : {})}
          onClick={() => { if (!kids) return; if (cur === f.id && !curEntry) toggle(f.id); else setOpen({ ...open, [f.id]: true }); }}>
          <span class={`chev${open[f.id] ? ' open' : ''}`} style={{ visibility: kids ? 'visible' : 'hidden' }}
            role="button" aria-label={`${open[f.id] ? 'Collapse' : 'Expand'} ${f.name}`} aria-expanded={!!open[f.id]}
            onClick={(e) => { e.preventDefault(); e.stopPropagation(); toggle(f.id); }}><Icon n="chev" s={12} w={2.4} /></span>
          <span class="name">{f.name}</span>
          {!can && <Icon n="lock" s={13} w={2} />}
        </a>,
      );
      if (kids && open[f.id]) {
        walk(f.id, depth + 1);
        for (const en of ents) rows.push(
          <a key={en.id} href={`#/f/${f.id}/e/${en.id}`} class={`tree-row entry${curEntry === en.id ? ' on' : ''}`} style={{ paddingLeft: `${6 + (depth + 1) * 14}px` }}
            title={v.templates.get(en.templateId)?.name} draggable onDragStart={(e) => startDrag(e, `entry:${en.id}`)}>
            <span class="ttag">{typeTag(v, en)}</span><span class="name">{en.title}</span>
          </a>,
        );
      }
    }
  };
  walk(null, 0);

  const results = q.trim() ? [
    ...[...v.folders.values()].filter((f) => f.name.toLowerCase().includes(q.toLowerCase())).map((f) => ({ key: f.id, label: f.name, sub: 'Folder', href: `#/f/${f.id}` })),
    ...[...v.entries.values()].filter((e) => e.title.toLowerCase().includes(q.toLowerCase())).map((e) => ({ key: e.id, label: e.title, sub: v.path(e.folderId).map((f) => f.name).join(' / '), href: `#/f/${e.folderId}/e/${e.id}` })),
  ].slice(0, 30) : null;

  return (
    <aside class="side" aria-label="Folders">
      <div class="row" style={{ gap: '4px', padding: '0 2px' }}>
        <button class="ib" aria-label="Hide folders" onClick={onHide}><Icon n="panel" s={18} /></button>
        <span class="grow name" style={{ fontWeight: 600, fontSize: '15px', paddingLeft: '4px' }} title={v.workspace.name}>{v.workspace.name}</span>
        <Menu label="Switch workspace" items={[
          ...others.map((k) => ({ label: `${k.workspaceName} · ${k.role}${lookalike(knownKeys(), k) ? ` · key ${keyTag(k.keyId)}` : ''}`, onClick: () => onSwitch(k.keyId) })),
          others.length ? null : undefined,
          { label: 'Open another key file', onClick: onOpenFile },
          { label: 'Create a workspace', onClick: () => { go('#/new'); location.reload(); } },
        ].filter((x) => x !== undefined) as any} />
        {v.isAdmin && <button class="ib" aria-label="New folder" title="New folder" onClick={() => setNewFolder(true)}><Icon n="folder" s={17} /></button>}
        <button class="ib" aria-label="New entry" title="New entry" disabled={!cur || !v.canOpen(cur)} onClick={() => go(`#/f/${cur}/new`)}><Icon n="plus" s={18} /></button>
      </div>
      <label class="side-search"><Icon n="search" s={15} w={2} c="#6B6B6B" /><input placeholder="Search" aria-label="Search" value={q} onInput={(e) => setQ((e.target as HTMLInputElement).value)} /></label>
      {results ? (
        <div class="tree">
          {results.length === 0 && <span class="small muted" style={{ padding: '8px 10px' }}>Nothing found</span>}
          {results.map((r) => (
            <button key={r.key} class="tree-row" style={{ height: 'auto', padding: '6px 10px', flexDirection: 'column', alignItems: 'flex-start', gap: '1px' }} onClick={() => { go(r.href); setQ(''); }}>
              <span class="name" style={{ width: '100%' }}>{r.label}</span><span class="small muted">{r.sub}</span>
            </button>
          ))}
        </div>
      ) : (
        <div class="tree">
          {rows.length ? rows : <span class="small muted" style={{ padding: '8px 10px' }}>{v.isAdmin ? 'Create your first folder with the folder icon above.' : 'No folders shared with you yet.'}</span>}
          {v.isAdmin && rows.length > 0 && <div class={`tree-root-drop${drop === '__root' ? ' drop' : ''}`} {...dz(null)}>{drop === '__root' ? 'Move to top level' : ''}</div>}
        </div>
      )}
      <div class="side-foot">
        {v.isAdmin && <a class="navlink" href="#/templates"><Icon n="template" s={15} />Templates</a>}
        {v.isAdmin && <a class="navlink" href="#/members"><Icon n="users" s={15} />Members &amp; keys</a>}
        <a class="navlink" href="#/tunnels"><Icon n="tunnel" s={15} />Secure tunnels</a>
        <button class="navlink" onClick={onLock}><Icon n="lock" s={15} />Lock now</button>
        <button class="navlink" onClick={() => setGen(true)}><Icon n="key" s={15} />Password generator</button>
        <a class="navlink" href="#/disclaimer"><Icon n="shield" s={15} />Disclaimer</a>
        <div class="row gap12" style={{ padding: '8px 10px 2px' }}>
          <span class="avatar dark">{initials(v.me.name)}</span>
          <span class="col grow small" style={{ lineHeight: 1.3 }}><b style={{ fontWeight: 500, fontSize: '13px' }}>{v.me.name}</b>
            <span class="muted">{v.me.role[0].toUpperCase() + v.me.role.slice(1)} · key {v.me.keyId.slice(0, 4)}·{v.me.keyId.slice(4, 8)}</span></span>
        </div>
      </div>
      {gen && <Generator onClose={() => setGen(false)} />}
      {newFolder && <NameModal title={cur && v.canOpen(cur) ? `New folder in “${v.folders.get(cur)!.name}”` : 'New folder'} onClose={() => setNewFolder(false)}
        extra={cur && v.canOpen(cur) ? 'Everyone with access to the parent folder will be able to open it.' : 'Only owners can open it until you share it.'}
        onSave={async (name) => { const id = await v.createFolder(name, cur && v.canOpen(cur) ? cur : null); await refresh(); if (cur) setOpen({ ...open, [cur]: true }); go(`#/f/${id}`); }} />}
    </aside>
  );
}

export function NameModal({ title, initial = '', onSave, onClose, extra, cta = 'Save' }: { title: string; initial?: string; onSave: (s: string) => Promise<void>; onClose: () => void; extra?: string; cta?: string }) {
  const [s, setS] = useState(initial);
  const [busy, setBusy] = useState(false);
  const save = async () => { if (!s.trim()) return; setBusy(true); try { await onSave(s.trim()); onClose(); } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); } };
  return (
    <Modal title={title} onClose={onClose}>
      <input class="input" autoFocus value={s} aria-label="Name" onInput={(e) => setS((e.target as HTMLInputElement).value)} onKeyDown={(e) => e.key === 'Enter' && save()} />
      {extra && <span class="small muted">{extra}</span>}
      <div class="row" style={{ justifyContent: 'flex-end' }}><button class="btn ghost" onClick={onClose}>Cancel</button><button class="btn primary" disabled={busy || !s.trim()} onClick={save}>{cta}</button></div>
    </Modal>
  );
}

// ---------------------------------------------------------------- main area
export function VaultMain({ v, route, refresh }: { v: Vault; route: Extract<Route, { page: 'vault' }>; refresh: () => Promise<void> }) {
  const [history, setHistory] = useState(false);
  const [share, setShare] = useState(false);
  const [mail, setMail] = useState<ShareTarget | null>(null);
  const folder = route.folder ? v.folders.get(route.folder) : undefined;
  const entry = route.entry ? v.entries.get(route.entry) : undefined;
  useEffect(() => { setHistory(false); }, [route.entry]);

  if (!folder) return <Home v={v} />; // also a folder this device cannot open: it is not in the tree at all
  if (route.mode === 'new' || (route.mode === 'edit' && entry)) return <EntryEditor v={v} folder={folder} entry={route.mode === 'edit' ? entry : undefined} refresh={refresh} />;

  return (
    <>
      <main class="main" key={`${folder.id}:${entry?.id ?? ''}`}>
        <Crumbs v={v} folder={folder} />
        {entry ? <EntryView v={v} e={entry} refresh={refresh} onHistory={() => setHistory(!history)} onShare={() => setShare(true)} onMail={setMail} />
          : <FolderHeader v={v} f={folder} refresh={refresh} onShare={() => setShare(true)} onMail={setMail} />}
        <FolderList v={v} f={folder} current={entry?.id} refresh={refresh} />
      </main>
      {history && entry && <HistoryDrawer v={v} e={entry} onClose={() => setHistory(false)} />}
      {share && <ShareModal v={v} f={folder} onClose={() => setShare(false)} refresh={refresh} />}
      {mail && <EmailShareModal v={v} target={mail} onClose={() => setMail(null)} refresh={refresh} />}
    </>
  );
}

function Home({ v }: { v: Vault }) {
  const first = v.children(null).find((f) => v.canOpen(f.id));
  return (
    <main class="main">
      <div class="empty-state" style={{ marginTop: '12vh' }}>
        <Icon n="shield" s={28} w={1.6} />
        <b style={{ color: 'var(--ink)', fontSize: '16px' }}>Everything here is decrypted only in this browser</b>
        <span>Pick a folder on the left{first ? '' : ', or create one'}. The session locks after 5 minutes of inactivity.</span>
        {first && <button class="btn ghost" onClick={() => go(`#/f/${first.id}`)}>Open “{first.name}”</button>}
      </div>
    </main>
  );
}

function Crumbs({ v, folder }: { v: Vault; folder: Folder }) {
  const p = v.path(folder.id);
  return <nav class="crumbs" aria-label="Breadcrumb">{p.map((f, i) => <span key={f.id} class="row" style={{ gap: '4px' }}>{i > 0 && <span aria-hidden="true">/</span>}<button onClick={() => go(`#/f/${f.id}`)}>{f.name}</button></span>)}</nav>;
}

function FolderHeader({ v, f, refresh, onShare, onMail }: { v: Vault; f: Folder; refresh: () => Promise<void>; onShare: () => void; onMail: (t: ShareTarget) => void }) {
  const [rename, setRename] = useState(false);
  const [sub, setSub] = useState(false);
  const mailed = v.sharesOfFolder(f);
  return (
    <div class="row wrap gap12">
      <h1 class="title">{f.name}</h1>
      {mailed.length > 0 && <button class="chip review" title="People outside the workspace can read this folder after a code sent to their email" onClick={() => onMail({ kind: 'folder', id: f.id })}><Icon n="warn" s={12} w={2} />Shared by email</button>}
      <div class="row" style={{ gap: '2px' }}>
        <button class="ib" aria-label="New entry" title="New entry" onClick={() => go(`#/f/${f.id}/new`)}><Icon n="plus" s={18} /></button>
        {v.isAdmin && <button class="ib" aria-label="Share folder" title="Share" onClick={onShare}><Icon n="share" /></button>}
        {v.isAdmin && <Menu items={[
          { label: 'New subfolder', onClick: () => setSub(true) },
          { label: 'Rename', onClick: () => setRename(true) },
          ...(v.sharing ? [{ label: 'Share by email…', onClick: () => onMail({ kind: 'folder' as const, id: f.id }) }] : []),
          null,
          { label: 'Delete folder', bad: true, onClick: async () => { if (!confirm(`Delete “${f.name}”? It must be empty.`)) return; try { await v.deleteFolder(f); await refresh(); go(f.parentId ? `#/f/${f.parentId}` : '#/'); } catch (e) { toast(errMsg(e), true); } } },
        ]} />}
      </div>
      {rename && <NameModal title="Rename folder" initial={f.name} onClose={() => setRename(false)} onSave={async (name) => { await v.updateFolder(f, { name }); await refresh(); }} />}
      {sub && <NameModal title={`New folder in “${f.name}”`} extra="Everyone with access to this folder will be able to open it." onClose={() => setSub(false)}
        onSave={async (name) => { const id = await v.createFolder(name, f.id); await refresh(); go(`#/f/${id}`); }} />}
    </div>
  );
}

function FolderList({ v, f, current, refresh }: { v: Vault; f: Folder; current?: string; refresh: () => Promise<void> }) {
  const [drop, setDrop] = useState<string | null>(null);
  const dz = (target: string) => ({
    onDragOver: (e: DragEvent) => { e.preventDefault(); setDrop(target); },
    onDragLeave: () => setDrop(null),
    onDrop: (e: DragEvent) => { setDrop(null); dropInto(v, target, e, refresh); },
  });
  const subs = v.children(f.id);
  const list = v.folderEntries(f.id);
  return (
    <div class="col gap4">
      <div class="row" style={{ justifyContent: 'space-between', padding: '0 4px 6px' }}>
        <h2 class="sub">{current ? 'In this folder' : `${list.length} ${list.length === 1 ? 'entry' : 'entries'}`}</h2>
        <button class="ib sm" style={{ border: '1px solid var(--line)', borderRadius: '999px' }} aria-label="New entry in this folder" onClick={() => go(`#/f/${f.id}/new`)}><Icon n="plus" s={15} w={2} /></button>
      </div>
      {subs.map((s) => (
        <a key={s.id} href={`#/f/${s.id}`} class={`erow${drop === s.id ? ' drop' : ''}`} draggable={v.isAdmin} onDragStart={(e) => startDrag(e, `folder:${s.id}`)} {...(v.canOpen(s.id) ? dz(s.id) : {})}>
          <Icon n={v.canOpen(s.id) ? 'folder' : 'lock'} s={15} c="#6B6B6B" /><span class="grow" style={{ fontWeight: 500 }}>{s.name}</span><span class="meta">Folder</span>
        </a>
      ))}
      {list.map((e) => {
        const st = v.effectiveStatus(e);
        return (
          <a key={e.id} href={`#/f/${f.id}/e/${e.id}`} class={`erow${e.id === current ? ' on' : ''}`} draggable onDragStart={(ev) => startDrag(ev, `entry:${e.id}`)}>
            <span class={`dot ${st}`} /><span class="grow" style={{ fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{e.title}</span>
            <span class="meta">{v.templates.get(e.templateId)?.name ?? ''}</span><span class="meta" style={{ width: '96px', textAlign: 'right' }}>{STATUS[st]}</span>
          </a>
        );
      })}
      {!subs.length && !list.length && <div class="empty-state"><span>This folder is empty.</span><button class="btn primary" onClick={() => go(`#/f/${f.id}/new`)}><Icon n="plus" s={16} w={2} c="#fff" />New entry</button></div>}
      {list.length > 0 && <span class="small muted" style={{ padding: '6px 4px' }}>Drag an entry onto a folder, here or in the sidebar, to move it.</span>}
    </div>
  );
}

// ---------------------------------------------------------------- entry view
const fieldsFor = (v: Vault, e: Pick<Entry, 'templateId' | 'templateVersion' | 'values'>) => v.entryFields(e);

export function Totp({ seed }: { seed: string }) {
  const [code, setCode] = useState('······');
  const [left, setLeft] = useState(30);
  useEffect(() => {
    const tick = async () => { setLeft(30 - Math.floor(Date.now() / 1000) % 30); try { setCode(await totp(seed)); } catch { setCode('invalid'); } };
    tick(); const t = setInterval(tick, 1000); return () => clearInterval(t);
  }, [seed]);
  return <span>{code.slice(0, 3)} {code.slice(3)} <span class="muted small">· {left}s</span></span>;
}

function EntryView({ v, e, refresh, onHistory, onShare, onMail }: { v: Vault; e: Entry; refresh: () => Promise<void>; onHistory: () => void; onShare: () => void; onMail: (t: ShareTarget) => void }) {
  const mailed = v.sharesOfEntry(e), seen = v.seenThroughEnded(e.id);
  const [reveal, setReveal] = useState<Record<string, boolean>>({});
  const fields = fieldsFor(v, e);
  const st = v.effectiveStatus(e);
  const latest = v.template(e.templateId);
  const tname = latest?.t.name ?? 'Unknown template';
  const unfilled = fields.filter((f) => f.required && !e.values[f.id]);
  const firstGone = fields.findIndex((f) => f.gone);

  const copyAll = () => {
    const lines = [e.title, ...fields.filter((f) => e.values[f.id]).map((f) => `${f.label}: ${e.values[f.id]}`)];
    copyText(lines.join('\n'), `${fields.filter((f) => e.values[f.id]).length} fields`);
  };
  const setStatus = async (state: StatusState) => {
    try { await v.saveEntry({ ...e, status: { state, by: v.me.userId, at: Date.now() } }, [`status:${state}`]); await refresh(); toast(state === 'ok' ? 'Marked as up to date' : 'Reported as not working'); }
    catch (err) { toast(errMsg(err), true); }
  };
  const statusNote = e.status.state === 'broken' ? `Reported by ${v.userName(e.status.by)} ${ago(e.status.at)}`
    : st === 'review' ? `Not checked for ${Math.floor((Date.now() - e.status.at) / 86400000)} days` : `Checked by ${v.userName(e.status.by)} ${ago(e.status.at)}`;

  return (
    <div class="col gap12">
      <div class="row wrap gap12">
        <h1 class="title">{e.title}</h1>
        <div class="row" style={{ gap: '2px' }}>
          <button class="btn" style={{ padding: '0 12px' }} onClick={copyAll}><Icon n="copy" s={16} />Copy all</button>
          <button class="ib" aria-label="Edit" title="Edit" onClick={() => go(`#/f/${e.folderId}/e/${e.id}/edit`)}><Icon n="edit" /></button>
          <button class="ib" aria-label="Edit history" title="History" onClick={onHistory}><Icon n="history" /></button>
          {v.isAdmin && <button class="ib" aria-label="Share folder" title="Share folder" onClick={onShare}><Icon n="share" /></button>}
          <Menu items={[
            { label: 'Mark as up to date', onClick: () => setStatus('ok') },
            { label: 'Report as not working', onClick: () => setStatus('broken') },
            ...(v.isAdmin && v.sharing ? [{ label: 'Share by email…', onClick: () => onMail({ kind: 'entry' as const, id: e.id }) }] : []),
            null,
            { label: 'Delete entry', bad: true, onClick: async () => { if (!confirm(`Delete “${e.title}”?`)) return; try { await v.deleteEntry(e); await refresh(); go(`#/f/${e.folderId}`); } catch (err) { toast(errMsg(err), true); } } },
          ]} />
        </div>
      </div>
      <div class="row wrap small muted" style={{ gap: '8px' }}>
        <span class={`chip ${st}`}><span class={`dot ${st}`} style={{ width: '6px', height: '6px' }} />{STATUS[st]}</span>
        {mailed.length > 0 && <button class="chip review" title="People outside the workspace can read this entry after a code sent to their email" onClick={() => onMail({ kind: 'entry', id: e.id })}><Icon n="warn" s={12} w={2} />Shared by email</button>}
        <span>{tname}</span><span aria-hidden="true">·</span><span>{statusNote}</span>
        {unfilled.length > 0 && <><span aria-hidden="true">·</span><button class="small" style={{ textDecoration: 'underline', color: 'var(--ink2)' }} onClick={() => go(`#/f/${e.folderId}/e/${e.id}/edit`)}>The template now asks for {unfilled.map((f) => f.label).join(', ')} — fill in</button></>}
      </div>
      {seen.map((s) => (
        <div key={s.id} class="banner warn">
          <span class="grow">{s.email} opened {v.viewsOf(s, e.id) === 1 ? 'a secret' : `secrets ${v.viewsOf(s, e.id)} times`} here through a share by email that ended {when(s.endedAt ?? s.expiresAt)}. Change them at the source.</span>
          {v.isAdmin && <button class="btn sm ghost" onClick={async () => { try { await v.forgetShare(s.id); await refresh(); } catch (err) { toast(errMsg(err), true); } }}>Done, dismiss</button>}
        </div>
      ))}
      <div class="card" style={{ marginTop: '12px' }}>
        {fields.map((f, fi) => {
          const val = e.values[f.id] ?? '';
          const secret = f.type === 'secret';
          const shown = !secret || reveal[f.id];
          return (
            <Fragment key={f.id}>
            {fi === firstGone && <div class="frow-sep" title="The template no longer has these fields. The values are kept until someone removes them in the editor.">No longer in the template</div>}
            <div class={`frow${f.gone ? ' gone' : ''}`}>
              <span class="lab">{f.label}</span>
              {!val ? <span class="val empty">—</span>
                : f.type === 'totp' ? <span class="val"><Totp seed={val} /></span>
                : f.type === 'url' && /^https?:\/\//i.test(val) ? <a class="val" href={val} target="_blank" rel="noopener noreferrer">{val}</a>
                : !shown ? <button class="val blur" aria-label={`Reveal ${f.label}`} title="Click to reveal" onClick={() => setReveal({ ...reveal, [f.id]: true })}>{'•'.repeat(Math.min(Math.max(val.length, 8), 24))}</button>
                : <span class={`val${f.type === 'multiline' ? ' plain' : ''}`}>{val}</span>}
              <span class="act">
                {secret && val && reveal[f.id] && <button class="ib sm" aria-label={`Hide ${f.label}`} onClick={() => setReveal({ ...reveal, [f.id]: false })}><Icon n="eyeoff" s={16} /></button>}
                {val && <button class="ib sm" aria-label={`Copy ${f.label}`} onClick={async () => copyText(f.type === 'totp' ? await totp(val) : val, f.label)}><Icon n="copy" s={15} /></button>}
              </span>
            </div>
            </Fragment>
          );
        })}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- editor
function EntryEditor({ v, folder, entry, refresh }: { v: Vault; folder: Folder; entry?: Entry; refresh: () => Promise<void> }) {
  const templates = [...v.templates.values()].sort((a, b) => a.name.localeCompare(b.name));
  // A new entry starts as a web login, the most common kind; if that template was renamed or removed, the first one.
  const [tid, setTid] = useState(entry?.templateId ?? (templates.find((t) => t.name.toLowerCase() === 'web login') ?? templates[0])?.id ?? '');
  const tpl = v.template(tid);
  const [title, setTitle] = useState(entry?.title ?? '');
  const [values, setValues] = useState<Record<string, string>>(entry?.values ?? {});
  const [show, setShow] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [genFor, setGenFor] = useState<string | null>(null);
  if (!tpl) return <main class="main"><div class="empty-state">Create a template first (Templates in the sidebar).</div></main>;
  const fields = tpl.tv.fields;
  const missing = fields.filter((f) => f.required && !(values[f.id] ?? '').trim());
  // Values whose field the template no longer has. They are saved as they are until the person moves or removes them.
  const gone = entry ? fieldsFor(v, { templateId: tid, templateVersion: tpl.tv.v, values }).filter((f) => f.gone) : [];
  const moveGone = (from: string, to: string) => { const n = { ...values, [to]: values[from] }; delete n[from]; setValues(n); };
  const dropGone = (id: string) => { const n = { ...values }; delete n[id]; setValues(n); };

  const save = async () => {
    setBusy(true);
    try {
      const changed: string[] = [];
      if (entry && entry.title !== title) changed.push('Title');
      for (const f of fields) if ((entry?.values[f.id] ?? '') !== (values[f.id] ?? '')) changed.push(f.label);
      if (entry) for (const id of Object.keys(entry.values)) if (entry.values[id] && !values[id] && !fields.some((f) => f.id === id)) changed.push(`removed “${v.pastField(tpl.t, id)?.label ?? 'field'}”`);
      if (entry && !changed.length) { go(`#/f/${folder.id}/e/${entry.id}`); return; }
      const clean = Object.fromEntries(Object.entries(values).filter(([, x]) => x !== ''));
      const id = await v.saveEntry({
        id: entry?.id ?? '', folderId: folder.id, title: title.trim(), templateId: tid, templateVersion: tpl.tv.v, values: clean,
        status: entry?.status ?? { state: 'ok', by: v.me.userId, at: Date.now() }, order: entry?.order ?? v.folderEntries(folder.id).length,
      }, changed);
      await refresh();
      toast(entry ? 'Saved' : 'Entry created');
      go(`#/f/${folder.id}/e/${id}`);
    } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };

  return (
    <main class="main">
      <Crumbs v={v} folder={folder} />
      <div class="col gap12">
        <input class="input" style={{ height: '52px', fontSize: '22px', fontWeight: 600, border: 0, padding: 0, borderRadius: 0 }} autoFocus={!entry}
          placeholder="Entry name, e.g. Production FTP" aria-label="Entry name" value={title} onInput={(e) => setTitle((e.target as HTMLInputElement).value)} />
        {!entry ? (
          <div class="row wrap gap8">{templates.map((t) => <button key={t.id} class={`btn sm ${t.id === tid ? 'primary' : 'ghost'}`} onClick={() => setTid(t.id)}>{t.name}</button>)}</div>
        ) : <span class="small muted">{tpl.t.name}</span>}
      </div>
      <div class="card" style={{ padding: '10px 14px' }}>
        {fields.map((f) => (
          <div key={f.id} class="col gap4" style={{ padding: '8px 0' }}>
            <span class="small muted">{f.label}{f.required ? ' *' : ''}</span>
            {f.type === 'multiline' ? (
              <textarea class="input" value={values[f.id] ?? ''} aria-label={f.label} onInput={(e) => setValues({ ...values, [f.id]: (e.target as HTMLTextAreaElement).value })} />
            ) : (
              <div class="row gap8">
                <input class={`input sq${['secret', 'host', 'port', 'totp'].includes(f.type) ? ' mono' : ''}`} aria-label={f.label} autoComplete="off" spellcheck={false}
                  type={(f.type === 'secret' && !show[f.id] ? 'password' : f.type === 'port' && /^\d*$/.test(values[f.id] ?? '') ? 'number' : 'text') as any}
                  placeholder={f.type === 'totp' ? 'Base32 seed' : ''} value={values[f.id] ?? ''} onInput={(e) => setValues({ ...values, [f.id]: (e.target as HTMLInputElement).value })} />
                {f.type === 'secret' && <>
                  <button class="ib" aria-label={show[f.id] ? 'Hide' : 'Show'} onClick={() => setShow({ ...show, [f.id]: !show[f.id] })}><Icon n={show[f.id] ? 'eyeoff' : 'eye'} s={16} /></button>
                  <button class="ib" aria-label="Generate password" title="Generate" onClick={() => setGenFor(f.id)}><Icon n="key" s={16} /></button>
                </>}
              </div>
            )}
          </div>
        ))}
      </div>
      {genFor && <Generator onClose={() => setGenFor(null)} onUse={(p) => { setValues({ ...values, [genFor]: p }); setShow({ ...show, [genFor]: true }); }} />}
      {gone.length > 0 && (
        <div class="card col gap8" style={{ padding: '12px 14px' }} data-gone>
          <span class="small muted" style={{ lineHeight: 1.5 }}>No longer in the template. These values stay in the entry until you move them into a field or remove them.</span>
          {gone.map((f) => (
            <div key={f.id} class="row wrap gap8" data-gone-field={f.label}>
              <span class="small muted" style={{ width: '120px' }}>{f.label}</span>
              <span class="grow mono small" style={{ overflowWrap: 'anywhere', minWidth: '80px' }}>{f.type === 'secret' && !show[f.id] ? '••••••••' : values[f.id]}</span>
              {f.type === 'secret' && <button class="ib sm" aria-label={`${show[f.id] ? 'Hide' : 'Show'} ${f.label}`} onClick={() => setShow({ ...show, [f.id]: !show[f.id] })}><Icon n={show[f.id] ? 'eyeoff' : 'eye'} s={15} /></button>}
              <select class="input sq" style={{ height: '32px', width: 'auto', fontSize: '12px' }} aria-label={`Move ${f.label} to`} value="" onChange={(e) => { const to = (e.target as HTMLSelectElement).value; if (to) moveGone(f.id, to); }}>
                <option value="">Move to…</option>
                {fields.map((x) => <option key={x.id} value={x.id}>{x.label}{values[x.id] ? ' (replaces its value)' : ''}</option>)}
              </select>
              <button class="btn sm ghost" aria-label={`Remove ${f.label}`} onClick={() => dropGone(f.id)}>Remove</button>
            </div>
          ))}
        </div>
      )}
      <div class="row" style={{ justifyContent: 'flex-end' }}>
        <button class="btn ghost" onClick={() => go(entry ? `#/f/${folder.id}/e/${entry.id}` : `#/f/${folder.id}`)}>Cancel</button>
        <button class="btn primary" disabled={busy || !title.trim() || missing.length > 0} title={missing.length ? `Required: ${missing.map((f) => f.label).join(', ')}` : ''} onClick={save}>{busy ? <span class="spinner" /> : entry ? 'Save' : 'Create entry'}</button>
      </div>
    </main>
  );
}

// ---------------------------------------------------------------- history
type HItem = { kind: 'rev'; at: number; r: Revision } | { kind: 'tpl'; at: number; text: string; v: number };

function tplDiff(a: Field[], b: Field[]) {
  const out: string[] = [];
  for (const f of b) { const o = a.find((x) => x.id === f.id); if (!o) out.push(`added “${f.label}”`); else { if (o.label !== f.label) out.push(`renamed “${o.label}” → “${f.label}”`); if (o.type !== f.type) out.push(`“${f.label}” is now ${f.type}`); } }
  for (const o of a) if (!b.some((x) => x.id === o.id)) out.push(`removed “${o.label}”`);
  return out.join(', ') || 'reordered fields';
}

function HistoryDrawer({ v, e, onClose }: { v: Vault; e: Entry; onClose: () => void }) {
  const [revs, setRevs] = useState<Revision[] | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  useEffect(() => { v.revisions(e.id).then(setRevs).catch((err) => { toast(errMsg(err), true); setRevs([]); }); }, [e.id, e.ver]);
  const items = useMemo<HItem[]>(() => {
    if (!revs) return [];
    const t = v.templates.get(e.templateId);
    const its: HItem[] = revs.map((r) => ({ kind: 'rev', at: r.endAt, r }));
    if (t) for (let i = 1; i < t.versions.length; i++) {
      const tv = t.versions[i];
      if (tv.at > e.createdAt) its.push({ kind: 'tpl', at: tv.at, v: tv.v, text: `${t.name} v${tv.v - 1} → v${tv.v}: ${tplDiff(t.versions[i - 1].fields, tv.fields)}` });
    }
    return its.sort((a, b) => b.at - a.at);
  }, [revs]);

  return (
    <aside class="drawer" aria-label="History">
      <div class="row" style={{ padding: '14px 14px 10px 20px' }}><b class="grow" style={{ fontWeight: 600 }}>History</b><button class="ib" aria-label="Close history" onClick={onClose}><Icon n="close" s={16} w={2} /></button></div>
      <div class="drawer-body">
        {!revs && <div class="row" style={{ padding: '20px' }}><span class="spinner" /></div>}
        {items.map((it, i) => it.kind === 'tpl' ? (
          <div key={`t${it.v}`} class="hist-item" style={{ animationDelay: `${i * 30}ms` }}>
            <span class="hist-badge sys">T</span>
            <span class="col gap4 grow"><span><b style={{ fontWeight: 600 }}>Template changed</b> <span class="muted">{when(it.at)}</span></span><span style={{ color: 'var(--ink2)' }}>{it.text}</span></span>
          </div>
        ) : (
          <div key={it.r.id} class="col">
            <button class={`hist-item${openId === it.r.id ? ' on' : ''}`} style={{ animationDelay: `${i * 30}ms` }} onClick={() => setOpenId(openId === it.r.id ? null : it.r.id)}>
              <span class="hist-badge">{initials(v.userName(it.r.by))}</span>
              <span class="col gap4 grow">
                <span><b style={{ fontWeight: 600 }}>{v.userName(it.r.by)}</b> <span class="muted">{it.r.endAt - it.r.at > 60000 ? `${when(it.r.at)}–${new Date(it.r.endAt).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}` : when(it.r.at)}</span></span>
                <span style={{ color: 'var(--ink2)' }}>{describe(it.r)}</span>
              </span>
            </button>
            {openId === it.r.id && <Snapshot v={v} r={it.r} />}
          </div>
        ))}
        <p class="small muted" style={{ margin: '10px', lineHeight: 1.5 }}>Edits by one person within 30 minutes are merged. Each revision is shown with the template version it was saved with.</p>
      </div>
    </aside>
  );
}
function describe(r: Revision) {
  if (r.changed.includes('created')) return `Created${r.edits > 1 ? ` · ${r.edits} edits` : ''}`;
  const st = r.changed.filter((c) => c.startsWith('status:')).map((c) => (c === 'status:ok' ? 'marked up to date' : 'reported not working'));
  const fields = r.changed.filter((c) => !c.startsWith('status:'));
  const parts = [fields.length ? `Changed ${fields.join(', ')}` : '', ...st].filter(Boolean);
  return `${parts.join(' · ') || 'Saved'}${r.edits > 1 ? ` · ${r.edits} edits` : ''}`;
}
function Snapshot({ v, r }: { v: Vault; r: Revision }) {
  const s = r.snapshot;
  const fields = v.fieldsAt(s);
  const extra = Object.keys(s.values).filter((k) => !fields.some((f) => f.id === k));
  const [show, setShow] = useState(false);
  return (
    <div class="anim-in" style={{ margin: '0 10px 10px 50px', padding: '12px', borderRadius: '12px', border: '1px solid var(--line)' }}>
      <div class="row" style={{ marginBottom: '8px' }}><span class="small muted grow">Template v{s.templateVersion} · {s.title}</span>
        <button class="btn sm ghost" onClick={() => setShow(!show)}>{show ? 'Hide secrets' : 'Show secrets'}</button></div>
      <div class="kv">
        {fields.map((f) => <Fragment key={f.id}><span class="k">{f.label}</span><span class="v">{s.values[f.id] ? (f.type === 'secret' && !show ? '••••••••' : s.values[f.id]) : '—'}</span></Fragment>)}
        {extra.map((k) => <Fragment key={k}><span class="k gone">removed field</span><span class="v">{show ? s.values[k] : '••••••••'}</span></Fragment>)}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- share
function ShareModal({ v, f, onClose, refresh }: { v: Vault; f: Folder; onClose: () => void; refresh: () => Promise<void> }) {
  const [list, setList] = useState<{ user: DirUser; inherited: boolean }[] | null>(null);
  const [reqs, setReqs] = useState<Awaited<ReturnType<Vault['requests']>>>([]);
  const [pick, setPick] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<'editor' | 'admin'>('editor');
  const [busy, setBusy] = useState(false);
  const load = async () => {
    try { setList(await v.accessList(f.id)); setReqs((await v.requests()).filter((r) => r.scope_id === f.scopeId)); } catch (e) { toast(errMsg(e), true); }
  };
  useEffect(() => { load(); }, [f.id]);
  const has = new Set(list?.map((x) => x.user.id));
  const candidates = v.directory.users.filter((u) => u.status === 'active' && !has.has(u.id));
  const run = async (fn: () => Promise<unknown>, ok: string) => { setBusy(true); try { await fn(); toast(ok); await load(); await refresh(); } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); } };
  const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(pick === '__email' ? email : '');

  return (
    <Modal title={`Share “${f.name}”`} onClose={onClose}>
      <div class="col gap8">
        <div class="row gap8">
          <select class="input grow" aria-label="Person" value={pick} onChange={(e) => setPick((e.target as HTMLSelectElement).value)}>
            <option value="">Add a member…</option>
            {candidates.map((u) => <option key={u.id} value={u.id}>{u.name} · {u.role}</option>)}
            {v.isOwner && <option value="__email">Invite someone new by email…</option>}
          </select>
          {pick && pick !== '__email' && <button class="btn primary" disabled={busy} onClick={() => run(async () => { await v.grantFolder(f.id, pick); setPick(''); }, 'Access granted')}>Grant</button>}
        </div>
        {pick === '__email' && (
          <div class="row gap8" style={{ padding: '5px 5px 5px 16px', border: '1px solid var(--line2)', borderRadius: '999px' }}>
            <input class="grow" style={{ border: 0, outline: 0, minWidth: 0 }} placeholder="name@company.com" aria-label="Email" value={email} onInput={(e) => setEmail((e.target as HTMLInputElement).value)} />
            <select style={{ border: 0, background: 'transparent', fontSize: '13px' }} aria-label="Role" value={role} onChange={(e) => setRole((e.target as HTMLSelectElement).value as any)}><option value="editor">Editor</option><option value="admin">Admin</option></select>
            <button class="btn primary sm" style={{ height: '36px' }} disabled={busy || !isEmail} onClick={() => run(async () => {
              const r = await v.invite(email, role, [f.id]); setEmail(''); setPick('');
              if (r.link) { await navigator.clipboard.writeText(r.link).catch(() => {}); toast('Email not configured — invite link copied'); }
            }, 'Invite sent')}>Invite</button>
          </div>
        )}
      </div>
      <div class="col gap4">
        <span class="small muted" style={{ padding: '0 2px 4px' }}>People with access</span>
        {!list && <span class="spinner" />}
        {list?.map(({ user, inherited }) => (
          <div key={user.id} class="row gap12" style={{ padding: '6px 2px' }}>
            <span class="avatar">{initials(user.name)}</span>
            <span class="col grow small" style={{ lineHeight: 1.35 }}><b style={{ fontWeight: 500, fontSize: '13px' }}>{user.name}</b><span class="muted">{user.role === 'owner' ? 'Workspace owner' : inherited ? 'Inherited from parent folder' : 'Direct access'}</span></span>
            <span class="small" style={{ color: 'var(--ink2)' }}>{user.role[0].toUpperCase() + user.role.slice(1)}</span>
            {user.role !== 'owner' && user.id !== v.me.userId && <button class="btn sm ghost" disabled={busy} onClick={() => { if (confirm(`Remove ${user.name}'s access to “${f.name}” and its subfolders? Folder keys should then be rotated within 14 days.`)) run(() => v.revokeFolder(f.id, user.id), 'Access removed'); }}>Remove</button>}
          </div>
        ))}
      </div>
      {reqs.map((r) => (
        <div key={r.id} class="banner soft">
          <span class="grow"><b style={{ fontWeight: 600 }}>{v.userName(r.user_id)}</b> requested access{r.message && <><br /><span class="small muted">“{r.message}”</span></>}</span>
          <button class="btn sm ghost" disabled={busy} onClick={() => run(() => v.decline(r.id), 'Declined')}>Decline</button>
          <button class="btn sm primary" disabled={busy} onClick={() => run(() => v.approve(r), 'Access granted')}>Grant</button>
        </div>
      ))}
      <span class="small muted" style={{ lineHeight: 1.5 }}>Access includes all subfolders. New people get a single-use invite link (24 h); after they register, the owner generates their key file and hands it over outside Vault.</span>
    </Modal>
  );
}
