import { useEffect, useState } from 'preact/hooks';
import { Icon, Menu, Modal, toast, initials, ago, left, errMsg } from './ui';
import { downloadKeyFile, PASSPHRASE_UI, fingerprint } from './crypto';
import type { Vault, DirUser, DirKey } from './vault';
import { go } from './VaultView';
import { ShareOverview } from './EmailShare';

export function Members({ v, refresh }: { v: Vault; refresh: () => Promise<void> }) {
  const [tab, setTab] = useState<'keys' | 'audit'>('keys');
  const [rot, setRot] = useState<Awaited<ReturnType<Vault['rotations']>>>([]);
  const [reqs, setReqs] = useState<Awaited<ReturnType<Vault['requests']>>>([]);
  const [invites, setInvites] = useState<any[]>([]);
  const [audit, setAudit] = useState<any[] | null>(null);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [gen, setGen] = useState<DirUser | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      await v.loadDirectory();
      setRot(await v.rotations());
      setReqs(await v.requests());
      if (v.isOwner) setInvites(await v.invites());
    } catch (e) { toast(errMsg(e), true); }
  };
  useEffect(() => { load(); }, []);
  useEffect(() => { if (tab === 'audit' && v.isOwner) v.auditLog().then(setAudit).catch((e) => toast(errMsg(e), true)); }, [tab]);

  const run = async (fn: () => Promise<unknown>, ok: string) => { setBusy(true); try { await fn(); toast(ok); await refresh(); await load(); } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); } };

  const pending = v.directory.users.filter((u) => u.status === 'pending_key');
  const byReason = new Map<string, typeof rot>();
  for (const r of rot) byReason.set(r.reason_key_id, [...(byReason.get(r.reason_key_id) ?? []), r]);
  const rotateAll = (scopes: string[]) => run(async () => { for (const s of scopes) if (v.keys.has(s)) await v.rotateScope(s); }, 'Folder keys rotated');

  const users = new Map(v.directory.users.map((u) => [u.id, u]));
  const keys = [...v.directory.keys].sort((a, b) => (a.status === 'blocked' ? 1 : 0) - (b.status === 'blocked' ? 1 : 0) || (a.created_at ?? 0) - (b.created_at ?? 0));

  return (
    <main class="main wide">
      <div class="row wrap gap12">
        <button class="ib" aria-label="Back to vault" onClick={() => go('#/')}><Icon n="back" w={2} /></button>
        <h1 class="title">Members &amp; keys</h1>
        {v.isOwner && <button class="btn primary" onClick={() => setInviteOpen(true)}><Icon n="plus" s={16} w={2} c="#fff" />Invite</button>}
      </div>
      {v.isOwner && <div class="seg" role="tablist"><button role="tab" class={tab === 'keys' ? 'on' : ''} onClick={() => setTab('keys')}>People &amp; keys</button><button role="tab" class={tab === 'audit' ? 'on' : ''} onClick={() => setTab('audit')}>Audit log</button></div>}

      {tab === 'keys' && <>
        {(byReason.size > 0 || pending.length > 0 || reqs.length > 0 || v.untrustedKeys.length > 0) && (
          <div class="col gap8">
            <h2 class="sub" style={{ padding: '0 4px' }}>Needs your attention</h2>
            {v.untrustedKeys.length > 0 && <div class="banner bad"><span class="grow"><b>{v.untrustedKeys.length} key(s) have certificates that do not chain to your trust root.</b> They are excluded from sharing. If you did not expect this, the server may have been tampered with.</span></div>}
            {[...byReason.entries()].map(([kid, rs]) => {
              const k = v.directory.keys.find((x) => x.id === kid);
              const due = Math.min(...rs.map((r) => r.due_at));
              const mine = rs.filter((r) => v.keys.has(r.scope_id));
              return (
                <div key={kid} class="banner warn">
                  <span class="grow"><b style={{ fontWeight: 600 }}>{users.get(k?.user_id ?? rs[0].user_id)?.name ?? 'A member'} — {k?.status === 'blocked' ? 'key blocked' : 'access removed'}.</b> {rs.length} folder{rs.length > 1 ? 's' : ''} it could open should be re-keyed. Grace period: <b class="mono" style={{ fontWeight: 500 }}>{left(due - Date.now())}</b> left of 14 d.</span>
                  <button class="btn sm primary" disabled={busy || !mine.length} onClick={() => rotateAll(mine.map((r) => r.scope_id))}>Rotate folder keys</button>
                </div>
              );
            })}
            {pending.map((u) => (
              <div key={u.id} class="banner soft">
                <span class="grow"><b style={{ fontWeight: 600 }}>{u.name}</b> <span class="muted">({u.email})</span> registered{u.device_label ? <> on “{u.device_label}”</> : ''} and is waiting for a key file.</span>
                {v.isOwner && <button class="btn sm primary" onClick={() => setGen(u)}>Generate key</button>}
              </div>
            ))}
            {reqs.map((r) => (
              <div key={r.id} class="banner soft">
                <span class="grow"><b style={{ fontWeight: 600 }}>{v.userName(r.user_id)}</b> requests access to {r.folder ? v.path(r.folder.id).map((f) => f.name).join(' / ') : 'a folder'}{r.message && <><br /><span class="small muted">“{r.message}”</span></>}</span>
                <button class="btn sm ghost" disabled={busy} onClick={() => run(() => v.decline(r.id), 'Declined')}>Decline</button>
                <button class="btn sm primary" disabled={busy || !r.folder || !v.keys.has(r.scope_id)} onClick={() => run(() => v.approve(r), 'Access granted')}>Grant</button>
              </div>
            ))}
          </div>
        )}

        <div class="col" style={{ gap: '2px' }}>
          <div class="row" style={{ padding: '0 4px 8px' }}><h2 class="sub grow">Device keys</h2><span class="small muted">{keys.filter((k) => k.status === 'active').length} active · {v.directory.users.filter((u) => u.status !== 'pending_key').length} people</span></div>
          {keys.map((k) => <KeyRow key={k.id} v={v} k={k} u={users.get(k.user_id)} busy={busy}
            onBlock={() => { if (confirm('Block this key? It will lose access immediately; folders it could open get a 14-day rotation window.')) run(() => v.blockKey(k.id), 'Key blocked'); }}
            onAdd={() => { const u = users.get(k.user_id); if (u) setGen(u); }} />)}
          <p class="small muted" style={{ margin: '10px 4px 0', lineHeight: 1.5 }}>Key files are generated in the owner's browser and handed over outside Vault. The server stores only public keys. Owner keys always keep access when a folder key is rotated.</p>
        </div>

        {invites.length > 0 && (
          <div class="col gap4">
            <h2 class="sub" style={{ padding: '0 4px 4px' }}>Pending invites</h2>
            {invites.map((i) => (
              <div key={`${i.email}:${i.created_at}`} class="list-row" data-invite={i.email}>
                <span class="avatar">{initials(i.email)}</span><span class="grow">{i.email} <span class="small muted">· {i.role}</span></span><span class="small muted">expires in {left(i.expires_at - Date.now())}</span>
                <button class="btn sm ghost" onClick={async () => { if (!confirm(`Withdraw the invite for ${i.email}? Its link stops working.`)) return; try { await v.revokeInvite(i.email, i.created_at); toast('Invite withdrawn'); await load(); } catch (e) { toast(errMsg(e), true); await load(); } }}>Withdraw</button>
              </div>
            ))}
          </div>
        )}
        <ShareOverview v={v} refresh={refresh} />
      </>}

      {tab === 'audit' && (
        <div class="col" style={{ gap: '2px' }}>
          {!audit && <span class="spinner" />}
          {audit?.map((a, i) => (
            <div key={i} class="list-row" style={{ padding: '8px 12px' }}>
              <span class="mono small muted" style={{ width: '128px', flex: 'none' }}>{new Date(a.ts).toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })}</span>
              <span class="grow small"><b style={{ fontWeight: 500 }}>{a.name ?? '—'}</b> · {a.action} <span class="muted mono">{a.target}</span></span>
              <span class="mono small muted">{a.ip}</span>
            </div>
          ))}
        </div>
      )}

      {inviteOpen && <InviteModal v={v} onClose={() => setInviteOpen(false)} onDone={load} />}
      {gen && <GenerateModal v={v} u={gen} onClose={() => setGen(null)} onDone={async () => { await refresh(); await load(); }} />}
    </main>
  );
}

function KeyRow({ v, k, u, busy, onBlock, onAdd }: { v: Vault; k: DirKey; u?: DirUser; busy: boolean; onBlock: () => void; onAdd: () => void }) {
  const [fp, setFp] = useState('');
  useEffect(() => { fingerprint(JSON.parse(k.public_jwk)).then((x) => setFp(x.split(' ').slice(0, 2).join(''))); }, [k.id]);
  const mine = k.id === v.me.keyId;
  const status = k.status === 'blocked' ? ['Blocked', 'broken'] : mine ? ['This device', 'dark'] : k.is_recovery ? ['Recovery', 'neutral'] : ['Active', 'ok'];
  return (
    <div class="list-row">
      <span class="avatar" style={k.status === 'blocked' ? { background: 'var(--bad-bg)', color: 'var(--bad-ink)' } : undefined}>{initials(u?.name ?? '?')}</span>
      <span class="col grow gap4">
        <span class="row wrap gap8"><b style={{ fontWeight: 500 }}>{u?.name ?? 'Unknown'}</b><span class="small muted">{u ? u.role[0].toUpperCase() + u.role.slice(1) : ''}{k.label ? ` · ${k.label}` : ''}</span><span class={`chip ${status[1]}`} style={{ height: '20px', fontSize: '11px' }}>{status[0]}</span>{!k.verified && <span class="chip broken" style={{ height: '20px', fontSize: '11px' }}>Unverified</span>}</span>
        <span class="mono small muted" style={{ overflowWrap: 'anywhere' }}>{k.id.slice(0, 4)}·{k.id.slice(4, 8)} · P-256 {fp} · IP {k.first_ip ?? '—'} → {k.last_ip ?? '—'}</span>
      </span>
      <span class="small muted" style={{ whiteSpace: 'nowrap' }}>{ago(k.last_seen)}</span>
      {v.isOwner && (
        <span class="act"><Menu label="Key actions" items={[
          k.status === 'active' ? { label: 'Generate another device key', onClick: onAdd } : null,
          k.status === 'active' && !mine ? { label: 'Block key', bad: true, onClick: () => !busy && onBlock() } : null,
        ].filter(Boolean) as any} /></span>
      )}
    </div>
  );
}

function FolderPicker({ v, value, onChange }: { v: Vault; value: string[]; onChange: (x: string[]) => void }) {
  const opts: { id: string; label: string }[] = [];
  const walk = (p: string | null, prefix: string) => { for (const f of v.children(p)) { if (v.canOpen(f.id)) opts.push({ id: f.id, label: prefix + f.name }); walk(f.id, prefix + f.name + ' / '); } };
  walk(null, '');
  return (
    <div class="col gap8">
      <div class="row wrap" style={{ gap: '6px' }}>
        {value.map((id) => <span key={id} class="tag">{opts.find((o) => o.id === id)?.label}<button aria-label="Remove" onClick={() => onChange(value.filter((x) => x !== id))}><Icon n="close" s={11} w={2.4} /></button></span>)}
      </div>
      <select class="input" aria-label="Add folder" value="" onChange={(e) => { const id = (e.target as HTMLSelectElement).value; if (id && !value.includes(id)) onChange([...value, id]); }}>
        <option value="">+ Add folder (includes subfolders)</option>
        {opts.filter((o) => !value.includes(o.id)).map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
      </select>
    </div>
  );
}

function InviteModal({ v, onClose, onDone }: { v: Vault; onClose: () => void; onDone: () => void }) {
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<'admin' | 'editor'>('editor');
  const [folders, setFolders] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [link, setLink] = useState('');
  const [why, setWhy] = useState('');
  const ok = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  const send = async () => {
    setBusy(true);
    try {
      const r = await v.invite(email.trim(), role, folders);
      onDone();
      if (r.link) { setLink(r.link); setWhy(r.mailError || 'The email was not sent.'); } else { toast('Invite sent'); onClose(); }
    } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };
  if (link) return (
    <Modal title="Invite created" onClose={onClose}>
      <span class="small muted">{why} Send this single-use link yourself (valid 24 h):</span>
      <input class="input mono small" readOnly value={link} aria-label="Invite link" onFocus={(e) => (e.target as HTMLInputElement).select()} />
      <button class="btn primary" onClick={async () => { await navigator.clipboard.writeText(link); toast('Link copied'); }}>Copy link</button>
    </Modal>
  );
  return (
    <Modal title="Invite to workspace" onClose={onClose}>
      <input class="input" placeholder="name@company.com" aria-label="Email" autoFocus value={email} onInput={(e) => setEmail((e.target as HTMLInputElement).value)} />
      <div class="col gap8"><span class="small muted" style={{ padding: '0 4px' }}>Role</span>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: '6px' }}>
          {([['admin', 'Admin', 'Manage folders, access and templates'], ['editor', 'Editor', 'Create and edit entries']] as const).map(([k, n, d]) => (
            <button key={k} class={`choice${role === k ? ' on' : ''}`} onClick={() => setRole(k)}><b style={{ fontWeight: 600, fontSize: '13px' }}>{n}</b><span class="small muted">{d}</span></button>
          ))}
        </div>
      </div>
      <div class="col gap8"><span class="small muted" style={{ padding: '0 4px' }}>Folders</span><FolderPicker v={v} value={folders} onChange={setFolders} /></div>
      <button class="btn primary lg" disabled={!ok || busy} onClick={send}>{busy ? <span class="spinner" /> : 'Send invite'}</button>
      <span class="small muted" style={{ textAlign: 'center' }}>Single-use link, valid 24 h, sent by email.</span>
    </Modal>
  );
}

function GenerateModal({ v, u, onClose, onDone }: { v: Vault; u: DirUser; onClose: () => void; onDone: () => Promise<void> }) {
  // The person names their device when they register; a later extra key gets a numbered name.
  const had = v.directory.keys.filter((k) => k.user_id === u.id && !k.is_recovery).length;
  const label = had ? `Device ${had + 1}` : (u.device_label || 'Device');
  const [pass, setPass] = useState('');
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const make = async () => {
    setBusy(true);
    try {
      const kf = await v.generateKey(u, label, pass || undefined);
      downloadKeyFile(kf, `${u.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${kf.keyId.slice(0, 6)}.vaultkey`);
      setDone(true);
      await onDone();
    } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };
  return (
    <Modal title={`Key file for ${u.name}`} onClose={onClose}>
      {done ? (
        <>
          <div class="banner soft"><span class="grow">The key file was downloaded. <b style={{ fontWeight: 600 }}>Hand it over outside Vault</b> (in person, USB, or an end-to-end encrypted messenger), then delete your local copy.</span></div>
          <button class="btn primary" onClick={onClose}>Done</button>
        </>
      ) : (
        <>
          <div class="list-row"><span class="small muted">Device</span><b class="grow" style={{ fontWeight: 500, overflowWrap: 'anywhere' }}>{label}</b></div>
          {PASSPHRASE_UI && <input class="input" type="password" placeholder="Passphrase (optional)" aria-label="Passphrase" value={pass} onInput={(e) => setPass((e.target as HTMLInputElement).value)} />}
          <span class="small muted" style={{ lineHeight: 1.5 }}>The key is generated in this browser and signed with your owner key. It gets the folders chosen in the invite{v.directory.keys.some((k) => k.user_id === u.id && k.status === 'active') ? ' and everything this person can already open' : ''}.</span>
          <button class="btn primary lg" disabled={busy} onClick={make}>{busy ? <span class="spinner" /> : 'Generate and download'}</button>
        </>
      )}
    </Modal>
  );
}
