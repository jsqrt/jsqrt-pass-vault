import { useEffect, useState } from 'preact/hooks';
import { Icon, Modal, toast, when, errMsg } from './ui';
import type { Vault, Share, ShareTtl } from './vault';

export type ShareTarget = { kind: 'entry' | 'folder'; id: string };
const TTLS: [ShareTtl, string][] = [['1h', '1 hour'], ['1d', '1 day'], ['7d', '7 days'], ['30d', '30 days']];

/** One live share: who reads, until when, how many secrets they opened, and the way to end it. */
function ShareRow({ v, s, entryId, busy, onRevoke }: { v: Vault; s: Share; entryId?: string; busy: boolean; onRevoke: () => void }) {
  const views = v.viewsOf(s, entryId);
  const via = entryId && s.kind === 'folder' ? ` · through folder “${v.folders.get(s.targetId)?.name ?? '…'}”` : '';
  return (
    <div class="row gap12" style={{ padding: '6px 2px' }} data-share={s.email}>
      <span class="col grow small" style={{ lineHeight: 1.4 }}>
        <b style={{ fontWeight: 500, fontSize: '13px', overflowWrap: 'anywhere' }}>{s.email}</b>
        <span class="muted">Until {when(s.expiresAt)}{via} · {views ? `secrets opened ${views} ${views === 1 ? 'time' : 'times'}` : 'nothing opened yet'}</span>
      </span>
      {v.isAdmin && <button class="btn sm ghost" disabled={busy} onClick={onRevoke}>Revoke</button>}
    </div>
  );
}

export function EmailShareModal({ v, target, onClose, refresh }: { v: Vault; target: ShareTarget; onClose: () => void; refresh: () => Promise<void> }) {
  const [email, setEmail] = useState('');
  const [ttl, setTtl] = useState<ShareTtl>('7d');
  const [busy, setBusy] = useState(false);
  const [link, setLink] = useState<{ url: string; why: string } | null>(null);
  // Counters change when the guest opens something, with nothing happening in this tab: read them when the dialog opens.
  useEffect(() => { refresh(); }, []);
  const entry = target.kind === 'entry' ? v.entries.get(target.id) : undefined;
  const folder = target.kind === 'folder' ? v.folders.get(target.id) : undefined;
  if (!entry && !folder) return null;
  const name = entry?.title ?? folder!.name;
  const live = entry ? v.sharesOfEntry(entry) : v.sharesOfFolder(folder!);
  const scopes = folder ? new Set(v.folderScopesWithChildren(folder.id)) : null;
  const count = scopes ? [...v.entries.values()].filter((e) => scopes.has(e.scopeId)).length : 1;
  const subs = folder ? v.descendants(folder.id).filter((f) => v.canOpen(f.id)).length : 0;
  const valid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());

  const share = async () => {
    setBusy(true);
    try {
      const r = await v.createShare(target.kind, target.id, email.trim(), ttl);
      await refresh();
      setEmail('');
      if (r.sent) { setLink(null); toast('Link sent by email'); }
      else setLink({ url: r.link ?? '', why: r.mailError ?? '' });
    } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };
  const revoke = async (s: Share) => {
    if (!confirm(`End ${s.email}'s access now? Passwords they already opened should still be changed at the source.`)) return;
    setBusy(true);
    try { await v.revokeShare(s.id); await refresh(); toast('Access ended'); } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };

  return (
    <Modal title={`Share “${name}” by email`} onClose={onClose}>
      <div class="banner warn">
        <Icon n="warn" s={16} w={2} />
        <span class="grow">Weaker than a key file. The link and the codes travel by email: whoever reads that mailbox can read these passwords, and so, for what is shared this way, could the server. Use it for people outside the workspace, for a limited time.</span>
      </div>
      {v.isAdmin && (
        <div class="col gap8">
          <input class="input" type="email" placeholder="client@company.com" aria-label="Recipient email" value={email} autoFocus
            onInput={(e) => setEmail((e.target as HTMLInputElement).value)} onKeyDown={(e) => e.key === 'Enter' && valid && !busy && share()} />
          <div class="row wrap gap8">
            <span class="small muted">Access for</span>
            <div class="seg" role="group" aria-label="Access for">
              {TTLS.map(([k, label]) => <button key={k} class={ttl === k ? 'on' : ''} aria-pressed={ttl === k} onClick={() => setTtl(k)}>{label}</button>)}
            </div>
            <span class="grow" />
            <button class="btn primary" disabled={busy || !valid || count === 0} onClick={share}>{busy ? <span class="spinner" /> : 'Share'}</button>
          </div>
          <span class="small muted" style={{ lineHeight: 1.5 }}>
            {folder ? `${count} ${count === 1 ? 'entry' : 'entries'} in this folder${subs ? ` and its ${subs} ${subs === 1 ? 'subfolder' : 'subfolders'}` : ''}; entries added there later are shared too, folders added later are not. ` : ''}
            The recipient needs no account: they open the link, get a 6-digit code at this address on every visit, and can only read. Every secret they open is counted here.
          </span>
        </div>
      )}
      {link && (
        <div class="col gap8">
          <span class="small" style={{ color: 'var(--warn-ink)' }}>The email did not go out{link.why ? `: ${link.why}` : '.'} The access exists; pass this link on yourself, and not by the same email the codes go to.</span>
          <div class="linkbox" data-share-link>{link.url}</div>
          <div class="row" style={{ justifyContent: 'flex-end' }}><button class="btn sm ghost" onClick={() => navigator.clipboard.writeText(link.url).then(() => toast('Link copied'), () => toast('Clipboard is not available', true))}><Icon n="copy" s={14} />Copy link</button></div>
        </div>
      )}
      <div class="col gap4">
        <span class="small muted" style={{ padding: '0 2px 4px' }}>Who has access by email</span>
        {live.length === 0 && <span class="small muted" style={{ padding: '0 2px' }}>Nobody.</span>}
        {live.map((s) => <ShareRow key={s.id} v={v} s={s} entryId={entry?.id} busy={busy} onRevoke={() => revoke(s)} />)}
      </div>
    </Modal>
  );
}

/** Every share by email in the folders this device can open, live and ended: the list of what is exposed. */
export function ShareOverview({ v, refresh }: { v: Vault; refresh: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  if (!v.shares.length) return null;
  const now = Date.now();
  const what = (s: Share) => (s.kind === 'entry' ? v.entries.get(s.targetId)?.title : v.folders.get(s.targetId)?.name) ?? (s.kind === 'entry' ? 'Deleted entry' : 'Folder');
  const run = async (fn: () => Promise<unknown>, ok: string) => { setBusy(true); try { await fn(); await refresh(); toast(ok); } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); } };
  return (
    <section class="col gap8" aria-label="Shared by email">
      <h2 class="sub">Shared by email</h2>
      <div class="card" style={{ padding: '6px 14px' }}>
        {v.shares.map((s) => {
          const live = !s.endedAt && s.expiresAt > now, views = v.viewsOf(s);
          return (
            <div key={s.id} class="row gap12" style={{ padding: '8px 0' }}>
              <span class={`dot ${live ? 'review' : views ? 'broken' : ''}`} />
              <span class="col grow small" style={{ lineHeight: 1.4 }}>
                <b style={{ fontWeight: 500, fontSize: '13px', overflowWrap: 'anywhere' }}>{what(s)} → {s.email}</b>
                <span class="muted">{s.kind === 'folder' ? 'Folder' : 'Entry'} · shared by {v.userName(s.createdBy)} · {live ? `until ${when(s.expiresAt)}` : `${s.endReason ?? 'ended'} ${when(s.endedAt ?? s.expiresAt)}`} · {views ? `secrets opened ${views} ${views === 1 ? 'time' : 'times'}${live ? '' : ' — change them at the source'}` : 'nothing opened'}</span>
              </span>
              {live ? <button class="btn sm ghost" disabled={busy} onClick={() => confirm(`End ${s.email}'s access now?`) && run(() => v.revokeShare(s.id), 'Access ended')}>Revoke</button>
                : <button class="btn sm ghost" disabled={busy} onClick={() => run(() => v.forgetShare(s.id), 'Removed from the list')}>Dismiss</button>}
            </div>
          );
        })}
      </div>
    </section>
  );
}
