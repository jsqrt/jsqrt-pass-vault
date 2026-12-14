import { useEffect, useState } from 'preact/hooks';
import { Icon, Modal, toast, when, ago, errMsg } from './ui';
import type { Vault, Tunnel, ShareTtl } from './vault';
import { TUNNEL_LABEL_MAX } from '../../shared/proto';
import { TunnelReader } from './TunnelReader';

const TTLS: [ShareTtl, string][] = [['1h', '1 hour'], ['1d', '1 day'], ['7d', '7 days'], ['30d', '30 days']];
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const LAST_EMAIL = 'vault.tunnelEmail'; // the address tunnels were last opened for, to save retyping it
const copyLink = (url: string) => navigator.clipboard.writeText(url).then(() => toast('Link copied'), () => toast('Clipboard is not available', true));
const size = (n: number) => n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;

function NewTunnel({ v, onClose, onMade }: { v: Vault; onClose: () => void; onMade: () => Promise<void> }) {
  const [email, setEmail] = useState(() => { try { return localStorage.getItem(LAST_EMAIL) ?? ''; } catch { return ''; } });
  const [label, setLabel] = useState('');
  const [client, setClient] = useState('');
  const [ttl, setTtl] = useState<ShareTtl>('7d');
  const [busy, setBusy] = useState(false);
  const [made, setMade] = useState<{ link: string; email: string; notes: string[] } | null>(null);
  const valid = EMAIL.test(email.trim()) && (!client.trim() || EMAIL.test(client.trim()));

  const create = async () => {
    setBusy(true);
    try {
      const to = email.trim().toLowerCase(), cl = client.trim();
      const r = await v.createTunnel(to, label.trim(), ttl, cl);
      try { localStorage.setItem(LAST_EMAIL, to); } catch { /* private mode */ }
      const notes = [];
      notes.push(r.mailError ? `The link was not emailed to ${to}: ${r.mailError} Keep it from here.` : `${to} got an email with the link for reading.`);
      if (cl) notes.push(r.clientMailError ? `The invitation to ${cl} did not go out: ${r.clientMailError}` : `${cl} got an email with the link for sending.`);
      setMade({ link: r.link, email: to, notes });
      await onMade();
    } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };

  if (made) {
    return (
      <Modal title="Tunnel is open" onClose={onClose}>
        <span class="small muted" style={{ lineHeight: 1.5 }}>Give this link to the person who will send. They need no account; what they send can be read only by {made.email}.</span>
        <div class="linkbox" data-tunnel-link>{made.link}</div>
        <div class="col gap4 small muted" style={{ lineHeight: 1.5 }}>{made.notes.map((n) => <span key={n}>{n}</span>)}</div>
        <div class="row" style={{ justifyContent: 'flex-end' }}>
          <button class="btn ghost" onClick={onClose}>Done</button>
          <button class="btn primary" onClick={() => copyLink(made.link)}><Icon n="copy" s={14} />Copy link</button>
        </div>
      </Modal>
    );
  }
  return (
    <Modal title="New secure tunnel" onClose={onClose}>
      <label class="lbl">Who will read what is sent
        <input class="input" type="email" placeholder="team@company.com" aria-label="Reader email" value={email} autoFocus onInput={(e) => setEmail((e.target as HTMLInputElement).value)} />
      </label>
      <label class="lbl">What you are asking for (shown to the sender, optional)
        <input class="input" placeholder="Hosting and domain access for acme.com" aria-label="What you are asking for" maxLength={TUNNEL_LABEL_MAX} value={label} onInput={(e) => setLabel((e.target as HTMLInputElement).value)} />
      </label>
      <label class="lbl">Email the link to the sender (optional)
        <input class="input" type="email" placeholder="client@company.com" aria-label="Sender email" value={client} onInput={(e) => setClient((e.target as HTMLInputElement).value)} />
      </label>
      <div class="row wrap gap8">
        <span class="small muted">Open for</span>
        <div class="seg" role="group" aria-label="Open for">
          {TTLS.map(([k, t]) => <button key={k} class={ttl === k ? 'on' : ''} aria-pressed={ttl === k} onClick={() => setTtl(k)}>{t}</button>)}
        </div>
      </div>
      <span class="small muted" style={{ lineHeight: 1.5 }}>
        The sender sees the reader's address on the page before typing anything. Reading asks for a 6-digit code sent to that address on every visit. When the time is up, everything that was sent is deleted.
      </span>
      <div class="row" style={{ justifyContent: 'flex-end' }}>
        <button class="btn ghost" onClick={onClose}>Cancel</button>
        <button class="btn primary" disabled={busy || !valid} onClick={create}>{busy ? <span class="spinner" /> : 'Open tunnel'}</button>
      </div>
    </Modal>
  );
}

/** The member's list of tunnels: what is open, whether anything arrived, the link to hand out, and the way to close. */
export function Tunnels({ v, refresh }: { v: Vault; refresh: () => Promise<void> }) {
  const [list, setList] = useState<Tunnel[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);
  const [reading, setReading] = useState<Tunnel | null>(null);
  const load = async () => { try { setList(await v.loadTunnels()); } catch (e) { toast(errMsg(e), true); setList((l) => l ?? []); } };
  useEffect(() => { load(); }, [v]);
  const run = async (fn: () => Promise<unknown>, ok: string) => { setBusy(true); try { await fn(); await load(); toast(ok); } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); } };
  const now = Date.now();

  if (reading) return <TunnelReader v={v} t={reading} refresh={refresh} onBack={() => { setReading(null); load(); }} />;
  return (
    <main class="main">
      <div class="row wrap gap12">
        <h1 class="title">Secure tunnels</h1>
        <button class="btn primary" disabled={!v.sharing || list === null} onClick={() => setOpen(true)}><Icon n="plus" s={15} w={2} />New tunnel</button>
      </div>
      <p class="muted" style={{ margin: 0, lineHeight: 1.6 }}>
        Ask someone outside the workspace for passwords, access details or files. They open a link, type or attach, and it arrives encrypted for one email address.
        Nothing they send travels by email or chat; what arrives can be read here and saved into a folder as an entry. <a href="#/how" target="_blank" rel="noopener">How it works</a>
      </p>
      {list !== null && !v.sharing && <div class="banner warn"><Icon n="warn" s={16} w={2} /><span class="grow">Email is not set up on this server, so the reading codes cannot be delivered and tunnels are off.</span></div>}
      {list === null ? <span class="spinner" /> : list.length === 0 ? (
        <div class="empty-state"><Icon n="shield" s={22} /><span>No tunnels yet. Open one and send its link to a client.</span></div>
      ) : (
        <div class="card" style={{ padding: '6px 14px' }}>
          {list.map((t) => {
            const live = !t.endedAt && t.expiresAt > now;
            return (
              <div key={t.id} class="row wrap gap12 tun-row" data-tunnel={t.email}>
                <span class={`dot ${live ? (t.drops ? 'ok' : 'review') : ''}`} />
                <span class="col grow small" style={{ lineHeight: 1.45, minWidth: '200px' }}>
                  <b style={{ fontWeight: 500, fontSize: '13px', overflowWrap: 'anywhere' }}>{t.label || 'Tunnel'} → {t.email}</b>
                  <span class="muted">
                    {live ? `Open until ${when(t.expiresAt)}` : `${t.endReason === 'revoked' ? 'Closed' : 'Expired'} ${when(t.endedAt ?? t.expiresAt)}`}
                    {' · '}{live ? (t.drops ? `${t.drops} ${t.drops === 1 ? 'delivery' : 'deliveries'} waiting${t.bytes ? `, ${size(t.bytes)}` : ''}, last ${ago(t.lastDrop)}` : 'nothing sent yet')
                      : `${t.dropsTotal} ${t.dropsTotal === 1 ? 'delivery' : 'deliveries'} received, now deleted`}
                    {' · '}{t.opens ? `read ${t.opens} ${t.opens === 1 ? 'time' : 'times'}, last ${ago(t.lastOpen)}` : 'not read yet'}
                    {t.createdBy !== v.me.userId ? ` · opened by ${v.userName(t.createdBy)}` : ''}
                  </span>
                </span>
                {live && t.link && <button class="btn sm ghost" onClick={() => copyLink(t.link!)}><Icon n="copy" s={14} />Copy link</button>}
                {live && t.secret && <button class="btn sm ghost" onClick={() => setReading(t)}>Read and save</button>}
                {live ? <button class="btn sm ghost" disabled={busy} onClick={() => confirm(`Close the tunnel to ${t.email} now? Everything sent into it is deleted.`) && run(() => v.revokeTunnel(t.id), 'Tunnel closed')}>Close</button>
                  : <button class="btn sm ghost" disabled={busy} onClick={() => run(() => v.forgetTunnel(t.id), 'Removed from the list')}>Dismiss</button>}
              </div>
            );
          })}
        </div>
      )}
      {open && <NewTunnel v={v} onClose={() => setOpen(false)} onMade={load} />}
    </main>
  );
}
