import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { ApiError } from './api';
import { Icon, copyText, toast, when, errMsg } from './ui';
import { Logo, Foot } from './screens';
import { tunnelLink, tunnelInfo, sendDrop, dropProblem, requestCode, readTunnel, readFile, type TunnelLink, type TunnelInfo, type Outgoing, type Drop } from './tunnel';
import { TUNNEL_MAX_FILES, TUNNEL_FILE_MAX } from '../../shared/proto';

const size = (n: number) => n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${Math.round(n / 1024)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;

// ---------- the example that types itself where the text goes ----------
/** «…» marks a secret: those characters keep changing while the example is on screen. */
const EXAMPLES = [
  'Admin panel: https://yoursite.com/wp-admin\nLogin: admin@yoursite.com\nPassword: «Xk9#mP2$vL7q»',
  'FTP host: ftp.yoursite.com\nUser: deploy\nPassword: «t7Hw!c04Rz»',
  'Stripe API key: sk_live_«51NcQe8Lr0aBzT4w»',
  'Hosting account: billing@yourcompany.com\nPassword: «Jm4&pQ9wE2xA»\nBackup code: «8841 0273»',
].map((s) => {
  const out: { ch: string; secret: boolean }[] = [];
  let secret = false;
  for (const ch of s) { if (ch === '«') secret = true; else if (ch === '»') secret = false; else out.push({ ch, secret }); }
  return out;
});
const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789#$%&!?', DIGITS = '0123456789';
/** A secret character at `i` takes a new value every 14 ticks, each position at its own moment. */
function shifting(ch: string, i: number, tick: number) {
  if (ch === ' ') return ch;
  const pool = /\d/.test(ch) && i % 2 ? DIGITS : LETTERS;
  const step = Math.floor((tick + i * 5) / 14);
  return step === 0 ? ch : pool[(i * 31 + step * 17 + ch.charCodeAt(0)) % pool.length];
}
const TICK_MS = 45, HOLD_TICKS = 70, FADE_TICKS = 10;

function Ghost() {
  const still = useMemo(() => typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches, []);
  const [s, setS] = useState({ ex: 0, n: still ? EXAMPLES[0].length : 0, hold: 0, out: false, tick: 0 });
  useEffect(() => {
    if (still) return;
    const t = setInterval(() => setS((p) => {
      if (p.out) return p.hold >= FADE_TICKS ? { ex: (p.ex + 1) % EXAMPLES.length, n: 0, hold: 0, out: false, tick: 0 } : { ...p, hold: p.hold + 1 };
      if (p.n < EXAMPLES[p.ex].length) return { ...p, n: p.n + 1, tick: p.tick + 1 };
      if (p.hold < HOLD_TICKS) return { ...p, hold: p.hold + 1, tick: p.tick + 1 };
      return { ...p, out: true, hold: 0 };
    }), TICK_MS);
    return () => clearInterval(t);
  }, [still]);
  const chars = EXAMPLES[s.ex].slice(0, s.n);
  // runs of plain text and of secret characters, so the secret ones can be styled
  const runs: { text: string; secret: boolean }[] = [];
  chars.forEach((c, i) => {
    const ch = c.secret ? shifting(c.ch, i, s.tick) : c.ch, last = runs[runs.length - 1];
    if (last && last.secret === c.secret) last.text += ch; else runs.push({ text: ch, secret: c.secret });
  });
  return (
    <div class={`tun-ghost${s.out ? ' out' : ''}`} aria-hidden="true">
      {runs.map((r, i) => r.secret ? <span key={i} class="gs">{r.text}</span> : r.text)}
      {!still && s.n < EXAMPLES[s.ex].length && <i class="caret" />}
    </div>
  );
}

// ---------- the page behind a tunnel link ----------
type Stage = 'check' | 'bad' | 'send' | 'sent' | 'intro' | 'code' | 'open' | 'ended';

/**
 * A tunnel link opens this page for two people. Whoever was given the link sends text and files in: they are
 * encrypted here and nobody at the link can read them back. The address the tunnel belongs to opens the same
 * link with `/open`, gets a code by email, and reads.
 */
export function TunnelPage({ id, secret, read }: { id: string; secret: string; read: boolean }) {
  const [stage, setStage] = useState<Stage>('check');
  const [info, setInfo] = useState<TunnelInfo | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const link = useRef<TunnelLink | null>(null);
  // sending
  const [text, setText] = useState('');
  const [files, setFiles] = useState<File[]>([]);
  const [over, setOver] = useState(false);
  const [progress, setProgress] = useState(0);
  const pick = useRef<HTMLInputElement>(null);
  // reading
  const [code, setCode] = useState('');
  const [echo, setEcho] = useState('');
  const [drops, setDrops] = useState<Drop[]>([]);
  const [shown, setShown] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState('');
  const session = useRef<{ token: string; ms: number } | null>(null);

  useEffect(() => {
    setStage('check'); setErr('');
    (async () => {
      try {
        link.current = await tunnelLink(id, secret);
        setInfo(await tunnelInfo(link.current));
        setStage(read ? 'intro' : 'send');
      } catch { setStage('bad'); }
    })();
  }, [id, secret, read]);

  // What was decrypted for reading does not outlive five quiet minutes.
  useEffect(() => {
    if (stage !== 'open') return;
    let last = Date.now();
    const bump = () => { last = Date.now(); };
    const ev = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove'];
    ev.forEach((e) => window.addEventListener(e, bump, { passive: true }));
    const t = setInterval(() => { if (Date.now() - last > session.current!.ms) location.reload(); }, 1000);
    return () => { ev.forEach((e) => window.removeEventListener(e, bump)); clearInterval(t); };
  }, [stage]);

  const act = async (fn: () => Promise<void>) => {
    setErr(''); setBusy(true);
    try { await fn(); } catch (e) { if (e instanceof ApiError && e.status === 404 && /link is not valid/.test(e.message)) setStage('bad'); else setErr(errMsg(e)); } finally { setBusy(false); }
  };

  const add = (list: FileList | File[] | null | undefined) => {
    if (!list) return;
    const next = [...files];
    for (const f of Array.from(list)) if (!next.some((x) => x.name === f.name && x.size === f.size)) next.push(f);
    setFiles(next); setErr('');
  };
  const problem = dropProblem(text, files);
  const send = () => act(async () => {
    const out: Outgoing[] = files.map((f) => ({ name: f.name, type: f.type, size: f.size, read: async (a, b) => new Uint8Array(await f.slice(a, b).arrayBuffer()) }));
    setProgress(0);
    await sendDrop(link.current!, info!.serverKey, text, out, setProgress);
    setText(''); setFiles([]); setStage('sent');
  });

  const sendCode = () => act(async () => {
    const r = await requestCode(link.current!);
    setEcho(r.echo ?? ''); setCode(''); setStage('code');
  });
  const verify = () => act(async () => {
    const r = await readTunnel(link.current!, code);
    session.current = { token: r.session, ms: r.sessionMs };
    setDrops(r.drops); setStage('open');
  });
  const download = async (d: Drop, i: number) => {
    const f = d.head.files[i], k = `${d.id}:${i}`;
    setLoading(k);
    try {
      const bytes = await readFile(session.current!.token, d, i);
      // The type the sender's browser claimed is not used: the file is only ever saved, never shown.
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
      a.download = f.name.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').slice(0, 180) || 'file';
      document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setStage('ended'); else toast(errMsg(e), true);
    } finally { setLoading(''); }
  };

  const email = info?.email ?? '';
  const base = `#/t/${id}.${secret}`;

  if (stage === 'send' && info) {
    return (
      <div class="center-screen"><div class="tun">
        <div class="col gap12" style={{ alignItems: 'center' }}>
          <Logo />
          <span class="chip neutral"><Icon n="shield" s={13} w={2} />Secure tunnel</span>
        </div>
        <div class="col gap8">
          <h1>Secure sharing with <mark>{email}</mark></h1>
          <p class="muted lead">
            {info.by || 'A Vault member'} from “{info.workspace}” asked you to send {info.label ? <b>{info.label}</b> : 'access details'} here.
            It is encrypted on your device before it leaves, and only {email} can read it.
          </p>
        </div>
        {info.full ? <div class="banner warn"><Icon n="warn" s={16} w={2} /><span class="grow">This tunnel is full. Ask {info.by || 'the person who sent you the link'} for a new one.</span></div> : (
          <>
            <div class="tun-field">
              {!text && <Ghost />}
              <textarea class="input tun-text" aria-label="Passwords, access details or any text" spellcheck={false} autocomplete="off" autocapitalize="off" value={text}
                disabled={busy} onInput={(e) => { setText((e.target as HTMLTextAreaElement).value); setErr(''); }} />
            </div>
            <div class={`tun-drop${over ? ' over' : ''}`}
              onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
              onDrop={(e) => { e.preventDefault(); setOver(false); add(e.dataTransfer?.files); }}>
              {files.map((f, i) => (
                <div class="tun-file" key={`${f.name}:${f.size}`} data-file={f.name}>
                  <Icon n="clip" s={15} /><span class="nm">{f.name}</span><span class="small muted">{size(f.size)}</span>
                  <button class="ib sm" aria-label={`Remove ${f.name}`} disabled={busy} onClick={() => setFiles(files.filter((_, j) => j !== i))}><Icon n="close" s={14} w={2} /></button>
                </div>
              ))}
              <div class="row wrap gap8">
                <button class="btn sm ghost" disabled={busy} onClick={() => pick.current?.click()}><Icon n="clip" s={14} />Attach files</button>
                <span class="small muted grow">or drop them here · up to {TUNNEL_MAX_FILES} files, {size(TUNNEL_FILE_MAX)} each</span>
              </div>
              <input ref={pick} type="file" multiple hidden aria-label="Files to attach" onChange={(e) => { const el = e.target as HTMLInputElement; add(el.files); el.value = ''; }} />
            </div>
            <div class="col gap8">
              <button class="btn primary lg" disabled={busy || !!problem} onClick={send}>
                {busy ? <><span class="spinner" />Encrypting and sending… {Math.round(progress * 100)}%</> : <><Icon n="lock" s={16} w={2} />Encrypt and send</>}
              </button>
              {busy && <div class="tun-bar"><i style={{ width: `${Math.round(progress * 100)}%` }} /></div>}
              {(err || (problem && (text.trim() !== '' || files.length > 0))) && <span class="small" role="alert" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err || problem}</span>}
            </div>
          </>
        )}
        <div class="col gap4 small muted" style={{ alignItems: 'center', textAlign: 'center' }}>
          <span>Open until {when(info.expiresAt)} · <a class="tun-how" href="#/how" target="_blank" rel="noopener">How it works and why it is safe</a></span>
          <span>Are you {email}? <a href={`${base}/open`}>Read what was sent</a></span>
        </div>
      </div><Foot /></div>
    );
  }

  if (stage === 'open' && info) {
    return (
      <div class="center-screen top"><div class="guest">
        <div class="row gap12">
          <Logo />
          <span class="col grow" style={{ lineHeight: 1.35 }}><b style={{ fontWeight: 600, fontSize: '16px', overflowWrap: 'anywhere' }}>Sent to {email}</b>
            <span class="small muted">{info.label ? `${info.label} · ` : ''}{info.workspace} · readable until {when(info.expiresAt)}</span></span>
          <button class="btn ghost sm" onClick={() => location.reload()}><Icon n="lock" s={14} />Lock</button>
        </div>
        {drops.length === 0 && <div class="empty-state"><span>Nothing has been sent yet.</span><a class="small" href={base}>Open the page the sender sees</a></div>}
        {drops.map((d) => (
          <section key={d.id} class="col gap8" data-drop={d.id}>
            <h2 class="sub">Received {when(d.at)}{d.head.files.length ? ` · ${d.head.files.length} ${d.head.files.length === 1 ? 'file' : 'files'}, ${size(d.size)}` : ''}</h2>
            {d.head.text && (
              <div class="col gap8">
                {shown[d.id] ? <div class="tun-out">{d.head.text}</div>
                  : <button class="tun-out blur" aria-label="Reveal the text" title="Click to reveal" onClick={() => setShown({ ...shown, [d.id]: true })}>{d.head.text.replace(/\S/g, '•').slice(0, 400)}</button>}
                <div class="row" style={{ justifyContent: 'flex-end' }}>
                  {shown[d.id] && <button class="btn sm ghost" onClick={() => setShown({ ...shown, [d.id]: false })}><Icon n="eyeoff" s={14} />Hide</button>}
                  <button class="btn sm ghost" onClick={() => copyText(d.head.text, 'Text')}><Icon n="copy" s={14} />Copy text</button>
                </div>
              </div>
            )}
            {d.head.files.length > 0 && (
              <div class="card" style={{ padding: '6px 14px' }}>
                {d.head.files.map((f, i) => (
                  <div class="tun-file" key={i} data-file={f.name}>
                    <Icon n="clip" s={15} /><span class="nm">{f.name}</span><span class="small muted">{size(f.size)}</span>
                    <button class="btn sm ghost" disabled={!!loading} onClick={() => download(d, i)}>{loading === `${d.id}:${i}` ? <span class="spinner" /> : <Icon n="download" s={14} />}Download</button>
                  </div>
                ))}
              </div>
            )}
          </section>
        ))}
        <p class="small muted" style={{ lineHeight: 1.5, margin: 0 }}>Decrypted in this tab only. The page locks after 5 minutes without activity; opening the link again asks for a new code. Save what you need into your vault: everything here is deleted when the tunnel closes.</p>
      </div><Foot /></div>
    );
  }

  return (
    <div class="center-screen"><div class="center-box">
      <Logo />
      {stage === 'check' && <span class="spinner" />}
      {stage === 'bad' && <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>This tunnel is closed</h1><p class="muted">Its time is up or it was closed. Ask the person who sent you the link for a new one.</p></div>}
      {stage === 'ended' && <div class="col gap8" style={{ textAlign: 'center', alignItems: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Session ended</h1><p class="muted">Open the link again to get a new code.</p><button class="btn primary" onClick={() => location.reload()}>Start again</button></div>}
      {stage === 'sent' && info && (
        <div class="col gap16" style={{ textAlign: 'center', alignItems: 'center' }}>
          <span class="tun-done"><Icon n="check" s={26} w={2.4} c="#fff" /></span>
          <div class="col gap8"><h1 class="title" style={{ flex: 'none' }}>Sent securely</h1>
            <p class="muted" style={{ margin: 0, overflowWrap: 'anywhere' }}>Only {email} can read it, until {when(info.expiresAt)}. Nothing is kept on this page; you can close it.</p></div>
          <button class="btn ghost" onClick={() => setStage('send')}>Send something else</button>
        </div>
      )}
      {stage === 'intro' && info && (
        <>
          <div class="col gap8" style={{ textAlign: 'center' }}>
            <h1 class="title" style={{ flex: 'none', overflowWrap: 'anywhere' }}>Read what was sent to {email}</h1>
            <p class="muted" style={{ margin: 0 }}>{info.label ? `${info.label} · ` : ''}“{info.workspace}” · readable until {when(info.expiresAt)}</p>
          </div>
          <div class="col gap8" style={{ width: '100%' }}>
            <button class="btn primary lg" disabled={busy} onClick={sendCode}>{busy ? <span class="spinner" /> : 'Send a code to this address'}</button>
            {err && <span class="small" role="alert" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
            <a class="small muted" style={{ textAlign: 'center' }} href={base}>I want to send something instead</a>
          </div>
        </>
      )}
      {stage === 'code' && (
        <>
          <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Enter the code</h1><p class="muted" style={{ margin: 0, overflowWrap: 'anywhere' }}>Sent to {email}. It works once, for 10 minutes.</p></div>
          <div class="col gap8" style={{ width: '100%' }}>
            <input class="input code-in" inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="••••••" aria-label="Code" autoFocus value={code}
              onInput={(e) => setCode((e.target as HTMLInputElement).value.replace(/\D/g, '').slice(0, 6))} onKeyDown={(e) => e.key === 'Enter' && code.length === 6 && !busy && verify()} />
            <button class="btn primary lg" disabled={busy || code.length !== 6} onClick={verify}>{busy ? <span class="spinner" /> : 'Open'}</button>
            {err && <span class="small" role="alert" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
            {echo && <span class="small muted" style={{ textAlign: 'center' }} data-echo={echo}>Local server without email: the code is {echo}</span>}
            <button class="small muted" style={{ textDecoration: 'underline' }} disabled={busy} onClick={sendCode}>Send a new code</button>
          </div>
        </>
      )}
    </div><Foot /></div>
  );
}

/** The explanation the tunnel page links to: what happens to what is sent, and where the protection stops. */
export function HowItWorks() {
  return (
    <div class="center-screen top">
      <article class="doc">
        <h1 class="title" style={{ flex: 'none' }}>How a secure tunnel works</h1>
        <p class="muted">A tunnel is a one-way channel for passwords, access details and files. Anyone with the link can send into it. Only one email address can read what was sent.</p>

        <h2>What happens when you press “Encrypt and send”</h2>
        <p>Your browser creates a new random AES-256 key for this delivery and encrypts the text, the file names and the files with it, on your device. Only the encrypted result is uploaded. The key itself is locked twice before it leaves: once with the secret that is part of your link, and once for the server's key. Opening it needs both.</p>

        <h2>Who can read it</h2>
        <p>The address shown at the top of the tunnel page, and nobody else at that link. To read, that person opens the tunnel link and asks for a 6-digit code, which is sent to that address and works once, for 10 minutes, with five attempts. Only then does the server remove its lock from the key; the lock of the link secret is removed in the reader's browser, where everything is decrypted. A code is needed on every visit.</p>

        <h2>What the server stores</h2>
        <p>Ciphertext. The secret from the link is in the part of the address after “#”, which browsers do not send to servers; the server keeps only a fingerprint of it, enough to recognise the link and useless for decrypting. A copy of the database is not enough to read anything, and neither is the link on its own: you can send through a link, but you cannot read back what was sent, even your own message.</p>

        <h2>How long it is kept</h2>
        <p>The person who opened the tunnel chose how long it lasts: one hour, one day, seven days or thirty days. The page shows the exact time. When it is up, or when they close the tunnel earlier, everything that was sent is deleted from the server and the link stops working.</p>

        <h2>Where the protection stops</h2>
        <p>Reading depends on the mailbox of that address: whoever controls it, and has the tunnel link, can read. The link was created in the browser of the person who invited you and passed through the server once, when the tunnel was opened, to be put into the emails that deliver it; it is not stored there in a readable form. The page you are using is delivered by this site, so you are trusting the site to serve the published code. Your own device and browser are outside this protection: do not use a shared or infected computer.</p>

        <h2>Good practice</h2>
        <p>Check the address at the top of the page before typing: it should be the one you expect. If the passwords you send are important, change them once the work is finished. Do not send the same details again by email or chat “just in case”.</p>

        <p class="small muted">Vault is open source; the cryptography is described in docs/SECURITY.md of the repository linked below.</p>
      </article>
      <Foot />
    </div>
  );
}
