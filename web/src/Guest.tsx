import { useEffect, useRef, useState } from 'preact/hooks';
import { call, ApiError } from './api';
import { importScopeKey, open, totp, type ScopeKey } from './crypto';
import { shareAuthToken, openWithSecret, isSecretType } from '../../shared/proto';
import { Icon, copyText, toast, when, errMsg } from './ui';
import { Logo, Foot } from './screens';
import { Totp } from './VaultView';
import type { SharedHead } from './vault';

type Item = { id: string; head: SharedHead };
type Stage = 'check' | 'bad' | 'intro' | 'code' | 'open' | 'ended';

/**
 * What a person outside the workspace sees after opening a link from a share by email. They have no key file:
 * the link carries a secret that never leaves this page, the server lets go of its half of the key after a code
 * sent to their address, and the entries are decrypted here. Each secret value is fetched when asked for.
 */
export function Guest({ id, secret }: { id: string; secret: string }) {
  const [stage, setStage] = useState<Stage>('check');
  const [info, setInfo] = useState({ workspace: '', by: '', email: '', expiresAt: 0, entries: 0 });
  const [code, setCode] = useState('');
  const [echo, setEcho] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [items, setItems] = useState<Item[]>([]);
  const [shown, setShown] = useState<Record<string, string>>({});
  const auth = useRef('');
  const session = useRef<{ token: string; key: ScopeKey; ms: number } | null>(null);

  useEffect(() => {
    (async () => {
      try {
        auth.current = await shareAuthToken(secret);
        setInfo(await call('POST', '/api/share/info', { id, auth: auth.current }, { auth: false }));
        setStage('intro');
      } catch { setStage('bad'); }
    })();
  }, [id, secret]);

  // Nothing decrypted outlives five quiet minutes: the reload drops it, as it does for members.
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
    try { await fn(); } catch (e) { if (e instanceof ApiError && e.status === 404) setStage('bad'); else setErr(errMsg(e)); } finally { setBusy(false); }
  };
  const sendCode = () => act(async () => {
    const r = await call('POST', '/api/share/code', { id, auth: auth.current }, { auth: false });
    setEcho(r.echo ?? ''); setCode(''); setStage('code');
  });
  const verify = () => act(async () => {
    const r = await call('POST', '/api/share/verify', { id, auth: auth.current, code }, { auth: false });
    const key = await importScopeKey(id, 1, await openWithSecret(secret, id, r.inner));
    const list: Item[] = [];
    for (const i of r.items) list.push({ id: i.node_id, head: await open<SharedHead>(key, `item:${i.node_id}`, i.head) });
    list.sort((a, b) => a.head.folder.localeCompare(b.head.folder) || a.head.title.localeCompare(b.head.title));
    session.current = { token: r.session, key, ms: r.sessionMs };
    setItems(list); setStage('open');
  });
  /** Asks the server for one secret value; this request is the view that the sharer sees counted. */
  const reveal = async (node: string, field: string): Promise<string | null> => {
    const k = `${node}:${field}`;
    if (shown[k] !== undefined) return shown[k];
    try {
      const r = await call('POST', '/api/share/reveal', { session: session.current!.token, node, field }, { auth: false });
      const value = (await open<{ value: string }>(session.current!.key, `secret:${node}:${field}`, r.ct)).value;
      setShown((s) => ({ ...s, [k]: value }));
      return value;
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setStage('ended'); else toast(errMsg(e), true);
      return null;
    }
  };

  if (stage === 'open') {
    const folders = [...new Set(items.map((i) => i.head.folder))];
    return (
      <div class="center-screen top">
        <div class="guest">
          <div class="row gap12">
            <Logo />
            <span class="col grow" style={{ lineHeight: 1.35 }}><b style={{ fontWeight: 600, fontSize: '16px' }}>Shared with you by {info.by || 'a Vault member'}</b>
              <span class="small muted">{info.workspace} · read only · access until {when(info.expiresAt)}</span></span>
            <button class="btn ghost sm" onClick={() => location.reload()}><Icon n="lock" s={14} />Lock</button>
          </div>
          {items.length === 0 && <div class="empty-state"><span>Nothing is shared here at the moment.</span></div>}
          {folders.map((fo) => (
            <section key={fo} class="col gap12">
              {folders.length > 1 && <h2 class="sub">{fo}</h2>}
              {items.filter((i) => i.head.folder === fo).map((i) => (
                <div key={i.id} class="col gap8" data-entry={i.head.title}>
                  <div class="row gap8"><b style={{ fontWeight: 600, fontSize: '15px', overflowWrap: 'anywhere' }}>{i.head.title}</b>{i.head.type && <span class="chip neutral">{i.head.type}</span>}</div>
                  <div class="card">
                    {i.head.fields.map((f) => {
                      const k = `${i.id}:${f.id}`, hidden = isSecretType(f.type), val = hidden ? shown[k] : f.value ?? '';
                      return (
                        <div class="frow" key={f.id}>
                          <span class="lab">{f.label}</span>
                          {hidden && val === undefined ? <button class="val blur" aria-label={`Reveal ${f.label}`} title="Click to reveal" onClick={() => reveal(i.id, f.id)}>{'•'.repeat(12)}</button>
                            : f.type === 'totp' ? <span class="val"><Totp seed={val!} /></span>
                            : f.type === 'url' && /^https?:\/\//i.test(val!) ? <a class="val" href={val} target="_blank" rel="noopener noreferrer">{val}</a>
                            : <span class={`val${f.type === 'multiline' ? ' plain' : ''}`}>{val}</span>}
                          <span class="act">
                            <button class="ib sm" aria-label={`Copy ${f.label}`} onClick={async () => {
                              const x = hidden ? await reveal(i.id, f.id) : val!;
                              if (x != null) copyText(f.type === 'totp' ? await totp(x) : x, f.label);
                            }}><Icon n="copy" s={15} /></button>
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </section>
          ))}
          <p class="small muted" style={{ lineHeight: 1.5, margin: 0 }}>Each secret you open or copy is counted and shown to the person who shared it. This page locks after 5 minutes without activity; opening the link again asks for a new code.</p>
        </div>
        <Foot />
      </div>
    );
  }

  return (
    <div class="center-screen"><div class="center-box">
      <Logo />
      {stage === 'check' && <span class="spinner" />}
      {stage === 'bad' && <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>This link no longer works</h1><p class="muted">The access has ended or was withdrawn. Ask the person who shared it for a new link.</p></div>}
      {stage === 'ended' && <div class="col gap8" style={{ textAlign: 'center', alignItems: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Session ended</h1><p class="muted">Open the link again to get a new code.</p><button class="btn primary" onClick={() => location.reload()}>Start again</button></div>}
      {stage === 'intro' && (
        <>
          <div class="col gap8" style={{ textAlign: 'center' }}>
            <h1 class="title" style={{ flex: 'none', overflowWrap: 'anywhere' }}>{info.by || 'A Vault member'} shared {info.entries === 1 ? 'a password' : `${info.entries} passwords`} with you</h1>
            <p class="muted" style={{ margin: 0 }}>From “{info.workspace}” · access until {when(info.expiresAt)}</p>
          </div>
          <div class="col gap8" style={{ width: '100%' }}>
            <button class="btn primary lg" disabled={busy} onClick={sendCode}>{busy ? <span class="spinner" /> : `Send a code to ${info.email}`}</button>
            {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
          </div>
        </>
      )}
      {stage === 'code' && (
        <>
          <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Enter the code</h1><p class="muted" style={{ margin: 0 }}>Sent to {info.email}. It works once, for 10 minutes.</p></div>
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
