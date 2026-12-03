import { useEffect, useState } from 'preact/hooks';
import { Icon, errMsg } from './ui';
import { call, hello, pinServerKey, MitmError } from './api';
import {
  parseKeyFile, openIdentity, generateKeyPair, issueCert, buildKeyFile, newScopeKey, wrapFor, seal, randomId,
  downloadKeyFile, PASSPHRASE_UI, type KeyFile, type Identity,
} from './crypto';
import { DEFAULT_TEMPLATES, templateNode } from './vault';
import { rememberedHandle, pickKeyFile, readHandle, forgetHandle } from './keystore';

function Logo() {
  return <div class="logo"><Icon n="lock" s={22} w={2} c="#fff" /></div>;
}

export function MitmAlert({ e }: { e: MitmError }) {
  return (
    <div role="alert" class="alert">
      <b class="row gap8"><Icon n="warn" s={16} w={2} />Connection may be intercepted</b>
      <span>The server could not prove it holds the signing key stored in your key file. Nothing was decrypted. Switch to another network and contact the workspace owner before continuing.</span>
      <span class="mono small">expected {e.expected}<br />received {e.received}</span>
    </div>
  );
}

export function Unlock({ onUnlocked, mitm }: { onUnlocked: (id: Identity) => void; mitm: MitmError | null }) {
  const [file, setFile] = useState<{ kf: KeyFile; name: string } | null>(null);
  const [handle, setHandle] = useState<any>(null);
  const [handleName, setHandleName] = useState('');
  const [pass, setPass] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [alert, setAlert] = useState<MitmError | null>(mitm);
  const [needPass, setNeedPass] = useState(false);

  useEffect(() => { rememberedHandle().then((h) => { if (h) { setHandle(h); setHandleName(h.name); } }); }, []);

  const load = (text: string, name: string) => {
    try { const kf = parseKeyFile(text); setFile({ kf, name }); setErr(''); setNeedPass(!!kf.encPrivate && !kf.privateJwk); return kf; }
    catch (e) { setErr(errMsg(e)); return null; }
  };
  const choose = async () => {
    const r = await pickKeyFile();
    if (r) { load(r.text, r.name); if (r.handle) { setHandle(r.handle); setHandleName(r.name); } }
  };
  const unlock = async () => {
    setBusy(true); setErr(''); setAlert(null);
    try {
      let f = file;
      if (!f && handle) { const r = await readHandle(handle); const kf = load(r.text, r.name); if (!kf) return; f = { kf, name: r.name }; if (kf.encPrivate && !kf.privateJwk && !pass) { setNeedPass(true); return; } }
      if (!f) { await choose(); return; }
      if (f.kf.origin !== location.origin) throw new Error(`This key belongs to ${f.kf.origin}.`);
      await pinServerKey(f.kf.serverKey);
      await hello(); // proves the server holds the pinned key — throws MitmError otherwise
      const id = await openIdentity(f.kf, pass || undefined);
      onUnlocked(id);
    } catch (e) {
      if (e instanceof MitmError) setAlert(e);
      else if (errMsg(e) === 'PASSPHRASE_REQUIRED') setNeedPass(true);
      else setErr(errMsg(e));
    } finally { setBusy(false); }
  };

  const title = file ? file.name : handleName || 'Choose key file';
  const sub = file ? `key ${file.kf.keyId.slice(0, 4)}·${file.kf.keyId.slice(4, 8)} · ${file.kf.name}` : handleName ? 'remembered on this device' : 'your .vaultkey file';
  return (
    <div class="center-screen">
      <div class="center-box">
        <Logo />
        <div class="col gap8" style={{ alignItems: 'center', textAlign: 'center' }}>
          <h1 class="title" style={{ flex: 'none', minWidth: 0 }}>Welcome back</h1>
          <p class="muted" style={{ margin: 0 }}>Unlock Vault with your device key</p>
        </div>
        {alert && <MitmAlert e={alert} />}
        <div class="col gap8" style={{ width: '100%' }}>
          <button class={`keypick${file || handle ? ' loaded' : ''}`} onClick={choose}>
            <span class="ki"><Icon n="key" s={18} /></span>
            <span class="col grow gap4"><span style={{ fontWeight: 500, overflowWrap: 'anywhere' }}>{title}</span><span class="small muted">{sub}</span></span>
          </button>
          {(needPass || PASSPHRASE_UI) && (
            <input class="input" style={{ height: '50px', padding: '0 20px' }} type="password" placeholder="Key passphrase" aria-label="Key passphrase"
              value={pass} onInput={(e) => setPass((e.target as HTMLInputElement).value)} onKeyDown={(e) => e.key === 'Enter' && unlock()} />
          )}
          <button class="btn primary lg" disabled={busy} onClick={unlock}>{busy ? <span class="spinner" /> : 'Unlock'}</button>
          {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
        </div>
        <div class="row small muted"><span class={`dot ${alert ? 'broken' : 'live'}`} />{alert ? 'Signature mismatch — unlock blocked' : 'Responses are verified against the server key in your file'}</div>
        {handle && <button class="small muted" onClick={async () => { await forgetHandle(); setHandle(null); setHandleName(''); setFile(null); }}>Forget remembered key on this device</button>}
      </div>
    </div>
  );
}

export function Invite({ token }: { token: string }) {
  const [state, setState] = useState<'check' | 'ok' | 'bad' | 'done'>('check');
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => {
    call('GET', `/api/invite/check?t=${encodeURIComponent(token)}`, undefined, { auth: false })
      .then((r) => { setEmail(r.email || ''); setState(r.valid ? 'ok' : 'bad'); }).catch(() => setState('bad'));
  }, [token]);
  const submit = async () => {
    setErr('');
    try { await call('POST', '/api/invite/redeem', { token, name }, { auth: false }); setState('done'); history.replaceState(null, '', '/'); }
    catch (e) { setErr(errMsg(e)); }
  };
  return (
    <div class="center-screen"><div class="center-box">
      <Logo />
      {state === 'check' && <span class="spinner" />}
      {state === 'bad' && <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Invite expired</h1><p class="muted">This link was already used or is older than 24 hours. Ask the workspace owner for a new one.</p></div>}
      {state === 'ok' && (
        <>
          <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Join Vault</h1><p class="muted" style={{ margin: 0 }}>Invited as {email}</p></div>
          <div class="col gap8" style={{ width: '100%' }}>
            <input class="input" style={{ height: '50px', padding: '0 20px' }} placeholder="Your full name" aria-label="Your full name" value={name} onInput={(e) => setName((e.target as HTMLInputElement).value)} />
            <button class="btn primary lg" disabled={!name.trim()} onClick={submit}>Register</button>
            {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
          </div>
        </>
      )}
      {state === 'done' && <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>You're registered</h1><p class="muted">The workspace owner will now generate your personal key file and hand it to you directly — not by email. Open this site and choose that file to unlock.</p></div>}
    </div></div>
  );
}

export function Setup({ onDone }: { onDone: (id: Identity) => void }) {
  const [srv, setSrv] = useState<{ fp: string; key: any } | null>(null);
  const [f, setF] = useState({ token: '', name: '', email: '', label: 'Main laptop' });
  const [confirmFp, setConfirmFp] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [files, setFiles] = useState<{ owner: KeyFile; recovery: KeyFile } | null>(null);
  const [saved, setSaved] = useState({ owner: false, recovery: false });
  useEffect(() => { hello().then((r) => setSrv({ fp: r.serverFp, key: r.serverKey })).catch((e) => setErr(errMsg(e))); }, []);
  const set = (k: keyof typeof f) => (e: Event) => setF({ ...f, [k]: (e.target as HTMLInputElement).value });

  const create = async () => {
    setBusy(true); setErr('');
    try {
      await pinServerKey(srv!.key);
      const userId = randomId(16);
      const owner = await generateKeyPair();
      const recovery = await generateKeyPair();
      const ownerFile = await buildKeyFile({ userId, name: f.name, role: 'owner', isRecovery: false, label: f.label, pair: owner, serverKey: srv!.key, trustRoot: { keyId: owner.keyId, publicJwk: owner.publicJwk } });
      const ownerId = await openIdentity(ownerFile);
      const dir = await newScopeKey(randomId(16));
      const nodes = [];
      for (const t of DEFAULT_TEMPLATES) {
        const id = randomId(16);
        nodes.push({ id, kind: 'template', ct: await seal(dir, `node:${id}`, templateNode(t.name, t.fields, userId)) });
      }
      const body = {
        token: f.token.trim(), name: f.name.trim(), email: f.email.trim(), label: f.label, userId,
        owner: { publicJwk: owner.publicJwk, cert: await issueCert(ownerId, userId, owner.keyId, 'owner', false) },
        recovery: { publicJwk: recovery.publicJwk, cert: await issueCert(ownerId, userId, recovery.keyId, 'owner', true) },
        dir: { id: dir.id, grants: { [owner.keyId]: await wrapFor(dir, owner), [recovery.keyId]: await wrapFor(dir, recovery) }, nodes },
      };
      await call('POST', '/api/setup', body, { auth: false });
      const recFile = await buildKeyFile({ userId, name: f.name, role: 'owner', isRecovery: true, label: 'Recovery key', pair: recovery, serverKey: srv!.key, trustRoot: { keyId: owner.keyId, publicJwk: owner.publicJwk } });
      setFiles({ owner: ownerFile, recovery: recFile });
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };

  if (files) return (
    <div class="center-screen"><div class="center-box">
      <Logo />
      <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Save your keys</h1>
        <p class="muted" style={{ margin: 0 }}>Vault cannot restore these. Keep the recovery key offline, away from this laptop.</p></div>
      <div class="col gap8" style={{ width: '100%' }}>
        <button class={`keypick${saved.owner ? ' loaded' : ''}`} onClick={() => { downloadKeyFile(files.owner, 'owner.vaultkey'); setSaved({ ...saved, owner: true }); }}>
          <span class="ki"><Icon n={saved.owner ? 'check' : 'download'} s={18} /></span><span class="col grow"><b style={{ fontWeight: 500 }}>owner.vaultkey</b><span class="small muted">this device · key {files.owner.keyId.slice(0, 8)}</span></span>
        </button>
        <button class={`keypick${saved.recovery ? ' loaded' : ''}`} onClick={() => { downloadKeyFile(files.recovery, 'recovery.vaultkey'); setSaved({ ...saved, recovery: true }); }}>
          <span class="ki"><Icon n={saved.recovery ? 'check' : 'download'} s={18} /></span><span class="col grow"><b style={{ fontWeight: 500 }}>recovery.vaultkey</b><span class="small muted">offline backup · key {files.recovery.keyId.slice(0, 8)}</span></span>
        </button>
        <button class="btn primary lg" disabled={!saved.owner || !saved.recovery} onClick={async () => onDone(await openIdentity(files.owner))}>Open Vault</button>
      </div>
    </div></div>
  );

  return (
    <div class="center-screen"><div class="center-box">
      <Logo />
      <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Create workspace</h1><p class="muted" style={{ margin: 0 }}>One-time setup of the owner account</p></div>
      {srv && (
        <div class="banner soft" style={{ width: '100%' }}>
          <span class="col gap4 grow"><span class="small muted">Server signing key fingerprint</span><span class="mono small" style={{ fontWeight: 500 }}>{srv.fp}</span>
            <label class="row small" style={{ marginTop: '6px' }}><input type="checkbox" checked={confirmFp} onChange={(e) => setConfirmFp((e.target as HTMLInputElement).checked)} />It matches the fingerprint I received separately</label></span>
        </div>
      )}
      <div class="col gap8" style={{ width: '100%' }}>
        <input class="input" type="password" placeholder="Setup token" aria-label="Setup token" value={f.token} onInput={set('token')} />
        <input class="input" placeholder="Your name" aria-label="Your name" value={f.name} onInput={set('name')} />
        <input class="input" placeholder="Email" aria-label="Email" value={f.email} onInput={set('email')} />
        <input class="input" placeholder="This device (e.g. Main laptop)" aria-label="Device label" value={f.label} onInput={set('label')} />
        <button class="btn primary lg" disabled={busy || !srv || !confirmFp || !f.token || !f.name || !f.email} onClick={create}>{busy ? <span class="spinner" /> : 'Create owner keys'}</button>
        {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
      </div>
    </div></div>
  );
}
