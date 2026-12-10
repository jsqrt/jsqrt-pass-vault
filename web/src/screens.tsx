import { useEffect, useState } from 'preact/hooks';
import { Icon, errMsg } from './ui';
import { call, hello, pinServerKey, MitmError } from './api';
import {
  parseKeyFile, openIdentity, generateKeyPair, issueCert, buildKeyFile, newScopeKey, wrapFor, seal, randomId,
  downloadKeyFile, PASSPHRASE_UI, type KeyFile, type Identity,
} from './crypto';
import { DEFAULT_TEMPLATES, templateNode } from './vault';
import { handleFor, claimHandle, forgetHandle, pickKeyFile, readHandle, canReadSilently, saveKeyFileAs, canSaveAs, HandleError, NeedsClick } from './keystore';
import { knownKeys, rememberKey, forgetKey, keyTag, lookalike, getPrefs, pendingSwitch, clearSwitch, wasLocked, setNoRegrant, type KnownKey } from './prefs';

export function Logo() {
  return <div class="logo"><Icon n="lock" s={22} w={2} c="#fff" /></div>;
}

/** Which commit this page was built from, with a link to the source when the build knows its repository. */
export function BuildInfo() {
  const { commit, repo } = __BUILD__;
  const short = commit === 'dev' ? 'local build' : `build ${commit.slice(0, 7)}`;
  return repo && commit !== 'dev'
    ? <a href={`${repo}/commit/${commit}`} target="_blank" rel="noopener noreferrer" title="The commit this page was built from. /version.json lists the file hashes to compare with your own build.">{short}</a>
    : <span>{short}</span>;
}

export function Foot() {
  return (
    <nav class="foot-links small muted" aria-label="About">
      <a href="#/disclaimer">Disclaimer</a>
      {__BUILD__.repo && <a href={__BUILD__.repo} target="_blank" rel="noopener noreferrer">Source code</a>}
      <BuildInfo />
    </nav>
  );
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

const roleName = (r: string) => r[0].toUpperCase() + r.slice(1);

/** Opens a key file: checks it belongs to this site and that the server proves it holds the pinned key. */
export async function unlockKeyFile(kf: KeyFile, fileName: string, pass?: string): Promise<Identity> {
  await pinServerKey(kf.serverKey);
  try { await hello(); } // throws MitmError when the server cannot sign with the pinned key
  catch (e) {
    // A key file made at another address is accepted when this server signs with the key pinned in it: that is the
    // same instance under a new address (pass.jsqrt.com → vault.jsqrt.com). Otherwise it belongs to another site.
    if (e instanceof MitmError && kf.origin !== location.origin) throw new Error(`This key belongs to ${kf.origin}.`);
    throw e;
  }
  const id = await openIdentity(kf, pass);
  rememberKey(kf, fileName);
  return id;
}

export function Unlock({ onUnlocked, mitm }: { onUnlocked: (id: Identity) => void; mitm: MitmError | null }) {
  const [known, setKnown] = useState<KnownKey[]>(knownKeys);
  const [sel, setSel] = useState<string | null>(() => {
    const want = pendingSwitch() ?? getPrefs().lastKeyId ?? null;
    const all = knownKeys();
    return all.some((k) => k.keyId === want) ? want : all[0]?.keyId ?? null;
  });
  const [file, setFile] = useState<{ kf: KeyFile; name: string } | null>(null);
  const [pass, setPass] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [alert, setAlert] = useState<MitmError | null>(mitm);
  const [needPass, setNeedPass] = useState(false);
  // The handle of the selected workspace is loaded ahead of the click: the browser only shows its
  // "allow reading this file" prompt when it is requested directly from a user action.
  const [handles, setHandles] = useState<Record<string, any>>({});
  useEffect(() => { if (sel && !(sel in handles)) handleFor(sel).then((h) => setHandles((m) => ({ ...m, [sel]: h }))); }, [sel]);

  const load = (text: string, name: string) => {
    try { const kf = parseKeyFile(text); setFile({ kf, name }); setErr(''); setNeedPass(!!kf.encPrivate && !kf.privateJwk); return kf; }
    catch (e) { setErr(errMsg(e)); return null; }
  };
  const choose = async (startIn?: any) => {
    const r = await pickKeyFile(startIn);
    if (!r) return null;
    const kf = load(r.text, r.name);
    if (kf && r.handle) { await claimHandle(kf.keyId, r.handle); setKnown(knownKeys()); }
    if (kf) setSel(null);
    return kf ? { kf, name: r.name } : null;
  };
  const pick = (keyId: string) => { clearSwitch(); setSel(keyId); setFile(null); setErr(''); setNeedPass(false); };
  const forget = async (keyId: string) => {
    await forgetHandle(keyId); forgetKey(keyId);
    const rest = knownKeys(); setKnown(rest);
    if (sel === keyId) setSel(rest[0]?.keyId ?? null);
  };

  const unlock = async () => {
    setBusy(true); setErr(''); setAlert(null);
    try {
      let f = file;
      if (!f && sel) {
        const handle = sel in handles ? handles[sel] : await handleFor(sel);
        const ask = !getPrefs().noRegrant;
        let read: { text: string; name: string } | null = null;
        let asked = false;
        if (handle) {
          try { read = await readHandle(handle, ask); }
          catch (e) {
            if (!(e instanceof HandleError)) throw e;
            asked = ask && e.reason !== 'missing';
            if (e.reason === 'missing') { await forgetHandle(sel); setHandles((m) => ({ ...m, [sel]: null })); }
          }
        }
        if (read) {
          const kf = load(read.text, read.name);
          if (!kf) return;
          // The file may hold a newer key than the one remembered for it (saved over): drop the stale entries.
          if ((await claimHandle(kf.keyId, handle)).length) setKnown(knownKeys());
          f = { kf, name: read.name };
        } else {
          // Not readable (refused, dismissed, moved, or never remembered): ask for the file in this same click,
          // starting in the folder where it was. Some browsers (Opera GX) never show a prompt for a remembered file.
          try { f = await choose(handle || undefined); }
          catch (e) {
            if (!(e instanceof NeedsClick)) throw e;
            if (asked) setNoRegrant(); // asking used up the click and showed nothing: skip asking from now on
            setErr('Press Unlock once more to choose your key file.');
            return;
          }
          if (!f) return;
        }
      }
      if (!f) { f = await choose(); if (!f) return; }
      if (f.kf.encPrivate && !f.kf.privateJwk && !pass) { setNeedPass(true); return; }
      onUnlocked(await unlockKeyFile(f.kf, f.name, pass || undefined));
    } catch (e) {
      if (e instanceof MitmError) setAlert(e);
      else if (errMsg(e) === 'PASSPHRASE_REQUIRED') setNeedPass(true);
      else setErr(errMsg(e));
    } finally { setBusy(false); }
  };

  // Open the remembered workspace without a click when the browser still allows reading its key file
  // (Chromium, "allow on every visit"). Never right after a lock, and never after a failed attempt.
  const [auto, setAuto] = useState(() => !!sel && !wasLocked() && !mitm);
  useEffect(() => {
    if (!auto) return;
    let off = false;
    (async () => {
      const handle = sel ? await handleFor(sel) : null;
      if (off) return;
      if (sel) setHandles((m) => ({ ...m, [sel]: handle }));
      if (handle && (await canReadSilently(handle)) && !off) await unlock();
      if (!off) setAuto(false);
    })();
    return () => { off = true; };
  }, []);

  const current = file ? null : known.find((k) => k.keyId === sel);
  if (auto) return <div class="center-screen"><span class="spinner" /></div>;
  return (
    <div class="center-screen">
      <div class="center-box">
        <Logo />
        <div class="col gap8" style={{ alignItems: 'center', textAlign: 'center' }}>
          <h1 class="title" style={{ flex: 'none', minWidth: 0 }}>{known.length ? 'Welcome back' : 'Vault'}</h1>
          <p class="muted" style={{ margin: 0 }}>{known.length ? 'Unlock a workspace with your device key' : 'End-to-end encrypted passwords for a team'}</p>
        </div>
        {alert && <MitmAlert e={alert} />}
        <div class="col gap8" style={{ width: '100%' }}>
          {known.map((k) => (
            <button key={k.keyId} class={`keypick${!file && sel === k.keyId ? ' loaded' : ''}`} aria-pressed={!file && sel === k.keyId} onClick={() => pick(k.keyId)}>
              <span class="ki"><Icon n="key" s={18} /></span>
              <span class="col grow gap4"><span style={{ fontWeight: 500, overflowWrap: 'anywhere' }}>{k.workspaceName}</span>
                <span class="small muted">{roleName(k.role)} · {k.userName} · {k.fileName}{lookalike(known, k) ? ` · key ${keyTag(k.keyId)}` : ''}</span></span>
            </button>
          ))}
          <button class={`keypick${file ? ' loaded' : ''}`} onClick={choose}>
            <span class="ki"><Icon n={file ? 'key' : 'plus'} s={18} /></span>
            <span class="col grow gap4"><span style={{ fontWeight: 500, overflowWrap: 'anywhere' }}>{file ? file.kf.workspace.name : known.length ? 'Use another key file' : 'Choose key file'}</span>
              <span class="small muted">{file ? `${roleName(file.kf.role)} · ${file.kf.name} · ${file.name}` : 'your .vaultkey file'}</span></span>
          </button>
          {(needPass || PASSPHRASE_UI) && (
            <input class="input" style={{ height: '50px', padding: '0 20px' }} type="password" placeholder="Key passphrase" aria-label="Key passphrase"
              value={pass} onInput={(e) => setPass((e.target as HTMLInputElement).value)} onKeyDown={(e) => e.key === 'Enter' && unlock()} />
          )}
          <button class="btn primary lg" disabled={busy} onClick={unlock}>{busy ? <span class="spinner" /> : current ? `Unlock ${current.workspaceName}` : 'Unlock'}</button>
          {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
        </div>
        <div class="row small muted"><span class={`dot ${alert ? 'broken' : 'live'}`} />{alert ? 'Signature mismatch — unlock blocked' : 'Responses are verified against the server key in your file'}</div>
        <a class="btn ghost" href="#/new"><Icon n="plus" s={15} />Create a workspace</a>
        {current && <button class="small muted linklike" onClick={() => forget(current.keyId)}>Forget {current.workspaceName} on this device</button>}
      </div>
      <Foot />
    </div>
  );
}

export function Invite({ token }: { token: string }) {
  const [state, setState] = useState<'check' | 'ok' | 'bad' | 'done'>('check');
  const [info, setInfo] = useState({ email: '', workspace: '' });
  const [name, setName] = useState('');
  const [device, setDevice] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => {
    call('GET', `/api/invite/check?t=${encodeURIComponent(token)}`, undefined, { auth: false })
      .then((r) => { setInfo({ email: r.email || '', workspace: r.workspace || '' }); setState(r.valid ? 'ok' : 'bad'); }).catch(() => setState('bad'));
  }, [token]);
  const submit = async () => {
    setErr('');
    try { await call('POST', '/api/invite/redeem', { token, name, device }, { auth: false }); setState('done'); history.replaceState(null, '', '/'); }
    catch (e) { setErr(errMsg(e)); }
  };
  return (
    <div class="center-screen"><div class="center-box">
      <Logo />
      {state === 'check' && <span class="spinner" />}
      {state === 'bad' && <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Invite expired</h1><p class="muted">This link was already used or is older than 24 hours. Ask the workspace owner for a new one.</p></div>}
      {state === 'ok' && (
        <>
          <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none', overflowWrap: 'anywhere' }}>Join {info.workspace}</h1><p class="muted" style={{ margin: 0 }}>Invited as {info.email}</p></div>
          <div class="col gap8" style={{ width: '100%' }}>
            <input class="input" style={{ height: '50px', padding: '0 20px' }} placeholder="Your full name" aria-label="Your full name" value={name} onInput={(e) => setName((e.target as HTMLInputElement).value)} />
            <input class="input" style={{ height: '50px', padding: '0 20px' }} placeholder="This device (e.g. Work laptop)" aria-label="Device name" maxLength={60} value={device} onInput={(e) => setDevice((e.target as HTMLInputElement).value)} />
            <button class="btn primary lg" disabled={!name.trim() || !device.trim()} onClick={submit}>Register</button>
            {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
          </div>
        </>
      )}
      {state === 'done' && <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>You're registered</h1><p class="muted">The workspace owner will now generate your personal key file and hand it to you directly — not by email. Open this site and choose that file to unlock.</p></div>}
    </div><Foot /></div>
  );
}

const fileSlug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 30) || 'vault';

/** Anyone can create a workspace: the keys are generated here and the creator becomes its owner. */
export function CreateWorkspace({ onDone }: { onDone: (id: Identity) => void }) {
  const [srv, setSrv] = useState<{ fp: string; key: any } | null>(null);
  const [f, setF] = useState({ workspace: '', name: '', email: '', label: 'Main laptop' });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [files, setFiles] = useState<{ owner: KeyFile; recovery: KeyFile } | null>(null);
  const [saved, setSaved] = useState({ owner: false, recovery: false });
  const [ownerFileName, setOwnerFileName] = useState('');
  /** Saves through the browser's save dialog when there is one, so the app knows where the file is; otherwise a plain download. */
  const saveKey = async (which: 'owner' | 'recovery', kf: KeyFile, name: string) => {
    try {
      const r = canSaveAs() ? await saveKeyFileAs(JSON.stringify(kf, null, 2), name) : null;
      if (canSaveAs() && !r) return; // dialog dismissed: nothing was saved
      if (r && which === 'owner') { await claimHandle(kf.keyId, r.handle); setOwnerFileName(r.name); } // the recovery key is meant to leave this device
      if (!r) downloadKeyFile(kf, name);
      setSaved((s) => ({ ...s, [which]: true }));
    } catch (e) { setErr(errMsg(e)); }
  };
  useEffect(() => { hello().then((r) => setSrv({ fp: r.serverFp, key: r.serverKey })).catch((e) => setErr(errMsg(e))); }, []);
  const set = (k: keyof typeof f) => (e: Event) => setF({ ...f, [k]: (e.target as HTMLInputElement).value });

  const create = async () => {
    setBusy(true); setErr('');
    try {
      await pinServerKey(srv!.key);
      const userId = randomId(16);
      const workspace = { id: randomId(16), name: f.workspace.trim() };
      const owner = await generateKeyPair();
      const recovery = await generateKeyPair();
      const common = { workspace, userId, name: f.name.trim(), role: 'owner' as const, serverKey: srv!.key, trustRoot: { keyId: owner.keyId, publicJwk: owner.publicJwk } };
      const ownerFile = await buildKeyFile({ ...common, isRecovery: false, label: f.label, pair: owner });
      const ownerId = await openIdentity(ownerFile);
      const dir = await newScopeKey(randomId(16));
      const nodes = [];
      for (const t of DEFAULT_TEMPLATES) {
        const id = randomId(16);
        nodes.push({ id, kind: 'template', ct: await seal(dir, `node:${id}`, templateNode(t.name, t.fields, userId)) });
      }
      const body = {
        workspaceId: workspace.id, workspaceName: workspace.name, name: f.name.trim(), email: f.email.trim(), label: f.label, userId,
        owner: { publicJwk: owner.publicJwk, cert: await issueCert(ownerId, userId, owner.keyId, 'owner', false) },
        recovery: { publicJwk: recovery.publicJwk, cert: await issueCert(ownerId, userId, recovery.keyId, 'owner', true) },
        dir: { id: dir.id, grants: { [owner.keyId]: await wrapFor(dir, owner), [recovery.keyId]: await wrapFor(dir, recovery) }, nodes },
      };
      await call('POST', '/api/workspaces', body, { auth: false });
      const recFile = await buildKeyFile({ ...common, isRecovery: true, label: 'Recovery key', pair: recovery });
      setFiles({ owner: ownerFile, recovery: recFile });
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };

  if (files) {
    const slug = fileSlug(files.owner.workspace.name);
    const ownerName = `${slug}-owner.vaultkey`, recName = `${slug}-recovery.vaultkey`;
    return (
      <div class="center-screen"><div class="center-box">
        <Logo />
        <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Save your keys</h1>
          <p class="muted" style={{ margin: 0 }}>Nobody can restore these, not even the people running this site. Keep the recovery key offline, away from this device.</p></div>
        <div class="col gap8" style={{ width: '100%' }}>
          <button class={`keypick${saved.owner ? ' loaded' : ''}`} onClick={() => saveKey('owner', files.owner, ownerName)}>
            <span class="ki"><Icon n={saved.owner ? 'check' : 'download'} s={18} /></span><span class="col grow"><b style={{ fontWeight: 500, overflowWrap: 'anywhere' }}>{ownerName}</b><span class="small muted">this device · key {files.owner.keyId.slice(0, 8)}</span></span>
          </button>
          <button class={`keypick${saved.recovery ? ' loaded' : ''}`} onClick={() => saveKey('recovery', files.recovery, recName)}>
            <span class="ki"><Icon n={saved.recovery ? 'check' : 'download'} s={18} /></span><span class="col grow"><b style={{ fontWeight: 500, overflowWrap: 'anywhere' }}>{recName}</b><span class="small muted">offline backup · key {files.recovery.keyId.slice(0, 8)}</span></span>
          </button>
          <button class="btn primary lg" disabled={!saved.owner || !saved.recovery}
            onClick={async () => { rememberKey(files.owner, ownerFileName || ownerName); onDone(await openIdentity(files.owner)); }}>Open {files.owner.workspace.name}</button>
          {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
        </div>
      </div></div>
    );
  }

  const ready = srv && f.workspace.trim() && f.name.trim() && f.email.trim();
  return (
    <div class="center-screen"><div class="center-box">
      <Logo />
      <div class="col gap8" style={{ textAlign: 'center' }}><h1 class="title" style={{ flex: 'none' }}>Create a workspace</h1><p class="muted" style={{ margin: 0 }}>Your keys are generated in this browser. You become the owner.</p></div>
      <div class="col gap8" style={{ width: '100%' }}>
        <input class="input" placeholder="Workspace name (e.g. Acme team)" aria-label="Workspace name" maxLength={60} value={f.workspace} onInput={set('workspace')} />
        <input class="input" placeholder="Your name" aria-label="Your name" maxLength={80} value={f.name} onInput={set('name')} />
        <input class="input" type="email" placeholder="Email" aria-label="Email" value={f.email} onInput={set('email')} />
        <input class="input" placeholder="This device (e.g. Main laptop)" aria-label="Device label" maxLength={60} value={f.label} onInput={set('label')} />
        <button class="btn primary lg" disabled={busy || !ready} onClick={create}>{busy ? <span class="spinner" /> : 'Create workspace and keys'}</button>
        {err && <span class="small" style={{ color: 'var(--bad-ink)', textAlign: 'center' }}>{err}</span>}
      </div>
      {srv && (
        <div class="banner soft" style={{ width: '100%' }}>
          <span class="col gap4 grow"><span class="small muted">Server signing key fingerprint</span><span class="mono small" style={{ fontWeight: 500 }}>{srv.fp}</span>
            <span class="small muted" style={{ lineHeight: 1.5 }}>It is saved into your key files, and every later answer from the server must be signed with it. Compare it with the fingerprint published in the project's README before you rely on this workspace.</span></span>
        </div>
      )}
      <p class="small muted" style={{ margin: 0, textAlign: 'center' }}>By creating a workspace you accept the <a href="#/disclaimer">disclaimer</a>.</p>
      <a class="small muted" href="#/">I already have a key file</a>
    </div><Foot /></div>
  );
}

export function Disclaimer() {
  return (
    <div class="center-screen top">
      <article class="doc">
        <a class="small muted row gap4" href="#/"><Icon n="back" s={14} w={2} />Back</a>
        <h1 class="title" style={{ flex: 'none' }}>Disclaimer</h1>
        <p class="muted">Read this before you put anything important into Vault.</p>

        <h2>No warranty</h2>
        <p>Vault is free, open-source software released under the MIT License. It is provided “as is”, without warranty of any kind, express or implied, including fitness for a particular purpose. This hosted instance is offered on the same terms and may be changed, limited or shut down at any time without notice.</p>

        <h2>No liability</h2>
        <p>To the extent the law allows, the authors, contributors and the operator of this site are not liable for any loss or damage that comes from using it: lost or leaked passwords, lost access to accounts, downtime, or anything that follows from them. You use Vault at your own risk and decide yourself whether it is good enough for what you store in it.</p>

        <h2>Your keys cannot be restored</h2>
        <p>Everything is encrypted in your browser with keys held in your key files. The server never receives them. If you lose every key file of a workspace, including the recovery key, its contents are gone: nobody, the operator included, can decrypt them or reset your access. Keep the recovery key offline and keep your own backups of anything you cannot afford to lose.</p>

        <h2>What the encryption does not cover</h2>
        <p>The server cannot read folder names, entries or history, but it does see workspace names, member names and emails, IP addresses, when keys were used and how much encrypted data each workspace holds. The application code is delivered by this site each time you open it, so you are trusting that the code served to you matches the published source; the project documents how to check that. A key file is not protected by a password unless you were told otherwise: anyone who copies it can open what it opens until the key is blocked.</p>

        <h2>Not audited</h2>
        <p>The cryptography and the code have not been reviewed by an independent security firm. Do not rely on Vault as the only copy of critical credentials or where a breach would cause harm you cannot absorb.</p>

        <h2>Your responsibilities</h2>
        <p>You are responsible for what you store, for who you invite, for keeping key files safe, and for following the laws that apply to you. Do not store material you have no right to hold. Workspaces that abuse the service may be removed.</p>

        <h2>Data and third parties</h2>
        <p>The hosted instance runs on Cloudflare; encrypted data and the metadata listed above are stored there. Invitation emails are sent through an email delivery provider, which receives the recipient's address, the inviter's name and the workspace name. There are no cookies, analytics or advertising.</p>

        <p class="small muted">If you do not accept these terms, do not use the hosted instance; the source is available to run on your own infrastructure.</p>
      </article>
      <Foot />
    </div>
  );
}
