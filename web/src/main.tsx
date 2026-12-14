import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './styles.css';
import { render } from 'preact';
import { useCallback, useEffect, useState } from 'preact/hooks';
import { hello, onMitm, setIdentity, MitmError } from './api';
import { parseKeyFile, type Identity } from './crypto';
import { Vault } from './vault';
import { Unlock, Invite, CreateWorkspace, Disclaimer, MitmAlert, unlockKeyFile } from './screens';
import { Sidebar, VaultMain, type Route, go } from './VaultView';
import { Members } from './Members';
import { Templates } from './Templates';
import { Guest } from './Guest';
import { TunnelPage, HowItWorks } from './TunnelPage';
import { Tunnels } from './Tunnels';
import { Icon, ToastHost, toast, errMsg } from './ui';
import { getPrefs, setSide as saveSide, wsPrefs, setWsPrefs, requestSwitch, markLocked, rememberKey, setNoRegrant } from './prefs';
import { cachedHandle, handleFor, readHandle, pickKeyFile, claimHandle, forgetHandle, NeedsClick, HandleError } from './keystore';

const IDLE_MS = 5 * 60 * 1000;
let leaving = false; // set just before the reload that locks the tab, so nothing is saved on the way out

type Page = Route | { page: 'invite'; token: string } | { page: 'share'; id: string; secret: string }
  | { page: 'tunnel'; id: string; secret: string; read: boolean } | { page: 'how' } | { page: 'new' } | { page: 'disclaimer' };

function parse(hash: string): Page {
  const p = hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  if (p[0] === 'invite' && p[1]) return { page: 'invite', token: p[1] };
  // A share by email: #/s/<id>.<secret>. The secret stays in the fragment, which browsers never send to a server.
  if (p[0] === 's' && p[1]?.includes('.')) return { page: 'share', id: p[1].slice(0, p[1].indexOf('.')), secret: p[1].slice(p[1].indexOf('.') + 1) };
  // A secure tunnel: #/t/<id>.<secret> to send into it, …/open to read (with a code sent to the tunnel's address).
  if (p[0] === 't' && p[1]?.includes('.')) return { page: 'tunnel', id: p[1].slice(0, p[1].indexOf('.')), secret: p[1].slice(p[1].indexOf('.') + 1), read: p[2] === 'open' };
  if (p[0] === 'how') return { page: 'how' };
  if (p[0] === 'tunnels') return { page: 'tunnels' };
  if (p[0] === 'new') return { page: 'new' };
  if (p[0] === 'disclaimer') return { page: 'disclaimer' };
  if (p[0] === 'members') return { page: 'members' };
  if (p[0] === 'templates') return { page: 'templates' };
  if (p[0] === 'f' && p[1]) {
    if (p[2] === 'new') return { page: 'vault', folder: p[1], mode: 'new' };
    if (p[2] === 'e' && p[3]) return { page: 'vault', folder: p[1], entry: p[3], mode: p[4] === 'edit' ? 'edit' : undefined };
    return { page: 'vault', folder: p[1] };
  }
  return { page: 'vault' };
}

function App() {
  const [route, setRoute] = useState(() => parse(location.hash));
  const [boot, setBoot] = useState<'loading' | 'ready' | 'error'>('loading');
  const [vault, setVault] = useState<Vault | null>(null);
  const [, setTick] = useState(0);
  const [side, setSideState] = useState(() => getPrefs().side ?? window.innerWidth > 860);
  const [mitm, setMitm] = useState<MitmError | null>(null);
  const [idleLeft, setIdleLeft] = useState(IDLE_MS);
  const setSide = (s: boolean) => { setSideState(s); saveSide(s); };

  useEffect(() => { const f = () => setRoute(parse(location.hash)); window.addEventListener('hashchange', f); return () => window.removeEventListener('hashchange', f); }, []);
  useEffect(() => { hello().then(() => setBoot('ready')).catch(() => setBoot('error')); }, []);
  useEffect(() => onMitm((e) => { setMitm(e); setVault(null); setIdentity(null); }), []);

  // Remember where the user was in this workspace, so unlocking after the idle lock returns there.
  useEffect(() => {
    if (!leaving && vault && (route.page === 'vault' || route.page === 'members' || route.page === 'templates' || route.page === 'tunnels')) setWsPrefs(vault.workspace.id, { last: location.hash });
  }, [vault, route]);

  // The reload is what drops every decrypted value; nothing is re-rendered in the page that is going away.
  const leave = () => { leaving = true; setIdentity(null); location.hash = ''; location.reload(); };
  const lock = useCallback(() => { markLocked(); leave(); }, []);
  /**
   * Choosing another workspace is the user action browsers require before they let a page read a file, so the
   * key file is requested right here, inside the click. With access granted, the reload that drops this
   * workspace's data opens the other one by itself.
   */
  const switchTo = async (keyId: string) => {
    const handle = cachedHandle(keyId) ?? await handleFor(keyId);
    const ask = !getPrefs().noRegrant;
    let r: { text: string; name: string; handle?: any } | null = null;
    let asked = false;
    if (handle) {
      try { r = { ...(await readHandle(handle, ask)), handle }; }
      catch (e) {
        if (!(e instanceof HandleError)) { toast(errMsg(e), true); return; }
        asked = ask && e.reason !== 'missing';
        if (e.reason === 'missing') await forgetHandle(keyId);
      }
    }
    if (!r) {
      // Not readable as remembered (or nothing remembered): ask for the file now, starting in its folder.
      try { r = await pickKeyFile(handle ?? undefined); }
      catch (e) {
        if (!(e instanceof NeedsClick)) { toast(errMsg(e), true); return; }
        if (asked) setNoRegrant(); // asking used up the click without showing anything (Opera GX)
        requestSwitch(keyId); leave(); // the unlock screen opens with that workspace selected: one click from there
        return;
      }
      if (!r) return;
    }
    await openPicked(r);
  };

  /** "Open another key file": picks the file inside the click and opens its workspace without another step. */
  const openKeyFile = async () => {
    const r = await pickKeyFile();
    if (r) await openPicked(r);
  };

  /**
   * Opens the workspace of a key file that is already in hand, in place: a reload would make the browser ask for
   * the file again. The current workspace's decrypted data goes away with the old Vault object it lived in.
   */
  const openPicked = async (r: { text: string; name: string; handle?: any }) => {
    let kf;
    try { kf = parseKeyFile(r.text); } catch (e) { toast(errMsg(e), true); return; }
    if (r.handle) await claimHandle(kf.keyId, r.handle);
    try {
      const id = await unlockKeyFile(kf, r.name);
      location.hash = '';
      if (!(await opened(id))) leave();
    } catch (e) {
      if (e instanceof MitmError) return;
      if (errMsg(e) === 'PASSPHRASE_REQUIRED') { rememberKey(kf, r.name); requestSwitch(kf.keyId); leave(); return; }
      toast(errMsg(e), true);
    }
  };

  // 5-minute inactivity lock: decrypted data lives only in this tab's memory and is dropped by a reload.
  useEffect(() => {
    if (!vault) return;
    let last = Date.now();
    const bump = () => { last = Date.now(); };
    const ev = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove'];
    ev.forEach((e) => window.addEventListener(e, bump, { passive: true }));
    const t = setInterval(() => { const l = IDLE_MS - (Date.now() - last); setIdleLeft(l); if (l <= 0) lock(); }, 1000);
    return () => { ev.forEach((e) => window.removeEventListener(e, bump)); clearInterval(t); };
  }, [vault]);

  const refresh = useCallback(async () => {
    if (!vault) return;
    try { await vault.load(); setTick((x) => x + 1); } catch (e) { toast(errMsg(e), true); }
  }, [vault]);

  const opened = async (id: Identity): Promise<boolean> => {
    setIdentity(id);
    const v = new Vault(id);
    try { await v.load(); }
    catch (e) { setIdentity(null); if (!(e instanceof MitmError)) toast(errMsg(e), true); return false; }
    // Folders left behind by a blocked key are re-keyed now, before anything is shown or edited.
    try { const n = await v.rotatePending(); if (n) toast(`${n} folder ${n === 1 ? 'key' : 'keys'} rotated after a blocked key`); }
    catch (e) { if (e instanceof MitmError) { setIdentity(null); return false; } toast(errMsg(e), true); }
    // Folders from before per-folder names: their names are re-sealed so members without access stop seeing them.
    try { await v.sealFolderNames(); }
    catch (e) { if (e instanceof MitmError) { setIdentity(null); return false; } toast(errMsg(e), true); }
    setVault(v); setBoot('ready'); setMitm(null);
    const here = parse(location.hash);
    const last = wsPrefs(v.workspace.id).last;
    if (here.page === 'new' || (here.page === 'vault' && !here.folder)) go(last && here.page !== 'new' ? last : '#/');
    return true;
  };

  if (route.page === 'disclaimer') return <Disclaimer />;
  if (route.page === 'invite') return <><Invite token={route.token} /><ToastHost /></>;
  if (route.page === 'share') return <><Guest id={route.id} secret={route.secret} /><ToastHost /></>;
  if (route.page === 'tunnel') return <><TunnelPage id={route.id} secret={route.secret} read={route.read} /><ToastHost /></>;
  if (route.page === 'how') return <HowItWorks />;
  if (boot === 'loading') return <div class="center-screen"><span class="spinner" /></div>;
  if (boot === 'error') return <div class="center-screen"><div class="center-box"><b>Vault is unreachable</b><span class="muted">Check your connection and reload.</span></div></div>;
  if (!vault && route.page === 'new') return <><CreateWorkspace onDone={opened} /><ToastHost /></>;
  if (!vault) return <><Unlock onUnlocked={opened} mitm={mitm} /><ToastHost /></>;

  const mm = Math.floor(Math.max(idleLeft, 0) / 60000), ss = Math.floor((Math.max(idleLeft, 0) % 60000) / 1000);
  const inner: Route = route.page === 'vault' || route.page === 'members' || route.page === 'templates' || route.page === 'tunnels' ? route : { page: 'vault' };
  return (
    <div class={`shell${side ? ' with-side' : ''}`}>
      {side && <Sidebar v={vault} route={inner} refresh={refresh} onHide={() => setSide(false)} onLock={lock} onSwitch={switchTo} onOpenFile={() => openKeyFile().catch((e) => toast(errMsg(e), true))} />}
      <header class="topbar">
        {!side && <button class="ib" aria-label="Show folders" onClick={() => setSide(true)}><Icon n="panel" s={18} /></button>}
        <span class="grow" />
        <span class="pill" title="Every server response is signed; the signature is checked against the key pinned in your key file"><span class="dot live" />Verified</span>
        <button class="pill" title="Locks after 5 minutes of inactivity — click to lock now" onClick={lock}><Icon n="clock" s={13} w={2} /><span class="mono">{mm}:{String(ss).padStart(2, '0')}</span></button>
      </header>
      {mitm && <div class="main"><MitmAlert e={mitm} /></div>}
      {inner.page === 'members' && vault.isAdmin ? <Members v={vault} refresh={refresh} />
        : inner.page === 'templates' && vault.isAdmin ? <Templates v={vault} refresh={refresh} />
        : inner.page === 'tunnels' ? <Tunnels v={vault} refresh={refresh} />
        : <VaultMain v={vault} route={inner.page === 'vault' ? inner : { page: 'vault' }} refresh={refresh} />}
      <ToastHost />
    </div>
  );
}

render(<App />, document.getElementById('app')!);
