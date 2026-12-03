import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './styles.css';
import { render } from 'preact';
import { useCallback, useEffect, useState } from 'preact/hooks';
import { hello, onMitm, setIdentity, MitmError } from './api';
import type { Identity } from './crypto';
import { Vault } from './vault';
import { Unlock, Invite, CreateWorkspace, Disclaimer, MitmAlert } from './screens';
import { Sidebar, VaultMain, type Route, go } from './VaultView';
import { Members } from './Members';
import { Templates } from './Templates';
import { Icon, ToastHost, toast, errMsg } from './ui';
import { getPrefs, setSide as saveSide, wsPrefs, setWsPrefs, requestSwitch, markLocked } from './prefs';

const IDLE_MS = 5 * 60 * 1000;
let leaving = false; // set just before the reload that locks the tab, so nothing is saved on the way out

type Page = Route | { page: 'invite'; token: string } | { page: 'new' } | { page: 'disclaimer' };

function parse(hash: string): Page {
  const p = hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  if (p[0] === 'invite' && p[1]) return { page: 'invite', token: p[1] };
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
    if (!leaving && vault && (route.page === 'vault' || route.page === 'members' || route.page === 'templates')) setWsPrefs(vault.workspace.id, { last: location.hash });
  }, [vault, route]);

  // The reload is what drops every decrypted value; nothing is re-rendered in the page that is going away.
  const leave = () => { leaving = true; setIdentity(null); location.hash = ''; location.reload(); };
  const lock = useCallback(() => { markLocked(); leave(); }, []);
  // Switching is a deliberate move to another workspace: the unlock screen may open its key file straight away.
  const switchTo = useCallback((keyId: string) => { requestSwitch(keyId); leave(); }, []);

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

  const opened = async (id: Identity) => {
    setIdentity(id);
    const v = new Vault(id);
    try { await v.load(); }
    catch (e) { setIdentity(null); if (!(e instanceof MitmError)) toast(errMsg(e), true); return; }
    // Folders left behind by a blocked key are re-keyed now, before anything is shown or edited.
    try { const n = await v.rotatePending(); if (n) toast(`${n} folder ${n === 1 ? 'key' : 'keys'} rotated after a blocked key`); }
    catch (e) { if (e instanceof MitmError) { setIdentity(null); return; } toast(errMsg(e), true); }
    setVault(v); setBoot('ready'); setMitm(null);
    const here = parse(location.hash);
    const last = wsPrefs(v.workspace.id).last;
    if (here.page === 'new' || (here.page === 'vault' && !here.folder)) go(last && here.page !== 'new' ? last : '#/');
  };

  if (route.page === 'disclaimer') return <Disclaimer />;
  if (route.page === 'invite') return <><Invite token={route.token} /><ToastHost /></>;
  if (boot === 'loading') return <div class="center-screen"><span class="spinner" /></div>;
  if (boot === 'error') return <div class="center-screen"><div class="center-box"><b>Vault is unreachable</b><span class="muted">Check your connection and reload.</span></div></div>;
  if (!vault && route.page === 'new') return <><CreateWorkspace onDone={opened} /><ToastHost /></>;
  if (!vault) return <><Unlock onUnlocked={opened} mitm={mitm} /><ToastHost /></>;

  const mm = Math.floor(Math.max(idleLeft, 0) / 60000), ss = Math.floor((Math.max(idleLeft, 0) % 60000) / 1000);
  const inner: Route = route.page === 'vault' || route.page === 'members' || route.page === 'templates' ? route : { page: 'vault' };
  return (
    <div class={`shell${side ? ' with-side' : ''}`}>
      {side && <Sidebar v={vault} route={inner} refresh={refresh} onHide={() => setSide(false)} onLock={lock} onSwitch={switchTo} />}
      <header class="topbar">
        {!side && <button class="ib" aria-label="Show folders" onClick={() => setSide(true)}><Icon n="panel" s={18} /></button>}
        <span class="grow" />
        <span class="pill" title="Every server response is signed; the signature is checked against the key pinned in your key file"><span class="dot live" />Verified</span>
        <button class="pill" title="Locks after 5 minutes of inactivity — click to lock now" onClick={lock}><Icon n="clock" s={13} w={2} /><span class="mono">{mm}:{String(ss).padStart(2, '0')}</span></button>
      </header>
      {mitm && <div class="main"><MitmAlert e={mitm} /></div>}
      {inner.page === 'members' && vault.isAdmin ? <Members v={vault} refresh={refresh} />
        : inner.page === 'templates' && vault.isAdmin ? <Templates v={vault} refresh={refresh} />
        : <VaultMain v={vault} route={inner.page === 'vault' ? inner : { page: 'vault' }} refresh={refresh} />}
      <ToastHost />
    </div>
  );
}

render(<App />, document.getElementById('app')!);
