import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { ApiError } from './api';
import { Icon, Modal, toast, when, errMsg } from './ui';
import type { Vault, Tunnel, Field } from './vault';
import { tunnelLink, requestCode, readTunnel, type TunnelLink, type Drop } from './tunnel';
import { DropView } from './TunnelDrops';
import { parsePairs, autoMap, bestTemplate, type Pair } from './mapping';

const LAST_FOLDER = 'vault.importFolder'; // where the last delivery was saved, offered first next time
const SAVED = 'vault.tunnelSaved';        // ids of deliveries already saved as entries, with the entry each became
// Only links into this app's own folders are taken back from storage; anything else there is ignored.
const savedMap = (): Record<string, string> => {
  try {
    const raw = JSON.parse(localStorage.getItem(SAVED) ?? '{}');
    return Object.fromEntries(Object.entries(raw && typeof raw === 'object' ? raw : {}).filter(([, h]) => typeof h === 'string' && /^#\/f\/[\w-]+\/e\/[\w-]+$/.test(h))) as Record<string, string>;
  } catch { return {}; }
};

/** Saves one delivery as an entry: where, as what, and which line of the client's text goes into which field. */
function ImportModal({ v, t, d, onClose, onSaved }: { v: Vault; t: Tunnel; d: Drop; onClose: () => void; onSaved: (entryHref: string) => void }) {
  const pairs = useMemo(() => parsePairs(d.head.text), [d]);
  const folders = useMemo(() => [...v.folders.values()].filter((f) => v.canOpen(f.id))
    .map((f) => ({ id: f.id, path: v.path(f.id).map((x) => x.name).join(' / ') })).sort((a, b) => a.path.localeCompare(b.path)), [v]);
  const templates = useMemo(() => {
    const all = [...v.templates.values()].sort((a, b) => a.name.localeCompare(b.name));
    const first = all.find((x) => x.name.toLowerCase() === 'web login'); // the usual case wins a tie
    return first ? [first, ...all.filter((x) => x !== first)] : all;
  }, [v]);
  const [folderId, setFolderId] = useState(() => { let last = ''; try { last = localStorage.getItem(LAST_FOLDER) ?? ''; } catch { /* private mode */ } return folders.some((f) => f.id === last) ? last : folders[0]?.id ?? ''; });
  const [tid, setTid] = useState(() => bestTemplate(templates, pairs)?.id ?? templates[0]?.id ?? '');
  const tpl = v.template(tid);
  const fields: Field[] = tpl?.tv.fields ?? [];
  const [title, setTitle] = useState(t.label || 'Access from client');
  const [values, setValues] = useState<Record<string, string>>(() => autoMap(fields, pairs).values);
  const [busy, setBusy] = useState(false);
  const left = useMemo(() => autoMap(fields, pairs).unused, [tid]);
  const pickTemplate = (id: string) => { setTid(id); setValues(autoMap(v.template(id)?.tv.fields ?? [], pairs).values); };
  const set = (id: string, x: string) => setValues((s) => ({ ...s, [id]: x }));
  const label = (p: Pair) => (p.key ? `${p.key}: ${p.value}` : p.value).slice(0, 60);

  const save = async () => {
    setBusy(true);
    try {
      const clean = Object.fromEntries(Object.entries(values).filter(([k, x]) => x !== '' && fields.some((f) => f.id === k)));
      const id = await v.saveEntry({
        id: '', folderId, title: title.trim(), templateId: tid, templateVersion: tpl!.tv.v, values: clean,
        status: { state: 'ok', by: v.me.userId, at: Date.now() }, order: v.folderEntries(folderId).length,
      }, []);
      try { localStorage.setItem(LAST_FOLDER, folderId); } catch { /* private mode */ }
      onSaved(`#/f/${folderId}/e/${id}`);
    } catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };

  if (!folders.length || !tpl) {
    return <Modal title="Save to vault" onClose={onClose}><span class="muted">{!folders.length ? 'You have no folder to save into. Ask an admin for access to one, or create a folder first.' : 'This workspace has no templates.'}</span></Modal>;
  }
  return (
    <Modal title="Save to vault" onClose={onClose} width={600}>
      <div class="imp-top">
        <label class="lbl">Folder
          <select class="input" aria-label="Folder" value={folderId} onChange={(e) => setFolderId((e.target as HTMLSelectElement).value)}>
            {folders.map((f) => <option key={f.id} value={f.id}>{f.path}</option>)}
          </select>
        </label>
        <label class="lbl">Template
          <select class="input" aria-label="Template" value={tid} onChange={(e) => pickTemplate((e.target as HTMLSelectElement).value)}>
            {templates.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
          </select>
        </label>
      </div>
      <label class="lbl">Title
        <input class="input" aria-label="Title" value={title} onInput={(e) => setTitle((e.target as HTMLInputElement).value)} />
      </label>
      <div class="col gap8">
        <span class="small muted" style={{ lineHeight: 1.5 }}>The client's text was placed into the fields by its labels. Check each one; “From the text” puts another line there.</span>
        {fields.map((f) => (
          <div class="imp-row" key={f.id} data-field={f.label}>
            <span class="small muted">{f.label}{f.required ? '' : ' (optional)'}</span>
            {f.type === 'multiline'
              ? <textarea class="input" aria-label={f.label} spellcheck={false} value={values[f.id] ?? ''} onInput={(e) => set(f.id, (e.target as HTMLTextAreaElement).value)} />
              : <input class="input sq mono" aria-label={f.label} spellcheck={false} autocomplete="off" value={values[f.id] ?? ''} onInput={(e) => set(f.id, (e.target as HTMLInputElement).value)} />}
            {pairs.length > 0 && f.type !== 'multiline' && (
              <select class="input sq imp-pick" aria-label={`${f.label} from the text`} value="" onChange={(e) => { const el = e.target as HTMLSelectElement; if (el.value !== '') set(f.id, el.value === 'clear' ? '' : pairs[Number(el.value)].value); el.value = ''; }}>
                <option value="">From the text…</option>
                {pairs.map((p, i) => <option key={i} value={String(i)}>{label(p)}</option>)}
                <option value="clear">Leave empty</option>
              </select>
            )}
          </div>
        ))}
      </div>
      {left.length > 0 && <div class="banner warn"><span class="grow">This template has no notes field, so {left.length} {left.length === 1 ? 'line is' : 'lines are'} not placed anywhere: {left.map((p) => p.key || p.value.slice(0, 20)).join(', ')}. Put them into a field by hand or choose another template.</span></div>}
      {d.head.files.length > 0 && <span class="small muted" style={{ lineHeight: 1.5 }}>Files are not part of an entry: download {d.head.files.length === 1 ? 'it' : 'them'} before the tunnel closes on {when(t.expiresAt)}.</span>}
      <div class="row" style={{ justifyContent: 'flex-end' }}>
        <span class="small muted grow">Everyone with access to the folder will see the entry.</span>
        <button class="btn ghost" onClick={onClose}>Cancel</button>
        <button class="btn primary" disabled={busy || !title.trim()} onClick={save}>{busy ? <span class="spinner" /> : 'Save entry'}</button>
      </div>
    </Modal>
  );
}

/**
 * Reading a tunnel inside Vault, for a member who is also behind the tunnel's address. The code is asked for like
 * anywhere else; what arrives is decrypted in this tab and each delivery can be saved as an entry.
 */
export function TunnelReader({ v, t, refresh, onBack }: { v: Vault; t: Tunnel; refresh: () => Promise<void>; onBack: () => void }) {
  const [stage, setStage] = useState<'intro' | 'code' | 'open' | 'ended'>('intro');
  const [code, setCode] = useState('');
  const [echo, setEcho] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [drops, setDrops] = useState<Drop[]>([]);
  const [session, setSession] = useState('');
  const [saving, setSaving] = useState<Drop | null>(null);
  const [saved, setSaved] = useState(savedMap);
  const link = useRef<TunnelLink | null>(null);
  useEffect(() => { tunnelLink(t.id, t.secret!).then((l) => { link.current = l; }); }, [t.id]);

  const act = async (fn: () => Promise<void>) => {
    setErr(''); setBusy(true);
    try { await fn(); } catch (e) { if (e instanceof ApiError && e.status === 404) setStage('ended'); else setErr(errMsg(e)); } finally { setBusy(false); }
  };
  const sendCode = () => act(async () => { const r = await requestCode(link.current!); setEcho(r.echo ?? ''); setCode(''); setStage('code'); });
  const verify = () => act(async () => { const r = await readTunnel(link.current!, code); setSession(r.session); setDrops(r.drops); setStage('open'); });
  const onSaved = async (d: Drop, href: string) => {
    const next = { ...saved, [d.id]: href };
    setSaved(next); setSaving(null);
    try { localStorage.setItem(SAVED, JSON.stringify(next)); } catch { /* private mode */ }
    await refresh();
    toast('Saved to the vault');
  };

  return (
    <main class="main">
      <div class="col gap8">
        <button class="small muted row gap4 linklike" style={{ alignSelf: 'flex-start' }} onClick={onBack}><Icon n="back" s={14} w={2} />Secure tunnels</button>
        <h1 class="title" style={{ flex: 'none' }}>{t.label || 'Tunnel'}</h1>
        <span class="muted">Sent to {t.email} · readable until {when(t.expiresAt)}</span>
      </div>
      {stage === 'intro' && (
        <div class="col gap12" style={{ alignItems: 'flex-start' }}>
          <span class="muted" style={{ lineHeight: 1.6 }}>Reading asks for a 6-digit code sent to {t.email}, the same as on the tunnel's own page. You need access to that mailbox.</span>
          <button class="btn primary" disabled={busy} onClick={sendCode}>{busy ? <span class="spinner" /> : 'Send a code to this address'}</button>
          {err && <span class="small" role="alert" style={{ color: 'var(--bad-ink)' }}>{err}</span>}
        </div>
      )}
      {stage === 'code' && (
        <div class="col gap12" style={{ maxWidth: '320px' }}>
          <span class="muted">Enter the code sent to {t.email}. It works once, for 10 minutes.</span>
          <input class="input code-in" inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="••••••" aria-label="Code" autoFocus value={code}
            onInput={(e) => setCode((e.target as HTMLInputElement).value.replace(/\D/g, '').slice(0, 6))} onKeyDown={(e) => e.key === 'Enter' && code.length === 6 && !busy && verify()} />
          <button class="btn primary" disabled={busy || code.length !== 6} onClick={verify}>{busy ? <span class="spinner" /> : 'Open'}</button>
          {err && <span class="small" role="alert" style={{ color: 'var(--bad-ink)' }}>{err}</span>}
          {echo && <span class="small muted" data-echo={echo}>Local server without email: the code is {echo}</span>}
          <button class="small muted" style={{ textDecoration: 'underline', alignSelf: 'flex-start' }} disabled={busy} onClick={sendCode}>Send a new code</button>
        </div>
      )}
      {stage === 'ended' && <div class="banner soft"><span class="grow">The session has ended or the tunnel is closed.</span><button class="btn sm ghost" onClick={() => setStage('intro')}>Start again</button></div>}
      {stage === 'open' && (
        <>
          {drops.length === 0 && <div class="empty-state"><span>Nothing has been sent yet.</span></div>}
          {drops.map((d) => (
            <DropView key={d.id} d={d} session={session} onEnded={() => setStage('ended')}>
              {saved[d.id] && <a class="btn sm ghost" href={saved[d.id]}><Icon n="check" s={14} w={2.2} />Saved · open entry</a>}
              {d.head.text && <button class="btn sm primary" onClick={() => setSaving(d)}><Icon n="download" s={14} />{saved[d.id] ? 'Save again' : 'Save to vault'}</button>}
            </DropView>
          ))}
          <span class="small muted" style={{ lineHeight: 1.5 }}>Everything here is deleted when the tunnel closes. An entry saved to the vault stays, encrypted with its folder's key like any other.</span>
        </>
      )}
      {saving && <ImportModal v={v} t={t} d={saving} onClose={() => setSaving(null)} onSaved={(href) => onSaved(saving, href)} />}
    </main>
  );
}
