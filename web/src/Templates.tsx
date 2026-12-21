import { useState } from 'preact/hooks';
import { Icon, Grip, toast, errMsg } from './ui';
import { FIELD_TYPES, type Vault, type Field, type Template } from './vault';
import { randomId } from './crypto';
import { go } from './VaultView';

export function Templates({ v, refresh }: { v: Vault; refresh: () => Promise<void> }) {
  const list = [...v.templates.values()].sort((a, b) => a.name.localeCompare(b.name));
  const [sel, setSel] = useState<string | 'new'>(list[0]?.id ?? 'new');
  const t: Template | null = sel === 'new' ? null : v.templates.get(sel) ?? null;
  const last = t?.versions[t.versions.length - 1];
  // The draft belongs to one template at one version. It is replaced in the same render in which another template is
  // chosen, so the fields of the previous one are never shown, or edited, under the new name.
  const draftKey = `${sel}:${t?.ver ?? 0}`;
  const [draft, setDraft] = useState<{ key: string; name: string; fields: Field[] }>({ key: '', name: '', fields: [] });
  let cur = draft;
  if (draft.key !== draftKey) {
    cur = { key: draftKey, name: t?.name ?? '', fields: last ? last.fields.map((f) => ({ ...f })) : [{ id: randomId(8), label: 'Password', type: 'secret', required: true }] };
    setDraft(cur);
  }
  const name = cur.name, fields = cur.fields;
  const setName = (n: string) => setDraft({ ...cur, name: n });
  const setFields = (f: Field[]) => setDraft({ ...cur, fields: f });
  const [drag, setDrag] = useState<number | null>(null);
  const [over, setOver] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  const used = t ? [...v.entries.values()].filter((e) => e.templateId === t.id).length : 0;
  const use = t ? v.fieldUse(t.id) : {};
  const dirty = !t || name !== t.name || JSON.stringify(fields) !== JSON.stringify(last!.fields);
  const entriesN = (n: number) => `${n} ${n === 1 ? 'entry' : 'entries'}`;
  // What the unsaved edit does to entries that already hold values, said before it is saved.
  const removed = last ? last.fields.filter((f) => !fields.some((x) => x.id === f.id) && use[f.id]) : [];
  const opened = last ? fields.filter((f) => f.type !== 'secret' && last.fields.find((x) => x.id === f.id)?.type === 'secret' && use[f.id]) : [];
  const hidden = last ? fields.filter((f) => f.type === 'secret' && last.fields.some((x) => x.id === f.id && x.type !== 'secret') && use[f.id]) : [];
  // Fields this template had before and entries still hold values for: putting one back shows those values in place again.
  const past: Field[] = [];
  if (t) for (const id of Object.keys(use)) if (!fields.some((f) => f.id === id)) { const f = v.pastField(t, id); if (f) past.push(f); }
  const pick = (id: string | 'new') => { if (id === sel || (dirty && t && !confirm('Leave this template without saving the changes?'))) return; setSel(id); };
  const upd = (i: number, p: Partial<Field>) => setFields(fields.map((f, j) => (j === i ? { ...f, ...p } : f)));
  const move = (from: number, to: number) => { const x = [...fields]; const [m] = x.splice(from, 1); x.splice(to, 0, m); setFields(x); };
  const save = async () => {
    if (!name.trim() || fields.some((f) => !f.label.trim())) { toast('Every field needs a label', true); return; }
    const labels = fields.map((f) => f.label.trim().toLowerCase());
    const twice = labels.find((l, i) => labels.indexOf(l) !== i);
    if (twice) { toast(`Two fields are called “${fields[labels.indexOf(twice)].label.trim()}” — give them different labels`, true); return; }
    setBusy(true);
    try {
      const id = await v.saveTemplate(t, name.trim(), fields.map((f) => ({ ...f, label: f.label.trim() })));
      await v.load();
      const shared = t ? await v.resyncShared(id) : 0; // copies shared by email follow the new field types
      await refresh(); setSel(id);
      toast(t ? `Template saved${used ? ` · applies to ${entriesN(used)} now` : ''}${shared ? ` · ${shared} shared by email updated` : ''}` : 'Template created');
    }
    catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };

  return (
    <main class="main wide">
      <div class="row gap12">
        <button class="ib" aria-label="Back to vault" onClick={() => go('#/')}><Icon n="back" w={2} /></button>
        <h1 class="title">Templates</h1>
        <button class="ib" style={{ border: '1px solid var(--line)' }} aria-label="New template" onClick={() => pick('new')}><Icon n="plus" s={16} w={2} /></button>
      </div>
      <div class="row wrap" style={{ gap: '6px' }}>
        {list.map((x) => <button key={x.id} class={`btn ${x.id === sel ? 'primary' : 'ghost'}`} onClick={() => pick(x.id)}>{x.name}</button>)}
        {sel === 'new' && <button class="btn primary">New template</button>}
      </div>
      <div class="card anim-in" key={sel} style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div class="row wrap gap8">
          <input class="grow" style={{ height: '40px', border: 0, outline: 0, fontSize: '20px', fontWeight: 600, minWidth: '200px' }} placeholder="Template name" aria-label="Template name" value={name} onInput={(e) => setName((e.target as HTMLInputElement).value)} />
          {t && <span class="mono small muted">v{last!.v} · used by {used} {used === 1 ? 'entry' : 'entries'}</span>}
        </div>
        <div class="trow small muted" style={{ minHeight: '24px' }}><span /><span>Field label</span><span>Type</span><span>Required</span><span /></div>
        {fields.map((f, i) => (
          <div key={f.id} class={`trow${drag === i ? ' dragging' : ''}${over === i && drag !== i ? ' over' : ''}`} draggable
            onDragStart={(e) => { setDrag(i); e.dataTransfer!.effectAllowed = 'move'; e.dataTransfer!.setData('text/plain', String(i)); }}
            onDragOver={(e) => { e.preventDefault(); setOver(i); }} onDragEnd={() => { setDrag(null); setOver(null); }}
            onDrop={(e) => { e.preventDefault(); if (drag !== null && drag !== i) move(drag, i); setDrag(null); setOver(null); }}>
            <span class="grip" aria-label="Drag to reorder"><Grip /></span>
            <span class="col" style={{ gap: '2px', minWidth: 0 }}>
              <input class="input sq" style={{ height: '36px' }} aria-label="Field label" value={f.label} onInput={(e) => upd(i, { label: (e.target as HTMLInputElement).value })} />
              {use[f.id] > 0 && <span class="small muted" style={{ paddingLeft: '2px' }}>filled in {entriesN(use[f.id])}</span>}
            </span>
            <select class="input sq mono" style={{ height: '36px', fontSize: '12px' }} aria-label="Field type" value={f.type} onChange={(e) => upd(i, { type: (e.target as HTMLSelectElement).value as Field['type'] })}>
              {FIELD_TYPES.map((x) => <option key={x} value={x}>{x}</option>)}
            </select>
            <label class="row small" style={{ gap: '6px' }}><input type="checkbox" checked={f.required} onChange={(e) => upd(i, { required: (e.target as HTMLInputElement).checked })} />Required</label>
            <button class="ib sm" aria-label={`Remove ${f.label}`} onClick={() => setFields(fields.filter((_, j) => j !== i))}><Icon n="trash" s={15} /></button>
          </div>
        ))}
        <div class="row wrap gap8">
          <button class="btn ghost" style={{ borderStyle: 'dashed' }} onClick={() => setFields([...fields, { id: randomId(8), label: '', type: 'text', required: false }])}>+ Add field</button>
          {past.length > 0 && (
            <select class="input sq" style={{ height: '40px', width: 'auto', fontSize: '13px' }} aria-label="Put back a removed field" value="" onChange={(e) => { const f = past.find((x) => x.id === (e.target as HTMLSelectElement).value); if (f) setFields([...fields, { ...f }]); }}>
              <option value="">Put back a removed field…</option>
              {past.map((f) => <option key={f.id} value={f.id}>{f.label} · filled in {entriesN(use[f.id])}</option>)}
            </select>
          )}
          <span class="grow" />
          <button class="btn primary" disabled={!dirty || busy || !name.trim() || !fields.length} onClick={save}>{busy ? <span class="spinner" /> : t ? `Save as v${last!.v + 1}` : 'Create template'}</button>
        </div>
      </div>
      {(removed.length > 0 || opened.length > 0 || hidden.length > 0) && (
        <div class="banner warn" role="status" data-impact><span class="grow col gap4">
          {removed.map((f) => <span key={f.id}>Removing “{f.label}”: {entriesN(use[f.id])} hold a value there. Nothing is deleted — it stays in each entry under “No longer in the template” and comes back if you put the field back.</span>)}
          {opened.map((f) => <span key={f.id}>“{f.label}” stops being a secret: its value will be shown openly in {entriesN(use[f.id])}.</span>)}
          {hidden.map((f) => <span key={f.id}>“{f.label}” becomes a secret: hidden behind a click in {entriesN(use[f.id])} as soon as you save.</span>)}
        </span></div>
      )}
      <p class="small muted" style={{ margin: '0 4px', lineHeight: 1.6 }}>A change applies to every entry of this template as soon as it is saved: renamed fields, new types and the order. Values are never deleted by a template change — the value of a removed field stays in its entry until someone removes it there. Saving creates a new version, and each entry's history shows the change.</p>
    </main>
  );
}
