import { useEffect, useState } from 'preact/hooks';
import { Icon, Grip, toast, errMsg } from './ui';
import { FIELD_TYPES, type Vault, type Field, type Template } from './vault';
import { randomId } from './crypto';
import { go } from './VaultView';

export function Templates({ v, refresh }: { v: Vault; refresh: () => Promise<void> }) {
  const list = [...v.templates.values()].sort((a, b) => a.name.localeCompare(b.name));
  const [sel, setSel] = useState<string | 'new'>(list[0]?.id ?? 'new');
  const t: Template | null = sel === 'new' ? null : v.templates.get(sel) ?? null;
  const last = t?.versions[t.versions.length - 1];
  const [name, setName] = useState('');
  const [fields, setFields] = useState<Field[]>([]);
  const [drag, setDrag] = useState<number | null>(null);
  const [over, setOver] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setName(t?.name ?? '');
    setFields(last ? last.fields.map((f) => ({ ...f })) : [{ id: randomId(8), label: 'Password', type: 'secret', required: true }]);
  }, [sel, t?.ver]);

  const used = t ? [...v.entries.values()].filter((e) => e.templateId === t.id).length : 0;
  const dirty = !t || name !== t.name || JSON.stringify(fields) !== JSON.stringify(last!.fields);
  const upd = (i: number, p: Partial<Field>) => setFields(fields.map((f, j) => (j === i ? { ...f, ...p } : f)));
  const move = (from: number, to: number) => { const x = [...fields]; const [m] = x.splice(from, 1); x.splice(to, 0, m); setFields(x); };
  const save = async () => {
    if (!name.trim() || fields.some((f) => !f.label.trim())) { toast('Every field needs a label', true); return; }
    setBusy(true);
    try { const id = await v.saveTemplate(t, name.trim(), fields.map((f) => ({ ...f, label: f.label.trim() }))); await refresh(); setSel(id); toast(t ? 'Template saved' : 'Template created'); }
    catch (e) { toast(errMsg(e), true); } finally { setBusy(false); }
  };

  return (
    <main class="main wide">
      <div class="row gap12">
        <button class="ib" aria-label="Back to vault" onClick={() => go('#/')}><Icon n="back" w={2} /></button>
        <h1 class="title">Templates</h1>
        <button class="ib" style={{ border: '1px solid var(--line)' }} aria-label="New template" onClick={() => setSel('new')}><Icon n="plus" s={16} w={2} /></button>
      </div>
      <div class="row" style={{ gap: '6px', overflowX: 'auto', paddingBottom: '2px' }}>
        {list.map((x) => <button key={x.id} class={`btn ${x.id === sel ? 'primary' : 'ghost'}`} onClick={() => setSel(x.id)}>{x.name}</button>)}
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
            <input class="input sq" style={{ height: '36px' }} aria-label="Field label" value={f.label} onInput={(e) => upd(i, { label: (e.target as HTMLInputElement).value })} />
            <select class="input sq mono" style={{ height: '36px', fontSize: '12px' }} aria-label="Field type" value={f.type} onChange={(e) => upd(i, { type: (e.target as HTMLSelectElement).value as Field['type'] })}>
              {FIELD_TYPES.map((x) => <option key={x} value={x}>{x}</option>)}
            </select>
            <label class="row small" style={{ gap: '6px' }}><input type="checkbox" checked={f.required} onChange={(e) => upd(i, { required: (e.target as HTMLInputElement).checked })} />Required</label>
            <button class="ib sm" aria-label={`Remove ${f.label}`} onClick={() => setFields(fields.filter((_, j) => j !== i))}><Icon n="trash" s={15} /></button>
          </div>
        ))}
        <div class="row wrap gap8">
          <button class="btn ghost" style={{ borderStyle: 'dashed' }} onClick={() => setFields([...fields, { id: randomId(8), label: '', type: 'text', required: false }])}>+ Add field</button>
          <span class="grow" />
          <button class="btn primary" disabled={!dirty || busy || !name.trim() || !fields.length} onClick={save}>{busy ? <span class="spinner" /> : t ? `Save as v${last!.v + 1}` : 'Create template'}</button>
        </div>
      </div>
      <p class="small muted" style={{ margin: '0 4px', lineHeight: 1.6 }}>Saving creates a new version. Entries keep their values: a renamed field keeps its value, a removed field stays readable in history. Each entry's history shows the template change, and the entry moves to the new version the next time someone edits it.</p>
    </main>
  );
}
