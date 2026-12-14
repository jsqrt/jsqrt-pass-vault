import type { ComponentChildren } from 'preact';
import { useState } from 'preact/hooks';
import { ApiError } from './api';
import { Icon, copyText, toast, when, errMsg } from './ui';
import { readFile, type Drop } from './tunnel';

export const fileSize = (n: number) => n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${Math.round(n / 1024)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;

/** One delivery as its reader sees it: the text behind a click, the files to download, and whatever the page adds. */
export function DropView({ d, session, onEnded, children }: { d: Drop; session: string; onEnded: () => void; children?: ComponentChildren }) {
  const [shown, setShown] = useState(false);
  const [loading, setLoading] = useState(-1);
  const download = async (i: number) => {
    setLoading(i);
    try {
      const bytes = await readFile(session, d, i);
      // The type the sender's browser claimed is not used: the file is only ever saved, never shown.
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
      a.download = d.head.files[i].name.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').slice(0, 180) || 'file';
      document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onEnded(); else toast(errMsg(e), true);
    } finally { setLoading(-1); }
  };
  const files = d.head.files;
  return (
    <section class="col gap8" data-drop={d.id}>
      <h2 class="sub">Received {when(d.at)}{files.length ? ` · ${files.length} ${files.length === 1 ? 'file' : 'files'}, ${fileSize(d.size)}` : ''}</h2>
      {d.head.text && (
        <div class="col gap8">
          {shown ? <div class="tun-out">{d.head.text}</div>
            : <button class="tun-out blur" aria-label="Reveal the text" title="Click to reveal" onClick={() => setShown(true)}>{d.head.text.replace(/\S/g, '•').slice(0, 400)}</button>}
          <div class="row wrap" style={{ justifyContent: 'flex-end' }}>
            {shown && <button class="btn sm ghost" onClick={() => setShown(false)}><Icon n="eyeoff" s={14} />Hide</button>}
            <button class="btn sm ghost" onClick={() => copyText(d.head.text, 'Text')}><Icon n="copy" s={14} />Copy text</button>
            {children}
          </div>
        </div>
      )}
      {files.length > 0 && (
        <div class="card" style={{ padding: '6px 14px' }}>
          {files.map((f, i) => (
            <div class="tun-file" key={i} data-file={f.name}>
              <Icon n="clip" s={15} /><span class="nm">{f.name}</span><span class="small muted">{fileSize(f.size)}</span>
              <button class="btn sm ghost" disabled={loading >= 0} onClick={() => download(i)}>{loading === i ? <span class="spinner" /> : <Icon n="download" s={14} />}Download</button>
            </div>
          ))}
        </div>
      )}
      {!d.head.text && children && <div class="row" style={{ justifyContent: 'flex-end' }}>{children}</div>}
    </section>
  );
}
