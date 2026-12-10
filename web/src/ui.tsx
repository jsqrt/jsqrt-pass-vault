import { h, type ComponentChildren } from 'preact';
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';

const P: Record<string, string> = {
  lock: 'M5 11h14v10H5zM8 11V8a4 4 0 0 1 8 0v3',
  panel: 'M3 4h18v16H3zM9 4v16',
  plus: 'M12 5v14M5 12h14',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-3.5-3.5',
  chev: 'm9 6 6 6-6 6',
  back: 'M15 18 9 12l6-6',
  copy: 'M8 8h13v13H8zM16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3',
  history: 'M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5M12 7v5l3 2',
  share: 'M9 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM2 21a7 7 0 0 1 14 0M19 8v6M16 11h6',
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  eyeoff: 'M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4M6.1 6.1C3.6 7.8 2 12 2 12s3.5 7 10 7a9.9 9.9 0 0 0 5.9-1.9M9.9 9.9a3 3 0 0 0 4.2 4.2',
  close: 'M6 6l12 12M18 6 6 18',
  check: 'm5 12 5 5 9-10',
  edit: 'M4 20h4L19 9l-4-4L4 16zM14 6l4 4',
  key: 'M8 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM11 12l9-9M17 6l3 3M15 8l2 2',
  warn: 'M12 3 2 20h20zM12 10v4M12 17h.01',
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',
  link: 'M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1',
  trash: 'M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3',
  download: 'M12 3v12M7 10l5 5 5-5M4 21h16',
  shield: 'M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z',
  users: 'M9 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM2 21a7 7 0 0 1 14 0M17 4a4 4 0 0 1 0 8M22 21a7 7 0 0 0-4-6.3',
  template: 'M4 4h16v6H4zM4 14h7v6H4zM15 14h5v6h-5z',
  refresh: 'M20 11a8 8 0 0 0-14.7-4.3L3 9M3 3v6h6M4 13a8 8 0 0 0 14.7 4.3L21 15M21 21v-6h-6',
  logout: 'M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10',
  clip: 'M21 11.5 12.5 20a5 5 0 0 1-7-7L14 4.5a3.5 3.5 0 0 1 5 5L10.5 18a2 2 0 0 1-3-3L15 7.5',
  tunnel: 'M3 20v-8a9 9 0 0 1 18 0v8M8 20v-8a4 4 0 0 1 8 0v8M2 20h20',
};

export function Icon({ n, s = 17, w = 1.8, c = 'currentColor', dots }: { n?: string; s?: number; w?: number; c?: string; dots?: boolean }) {
  if (dots) return h('svg', { width: s, height: s, viewBox: '0 0 24 24', fill: c, 'aria-hidden': 'true' },
    h('circle', { cx: 5, cy: 12, r: 1.7 }), h('circle', { cx: 12, cy: 12, r: 1.7 }), h('circle', { cx: 19, cy: 12, r: 1.7 }));
  return h('svg', { width: s, height: s, viewBox: '0 0 24 24', fill: 'none', stroke: c, 'stroke-width': w, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, h('path', { d: P[n!] }));
}

export function Grip() {
  return h('svg', { width: 14, height: 14, viewBox: '0 0 24 24', fill: 'currentColor', 'aria-hidden': 'true' },
    ...[6, 12, 18].flatMap((y) => [h('circle', { cx: 9, cy: y, r: 1.6 }), h('circle', { cx: 15, cy: y, r: 1.6 })]));
}

export function Modal({ title, onClose, children, width }: { title: string; onClose: () => void; children: ComponentChildren; width?: number }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [onClose]);
  return (
    <>
      <div class="scrim" onClick={onClose} />
      <div class="modal" role="dialog" aria-label={title} style={width ? { width: `${width}px` } : undefined}>
        <div class="row"><h3>{title}</h3><button class="ib" aria-label="Close" onClick={onClose}><Icon n="close" s={16} w={2} /></button></div>
        {children}
      </div>
    </>
  );
}

/**
 * Dropdown menu. It is positioned against the viewport after it renders: right-aligned to its button when there
 * is room, otherwise left-aligned, always clamped 8 px inside the screen, and opened upwards near the bottom.
 */
export function Menu({ items, label = 'More actions' }: { items: ({ label: string; onClick: () => void; bad?: boolean } | null)[]; label?: string }) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const f = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const k = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', f);
    document.addEventListener('keydown', k);
    return () => { document.removeEventListener('mousedown', f); document.removeEventListener('keydown', k); };
  }, [open]);
  useLayoutEffect(() => {
    if (!open) { setPos(null); return; }
    const place = () => {
      if (!btn.current || !menu.current) return;
      const b = btn.current.getBoundingClientRect(), m = menu.current.getBoundingClientRect();
      const M = 8, W = document.documentElement.clientWidth, H = window.innerHeight;
      let left = b.right - m.width;
      if (left < M) left = b.left;
      left = Math.max(M, Math.min(left, W - m.width - M));
      let top = b.bottom + 4;
      if (top + m.height > H - M && b.top - m.height - 4 >= M) top = b.top - m.height - 4;
      setPos({ top: Math.max(M, top), left });
    };
    place();
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => { window.removeEventListener('resize', place); window.removeEventListener('scroll', place, true); };
  }, [open]);
  return (
    <div ref={ref} style={{ position: 'relative' }}>
      <button ref={btn} class="ib" aria-label={label} aria-expanded={open} onClick={() => setOpen(!open)}><Icon dots /></button>
      {open && (
        <div ref={menu} class="menu" role="menu" style={pos ? { top: `${pos.top}px`, left: `${pos.left}px` } : { top: '0', left: '0', visibility: 'hidden' }}>
          {items.map((it, i) => it === null ? <hr key={i} /> : (
            <button key={i} role="menuitem" class={it.bad ? 'bad' : ''} onClick={() => { setOpen(false); it.onClick(); }}>{it.label}</button>
          ))}
        </div>
      )}
    </div>
  );
}

let toastSet: ((t: { text: string; err?: boolean } | null) => void) | null = null;
let toastTimer: number | undefined;
export function toast(text: string, err = false) {
  toastSet?.({ text, err });
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toastSet?.(null), err ? 4500 : 2400);
}
export function ToastHost() {
  const [t, setT] = useState<{ text: string; err?: boolean } | null>(null);
  toastSet = setT;
  if (!t) return null;
  return (
    <div class={`toast${t.err ? ' err' : ''}`} role="status">
      {!t.err && <Icon n="check" s={16} w={2.4} c="#7CE0A8" />}{t.text}
    </div>
  );
}

let clipTimer: number | undefined;
export async function copyText(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied · clears in 30 s`);
    clearTimeout(clipTimer);
    clipTimer = window.setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 30_000);
  } catch {
    toast('Clipboard is not available', true);
  }
}

export function initials(name: string) {
  return name.split(/[\s@.]+/).filter(Boolean).slice(0, 2).map((s) => s[0]!.toUpperCase()).join('') || '?';
}
export function ago(t?: number | null) {
  if (!t) return 'never';
  const s = (Date.now() - t) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} d ago`;
  return new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}
export function when(t: number) {
  const d = new Date(t);
  const today = new Date();
  const time = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  if (d.toDateString() === today.toDateString()) return `Today, ${time}`;
  return `${d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })}, ${time}`;
}
export function left(ms: number) {
  if (ms <= 0) return 'overdue';
  const d = Math.floor(ms / 86400000), hh = Math.floor((ms % 86400000) / 3600000);
  return d ? `${d} d ${hh} h` : `${hh} h`;
}
export const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));
