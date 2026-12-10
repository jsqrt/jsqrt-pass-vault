import { useState } from 'preact/hooks';
import { Icon, Modal, copyText } from './ui';
import { getPrefs, setGen, type GenOptions } from './prefs';

const SETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  symbols: '!#$%&*+-=?@^_~.,:;()[]{}',
} as const;
type SetName = keyof typeof SETS;
const NAMES: SetName[] = ['upper', 'lower', 'digits', 'symbols'];
const LABELS: Record<SetName, [string, string]> = {
  upper: ['ABC', 'Capital letters'], lower: ['abc', 'Small letters'], digits: ['123', 'Digits'], symbols: ['#$&', 'Symbols'],
};
/** Characters that are easy to take for one another when a password is read out or typed by hand. */
const SIMILAR = '0Oo1IiLl';
export const MIN_LEN = 4, MAX_LEN = 128;
export const DEFAULT_GEN: GenOptions = { length: 20, upper: true, lower: true, digits: true, symbols: true, similar: false };

const clampLen = (n: number) => Math.min(Math.max(Math.round(n) || MIN_LEN, MIN_LEN), MAX_LEN);
function alphabets(o: GenOptions): string[] {
  return NAMES.filter((k) => o[k]).map((k) => (o.similar ? SETS[k] : [...SETS[k]].filter((ch) => !SIMILAR.includes(ch)).join('')));
}
/** A uniform number below n: values from the uneven tail of the 32-bit range are drawn again, not folded in. */
function below(n: number): number {
  const limit = Math.floor(0x100000000 / n) * n, b = new Uint32Array(1);
  for (;;) { crypto.getRandomValues(b); if (b[0] < limit) return b[0] % n; }
}
/** Every chosen kind of character appears at least once; a draw that misses one is thrown away whole. */
export function generate(o: GenOptions): string {
  const sets = alphabets(o);
  if (!sets.length) return '';
  const all = sets.join(''), n = clampLen(o.length);
  for (;;) {
    let s = '';
    for (let i = 0; i < n; i++) s += all[below(all.length)];
    if (sets.every((set) => [...s].some((ch) => set.includes(ch)))) return s;
  }
}
export const entropyBits = (o: GenOptions) => Math.floor(clampLen(o.length) * Math.log2(Math.max(alphabets(o).join('').length, 1)));
function strength(bits: number): [string, string] {
  return bits < 50 ? ['Weak', 'var(--bad)'] : bits < 75 ? ['Fair', 'var(--warn)'] : bits < 110 ? ['Strong', 'var(--ok)'] : ['Very strong', 'var(--ok)'];
}

/** The password generator: with `onUse` it fills a field of the entry being edited, without it the result is copied. */
export function Generator({ onUse, onClose }: { onUse?: (password: string) => void; onClose: () => void }) {
  const [o, setO] = useState<GenOptions>(() => ({ ...DEFAULT_GEN, ...(getPrefs().gen ?? {}) }));
  const [pass, setPass] = useState(() => generate(o));
  const change = (patch: Partial<GenOptions>) => {
    const next = { ...o, ...patch };
    if (!NAMES.some((k) => next[k])) return; // the last kind of character stays on
    next.length = clampLen(next.length);
    setO(next); setGen(next); setPass(generate(next));
  };
  const bits = entropyBits(o), [word, colour] = strength(bits);
  return (
    <Modal title="Password generator" onClose={onClose} width={520}>
      <div class="row gap8" style={{ alignItems: 'flex-start' }}>
        <div class="gen-out grow" aria-label="Generated password" data-generated>{pass}</div>
        <button class="ib" aria-label="New password" title="New password" onClick={() => setPass(generate(o))}><Icon n="refresh" s={17} /></button>
      </div>
      <div class="col gap4">
        <div class="meter" aria-hidden="true"><i style={{ width: `${Math.min(bits / 1.3, 100)}%`, background: colour }} /></div>
        <span class="small muted">{word} · about {bits} bits</span>
      </div>
      <label class="gen-len">
        <span class="row gap8"><span class="small muted">Length</span>
          <input type="number" min={MIN_LEN} max={MAX_LEN} value={o.length} aria-label="Length" onChange={(e) => change({ length: Number((e.target as HTMLInputElement).value) })} /></span>
        <input type="range" min={8} max={64} value={Math.min(Math.max(o.length, 8), 64)} aria-label="Length slider" onInput={(e) => change({ length: Number((e.target as HTMLInputElement).value) })} />
      </label>
      <div class="row wrap gap8">
        {NAMES.map((k) => <button key={k} class="tog" aria-pressed={o[k]} title={LABELS[k][1]} aria-label={LABELS[k][1]} onClick={() => change({ [k]: !o[k] })}>{LABELS[k][0]}</button>)}
        <button class="tog" aria-pressed={o.similar} aria-label="Look-alike characters" title="Include characters that look alike: 0 O o 1 I i L l" onClick={() => change({ similar: !o.similar })}>0Oo 1IiLl</button>
      </div>
      <span class="small muted" style={{ lineHeight: 1.5 }}>Made in this browser from the system's random source. {o.similar ? 'Look-alike characters are included.' : 'Characters that look alike (0 O o 1 I i L l) are left out.'}</span>
      <div class="row" style={{ justifyContent: 'flex-end' }}>
        <button class="btn ghost" onClick={() => copyText(pass, 'Password')}><Icon n="copy" s={15} />Copy</button>
        {onUse ? <button class="btn primary" onClick={() => { onUse(pass); onClose(); }}>Use password</button> : <button class="btn primary" onClick={onClose}>Done</button>}
      </div>
    </Modal>
  );
}
