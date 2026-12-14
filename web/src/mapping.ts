import type { Field, Template } from './vault';

/**
 * Turns free text a client typed ("Login: admin", "Password: …") into the fields of a template.
 * Nothing here is certain: the result is a first guess that the person saving reviews and corrects.
 */
export interface Pair { key: string; value: string; line: string }

/** One pair per non-empty line. "Key: value" and "Key = value" are split; anything else is a value without a key. */
export function parsePairs(text: string): Pair[] {
  const out: Pair[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const m = /^([^:=]{1,40}?)\s*[:=]\s*(\S.*)$/.exec(line);
    // "https://site.com" is an address, not a key called "https"
    if (m && !/^[a-z][a-z0-9+.-]*:\/\//i.test(line)) out.push({ key: m[1].trim(), value: m[2].trim(), line });
    else out.push({ key: '', value: line, line });
  }
  return out;
}

const norm = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
/** Words that mean the same thing in a client's message and in a field label. */
const GROUPS: string[][] = [
  ['username', 'user', 'login', 'логін', 'логин', 'користувач', 'пользователь', 'account', 'name', 'nickname'],
  ['password', 'pass', 'pwd', 'пароль', 'passwordorprivatekey', 'secret'],
  ['url', 'link', 'site', 'website', 'adminpanel', 'admin', 'panel', 'address', 'адреса', 'адрес', 'сайт', 'посилання', 'ссылка'],
  ['host', 'hostname', 'server', 'ip', 'ftphost', 'sshhost', 'dbhost', 'хост', 'сервер', 'imapsmtp'],
  ['port', 'порт'],
  ['email', 'mail', 'address', 'пошта', 'почта', 'емейл'],
  ['key', 'apikey', 'token', 'accesstoken', 'secretkey', 'ключ', 'токен'],
  ['database', 'db', 'dbname', 'базаданих', 'база'],
  ['2faseed', '2fa', 'totp', 'otp', 'authenticator', 'backupcode'],
  ['notes', 'note', 'comment', 'comments', 'нотатки', 'примітка', 'комментарий', 'заметки'],
  ['service', 'сервіс', 'сервис', 'provider'],
  ['protocol', 'протокол'],
  ['rootpath', 'path', 'directory', 'folder', 'шлях', 'путь'],
  ['passphrase'],
  ['scope', 'permissions'],
];
const groupsOf = (w: string) => GROUPS.filter((g) => g.includes(w));

/** How well a pair suits a field: its key against the label, then what the value looks like for the field's type. */
function score(f: Field, p: Pair): number {
  const label = norm(f.label), key = norm(p.key);
  let s = 0;
  if (key) {
    if (key === label) s = 6;
    else if (groupsOf(key).some((g) => g.includes(label))) s = 4;
    else if (key.length > 2 && label.length > 2 && (key.includes(label) || label.includes(key))) s = 3;
    else if (GROUPS.some((g) => g.some((w) => w.length > 2 && key.includes(w)) && g.some((w) => w.length > 2 && label.includes(w)))) s = 2;
  }
  const v = p.value;
  const looks =
    f.type === 'url' ? /^https?:\/\//i.test(v)
    : f.type === 'email' ? /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)
    : f.type === 'port' ? /^\d{1,5}$/.test(v)
    : f.type === 'host' ? /^([a-z0-9-]+\.)+[a-z]{2,}$|^\d{1,3}(\.\d{1,3}){3}$/i.test(v)
    : false;
  if (looks) s += key ? 1 : 3; // a bare address or number is placed by its shape alone
  else if (s && (f.type === 'port' || f.type === 'email' || f.type === 'url') && key) s -= 1; // the key fits, the value does not
  return s;
}

export interface Mapping { values: Record<string, string>; used: number; score: number; unused: Pair[] }

/**
 * Gives each field the pair that suits it best, each pair to one field. What suits nothing goes, as the client
 * wrote it, into the template's first multi-line field (its notes), so nothing received is dropped silently.
 */
export function autoMap(fields: Field[], pairs: Pair[]): Mapping {
  const cand: { f: Field; i: number; s: number }[] = [];
  for (const f of fields) if (f.type !== 'multiline') pairs.forEach((p, i) => { const s = score(f, p); if (s >= 2) cand.push({ f, i, s }); });
  cand.sort((a, b) => b.s - a.s || a.i - b.i);
  const values: Record<string, string> = {}, taken = new Set<number>();
  let total = 0;
  for (const c of cand) {
    if (values[c.f.id] !== undefined || taken.has(c.i)) continue;
    values[c.f.id] = pairs[c.i].value; taken.add(c.i); total += c.s;
  }
  const unused = pairs.filter((_, i) => !taken.has(i));
  const notes = fields.find((f) => f.type === 'multiline');
  if (notes && unused.length) values[notes.id] = unused.map((p) => p.line).join('\n');
  return { values, used: taken.size, score: total, unused: notes ? [] : unused };
}

/** The template whose fields take the most of the text; on a tie the earlier one in `templates` wins. */
export function bestTemplate(templates: Template[], pairs: Pair[]): Template | undefined {
  let best: Template | undefined, top = -1;
  for (const t of templates) {
    const m = autoMap(t.versions[t.versions.length - 1].fields, pairs);
    const s = m.score * 10 + m.used;
    if (s > top) { top = s; best = t; }
  }
  return best;
}
