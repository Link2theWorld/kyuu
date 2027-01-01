// What the pages of the console share: language, theme, data and the parts of a fix.
import { COPY_KEYS, LANGS, nameOf } from './i18n.js';
import { noteParts } from './notes.js';
import { html, put } from './html.js';
import { icon } from './icons.js';

const q = new URLSearchParams(globalThis.location?.search);
export const pick = (v, list, d) => (list.includes(v) ? v : d);

// A browser can block storage. The choice then lasts until the page closes.
export const saved = (key, value) => {
  try {
    if (value !== undefined) localStorage[key] = value;
    return value ?? localStorage[key];
  } catch {
    return value;
  }
};
export const firstLang = () =>
  [q.get('lang'), saved('kyuuLang'), document.body.dataset.locale.slice(0, 2).toLowerCase(), (navigator.language || 'en').slice(0, 2)].find((l) => LANGS.some((x) => x.id === l)) || 'en';
export const firstTheme = () => pick(q.get('theme') || saved('kyuuTheme'), ['light', 'dark'], document.documentElement.dataset.theme);

/* ---------- Data ---------- */
// A failure carries a code from REASONS. The message is English and never shown.
const failure = (message, code, status) => Object.assign(new Error(message), { code, status });
export async function api(path, body) {
  let res;
  let out;
  try {
    const form = body instanceof FormData;
    res = await fetch(`/api/v1/${path}`, body && { method: 'POST', headers: form ? { 'X-Kyuu-Action': '1' } : { 'Content-Type': 'application/json' }, body: form ? body : JSON.stringify(body) });
    out = await res.json();
  } catch (e) {
    throw failure(e.message, 'offline');
  }
  if (out.code === 'sign_in') location.reload(); // the session is over: the page to sign in comes
  if (!res.ok) throw failure(out.error || res.statusText, out.code, res.status);
  return out;
}
// Answers can arrive out of order. Each request begins with a call of the result. That returns the check to make when
// the request ends: whether no later one ended before it.
export function inOrder() {
  let begun = 0;
  let ended = 0;
  return () => {
    const mine = ++begun;
    return () => {
      if (mine < ended) return false;
      ended = mine;
      return true;
    };
  };
}
// Calls work soon after the server reports news, and when the connection is back.
export function onNews(work) {
  let queued;
  const soon = () => { clearTimeout(queued); queued = setTimeout(work, 300); };
  const live = new EventSource('/api/v1/stream');
  for (const kind of ['connected', 'intrusion', 'enforcement_update', 'mission_progress', 'audit_complete', 'anomaly_wake', 'info']) live.addEventListener(kind, soon);
  live.onerror = soon;
  return { live, soon };
}
// Handled once every step is done. The latest open one leads the page.
export const openIntrusion = (home) => home.intrusions.find((x) => !x.steps.every(Boolean));
let last;
export const incidentOf = (home, x) => home.incidents.find((i) => i.id === x.incident);
// Whether the data of GET home differs from the last call.
export function isNew({ generated_at: _, ...home }) {
  const before = last;
  last = JSON.stringify(home);
  return last !== before;
}

/* ---------- What the last check did not read ---------- */
// Servers first, then the other sources.
export const missed = (d) => [...d.servers.filter((s) => s.why), ...d.missed];
// A server that was just connected is read for the first time. Nothing is wrong with it.
export const firstLook = (d, m) => m.why === 'no_results' && !!d.audits?.now;
// d.audit says why there are no results.
const NO_RESULTS = { none: 'notChecked', running: 'firstCheck', failed: 'firstCheckFailed' };
// The copy that says why a zero or "nothing to fix" would be a claim.
export const unsure = (d) => NO_RESULTS[d.audit] || (missed(d).length ? 'partly' : '');
// Copy for a name that the server sends. A name without copy reads "other".
export const named = (t, prefix, name) => t(COPY_KEYS.includes(prefix + name) ? prefix + name : `${prefix}other`);
// Whether the page can have KYUU audit again: it may change something, and this KYUU has servers.
export const canAudit = (d) => d.interactive && d.audits;
const why = (t, d, m) => (firstLook(d, m) ? t('firstCheck') : m.why === 'other' && canAudit(d) ? t('inTerminal') : named(t, 'w:', m.why));
export const whyMissed = (t, d, m) => [m.kind && named(t, 'k:', m.kind), why(t, d, m), m.how && named(t, 'w:', m.how)].filter(Boolean).join(' · ');
export function missedTitle(t, d) {
  const list = missed(d);
  if (list.every((m) => firstLook(d, m))) return t('firstCheck');
  return t(list.every((m) => m.why === 'ports') ? 'heroPartly' : d.missed.length ? 'heroMissedAny' : 'heroMissed', { n: list.length });
}
// The groups of list by a key, in the order in which they begin.
export const groups = (list, key) => [...list.reduce((all, x) => all.set(key(x), [...(all.get(key(x)) || []), x]), new Map())];
const MAX_NAMES = 4;
export const nameList = (t, list) => {
  const rest = list.length - MAX_NAMES;
  return [...list.slice(0, MAX_NAMES).map((m) => nameOf(m.id)), ...(rest > 0 ? [t('more', { n: rest })] : [])].join(', ');
};

/* ---------- Long lists ---------- */
export const MANY = 12; // with more servers, their lists can be searched
export const findBox = (t, value) => html`<label class="find c12">${icon('find', 19)}<input id="find" type="search" value="${value}" placeholder="${t('find')}" aria-label="${t('find')}" autocomplete="off" autocapitalize="off" spellcheck="false"></label>`;
// Whether one of the words says what the person looks for.
export const matches = (find, words) => {
  const parts = find.toLowerCase().split(/\s+/).filter(Boolean);
  const text = words.filter(Boolean).join(' ').toLowerCase();
  return parts.every((x) => text.includes(x));
};

/* ---------- Pieces ---------- */
export function menu(open, id, face, title, items) {
  return html`<div class="pick"><button type="button" data-menu="${id}" aria-haspopup="true" aria-expanded="${open}" aria-label="${title}">${face}</button>${open ? html`<div class="menu">${items.map((m) => html`<button type="button" ${m.attr}>${m.label}${m.note ? html`<small>${m.note}</small>` : ''}${m.on ? icon('check', 18, 2.2) : ''}</button>`)}</div>` : ''}</div>`;
}
export const languages = (t, open) =>
  menu(open, 'lang', html`${icon('globe', 19)}<span>${t.lang.name}</span>`, t('language'), LANGS.map((l) => ({ attr: html`data-lang="${l.id}" lang="${l.tag}"`, label: l.name, on: l === t.lang })));
export const themes = (t, theme) => html`<button class="round" data-theme-toggle aria-label="${t('theme')}">${icon(theme === 'dark' ? 'sun' : 'moon', 20)}</button>`;
export const story = (x, t) => t({ dEnv: 'heroIntrusionSub', dLogin: x.seen_on && 'heroLoginSub' }[x.decoy] || 'heroDecoySub', { host: x.host, on: nameOf(x.seen_on) });
// Commands with a copy button. id tells the buttons of a page apart.
export const command = (t, id, text, heading, notes) =>
  html`<div class="cmd">${heading ? html`<h3>${heading}</h3>` : ''}${notes}<pre class="mono">${text}</pre><button type="button" data-copy="${id}" aria-label="${t('copy')}" data-tip="${t('copy')}">${icon('copy', 19)}</button></div>`;
// Software of these servers that nobody looked up. The command sends the list of it away.
export const lookUp = (t, d, servers) => (servers.some((s) => s.sync) ? html`<p class="muted">${t('lookUp')}</p>${command(t, 'sync', d.commands.sync)}` : '');
// How the person gets to a server to run something there: a box with the login that KYUU knows, or '', and what stands over
// the commands. id is that of the commands.
export const loginTo = (d, host) => d.setup?.ways?.find((w) => w.id === host && w.ssh);
export function wayTo(t, d, host, id) {
  if (d.setup?.here?.includes(host)) return ['', t('runHere')];
  const way = loginTo(d, host);
  return way ? [command(t, `${id} ssh`, way.ssh, t('logIn', { host })), t('thenRun')] : ['', t('fixOn', { host })];
}
// A tunnel to a server goes through the login that KYUU knows, instead of one that the person has to fill in.
function throughLogin(d, a) {
  const way = loginTo(d, a.host);
  const own = (n) => {
    const [, tunnel] = /^ssh((?: -L \S+)+) <user>@\S+$/.exec(n.args?.command) || [];
    return tunnel ? { ...n, args: { ...n.args, command: way.ssh.replace('ssh', () => `ssh${tunnel}`) } } : n;
  };
  return way ? { ...a, before: a.before?.map(own), after: a.after?.map(own) } : a;
}
// The parts of a fix on a server, or with title somewhere else.
export function planOn(t, d, alert, title) {
  const a = throughLogin(d, alert);
  const first = a.before || [];
  // A fix that names a login needs that one, mostly of another account.
  const known = !title && a.cmd?.length && !first.some((n) => n.args?.login);
  const [way, over] = known ? wayTo(t, d, a.host, a.id) : ['', title || t('fixOn', { host: a.host })];
  const [before, ...rest] = plan(t, a, over, canAudit(d));
  // What comes first can need the login too. Only a tunnel starts on the computer of the person.
  return first.some((n) => n.args?.command && !n.args.command.startsWith('ssh ')) ? [way, before, ...rest] : [before, way, ...rest];
}
// The parts of a fix in the order they are used, up to its undo. checks is whether the page can have KYUU audit.
export function plan(t, a, title = t('fix'), checks = false) {
  const line = (n, id) => {
    const [text, run, rest] = noteParts(n, t.at, checks);
    return html`<p>${text}</p>${run ? command(t, id, run) : ''}${rest ? html`<p>${rest}</p>` : ''}`;
  };
  const lines = (part) => (a[part] || []).map((n, i) => line(n, `${a.id} ${part} ${i}`));
  const box = (part, heading, notes) => (a[part]?.length ? command(t, `${a.id} ${part}`, a[part].join('\n'), heading, notes) : '');
  const say = (part, heading) => (a[part]?.length ? html`<div class="note"><h3>${heading}</h3>${lines(part)}</div>` : '');
  // Without a command there is nothing to begin, and what comes first is all there is to do.
  return [say('before', t(a.cmd?.length ? 'fixFirst' : 'toDo')), box('cmd', title, lines('tried')), box('confirm', t('confirm')), say('after', t('fixAfter')), box('again', t('checkAgain'))];
}
// Folded: who copies one command after the other must not take the fix back.
export const undo = (t, a) => (a.undo?.length ? html`<details data-fold="${a.id}"><summary>${t('undo')}</summary>${command(t, `${a.id} undo`, a.undo.join('\n'))}</details>` : '');
// Has KYUU audit again.
export function auditButton(t, d, cls) {
  if (!canAudit(d)) return '';
  const busy = d.audits.running || d.audit === 'running';
  return html`<button class="${cls}" data-audit aria-label="${t(busy ? 'auditing' : 'auditAgain')}" aria-disabled="${busy}">${icon('again', 19, 2, busy ? 'turn' : '')}<span>${t(busy ? 'auditing' : 'auditAgain')}</span></button>`;
}

export function showTip(el, text) {
  const tip = document.getElementById('tip');
  tip.textContent = text;
  tip.hidden = false;
  const r = el.getBoundingClientRect();
  const w = tip.offsetWidth;
  tip.style.left = `${Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8)}px`;
  tip.style.top = `${r.top - tip.offsetHeight - 8 < 8 ? r.bottom + 8 : r.top - tip.offsetHeight - 8}px`;
}
// Why something did not work. It stays next to its button, also over a redraw, until the person closes it or something
// works.
let failed = []; // finds the button, or the one of its menu
const troubleBox = () => document.getElementById('trouble');
export function showTrouble(el, text, close) {
  failed = [el.id ? () => document.getElementById(el.id) : twinOf(el), twinOf(menuButton(el))];
  put(troubleBox(), html`${icon('warn', 20)}<p>${text}</p><button type="button" data-close aria-label="${close}">${icon('cross', 17, 2.4)}</button>`);
  troubleBox().hidden = false;
  placeTrouble();
}
export function placeTrouble() {
  const box = troubleBox();
  const el = !box.hidden && failed.map((find) => find()).find(Boolean);
  if (!el) return;
  const r = el.getBoundingClientRect();
  const below = r.bottom + 8 + box.offsetHeight < innerHeight;
  box.style.left = `${Math.min(Math.max(8, r.left), innerWidth - box.offsetWidth - 8) + scrollX}px`;
  box.style.top = `${(below ? r.bottom + 8 : Math.max(8, r.top - box.offsetHeight - 8)) + scrollY}px`;
}
export const hideTrouble = () => { troubleBox().hidden = true; };
// Copies the commands next to a copy button. Without access to the clipboard they are selected instead.
export async function copyNear(button, t) {
  const text = button.parentElement.querySelector('pre');
  try {
    await navigator.clipboard.writeText(text.textContent);
    showTip(button, t('copied'));
  } catch {
    getSelection().selectAllChildren(text);
  }
}
// Redraws without moving the focus or folding what is open.
export function keepFocus(work, from = document.activeElement?.closest('button, a, summary, h1')) {
  const now = twinOf(from);
  const folds = [...document.querySelectorAll('details')].map((el) => [el.dataset.fold, el.open]);
  const [there, open] = [folds.map(([id]) => id), folds.filter(([, is]) => is).map(([id]) => id)];
  work();
  // One that was not there before keeps the state it was drawn with.
  for (const el of document.querySelectorAll('details')) if (there.includes(el.dataset.fold)) el.open = open.includes(el.dataset.fold);
  now()?.focus({ preventScroll: true });
}
// Returns a function that finds a button, link, summary or the title again after a redraw.
export function twinOf(el) {
  const again = el && twin(el);
  const place = again ? [...document.querySelectorAll(again)].indexOf(el) : 0;
  return () => {
    const found = again ? document.querySelectorAll(again) : [];
    return found[place] || found[0];
  };
}
// The button that opens the menu around el.
export const menuButton = (el) => el?.closest('.pick')?.querySelector('[data-menu]');
function twin(el) {
  if (el.tagName === 'A') return `a[href="${CSS.escape(el.getAttribute('href'))}"]`;
  if (el.tagName === 'H1') return 'h1';
  if (el.tagName === 'SUMMARY') return `details[data-fold="${CSS.escape(el.parentElement.dataset.fold)}"] > summary`;
  const mark = Object.entries(el.dataset).find(([n]) => n !== 'tip');
  return mark && `button[data-${mark[0].replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}="${CSS.escape(mark[1])}"]`;
}
// Names for buttons and values for charts show up at the pointer.
export function showTips() {
  document.addEventListener('pointerover', (e) => {
    const el = e.target.closest('[data-tip]');
    if (el) showTip(el, el.dataset.tip);
    else document.getElementById('tip').hidden = true;
  });
}
