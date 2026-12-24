import { COPY_KEYS, LANGS, REASONS, makeT } from './i18n.js';
import { alertCopy } from './alerts.js';
import { noteCopy } from './notes.js';
import { createChat } from './chat.js';
import { constant, html, put } from './html.js';

const $ = (id) => document.getElementById(id);
const PAGES = ['overview', 'chat', 'intrusions', 'alerts', 'assets', 'protection'];
const URGENCY = ['now', 'soon', 'later'];
const MODES = { observe: 'mWatch', approve_only: 'mAsk', auto: 'mAuto' };
// Links saved from the previous console.
const OLD_VIEWS = { topology: 'assets', defense: 'protection', findings: 'alerts', traps: 'intrusions', recon: 'intrusions' };
const MAX_TILES = 6;
const MAX_DOORS = 4;
const MAX_HOSTS = 8;
const MAX_NAMES = 4;
const q = new URLSearchParams(location.search);
const pick = (v, list, d) => (list.includes(v) ? v : d);
const browserLang = (navigator.language || 'en').slice(0, 2);

// A browser can block storage. The choice then lasts until the page closes.
const saved = (key, value) => {
  try {
    if (value !== undefined) localStorage[key] = value;
    return value ?? localStorage[key];
  } catch {
    return value;
  }
};
const boot = document.body.dataset;

const ui = {
  lang: [q.get('lang'), saved('kyuuLang'), boot.locale.slice(0, 2).toLowerCase(), browserLang].find((l) => LANGS.some((x) => x.id === l)) || 'en',
  theme: pick(q.get('theme') || saved('kyuuTheme'), ['light', 'dark'], document.documentElement.dataset.theme),
  page: 'overview',
  urgency: 'all',
  open: boot.open || null,
  missing: boot.missing,
  menu: null,
  offline: false,
};
// The page shown while the address has no #page.
const landing = boot.open || boot.missing === 'alert' ? 'alerts' : OLD_VIEWS[q.get('view')] || 'overview';
let t = makeT(ui.lang);
let d;
let tag;
let raw;

/* ---------- Data ---------- */
// A failure carries a code from REASONS. The message is English and never shown.
const failure = (message, code) => Object.assign(new Error(message), { code });
async function api(path, body) {
  let res;
  let out;
  try {
    res = await fetch(`/api/v1/${path}`, body && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    out = await res.json();
  } catch (e) {
    throw failure(e.message, 'offline');
  }
  if (!res.ok) throw failure(out.error || res.statusText, out.code);
  return out;
}
// Says why something is not possible. a is the enforcement action it is about.
const reason = (code, a) => t(REASONS[code] || 'xFailed', { host: a?.target_id, id: d?.identity, mode: t('mAsk') });
function setHome(home) {
  const { generated_at: _, ...rest } = home;
  const next = JSON.stringify(rest);
  const changed = next !== raw;
  raw = next;
  d = home;
  // Handled once every step is done. The latest open one leads the page.
  d.intrusion = d.intrusions.find((x) => !x.steps.every(Boolean));
  return changed;
}
async function refresh() {
  const was = ui.offline;
  let changed = false;
  try {
    changed = setHome(await api('home'));
    ui.offline = false;
  } catch {
    ui.offline = true;
  }
  if (d && (changed || was !== ui.offline)) repaint();
}
// Runs a change the person asked for and shows the reason when the server refuses it.
async function act(el, work) {
  try {
    await work();
  } catch (e) {
    console.warn(e);
    showTip(el, reason(e.code, d.actions.find((a) => a.id === el.dataset.id)));
    return false;
  }
  return true;
}

/* ---------- Icons: 24 grid, one stroke ---------- */
const P = {
  overview: '<rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/>',
  chat: '<path d="M5.500 5h13a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H12l-4.500 3.500V17h-2a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z"/>',
  up: '<path d="M12 19V5.500M6 11l6-6 6 6"/>',
  stop: '<rect x="7" y="7" width="10" height="10" rx="2" fill="currentColor"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  undo: '<path d="M8.500 5L4.500 9l4 4"/><path d="M4.500 9H14a5 5 0 0 1 0 10h-4"/>',
  spark: '<path d="M12 4l1.900 5.100L19 11l-5.100 1.900L12 18l-1.900-5.100L5 11l5.100-1.900z"/><path d="M18.500 16.500v4M16.500 18.500h4"/>',
  wrench: '<path d="M14.500 9.500a4.500 4.500 0 0 1 5.500-5l-2.700 2.700 2 2L22 6.500a4.500 4.500 0 0 1-6 5.300L8.300 19.500a2 2 0 0 1-2.900-2.900l7.700-7.700"/>',
  intrusions: '<path d="M3 12h4l2.5-6 4.5 12 2.5-6H21"/>',
  alerts: '<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 1.5h-15z"/><path d="M10 21h4"/>',
  assets: '<rect x="4" y="4" width="16" height="7" rx="2.5"/><rect x="4" y="13" width="16" height="7" rx="2.5"/><path d="M8 7.5h.01M8 16.5h.01"/>',
  protection: '<path d="M12 3.5l7 2.5v5.5c0 4.5-3 7.5-7 9-4-1.500-7-4.500-7-9V6z"/>',
  heart: '<path d="M12 20s-7.500-4.600-7.500-10.200A4.300 4.300 0 0 1 12 7a4.300 4.300 0 0 1 7.500 2.800C19.500 15.400 12 20 12 20z"/>',
  warn: '<path d="M12 4.500l8.500 14.500h-17z"/><path d="M12 10.500v4M12 17h.01"/>',
  check: '<path d="M5 12.500l4.500 4.500L19 7.500"/>',
  okRing: '<circle cx="12" cy="12" r="8.500"/><path d="M8.500 12.300l2.500 2.500 4.800-5"/>',
  chev: '<path d="M9.500 6l6 6-6 6"/>',
  globe: '<circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c5 5 5 12 0 17M12 3.500c-5 5-5 12 0 17"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.600 5.600L7 7M17 17l1.400 1.400M18.400 5.600L17 7M7 17l-1.400 1.400"/>',
  moon: '<path d="M19.500 14A8 8 0 0 1 10 4.500a8 8 0 1 0 9.500 9.500z"/>',
  copy: '<rect x="8.500" y="8.500" width="11" height="11" rx="2.500"/><path d="M15.500 5.500a2 2 0 0 0-2-1h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 1 2"/>',
  person: '<circle cx="12" cy="8.500" r="4"/><path d="M4.500 20c1-4 4-6 7.500-6s6.500 2 7.500 6"/>',
  file: '<path d="M7 3.500h7l4.500 4.500v12.500H7z"/><path d="M13.500 3.500V8.500h5"/><circle cx="11.500" cy="14" r="1.700"/><path d="M13.200 14h3"/>',
  doc: '<path d="M6.500 3.500h7l4.500 4.500v12.500h-11.500z"/><path d="M9.500 12.500h5M9.500 16h5"/>',
  web: '<rect x="3.500" y="5" width="17" height="14" rx="2.500"/><path d="M3.500 9.500h17"/>',
  key: '<circle cx="8.500" cy="12" r="4"/><path d="M12.500 12H20.500M17 12v3.500"/>',
  lock: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V8a3.500 3.500 0 0 1 7 0v3"/>',
  open: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V7.500a3.500 3.500 0 0 1 6.800-1.200"/>',
  box: '<path d="M12 3.500l7.500 4v9l-7.500 4-7.500-4v-9z"/><path d="M4.500 7.500l7.500 4 7.500-4M12 11.500v9"/>',
  list: '<path d="M9 6.500h11M9 12h11M9 17.500h11M4.500 6.500h.01M4.500 12h.01M4.500 17.500h.01"/>',
  block: '<circle cx="12" cy="12" r="8.500"/><path d="M6 6l12 12"/>',
};
const icon = (n, s = 20, w = 1.8, cls = '') =>
  html`<svg class="${cls}" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${constant(P[n])}</svg>`;
// The KYUU logo. Its heartbeat speeds up during an intrusion.
const mark = (s, cls = '') => html`<img class="mark ${cls}" src="/assets/kyuu-mark.png" width="${s}" height="${s}" alt="">`;
const DECOY_ICON = { dEnv: 'file', dDoc: 'doc', dWeb: 'web', dKey: 'key' };

/* ---------- Formatting ---------- */
const country = (cc) => (cc ? new Intl.DisplayNames([tag], { type: 'region' }).of(cc) : t('unknownPlace'));
const minutes = (at) => Math.round((Date.now() - new Date(at)) / 6e4);
// Past or future, in the largest fitting unit.
const when = (at) => {
  const min = minutes(at);
  const f = new Intl.RelativeTimeFormat(tag, { numeric: 'auto' });
  const n = Math.abs(min);
  const [size, unit] = n < 60 ? [1, 'minute'] : n < 1440 ? [60, 'hour'] : [1440, 'day'];
  return f.format(-Math.round(min / size), unit);
};
const langAt = () => LANGS.findIndex((l) => l.id === ui.lang);
const copy = (a) => alertCopy(a, langAt(), t);
const alertById = (id) => d.alerts.find((a) => a.id === id);
const service = (n) => n.startsWith('p:') ? t(n) : n;
const hourAt = (i) => new Intl.DateTimeFormat(tag, { hour: 'numeric', minute: '2-digit' }).format(new Date().setMinutes(0, 0, 0) - (23 - i) * 36e5);
const dayAt = (i) => new Intl.DateTimeFormat(tag, { weekday: 'short' }).format(Date.now() - (6 - i) * 864e5);
const countBy = (list) => Object.fromEntries(URGENCY.map((u) => [u, list.filter((a) => a.u === u).length]));
const head = (ic, title, to, extra = '') =>
  html`<div class="head">${icon(ic, 19)}<h2>${title}</h2>${extra}${to ? html`<a class="go" href="#${to}" aria-label="${title}">${icon('chev', 18)}</a>` : ''}</div>`;

function menu(id, face, title, items) {
  const open = ui.menu === id;
  return html`<div class="pick"><button type="button" data-menu="${id}" aria-haspopup="true" aria-expanded="${open}" aria-label="${title}">${face}</button>${open ? html`<div class="menu">${items.map((m) => html`<button type="button" ${m.attr}>${m.label}${m.note ? html`<small>${m.note}</small>` : ''}${m.on ? icon('check', 18, 2.2) : ''}</button>`)}</div>` : ''}</div>`;
}

const chat = createChat({
  api, icon, mark, copy, alertById, plan, when, reason,
  onChange: () => {
    if (ui.page !== 'chat') return side();
    chat.repaint($);
    side();
  },
});

/* ---------- Charts. Sizes go in data-* and are applied after render, so the page needs no inline styles. ---------- */
function columns(values, { label, hits = [], tall = false }) {
  const max = Math.max(...values, 1);
  const cols = values.map((v, i) => {
    const tip = `${label(i)}\n${t('probe')} ${t('times', { n: v })}${hits[i] ? `\n${t('intrusion')} ${t('times', { n: hits[i] })}` : ''}`;
    return html`<div class="col${hits[i] ? ' hit' : ''}" data-tip="${tip}"><i data-h="${(v / max) * 88}"></i></div>`;
  });
  return html`<div class="cols${tall ? ' tall' : ''}">${cols}</div>`;
}
// Intrusions per slot, where the last slot is the current hour or day.
const hitsBy = (size, n) => {
  const out = Array(n).fill(0);
  for (const x of d.intrusions) {
    const i = n - 1 - Math.floor(minutes(x.at) / size);
    if (out[i] !== undefined) out[i] += 1;
  }
  return out;
};
const hours = (tall) =>
  html`${columns(d.hours, { label: hourAt, hits: hitsBy(60, 24), tall })}<div class="axis"><span>${t('h24')}</span><span>${t('now24')}</span></div>`;
const days = () =>
  html`${columns(d.days, { label: dayAt, hits: hitsBy(1440, 7), tall: true })}<div class="axis days">${d.days.map((_, i) => html`<span>${dayAt(i)}</span>`)}</div>`;
const probeLegend = () =>
  html`<div class="legend"><span><i class="dot probe"></i>${t('probe')}</span>${d.intrusions.length ? html`<span><i class="dot intr"></i>${t('intrusion')}</span>` : ''}</div>`;

function split(c) {
  return html`<div class="split">${URGENCY.filter((u) => c[u]).map((u) => html`<i class="${u}" data-grow="${c[u]}" data-tip="${`${t(u)} ${c[u]}`}"></i>`)}</div>`;
}
const splitLegend = (c) => html`<div class="legend">${URGENCY.map((u) => html`<span><i class="dot ${u}"></i>${t(u)} <b>${c[u]}</b></span>`)}</div>`;

function gauge(score) {
  if (score === null) return html`<div class="empty">${icon('protection', 44, 1.6)}${t('notChecked')}</div>`;
  // 270 degree arc, pathLength 100.
  const arc = 'M42.300 157.700A81.500 81.500 0 1 1 157.700 157.700';
  const color = score < 80 ? 'var(--soon)' : unsure() ? 'var(--later)' : 'var(--good)';
  return html`<div class="gauge"><svg viewBox="0 0 200 178" fill="none" stroke-width="15" stroke-linecap="round" aria-hidden="true">
    <path d="${arc}" stroke="var(--inset)"/><path d="${arc}" stroke="${color}" pathLength="100" stroke-dasharray="${score} 200"/></svg>
    <div class="gauge-in"><b>${score}</b><span class="muted">/ 100</span></div></div>`;
}
const meters = () =>
  html`<div class="meters">${d.laws.map((s, i) => html`<div class="meter"><span>${t(`law${i + 1}`)}</span>${s === null ? html`<span class="muted">${t('notChecked')}</span>` : html`<b class="num">${s}</b>`}<div class="track">${s === null ? '' : html`<i class="${s >= 80 ? 'good' : ''}" data-w="${s}"></i>`}</div></div>`)}</div>`;

/* ---------- Shared pieces ---------- */
function route(x) {
  return html`<div class="route">
    <div class="stop bad"><i>${icon('person', 26)}</i><b>${t('attacker')}</b><span>${country(x.cc)}</span></div><div class="wire"></div>
    <div class="stop hit"><i>${icon('assets', 26)}</i><b>${x.host}</b><span>${t('server')}</span></div><div class="wire"></div>
    <div class="stop hit"><i>${icon(DECOY_ICON[x.decoy], 26)}</i><b>${t(x.decoy)}</b><span>${t('touched')}</span></div></div>`;
}
const story = (x) => t(x.decoy === 'dEnv' ? 'heroIntrusionSub' : 'heroDecoySub', { host: x.host });
const steps = (x) => [t('step1', { host: x.host }), t('step2', { ip: x.ip }), t('step3'), t('step4')];
const doneCount = (x) => x.steps.filter(Boolean).length;
const handOff = (what, label = t('askAI'), cls = ' small') =>
  (d.interactive ? html`<button class="btn${cls}" data-hand="${what}">${cls ? icon('chat', 18) : ''}${label}</button>` : '');
const more = (n, page) => (n > 0 ? html`<a class="more-link" href="#${page}">${t('more', { n })}${icon('chev', 16)}</a>` : '');
function serverState(s) {
  const c = countBy(d.alerts.filter((a) => a.host === s.id));
  if (d.intrusions.some((x) => x.host === s.id && doneCount(x) < 4)) return { cls: 'intr', name: t('hacked'), label: t('hacked') };
  const u = URGENCY.find((k) => c[k]);
  if (s.why && (!u || u === 'later')) return { cls: 'miss', name: missName(s), label: missName(s) };
  if (s.why) return { cls: u, name: `${t(u)} · ${missName(s)}`, label: `${t(u)} ${c[u]}` };
  return u ? { cls: u, name: t(u), label: `${t(u)} ${c[u]}` } : { cls: 'good', name: t('ok'), label: t('ok') };
}
// The parts of a fix in the order they are used. Each part with commands has its own copy button.
function plan(a, title = t('fix')) {
  const lines = (notes) => (notes || []).map((n) => html`<p>${noteCopy(n, langAt())}</p>`);
  const box = (part, heading, notes) => (a[part]?.length ? html`<div class="cmd"><h3>${heading}</h3>${lines(notes)}<pre class="mono">${a[part].join('\n')}</pre><button data-copy="${a.id}" data-part="${part}" aria-label="${t('copy')}" data-tip="${t('copy')}">${icon('copy', 19)}</button></div>` : '');
  const say = (part, heading) => (a[part]?.length ? html`<div class="note"><h3>${heading}</h3>${lines(a[part])}</div>` : '');
  return [say('before', t('fixFirst')), box('cmd', title, a.tried), box('confirm', t('confirm')), say('after', t('fixAfter')), box('undo', t('undo'))];
}
function alertRow(a) {
  const c = copy(a);
  const isOpen = ui.open === a.id;
  return html`<li><button class="row" data-open="${a.id}" aria-expanded="${isOpen}"><i class="dot ${a.u}"></i>
    <span class="grow"><b>${c.title}</b><span class="sub">${a.host} · ${c.action}</span></span>
    <span class="pill ${a.u}">${t(a.u)}</span>${icon('chev', 18, 1.8, 'chev')}</button>
    ${isOpen ? html`<div class="more">${plan(a)}${a.ai ? html`<div class="note"><h3>${t('aiNote')}</h3><p>${a.ai}</p></div>` : ''}
    <div class="facts"><span>${t('rawName')} <b>${a.raw}</b></span><span>${t('number')} <b class="mono">${a.id}</b></span>${a.ticket ? html`<a href="${a.ticket}" target="_blank" rel="noreferrer">${t('ticket')}</a>` : ''}</div>${handOff(a.id)}</div>` : ''}</li>`;
}
const eventRows = () => (d.events.length
  ? html`<ul class="rows">${d.events.map((e) => html`<li class="row"><i class="dot ${e.kind === 'intrusion' ? 'intr' : 'probe'}"></i><span class="grow"><b>${e.kind === 'intrusion' ? t(e.n === 'dEnv' ? 'evUsed' : 'evDecoy') : t('evTried', { p: e.path })}</b><span class="sub">${country(e.cc)} · ${e.ip}</span></span><span class="sub">${when(e.at)}</span></li>`)}</ul>`
  : html`<p class="muted">${t('dQuiet')}</p>`);
const sources = () => {
  if (!d.sources.length) return html`<p class="muted">${t('dQuiet')}</p>`;
  const max = d.sources[0].n;
  return html`<ul class="rank">${d.sources.map(({ cc, n }) => html`<li><span>${country(cc)}</span><b class="num">${n}</b><div class="track"><i data-w="${(n / max) * 100}"></i></div></li>`)}</ul>`;
};

// d.audit says why there are no results.
const NO_RESULTS = { none: 'notChecked', running: 'firstCheck', failed: 'firstCheckFailed' };
const count = (n) => n || (unsure() ? '–' : 0);
function hero() {
  const urgent = d.alerts.filter((a) => a.u !== 'later').length;
  if (d.intrusion) {
    const x = d.intrusion;
    const go = d.interactive ? handOff(`intrusion:${x.id}`, t('handleNow'), '') : html`<a class="btn" href="#intrusions">${t('handleNow')}</a>`;
    return html`<section class="card hero intr c8"><div><div class="hero-line">${icon('heart', 40, 2, 'beat')}<h2>${t('heroIntrusion')}</h2></div><p>${story(x)}</p></div>
      ${route(x)}<div class="hero-foot"><span class="muted">${when(x.at)} · ${x.ip}</span>${go}</div></section>`;
  }
  if (urgent) {
    const c = countBy(d.alerts);
    const go = d.interactive ? handOff('fix', t('askAI'), '') : html`<a class="btn" href="#alerts">${t('seeAlerts')}</a>`;
    return html`<section class="card hero risk c8"><div><div class="hero-line">${icon('warn', 40, 2)}<h2>${t('heroRisk', { n: urgent })}</h2></div><p>${t('heroRiskSub')}</p></div>
      <div>${split(c)}</div><div class="hero-foot">${splitLegend(c)}${go}</div></section>`;
  }
  if (d.audit === 'running') return html`<section class="card hero safe c8"><div class="hero-line">${icon('assets', 40, 2, 'beat')}<h2>${t('firstCheck')}</h2></div></section>`;
  if (d.audit === 'failed') {
    return html`<section class="card hero risk c8"><div class="hero-line">${icon('warn', 40, 2)}<h2>${t('firstCheckFailed')}</h2></div><div class="cmd"><h3>${t('seeWhy')}</h3><pre class="mono">kyuu audit</pre></div></section>`;
  }
  if (missed().length) return missedHero();
  if (!d.servers.length) {
    return html`<section class="card hero safe c8"><div class="hero-line">${icon('assets', 40, 2)}<h2>${t('noServers')}</h2></div><div class="cmd"><pre class="mono">kyuu ${d.audit ? 'init' : 'audit'}</pre></div></section>`;
  }
  return html`<section class="card hero safe c8"><div><div class="hero-line">${icon('okRing', 40, 2)}<h2>${t('heroSafe')}</h2></div><p>${t(d.alerts.length ? 'heroRiskSub' : 'heroSafeSub')}</p></div>
    <div class="tiles">${serverTiles()}</div></section>`;
}
// Servers with the worst problem first.
const RANK = { intr: 0, now: 1, soon: 2, miss: 3, later: 4, good: 5 };
const sortedServers = () => d.servers.map((s) => [s, serverState(s)]).sort((a, b) => RANK[a[1].cls] - RANK[b[1].cls]);
const serverTiles = () =>
  sortedServers().slice(0, MAX_TILES).map(([s, st]) => html`<a class="tile" href="#assets"><span class="tile-top">${icon('assets', 24)}<i class="dot ${st.cls}"></i></span><b>${s.id}</b><span class="sub muted">${st.name}</span></a>`);
const noAlerts = () => (unsure()
  ? html`<div class="empty">${t(unsure())}</div>`
  : html`<div class="empty">${icon('okRing', 44, 1.6)}${t('noAlerts')}</div>`);
const scorePill = () => {
  if (d.score === null) return '';
  const [tone, key] = d.score < 80 ? ['soon', 'scoreLow'] : unsure() ? ['', unsure()] : ['good', 'scoreHigh'];
  return html`<span class="pill ${tone}">${t(key)}</span>`;
};

/* ---------- What the last check did not read ---------- */
// Servers first, then the other sources.
const missed = () => [...d.servers.filter((s) => s.why), ...d.missed];
// The copy that says why a zero or "nothing to fix" would be a claim.
const unsure = () => NO_RESULTS[d.audit] || (missed().length ? 'partly' : '');
// Copy for a name that the server sends. A name without copy reads "other".
const named = (prefix, name) => t(COPY_KEYS.includes(prefix + name) ? prefix + name : `${prefix}other`);
// Without its open ports, the rest of a server was read.
const missName = (s) => t(s.why === 'ports' ? 'partly' : 'missed');
const whyMissed = (m) => [m.kind && named('k:', m.kind), named('w:', m.why)].filter(Boolean).join(' · ');
const serverCount = () => (d.servers.some((s) => s.why) ? `${d.checked}/${d.servers.length}` : count(d.servers.length));
function missedHero() {
  const list = missed();
  return html`<section class="card hero risk c8"><div class="hero-line">${icon('warn', 40, 2)}<h2>${t(d.missed.length ? 'heroMissedAny' : 'heroMissed', { n: list.length })}</h2></div>
    <div><div class="tiles">${list.slice(0, MAX_TILES).map((m) => html`<a class="tile" href="#assets"><span class="tile-top">${icon(m.kind ? 'globe' : 'assets', 24)}<i class="dot miss"></i></span><b>${m.id}</b><span class="sub muted">${whyMissed(m)}</span></a>`)}</div>${more(list.length - MAX_TILES, 'assets')}</div>
    <div class="cmd">${d.audit ? '' : html`<h3>${t('seeWhy')}</h3>`}<pre class="mono">kyuu audit</pre></div></section>`;
}
// One line with what the numbers above it leave out. The status card names the misses unless it has something urgent.
function gapLine(names) {
  const list = missed();
  const rest = list.length - MAX_NAMES;
  const hosts = [...list.slice(0, MAX_NAMES).map((m) => m.id), ...(rest > 0 ? [t('more', { n: rest })] : [])].join(', ');
  const partly = d.servers.filter((s) => s.unread.length).length;
  const text = [
    names && (d.audit === 'failed' ? t('firstCheckFailed') : hosts && t('uMissed', { hosts })),
    partly && t('unreadOn', { n: partly }),
  ].filter(Boolean).join(' · ');
  return text ? html`<a class="gaps c12" href="#assets">${text}${icon('chev', 16)}</a>` : '';
}
const serverGaps = (s, st) => html`${s.why ? html`<p class="muted">${st.cls === 'miss' ? '' : `${missName(s)} · `}${whyMissed(s)}</p>` : ''}
  ${s.unread.length ? html`<h3>${t('unread')}</h3><div class="chips">${s.unread.map((p) => html`<span class="chip">${named('u:', p)}</span>`)}</div>` : ''}`;
const sourceGaps = () => (d.missed.length
  ? html`<section class="card c12">${head('warn', t('missed'))}<ul class="rows">${d.missed.map((m) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b>${m.id}</b><span class="sub">${whyMissed(m)}</span></span></li>`)}</ul></section>` : '');

/* ---------- Pages ---------- */
const VIEWS = {
  overview() {
    const c = countBy(d.alerts);
    const recent = d.intrusions[0];
    return html`<div class="grid">${hero()}
      <a class="card c4" href="#protection"><div class="score">${gauge(d.score)}<b>${t('score')}</b>${scorePill()}</div></a>
      ${gapLine(d.intrusion || d.alerts.some((a) => a.u !== 'later'))}
      <section class="card c4">${head('intrusions', t('intrusions'), 'intrusions', probeLegend())}<p class="big">${d.intrusions.length}<small>${recent ? when(recent.at) : t('noIntrusion')}</small></p><br>${hours()}</section>
      <section class="card c4">${head('alerts', t('alerts'), 'alerts')}<p class="big">${count(d.alerts.length)}</p><br>${d.alerts.length ? html`${split(c)}<br>${splitLegend(c)}` : unsure() ? html`<span class="pill">${t(unsure())}</span>` : html`<span class="pill good">${t('noAlerts')}</span>`}</section>
      <section class="card c4">${head('assets', t('assets'), 'assets')}<p class="big">${serverCount()}<small>${t('servers')}</small></p><br><div class="tiles">${serverTiles()}</div>${more(d.servers.length - MAX_TILES, 'assets')}</section>
      <section class="card c7">${head('list', t('todo'), 'alerts')}${d.alerts.length ? html`<ul class="rows">${d.alerts.slice(0, 4).map(alertRow)}</ul>${more(d.alerts.length - 4, 'alerts')}` : noAlerts()}</section>
      <section class="card c5">${head('globe', `${t('probes24')} · ${t('sources')}`, 'intrusions')}<p class="big">${d.probes}</p><br>${sources()}</section></div>`;
  },
  intrusions() {
    const x = d.intrusions.find((i) => i.id === ui.open) || d.intrusion || d.intrusions[0];
    const step = (s, i) => (d.interactive
      ? html`<button class="step" data-step="${i}" data-of="${x.id}" aria-pressed="${x.steps[i]}"><i><span>${i + 1}</span>${icon('check', 17, 2.4)}</i>${s}</button>`
      : html`<span class="step"><i><span>${i + 1}</span></i>${s}</span>`);
    const others = d.intrusions.filter((i) => i !== x);
    const top = x
      ? html`<section class="card hero intr c7"><div><div class="hero-line">${icon('heart', 36, 2, 'beat')}<h2>${t('heroIntrusion')}</h2></div><p>${story(x)}</p></div>${route(x)}<div class="facts"><span>${when(x.at)}</span><span><b>${x.ip}</b></span><span><b class="mono">${x.file}</b></span>${x.count > 1 ? html`<span><b>${t('times', { n: x.count })}</b></span>` : ''}</div></section>
         <section class="card c5">${head('list', t('steps'), '', d.interactive ? html`<span class="pill go-end${doneCount(x) === 4 ? ' good' : ''}">${doneCount(x)}/4</span>` : '')}<ol class="rows">${steps(x).map((s, i) => html`<li>${step(s, i)}</li>`)}</ol>${handOff(`intrusion:${x.id}`)}</section>
         ${others.length ? html`<section class="card c12">${head('intrusions', t('others'))}<ul class="rows">${others.map((i) => html`<li><button class="row" data-open="${i.id}"><i class="dot ${doneCount(i) === 4 ? 'good' : 'intr'}"></i><span class="grow"><b>${i.host}</b><span class="sub">${country(i.cc)} · ${i.ip}</span></span><span class="sub">${when(i.at)}</span>${d.interactive ? html`<span class="pill${doneCount(i) === 4 ? ' good' : ' intr'}">${doneCount(i)}/4</span>` : ''}</button></li>`)}</ul></section>` : ''}`
      : html`<section class="card hero safe c12"><div class="hero-line">${icon('okRing', 36, 2)}<h2>${t('noIntrusion')}</h2></div></section>`;
    return html`<div class="grid">${top}
      <section class="card c12">${head('intrusions', t('probes24'), '', probeLegend())}${hours(true)}</section>
      <section class="card c6">${head('intrusions', t('probes7'))}${days()}</section>
      <section class="card c6">${head('globe', t('sources'))}${sources()}</section>
      <section class="card c5">${head('file', t('decoys'))}${d.decoys.length ? html`<ul class="rows">${d.decoys.map((k) => html`<li class="row">${icon(DECOY_ICON[k.n], 26)}<span class="grow"><b>${t(k.n)}</b><span class="sub">${k.host}</span></span><span class="pill ${k.used ? 'intr' : ''}">${k.used ? t('dUsed') : k.hits ? `${t('probe')} ${t('times', { n: k.hits })}` : t('dQuiet')}</span></li>`)}</ul>` : html`<p class="muted">${t('none')}</p>`}</section>
      <section class="card c7">${head('list', t('recent'))}${eventRows()}</section></div>`;
  },
  alerts() {
    const lost = ui.missing === 'alert' ? 'noAlert' : ui.open && !alertById(ui.open) ? 'alertGone' : '';
    const notice = lost ? html`<section class="card c12 notice">${icon('okRing', 22)}<b>${t(lost)}</b></section>` : '';
    if (!d.alerts.length) return html`<div class="grid">${notice}<section class="card c12">${noAlerts()}</section></div>`;
    const c = countBy(d.alerts);
    const list = d.alerts.filter((a) => ui.urgency === 'all' || a.u === ui.urgency);
    const seg = (u, n) => html`<button class="seg" data-urgency="${u}" aria-pressed="${ui.urgency === u}">${t(u)} <span class="num">${n}</span></button>`;
    const byHost = Object.entries(Object.groupBy(d.alerts, (a) => a.host)).sort((a, b) => b[1].length - a[1].length).slice(0, MAX_HOSTS);
    const rows = byHost.map(([host, items]) => {
      const k = countBy(items);
      return html`<div class="stackrow"><span title="${host}">${host}</span><div class="stack" data-w="${(items.length / byHost[0][1].length) * 100}">${URGENCY.filter((u) => k[u]).map((u) => html`<i class="${u}" data-grow="${k[u]}" data-tip="${`${host}\n${t(u)} ${k[u]}`}"></i>`)}</div><b class="num">${items.length}</b></div>`;
    });
    return html`<div class="grid">${notice}<section class="card c5">${head('alerts', t('alerts'))}<p class="big">${d.alerts.length}</p><br>${split(c)}<br>${splitLegend(c)}</section>
      <section class="card c7">${head('assets', t('byServer'))}${rows}</section>
      <section class="card c12"><div class="segs">${seg('all', d.alerts.length)}${URGENCY.map((u) => seg(u, c[u]))}</div><br><ul class="rows">${list.map(alertRow)}</ul></section></div>`;
  },
  assets() {
    const open = d.servers.reduce((n, s) => n + s.open.length, 0);
    const stat = (ic, name, n) => html`<section class="card">${head(ic, name)}<p class="big">${n}</p></section>`;
    const door = (o) => {
      const a = alertById(o.a);
      return html`<div class="door ${a?.u || ''}"${a ? html` data-tip="${copy(a).title}"` : ''}>${icon(a ? 'open' : 'web', 18)}<span>${service(o.n)}</span><small class="num">${o.port}</small></div>`;
    };
    const houses = sortedServers().map(([s, st]) => {
      const decoys = d.decoys.filter((k) => k.host === s.id);
      const rest = s.open.slice(MAX_DOORS);
      return html`<article class="house ${st.cls}"><div class="doors">${s.open.slice(0, rest.length ? MAX_DOORS - 1 : MAX_DOORS).map(door)}${rest.length ? html`<div class="door" data-tip="${s.open.slice(MAX_DOORS - 1).map((o) => `${o.n.startsWith('p:') ? t(o.n) : o.n} ${o.port}`).join('\n')}">${icon('web', 18)}<span>+${rest.length + 1}</span></div>` : ''}</div><div class="room"><div class="room-top">${icon('assets', 22)}<b>${s.id}</b><span class="muted">${s.os || ''}</span><span class="pill ${st.cls}">${st.label}</span></div>
        ${serverGaps(s, st)}
        ${s.inside.length ? html`<h3>${t('insideOnly')}</h3><div class="chips">${s.inside.map((o) => html`<span class="chip">${icon('lock', 15)}${service(o.n)} <span class="num">${o.port}</span></span>`)}</div>` : ''}
        ${s.apps.length ? html`<h3>${t('running')}</h3><div class="chips">${s.apps.map((a) => html`<span class="chip">${icon('box', 15)}${a}</span>`)}</div>` : ''}
        ${decoys.length ? html`<h3>${t('decoys')}</h3><div class="chips">${decoys.map((k) => html`<span class="chip">${icon(DECOY_ICON[k.n], 15)}${t(k.n)}</span>`)}</div>` : ''}</div></article>`;
    });
    return html`<div class="grid"><div class="stats c12">${stat('assets', t('servers'), serverCount())}${stat('open', t('openDoors'), count(open))}${stat('globe', t('sites'), count(d.sites.length))}${stat('file', t('decoys'), d.decoys.length)}</div>
      <section class="card c12">${head('globe', t('assetMap'))}<div class="net">${icon('globe', 24)}${t('internet')}${d.intrusion ? html`<span class="pill intr">${icon('person', 15)}${t('attacker')} · ${country(d.intrusion.cc)}</span>` : ''}</div>${houses.length ? html`<div class="houses">${houses}</div>` : html`<div class="empty">${t(d.audit === 'running' || d.audit === 'failed' ? NO_RESULTS[d.audit] : 'noServers')}</div>`}</section>
      ${sourceGaps()}
      ${d.sites.length ? html`<section class="card c12">${head('web', t('sites'))}<div class="chips">${d.sites.map((x) => html`<span class="chip">${icon('web', 15)}${x}</span>`)}</div></section>` : ''}</div>`;
  },
  protection() {
    const n = d.laws.filter((s) => s !== null).length;
    const seg = ({ mode, key, off }) => html`<button class="seg" data-mode="${mode}" aria-pressed="${d.blocking.mode === mode}"${off ? ' disabled' : ''}>${t(key)}</button>`;
    const pending = d.actions.filter((a) => a.status === 'pending');
    const active = d.actions.filter((a) => a.status === 'active');
    const list = (ic, k, rows) => html`<section class="card c6">${head(ic, t(k), '', html`<b class="go-end num">${rows.length}</b>`)}${rows.length ? html`<div class="acts">${rows.map((a) => chat.action(a))}</div>` : html`<p class="muted">${t('none')}</p>`}</section>`;
    return html`<div class="grid"><section class="card c4"><div class="score">${gauge(d.score)}<b>${t('score')}</b><span class="muted">${t('checked', { n })}</span></div></section>
      <section class="card c8">${head('protection', t('sixAreas'))}${meters()}</section>
      ${gapLine(true)}
      <section class="card c12">${head('block', t('blocking'), '', d.interactive ? '' : html`<span class="pill go-end">${t('readOnly')}</span>`)}<div class="segs">${modes().map(seg)}</div>${modeHint()}</section>
      ${list('list', 'waiting', pending)}${list('block', 'blocked', active)}</div>`;
  },
  chat: () => (d.interactive ? chat.view(menu, modeMenu(), engineMenu()) : html`<section class="card"><div class="start"><i class="face">${mark(48, 'beat')}</i><h3>${t('chatOff')}</h3><div class="cmd"><pre class="mono">kyuu serve --dashboard --dashboard-interactive</pre></div></div></section>`),
};

/* ---------- Blocking and AI ---------- */
// kyuu.yaml sets the most permissive mode the console may choose.
const modes = () => {
  const order = Object.keys(MODES);
  const limit = d.blocking.enabled ? Math.max(0, order.indexOf(d.blocking.limit)) : 0;
  return order.map((mode, i) => ({ mode, key: MODES[mode], off: !d.interactive || i > limit }));
};
const modeHint = () => (d.interactive && modes().some((m) => m.off)
  ? html`<div class="cmd hint"><h3>${t('modeLimit')}</h3><pre class="mono">enforcement:\n  mode: auto</pre></div>` : '');
const modeMenu = () => menu('mode', html`${icon('protection', 17)}${t(MODES[d.blocking.mode] || 'mWatch')}`, t('blocking'), modes().map((m) => ({ attr: html`data-mode="${m.mode}"${m.off ? ' disabled' : ''}`, label: t(m.key), note: m.off ? 'kyuu.yaml' : '', on: d.blocking.mode === m.mode })));
const ENGINE_NAME = { 'claude-code': 'Claude Code', codex: 'Codex', antigravity: 'Antigravity', ollama: 'Ollama' };
const ENGINE_NOTE = { ready: 'aiReady', set: 'aiSet', missing: 'aiMissing', local: 'aiLocal', key: 'aiKey', none: 'aiNone' };
const engineName = (id) => ENGINE_NAME[id] || t(id === 'rules' ? 'aiRules' : 'aiApi');
const engineMenu = () => menu('engine', html`${icon('spark', 17)}${engineName(d.engine)}`, t('aiEngine'), d.engines.map((e) => ({ attr: html`data-engine="${e.id}"${e.state === 'missing' || e.state === 'key' ? ' disabled' : ''}`, label: engineName(e.id), note: t(ENGINE_NOTE[e.state]), on: e.id === d.engine })));
async function change(b, k) {
  if (k.verb) {
    await api(`enforcement/${encodeURIComponent(k.id)}/${k.verb}`, {});
    setHome(await api('home'));
  } else if (k.step) setHome(await api(`intrusions/${k.of}/steps/${k.step}`, { done: b.ariaPressed !== 'true' }));
  else if (k.engine) setHome(await api('settings/engine', { value: k.engine }));
  else {
    // Watch only drops every block, in effect or waiting.
    const lost = d.actions.filter((a) => a.status === 'active' || a.status === 'pending').length;
    if (k.mode === 'observe' && lost && !(await confirm(t('askWatch', { n: lost })))) return;
    setHome(await api('settings/blocking', { value: k.mode }));
  }
}
function confirm(text) {
  const box = $('ask');
  put(box, html`<form method="dialog"><h2>${text}</h2><div><button class="btn" value="yes">${t('switchTo')}</button><button class="btn quiet" value="">${t('cancel')}</button></div></form>`);
  box.returnValue = '';
  box.showModal();
  return new Promise((done) => { box.onclose = () => done(box.returnValue === 'yes'); });
}

/* ---------- Render ---------- */
const language = () => LANGS.find((l) => l.id === ui.lang);
function topBar() {
  put($('top'), html`<h1>${t(ui.page)}</h1>${ui.offline ? html`<span class="pill soon">${t('offline')}</span>` : ''}${ui.missing === 'page' ? html`<span class="pill">${t('noPage')}</span>` : ''}
    ${menu('lang', html`${icon('globe', 19)}<span>${language().name}</span>`, t('language'), LANGS.map((l) => ({ attr: html`data-lang="${l.id}" lang="${l.tag}"`, label: l.name, on: l.id === ui.lang })))}
    <button class="round" data-theme-toggle aria-label="${t('theme')}">${icon(ui.theme === 'dark' ? 'sun' : 'moon', 20)}</button>`);
}
function render() {
  tag = language().tag;
  t = makeT(ui.lang);
  ui.page = pick(location.hash.slice(1), PAGES, landing);
  document.documentElement.lang = tag;
  document.documentElement.dataset.theme = ui.theme;
  document.title = `${t(ui.page)} · KYUU`;
  document.body.dataset.page = ui.page;
  chat.bind(t, d);
  side();
  topBar();
  put($('page'), VIEWS[ui.page]());
  // The text box is new and holds the draft.
  composing = false;
  stale = 0;
  for (const el of document.querySelectorAll('[data-h]')) el.style.height = `${el.dataset.h}%`;
  for (const el of document.querySelectorAll('[data-w]')) el.style.width = `${el.dataset.w}%`;
  for (const el of document.querySelectorAll('[data-grow]')) el.style.flexGrow = el.dataset.grow;
  $('tip').hidden = true;
  if (ui.page === 'chat' && d.interactive) chat.toEnd($);
}
// Redraws after new data without moving the focus or the text being typed.
function repaint() {
  if (ui.page === 'chat' && d.interactive) {
    chat.bind(t, d);
    chat.repaint($);
    side();
    keepFocus(topBar);
    return;
  }
  keepFocus(render);
}
let composing = false; // an IME is at work in the text box
let stale = 0; // length of the sent text that is still at the start of the text box
// Redraws after a send. The text box stays, with its caret and any IME input, and loses only the text that was sent.
function drawSent() {
  repaint();
  const box = $('saybox');
  if (!box) return;
  stale = Math.max(0, box.value.length - chat.draft.length);
  dropStale();
  box.focus();
  chat.toEnd($);
  $('tip').hidden = true;
}
// A change to the text box breaks off what an IME is composing, so the sent text waits for the end of that.
function dropStale() {
  if (composing || !stale) return;
  $('saybox').setRangeText('', 0, stale);
  stale = 0;
}
function keepFocus(work, from = document.activeElement?.closest('button')) {
  const again = from && Object.entries(from.dataset).find(([n]) => n !== 'tip');
  work();
  if (again) document.querySelector(`button[data-${again[0].replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}="${CSS.escape(again[1])}"]`)?.focus({ preventScroll: true });
}
function side() {
  const open = d.intrusions.filter((x) => doneCount(x) < 4).length;
  const counts = { chat: chat.waiting(), intrusions: open, alerts: d.alerts.length, protection: chat.waitingElsewhere() };
  const tone = { chat: ' ask', intrusions: ' intr', alerts: '', protection: ' ask' };
  put($('side'), html`<div class="brand">${mark(34, `beat${d.intrusion ? ' fast' : ''}`)}<span class="word" role="img" aria-label="KYUU"></span></div><nav class="nav">${PAGES.map((p) => html`<a href="#${p}"${p === ui.page ? html` aria-current="page"` : ''}>${icon(p, 21)}<span>${t(p)}</span>${counts[p] ? html`<span class="count${tone[p]}">${counts[p]}</span>` : ''}</a>`)}</nav>`);
}

document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (e.target.closest('dialog')) return;
  const k = b?.dataset;
  const wasOpen = ui.menu;
  ui.menu = null;
  if (!b) { if (wasOpen) render(); return; }
  if (k.menu) ui.menu = wasOpen === k.menu ? null : k.menu;
  else if (k.hand) {
    b.disabled = true;
    if (!(await act(b, () => chat.hand(k.hand)))) { b.disabled = false; return; }
    if (ui.page === 'chat') render();
    location.hash = 'chat';
    return;
  }
  else if (k.lang) ui.lang = saved('kyuuLang', k.lang);
  else if ('themeToggle' in k) ui.theme = saved('kyuuTheme', ui.theme === 'dark' ? 'light' : 'dark');
  else if (k.open) { ui.open = ui.open === k.open ? null : k.open; ui.missing = ''; }
  else if (k.urgency) ui.urgency = k.urgency;
  else if (k.mode || k.engine || k.verb || k.step) {
    if (!(await act(b, () => change(b, k)))) return;
  }
  else if (k.copy) {
    await navigator.clipboard.writeText(alertById(k.copy)[k.part].join('\n'));
    showTip(b, t('copied'));
    return;
  }
  else {
    const drawn = await chat.click(k, (work) => act(b, work));
    if (drawn === false) return;
    if (drawn && ('send' in k || k.ask)) {
      if (wasOpen) render();
      drawSent();
      return;
    }
  }
  keepFocus(render, b);
});
document.addEventListener('keydown', async (e) => {
  if (e.key === 'Escape' && ui.menu) { ui.menu = null; render(); }
  if (e.target.id === 'saybox' && e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    if (await act(e.target, chat.send)) drawSent();
  }
});
document.addEventListener('input', (e) => {
  if (e.target.id === 'saybox') chat.draft = e.target.value.slice(stale);
});
document.addEventListener('compositionstart', () => { composing = true; });
document.addEventListener('compositionend', () => { composing = false; setTimeout(dropStale); });

function showTip(el, text) {
  const tip = $('tip');
  tip.textContent = text;
  tip.hidden = false;
  const r = el.getBoundingClientRect();
  const w = tip.offsetWidth;
  tip.style.left = `${Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8)}px`;
  tip.style.top = `${r.top - tip.offsetHeight - 8 < 8 ? r.bottom + 8 : r.top - tip.offsetHeight - 8}px`;
}
document.addEventListener('pointerover', (e) => {
  const el = e.target.closest('[data-tip]');
  if (el) showTip(el, el.dataset.tip);
  else $('tip').hidden = true;
});
addEventListener('hashchange', () => { ui.open = null; ui.missing = ''; render(); scrollTo(0, 0); });

/* ---------- Start ---------- */
let queued;
const soon = () => { clearTimeout(queued); queued = setTimeout(refresh, 300); };
function listen() {
  const live = new EventSource('/api/v1/stream');
  for (const kind of ['intrusion', 'enforcement_update', 'mission_progress', 'audit_complete', 'anomaly_wake', 'info']) live.addEventListener(kind, soon);
  live.addEventListener('chat', (e) => { chat.changed(JSON.parse(e.data).data).catch(soon); soon(); });
  live.addEventListener('connected', soon);
  live.onerror = soon;
}
setInterval(refresh, 60000);
async function start() {
  try {
    setHome(await api('home'));
    if (d.interactive) await chat.load();
  } catch (e) {
    console.warn(e);
    put($('page'), html`<section class="card empty">${reason(e.code)}</section>`);
    setTimeout(start, 5000);
    return;
  }
  render();
  listen();
}
start();
