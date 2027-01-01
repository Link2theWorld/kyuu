import { COPY_KEYS, REASONS, makeT, nameOf, setNames } from './i18n.js';
import { bindAbuse, report, reportEvent, updateAbuse, waitingReports } from './abuse.js';
import { createKeyForm, keyItem, offers, providerName } from './ai.js';
import { alertRow, alertsPage, alertsTrail } from './alertpage.js';
import { alertCopy, alertRows } from './alerts.js';
import { assetOpen, assetsPage, assetsTrail } from './assets.js';
import { ask, askOwner, askUndo } from './blocking.js';
import { badge, serverBadge, spoken } from './charts.js';
import { createChat } from './chat.js';
import { createCloudflare, stopped } from './cloudflare.js';
import { createDecoys, quiet, seeing, seeingAll } from './decoys.js';
import { watchDialog } from './dialog.js';
import { digestCard } from './digest.js';
import { createGuard, guardNote } from './guard.js';
import { createLine, firstHabit, habitButton } from './habit.js';
import { honeypotsName } from './honeypots.js';
import { html, put, renew } from './html.js';
import { icon, mark } from './icons.js';
import { doneCount, intrusionsPage, intrusionsTrail } from './intrusions.js';
import { QUESTION } from './keys.js';
import { createLabels, renameButton } from './labels.js';
import { askIgnore } from './ignore.js';
import { morph, still, turnTheme, watchFocus, zoom } from './motion.js';
import { api, auditButton, canAudit, command, copyNear, firstLang, firstLook, firstTheme, hideTrouble, inOrder, isNew, keepFocus, languages, loginTo, menu as choices, menuButton, missed, missedTitle, nameList, onNews, openIntrusion, pick, placeTrouble, planOn, saved, showTips, showTrouble, story, themes, undo, unsure, whyMissed } from './page.js';
import { protectionPage, protectionTrail, ring } from './protection.js';
import { addSite, createSearch, forgetSite } from './search.js';
import { createSettings, settingsPage, settingsTrail, upkeepAsks, upkeepNews } from './settings.js';
import { createMove, moveButton } from './move.js';
import { addButton, createServers, removeButton, samplePill, toMine, toSample, toShell } from './servers.js';
import { SITES, askPictures } from './sites.js';

const $ = (id) => document.getElementById(id);
const PAGES = ['overview', 'chat', 'intrusions', 'alerts', 'assets', 'protection'];
// The page about KYUU itself stands apart from the others, and only where KYUU can be changed.
const pages = () => (d.upkeep ? [...PAGES, 'settings'] : PAGES);
const URGENCY = ['now', 'soon', 'later'];
const MODES = { observe: 'mWatch', approve_only: 'mAsk', auto: 'mAuto' };
const MODE_SUB = { observe: 'mWatchSub', approve_only: 'mAskSub', auto: 'mAutoSub' };
// Links saved from the previous console.
const OLD_VIEWS = { topology: 'assets', defense: 'protection', findings: 'alerts', traps: 'intrusions', recon: 'intrusions' };
const MAX_TILES = 6;
const boot = document.body.dataset;

const ui = {
  lang: firstLang(),
  theme: firstTheme(),
  habit: firstHabit(), // click or type
  page: 'overview',
  path: [], // what of the page is open: a server and one group of things on it, for example
  urgency: 'all',
  span: 'hours', // of the probes
  find: '', // what a long list is searched for
  only: '', // the servers in this state
  host: '', // the alerts of this server
  open: null, // the attack whose requests are shown
  missing: boot.missing,
  menu: null,
  foreign: new Set(), // the login keys that the person does not know
  offline: '', // why the page has no new data: a key of the copy
  outcome: '', // what came of the check that just ended
};
// The page shown while the address has no #page, and what of it is open.
const landing = boot.open || boot.missing === 'alert' ? 'alerts' : OLD_VIEWS[new URLSearchParams(location.search).get('view')] || 'overview';
let t = makeT(ui.lang);
let d;

/* ---------- Data ---------- */
// Says why something is not possible. a is the enforcement action it is about.
const reason = (code, a) => t(REASONS[code] || 'xFailed', { host: a?.target_id, id: d?.identity, mode: t('mAsk') });
const begin = inOrder();
// The answer to an action is newer than every request before it.
function setHome(home, newest = begin()) {
  if (!newest()) return undefined;
  followCheck(home);
  d = { ...home, intrusion: openIntrusion(home) };
  setNames(d.servers);
  askPictures(d);
  return isNew(home);
}
// A check that the person asked for ends with what it changed.
let before; // the alerts when it began
function followCheck(home) {
  if (home.audits?.running) {
    before ??= new Set((d || home).alerts.map((a) => a.id));
    ui.outcome = '';
    return;
  }
  if (!before || !home.audits) return;
  const now = new Set(home.alerts.map((a) => a.id));
  const [more, less] = [[...now].filter((id) => !before.has(id)).length, [...before].filter((id) => !now.has(id)).length];
  before = undefined;
  if (home.audit === 'failed') return;
  ui.outcome = { more, less };
  setTimeout(() => { ui.outcome = ''; repaint(); }, 30000);
}
const outcome = () => ui.outcome && [t('auditDone'), ui.outcome.more && t('auditMore', { n: ui.outcome.more }), ui.outcome.less && t('auditLess', { n: ui.outcome.less }), !ui.outcome.more && !ui.outcome.less && t('auditSame')].filter(Boolean).join(' · ');
// Whether the data changed. undefined: too late, as an answer or as a failure.
async function load() {
  const newest = begin();
  let home;
  try {
    home = await api('home');
  } catch (e) {
    if (newest()) throw e;
    return undefined;
  }
  return setHome(home, newest);
}
// One request at a time: what happens during one is in the next. One that hangs, as after a sleep, holds up nothing.
let asking;
let since;
let next;
function refresh() {
  if (asking && Date.now() - since < 60000) return (next ||= asking.catch(() => {}).then(() => { next = undefined; return refresh(); }));
  since = Date.now();
  const mine = look().finally(() => { if (asking === mine) asking = undefined; });
  asking = mine;
  next = undefined;
  return mine;
}
async function look() {
  let changed;
  let offline = '';
  try {
    changed = await load();
    if (changed === undefined) return;
  } catch (e) {
    console.warn(e);
    offline = e.code === 'offline' ? 'offline' : 'noData'; // KYUU answers, and has no data
  }
  const was = ui.offline;
  ui.offline = offline;
  if (d && (changed || was !== offline || ui.page === 'overview' && shownAge !== age())) repaint();
  if (changed) {
    servers.update(t, d);
    guard.update(t, d);
    decoys.update(t, d);
    move.update(t, d);
    updateAbuse(t, d);
  }
}
// Runs a change the person asked for and shows the reason when the server refuses it.
async function act(el, work) {
  try {
    await work();
  } catch (e) {
    console.warn(e);
    showTrouble(el, reason(e.code, d.actions.find((a) => a.id === el.dataset.id)), t('dismiss'));
    return false;
  }
  hideTrouble();
  return true;
}

const servers = createServers($('ask'), {
  post: api,
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
    return d;
  },
  words: (code) => reason(code),
});

const guard = createGuard($('ask'), {
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
    return d;
  },
  look: () => refresh(),
  words: (code) => reason(code),
});

const decoys = createDecoys($('ask'), {
  post: api,
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
    return d;
  },
  words: (code) => reason(code),
});

const setHabit = (habit) => {
  ui.habit = saved('kyuuHabit', habit);
  repaint();
};
const move = createMove($('ask'), {
  habit: setHabit, ui,
  post: api,
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
    return d;
  },
  words: (code) => reason(code),
});

const cloudflare = createCloudflare($('ask'), {
  check: (body) => api('cloudflare', body),
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
    return d;
  },
  words: (code) => reason(code),
});

const labels = createLabels($('ask'), {
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
  },
  words: (code) => reason(code),
});

const search = createSearch($('ask'), {
  send: async (body) => {
    setHome(await api('sites', body));
    repaint();
    return d;
  },
  words: (code) => reason(code),
  // One site has news, and the rest of the page is as it was.
  redraw: (id, now) => {
    d.sites = d.sites.map((x) => (x.id === id ? { ...x, search: now } : x));
    repaint();
  },
});

const keyForm = createKeyForm($('ask'), {
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
  },
  words: (code) => reason(code),
});

const settings = createSettings($('ask'), {
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
    return d;
  },
  show: (home) => {
    if (home) setHome(home);
    if (ui.page === 'settings') repaint();
  },
  words: (code) => reason(code),
});

bindAbuse($('ask'), {
  send: async (path, body) => {
    const res = await api(path, body);
    if (res && 'generated_at' in res) {
      setHome(res);
      repaint();
    }
    return res;
  },
  reload: async () => {
    await refresh();
    return d;
  },
  words: (code) => reason(code),
});

const DECOY_ICON = { dEnv: 'file', dDoc: 'doc', dWeb: 'web', dKey: 'key', dLogin: 'key' };

/* ---------- Formatting ---------- */
const country = (cc) => (cc ? new Intl.DisplayNames([t.lang.tag], { type: 'region' }).of(cc) : t('unknownPlace'));
const minutes = (at) => Math.round((Date.now() - new Date(at)) / 6e4);
// Past or future, in the largest fitting unit.
const when = (at) => {
  const min = minutes(at);
  if (!min && Date.now() >= new Date(at)) return t('justNow');
  const f = new Intl.RelativeTimeFormat(t.lang.tag, { numeric: 'auto' });
  const n = Math.abs(min);
  const [size, unit] = n < 60 ? [1, 'minute'] : n < 1440 ? [60, 'hour'] : [1440, 'day'];
  return f.format(-Math.round(min / size), unit);
};
const copy = (a) => alertCopy(a, t.at, t);
const alertById = (id) => d.alerts.find((a) => a.id === id);
// What the person sees and what every number counts.
const rowsNow = () => alertRows(d.alerts, t.at, t);
// The question about the login keys is no weakness of a server.
const weaknesses = () => d.alerts.filter((a) => a.rule !== QUESTION);
const service = (n) => n.startsWith('p:') && COPY_KEYS.includes(n) ? t(n) : n;
const hourAt = (i) => new Intl.DateTimeFormat(t.lang.tag, { hour: 'numeric', minute: '2-digit' }).format(new Date().setMinutes(0, 0, 0) - (23 - i) * 36e5);
const dayAt = (i) => new Intl.DateTimeFormat(t.lang.tag, { weekday: 'short' }).format(Date.now() - (6 - i) * 864e5);
const countBy = (list) => Object.fromEntries(URGENCY.map((u) => [u, list.filter((a) => a.u === u).length]));
const head = (ic, title, to, extra = '') =>
  html`<div class="head">${icon(ic, 19)}<h2>${title}</h2>${extra}${to ? html`<a class="go" href="#${to}" aria-label="${title}">${icon('chev', 18)}</a>` : ''}</div>`;

const menu = (id, ...rest) => choices(ui.menu === id, id, ...rest);

// Without an AI, KYUU still does what its own rules can.
const withAI = () => d.engine !== 'rules';
const handOff = (what, label = t(withAI() ? 'askAI' : 'askKYUU'), cls = ' small') =>
  (d.interactive ? html`<button class="btn${cls}${withAI() ? '' : ' quiet'}" data-hand="${what}">${icon('chat', cls ? 18 : 20)}${label}</button>` : '');
const more = (n, page) => (n > 0 ? html`<a class="more-link" href="#${page}">${t('more', { n })}${icon('chev', 16)}</a>` : '');

const chat = createChat({
  api, icon, mark, copy, alertById, when, reason, still,
  offers: () => offers(t, d, engineName),
  menus: () => html`${modeMenu()}${engineMenu()}${modelMenu()}`,
  dialog: () => $('ask'),
  plan: (a) => html`${planOn(t, d, a, d.servers.some((s) => s.id === a.host) ? '' : a.host)}${undo(t, a)}`,
  again: () => auditButton(t, d, 'btn small') || command(t, 'audit', d.commands.audit),
  onChange: () => {
    morph(() => {
      if (ui.page === 'chat') chat.repaint($);
      side();
    });
  },
});

/* ---------- Charts. Sizes go in data-* and are applied after render, so the page needs no inline styles. ---------- */
function columns(values, { label, hits = [], tall = false }) {
  const max = Math.max(...values, 1);
  const cols = values.map((v, i) => {
    const tip = `${label(i)}\n${t('probe')} ${t('times', { n: v })}${hits[i] ? `\n${t('intrusion')} ${t('times', { n: hits[i] })}` : ''}`;
    return html`<div class="col${hits[i] ? ' hit' : ''}" data-tip="${tip}"><i data-h="${(v / max) * 88}"></i></div>`;
  });
  const hit = hits.reduce((n, x) => n + x, 0);
  const says = [`${t('probe')}: ${spoken(t, values, label)}`, hit && `${t('intrusion')}: ${t('times', { n: hit })}`].filter(Boolean).join('. ');
  return html`<div class="cols${tall ? ' tall' : ''}" role="img" aria-label="${says}">${cols}</div>`;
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

// How many of the six areas were checked, as long as some were not.
const areas = () => d.laws.filter((x) => x !== null).length;
const areasRead = () => (areas() > 0 && areas() < 6 ? html`<small class="muted">${t('checked', { n: areas() })}</small>` : '');
// The score is an average of the areas that were checked: with a high one, a server can still have something to fix now.
const verdict = () => (d.score < 80 ? ['soon', 'scoreLow']
  : d.intrusion ? ['intr', 'hacked']
    : d.alerts.some((a) => a.u === 'now') ? ['now', 'now']
      : unsure(d) ? ['', unsure(d)] : areas() < 6 ? ['', ''] : ['good', 'scoreHigh']);
const gauge = () => (d.score === null
  ? html`<div class="empty">${icon('protection', 44, 1.6)}${t('notChecked')}</div>`
  : ring(kit, html`<b>${num(d.score)}</b><span class="muted">/ 100</span>`, false));

/* ---------- Shared pieces ---------- */
function route(x) {
  return html`<div class="route">
    <div class="stop bad"><i>${icon('person', 26)}</i><b>${t('attacker')}</b><span>${x.from_server ? nameOf(x.from_server) : country(x.cc)}</span></div><div class="wire"></div>
    <div class="stop hit"><i>${icon('assets', 26)}</i><b>${nameOf(x.host)}</b><span>${t('server')}</span></div><div class="wire"></div>
    <div class="stop hit"><i>${icon(DECOY_ICON[x.decoy], 26)}</i><b>${t(x.decoy)}</b><span>${t(x.decoy === 'dLogin' ? 'dUsed' : 'touched')}</span></div></div>`;
}
function serverState(s) {
  const c = countBy(weaknesses().filter((a) => a.host === s.id));
  if (d.intrusions.some((x) => x.host === s.id && doneCount(x) < 4)) return { cls: 'intr', name: t('hacked'), label: t('hacked') };
  const u = URGENCY.find((k) => c[k]);
  const gap = s.why ? missName(s) : s.unread.length ? t('partly') : '';
  if (gap && (!u || u === 'later')) return { cls: 'miss', name: gap, label: gap };
  if (gap) return { cls: u, name: `${t(u)} · ${gap}`, label: `${t(u)} ${c[u]}` };
  return u ? { cls: u, name: t(u), label: `${t(u)} ${c[u]}` } : { cls: 'good', name: t('ok'), label: t('ok') };
}
const sources = () => {
  const max = d.sources[0].n;
  return html`<ul class="rank">${d.sources.map(({ cc, n }) => html`<li><span>${country(cc)}</span><b class="num">${n}</b><div class="track"><i data-w="${(n / max) * 100}"></i></div></li>`)}</ul>`;
};

// A decoy among the things of a page.
const decoy = (k) => html`<li class="thing${k.used ? ' intr' : ''}">${badge(DECOY_ICON[k.n], k.used ? 'intr' : '', 22)}<div><b>${t(k.n)}</b><span class="muted">${nameOf(k.host)}</span></div><span class="pill ${k.used ? 'intr' : ''}">${k.used ? t('dUsed') : k.hits ? `${t('probe')} ${t('times', { n: k.hits })}` : t('dQuiet')}</span></li>`;

// The levels are for quiet times.
const levelsLink = (cls = '') => (d.intrusion ? '' : html`<a class="${cls}" href="/levels">${icon('flag', 21)}<span>${t('levels')}</span></a>`);

// Intrusions of which every step is done.
const handled = () => html`<a href="#intrusions">${t('handledN', { n: d.intrusions.length })} · ${when(d.intrusions[0].at)}</a>`;
// What to say without an intrusion. Only a decoy that is used shows one.
const blind = () => !seeing(d);
const calm = () => quiet(t, d) || t(d.servers.length ? 'notWatching' : d.locked ? 'locked' : { running: 'firstCheck', failed: 'firstCheckFailed' }[d.audit] || 'noServers');
// When the last check was, which every number of the page is from.
const age = () => (!d.audits?.last ? '' : minutes(d.audits.last) < 1 ? t('auditedNow') : t('auditedAt', { time: when(d.audits.last) }));
let shownAge; // as the page has it
const facts = () => html`<p>${d.intrusions.length ? handled() : calm()}${age() && ` · ${age()}`}</p>`;
const count = (n) => n || (unsure(d) ? '–' : 0);
// A number that runs up as the page arrives.
const many = ({ n, capped }) => `${new Intl.NumberFormat(t.lang.tag).format(n)}${capped ? '+' : ''}`;
const num = (n) => (typeof n === 'number' ? html`<span data-n="${n}">${n}</span>` : n);
const nextCheck = (heading) => (canAudit(d) ? html`<div class="hero-foot">${auditButton(t, d, 'btn')}</div>` : command(t, 'audit', d.commands.audit, heading));
const auditWhy = () => (d.audit_why && d.audit_why !== 'other' ? t(`w:${d.audit_why}`) : '');
function hero() {
  const rows = rowsNow();
  const urgent = rows.filter((r) => r.u !== 'later').length;
  if (d.intrusion) {
    const x = d.intrusion;
    const go = d.interactive ? handOff(`incident:${x.incident}`, t('handleNow'), '') : html`<a class="btn" href="#intrusions">${t('handleNow')}</a>`;
    return html`<section class="card hero intr c8"><div><div class="hero-line">${icon('heart', 40, 2, 'beat')}<h2>${t('heroIntrusion')}</h2></div><p>${story(x, t)}</p></div>
      ${route(x)}<div class="hero-foot"><span class="muted">${when(x.at)} · ${x.ip}</span>${go}</div></section>`;
  }
  if (ui.offline) return html`<section class="card hero c8"><div><div class="hero-line">${icon('warn', 40, 2)}<h2>${t(ui.offline === 'offline' ? 'noConnection' : 'noData')}</h2></div><p>${t('dataFrom', { time: new Intl.DateTimeFormat(t.lang.tag, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(d.generated_at)) })}</p><p>${t(ui.offline === 'offline' ? 'startAgain' : 'triesOn')}</p></div></section>`;
  if (urgent) {
    const c = countBy(rows);
    // The rules of KYUU can fix few alerts. Without an AI the way is to what the person has to do.
    const go = d.interactive && withAI() ? handOff('fix', t('askAI'), '') : html`<a class="btn" href="#alerts${rows.length === 1 ? `/${rows[0].alerts[0].id}` : ''}">${t('seeAlerts')}</a>`;
    return html`<section class="card hero risk c8"><div><div class="hero-line">${icon('warn', 40, 2)}<h2>${t('heroRisk', { n: urgent })}</h2></div>${facts()}</div>
      <div>${split(c)}</div><div class="hero-foot">${splitLegend(c)}${go}</div></section>`;
  }
  if (d.audit === 'running') return html`<section class="card hero safe c8"><div class="hero-line">${icon('assets', 40, 2, 'beat')}<h2>${t('firstCheck')}</h2></div></section>`;
  if (d.audit === 'failed') {
    return html`<section class="card hero risk c8"><div><div class="hero-line">${icon('warn', 40, 2)}<h2>${t('firstCheckFailed')}</h2></div>${auditWhy() || canAudit(d) ? html`<p>${auditWhy() || t('inTerminal')}</p>` : ''}</div>${nextCheck(t('seeWhy'))}</section>`;
  }
  if (missed(d).length) return missedHero();
  if (!d.servers.length && d.locked) return html`<section class="card hero safe c8"><div><div class="hero-line">${icon('lock', 40, 2)}<h2>${t('locked')}</h2></div><p>${t('lockedSub')}</p></div></section>`;
  if (!d.servers.length) {
    return html`<section class="card hero safe c8"><div class="hero-line">${icon('assets', 40, 2)}<h2>${t('noServers')}</h2></div>${d.audit || d.setup ? html`<div class="ways">
      <div><h3>${icon('assets', 22)}${t('connect')}</h3><p>${t('connectSub')}</p><div class="acts-line">${addButton(t, d, 'btn') || command(t, 'init', d.commands.init)}${moveButton(t, d, 'btn quiet')}</div></div>
      <div><h3>${icon('flag', 22)}${t('levels')}</h3><p>${t('levelsSub')}</p><a class="btn quiet" href="/levels">${t('play')}</a></div></div>${toSample(t, d)}` : command(t, 'audit', d.commands.audit)}</section>`;
  }
  return html`<section class="card hero safe c8"><div><div class="hero-line">${icon('okRing', 40, 2)}<h2>${t(d.alerts.length ? 'heroCalm' : areas() < 6 || !seeingAll(d) || d.servers.some((s) => s.unread.length) ? 'noAlerts' : 'heroSafe')}</h2></div>${facts()}</div>
    <div class="tiles">${serverTiles()}</div></section>`;
}
// Servers with the worst problem first.
const RANK = { intr: 0, now: 1, soon: 2, miss: 3, later: 4, good: 5 };
const sortedServers = () => d.servers.map((s) => [s, serverState(s)]).sort((a, b) => RANK[a[1].cls] - RANK[b[1].cls]);
const serverTiles = () =>
  sortedServers().slice(0, MAX_TILES).map(([s, st]) => html`<a class="tile" href="#assets/${encodeURIComponent(s.id)}"><span class="tile-top">${s.provider ? serverBadge(t, s, '') : icon('assets', 24)}<i class="dot ${st.cls}"></i></span><b>${nameOf(s.id)}</b><span class="sub muted">${st.name}</span></a>`);
const noAlerts = () => (unsure(d)
  ? html`<div class="empty">${t(unsure(d))}</div>`
  : html`<div class="empty">${icon('okRing', 44, 1.6)}${t('noAlerts')}</div>`);
const scorePill = () => {
  if (d.score === null) return '';
  const [tone, key] = verdict();
  return html`${key ? html`<span class="pill ${tone}">${t(key)}</span>` : ''}${areasRead()}`;
};
// Who tried in the last 24 hours, by what noticed it.
function tries() {
  const pots = d.honeypots?.servers.some((s) => !s.refused) && d.honeypots;
  const all = [
    !blind() && { cls: 'probe', n: d.probes, name: t('touched'), href: '#intrusions' },
    pots && { cls: 'work', n: pots.records, name: honeypotsName(t), href: '#intrusions/honeypots' },
    stopped(t, d) && { cls: 'good', ...stopped(t, d), href: `#assets/${SITES}` },
  ].filter(Boolean);
  // Whoever tried a fake login is not among the probes.
  const lately = (list) => list.filter((x) => minutes(x.at) < 24 * 60).length;
  const used = Math.max(lately(d.intrusions), lately(d.events.filter((e) => e.kind === 'intrusion')));
  if (used) all.unshift({ cls: 'intr', n: used, name: t('usedDecoy'), href: '#intrusions' });
  const total = { n: all.reduce((n, x) => n + x.n, 0), capped: all.some((x) => x.capped) };
  return html`<p class="big">${all.length ? many(total) : '–'}</p>${total.n ? html`<br><div class="split">${all.filter((x) => x.n).map((x) => html`<i class="${x.cls}" data-grow="${x.n}" data-tip="${`${x.name} ${many(x)}`}"></i>`)}</div>` : ''}
    <ul class="rows">${all.map((x) => html`<li><a class="row" href="${x.href}"><i class="dot ${x.cls}"></i><span class="grow">${x.name}</span><b class="num">${many(x)}</b></a></li>`)}${blind() ? html`<li class="row"><i class="dot miss"></i><span class="grow muted">${quiet(t, d) || t('uNoTrap')}</span></li>` : ''}</ul>${d.sources.length ? sources() : ''}`;
}

/* ---------- What the last check did not read ---------- */
// Without its open ports, the rest of a server was read.
const missName = (s) => t(firstLook(d, s) ? 'firstCheck' : s.why === 'ports' ? 'partly' : 'missed');
const serverCount = () => (d.servers.some((s) => s.why) ? `${d.checked}/${d.servers.length}` : count(d.servers.length));
function missedHero() {
  const list = missed(d);
  if (list.every((m) => firstLook(d, m))) return html`<section class="card hero safe c8"><div><div class="hero-line">${icon('assets', 40, 2, 'beat')}<h2>${missedTitle(t, d)}</h2></div>${facts()}</div><div class="tiles">${serverTiles()}</div></section>`;
  return html`<section class="card hero risk c8"><div class="hero-line">${icon('warn', 40, 2)}<h2>${missedTitle(t, d)}</h2></div>
    <div><div class="tiles">${list.slice(0, MAX_TILES).map((m) => html`<a class="tile" href="#assets${m.kind ? '' : `/${encodeURIComponent(m.id)}`}"><span class="tile-top">${icon(m.kind ? 'globe' : 'assets', 24)}<i class="dot miss"></i></span><b>${nameOf(m.id)}</b><span class="sub muted">${whyMissed(t, d, m)}</span></a>`)}</div>${more(list.length - MAX_TILES, 'assets')}</div>
    ${nextCheck(d.audit ? '' : t('seeWhy'))}</section>`;
}
// One line with what the numbers above it leave out. The status card names the misses unless it has something urgent.
function gapLine(names) {
  // A server whose ports alone were not read is among the others.
  const hosts = nameList(t, missed(d).filter((m) => !(m.why === 'ports' && m.unread?.length) && !firstLook(d, m)));
  const partly = d.servers.filter((s) => s.unread.length);
  const text = [
    names && (d.audit === 'failed' ? [t('firstCheckFailed'), auditWhy()].filter(Boolean).join(' · ') : hosts && t('uMissed', { hosts })),
    partly.length && t('unreadOn', { n: partly.length }),
  ].filter(Boolean).join(' · ');
  const to = partly.length === 1 && !(names && hosts) ? `/${encodeURIComponent(partly[0].id)}/unread` : '';
  return text ? html`<a class="gaps c12" href="#assets${to}">${text}${icon('chev', 16)}</a>` : '';
}

/* ---------- Pages ---------- */
// What the pages share. They are drawn from it, each in its own file.
const kit = {
  get t() { return t; }, get d() { return d; }, ui, urgencies: URGENCY, reason, pages: () => pages(),
  country, when, hourAt, dayAt, copy, alertById, service, num, countBy, rowsNow, weaknesses, head, more, handOff, withAI, noAlerts, gapLine,
  verdict, areasRead, many, hours, days, probeLegend, sources, route, decoy, blind, calm, serverState, sortedServers, missName,
  alertRow: (r) => alertRow(kit, r),
  engineName: (id) => engineName(id),
  action: (a) => chat.action(a),
  modes: () => modes(), modeSub: () => MODE_SUB[d.blocking.mode] || 'mAskSub', modeHint: () => modeHint(),
};
// The names of the open levels of a page, from the outside to the inside. An address that leads nowhere has none.
const TRAILS = { intrusions: intrusionsTrail, alerts: alertsTrail, assets: assetsTrail, protection: protectionTrail, settings: settingsTrail };
const trail = () => attempt(() => TRAILS[ui.page]?.(kit, ui.path), () => []) || [];
/* ---------- Pages ---------- */
const VIEWS = {
  overview() {
    const rows = rowsNow();
    const c = countBy(rows);
    const recent = d.intrusions[0];
    shownAge = age();
    return html`<div class="grid${ui.offline ? ' old' : ''}">${hero()}
      <a class="card c4" href="#protection"><div class="score">${gauge()}<b>${t('score')}</b>${scorePill()}</div></a>
      ${gapLine(d.intrusion || d.alerts.some((a) => a.u !== 'later'))}${guardNote(kit)}${upkeepNews(kit)}${digestCard(kit)}${upkeepAsks(kit)}
      <section class="card c4">${head('intrusions', t('intrusions'), 'intrusions', blind() ? '' : probeLegend())}<p class="big">${blind() && !recent ? '–' : num(d.intrusions.length)}<small>${recent ? `${when(recent.at)}${d.intrusion ? '' : ` · ${t('settled')}`}` : blind() && !d.servers.length ? t('notChecked') : calm()}</small></p>${blind() ? '' : html`<br>${hours()}`}</section>
      <section class="card c4">${head('alerts', t('alerts'), 'alerts')}<p class="big">${num(count(rows.length))}</p><br>${rows.length ? html`${split(c)}<br>${splitLegend(c)}` : unsure(d) ? html`<span class="pill">${t(unsure(d))}</span>` : html`<span class="pill good">${t('noAlerts')}</span>`}</section>
      <section class="card c4">${head('assets', t('assets'), 'assets')}<p class="big">${num(serverCount())}<small>${t('servers')}</small></p><br><div class="tiles">${serverTiles()}</div>${more(d.servers.length - MAX_TILES, 'assets')}</section>
      <section class="card c7">${head('list', t('todo'), 'alerts')}${rows.length ? html`<ul class="rows">${rows.slice(0, 4).map(kit.alertRow)}</ul>${more(rows.length - 4, 'alerts')}` : noAlerts()}</section>
      <section class="card c5">${head('globe', t('probes24'))}${tries()}</section></div>${levelsLink('more-link')}`;
  },
  intrusions: () => intrusionsPage(kit, ui.path),
  alerts: () => alertsPage(kit, ui.path),
  assets: () => assetsPage(kit, ui.path),
  protection: () => protectionPage(kit, ui.path),
  settings: () => settingsPage(kit, ui.path, reason),
  chat: () => (d.interactive ? chat.view() : html`<section class="card"><div class="start"><i class="face">${mark(48, 'beat')}</i><h3>${t('chatOff')}</h3>${command(t, 'serve', d.commands.serve)}</div></section>`),
};

/* ---------- Blocking and AI ---------- */
// kyuu.yaml sets the most permissive mode the console may choose.
const modes = () => {
  const order = Object.keys(MODES);
  const limit = Math.max(0, order.indexOf(d.blocking.limit));
  return order.map((mode, i) => ({ mode, key: MODES[mode], off: !d.interactive || i > limit }));
};
const modeHint = () => (d.interactive && modes().every((m) => m.off || m.mode === 'observe')
  ? html`<details data-fold="mode"><summary>${t('modeLimit')}</summary><pre class="mono">enforcement:\n  mode: approve_only</pre></details>` : '');
const modeMenu = () => menu('mode', html`${icon('protection', 17)}${t(MODES[d.blocking.mode] || 'mWatch')}`, t('blocking'), modes().map((m) => ({ attr: html`data-mode="${m.mode}"${m.off ? ' disabled' : ''}`, label: t(m.key), note: m.off ? 'kyuu.yaml' : '', on: d.blocking.mode === m.mode })));
const ENGINE_NAME = { 'claude-code': 'Claude Code', codex: 'Codex', antigravity: 'Antigravity', ollama: 'Ollama' };
const ENGINE_NOTE = { ready: 'aiReady', set: 'aiSet', missing: 'aiMissing', local: 'aiLocal', key: 'aiKey', none: 'aiNone' };
const engineName = (id) => ENGINE_NAME[id] || t(id === 'rules' ? 'aiRules' : 'aiApi');
const engineMenu = () => menu('engine', html`${icon('spark', 17)}${engineName(d.engine)}`, t('aiEngine'), d.engines.map((e) => ({ attr: html`data-engine="${e.id}"${e.state === 'missing' || e.state === 'key' ? ' disabled' : ''}`, label: engineName(e.id), note: providerName(e.provider) || t(ENGINE_NOTE[e.state]), on: e.id === d.engine })).concat(keyItem(t, d)));
// The models of the AI in use. KYUU chooses how long they think, for each task.
function modelMenu() {
  const e = d.engines.find((x) => x.id === d.engine);
  if (!e?.models) return '';
  const used = e.model || '';
  const name = (m) => m.name || t('aiDefault');
  return menu('model', html`${icon('gauge', 17)}${name(e.models.find((m) => m.id === used) || { name: used })}`, t('aiModel'), e.models.map((m) => ({ attr: html`data-model="${m.id}"`, label: name(m), on: m.id === used })));
}
// The alert that is open can be gone with the last of its keys. Its page stays open while another server has one.
async function claim(fingerprint) {
  const [open] = ui.path;
  const row = rowsNow().find((r) => r.alerts.some((a) => a.id === open));
  setHome(await api('trust', { fingerprint }));
  const left = row?.alerts.find((a) => alertById(a.id));
  if (left && ui.path[0] === open && !alertById(open)) history.replaceState(null, '', `#alerts/${left.id}`);
}
// It returns false when the person thought better of it.
async function change(b, k) {
  if ('audit' in k) setHome(await api('audits', {}));
  else if ('owner' in k) {
    const sent = await askOwner(t, $('ask'), k.owner);
    if (sent) setHome(await api('enforcement/owners', sent));
  } else if (k.abuse) {
    const next = await report(t, d, $('ask'), k);
    if (next) setHome(next);
  } else if (k.verb) {
    const sent = k.verb === 'rollback' ? await askUndo(t, $('ask')) : {};
    if (!sent) return false;
    await api(`enforcement/${encodeURIComponent(k.id)}/${k.verb}`, sent);
    await load();
  } else if (k.block) {
    setHome(await api(`intrusions/${k.block}/block`, {}));
  } else if (k.restore) setHome(await api('alerts/restore', { ids: k.restore.split(' ') }));
  else if (k.step) setHome(await api(`intrusions/${k.of}/steps/${k.step}`, { done: b.ariaPressed !== 'true' }));
  else if (k.apart) setHome(await api(`intrusions/${k.apart}/apart`, { done: k.on === '1' }));
  else if (k.mine) await claim(k.mine);
  else if (k.upkeep) await settings.click(k.upkeep);
  else if (k.engine) setHome(await api('settings/engine', { value: k.engine }));
  else if ('model' in k) setHome(await api('settings/model', { value: k.model }));
  else if (k.hold) setHome(await api('settings/hold', { value: k.hold }));
  else {
    // Watch only drops every block, in effect or waiting.
    const lost = d.blocking.active + d.blocking.waiting;
    if (k.mode === 'observe' && lost && !(await ask($('ask'), t('askWatch', { n: lost }), [['yes', t('switchTo')], ['', t('cancel')]]))) return false;
    setHome(await api('settings/blocking', { value: k.mode }));
  }
  return undefined;
}

/* ---------- Render ---------- */
// What cannot be drawn leaves the rest of the console in place.
function attempt(work, otherwise) {
  try {
    return work();
  } catch (e) {
    console.error(e);
    return otherwise();
  }
}
const stuck = (title, sub = '') => html`<section class="card c12"><div class="empty stuck" role="alert">${icon('warn', 44, 1.6)}<span>${title}</span>${sub ? html`<small class="muted">${sub}</small>` : ''}<button class="btn small" data-retry>${t('retryNow')}</button></div></section>`;
function addControl() {
  if (ui.page === 'assets') {
    const open = assetOpen(d, ui.path);
    if (open) {
      const site = open[0] === 'site' && d.sites.find((x) => x.id === open[1]);
      return html`${renameButton(t, d, ...open)}${site ? forgetSite(t, d, site) : open[0] === 'server' ? removeButton(t, d, open[1]) : ''}`;
    }
    if (trail().length) return '';
    const items = [];
    if (d.setup) items.push({ attr: html`data-server=""`, label: t('server') });
    if (d.cf_setup) items.push({ attr: html`data-cloudflare=""`, label: 'Cloudflare' });
    if (d.takes_site) items.push(addSite(t));
    return html`${moveButton(t, d, 'round')}${items.length ? menu('add', html`${icon('plus', 19)}<span>${t('add')}</span>`, t('add'), items) : ''}`;
  }
  // Without a server the overview has a card for it, and the other pages have nothing to show.
  const empty = !d.servers.length && ['intrusions', 'alerts', 'protection'].includes(ui.page) && !trail().length;
  return empty || ui.page === 'overview' && d.servers.length ? addButton(t, d, 'round') : '';
}
// The way back leads one level up.
function back(names) {
  if (!names.length) return '';
  const up = [ui.page, ...ui.path.slice(0, names.length - 1)].map(encodeURIComponent).join('/');
  const name = names.at(-2) ?? t(ui.page);
  return html`<a class="round back" href="#${up}" aria-label="${name}">${icon('chev', 20, 2.2)}<span>${name}</span></a>`;
}
function topBar() {
  const names = trail();
  renew($('top'), html`${back(names)}<h1 tabindex="-1">${names.at(-1) ?? t(ui.page)}</h1>${ui.offline ? html`<span class="pill soon">${t(ui.offline)}</span>` : ''}${ui.missing === 'page' ? html`<span class="pill">${t('noPage')}</span>` : ''}
    ${samplePill(t, d)}${toMine(t, d, 'round')}
    ${addControl()}
    ${ui.page === 'overview' || (ui.page === 'alerts' && !names.length) ? auditButton(t, d, 'round') : ''}${ui.outcome ? html`<span class="pill" role="status">${icon('check', 15, 2.2)}${outcome()}</span>` : ''}
    ${habitButton(t, ui)}${languages(t, ui.menu === 'lang')}${themes(t, ui.theme)}${d.upkeep && ui.page === 'overview' ? html`<a class="round to-settings" href="#settings" aria-label="${t('settings')}">${icon('settings', 20)}</a>` : ''}`);
  line.draw(inTerminal());
}
// The command of a terminal that shows what the page does, or does what its button does, and how the page writes it.
function inTerminal() {
  const [open] = ui.path;
  const kyuu = d.commands.audit.replace(/ audit$/, '');
  const same = {
    overview: 'audit',
    alerts: open && alertById(open) ? `show ${open}` : 'show',
    protection: { waiting: 'enforce list --pending', blocked: 'enforce list --active', owners: 'enforce owners', reports: 'abuse list' }[open] || 'enforce status',
    assets: open ? '' : d.setup && 'move',
  }[ui.page];
  const ssh = ui.page === 'assets' && loginTo(d, open)?.ssh;
  return same ? [`${kyuu} ${same}`, `kyuu ${same}`] : ssh && [ssh, ssh];
}
// What the command line can do. Each is what a button does.
const LINE = {
  go: (page) => { location.hash = page; return false; },
  audit: () => change($('line'), { audit: '' }),
  show: (id) => { location.hash = `${alertById(id) ? 'alerts' : 'assets'}/${encodeURIComponent(id)}`; return false; },
  fix: async (id) => {
    await chat.hand(id);
    if (ui.page === 'chat') repaint();
    location.hash = 'chat';
    return false;
  },
  ssh: async (id) => {
    const { ssh } = loginTo(d, id);
    await navigator.clipboard.writeText(ssh);
    return { copied: ssh };
  },
  approve: (id) => change($('line'), { verb: 'approve', id }),
  deny: (id) => change($('line'), { verb: 'deny', id }),
  rollback: (id) => change($('line'), { verb: 'rollback', id }),
  owners: async (address) => setHome(await api('enforcement/owners', { address })),
  mode: (mode) => change($('line'), { mode }),
  move: () => { move.open(t, d, ''); return false; },
  add: () => { servers.open(t, d, ''); return false; },
  ask: async (text) => {
    const draft = chat.draft;
    chat.draft = text;
    try {
      await chat.send();
    } finally {
      chat.draft = draft;
    }
    if (ui.page === 'chat') drawSent();
    location.hash = 'chat';
    return false;
  },
  click: () => { setHabit('click'); return false; },
};
const line = createLine($('line'), kit, async (word, what) => {
  let said;
  try {
    said = await LINE[word](what);
  } catch (e) {
    throw Object.assign(e, { words: reason(e.code, d.actions.find((a) => a.id === what)) });
  }
  if (said !== false) repaint();
  return said;
});
const parts = (address) => address.split('/').map((x) => { try { return decodeURIComponent(x); } catch { return x; } });
let onShow; // the address that was drawn last
function render() {
  t = makeT(ui.lang);
  const address = location.hash.slice(1);
  const [page, ...path] = parts(address);
  ui.page = pick(page, pages(), landing);
  ui.path = ui.page === page ? path : landing === 'alerts' && boot.open ? [boot.open] : [];
  const arriving = address !== onShow;
  onShow = address;
  morph(() => draw(arriving), arriving);
}
function draw(arriving) {
  const tabs = arriving ? undefined : document.querySelector('.tabs')?.scrollLeft;
  document.documentElement.lang = t.lang.tag;
  document.documentElement.dataset.theme = ui.theme;
  document.body.dataset.page = ui.page;
  // The title and the pages use what these know.
  chat.bind(t, d);
  settings.bind(t, d);
  search.bind(t, d);
  updateAbuse(t, d);
  document.title = `${trail().at(-1) ?? t(ui.page)} · KYUU`;
  attempt(side, plainSide);
  attempt(topBar, plainTop);
  attempt(() => {
    put($('page'), VIEWS[ui.page]());
    if (ui.page === 'chat' && d.interactive) chat.toEnd($);
  }, () => put($('page'), stuck(t('notDrawn'))));
  // The text box is new and holds the draft.
  composing = false;
  stale = 0;
  document.querySelectorAll('[data-h]').forEach((el, i) => {
    el.style.height = `${el.dataset.h}%`;
    el.style.animationDelay = `${i * 12}ms`;
  });
  for (const el of document.querySelectorAll('[data-w]')) el.style.width = `${el.dataset.w}%`;
  for (const el of document.querySelectorAll('[data-grow]')) el.style.flexGrow = el.dataset.grow;
  showTab(tabs);
  $('tip').hidden = true;
  placeTrouble();
}
// On a phone the filters are wider than the screen. The chosen one is in sight, until the person moves the row.
function showTab(left) {
  const row = document.querySelector('.tabs');
  const on = row?.querySelector('[aria-current]');
  if (on) row.scrollLeft = left ?? on.getBoundingClientRect().left - row.getBoundingClientRect().left - (row.clientWidth - on.offsetWidth) / 2;
}
// A person without a mouse goes on from the title of a page that is new.
const toTitle = () => document.querySelector('#top h1')?.focus({ preventScroll: true });
// Redraws after new data without moving the focus or the text being typed.
function repaint(from) {
  const box = document.activeElement;
  if (box?.id === 'find') {
    if (composing) return undefined; // the end of it redraws
    const caret = box.selectionStart;
    render();
    $('find')?.focus({ preventScroll: true });
    $('find')?.setSelectionRange(caret, caret);
    return undefined;
  }
  if (ui.page !== 'chat' || !d.interactive || !$('log')) return keepFocus(render, from);
  return morph(() => keepFocus(() => {
    chat.bind(t, d);
    attempt(() => chat.repaint($), () => put($('page'), stuck(t('notDrawn'))));
    attempt(side, plainSide);
    attempt(topBar, plainTop);
    placeTrouble();
  }, from));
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
const navLink = (p, count = '') => html`<a href="#${p}"${p === ui.page ? html` aria-current="page"` : ''}>${icon(p, 21)}<span>${t(p)}</span>${count}</a>`;
const putSide = (links, fast = '') => put($('side'), html`<div class="brand">${mark(34, `beat${fast}`)}<span class="word" role="img" aria-label="KYUU"></span></div><nav class="nav">${links}</nav>`);
// The ways to the other pages, without any data.
const plainSide = () => putSide(PAGES.map((p) => navLink(p)));
const plainTop = () => renew($('top'), html`<h1 tabindex="-1">${t(ui.page)}</h1>${waiting ? html`<span class="pill" role="status">${icon('again', 14, 2.2, 'turn')}${t('reading')}</span>` : ''}`);
function side() {
  const open = d.incidents.filter((i) => !i.handled).length;
  const counts = { chat: chat.waiting(), intrusions: open, alerts: rowsNow().length, protection: chat.waitingElsewhere() + waitingReports(d) };
  const tone = { chat: ' ask', intrusions: ' intr', alerts: '', protection: ' ask' };
  putSide(html`${PAGES.map((p) => navLink(p, counts[p] ? html`<span class="count${tone[p]}">${counts[p]}</span>` : ''))}${levelsLink()}${d.upkeep ? html`<a class="to-settings" href="#settings"${ui.page === 'settings' ? html` aria-current="page"` : ''}>${icon('settings', 21)}<span>${t('settings')}</span>${d.upkeep.release ? html`<span class="count">1</span>` : ''}</a>` : ''}`, d.intrusion ? ' fast' : '');
}

document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (e.target.closest('dialog')) return;
  const k = b?.dataset;
  if (b && 'close' in k) { hideTrouble(); return; }
  if (b && 'retry' in k) {
    b.disabled = true;
    if (onShow === undefined) await start();
    else {
      await refresh();
      repaint(b);
    }
    if (document.activeElement === document.body) toTitle();
    return;
  }
  const from = menuButton(b) || b; // the entries of a menu go away with it
  const wasOpen = ui.menu;
  ui.menu = null;
  if (!b) { if (wasOpen) repaint(); return; }
  if (k.menu) ui.menu = wasOpen === k.menu ? null : k.menu;
  else if (k.hand) {
    b.disabled = true;
    if (!(await act(b, () => chat.hand(k.hand)))) { b.disabled = false; return; }
    if (ui.page === 'chat') repaint();
    location.hash = 'chat';
    return;
  }
  else if (k.see) {
    location.hash = `intrusions/${k.see}`;
    return;
  }
  else if (k.habit) ui.habit = saved('kyuuHabit', k.habit);
  else if (k.lang) ui.lang = saved('kyuuLang', k.lang);
  else if ('themeToggle' in k) {
    turnTheme();
    ui.theme = saved('kyuuTheme', ui.theme === 'dark' ? 'light' : 'dark');
  }
  else if ('server' in k) {
    if (wasOpen) repaint(from);
    servers.open(t, d, k.server, k.act);
    return;
  } else if (k.ignore) {
    if (wasOpen) repaint();
    askIgnore(t, $('ask'), k.ignore.split(' '), {
      send: async (body) => {
        setHome(await api('alerts/ignore', body));
        repaint();
      },
      words: (code) => reason(code),
    });
    return;
  } else if ('guard' in k) {
    if (wasOpen) repaint();
    guard.open(t, d, k.guard);
    return;
  } else if ('decoys' in k) {
    if (wasOpen) repaint();
    decoys.open(t, d, k.decoys, k.act);
    return;
  } else if ('move' in k) {
    if (wasOpen) repaint();
    if (k.act === 'back') {
      b.disabled = true;
      if (await act(b, async () => setHome(await api('servers/fail2ban', { ids: [k.move], do: 'return', lang: t.lang.id })))) repaint();
      else b.disabled = false;
      return;
    }
    move.open(t, d, k.move, k.act);
    return;
  } else if (k.label) {
    if (wasOpen) repaint(from);
    labels.open(t, d, k.label, k.id);
    return;
  } else if ('cloudflare' in k) {
    if (wasOpen) repaint(from);
    cloudflare.open(t, d);
    return;
  } else if (k.find) {
    if (wasOpen) repaint(from);
    await act(b, () => search.click(k));
    return;
  } else if ('apikey' in k) {
    repaint(from);
    keyForm.open(t, d);
    return;
  } else if (k.shell) {
    toShell(k.shell);
    return;
  }
  else if (k.reportEvent) {
    reportEvent(t, d, $('ask'), k.reportEvent);
    return;
  }
  else if (k.abuse === 'prepare' || k.abuse === 'mail') {
    if (b.ariaDisabled !== 'true') report(t, d, $('ask'), k);
    return;
  }
  else if (k.open) ui.open = ui.open === k.open ? null : k.open;
  else if (k.foreign) ui.foreign.delete(k.foreign) || ui.foreign.add(k.foreign);
  else if (k.urgency) ui.urgency = ui.urgency === k.urgency ? 'all' : k.urgency;
  else if (k.span) ui.span = k.span;
  else if ('only' in k) ui.only = ui.only === k.only ? '' : k.only;
  else if (k.host) ui.host = ui.host === k.host ? '' : k.host;
  else if (k.mode || k.engine || 'model' in k || k.verb || k.step || k.block || k.restore || k.apart || k.abuse || k.mine || k.upkeep || k.hold || 'audit' in k || 'owner' in k) {
    if (b.ariaDisabled === 'true' || !(await act(b, () => change(b, k)))) return;
  }
  else if (k.copy) {
    await copyNear(b, t);
    return;
  }
  else {
    const drawn = await chat.click(k, (work) => act(b, work));
    if (drawn === false) return;
    if (drawn && ('send' in k || k.ask)) {
      drawSent();
      return;
    }
  }
  if (k.lang || 'themeToggle' in k) keepFocus(render, from);
  else repaint(from);
});
// Up and down go through a menu, and open one that is closed.
function walkMenu(e, step) {
  const button = menuButton(e.target);
  if (!button) return;
  e.preventDefault();
  if (ui.menu !== button.dataset.menu) {
    ui.menu = button.dataset.menu;
    repaint(button);
  }
  const items = [...document.querySelectorAll('.menu button:enabled')];
  const at = items.indexOf(document.activeElement);
  items.at((at < 0 && step < 0 ? -1 : at + step) % items.length)?.focus();
}
document.addEventListener('keydown', async (e) => {
  if (e.key === 'Escape') {
    hideTrouble();
    const from = ui.menu && document.querySelector(`[data-menu="${ui.menu}"]`);
    ui.menu = null;
    if (from) repaint(from);
  }
  if (e.key === 'ArrowDown') walkMenu(e, 1);
  if (e.key === 'ArrowUp') walkMenu(e, -1);
  if (e.target.id === 'saybox' && e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    if (await act(e.target, chat.send)) drawSent();
  }
});
document.addEventListener('input', (e) => {
  if (e.target.id === 'saybox') chat.write(e.target.value.slice(stale), $);
  if (e.target.id === 'find') {
    ui.find = e.target.value;
    repaint();
  }
});
document.addEventListener('compositionstart', () => { composing = true; });
document.addEventListener('compositionend', (e) => {
  composing = false;
  if (e.target.id === 'find') repaint();
  else setTimeout(dropStale);
});

showTips();
watchFocus();
watchDialog($('ask'));
addEventListener('resize', placeTrouble);
document.addEventListener('kyuushell', () => { if (d) repaint(); });
document.addEventListener('kyuupicture', refresh);
document.addEventListener('kyuusaved', () => settings.saved().catch(console.warn)); // the Mac app has put a backup where the person wants it
// Going up shows the page where the person left it.
const tops = new Map();
const ALERT_LISTS = /^alerts(\/(ignored|fixed))?$/; // each has a search of its own
addEventListener('hashchange', () => {
  if (onShow === undefined) { frame(); return; } // start draws this address once there is data
  const from = onShow;
  const to = location.hash.slice(1);
  tops.set(from, globalThis.scrollY || 0);
  ui.open = null;
  ui.missing = '';
  hideTrouble();
  if (from.split('/')[0] !== to.split('/')[0]) ui.find = ui.only = ui.host = '';
  if (ALERT_LISTS.test(from) && ALERT_LISTS.test(to)) ui.find = '';
  zoom(from, to, () => {
    render();
    toTitle();
    scrollTo(0, from.startsWith(`${to}/`) ? tops.get(to) || 0 : 0);
  });
});

/* ---------- Start ---------- */
function listen() {
  const { live, soon } = onNews(refresh);
  live.addEventListener('chat', (e) => { chat.changed(JSON.parse(e.data).data).catch(soon); soon(); });
  live.addEventListener('chat_text', (e) => chat.writes(JSON.parse(e.data).data, $));
}
setInterval(() => chat.tick($), 1000);
setInterval(async () => {
  await refresh();
  await chat.catchUp().catch(() => {});
}, 60000);
// The page before there is data: where its parts will be, or why they are not here yet.
let early;
let waiting = false; // for so long that the page says so
let again; // the next try
const bones = () => html`<div class="grid bones" aria-hidden="true">${['c8', 'c4', 'c12'].map((c) => html`<section class="card ${c}"><i></i><i></i><i></i></section>`)}</div>`;
function frame(next = early) {
  early = next;
  document.documentElement.lang = t.lang.tag;
  document.documentElement.dataset.theme = ui.theme;
  ui.page = pick(parts(location.hash.slice(1))[0], [...PAGES, 'settings'], landing);
  keepFocus(() => {
    plainSide();
    plainTop();
    put($('page'), early);
  });
}
async function start() {
  history.scrollRestoration = 'manual';
  if (!early) frame(bones());
  clearTimeout(again);
  const slow = setTimeout(() => { waiting = true; frame(); }, 3000);
  try {
    await load();
    if (d.interactive) await chat.load();
  } catch (e) {
    console.warn(e);
    waiting = false;
    frame(e.code === 'offline' ? stuck(t('noAnswerYet'), t('startAgain')) : stuck(reason(e.code), t('retrySoon')));
    again = setTimeout(start, 5000);
    return;
  } finally {
    clearTimeout(slow);
  }
  waiting = false;
  try {
    keepFocus(render);
  } finally {
    listen();
  }
}
start();
