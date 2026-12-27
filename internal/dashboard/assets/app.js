import { REASONS, makeT } from './i18n.js';
import { bindAbuse, report, reportEvent, reportLabel, reports, updateAbuse, waitingReports } from './abuse.js';
import { createKeyForm, keyItem, offers, providerName } from './ai.js';
import { alertCopy } from './alerts.js';
import { allowed, ask, askOwner, askUndo, attack, automatic, comparison, firewall, owners, requests } from './blocking.js';
import { createChat } from './chat.js';
import { createCloudflare, zoneCards } from './cloudflare.js';
import { html, put } from './html.js';
import { icon, mark } from './icons.js';
import { morph, still, turnTheme, watchFocus } from './motion.js';
import { api, auditButton, canAudit, command, copyNear, firstLang, firstTheme, groups, incidentOf, inOrder, isNew, keepFocus, languages, lookUp, menu as choices, missed, missedTitle, named, nameList, onNews, openIntrusion, pick, plan, saved, showTip, showTips, story, themes, undo, unsure, whyMissed } from './page.js';
import { SETUP, addButton, againButton, createServers, samplePill, toMine, toSample, toShell } from './servers.js';

const $ = (id) => document.getElementById(id);
const PAGES = ['overview', 'chat', 'intrusions', 'alerts', 'assets', 'protection'];
const URGENCY = ['now', 'soon', 'later'];
const MODES = { observe: 'mWatch', approve_only: 'mAsk', auto: 'mAuto' };
const MODE_SUB = { observe: 'mWatchSub', approve_only: 'mAskSub', auto: 'mAutoSub' };
// Links saved from the previous console.
const OLD_VIEWS = { topology: 'assets', defense: 'protection', findings: 'alerts', traps: 'intrusions', recon: 'intrusions' };
const MAX_TILES = 6;
const MAX_DOORS = 4;
const MAX_HOSTS = 8;
const boot = document.body.dataset;

const ui = {
  lang: firstLang(),
  theme: firstTheme(),
  page: 'overview',
  urgency: 'all',
  open: boot.open || null,
  see: null, // what to open on the next page
  missing: boot.missing,
  menu: null,
  offline: false,
};
// The page shown while the address has no #page.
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
  d = { ...home, intrusion: openIntrusion(home) };
  return isNew(home);
}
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
async function refresh() {
  let changed;
  let offline = false;
  try {
    changed = await load();
    if (changed === undefined) return;
  } catch {
    offline = true;
  }
  const was = ui.offline;
  ui.offline = offline;
  if (d && (changed || was !== offline)) repaint();
  if (changed) {
    servers.update(t, d);
    updateAbuse(t, d);
  }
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

const servers = createServers($('ask'), {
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

const keyForm = createKeyForm($('ask'), {
  send: async (path, body) => {
    setHome(await api(path, body));
    repaint();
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

const DECOY_ICON = { dEnv: 'file', dDoc: 'doc', dWeb: 'web', dKey: 'key' };

/* ---------- Formatting ---------- */
const country = (cc) => (cc ? new Intl.DisplayNames([t.lang.tag], { type: 'region' }).of(cc) : t('unknownPlace'));
const minutes = (at) => Math.round((Date.now() - new Date(at)) / 6e4);
// Past or future, in the largest fitting unit.
const when = (at) => {
  const min = minutes(at);
  const f = new Intl.RelativeTimeFormat(t.lang.tag, { numeric: 'auto' });
  const n = Math.abs(min);
  const [size, unit] = n < 60 ? [1, 'minute'] : n < 1440 ? [60, 'hour'] : [1440, 'day'];
  return f.format(-Math.round(min / size), unit);
};
const copy = (a) => alertCopy(a, t.at, t);
const alertById = (id) => d.alerts.find((a) => a.id === id);
const service = (n) => n.startsWith('p:') ? t(n) : n;
const hourAt = (i) => new Intl.DateTimeFormat(t.lang.tag, { hour: 'numeric', minute: '2-digit' }).format(new Date().setMinutes(0, 0, 0) - (23 - i) * 36e5);
const dayAt = (i) => new Intl.DateTimeFormat(t.lang.tag, { weekday: 'short' }).format(Date.now() - (6 - i) * 864e5);
const countBy = (list) => Object.fromEntries(URGENCY.map((u) => [u, list.filter((a) => a.u === u).length]));
const head = (ic, title, to, extra = '') =>
  html`<div class="head">${icon(ic, 19)}<h2>${title}</h2>${extra}${to ? html`<a class="go" href="#${to}" aria-label="${title}">${icon('chev', 18)}</a>` : ''}</div>`;

const menu = (id, ...rest) => choices(ui.menu === id, id, ...rest);

const chat = createChat({
  api, icon, mark, copy, alertById, when, reason, still,
  offers: () => offers(t, d, engineName),
  menus: () => html`${modeMenu()}${engineMenu()}`,
  dialog: () => $('ask'),
  plan: (a, title) => html`${plan(t, a, title)}${undo(t, a)}`,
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

// The score is an average: with a high one, a server can still have something to fix now.
const verdict = () => (d.score < 80 ? ['soon', 'scoreLow']
  : d.intrusion ? ['intr', 'hacked']
    : d.alerts.some((a) => a.u === 'now') ? ['now', 'now']
      : unsure(d) ? ['', unsure(d)] : ['good', 'scoreHigh']);
function gauge() {
  if (d.score === null) return html`<div class="empty">${icon('protection', 44, 1.6)}${t('notChecked')}</div>`;
  // 270 degree arc, pathLength 100.
  const arc = 'M42.300 157.700A81.500 81.500 0 1 1 157.700 157.700';
  const [tone] = verdict();
  return html`<div class="gauge"><svg viewBox="0 0 200 178" fill="none" stroke-width="15" stroke-linecap="round" aria-hidden="true">
    <path d="${arc}" stroke="var(--inset)"/><path d="${arc}" stroke="var(--${tone || 'later'})" pathLength="100" stroke-dasharray="${d.score} 200" data-arc="${d.score}"/></svg>
    <div class="gauge-in"><b>${num(d.score)}</b><span class="muted">/ 100</span></div></div>`;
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
const attackById = (id) => d.intrusions.find((x) => x.id === id);
const attackRow = (x, on = false) => html`<button class="row" data-open="${x.id}"${on ? html` aria-current="true"` : ''}><i class="dot ${doneCount(x) === 4 ? 'good' : 'intr'}"></i><span class="grow"><b>${x.host}</b><span class="sub">${country(x.cc)} · ${x.ip}</span></span><span class="sub">${when(x.at)}</span>${d.interactive ? html`<span class="pill${doneCount(x) === 4 ? ' good' : ' intr'}">${doneCount(x)}/4</span>` : ''}</button>`;
// An incident of several attacks. It opens at the newest that is left.
const gangRow = (i) => {
  const list = i.intrusions.map(attackById);
  const x = list.find((a) => doneCount(a) < 4) || list[0];
  return html`<button class="row" data-open="${x.id}"><i class="dot ${i.handled ? 'good' : 'intr'}"></i><span class="grow"><b>${i.hosts.join(', ')}</b><span class="sub">${t('samePeople')} · ${t('attacksN', { n: list.length })}</span></span><span class="sub">${when(i.at)}</span>${d.interactive ? html`<span class="pill${i.handled ? ' good' : ' intr'}">${t(i.handled ? 'sDone' : 'waits')}</span>` : ''}</button>`;
};
// The other attacks that probably have the same people behind them, and what says so.
const gang = (x) => {
  const i = incidentOf(d, x);
  const say = (on, label) => (d.interactive ? html`<button class="seg" data-apart="${x.id}" data-on="${on}">${t(label)}</button>` : '');
  if (x.apart) return html`<section class="card c12 gang">${head('person', t('isApart'), '', html`<span class="go-end">${say('', 'together')}</span>`)}</section>`;
  if (i.intrusions.length < 2) return '';
  return html`<section class="card c12 gang">${head('person', t('samePeople'), '', html`<span class="go-end">${say('1', 'apart')}</span>`)}<div class="chips">${i.why.map((w) => html`<span class="chip">${icon('check', 14, 2.2)}${t(`y:${w}`)}</span>`)}</div><ul class="rows">${i.intrusions.map((id) => html`<li>${attackRow(attackById(id), id === x.id)}</li>`)}</ul></section>`;
};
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
function alertRow(a) {
  const c = copy(a);
  const isOpen = ui.open === a.id;
  return html`<li><button class="row" data-open="${a.id}" aria-expanded="${isOpen}"><i class="dot ${a.u}"></i>
    <span class="grow"><b>${c.title}</b><span class="sub">${a.host} · ${c.action}</span></span>
    <span class="pill ${a.u}">${t(a.u)}</span>${icon('chev', 18, 1.8, 'chev')}</button>
    ${isOpen ? html`<div class="more">${plan(t, a)}${undo(t, a)}${a.ai ? html`<div class="note"><h3>${t('aiNote')}</h3><p>${a.ai}</p></div>` : ''}
    <div class="facts"><span>${t('rawName')} <b>${a.raw}</b></span><span>${t('number')} <b class="mono">${a.id}</b></span>${a.ticket ? html`<a href="${a.ticket}" target="_blank" rel="noreferrer">${t('ticket')}</a>` : ''}</div>${handOff(a.id)}</div>` : ''}</li>`;
}
const eventRows = () => (d.events.length
  ? html`<ul class="rows">${d.events.map((e) => html`<li class="row"><i class="dot ${e.kind === 'intrusion' ? 'intr' : 'probe'}"></i><span class="grow"><b>${e.kind === 'intrusion' ? t(e.n === 'dEnv' ? 'evUsed' : 'evDecoy') : t('evTried', { p: e.path })}</b><span class="sub">${country(e.cc)} · ${e.ip}</span></span><span class="sub">${when(e.at)}</span>${d.interactive && d.abuse && e.id ? html`<button class="btn small quiet" data-report-event="trap:${e.id}">${reportLabel(t)}</button>` : ''}</li>`)}</ul>`
  : html`<p class="muted">${t('dQuiet')}</p>`);
const sources = () => {
  if (!d.sources.length) return html`<p class="muted">${t('dQuiet')}</p>`;
  const max = d.sources[0].n;
  return html`<ul class="rank">${d.sources.map(({ cc, n }) => html`<li><span>${country(cc)}</span><b class="num">${n}</b><div class="track"><i data-w="${(n / max) * 100}"></i></div></li>`)}</ul>`;
};

// The levels are for quiet times.
const levelsLink = (cls = '') => (d.intrusion ? '' : html`<a class="${cls}" href="/levels">${icon('flag', 21)}<span>${t('levels')}</span></a>`);

// What to say without an intrusion. Nothing could show one before there is a server or a decoy.
const blind = () => !d.servers.length && !d.decoys.length;
const calm = () => (!blind() ? 'noIntrusion' : d.locked ? 'locked' : { running: 'firstCheck', failed: 'firstCheckFailed' }[d.audit] || 'noServers');
const count = (n) => n || (unsure(d) ? '–' : 0);
// A number that runs up as the page arrives.
const num = (n) => (typeof n === 'number' ? html`<span data-n="${n}">${n}</span>` : n);
const nextCheck = (heading) => (canAudit(d) ? html`<div class="hero-foot">${auditButton(t, d, 'btn')}</div>` : command(t, 'audit', d.commands.audit, heading));
function hero() {
  const urgent = d.alerts.filter((a) => a.u !== 'later').length;
  if (d.intrusion) {
    const x = d.intrusion;
    const go = d.interactive ? handOff(`incident:${x.incident}`, t('handleNow'), '') : html`<a class="btn" href="#intrusions">${t('handleNow')}</a>`;
    return html`<section class="card hero intr c8"><div><div class="hero-line">${icon('heart', 40, 2, 'beat')}<h2>${t('heroIntrusion')}</h2></div><p>${story(x, t)}</p></div>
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
    return html`<section class="card hero risk c8"><div><div class="hero-line">${icon('warn', 40, 2)}<h2>${t('firstCheckFailed')}</h2></div>${canAudit(d) ? html`<p>${t('inTerminal')}</p>` : ''}</div>${nextCheck(t('seeWhy'))}</section>`;
  }
  if (missed(d).length) return missedHero();
  if (!d.servers.length && d.locked) return html`<section class="card hero safe c8"><div><div class="hero-line">${icon('lock', 40, 2)}<h2>${t('locked')}</h2></div><p>${t('lockedSub')}</p></div></section>`;
  if (!d.servers.length) {
    return html`<section class="card hero safe c8"><div class="hero-line">${icon('assets', 40, 2)}<h2>${t('noServers')}</h2></div>${d.audit || d.setup ? html`<div class="ways">
      <div><h3>${icon('assets', 22)}${t('connect')}</h3><p>${t('connectSub')}</p>${addButton(t, d, 'btn') || command(t, 'init', d.commands.init)}</div>
      <div><h3>${icon('flag', 22)}${t('levels')}</h3><p>${t('levelsSub')}</p><a class="btn quiet" href="/levels">${t('play')}</a></div></div>${toSample(t, d)}` : command(t, 'audit', d.commands.audit)}</section>`;
  }
  return html`<section class="card hero safe c8"><div><div class="hero-line">${icon('okRing', 40, 2)}<h2>${t('heroSafe')}</h2></div><p>${t(d.alerts.length ? 'heroRiskSub' : 'heroSafeSub')}</p></div>
    <div class="tiles">${serverTiles()}</div></section>`;
}
// Servers with the worst problem first.
const RANK = { intr: 0, now: 1, soon: 2, miss: 3, later: 4, good: 5 };
const sortedServers = () => d.servers.map((s) => [s, serverState(s)]).sort((a, b) => RANK[a[1].cls] - RANK[b[1].cls]);
const serverTiles = () =>
  sortedServers().slice(0, MAX_TILES).map(([s, st]) => html`<a class="tile" href="#assets"><span class="tile-top">${icon('assets', 24)}<i class="dot ${st.cls}"></i></span><b>${s.id}</b><span class="sub muted">${st.name}</span></a>`);
const noAlerts = () => (unsure(d)
  ? html`<div class="empty">${t(unsure(d))}</div>`
  : html`<div class="empty">${icon('okRing', 44, 1.6)}${t('noAlerts')}</div>`);
const scorePill = () => {
  if (d.score === null) return '';
  const [tone, key] = verdict();
  return html`<span class="pill ${tone}">${t(key)}</span>`;
};

/* ---------- What the last check did not read ---------- */
// Without its open ports, the rest of a server was read.
const missName = (s) => t(s.why === 'ports' ? 'partly' : 'missed');
const serverCount = () => (d.servers.some((s) => s.why) ? `${d.checked}/${d.servers.length}` : count(d.servers.length));
function missedHero() {
  const list = missed(d);
  return html`<section class="card hero risk c8"><div class="hero-line">${icon('warn', 40, 2)}<h2>${missedTitle(t, d)}</h2></div>
    <div><div class="tiles">${list.slice(0, MAX_TILES).map((m) => html`<a class="tile" href="#assets"><span class="tile-top">${icon(m.kind ? 'globe' : 'assets', 24)}<i class="dot miss"></i></span><b>${m.id}</b><span class="sub muted">${whyMissed(t, d, m)}</span></a>`)}</div>${more(list.length - MAX_TILES, 'assets')}</div>
    ${nextCheck(d.audit ? '' : t('seeWhy'))}</section>`;
}
// One line with what the numbers above it leave out. The status card names the misses unless it has something urgent.
function gapLine(names) {
  const hosts = nameList(t, missed(d));
  const partly = d.servers.filter((s) => s.unread.length).length;
  const text = [
    names && (d.audit === 'failed' ? t('firstCheckFailed') : hosts && t('uMissed', { hosts })),
    partly && t('unreadOn', { n: partly }),
  ].filter(Boolean).join(' · ');
  return text ? html`<a class="gaps c12" href="#assets">${text}${icon('chev', 16)}</a>` : '';
}
const serverGaps = (s, st) => html`${s.why ? html`<p class="muted">${st.cls === 'miss' ? '' : `${missName(s)} · `}${whyMissed(t, d, s)}</p>` : ''}
  ${SETUP.includes(s.why) ? againButton(t, d, s.id) : ''}
  ${s.unread.length ? html`<h3>${t('unread')}</h3><div class="chips">${s.unread.map((p) => html`<span class="chip">${named(t, 'u:', p)}</span>`)}</div>` : ''}${lookUp(t, d, [s])}`;
const sourceGaps = () => (d.missed.length
  ? html`<section class="card c12">${head('warn', t('missed'))}<ul class="rows">${d.missed.map((m) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b>${m.id}</b><span class="sub">${whyMissed(t, d, m)}</span></span></li>`)}</ul></section>` : '');

/* ---------- Pages ---------- */
const VIEWS = {
  overview() {
    const c = countBy(d.alerts);
    const recent = d.intrusions[0];
    return html`<div class="grid">${hero()}
      <a class="card c4" href="#protection"><div class="score">${gauge()}<b>${t('score')}</b>${scorePill()}</div></a>
      ${gapLine(d.intrusion || d.alerts.some((a) => a.u !== 'later'))}
      <section class="card c4">${head('intrusions', t('intrusions'), 'intrusions', probeLegend())}<p class="big">${num(d.intrusions.length)}<small>${recent ? when(recent.at) : t(blind() ? 'notChecked' : 'noIntrusion')}</small></p><br>${hours()}</section>
      <section class="card c4">${head('alerts', t('alerts'), 'alerts')}<p class="big">${num(count(d.alerts.length))}</p><br>${d.alerts.length ? html`${split(c)}<br>${splitLegend(c)}` : unsure(d) ? html`<span class="pill">${t(unsure(d))}</span>` : html`<span class="pill good">${t('noAlerts')}</span>`}</section>
      <section class="card c4">${head('assets', t('assets'), 'assets')}<p class="big">${num(serverCount())}<small>${t('servers')}</small></p><br><div class="tiles">${serverTiles()}</div>${more(d.servers.length - MAX_TILES, 'assets')}</section>
      <section class="card c7">${head('list', t('todo'), 'alerts')}${d.alerts.length ? html`<ul class="rows">${d.alerts.slice(0, 4).map(alertRow)}</ul>${more(d.alerts.length - 4, 'alerts')}` : noAlerts()}</section>
      <section class="card c5">${head('globe', `${t('probes24')} · ${t('sources')}`, 'intrusions')}<p class="big">${num(d.probes)}</p><br>${sources()}</section></div>${levelsLink('more-link')}`;
  },
  intrusions() {
    const x = d.intrusions.find((i) => i.id === ui.open) || d.intrusion || d.intrusions[0];
    const step = (s, i) => (d.interactive
      ? html`<button class="step" data-step="${i}" data-of="${x.id}" aria-pressed="${x.steps[i]}"><i><span>${i + 1}</span>${icon('check', 17, 2.4)}</i>${s}</button>`
      : html`<span class="step"><i><span>${i + 1}</span></i>${s}</span>`);
    const others = x ? d.incidents.filter((i) => i.id !== x.incident) : [];
    const top = x
      ? html`<section class="card hero intr c7"><div><div class="hero-line">${icon('heart', 36, 2, 'beat')}<h2>${t('heroIntrusion')}</h2></div><p>${story(x, t)}</p></div>${route(x)}<div class="facts"><span>${when(x.at)}</span><span><b>${x.ip}</b></span><span><b class="mono">${x.file}</b></span>${x.count > 1 ? html`<span><b>${t('times', { n: x.count })}</b></span>` : ''}</div>${d.interactive && d.abuse ? html`<div class="acts-line"><button class="btn small quiet" data-report-event="intrusion:${x.id}">${icon('mail', 17)}${reportLabel(t)}</button></div>` : ''}</section>
         <section class="card c5">${head('list', t('steps'), '', d.interactive ? html`<span class="pill go-end${doneCount(x) === 4 ? ' good' : ''}">${doneCount(x)}/4</span>` : '')}<ol class="rows">${steps(x).map((s, i) => html`<li>${step(s, i)}</li>`)}</ol>${handOff(`incident:${x.incident}`)}</section>
         ${gang(x)}
         ${others.length ? html`<section class="card c12">${head('intrusions', t('others'))}<ul class="rows">${others.map((i) => html`<li>${i.intrusions.length > 1 ? gangRow(i) : attackRow(attackById(i.intrusions[0]))}</li>`)}</ul></section>` : ''}`
      : html`<section class="card hero safe c12"><div class="hero-line">${icon(blind() ? 'assets' : 'okRing', 36, 2)}<h2>${t(calm())}</h2></div></section>`;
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
    const byHost = groups(d.alerts, (a) => a.host).sort((a, b) => b[1].length - a[1].length).slice(0, MAX_HOSTS);
    const rows = byHost.map(([host, items]) => {
      const k = countBy(items);
      return html`<div class="stackrow"><span title="${host}">${host}</span><div class="stack" data-w="${(items.length / byHost[0][1].length) * 100}">${URGENCY.filter((u) => k[u]).map((u) => html`<i class="${u}" data-grow="${k[u]}" data-tip="${`${host}\n${t(u)} ${k[u]}`}"></i>`)}</div><b class="num">${items.length}</b></div>`;
    });
    return html`<div class="grid">${notice}<section class="card c5">${head('alerts', t('alerts'))}<p class="big">${num(d.alerts.length)}</p><br>${split(c)}<br>${splitLegend(c)}</section>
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
    const zones = zoneCards(t, d, { country, when, hourAt, dayAt });
    return html`<div class="grid"><div class="stats c12">${stat('assets', t('servers'), serverCount())}${stat('open', t('openDoors'), count(open))}${stat('globe', t('sites'), count(d.sites.length))}${stat('file', t('decoys'), d.decoys.length)}</div>
      <section class="card c12">${head('globe', t('assetMap'))}<div class="net">${icon('globe', 24)}${t('internet')}${d.intrusion ? html`<span class="pill intr">${icon('person', 15)}${t('attacker')} · ${country(d.intrusion.cc)}</span>` : ''}</div>${houses.length || zones ? html`<div class="houses">${houses}${zones}</div>` : html`<div class="empty">${t(d.audit === 'running' || d.audit === 'failed' ? unsure(d) : 'noServers')}</div>`}</section>
      ${sourceGaps()}
      ${d.sites.length ? html`<section class="card c12">${head('web', t('sites'))}<div class="chips">${d.sites.map((x) => html`<span class="chip">${icon('web', 15)}${x}</span>`)}</div></section>` : ''}</div>`;
  },
  protection() {
    const n = d.laws.filter((s) => s !== null).length;
    const seg = ({ mode, key, off }) => html`<button class="seg" data-mode="${mode}" aria-pressed="${d.blocking.mode === mode}"${off ? ' disabled' : ''}>${t(key)}</button>`;
    const asked = requests(d);
    const active = d.actions.filter((a) => a.status === 'active' || a.status === 'applying');
    const list = (ic, k, rows, n, first, more) => html`<section class="card c6">${head(ic, t(k), '', html`<b class="go-end num">${n}</b>`)}${n || first.length ? html`<div class="acts">${first}${rows.map(chat.action)}</div>` : html`<p class="muted">${t('none')}</p>`}${more}</section>`;
    const others = (n) => (n > 0 ? html`<p class="muted hint">${t('more', { n })}</p>` : '');
    const attacks = asked.attacks.map((k) => attack(t, d, k, { open: ui.open === k.id, card: chat.action, reason }));
    return html`<div class="grid"><section class="card c4"><div class="score">${gauge()}<b>${t('score')}</b><span class="muted">${t('checked', { n })}</span></div></section>
      <section class="card c8">${head('protection', t('sixAreas'))}${meters()}</section>
      ${gapLine(true)}
      <section class="card c12">${head('block', t('blocking'), '', d.interactive ? '' : html`<span class="pill go-end">${t('readOnly')}</span>`)}<div class="segs">${modes().map(seg)}</div><p class="muted hint">${t(MODE_SUB[d.blocking.mode] || 'mAskSub')}</p>${modeHint()}${comparison(t, d.blocking, when)}${firewall(t, d, command, undo)}</section>
      ${list('list', 'waiting', asked.alone, asked.count, attacks, others(asked.count - attacks.length - asked.alone.length))}${list('block', 'blocked', active, d.blocking.active, allowed(t, d, when), html`${others(d.blocking.active - active.length)}${automatic(t, d, chat.action)}`)}${owners(t, d, head, when)}${reports(t, d, head, when)}</div>`;
  },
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
  ? html`<div class="cmd hint"><h3>${t('modeLimit')}</h3><pre class="mono">enforcement:\n  mode: approve_only</pre></div>` : '');
const modeMenu = () => menu('mode', html`${icon('protection', 17)}${t(MODES[d.blocking.mode] || 'mWatch')}`, t('blocking'), modes().map((m) => ({ attr: html`data-mode="${m.mode}"${m.off ? ' disabled' : ''}`, label: t(m.key), note: m.off ? 'kyuu.yaml' : '', on: d.blocking.mode === m.mode })));
const ENGINE_NAME = { 'claude-code': 'Claude Code', codex: 'Codex', antigravity: 'Antigravity', ollama: 'Ollama' };
const ENGINE_NOTE = { ready: 'aiReady', set: 'aiSet', missing: 'aiMissing', local: 'aiLocal', key: 'aiKey', none: 'aiNone' };
const engineName = (id) => ENGINE_NAME[id] || t(id === 'rules' ? 'aiRules' : 'aiApi');
const engineMenu = () => menu('engine', html`${icon('spark', 17)}${engineName(d.engine)}`, t('aiEngine'), d.engines.map((e) => ({ attr: html`data-engine="${e.id}"${e.state === 'missing' || e.state === 'key' ? ' disabled' : ''}`, label: engineName(e.id), note: providerName(e.provider) || t(ENGINE_NOTE[e.state]), on: e.id === d.engine })).concat(keyItem(t, d)));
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
    if (!sent) return;
    await api(`enforcement/${encodeURIComponent(k.id)}/${k.verb}`, sent);
    await load();
  } else if (k.step) setHome(await api(`intrusions/${k.of}/steps/${k.step}`, { done: b.ariaPressed !== 'true' }));
  else if (k.apart) setHome(await api(`intrusions/${k.apart}/apart`, { done: k.on === '1' }));
  else if (k.engine) setHome(await api('settings/engine', { value: k.engine }));
  else {
    // Watch only drops every block, in effect or waiting.
    const lost = d.blocking.active + d.blocking.waiting;
    if (k.mode === 'observe' && lost && !(await ask($('ask'), t('askWatch', { n: lost }), [['yes', t('switchTo')], ['', t('cancel')]]))) return;
    setHome(await api('settings/blocking', { value: k.mode }));
  }
}

/* ---------- Render ---------- */
function addControl() {
  if (ui.page === 'assets') {
    const items = [];
    if (d.setup) items.push({ attr: html`data-server=""`, label: t('server') });
    if (d.cf_setup) items.push({ attr: html`data-cloudflare=""`, label: 'Cloudflare' });
    return items.length ? menu('add', html`${icon('plus', 19)}<span>${t('add')}</span>`, t('add'), items) : '';
  }
  return ui.page === 'overview' && d.servers.length ? addButton(t, d, 'round') : '';
}
function topBar() {
  put($('top'), html`<h1>${t(ui.page)}</h1>${ui.offline ? html`<span class="pill soon">${t('offline')}</span>` : ''}${ui.missing === 'page' ? html`<span class="pill">${t('noPage')}</span>` : ''}
    ${samplePill(t, d)}${toMine(t, d, 'round')}
    ${addControl()}
    ${ui.page === 'overview' || ui.page === 'alerts' ? auditButton(t, d, 'round') : ''}
    ${languages(t, ui.menu === 'lang')}${themes(t, ui.theme)}`);
}
let onShow; // the page that was drawn last
function render() {
  t = makeT(ui.lang);
  ui.page = pick(location.hash.slice(1), PAGES, landing);
  const arriving = ui.page !== onShow;
  onShow = ui.page;
  morph(draw, arriving);
}
function draw() {
  document.documentElement.lang = t.lang.tag;
  document.documentElement.dataset.theme = ui.theme;
  document.title = `${t(ui.page)} · KYUU`;
  document.body.dataset.page = ui.page;
  chat.bind(t, d);
  updateAbuse(t, d);
  side();
  topBar();
  put($('page'), VIEWS[ui.page]());
  if (ui.page === 'chat' && d.interactive) chat.toEnd($);
  // The text box is new and holds the draft.
  composing = false;
  stale = 0;
  document.querySelectorAll('[data-h]').forEach((el, i) => {
    el.style.height = `${el.dataset.h}%`;
    el.style.animationDelay = `${i * 12}ms`;
  });
  for (const el of document.querySelectorAll('[data-w]')) el.style.width = `${el.dataset.w}%`;
  for (const el of document.querySelectorAll('[data-grow]')) el.style.flexGrow = el.dataset.grow;
  $('tip').hidden = true;
}
// Redraws after new data without moving the focus or the text being typed.
function repaint(from) {
  if (ui.page !== 'chat' || !d.interactive) return keepFocus(render, from);
  return morph(() => keepFocus(() => {
    chat.bind(t, d);
    chat.repaint($);
    side();
    topBar();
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
function side() {
  const open = d.incidents.filter((i) => !i.handled).length;
  const counts = { chat: chat.waiting(), intrusions: open, alerts: d.alerts.length, protection: chat.waitingElsewhere() + waitingReports(d) };
  const tone = { chat: ' ask', intrusions: ' intr', alerts: '', protection: ' ask' };
  put($('side'), html`<div class="brand">${mark(34, `beat${d.intrusion ? ' fast' : ''}`)}<span class="word" role="img" aria-label="KYUU"></span></div><nav class="nav">${PAGES.map((p) => html`<a href="#${p}"${p === ui.page ? html` aria-current="page"` : ''}>${icon(p, 21)}<span>${t(p)}</span>${counts[p] ? html`<span class="count${tone[p]}">${counts[p]}</span>` : ''}</a>`)}${levelsLink()}</nav>`);
}

document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (e.target.closest('dialog')) return;
  const k = b?.dataset;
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
    ui.see = k.see;
    location.hash = 'intrusions';
    return;
  }
  else if (k.lang) ui.lang = saved('kyuuLang', k.lang);
  else if ('themeToggle' in k) {
    turnTheme();
    ui.theme = saved('kyuuTheme', ui.theme === 'dark' ? 'light' : 'dark');
  }
  else if ('server' in k) {
    if (wasOpen) repaint();
    servers.open(t, d, k.server);
    return;
  } else if ('cloudflare' in k) {
    if (wasOpen) repaint();
    cloudflare.open(t, d);
    return;
  } else if ('apikey' in k) {
    repaint();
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
  else if (k.open) { ui.open = ui.open === k.open ? null : k.open; ui.missing = ''; }
  else if (k.urgency) ui.urgency = k.urgency;
  else if (k.mode || k.engine || k.verb || k.step || k.apart || k.abuse || 'audit' in k || 'owner' in k) {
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
  if (k.lang || 'themeToggle' in k) keepFocus(render, b);
  else repaint(b);
});
document.addEventListener('keydown', async (e) => {
  if (e.key === 'Escape' && ui.menu) { ui.menu = null; repaint(); }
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

showTips();
watchFocus();
addEventListener('hashchange', () => { ui.open = ui.see; ui.see = null; ui.missing = ''; render(); scrollTo(0, 0); });

/* ---------- Start ---------- */
function listen() {
  const { live, soon } = onNews(refresh);
  live.addEventListener('chat', (e) => { chat.changed(JSON.parse(e.data).data).catch(soon); soon(); });
  live.addEventListener('chat_text', (e) => chat.writes(JSON.parse(e.data).data, $));
}
setInterval(async () => {
  await refresh();
  await chat.catchUp().catch(() => {});
}, 60000);
async function start() {
  try {
    await load();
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
