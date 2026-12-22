import { LANGS, makeT } from './i18n.js';
import { load } from './data.js';
import { createChat } from './chat.js';

const $ = (id) => document.getElementById(id);
const PAGES = ['overview', 'chat', 'intrusions', 'alerts', 'assets', 'protection'];
const URGENCY = ['now', 'soon', 'later'];
const q = new URLSearchParams(location.search);
const pick = (v, list, d) => (list.includes(v) ? v : d);
const browserLang = (navigator.language || 'en').slice(0, 2);

const ui = {
  lang: pick(q.get('lang') || localStorage.kyuuLang || browserLang, LANGS.map((l) => l.id), 'en'),
  theme: pick(q.get('theme') || localStorage.kyuuTheme, ['light', 'dark'], 'light'),
  state: pick(q.get('state'), ['intrusion', 'risk', 'safe'], 'intrusion'),
  page: 'overview',
  urgency: 'all',
  open: null,
  menu: null,
  mode: 'mAsk',
  engine: 'claude',
  done: new Set(),
};
let t;
let d;
let tag;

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
  lock: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V8a3.500 3.500 0 0 1 7 0v3"/>',
  open: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V7.500a3.500 3.500 0 0 1 6.800-1.200"/>',
  box: '<path d="M12 3.500l7.500 4v9l-7.500 4-7.500-4v-9z"/><path d="M4.500 7.500l7.500 4 7.500-4M12 11.500v9"/>',
  list: '<path d="M9 6.500h11M9 12h11M9 17.500h11M4.500 6.500h.01M4.500 12h.01M4.500 17.500h.01"/>',
  block: '<circle cx="12" cy="12" r="8.500"/><path d="M6 6l12 12"/>',
};
const icon = (n, s = 20, w = 1.8, cls = '') =>
  `<svg class="${cls}" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[n]}</svg>`;
// The KYUU logo. Its heartbeat speeds up during an intrusion.
const mark = (s, cls = '') => `<img class="mark ${cls}" src="kyuu-mark.png" width="${s}" height="${s}" alt="">`;
const DECOY_ICON = { dEnv: 'file', dDoc: 'doc', dWeb: 'web' };

/* ---------- Formatting ---------- */
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const country = (cc) => new Intl.DisplayNames([tag], { type: 'region' }).of(cc);
const ago = (min) => {
  const f = new Intl.RelativeTimeFormat(tag, { numeric: 'always' });
  return min < 60 ? f.format(-min, 'minute') : f.format(-Math.round(min / 60), 'hour');
};
const hourAt = (i) => new Intl.DateTimeFormat(tag, { hour: 'numeric', minute: '2-digit' }).format(new Date().setMinutes(0, 0, 0) - (23 - i) * 36e5);
const dayAt = (i) => new Intl.DateTimeFormat(tag, { weekday: 'short' }).format(Date.now() - (6 - i) * 864e5);
const countBy = (list) => Object.fromEntries(URGENCY.map((u) => [u, list.filter((a) => a.u === u).length]));
const head = (ic, title, to, extra = '') =>
  `<div class="head">${icon(ic, 19)}<h2>${title}</h2>${extra}${to ? `<a class="go" href="#${to}" aria-label="${title}">${icon('chev', 18)}</a>` : ''}</div>`;

function menu(id, face, title, items) {
  const open = ui.menu === id;
  return `<div class="pick"><button type="button" data-menu="${id}" aria-haspopup="true" aria-expanded="${open}" aria-label="${title}">${face}</button>${open ? `<div class="menu">${items.map((m) => `<button type="button" ${m.attr}>${m.label}${m.note ? `<small>${m.note}</small>` : ''}${m.on ? icon('check', 18, 2.2) : ''}</button>`).join('')}</div>` : ''}</div>`;
}

const chat = createChat({
  ui, icon, mark, esc,
  onChange: () => {
    if (ui.page !== 'chat') return render();
    chat.repaint($);
    side();
  },
  // Blocking the address is step 4 on the intrusion page.
  onBlock: (on) => (on ? ui.done.add(3) : ui.done.delete(3)),
});

/* ---------- Charts. Sizes go in data-* and are applied after render, so the page needs no inline styles. ---------- */
function columns(values, { label, hit = -1, tall = false }) {
  const max = Math.max(...values, 1);
  const cols = values.map((v, i) => {
    const tip = `${label(i)}\n${t('probe')} ${t('times', { n: v })}${i === hit ? `\n${t('intrusion')} ${t('times', { n: 1 })}` : ''}`;
    return `<div class="col${i === hit ? ' hit' : ''}" data-tip="${esc(tip)}"><i data-h="${(v / max) * 88}"></i></div>`;
  });
  return `<div class="cols${tall ? ' tall' : ''}">${cols.join('')}</div>`;
}
const hours = (tall) =>
  `${columns(d.hours, { label: hourAt, hit: d.intrusion ? 23 : -1, tall })}<div class="axis"><span>${t('h24')}</span><span>${t('now24')}</span></div>`;
const days = () =>
  `${columns(d.days, { label: dayAt, tall: true })}<div class="axis days">${d.days.map((_, i) => `<span>${dayAt(i)}</span>`).join('')}</div>`;
const probeLegend = () =>
  `<div class="legend"><span><i class="dot probe"></i>${t('probe')}</span>${d.intrusion ? `<span><i class="dot intr"></i>${t('intrusion')}</span>` : ''}</div>`;

function split(c) {
  return `<div class="split">${URGENCY.filter((u) => c[u]).map((u) => `<i class="${u}" data-grow="${c[u]}" data-tip="${esc(`${t(u)} ${c[u]}`)}"></i>`).join('')}</div>`;
}
const splitLegend = (c) => `<div class="legend">${URGENCY.map((u) => `<span><i class="dot ${u}"></i>${t(u)} <b>${c[u]}</b></span>`).join('')}</div>`;

function gauge(score) {
  // 270 degree arc, pathLength 100.
  const arc = 'M42.300 157.700A81.500 81.500 0 1 1 157.700 157.700';
  const color = score >= 80 ? 'var(--good)' : 'var(--soon)';
  return `<div class="gauge"><svg viewBox="0 0 200 178" fill="none" stroke-width="15" stroke-linecap="round" aria-hidden="true">
    <path d="${arc}" stroke="var(--inset)"/><path d="${arc}" stroke="${color}" pathLength="100" stroke-dasharray="${score} 200"/></svg>
    <div class="gauge-in"><b>${score}</b><span class="muted">/ 100</span></div></div>`;
}
const meters = () =>
  `<div class="meters">${d.laws.map((s, i) => `<div class="meter"><span>${t(`law${i + 1}`)}</span>${s === null ? `<span class="muted">${t('notChecked')}</span>` : `<b class="num">${s}</b>`}<div class="track">${s === null ? '' : `<i class="${s >= 80 ? 'good' : ''}" data-w="${s}"></i>`}</div></div>`).join('')}</div>`;

/* ---------- Shared pieces ---------- */
function route() {
  const x = d.intrusion;
  return `<div class="route">
    <div class="stop bad"><i>${icon('person', 26)}</i><b>${t('attacker')}</b><span>${country(x.cc)}</span></div><div class="wire"></div>
    <div class="stop hit"><i>${icon('assets', 26)}</i><b>${x.host}</b><span>${t('server')}</span></div><div class="wire"></div>
    <div class="stop hit"><i>${icon('file', 26)}</i><b>${t('dEnv')}</b><span>${t('touched')}</span></div></div>`;
}
function serverState(s) {
  const c = countBy(d.alerts.filter((a) => a.host === s.id));
  if (d.intrusion?.host === s.id) return { cls: 'intr', name: t('hacked'), label: t('hacked') };
  const u = URGENCY.find((k) => c[k]);
  return u ? { cls: u, name: t(u), label: `${t(u)} ${c[u]}` } : { cls: 'good', name: t('ok'), label: t('ok') };
}
function alertRow(a) {
  const c = t.alert(a.id);
  const isOpen = ui.open === a.id;
  return `<li><button class="row" data-open="${a.id}" aria-expanded="${isOpen}"><i class="dot ${a.u}"></i>
    <span class="grow"><b>${esc(c.title)}</b><span class="sub">${a.host} · ${esc(c.action)}</span></span>
    <span class="pill ${a.u}">${t(a.u)}</span>${icon('chev', 18, 1.8, 'chev')}</button>
    ${isOpen ? `<div class="more"><div class="cmd"><h3>${t('fix')}</h3><pre class="mono">${esc(a.cmd.join('\n'))}</pre><button data-copy="${a.id}" aria-label="${t('copy')}" data-tip="${t('copy')}">${icon('copy', 19)}</button></div>
    <div class="facts"><span>${t('rawName')} <b>${esc(a.raw)}</b></span><span>${t('number')} <b class="mono">${a.id}</b></span></div><button class="btn small" data-hand="${a.id}">${icon('chat', 18)}${t('askAI')}</button></div>` : ''}</li>`;
}
const eventRows = () =>
  `<ul class="rows">${d.events.map((e) => `<li class="row"><i class="dot ${e.kind === 'intrusion' ? 'intr' : 'probe'}"></i><span class="grow"><b>${e.kind === 'intrusion' ? t('evUsed') : t('evTried', { p: esc(e.path) })}</b><span class="sub">${country(e.cc)} · ${e.ip}</span></span><span class="sub">${ago(e.min)}</span></li>`).join('')}</ul>`;
const sources = () => {
  const max = d.sources[0][1];
  return `<ul class="rank">${d.sources.map(([cc, n]) => `<li><span>${country(cc)}</span><b class="num">${n}</b><div class="track"><i data-w="${(n / max) * 100}"></i></div></li>`).join('')}</ul>`;
};

function hero() {
  const urgent = d.alerts.filter((a) => a.u !== 'later').length;
  if (d.intrusion) {
    const x = d.intrusion;
    return `<section class="card hero intr c8"><div><div class="hero-line">${icon('heart', 40, 2, 'beat')}<h2>${t('heroIntrusion')}</h2></div><p>${t('heroIntrusionSub', { host: x.host })}</p></div>
      ${route()}<div class="hero-foot"><span class="muted">${ago(x.min)} · ${x.ip}</span><button class="btn" data-hand="intr">${t('handleNow')}</button></div></section>`;
  }
  if (urgent) {
    const c = countBy(d.alerts);
    return `<section class="card hero risk c8"><div><div class="hero-line">${icon('warn', 40, 2)}<h2>${t('heroRisk', { n: urgent })}</h2></div><p>${t('heroRiskSub')}</p></div>
      <div>${split(c)}</div><div class="hero-foot">${splitLegend(c)}<button class="btn" data-hand="risk">${t('askAI')}</button></div></section>`;
  }
  return `<section class="card hero safe c8"><div><div class="hero-line">${icon('okRing', 40, 2)}<h2>${t('heroSafe')}</h2></div><p>${t('heroSafeSub')}</p></div>
    <div class="tiles">${serverTiles()}</div></section>`;
}
const serverTiles = () =>
  d.servers.map((s) => {
    const st = serverState(s);
    return `<a class="tile" href="#assets"><span class="tile-top">${icon('assets', 24)}<i class="dot ${st.cls}"></i></span><b>${s.id}</b><span class="sub muted">${st.name}</span></a>`;
  }).join('');
const noAlerts = () => `<div class="empty">${icon('okRing', 44, 1.6)}${t('noAlerts')}</div>`;

/* ---------- Pages ---------- */
const VIEWS = {
  overview() {
    const c = countBy(d.alerts);
    return `<div class="grid">${hero()}
      <a class="card c4" href="#protection"><div class="score">${gauge(d.score)}<b>${t('score')}</b><span class="pill ${d.score >= 80 ? 'good' : 'soon'}">${t(d.score >= 80 ? 'scoreHigh' : 'scoreLow')}</span></div></a>
      <section class="card c4">${head('intrusions', t('intrusions'), 'intrusions', probeLegend())}<p class="big">${d.intrusion ? 1 : 0}<small>${d.intrusion ? ago(d.intrusion.min) : t('noIntrusion')}</small></p><br>${hours()}</section>
      <section class="card c4">${head('alerts', t('alerts'), 'alerts')}<p class="big">${d.alerts.length}</p><br>${d.alerts.length ? `${split(c)}<br>${splitLegend(c)}` : `<span class="pill good">${t('noAlerts')}</span>`}</section>
      <section class="card c4">${head('assets', t('assets'), 'assets')}<p class="big">${d.servers.length}<small>${t('servers')}</small></p><br><div class="tiles">${serverTiles()}</div></section>
      <section class="card c7">${head('list', t('todo'), 'alerts')}${d.alerts.length ? `<ul class="rows">${d.alerts.slice(0, 4).map(alertRow).join('')}</ul>` : noAlerts()}</section>
      <section class="card c5">${head('globe', `${t('probes24')} · ${t('sources')}`, 'intrusions')}<p class="big">${d.probes}</p><br>${sources()}</section></div>`;
  },
  intrusions() {
    const x = d.intrusion;
    const steps = x ? [t('step1', { host: x.host }), t('step2', { ip: x.ip }), t('step3'), t('step4')] : [];
    const top = x
      ? `<section class="card hero intr c7"><div><div class="hero-line">${icon('heart', 36, 2, 'beat')}<h2>${t('heroIntrusion')}</h2></div><p>${t('heroIntrusionSub', { host: x.host })}</p></div>${route()}<div class="facts"><span>${ago(x.min)}</span><span><b>${x.ip}</b></span><span><b class="mono">${x.file}</b></span></div></section>
         <section class="card c5">${head('list', t('steps'), '', `<span class="pill go-end">${ui.done.size}/4</span>`)}<ol class="rows">${steps.map((s, i) => `<li><button class="step" data-step="${i}" aria-pressed="${ui.done.has(i)}"><i><span>${i + 1}</span>${icon('check', 17, 2.4)}</i>${s}</button></li>`).join('')}</ol><button class="btn small" data-hand="intr">${icon('chat', 18)}${t('askAI')}</button></section>`
      : `<section class="card hero safe c12"><div class="hero-line">${icon('okRing', 36, 2)}<h2>${t('noIntrusion')}</h2></div></section>`;
    return `<div class="grid">${top}
      <section class="card c12">${head('intrusions', t('probes24'), '', probeLegend())}${hours(true)}</section>
      <section class="card c6">${head('intrusions', t('probes7'))}${days()}</section>
      <section class="card c6">${head('globe', t('sources'))}${sources()}</section>
      <section class="card c5">${head('file', t('decoys'))}<ul class="rows">${d.decoys.map((k) => `<li class="row">${icon(DECOY_ICON[k.n], 26)}<span class="grow"><b>${t(k.n)}</b><span class="sub">${k.host}</span></span><span class="pill ${k.used ? 'intr' : ''}">${k.used ? t('dUsed') : k.hits ? `${t('probe')} ${t('times', { n: k.hits })}` : t('dQuiet')}</span></li>`).join('')}</ul></section>
      <section class="card c7">${head('list', t('recent'))}${eventRows()}</section></div>`;
  },
  alerts() {
    if (!d.alerts.length) return `<section class="card">${noAlerts()}</section>`;
    const c = countBy(d.alerts);
    const list = d.alerts.filter((a) => ui.urgency === 'all' || a.u === ui.urgency);
    const seg = (u, n) => `<button class="seg" data-urgency="${u}" aria-pressed="${ui.urgency === u}">${t(u)} <span class="num">${n}</span></button>`;
    const max = Math.max(...d.servers.map((s) => d.alerts.filter((a) => a.host === s.id).length));
    const rows = d.servers.map((s) => {
      const k = countBy(d.alerts.filter((a) => a.host === s.id));
      const sum = k.now + k.soon + k.later;
      return `<div class="stackrow"><span>${s.id}</span><div class="stack" data-w="${(sum / max) * 100}">${URGENCY.filter((u) => k[u]).map((u) => `<i class="${u}" data-grow="${k[u]}" data-tip="${esc(`${s.id}\n${t(u)} ${k[u]}`)}"></i>`).join('')}</div><b class="num">${sum}</b></div>`;
    });
    return `<div class="grid"><section class="card c5">${head('alerts', t('alerts'))}<p class="big">${d.alerts.length}</p><br>${split(c)}<br>${splitLegend(c)}</section>
      <section class="card c7">${head('assets', t('byServer'))}${rows.join('')}</section>
      <section class="card c12"><div class="segs">${seg('all', d.alerts.length)}${URGENCY.map((u) => seg(u, c[u])).join('')}</div><br><ul class="rows">${list.map(alertRow).join('')}</ul></section></div>`;
  },
  assets() {
    const open = d.servers.reduce((n, s) => n + s.open.length, 0);
    const stat = (ic, name, n) => `<section class="card">${head(ic, name)}<p class="big">${n}</p></section>`;
    const name = (n) => (/^p[A-Z]/.test(n) && n !== 'PostgreSQL' ? t(n) : n);
    const houses = d.servers.map((s) => {
      const st = serverState(s);
      const decoys = d.decoys.filter((k) => k.host === s.id);
      return `<article class="house ${st.cls}"><div class="doors">${s.open.map((o) => {
        const u = o.a && d.alerts.find((a) => a.id === o.a)?.u;
        return `<div class="door ${u || ''}"${u ? ` data-tip="${esc(t.alert(o.a).title)}"` : ''}>${icon(u ? 'open' : 'web', 18)}<span>${name(o.n)}</span><small class="num">${o.port}</small></div>`;
      }).join('')}</div><div class="room"><div class="room-top">${icon('assets', 22)}<b>${s.id}</b><span class="muted">${s.os}</span><span class="pill ${st.cls}">${st.label}</span></div>
        <h3>${t('insideOnly')}</h3><div class="chips">${s.inside.map((o) => `<span class="chip">${icon('lock', 15)}${name(o.n)} <span class="num">${o.port}</span></span>`).join('')}</div>
        ${s.apps.length ? `<h3>${t('running')}</h3><div class="chips">${s.apps.map((a) => `<span class="chip">${icon('box', 15)}${a}</span>`).join('')}</div>` : ''}
        ${decoys.length ? `<h3>${t('decoys')}</h3><div class="chips">${decoys.map((k) => `<span class="chip">${icon(DECOY_ICON[k.n], 15)}${t(k.n)}</span>`).join('')}</div>` : ''}</div></article>`;
    });
    return `<div class="grid"><div class="stats c12">${stat('assets', t('servers'), d.servers.length)}${stat('open', t('openDoors'), open)}${stat('globe', t('sites'), d.sites.length)}${stat('file', t('decoys'), d.decoys.length)}</div>
      <section class="card c12">${head('globe', t('assetMap'))}<div class="net">${icon('globe', 24)}${t('internet')}${d.intrusion ? `<span class="pill intr">${icon('person', 15)}${t('attacker')} · ${country(d.intrusion.cc)}</span>` : ''}</div><div class="houses">${houses.join('')}</div></section></div>`;
  },
  protection() {
    const n = d.laws.filter((s) => s !== null).length;
    const seg = (m) => `<button class="seg" data-mode="${m}" aria-pressed="${ui.mode === m}">${t(m)}</button>`;
    const count = (ic, k, v, to) => `<section class="card c6">${head(ic, t(k), v ? to : '')}<p class="big">${v}${v ? '' : `<small>${t('none')}</small>`}</p></section>`;
    return `<div class="grid"><section class="card c4"><div class="score">${gauge(d.score)}<b>${t('score')}</b><span class="muted">${t('checked', { n })}</span></div></section>
      <section class="card c8">${head('protection', t('sixAreas'))}${meters()}</section>
      <section class="card c12">${head('block', t('blocking'))}<div class="segs">${['mWatch', 'mAsk', 'mAuto'].map(seg).join('')}</div></section>
      ${count('list', 'waiting', chat.waiting(), 'chat')}${count('block', 'blocked', chat.blocked(), 'chat')}</div>`;
  },
  chat: () => chat.view(menu),
};

/* ---------- Render ---------- */
function render() {
  const lang = LANGS.find((l) => l.id === ui.lang);
  tag = lang.tag;
  t = makeT(ui.lang);
  d = load(ui.state);
  ui.page = pick(location.hash.slice(1), PAGES, 'overview');
  document.documentElement.lang = tag;
  document.documentElement.dataset.theme = ui.theme;
  document.title = `${t(ui.page)} · KYUU`;

  document.body.dataset.page = ui.page;
  chat.bind(t, d);
  side();
  $('top').innerHTML = `<h1>${t(ui.page)}</h1><div class="stage"><span>${t('preview')}</span>${[['intrusion', 'stIntrusion'], ['risk', 'stRisk'], ['safe', 'stSafe']].map(([s, k]) => `<button data-state="${s}" aria-pressed="${ui.state === s}">${t(k)}</button>`).join('')}</div>
    ${menu('lang', `${icon('globe', 19)}<span>${lang.name}</span>`, t('language'), LANGS.map((l) => ({ attr: `data-lang="${l.id}" lang="${l.tag}"`, label: l.name, on: l.id === ui.lang })))}
    <button class="round" data-theme-toggle aria-label="${t('theme')}">${icon(ui.theme === 'dark' ? 'sun' : 'moon', 20)}</button>`;
  $('page').innerHTML = VIEWS[ui.page]();
  for (const el of document.querySelectorAll('[data-h]')) el.style.height = `${el.dataset.h}%`;
  for (const el of document.querySelectorAll('[data-w]')) el.style.width = `${el.dataset.w}%`;
  for (const el of document.querySelectorAll('[data-grow]')) el.style.flexGrow = el.dataset.grow;
  $('tip').hidden = true;
  if (ui.page === 'chat') chat.toEnd($);
}
function side() {
  const counts = { chat: chat.waiting(), intrusions: d.intrusion ? 1 : 0, alerts: d.alerts.length };
  const tone = { chat: ' ask', intrusions: ' intr', alerts: '' };
  $('side').innerHTML = `<div class="brand">${mark(34, `beat${d.intrusion ? ' fast' : ''}`)}<span class="word" role="img" aria-label="KYUU"></span></div><nav class="nav">${PAGES.map((p) => `<a href="#${p}"${p === ui.page ? ' aria-current="page"' : ''}>${icon(p, 21)}<span>${t(p)}</span>${counts[p] ? `<span class="count${tone[p]}">${counts[p]}</span>` : ''}</a>`).join('')}</nav>`;
}

document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  const k = b?.dataset;
  const wasOpen = ui.menu;
  ui.menu = null;
  if (!b) { if (wasOpen) render(); return; }
  if (k.menu) ui.menu = wasOpen === k.menu ? null : k.menu;
  else if (k.hand) {
    chat.hand(k.hand);
    if (ui.page === 'chat') render();
    location.hash = 'chat';
    return;
  }
  else if (k.lang) ui.lang = localStorage.kyuuLang = k.lang;
  else if ('themeToggle' in k) ui.theme = localStorage.kyuuTheme = ui.theme === 'dark' ? 'light' : 'dark';
  else if (k.state) { ui.state = k.state; ui.open = null; ui.done.clear(); }
  else if (k.open) ui.open = ui.open === k.open ? null : k.open;
  else if (k.urgency) ui.urgency = k.urgency;
  else if (k.mode) ui.mode = k.mode;
  else if (k.engine) ui.engine = k.engine;
  else if (chat.click(k)) {
    render();
    if ('send' in k || k.ask) $('saybox').focus();
    return;
  }
  else if (k.step) ui.done.has(+k.step) ? ui.done.delete(+k.step) : ui.done.add(+k.step);
  else if (k.copy) {
    await navigator.clipboard.writeText(d.alerts.find((a) => a.id === k.copy).cmd.join('\n'));
    showTip(b, t('copied'));
    return;
  }
  const again = Object.entries(k).find(([n]) => n !== 'tip');
  render();
  if (again) document.querySelector(`button[data-${again[0].replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}="${again[1]}"]`)?.focus({ preventScroll: true });
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && ui.menu) { ui.menu = null; render(); }
  if (e.target.id === 'saybox' && e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    chat.send();
    render();
    $('saybox').focus();
  }
});
document.addEventListener('input', (e) => {
  if (e.target.id === 'saybox') chat.draft = e.target.value;
});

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
addEventListener('hashchange', () => { ui.open = null; render(); scrollTo(0, 0); });
render();
