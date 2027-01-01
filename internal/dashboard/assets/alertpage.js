// The pages about alerts: all of them, and one with the way to fix it.
import { badge } from './charts.js';
import { types } from './habit.js';
import { html } from './html.js';
import { fill, nameOf } from './i18n.js';
import { icon } from './icons.js';
import { ignoreButton } from './ignore.js';
import { asksWhose, claims, whose } from './keys.js';
import { MANY, auditButton, canAudit, findBox, groups, matches, nameList, planOn, undo } from './page.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  open: ['待处理', 'To fix', '처리 필요', '未対応'],
  ignored: ['已忽略', 'Ignored', '무시됨', '無視中'],
  fixed: ['已修好', 'Fixed', '해결됨', '修正済み'],
  back: ['恢复', 'Restore', '되돌리기', '元に戻す'],
  until: ['{time}重新提醒', 'Comes back {time}', '{time} 다시 알림', '{time}に再び通知'],
  always: ['一直忽略', 'For good', '계속 무시', 'ずっと無視'],
  meant: ['故意的', 'Intended', '의도된 설정', '意図した設定'],
  false: ['误报', 'False alarm', '오탐', '誤検知'],
  last: ['最后出现{time}', 'Last seen {time}', '마지막 확인 {time}', '最後に確認 {time}'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const MAX_HOSTS = 8;
const MANY_ALERTS = 20; // a list with more can be searched; the box stays while there is something in it
const FEW = 3; // servers with the same alert that each have a card of their own
// What an alert is about, by the beginning of its rule.
const SIGNS = [
  [/ssh_key|no_trust|key|secret|password|token|credential/, 'key'], [/^(live|idp\.password|forensics\.(outbound|agent|windows_probe|suspicious))/, 'thief'],
  [/^(identity|idp|org|cloud\.iam|ad)\./, 'person'], [/^(nday|ci\.vulnerable)|old_version/, 'wrench'],
  [/^(zt02|network|cloud\.sg|k8s\.exposed)/, 'open'], [/^zt04/, 'wall'], [/container|k8s|zt06/, 'box'],
  [/^(zt05|proxy|l0)|website|webroot|web_script/, 'web'], [/^egress/, 'globe'], [/^fix/, 'again'],
];
const sign = (a) => SIGNS.find(([re]) => re.test(a.rule))?.[1] || 'warn';

export function alertRow({ t, copy, ui }, { u, alerts }) {
  const [first] = alerts;
  return html`<li><a class="row" href="#alerts/${first.id}">${badge(sign(first), u, 22)}<span class="grow"><b>${copy(first).title}</b><span class="sub">${nameList(t, alerts.map((a) => ({ id: a.host })))}</span>${types(ui) ? html`<span class="sub mono">${first.rule} · ${first.id}</span>` : ''}</span><span class="sr">${t(u)}</span>${icon('chev', 18, 1.8, 'chev')}</a></li>`;
}

/* ---------- One ---------- */
const ladder = (t, d, a) => html`<ol class="ladder">${planOn(t, d, a, d.servers.some((s) => s.id === a.host) ? '' : t('fix')).filter(Boolean).map((x) => html`<li>${x}</li>`)}</ol>${undo(t, a)}`;
// The names that other tools use for it, for who types.
const facts = (a) => html`<div class="facts mono"><span>${a.rule}</span>${Object.entries(a.vars || {}).filter(([, v]) => v).map(([name, v]) => html`<span>${name}=<b>${v}</b></span>`)}</div>`;
const about = (t, a, typed) => html`${typed ? facts(a) : ''}${a.ai ? html`<div class="note"><h3>${t('aiNote')}</h3><p>${a.ai}</p></div>` : ''}<div class="facts"><span>${t('rawName')} <b>${a.raw}</b></span><span>${t('number')} <b class="mono">${a.id}</b></span>${a.ticket ? html`<a href="${a.ticket}" target="_blank" rel="noreferrer">${t('ticket')}</a>` : ''}</div>`;
// An AI does it when asked. Without one, or on a page that may change nothing, the person does it by hand.
const byHand = ({ t, d, ui, withAI }, x, again = '') => html`<details class="more" data-fold="by hand ${x.id}"${d.interactive && withAI() && !types(ui) ? '' : ' open'}><summary>${t('byHand')}</summary>${ladder(t, d, x)}${again}${about(t, x, types(ui))}</details>`;
function one(k, { u, alerts }) {
  const { t, d, ui, copy } = k;
  const [a] = alerts;
  if (alerts.every(asksWhose)) return html`<div class="grid"><section class="card c12">${whose(t, alerts, ui.foreign)}</section></div>`;
  const place = (x) => (d.servers.some((s) => s.id === x.host) ? html`<a class="chip" href="#assets/${encodeURIComponent(x.host)}">${icon('assets', 15)}${nameOf(x.host)}</a>` : html`<span class="chip">${icon('assets', 15)}${nameOf(x.host)}</span>`);
  const each = (x) => html`<div class="acts-line at">${place(x)}<span class="go-end acts-line">${k.handOff(x.id)}${ignoreButton(t, d, [x.id])}${claims(t, x)}</span></div>${byHand(k, x)}`;
  const ids = alerts.map((x) => x.id);
  const again = canAudit(d) ? html`<div class="acts-line">${auditButton(t, d, 'btn small quiet')}</div>` : ''; // after the fix
  return html`<div class="grid"><section class="card c12 case ${u}">${badge(sign(a), u, 40)}<div><span class="pill ${u}">${t(u)}</span><h2>${copy(a).action}</h2>${alerts.length === 1 ? html`<div class="chips">${place(a)}</div>` : ''}</div>${alerts.length === 1 ? html`<div class="acts-line at">${k.handOff(a.id, undefined, '')}${ignoreButton(t, d, ids)}${claims(t, a)}</div>` : html`<div class="acts-line at">${ignoreButton(t, d, ids, true)}</div>`}</section>
    ${alerts.length === 1 ? html`<section class="card c12">${byHand(k, a, again)}</section>`
    : alerts.length > FEW ? html`<section class="card c12"><ul class="rows many">${alerts.map((x) => html`<li>${each(x)}</li>`)}</ul></section>`
      : alerts.map((x) => html`<section class="card c12">${each(x)}</section>`)}</div>`;
}

/* ---------- Ignored and fixed ---------- */
const reasons = ({ t, when }, a) => [say(t, a.false_alarm ? 'false' : 'meant'), a.until ? say(t, 'until', { time: when(a.until) }) : say(t, 'always')].join(' · ');
const restore = ({ t, d }, a) => (d.interactive ? html`<button class="btn small quiet" data-restore="${a.id}">${icon('undo', 18)}${say(t, 'back')}</button>` : '');
const PAST = {
  ignored: (k, a) => html`<li class="letter"><a class="row" href="#alerts/${a.id}">${badge(sign(a), '', 22)}<span class="grow"><b>${k.copy(a).title}</b><span class="sub">${nameOf(a.host)} · ${reasons(k, a)}</span></span></a>${restore(k, a)}</li>`,
  fixed: (k, a) => html`<li class="row">${badge(sign(a), 'good', 22)}<span class="grow"><b>${k.copy(a).title}</b><span class="sub">${nameOf(a.host)} · ${say(k.t, 'last', { time: k.when(a.seen) })}</span></span></li>`,
};
const pastOf = (d, part) => ({ ignored: d.ignored, fixed: d.repaired })[part] || [];
function past(k, part) {
  const { t, d, ui } = k;
  const list = pastOf(d, part);
  const found = list.filter((a) => matches(ui.find, words(k, a)));
  return html`<div class="grid">${tabs(k, part)}${list.length > MANY_ALERTS || ui.find ? findBox(t, ui.find) : ''}<section class="card c12">${found.length ? html`<ul class="rows">${found.map((a) => PAST[part](k, a))}</ul>` : html`<div class="empty">${t('notFound')}</div>`}</section></div>`;
}
function ignored(k, a) {
  const { t, copy } = k;
  return html`<div class="grid"><section class="card c12 case">${badge(sign(a), '', 40)}<div><span class="pill">${say(t, 'ignored')}</span><h2>${copy(a).title}</h2><span class="muted">${nameOf(a.host)} · ${reasons(k, a)}</span></div><div class="acts-line">${restore(k, a)}</div></section>
    <section class="card c12">${byHand(k, a)}</section></div>`;
}
// The way to the other lists, while there is something in them.
function tabs({ t, d, rowsNow }, on) {
  if (!d.ignored.length && !d.repaired.length) return '';
  const tab = (part, to, n) => (n || part === on ? html`<a class="seg" href="#alerts${to}"${part === on ? html` aria-current="true"` : ''}>${say(t, part)} <span class="num">${n}</span></a>` : '');
  return html`<nav class="tabs c12">${tab('open', '', rowsNow().length)}${tab('ignored', '/ignored', d.ignored.length)}${tab('fixed', '/fixed', d.repaired.length)}</nav>`;
}
const words = (k, a) => [k.copy(a).title, a.raw, a.host, nameOf(a.host), a.id, k.d.servers.find((s) => s.id === a.host)?.address];

/* ---------- All ---------- */
function all(k, lost) {
  const { t, d, ui, urgencies, countBy } = k;
  const notice = html`${lost ? html`<section class="card c12 notice${lost === 'noAlert' ? ' none' : ''}">${icon(lost === 'noAlert' ? 'ask' : 'okRing', 22)}<b>${t(lost)}</b></section>` : ''}${tabs(k, 'open')}`;
  if (!d.alerts.length) return html`<div class="grid">${notice}<section class="card c12">${k.noAlerts()}</section></div>`;
  const every = k.rowsNow();
  if (!d.alerts.some((a) => a.host === ui.host)) ui.host = '';
  const rows = every.filter((r) => r.alerts.some((a) => (!ui.host || a.host === ui.host) && matches(ui.find, words(k, a))));
  const c = countBy(rows);
  if (!c[ui.urgency]) ui.urgency = 'all'; // none of them is left
  const list = rows.filter((r) => ui.urgency === 'all' || r.u === ui.urgency);
  const level = (u) => html`<button class="fact level ${c[u] ? u : ''}" data-urgency="${u}" aria-pressed="${ui.urgency === u}"${c[u] ? '' : ' disabled'}><span class="fact-top"><i class="dot ${u}"></i></span><b class="num">${k.num(c[u])}</b><span>${t(u)}</span></button>`;
  const hosts = groups(k.weaknesses(), (a) => a.host).sort((a, b) => b[1].length - a[1].length).slice(0, MAX_HOSTS);
  const bars = hosts.map(([host, items]) => {
    const n = countBy(items);
    return html`<button class="stackrow" data-host="${host}" aria-pressed="${ui.host === host}"><span title="${nameOf(host)}">${nameOf(host)}</span><div class="stack" data-w="${(items.length / hosts[0][1].length) * 100}">${urgencies.filter((u) => n[u]).map((u) => html`<i class="${u}" data-grow="${n[u]}" data-tip="${`${nameOf(host)}\n${t(u)} ${n[u]}`}"></i>`)}</div><b class="num">${items.length}</b></button>`;
  });
  return html`<div class="grid">${notice}${every.length > MANY_ALERTS || d.servers.length > MANY || ui.find ? findBox(t, ui.find) : ''}<div class="facts-grid three c12">${urgencies.map(level)}</div>
    <section class="card ${hosts.length > 1 ? 'c8' : 'c12'}">${list.length ? html`<ul class="rows">${list.map((r) => alertRow(k, r))}</ul>` : html`<div class="empty">${t('notFound')}</div>`}</section>
    ${hosts.length > 1 ? html`<section class="card c4 by-host">${k.head('assets', t('byServer'))}${bars}</section>` : ''}</div>`;
}

const rowAt = (k, id) => id && k.rowsNow().find((r) => r.alerts.some((a) => a.id === id));
const at = (list, id) => list.find((a) => a.id === id);
export function alertsTrail(k, [id]) {
  const a = rowAt(k, id)?.alerts[0] || at(k.d.ignored, id);
  return a ? [k.copy(a).title] : pastOf(k.d, id).length ? [say(k.t, id)] : [];
}
export function alertsPage(k, [id]) {
  const { d, ui } = k;
  const row = rowAt(k, id);
  if (row) return one(k, row);
  if (at(d.ignored, id)) return ignored(k, at(d.ignored, id));
  if (pastOf(d, id).length) return past(k, id);
  return all(k, at(d.repaired, id) ? 'alertGone' : ui.missing === 'alert' || id && !Object.hasOwn(PAST, id) ? 'noAlert' : '');
}
