// The pages about alerts: all of them, and one with the way to fix it.
import { badge } from './charts.js';
import { html } from './html.js';
import { nameOf } from './i18n.js';
import { icon } from './icons.js';
import { asksWhose, claims, whose } from './keys.js';
import { groups, nameList, plan, undo } from './page.js';

const MAX_HOSTS = 8;
// What an alert is about, by the beginning of its rule.
const SIGNS = [
  [/ssh_key|no_trust|key|secret|password|token|credential/, 'key'], [/^(live|idp\.password|forensics\.(outbound|agent|windows_probe|suspicious))/, 'thief'],
  [/^(identity|idp|org|cloud\.iam|ad)\./, 'person'], [/^(nday|ci\.vulnerable)|old_version/, 'wrench'],
  [/^(zt02|network|cloud\.sg|k8s\.exposed)/, 'open'], [/^zt04/, 'wall'], [/container|k8s|zt06/, 'box'],
  [/^(zt05|proxy|l0)|website|webroot|web_script/, 'web'], [/^egress/, 'globe'], [/^fix/, 'again'],
];
const sign = (a) => SIGNS.find(([re]) => re.test(a.rule))?.[1] || 'warn';

export function alertRow({ t, copy }, { u, alerts }) {
  const [first] = alerts;
  return html`<li><a class="row" href="#alerts/${first.id}">${badge(sign(first), u, 22)}<span class="grow"><b>${copy(first).title}</b><span class="sub">${nameList(t, alerts.map((a) => ({ id: a.host })))}</span></span><span class="sr">${t(u)}</span>${icon('chev', 18, 1.8, 'chev')}</a></li>`;
}

/* ---------- One ---------- */
const ladder = (t, a) => html`<ol class="ladder">${plan(t, a).filter(Boolean).map((x) => html`<li>${x}</li>`)}</ol>${undo(t, a)}`;
const about = (t, a) => html`${a.ai ? html`<div class="note"><h3>${t('aiNote')}</h3><p>${a.ai}</p></div>` : ''}<div class="facts"><span>${t('rawName')} <b>${a.raw}</b></span><span>${t('number')} <b class="mono">${a.id}</b></span>${a.ticket ? html`<a href="${a.ticket}" target="_blank" rel="noreferrer">${t('ticket')}</a>` : ''}</div>`;
function one(k, { u, alerts }) {
  const { t, d, ui, copy } = k;
  const [a] = alerts;
  if (alerts.every(asksWhose)) return html`<div class="grid"><section class="card c12 more">${whose(t, alerts, ui.foreign)}</section></div>`;
  const place = (x) => (d.servers.some((s) => s.id === x.host) ? html`<a class="chip" href="#assets/${encodeURIComponent(x.host)}">${icon('assets', 15)}${nameOf(x.host)}</a>` : html`<span class="chip">${icon('assets', 15)}${nameOf(x.host)}</span>`);
  // KYUU does it when asked. The person can do it by hand, and that is all there is on a page that may change nothing.
  const byHand = (x) => html`<details class="more" data-fold="by hand ${x.id}"${d.interactive ? '' : ' open'}><summary>${t('byHand')}</summary>${ladder(t, x)}${about(t, x)}</details>`;
  const each = (x) => html`<section class="card c12"><div class="acts-line at">${place(x)}<span class="go-end acts-line">${k.handOff(x.id)}${claims(t, x)}</span></div>${byHand(x)}</section>`;
  return html`<div class="grid"><section class="card c12 case ${u}">${badge(sign(a), u, 40)}<div><span class="pill ${u}">${t(u)}</span><h2>${copy(a).action}</h2>${alerts.length === 1 ? html`<div class="chips">${place(a)}</div>` : ''}</div>${alerts.length === 1 ? html`<div class="acts-line">${k.handOff(a.id, t('askAI'), '')}${claims(t, a)}</div>` : ''}</section>
    ${alerts.length === 1 ? html`<section class="card c12">${byHand(a)}</section>` : alerts.map(each)}</div>`;
}

/* ---------- All ---------- */
function all(k, lost) {
  const { t, d, ui, urgencies, countBy } = k;
  const notice = lost ? html`<section class="card c12 notice">${icon('okRing', 22)}<b>${t(lost)}</b></section>` : '';
  if (!d.alerts.length) return html`<div class="grid">${notice}<section class="card c12">${k.noAlerts()}</section></div>`;
  const rows = k.rowsNow();
  const c = countBy(rows);
  if (!c[ui.urgency]) ui.urgency = 'all'; // the last of them is gone
  const list = rows.filter((r) => ui.urgency === 'all' || r.u === ui.urgency);
  const level = (u) => html`<button class="fact level ${c[u] ? u : ''}" data-urgency="${u}" aria-pressed="${ui.urgency === u}"${c[u] ? '' : ' disabled'}><span class="fact-top"><i class="dot ${u}"></i></span><b class="num">${k.num(c[u])}</b><span>${t(u)}</span></button>`;
  const hosts = groups(k.weaknesses(), (a) => a.host).sort((a, b) => b[1].length - a[1].length).slice(0, MAX_HOSTS);
  const bars = hosts.map(([host, items]) => {
    const n = countBy(items);
    return html`<div class="stackrow"><span title="${nameOf(host)}">${nameOf(host)}</span><div class="stack" data-w="${(items.length / hosts[0][1].length) * 100}">${urgencies.filter((u) => n[u]).map((u) => html`<i class="${u}" data-grow="${n[u]}" data-tip="${`${nameOf(host)}\n${t(u)} ${n[u]}`}"></i>`)}</div><b class="num">${items.length}</b></div>`;
  });
  return html`<div class="grid">${notice}<div class="facts-grid three c12">${urgencies.map(level)}</div>
    <section class="card ${hosts.length > 1 ? 'c8' : 'c12'}"><ul class="rows">${list.map((r) => alertRow(k, r))}</ul></section>
    ${hosts.length > 1 ? html`<section class="card c4 by-host">${k.head('assets', t('byServer'))}${bars}</section>` : ''}</div>`;
}

const rowAt = (k, id) => id && k.rowsNow().find((r) => r.alerts.some((a) => a.id === id));
export const alertsTrail = (k, [id]) => (rowAt(k, id) ? [k.copy(rowAt(k, id).alerts[0]).title] : []);
export function alertsPage(k, [id]) {
  const row = rowAt(k, id);
  return row ? one(k, row) : all(k, k.ui.missing === 'alert' ? 'noAlert' : id ? 'alertGone' : '');
}
