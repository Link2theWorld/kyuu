// The own server: from the first audit to the first problem that is gone. The data is real, so the bird
// is the only part of the game here.
import { NEXT, TEXT } from './copy.js';
import { alertCopy, alertRows } from '../alerts.js';
import { html } from '../html.js';
import { icon } from '../icons.js';
import { api, auditButton, canAudit, command, groups, lookUp, missed, missedTitle, named, nameList, plan, undo, unsure, whyMissed } from '../page.js';
import { SETUP, addButton, againButton, toMine } from '../servers.js';
import { compareHere } from '../settings.js';
import { keep, note, save, t, tx } from './stage.js';

const copy = (a) => alertCopy(a, t.at, t);
const rows = (alerts) => alertRows(alerts, t.at, t).length; // as the page of the alerts counts them
// The last level is about what a check finds and can call fixed, not about what the logs show now.
const problems = (d) => d.alerts.filter((a) => !a.rule.startsWith('live.'));
// The most urgent first, and of these the ones that say how to fix them.
const URGENCY = ['now', 'soon', 'later'];
const effort = (a) => (a.cmd.length ? 0 : a.before?.length ? 1 : 2);
const ranked = (d) => problems(d).sort((a, b) => URGENCY.indexOf(a.u) - URGENCY.indexOf(b.u) || effort(a) - effort(b));
const byId = (d, id) => d.alerts.find((a) => a.id === id);
const clock = (at) => new Intl.DateTimeFormat(t.lang.tag, { hour: 'numeric', minute: '2-digit' }).format(new Date(at));

// first is the problem that somebody chose, when a was chosen to finish its fix.
export function choose(a, first) {
  save.own = a && { id: a.id, host: a.host, rule: a.rule, vars: a.vars, raw: a.raw, seen: a.seen, first };
  keep();
}

// A chosen problem can leave the list because somebody accepted it. Only the store knows that an audit
// read the server and did not find it any more.
export async function settle(d) {
  const { own } = save;
  if (!own) return;
  const back = byId(d, own.first?.id) || (own.fixed && byId(d, own.id));
  if (back) choose(back);
  if (back || own.fixed || byId(d, own.id)) return;
  let status = '';
  try {
    status = (await api(`findings/${encodeURIComponent(own.id)}`)).status;
  } catch (e) {
    if (e.status !== 404) return; // the next look at the data asks again
  }
  if (save.own !== own) return; // somebody chose another one meanwhile
  // A fix that nobody confirms comes undone, and the problem comes back with it.
  const open = d.alerts.find((a) => a.rule === 'fix.unconfirmed' && a.host === own.host);
  if (status !== 'fixed') delete save.own;
  else if (open) choose(open, own.first || own);
  else own.fixed = true;
  keep();
}

// The screen for the data: the first line that applies.
export function stateOf(d) {
  if (d.sample) return 'connect';
  if (save.own?.fixed) return 'done';
  if (byId(d, save.own?.id)) return 'fix';
  if (problems(d).length) return 'report';
  if (d.audit === 'running' || d.audit === 'failed') return d.audit;
  if (missed(d).length) return 'missed';
  if (d.checked) return d.alerts.length ? 'live' : 'clean';
  return d.locked ? 'locked' : 'connect';
}

// How the own server ends the game: a problem is fixed and stays so, or there was none.
export const ending = (d) => (d.fixed && !d.alerts.some((a) => a.rule === 'fix.unconfirmed') ? 'done' : stateOf(d) === 'clean' ? 'clean' : '');

const good = (title) => html`<h1 class="good">${icon('check', 32, 2.6)}${title}</h1>`;
const regular = (d) => (d.locked ? html`<p class="muted">${tx(TEXT.regular)}</p>` : '');
const toConsole = (page, cls = 'btn') => html`<a class="${cls}" href="/#${page}">${tx(TEXT.openPage, { page: t(page) })}</a>`;
const again = (d) => auditButton(t, d, 'btn') || command(t, 'audit', d.commands.audit, d.audit === 'failed' ? t('seeWhy') : tx(TEXT.secondTerminal));

/* ---------- What the last check did not read ---------- */
const setup = (d, id, servers) => (d.setup ? servers.map((s) => againButton(t, d, s.id)) : command(t, `setup ${id}`, d.commands.setup, tx(TEXT.listAgain)));
// The parts that are missing of servers that were read otherwise.
const unread = (d, servers = d.servers) => {
  const partly = servers.filter((s) => s.unread.length);
  const parts = (s) => s.unread.map((p) => named(t, 'u:', p)).join(tx(TEXT.comma));
  const lines = groups(partly, parts).map(([what, on]) => html`<p class="muted">${tx(TEXT.parts, { host: nameList(t, on), parts: what })}</p>`);
  return html`${lines}${partly.some((s) => s.setup) ? html`${d.setup ? '' : html`<p>${tx(TEXT.readAgain)}</p>`}${setup(d, 'parts', partly.filter((s) => s.setup))}` : ''}${partly.some((s) => s.sync) ? compareHere(t, d) || lookUp(t, d, partly) : ''}`;
};
// The setup of a server is not finished, or its identity has to be recorded again.
function miss(d, list) {
  const [first] = list;
  const why = first.kind ? '' : first.why;
  const next = NEXT[why] && !(d.setup && SETUP.includes(why) && why !== 'host_key_changed');
  return html`<div class="first"><h2>${nameList(t, list)}</h2><p class="muted">${whyMissed(t, d, first)}</p>${next ? html`<p>${tx(NEXT[why])}</p>` : ''}
    ${SETUP.includes(why) ? setup(d, why, list) : ''}</div>`;
}
const misses = (d) => groups(missed(d), (m) => whyMissed(t, d, m)).map(([, list]) => miss(d, list));
const inTerminal = (d) => (canAudit(d) ? html`<p>${t('inTerminal')}</p>` : '');
const stopped = (d) => html`${inTerminal(d)}${again(d)}`;
// What the logs show is on a page of its own.
const inLogs = (d, cls) => {
  const n = rows(d.alerts.filter((a) => a.rule.startsWith('live.')));
  return n ? html`<p>${tx(TEXT.inLogs, { n })}</p>${toConsole('alerts', cls)}` : '';
};
// Under a list of problems: what is not in it.
const gap = (d) => {
  const lost = d.audit === 'failed' ? html`<h3>${t('firstCheckFailed')}</h3>${inTerminal(d) || again(d)}` : missed(d).length ? html`<h3>${t('missed')}</h3>${misses(d)}` : '';
  return html`${lost}${unread(d)}`;
};
// What a check can say about the chosen problem.
function result(d, a) {
  const server = d.servers.find((s) => s.id === a.host);
  // The last check did not see it, and could not call it fixed. Checks in a terminal only leave the reason.
  const lost = d.audits ? a.seen < d.audits.last : server?.why;
  if (d.audit === 'failed') return html`${note(t('firstCheckFailed'))}${inTerminal(d)}`;
  if (lost && server?.why) return html`${note(tx(TEXT.unread, { host: a.host }))}${miss(d, [server])}`;
  const time = clock(lost ? d.audits.last : a.seen);
  const doubt = note(tx(TEXT.unsure, { time }));
  const checked = lost || a.seen > save.own.seen; // since somebody chose it
  if (server?.unread.length) return html`${checked ? doubt : ''}${unread(d, [server])}`;
  if (!checked) return '';
  if (!lost) return note(tx(TEXT.still, { time }));
  return html`${doubt}${missed(d).length ? gap(d) : html`<p class="muted">${tx(TEXT.notInCheck)}</p>`}`;
}

export const VIEWS = {
  connect: (d) => html`<h1>${t('connect')}</h1><p>${t('connectSub')}</p>
    ${addButton(t, d, 'btn') || toMine(t, d, 'btn') || html`${command(t, 'init', d.commands.init, tx(TEXT.runInit))}
    <p>${tx(TEXT.askInit, { q: html`<code class="mono whole">Target SSH host</code>` })}</p><p>${tx(TEXT.afterInit)}</p>`}`,
  locked: () => html`<h1>${t('locked')}</h1><p>${t('lockedSub')}</p><p>${tx(TEXT.listToo)}</p>`,
  running: () => html`<h1>${t('firstCheck')}</h1><p>${tx(TEXT.soonHere)}</p>`,
  failed: (d) => html`<h1>${t('firstCheckFailed')}</h1>${stopped(d)}`,
  missed: (d) => html`<h1>${missedTitle(t, d)}</h1>${misses(d)}${unread(d)}${again(d)}`,
  report(d) {
    const all = ranked(d);
    const [a, ...rest] = all;
    return html`<h1>${rest.length ? tx(TEXT.startWith, { n: all.length }) : tx(unsure(d) || d.alerts.length > 1 ? TEXT.firstThis : TEXT.onlyThis)}</h1>
      <div class="first"><span class="pill ${a.u}">${t(a.u)}</span><h2>${copy(a).title}</h2><p class="muted">${a.host}</p><button class="btn" data-fix="${a.id}">${tx(TEXT.fixThis)}</button></div>
      ${rest.length ? html`<div><h3>${tx(TEXT.another)}</h3><ul class="rows">${rest.map((x) => html`<li><button class="row" data-fix="${x.id}"><i class="dot ${x.u}"></i><span class="grow"><b>${copy(x).title}</b><span class="sub">${x.host}</span></span>${icon('chev', 18)}</button></li>`)}</ul></div>` : ''}
      ${gap(d)}${inLogs(d, 'g-link')}`;
  },
  fix(d) {
    const a = byId(d, save.own.id);
    const { title, action } = copy(a);
    return html`<h1>${title}</h1><p class="muted">${a.host} · ${action}</p>
      ${effort(a) === 2 ? html`<p>${tx(TEXT.noCommands)}</p>` : plan(t, a, t('lFix', { host: a.host }))}
      ${a.cmd.length ? html`<h2>${tx(TEXT.thenCheck)}</h2>` : ''}
      ${d.audits?.running ? '' : result(d, a)}
      ${again(d)}${undo(t, a)}
      ${problems(d).some((x) => x.id !== a.id) ? html`<button class="g-link" data-fix="">${tx(TEXT.another)}</button>` : ''}`;
  },
  done(d) {
    const n = rows(d.alerts);
    const rest = n ? html`<p>${tx(TEXT.leftOver, { n })}</p>${gap(d)}${toConsole('alerts')}`
      : d.audit === 'failed' ? html`<h2>${t('firstCheckFailed')}</h2>${stopped(d)}`
        : missed(d).length ? html`<h2>${missedTitle(t, d)}</h2>${misses(d)}${unread(d)}${again(d)}`
          : html`<p>${tx(TEXT.noneLeft)}</p>${unread(d)}${toConsole('overview')}`;
    return html`${good(tx(TEXT.fixed))}<p><b>${copy(save.own.first || save.own).title}</b><br>${save.own.host}</p>${rest}${regular(d)}`;
  },
  live: (d) => html`<h1>${tx(TEXT.onlyLogs)}</h1>${unread(d)}${inLogs(d)}${regular(d)}`,
  clean: (d) => html`${good(t('noAlerts'))}<p>${tx(TEXT.serversChecked, { n: d.checked })}</p>${unread(d)}${toConsole('overview')}${regular(d)}`,
};
