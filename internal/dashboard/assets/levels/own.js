// The own server: from the first audit to the first problem that is gone. The data is real, so the bird
// is the only part of the game here.
import { TEXT } from './copy.js';
import { alertCopy } from '../alerts.js';
import { html } from '../html.js';
import { icon } from '../icons.js';
import { api, auditButton, command, plan } from '../page.js';
import { keep, note, save, t, tx } from './stage.js';

const copy = (a) => alertCopy(a, t.at, t);
const clock = (at) => new Intl.DateTimeFormat(t.lang.tag, { hour: 'numeric', minute: '2-digit' }).format(new Date(at));

export function choose(a) {
  save.own = a && { id: a.id, host: a.host, rule: a.rule, vars: a.vars, raw: a.raw, seen: a.seen };
  keep();
}

// A chosen problem can leave the list because somebody accepted it. Only the store knows that an audit
// read the server and did not find it any more.
export async function settle(d) {
  const { own } = save;
  const a = d.alerts.find((x) => x.id === own?.id);
  if (a && own.fixed) choose(a); // it came back
  if (!own || own.fixed || a) return;
  let status = '';
  try {
    status = (await api(`findings/${encodeURIComponent(own.id)}`)).status;
  } catch (e) {
    if (e.status !== 404) return; // the next look at the data asks again
  }
  if (status === 'fixed') own.fixed = true;
  else delete save.own;
  keep();
}

// The screen for the data: the first line that applies.
export function stateOf(d) {
  if (save.own?.fixed) return 'done';
  if (d.alerts.some((a) => a.id === save.own?.id)) return 'fix';
  if (d.alerts.length) return 'report';
  if (d.audit === 'running' || d.audit === 'failed') return d.audit;
  return d.servers.length ? 'clean' : 'connect';
}

const good = (title) => html`<h1 class="good">${icon('check', 32, 2.6)}${title}</h1>`;
const regular = (d) => (d.audits ? '' : html`<p class="muted">${tx(TEXT.regular)}</p>`);
const toConsole = (page) => html`<a class="btn" href="/#${page}">${tx(TEXT.openPage, { page: t(page) })}</a>`;

export const VIEWS = {
  connect: (d) => html`<h1>${t('connect')}</h1><p>${t('connectSub')}</p>
    ${command(t, 'init', d.commands.init, tx(TEXT.runInit))}
    <p>${tx(TEXT.askInit, { q: html`<code class="mono whole">Target SSH host</code>` })}</p><p>${tx(TEXT.afterInit)}</p>`,
  running: () => html`<h1>${t('firstCheck')}</h1><p>${tx(TEXT.soonHere)}</p>`,
  failed: (d) => html`<h1>${t('firstCheckFailed')}</h1>${command(t, 'audit', d.commands.audit, t('seeWhy'))}`,
  report(d) {
    const able = d.alerts.filter((a) => a.cmd.length);
    const a = able[0] || d.alerts.find((x) => x.before?.length) || d.alerts[0];
    const rest = able.slice(1);
    return html`<h1>${d.alerts.length > 1 ? tx(TEXT.startWith, { n: d.alerts.length }) : tx(TEXT.onlyThis)}</h1>
      <div class="first"><span class="pill ${a.u}">${t(a.u)}</span><h2>${copy(a).title}</h2><p class="muted">${a.host}</p><button class="btn" data-fix="${a.id}">${tx(TEXT.fixThis)}</button></div>
      ${rest.length ? html`<div><h3>${tx(TEXT.another)}</h3><ul class="rows">${rest.map((x) => html`<li><button class="row" data-fix="${x.id}"><i class="dot ${x.u}"></i><span class="grow"><b>${copy(x).title}</b><span class="sub">${x.host}</span></span>${icon('chev', 18)}</button></li>`)}</ul></div>` : ''}`;
  },
  fix(d) {
    const a = d.alerts.find((x) => x.id === save.own.id);
    const { title, action } = copy(a);
    const button = auditButton(t, d, 'btn');
    const unread = d.audits && a.seen < d.audits.last;
    const result = unread
      ? html`${note(tx(TEXT.unread, { time: clock(d.audits.last), host: a.host }))}${command(t, 'audit', d.commands.audit, t('seeWhy'))}`
      : a.seen > save.own.seen ? note(tx(TEXT.still, { time: clock(a.seen) })) : '';
    return html`<h1>${title}</h1><p class="muted">${a.host} · ${action}</p>
      ${plan(t, a, t('lFix', { host: a.host }))}
      ${a.cmd.length ? html`<h2>${tx(TEXT.thenCheck)}</h2>` : ''}
      ${d.audits?.running ? '' : result}
      ${button || (unread ? '' : command(t, 'audit', d.commands.audit, tx(TEXT.secondTerminal)))}
      ${d.alerts.some((x) => x.cmd.length && x.id !== a.id) ? html`<button class="g-link" data-fix="">${tx(TEXT.another)}</button>` : ''}`;
  },
  done(d) {
    const n = d.alerts.length;
    return html`${good(tx(TEXT.fixed))}<p><b>${copy(save.own).title}</b><br>${save.own.host}</p>
      <p>${n ? tx(TEXT.leftOver, { n }) : tx(TEXT.noneLeft)}</p>${toConsole(n ? 'alerts' : 'overview')}${regular(d)}`;
  },
  clean: (d) => html`${good(t('noAlerts'))}<p>${tx(TEXT.serversChecked, { n: d.servers.length })}</p>${toConsole('overview')}${regular(d)}`,
};
