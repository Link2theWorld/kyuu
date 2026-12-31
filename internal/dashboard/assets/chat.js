// Chat page: conversations, the agent team and approvals. The server runs the agents; this file draws them.
import { addresses, askCode, because, cost, elsewhere, ending, held, lines, places, requests, unsettled } from './blocking.js';
import { guardButton } from './guard.js';
import { html, putEach, renew } from './html.js';
import { COPY_KEYS, nameOf } from './i18n.js';
import { inOrder } from './page.js';

export const ROLES = ['surface', 'identity', 'deception', 'forensics', 'response', 'code', 'guard', 'report'];
const NAME = { lead: 'aLead', surface: 'aSurface', identity: 'aIdentity', deception: 'aDeception', forensics: 'aForensics', response: 'aResponse', code: 'aCode', guard: 'aGuard', report: 'aReport' };
const DOING = { lead: 'gLead', surface: 'gSurface', identity: 'gIdentity', deception: 'gDeception', forensics: 'gForensics', response: 'gResponse', code: 'gCode', guard: 'gGuard', report: 'gReport' };
const ICON = { surface: 'globe', identity: 'person', deception: 'file', forensics: 'box', response: 'wrench', code: 'code', guard: 'block', report: 'mail' };
const STATUS = { idle: ['sIdle', ''], work: ['sWork', 'work'], done: ['sDone', 'good'], ask: ['sAsk', 'soon'], fail: ['sFail', 'soon'], todo: ['waits', 'intr'] };
const GROUPS = ['incident', 'fix', 'check', 'talk'];
// What the server adds to the conversation of an incident by itself.
const NEWS = ['iFirst', 'iFirstOwn', 'iFirstLogin', 'iJoined', 'iJoinedOwn', 'iJoinedLogin', 'iJoinedMany', 'iAgain', 'iAgainOwn', 'iAgainLogin'];
const QUESTIONS = { q1: 'check', q2: 'top', q3: 'intrusion', q4: 'fix' };
const LINK = { alerts: 'seeAlerts', assets: 'seeFix', intrusions: 'steps', protection: 'protection' };
const ACT = {
  block_source: 'acSource', block_sources: 'acSources', restrict_service_port: 'acPort', rate_limit_port: 'acRate', block_oob_egress: 'acEgress',
  disable_chat_ui_item: 'acChat', block_gateway_key: 'acKey', waf_rule: 'acWaf',
};
// Enforcement states of actions that are over.
const ENDED = {
  rejected: 'rejected', rolled_back: 'undone', expired: 'xExpired', approval_expired: 'xLate',
  drafted: 'xDraft', simulated: 'xDry', refused: 'xRefused', failed: 'xFailed',
};

export function createChat({ api, icon, mark, copy, alertById, plan, again, when, reason, offers, menus, dialog, onChange, still }) {
  let t;
  let d;
  let list = [];
  let current = blank();
  let openAgent = null;
  let history = false;
  let shelf = false; // whether the archive is open
  let latest = 0;
  let opening; // While a conversation opens, news about the previous one may only update the list.
  let sending = false;
  let onShow; // the conversation in the log
  let writing = ''; // the answer that the AI is at
  let began = 0; // when the run on screen was first seen
  let typed = 0; // characters of it on the page
  let typing;
  let folder; // source code for the next message, where the person changed it
  const c = { draft: '' };

  function blank() {
    return { id: '', title: '', running: false, agents: {}, messages: [] };
  }
  const actionById = (id) => d.actions.find((a) => a.id === id);
  const vars = (v) => ({ ...v, ...(v?.links && { links: v.links.split(',').map((w) => t(`y:${w}`)).join(' · ') }), ...(v?.from && { from: nameOf(v.from) }), ...(v?.on && { on: nameOf(v.on) }) });
  const line = (x) => x.raw ?? t(x.k, COPY_KEYS.includes(`w:${x.vars?.code}`) ? { ...x.vars, why: t(`w:${x.vars.code}`) } : vars(x.vars));

  c.bind = (nextT, nextD) => { t = nextT; d = nextD; };

  /* ---------- Data ---------- */
  const beginList = inOrder();
  async function loadList() {
    const newest = beginList();
    const { chats } = await api('chats');
    if (newest()) list = chats;
  }
  // Answers can arrive out of order. Only the newest request may change what is on screen.
  async function show(request) {
    const mine = ++latest;
    const next = await request;
    if (mine !== latest) return false;
    if (!next.running || place(next) !== place(current)) stopWriting();
    if (next.running && !(current.running && next.id === current.id)) began = Date.now();
    current = next;
    return true;
  }
  async function open(id) {
    const request = api(`chats/${id}`);
    opening = request;
    try {
      if (!await show(request)) return;
      folder = undefined;
      openAgent = null;
      history = false;
    } finally {
      if (opening === request) opening = undefined;
    }
  }
  c.load = async () => {
    await loadList();
    const first = list.find((v) => !v.archived);
    if (first) await open(first.id);
  };
  // Where a conversation is. The server names the message that a new text follows in the same way.
  const place = (v) => `${v.id} ${v.messages.length} ${v.messages.at(-1)?.at || ''}`;
  // Reads a running conversation again, in case the news of its end got lost.
  c.catchUp = async () => { if (current.running) await c.changed({ chat_id: current.id }); };
  // The server says a conversation moved on.
  c.changed = async (data) => {
    await loadList();
    if (!opening && data?.chat_id === current.id) await show(api(`chats/${current.id}`));
    onChange();
  };
  function rest() {
    clearInterval(typing);
    typing = undefined;
  }
  function stopWriting() {
    rest();
    writing = '';
    typed = 0;
  }
  // The text comes in pieces. The page types them out, faster when it is behind, and draws only that line again.
  c.writes = ({ chat_id, after, text }, find) => {
    if (!current.running || `${chat_id} ${after}` !== place(current)) return;
    if (!text.startsWith([...writing].slice(0, typed).join(''))) typed = 0; // the AI began again
    writing = text;
    typing ??= setInterval(() => {
      const all = [...writing];
      const box = find('log');
      if (!box || typed >= all.length) {
        rest(); // until more comes
        return;
      }
      typed = still.matches ? all.length : typed + Math.ceil((all.length - typed) / 12);
      const end = atEnd(box);
      const line = box.querySelector('.writing p');
      if (line) line.textContent = all.slice(0, typed).join('');
      else putEach(box, log());
      if (end) box.scrollTop = box.scrollHeight;
    }, 30);
  };
  async function send(text, topic, chatID) {
    if (sending) return;
    sending = true;
    try {
      const { running } = current; // the agents keep the folder that they began with
      await show(api('chats', { text, topic, lang: document.documentElement.lang, chat_id: chatID, code: running ? undefined : folder }));
      if (!running) folder = undefined;
    } finally {
      sending = false;
    }
    // The message is sent even when the list does not load. The next chat event loads it again.
    await loadList().catch(() => {});
  }
  // The seconds of the run count on without new data.
  c.tick = (find) => {
    const box = current.running && find('log')?.querySelector('.live time');
    if (box) box.textContent = passed();
  };
  // The person types. The button to send comes with the first character while the agents work.
  c.write = (text, find) => {
    const was = !c.draft.trim();
    c.draft = text;
    if (current.running && was !== !text.trim()) renew(find('say-bar'), bar());
  };
  c.waiting = () => list.filter(asking).length;
  // Actions that wait outside every chat. The Protection page lists them.
  c.waitingElsewhere = () => {
    const inChats = new Set(list.flatMap((v) => v.actions || []));
    const { attacks, alone } = requests(d);
    return attacks.length + alone.filter((a) => !inChats.has(a.id)).length;
  };
  // Hands an alert, an incident or the whole list to the team. An unfinished chat on the same topic is reopened.
  c.hand = async (what) => {
    const alert = alertById(what);
    const topic = alert ? `alert:${what}` : what;
    const known = topic === 'fix' ? null : list.find((v) => v.topic === topic);
    if (known) {
      await open(known.id);
      return left() ? respond() : undefined;
    }
    const incident = d.incidents.find((i) => `incident:${i.id}` === what);
    return send(alert ? `${nameOf(alert.host)} · ${copy(alert).title}` : incident ? t('cIntrAsk', { host: incident.hosts.map(nameOf).join(', ') }) : t('q4'), topic);
  };
  const incidentIn = (v) => d.incidents.find((i) => `incident:${i.id}` === v.topic);
  // Whether something came to the incident on screen since the person last wrote.
  const left = () => {
    const last = (test) => current.messages.findLastIndex(test);
    return !current.running && incidentIn(current)?.handled === false && last((m) => NEWS.includes(m.text?.k)) > last((m) => m.k === 'me');
  };
  const respond = () => send(t('cIntrAsk', { host: incidentIn(current).hosts.map(nameOf).join(', ') }), current.topic, current.id);
  c.send = async () => {
    const sent = c.draft;
    if (!sent.trim() || sending) return;
    await send(sent.trim(), '', current.id);
    // The person can type during the wait. Only what was sent leaves the draft.
    if (c.draft.startsWith(sent)) c.draft = c.draft.slice(sent.length);
  };
  // Returns true when the page has something new to draw, false when the server refused, and nothing
  // when the click was for another page.
  c.click = async (k, guard) => {
    if (k.conv) return guard(() => open(k.conv));
    if (k.askId) return guard(async () => {
      await api(`chats/${current.id}/asks/${encodeURIComponent(k.askId)}`, { yes: k.answer === 'yes' });
      await Promise.all([loadList(), show(api(`chats/${current.id}`))]);
    });
    if (k.ask) return guard(() => send(t(k.ask), QUESTIONS[k.ask], current.id));
    if ('send' in k) return guard(c.send);
    if ('stop' in k) return guard(async () => { await show(api(`chats/${current.id}/stop`, {})); await loadList(); });
    if ('code' in k) {
      const next = await askCode(t, dialog(), codeNow());
      if (next !== undefined) folder = next;
      return true;
    }
    if ('respond' in k) return guard(respond);
    if ('archive' in k) return guard(async () => { await show(api(`chats/${current.id}/archive`, { done: !current.archived })); await loadList(); });
    if ('new' in k) { latest++; opening = undefined; stopWriting(); current = blank(); folder = undefined; history = false; openAgent = null; }
    else if ('history' in k) history = !history;
    else if ('shelf' in k) shelf = !shelf;
    else if (k.agent) openAgent = openAgent === k.agent ? null : k.agent;
    else return undefined;
    return true;
  };

  /* ---------- Actions ---------- */
  function actionTitle(a) {
    const key = ACT[a.kind];
    // A port subject reads "redis:6379" or "tcp/22(30/s)".
    const port = a.subject.match(/[:/](\d+)/)?.[1];
    const x = a.kind === 'restrict_service_port' || a.kind === 'rate_limit_port' ? port || a.subject : a.subject;
    if (a.decoy) return t('acDecoy', { x });
    if (a.kind === 'waf_rule' && !x) return t('acWafAny');
    const on = [...new Set(places(a).flatMap((s) => [s.id !== 'edge' && nameOf(s.id), (s.id === 'edge' || s.edge) && 'Cloudflare']))].filter(Boolean).join(' + ');
    return key ? t(key, { host: a.target_id, x, on, n: a.count }) : a.subject || a.kind;
  }
  const verb = (a, v, label, cls) => html`<button class="${cls}" data-verb="${v}" data-id="${a.id}">${t(label)}</button>`;
  const over = (a) => ending(t, a) || t(ENDED[a.status] || 'xFailed');
  // One enforcement action, always in its latest state.
  c.action = (a) => {
    if (!a) return '';
    const title = actionTitle(a);
    const others = elsewhere(t, a, { reason, ended: over });
    if (a.status === 'pending') {
      const why = because(t, a);
      const undo = a.approve_blocked ? reason(a.approve_blocked, a) : a.reason !== 'irreversible' && !a.page_rule && (a.hours ? t('forHours', { n: a.hours }) : t('canUndo')); // a page rule says it above
      return html`<div class="need"><span class="pill soon">${t('sAsk')}</span><b>${title}</b>${why ? html`<span>${why}</span>` : ''}${a.held_until ? html`<p>${held(t, a, when)}</p>` : ''}${cost(t, a).map((x) => html`<p>${x}</p>`)}${addresses(t, a)}${undo ? html`<p>${undo}</p>` : ''}${others.map((o) => html`<p>${o.text}</p>${o.looks ? guardButton(t, d, o.id) : ''}`)}${a.can_deny ? html`<div>${a.can_approve ? verb(a, 'approve', 'approve', 'btn') : ''}${verb(a, 'deny', 'reject', 'btn quiet')}</div>` : ''}</div>`;
    }
    if (a.status === 'active' || a.status === 'applying') {
      const open = [a, ...(a.servers || [])].some(unsettled);
      return html`<div class="did${open || others.length ? ' soon' : ''}">${icon(open ? 'again' : 'okRing', 22)}<span><b>${title}</b>${lines(t, a, when)}${others.map((o) => html`<small>${o.text}</small>${o.looks ? guardButton(t, d, o.id) : ''}`)}${a.page_rule ? html`<small>${cost(t, a)[0]}</small>` : ''}${addresses(t, a)}</span>${a.can_rollback ? verb(a, 'rollback', 'undo', '') : ''}</div>`;
    }
    return html`<div class="did off">${icon(a.status === 'rolled_back' ? 'undo' : 'block', 20)}<span>${over(a)} · ${title}${others.map((o) => html`<small>${o.text}</small>`)}</span></div>`;
  };

  /* ---------- Views ---------- */
  const pill = (s) => html`<span class="pill ${STATUS[s][1]}">${t(STATUS[s][0])}</span>`;
  const asking = (v) => v.ask || (v.actions || []).some((id) => actionById(id)?.status === 'pending');
  const stateOf = (v) => (v.running ? 'work' : asking(v) ? 'ask' : v.failed ? 'fail' : incidentIn(v)?.handled === false ? 'todo' : 'done');
  const dot = { work: 'work', ask: 'soon', fail: 'soon', done: 'good', todo: 'intr' };
  const fix = (id) => {
    const a = alertById(id);
    return a ? plan(a) : '';
  };

  // A tool the team wants to run, or the one quiet line it leaves after the answer.
  const askCard = (a) => {
    if (!a) return '';
    const say = (prefix, other) => (COPY_KEYS.includes(prefix + a.tool) ? t(prefix + a.tool) : other);
    const what = [say('u:', a.tool), nameOf(a.server)].filter(Boolean).join(' · ');
    if (a.state === 'waiting') {
      const cost = say('uc:', COPY_KEYS.includes(a.cost) ? t(a.cost) : '');
      const buttons = d.interactive ? html`<div><button class="btn" data-ask-id="${a.id}" data-answer="yes">${t('askAllow')}</button><button class="btn quiet" data-ask-id="${a.id}" data-answer="no">${t('askSkip')}</button></div>` : '';
      return html`<div class="need"><span class="pill soon">${t('sAsk')}</span><b>${what}</b>${cost ? html`<p>${cost}</p>` : ''}${buttons}</div>`;
    }
    const word = a.state === 'yes' ? t('askedYes') : a.state === 'no' ? t('askedNo') : t('askedOver');
    return html`<div class="did off">${icon(a.state === 'yes' ? 'check' : 'block', 18)}<span>${what} · ${word}</span></div>`;
  };

  function message(m) {
    const face = html`<i class="face">${mark(24)}</i>`;
    if (m.k === 'ask') return askCard(m.ask);
    if (m.k === 'me') return html`<div class="me">${line(m.text)}</div>`;
    if (m.k === 'team') return html`<div class="out"><span>${t('teamOut', { n: m.roles.length })}</span>${m.roles.map((r) => html`<span class="chip">${icon(ICON[r], 15)}${t(NAME[r])}${m.goals?.[r] ? html`<span>${m.goals[r]}</span>` : ''}</span>`)}</div>`;
    if (m.k === 'update') return html`<div class="upd"><i>${icon(ICON[m.role], 17)}</i><span><small>${[t(NAME[m.role]), by(m.by)].filter(Boolean).join(' · ')}</small>${line(m.text)}</span>${m.text?.k?.startsWith('uNoSeal') ? '' : icon('check', 17, 2.2)}</div>`;
    if (m.k === 'action') return c.action(actionById(actionById(m.action)?.with) || actionById(m.action));
    const alert = alertById(m.alert);
    const title = alert && m.text.k === 'lTop' ? copy(alert).title : line(m.text);
    return html`<div class="says">${face}<div><p>${title}</p>${alert && m.text.k === 'lTop' ? html`<small class="by">${nameOf(alert.host)}</small>` : ''}${m.by ? html`<small class="by">${by(m.by)}</small>` : ''}${m.alert ? fix(m.alert) : ''}${m.text.k === 'lFailed' ? again() : ''}${m.to && !(m.to === 'intrusions' && next()) ? html`<a class="seg" href="#${m.to}">${t(LINK[m.to])}${icon('chev', 16)}</a>` : ''}</div></div>`;
  }
  // What to do about the incident on screen.
  const next = () => {
    const i = incidentIn(current);
    if (current.running || i?.handled !== false) return '';
    return html`<div class="next">${left() ? html`<button class="btn small" data-respond>${t('handleNow')}</button>` : ''}<button class="seg" data-see="${i.intrusions[0]}">${t('steps')}${icon('chev', 16)}</button></div>`;
  };
  // What an agent does at the moment.
  const doing = (r, a) => {
    const look = a.now?.look && `l:${a.now.look}`;
    if (COPY_KEYS.includes(look)) return t(look, { host: a.now.server, x: a.now.arg });
    if (COPY_KEYS.includes(`u:${a.now?.tool}`)) return t(`u:${a.now.tool}`);
    return r === 'lead' && a.text ? line(a.text) : t(a.now ? DOING[r] : 'gThink');
  };
  const passed = () => t('seconds', { n: Math.max(0, Math.round((Date.now() - began) / 1000)) });
  // The run as it goes, under the last message: what each agent does, and for how long it has gone on.
  function live() {
    if (!current.running || typed > 0 || current.messages.some((m) => m.ask?.state === 'waiting')) return '';
    const at = ROLES.filter((r) => current.agents[r]?.s === 'work');
    const now = at.length ? at : ['lead'];
    return html`<div class="says live"><i class="face">${mark(24, 'beat')}</i><div role="status">${now.map((r) => html`<p>${r === 'lead' ? '' : html`<small>${t(NAME[r])}</small>`}${doing(r, current.agents[r] || {})}</p>`)}</div><time aria-hidden="true">${passed()}</time></div>`;
  }
  const by = (x) => (x ? [x.model, x.effort && COPY_KEYS.includes(`ef:${x.effort}`) && t(`ef:${x.effort}`)].filter(Boolean).join(' · ') : '');
  const hint = () => t(current.running ? 'sayMore' : 'say');
  const log = () => (current.messages.length
    ? [...current.messages.map(message), typed > 0 && html`<div class="says writing" aria-hidden="true"><i class="face">${mark(24)}</i><div><p>${[...writing].slice(0, typed).join('')}</p></div></div>`, live(), next()]
    : [html`<div class="start"><i class="face">${mark(48, 'beat')}</i><h3>${t('say')}</h3><div>${Object.keys(QUESTIONS).map((x) => html`<button class="seg" data-ask="${x}">${t(x)}</button>`)}</div><div>${offers()}</div></div>`]);
  const convs = () => html`<button class="new" data-new>${icon('plus', 18, 2)}${t('newChat')}</button>${GROUPS.map((g) => section(t(`gr:${g}`), list.filter((v) => !v.archived && v.group === g)))}${archive()}`;
  const conv = (v) => {
    const n = incidentIn(v)?.intrusions.length;
    return html`<li><button data-conv="${v.id}"${v.id === current.id ? html` aria-current="true"` : ''}><b>${v.title}</b><span><i class="dot ${dot[stateOf(v)]}"></i>${t(STATUS[stateOf(v)][0])}${n > 1 ? html` · ${t('attacksN', { n })}` : ''}</span></button></li>`;
  };
  const section = (name, chats) => (chats.length ? html`<h3>${name}</h3><ul>${chats.map(conv)}</ul>` : '');
  const archive = () => {
    const chats = list.filter((v) => v.archived);
    return chats.length ? html`<button class="shelf" data-shelf aria-expanded="${shelf}">${icon('archive', 17)}${t('archived')}<span class="num">${chats.length}</span></button>${shelf ? html`<ul>${chats.map(conv)}</ul>` : ''}` : '';
  };
  const top = () => html`<button class="round hist" data-history aria-expanded="${history}" aria-label="${t('chats')}">${icon('list', 19)}</button><h2>${current.id ? current.title : t('newChat')}</h2>${current.id ? pill(stateOf(current)) : ''}${current.id && !current.running ? html`<button class="round" data-archive aria-label="${t(current.archived ? 'unarchive' : 'archive')}" data-tip="${t(current.archived ? 'unarchive' : 'archive')}">${icon(current.archived ? 'undo' : 'archive', 19)}</button>` : ''}`;
  // Only who has work is here.
  const team = () => html`<h2 class="head">${t('team')}</h2><ol class="tree">${['lead', ...ROLES.filter((r) => current.agents[r])].map((r) => {
    const a = { s: 'idle', ...current.agents[r] };
    // Response is done only when nothing waits for the person.
    if (r === 'response' && a.s !== 'work' && asking(current)) a.s = 'ask';
    const open = openAgent === r && a.tools?.length;
    const text = a.s === 'work' && (a.now || r === 'lead') ? doing(r, a) : a.text ? line(a.text) : a.s === 'work' ? t(DOING[r]) : '';
    return html`<li class="${a.s}"><button data-agent="${r}" aria-expanded="${!!open}"><i>${r === 'lead' ? mark(26) : icon(ICON[r], 20)}</i><span><b>${t(NAME[r])}</b>${pill(a.s)}${text ? html`<small>${text}</small>` : ''}</span></button>${open ? html`<ul class="tools">${a.tools.map((x) => html`<li class="mono">${icon('check', 13, 2.2)}${x}</li>`)}</ul>` : ''}</li>`;
  })}</ol>`;
  const sendButton = () => (current.running && !c.draft.trim()
    ? html`<button type="button" class="send stop" data-stop aria-label="${t('stop')}">${icon('stop', 18)}</button>`
    : html`<button type="button" class="send" data-send aria-label="${t('send')}">${icon('up', 20, 2.2)}</button>`);

  const codeNow = () => folder ?? current.code ?? '';
  const codeButton = () => (d.takes_code ? html`<button type="button" class="chip-code" data-code aria-label="${t('codeRead')}"${current.running ? ' disabled' : ''}>${icon('code', 17)}<span>${codeNow().split(/[\\/]/).findLast(Boolean) || t('codeRead')}</span></button>` : '');
  const bar = () => html`<div>${menus()}${codeButton()}</div><span>${sendButton()}</span>`;

  // The log is empty until toEnd.
  c.view = () => html`<div class="chat${history ? ' show-history' : ''}"><aside class="card convs" id="convs" aria-label="${t('chats')}">${convs()}</aside>
      <section class="card talk"><header id="talk-top">${top()}</header><div class="log" id="log" role="log"></div>
        <div class="say"><textarea id="saybox" rows="1" maxlength="2000" placeholder="${hint()}" aria-label="${t('say')}">${c.draft}</textarea><div class="say-bar" id="say-bar">${bar()}</div></div></section>
      <section class="card crew" id="crew">${team()}</section></div>`;
  // New data repaints only the moving parts, so the text box keeps its caret and any IME input.
  const atEnd = (box) => box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  c.repaint = (find) => {
    const box = find('log');
    const end = atEnd(box) || onShow !== current.id;
    const was = box.scrollTop;
    box.closest('.chat').classList.toggle('show-history', history);
    renew(find('convs'), convs());
    renew(find('talk-top'), top());
    renew(find('crew'), team());
    renew(find('say-bar'), bar());
    if (find('saybox')) find('saybox').placeholder = hint();
    if (end) c.toEnd(find);
    else {
      putEach(box, log());
      box.scrollTop = was;
    }
  };
  c.toEnd = (find) => {
    const box = find('log');
    putEach(box, log());
    onShow = current.id;
    box.scrollTop = box.scrollHeight;
  };
  return c;
}
