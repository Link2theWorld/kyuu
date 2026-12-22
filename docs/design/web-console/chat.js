// Chat page: conversations, the agent team and approvals. Runs are simulated with timers.
// Roles, tools and actions mirror internal/agents and internal/containment.
export const ROLES = ['surface', 'identity', 'deception', 'forensics', 'response'];
const NAME = { lead: 'aLead', surface: 'aSurface', identity: 'aIdentity', deception: 'aDeception', forensics: 'aForensics', response: 'aResponse' };
const DOING = { lead: 'gLead', surface: 'gSurface', identity: 'gIdentity', deception: 'gDeception', forensics: 'gForensics' };
const ICON = { surface: 'globe', identity: 'person', deception: 'file', forensics: 'box', response: 'wrench' };
const TOOLS = {
  lead: ['inspect_mission_state', 'commit_execution_plan'],
  surface: ['collect_l0_surface', 'audit_surface_exposure'],
  identity: ['audit_identity_and_secrets', 'correlate_privilege_pivots'],
  deception: ['fingerprint_target_stack', 'propose_contextual_decoys'],
  forensics: ['capture_forensic_snapshot', 'seal_evidence_bundle'],
  response: ['trigger_emergency_containment'],
};
const STATUS = { idle: ['sIdle', ''], work: ['sWork', 'work'], done: ['sDone', 'good'], ask: ['sAsk', 'soon'] };
export const ENGINES = [
  { id: 'claude', name: 'Claude Code', note: 'aiReady' },
  { id: 'codex', name: 'Codex', note: 'aiReady' },
  { id: 'agy', name: 'Antigravity', note: 'aiMissing', off: true },
  { id: 'ollama', name: 'Ollama', note: 'aiLocal' },
  { id: 'api', key: 'aiApi', note: 'aiKey', off: true },
  { id: 'rules', key: 'aiRules', note: 'aiNone' },
];
const QUESTIONS = ['q1', 'q2', 'q3', 'q4'];

export function createChat({ ui, icon, mark, esc, onChange, onBlock }) {
  let t;
  let d;
  let convs = [];
  let current = null;
  let openAgent = null;
  let seq = 0;
  let history = false;
  const c = { draft: '' };

  const crew = (done = {}) => Object.fromEntries(['lead', ...ROLES].map((r) => [r, r in done ? { s: 'done', text: done[r] } : { s: 'idle' }]));
  const me = (...text) => ({ k: 'me', text });
  const lead = (key, vars, extra) => ({ k: 'lead', text: [key, vars], ...extra });
  const update = (role, ...text) => ({ k: 'update', role, text });
  const approve = (act, vars, facts) => ({ k: 'approve', act, vars, facts, state: 'open' });
  // A line is [key, vars], or { raw } for what the person typed.
  const line = (x) => (x.raw !== undefined ? esc(x.raw) : esc(t(x[0], x[1])));
  const ACT = { block: ['apBlock', 'dBlock'], key: ['apKey', 'dKey'], port: ['apPort', 'dPort'] };

  /* ---------- Sample conversations ---------- */
  const ports = () => d.servers.reduce((n, s) => n + s.open.length, 0);
  const found = () => (d.alerts.length
    ? lead('lFound', { n: d.alerts.length, m: d.alerts.filter((a) => a.u === 'now').length }, { to: 'alerts' })
    : lead('lClean'));
  const checks = {
    surface: () => ['uNet', { n: ports() }],
    identity: () => ['uAcc', { n: d.servers.length }],
    deception: () => ['uTrap', { n: d.decoys.length }],
    forensics: () => ['uSealed'],
  };
  function week() {
    const roles = ['surface', 'identity', 'deception'];
    return {
      id: 'week', title: ['cWeek'],
      agents: crew({ lead: null, ...Object.fromEntries(roles.map((r) => [r, checks[r]()])) }),
      msgs: [me('q1'), { k: 'team', roles }, ...roles.map((r) => update(r, ...checks[r]())), found()],
    };
  }
  function risk() {
    const host = 'host-02';
    return {
      id: 'risk', title: ['cRisk', { host }],
      agents: { ...crew({ lead: null, surface: ['uOpen'], identity: ['uOld'] }), response: { s: 'ask', text: ['apPort', { host }] } },
      msgs: [me('cRiskAsk', { host }), { k: 'team', roles: ['surface', 'identity'] }, update('surface', 'uOpen'), update('identity', 'uOld'),
        lead('lRisk'), approve('port', { host }, ['canUndo'])],
    };
  }
  function intrusion() {
    const { host, ip, file } = d.intrusion;
    const seen = { deception: ['uDecoy', { ip, file }], identity: ['uKey'], surface: ['uSsh', { host }], forensics: ['uSealed'] };
    return {
      id: 'intr', title: ['cIntr', { host }],
      agents: { ...crew({ lead: null, ...seen }), response: { s: 'ask', text: ['apBlock', { ip }] } },
      msgs: [me('cIntrAsk', { host }), { k: 'team', roles: Object.keys(seen) }, ...Object.entries(seen).map(([r, x]) => update(r, ...x)),
        lead('lIntr'), approve('block', { ip }, ['ttl24', 'canUndo'])],
    };
  }

  c.bind = (nextT, nextD) => {
    t = nextT;
    if (d?.state !== nextD.state) {
      convs.forEach(halt);
      d = nextD;
      convs = d.state === 'intrusion' ? [intrusion(), week()] : d.state === 'risk' ? [risk(), week()] : [week()];
      current = d.state === 'safe' ? fresh() : convs[0];
    }
    d = nextD;
  };

  /* ---------- Runs ---------- */
  function fresh() {
    return { id: `n${(seq += 1)}`, title: ['newChat'], agents: crew(), msgs: [] };
  }
  function halt(v) {
    v.timers?.forEach(clearTimeout);
    v.timers = [];
  }
  const running = (v) => Object.values(v.agents).some((a) => a.s === 'work');
  const asking = (v) => v.msgs.some((m) => m.k === 'approve' && m.state === 'open');
  function later(v, steps) {
    let at = 0;
    v.timers ||= [];
    for (const [wait, fn] of steps) {
      at += wait;
      v.timers.push(setTimeout(() => { fn(v); onChange(); }, at));
    }
  }
  function say(text, topic) {
    if (running(current)) return;
    const v = current;
    if (!v.msgs.length) {
      v.title = text;
      convs.unshift(v);
    }
    v.msgs.push({ k: 'me', text });
    v.agents = crew();
    v.agents.lead = { s: 'work' };
    const alert = d.alerts.find((a) => a.id === topic);
    const roles = topic === 'q3' ? ['deception', 'identity'] : topic === 'q2' || topic === 'q4' || alert ? ['surface', 'identity'] : ['surface', 'identity', 'deception'];
    later(v, [
      [700, () => {
        v.msgs.push({ k: 'team', roles });
        roles.forEach((r) => { v.agents[r] = { s: 'work' }; });
      }],
      ...roles.map((r) => [1000, () => {
        v.agents[r] = { s: 'done', text: checks[r]() };
        v.msgs.push(update(r, ...checks[r]()));
      }]),
      [900, () => {
        v.agents.lead = { s: 'done' };
        if (alert) v.msgs.push(lead('lFix', { host: alert.host }, { cmd: alert.id }));
        else if (topic === 'q3') v.msgs.push(d.intrusion ? lead('heroIntrusionSub', { host: d.intrusion.host }, { to: 'intrusions' }) : lead('noIntrusion'));
        else if (topic === 'q2' && d.alerts.length) v.msgs.push({ k: 'lead', text: { raw: t.alert(d.alerts[0].id).title }, alert: d.alerts[0].id, cmd: d.alerts[0].id });
        else if (topic === 'q4' && d.alerts.length) {
          v.msgs.push(lead('lRisk'), approve('port', { host: 'host-02' }, ['canUndo']));
          v.agents.response = { s: 'ask', text: ['apPort', { host: 'host-02' }] };
        } else v.msgs.push(d.intrusion ? lead('lIntrFound', { host: d.intrusion.host, n: d.alerts.length }, { to: 'intrusions' }) : found());
      }],
    ]);
  }
  function decide(v, m, yes) {
    m.state = yes ? 'yes' : 'no';
    const [ask, did] = ACT[m.act];
    const next = () => {
      if (m.act === 'block') {
        v.msgs.push(approve('key', {}, ['canUndo']));
        v.agents.response = { s: 'ask', text: ['apKey'] };
      } else if (m.act === 'key') {
        if (v.msgs.some((x) => x.k === 'approve' && x.state === 'yes')) v.msgs.push(lead('lIntrEnd', { host: d.intrusion.host }, { to: 'intrusions' }));
      } else v.msgs.push(lead('lRiskEnd', {}, { cmd: 'cdd284b2' }));
    };
    if (!yes) {
      v.agents.response = { s: 'idle' };
      v.msgs.push(lead('lNo'));
      later(v, [[700, next]]);
      return;
    }
    v.agents.response = { s: 'work', text: [ask, m.vars] };
    later(v, [
      [1400, () => {
        v.agents.response = { s: 'done', text: [did, m.vars] };
        v.msgs.push({ k: 'did', act: m.act, text: [did, m.vars] });
        if (m.act === 'block') onBlock(true);
      }],
      [900, next],
    ]);
  }

  c.waiting = () => convs.filter(asking).length;
  c.blocked = () => convs.flatMap((v) => v.msgs).filter((m) => m.k === 'did' && !m.undone).length;
  c.hand = (what) => {
    if (what === 'intr' || what === 'risk') {
      current = convs.find((v) => v.id === what);
      return;
    }
    current = fresh();
    const a = d.alerts.find((x) => x.id === what);
    say({ raw: `${a.host} · ${t.alert(a.id).title}` }, a.id);
  };
  c.send = () => {
    const raw = c.draft.trim();
    if (!raw) return;
    c.draft = '';
    say({ raw });
  };
  // Returns true when the click belonged to this page.
  c.click = (k) => {
    if (k.conv) { current = convs.find((v) => v.id === k.conv) || current; history = false; openAgent = null; }
    else if ('new' in k) { current = fresh(); history = false; openAgent = null; }
    else if ('history' in k) history = !history;
    else if (k.agent) openAgent = openAgent === k.agent ? null : k.agent;
    else if (k.ask) say([k.ask], k.ask);
    else if ('send' in k) c.send();
    else if ('stop' in k) {
      halt(current);
      for (const a of Object.values(current.agents)) if (a.s === 'work') { a.s = 'idle'; delete a.text; }
      current.msgs.push(lead('stopped'));
    } else if (k.decide) {
      const m = current.msgs[+k.decide];
      if (m.state === 'open' && !running(current)) decide(current, m, k.answer === 'yes');
    } else if (k.undo) {
      const m = current.msgs[+k.undo];
      m.undone = true;
      current.agents.response = { s: 'idle' };
      if (m.act === 'block') onBlock(false);
    } else return false;
    return true;
  };

  /* ---------- Views ---------- */
  const pill = (s) => `<span class="pill ${STATUS[s][1]}">${t(STATUS[s][0])}</span>`;
  const stateOf = (v) => (running(v) ? 'work' : asking(v) ? 'ask' : 'done');
  const dot = { work: 'work', ask: 'soon', done: 'good' };
  const cmd = (id) => {
    const a = d.alerts.find((x) => x.id === id);
    return a ? `<div class="cmd"><h3>${a.host}</h3><pre class="mono">${esc(a.cmd.join('\n'))}</pre><button data-copy="${id}" aria-label="${t('copy')}" data-tip="${t('copy')}">${icon('copy', 19)}</button></div>` : '';
  };
  const LINK = { alerts: 'seeAlerts', intrusions: 'steps' };

  function message(m, i) {
    const face = `<i class="face">${mark(24)}</i>`;
    if (m.k === 'me') return `<div class="me">${line(m.text)}</div>`;
    if (m.k === 'team') return `<div class="out"><span>${t('teamOut', { n: m.roles.length })}</span>${m.roles.map((r) => `<span class="chip">${icon(ICON[r], 15)}${t(NAME[r])}</span>`).join('')}</div>`;
    if (m.k === 'update') return `<div class="upd"><i>${icon(ICON[m.role], 17)}</i><span><small>${t(NAME[m.role])}</small>${line(m.text)}</span>${icon('check', 17, 2.2)}</div>`;
    if (m.k === 'lead') {
      const text = m.alert ? esc(t.alert(m.alert).title) : line(m.text);
      return `<div class="says">${face}<div><p>${text}</p>${m.cmd ? cmd(m.cmd) : ''}${m.to ? `<a class="seg" href="#${m.to}">${t(LINK[m.to])}${icon('chev', 16)}</a>` : ''}</div></div>`;
    }
    if (m.k === 'did') return `<div class="did${m.undone ? ' off' : ''}">${icon(m.undone ? 'undo' : 'okRing', 22)}<b>${m.undone ? `${t('undone')} · ` : ''}${line(m.undone ? [ACT[m.act][0], m.text[1]] : m.text)}</b>${m.undone ? '' : `<button data-undo="${i}">${t('undo')}</button>`}</div>`;
    const title = line([ACT[m.act][0], m.vars]);
    if (m.state !== 'open') return `<div class="did off">${icon(m.state === 'yes' ? 'check' : 'block', 20)}<span>${m.state === 'yes' ? title : `${t('rejected')} · ${title}`}</span></div>`;
    return `<div class="need"><span class="pill soon">${t('sAsk')}</span><b>${title}</b><p>${m.facts.map((f) => t(f)).join(' · ')}</p><div><button class="btn" data-decide="${i}" data-answer="yes">${t('approve')}</button><button class="btn quiet" data-decide="${i}" data-answer="no">${t('reject')}</button></div></div>`;
  }
  const log = () => (current.msgs.length
    ? current.msgs.map(message).join('')
    : `<div class="start"><i class="face">${mark(48, 'beat')}</i><h3>${t('say')}</h3><div>${QUESTIONS.map((x) => `<button class="seg" data-ask="${x}">${t(x)}</button>`).join('')}</div></div>`);
  const list = () => `<button class="new" data-new>${icon('plus', 18, 2)}${t('newChat')}</button><ul>${convs.map((v) => `<li><button data-conv="${v.id}"${v === current ? ' aria-current="true"' : ''}><b>${line(v.title)}</b><span><i class="dot ${dot[stateOf(v)]}"></i>${t(STATUS[stateOf(v)][0])}</span></button></li>`).join('')}</ul>`;
  const top = () => `<button class="round hist" data-history aria-expanded="${history}" aria-label="${t('chats')}">${icon('list', 19)}</button><h2>${line(current.title)}</h2>${current.msgs.length ? pill(stateOf(current)) : ''}`;
  const team = () => `<h2 class="head">${t('team')}</h2><ol class="tree">${['lead', ...ROLES].map((r) => {
    const a = current.agents[r];
    const open = openAgent === r;
    const text = a.text ? line(a.text) : a.s === 'work' ? t(DOING[r]) : '';
    return `<li class="${a.s}"><button data-agent="${r}" aria-expanded="${open}"><i>${r === 'lead' ? mark(26) : icon(ICON[r], 20)}</i><span><b>${t(NAME[r])}</b>${pill(a.s)}${text ? `<small>${text}</small>` : ''}</span></button>${open ? `<ul class="tools">${TOOLS[r].map((x) => `<li class="mono">${icon(a.s === 'done' ? 'check' : 'chev', 13, 2.2)}${x}</li>`).join('')}</ul>` : ''}</li>`;
  }).join('')}</ol>`;
  const sendButton = () => (running(current)
    ? `<button type="button" class="send stop" data-stop aria-label="${t('stop')}">${icon('stop', 18)}</button>`
    : `<button type="button" class="send" data-send aria-label="${t('send')}">${icon('up', 20, 2.2)}</button>`);

  c.view = (menu) => {
    const engine = ENGINES.find((e) => e.id === ui.engine);
    const label = (e) => e.name || t(e.key);
    return `<div class="chat${history ? ' show-history' : ''}"><aside class="card convs" id="convs" aria-label="${t('chats')}">${list()}</aside>
      <section class="card talk"><header id="talk-top">${top()}</header><div class="log" id="log" role="log">${log()}</div>
        <div class="say"><textarea id="saybox" rows="1" placeholder="${t('say')}" aria-label="${t('say')}">${esc(c.draft)}</textarea><div class="say-bar">
          ${menu('mode', `${icon('protection', 17)}${t(ui.mode)}`, t('blocking'), ['mWatch', 'mAsk', 'mAuto'].map((m) => ({ attr: `data-mode="${m}"`, label: t(m), on: m === ui.mode })))}
          ${menu('engine', `${icon('spark', 17)}${label(engine)}`, t('aiEngine'), ENGINES.map((e) => ({ attr: `data-engine="${e.id}"${e.off ? ' disabled' : ''}`, label: label(e), note: t(e.note), on: e.id === ui.engine })))}
          <span id="send">${sendButton()}</span></div></div></section>
      <section class="card crew" id="crew">${team()}</section></div>`;
  };
  // Timers repaint only the moving parts, so the text box keeps its caret and any IME input.
  c.repaint = (find) => {
    find('convs').innerHTML = list();
    find('talk-top').innerHTML = top();
    find('log').innerHTML = log();
    find('crew').innerHTML = team();
    find('send').innerHTML = sendButton();
    c.toEnd(find);
  };
  c.toEnd = (find) => { find('log').scrollTop = find('log').scrollHeight; };
  return c;
}
