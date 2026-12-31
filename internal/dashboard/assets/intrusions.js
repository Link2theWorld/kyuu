// The pages about who is trying to get in, and who did.
import { reportLabel } from './abuse.js';
import { badge, lead } from './charts.js';
import { decoyButton, decoyList, decoyOffer, isLogin, seeingAll } from './decoys.js';
import { honeypotPage, honeypotTrail, honeypots } from './honeypots.js';
import { html } from './html.js';
import { fill, nameOf } from './i18n.js';
import { icon } from './icons.js';
import { command, incidentOf, loginTo, missed, missedTitle, story, undo, wayTo } from './page.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  done: ['做完了：{step}', 'Done: {step}', '완료: {step}', '完了：{step}'],
  block: ['拦截', 'Block', '차단', 'ブロック'],
  blockOn: ['在 {host} 上拦截', 'Block on {host}', '{host}에서 차단', '{host} でブロック'],
  command: ['命令', 'Command', '명령', 'コマンド'],
  runDirect: ['用公网地址或服务商的网页终端登录 {host} 后运行', 'Log in to {host} at its public address or in the web console of its provider, then run', '공인 주소나 호스팅 업체의 웹 터미널로 {host}에 로그인한 뒤 실행', '公開アドレスか事業者の Web ターミナルで {host} にログインして実行'],
  keep: ['确认能重新登录后运行，保留隔离。5 分钟内不确认就自动恢复', 'Run after you can log in again, to keep it isolated. Otherwise it is undone in 5 minutes', '다시 로그인되는지 확인한 뒤 실행하면 격리가 유지됩니다. 5분 안에 확인하지 않으면 원래대로 돌아갑니다', '再ログインできることを確認してから実行すると、隔離が続きます。5 分以内に確認しないと元へ戻ります'],
  triedFrom: ['从 {host} 上试的', 'Tried from {host}', '{host}에서 시도함', '{host} から試行'],
  cut: ['隔离时只有你连得上，网站也会停', 'Only you can reach it then, and its websites stop', '격리 중에는 나만 연결할 수 있고 웹사이트도 멈춥니다', '隔離中は自分だけが接続でき、サイトも止まります'],
  // Why nothing is offered against the address
  owner: ['这是你自己的地址', 'This is your own address', '내 주소입니다', '自分のアドレスです'],
  shared: ['很多人共用这个地址', 'Many people share this address', '여러 사람이 함께 쓰는 주소입니다', '多くの人が共用するアドレスです'],
  protected: ['安全规则不允许拦截它', 'Safety rules do not allow blocking it', '안전 규칙상 차단할 수 없습니다', '安全規則によりブロックできません'],
};
const say = (t, key, v) => fill(T[key][t.at], v);

const at = (d, id) => d.intrusions.find((x) => x.id === id);
export const doneCount = (x) => x.steps.filter(Boolean).length;
const FEW = 5;

const attackRow = ({ t, d, when, country }, x, on = false) => html`<a class="row" href="#intrusions/${x.id}"${on ? html` aria-current="true"` : ''}><i class="dot ${doneCount(x) === 4 ? 'good' : 'intr'}"></i><span class="grow"><b>${nameOf(x.host)}</b><span class="sub">${x.from_server ? nameOf(x.from_server) : country(x.cc)} · ${x.ip}</span></span><span class="sub">${when(x.at)}</span>${d.interactive ? html`<span class="pill${doneCount(x) === 4 ? ' good' : ' intr'}">${doneCount(x)}/4</span>` : ''}</a>`;
// An incident of several attacks. It opens at the newest that is left.
const gangRow = ({ t, d, when }, i) => {
  const list = i.intrusions.map((id) => at(d, id));
  const x = list.find((a) => doneCount(a) < 4) || list[0];
  return html`<a class="row" href="#intrusions/${x.id}"><i class="dot ${i.handled ? 'good' : 'intr'}"></i><span class="grow"><b>${i.hosts.map(nameOf).join(', ')}</b><span class="sub">${t('samePeople')} · ${t('attacksN', { n: list.length })}</span></span><span class="sub">${when(i.at)}</span>${d.interactive ? html`<span class="pill${i.handled ? ' good' : ' intr'}">${t(i.handled ? 'sDone' : 'waits')}</span>` : ''}</a>`;
};
// The other attacks that probably have the same people behind them, and what says so.
const gang = (k, x) => {
  const { t, d, head } = k;
  const i = incidentOf(d, x);
  const say = (on, label) => (d.interactive ? html`<button class="seg" data-apart="${x.id}" data-on="${on}">${t(label)}</button>` : '');
  if (x.apart) return html`<section class="card c12 gang">${head('person', t('isApart'), '', html`<span class="go-end">${say('', 'together')}</span>`)}</section>`;
  if (i.intrusions.length < 2) return '';
  return html`<section class="card c12 gang">${head('person', t('samePeople'), '', html`<span class="go-end">${say('1', 'apart')}</span>`)}<div class="chips">${i.why.map((w) => html`<span class="chip">${icon('check', 14, 2.2)}${t(`y:${w}`)}</span>`)}</div><ul class="rows">${i.intrusions.map((id) => html`<li>${attackRow(k, at(d, id), id === x.id)}</li>`)}</ul></section>`;
};
const BLOCK = 1; // the step that blocks the address
const steps = (t, x) => [t('step1', { host: x.host }), t('step2', { ip: x.ip }), t('step3'), t('step4')];

// One step: at the left whether it is done, and at the right what does it. KYUU itself can only block the address.
function step(k, x, name, i) {
  const { t, d, ui } = k;
  const action = i === BLOCK && x.block && d.actions.find((a) => a.id === x.block);
  const keep = i === BLOCK && !action && T[x.keep] && say(t, x.keep);
  const hand = x.by_hand?.[i]?.cmd && x.by_hand[i];
  const id = `${x.id} ${i}`;
  const isOpen = ui.open === id;
  // The block of an address can concern two servers. What is left is where nothing blocks it yet.
  const left = i === BLOCK && action ? x.block_on || [] : [];
  const onto = i === BLOCK && x.hand_on || [x.host];
  const does = action && (x.steps[i] || !left.length && !x.hand_on) ? ''
    : i === BLOCK && !x.steps[i] && d.interactive && !x.no_block && x.keep !== 'owner' && (!action || left.length) ? html`<button class="btn small" data-block="${x.id}">${icon('block', 18)}${left.length ? say(t, 'blockOn', { host: left.map(nameOf).join(' + ') }) : say(t, 'block')}</button>`
      : hand ? html`<button class="btn small quiet" data-open="${id}" aria-expanded="${isOpen}">${icon('code', 18)}${say(t, 'command')}</button>` : '';
  const why = i === BLOCK && !keep && !x.steps[i] && x.no_block && x.no_block !== 'no_channel' && k.reason(x.no_block, { target_id: x.host });
  const first = x.no_block === 'no_tool' && why; // the command needs that tool
  const byHand = () => {
    // Whoever is logged in through a tunnel would be cut off too.
    const [way, over] = hand.confirm && !loginTo(d, x.host)?.direct ? ['', say(t, 'runDirect', { host: x.host })]
      : onto.length < 2 ? wayTo(t, d, onto[0], id) : [onto.map((h) => wayTo(t, d, h, `${id} ${h}`)[0]), t('fixOn', { host: onto.map(nameOf).join(' + ') })];
    return html`<div class="by-hand">${way}${command(t, id, hand.cmd.join('\n'), over)}${hand.confirm ? command(t, `${id} keep`, hand.confirm.join('\n'), say(t, 'keep')) : ''}${undo(t, { id, undo: hand.undo })}${why && !first ? html`<p class="muted">${why}</p>` : ''}</div>`;
  };
  return html`<li><div class="do">${d.interactive
    ? html`<button class="tick" data-step="${i}" data-of="${x.id}" aria-pressed="${x.steps[i]}" aria-label="${say(t, 'done', { step: name })}"${action && x.steps[i] ? ' disabled' : ''}>${icon('check', 17, 2.4)}</button>`
    : html`<i class="tick at">${i + 1}</i>`}<span class="grow"><b>${name}</b>${keep || first ? html`<span class="sub">${keep || first}</span>` : i === 0 && hand && !x.steps[i] ? html`<span class="sub">${say(t, 'cut')}</span>` : ''}</span>${does}</div>
    ${action ? k.action(action) : ''}${hand && isOpen && does ? byHand() : ''}</li>`;
}

function open(k, x) {
  const { t, d, head, when } = k;
  const all = doneCount(x) === 4;
  const others = d.incidents.filter((i) => i.id !== x.incident);
  return html`<section class="card hero ${all ? 'good' : 'intr'} c7"><div><div class="hero-line">${all ? icon('okRing', 36, 2) : icon('heart', 36, 2, 'beat')}<h2>${t(all ? 'settled' : 'heroIntrusion')}</h2></div><p>${story(x, t)}</p></div>${k.route(x)}<div class="facts"><span>${when(x.at)}</span><span><b>${x.ip}</b></span><span><b class="mono">${x.file}</b></span>${x.from_server ? html`<span>${say(t, 'triedFrom', { host: x.from_server })}</span>` : ''}${x.count > 1 ? html`<span><b>${t('times', { n: x.count })}</b></span>` : ''}</div>${d.interactive && d.abuse && !x.from_server ? html`<div class="acts-line"><button class="btn small quiet" data-report-event="intrusion:${x.id}">${icon('mail', 17)}${reportLabel(t)}</button></div>` : ''}</section>
    <section class="card c5">${head('list', t('steps'), '', d.interactive ? html`<span class="pill go-end${all ? ' good' : ''}">${doneCount(x)}/4</span>` : '')}<ol class="rows">${steps(t, x).map((s, i) => step(k, x, s, i))}</ol>${all ? '' : k.handOff(`incident:${x.incident}`)}</section>
    ${gang(k, x)}
    ${others.length ? html`<section class="card c12">${head('intrusions', t('others'))}<ul class="rows">${others.map((i) => html`<li>${i.intrusions.length > 1 ? gangRow(k, i) : attackRow(k, at(d, i.intrusions[0]))}</li>`)}</ul></section>` : ''}`;
}

const eventRow = ({ t, d, when, country }, e) => html`<li class="row">${badge(e.kind === 'intrusion' ? 'warn' : 'globe', e.kind === 'intrusion' ? 'intr' : 'probe', 20)}<span class="grow"><b>${e.kind === 'intrusion' ? t(e.n === 'dEnv' ? 'evUsed' : 'evDecoy') : t('evTried', { p: e.path })}</b><span class="sub">${e.from_server ? nameOf(e.from_server) : country(e.cc)} · ${e.ip}</span></span><span class="sub">${when(e.at)}</span>${d.interactive && d.abuse && e.id && !e.from_server ? html`<button class="btn small quiet" data-report-event="trap:${e.id}">${reportLabel(t)}</button>` : ''}</li>`;
const events = (k, few) => html`<ul class="rows">${k.d.events.slice(0, few).map((e) => eventRow(k, e))}</ul>`;

// Who touched the decoys of KYUU. Without a decoy there is nothing to touch. The fake logins have a list of their own.
function probes(k) {
  const { t, d, ui, head } = k;
  const decoys = d.decoys.filter((x) => !isLogin(x));
  if (!decoys.length && !d.events.length && ![...d.hours, ...d.days].some(Boolean)) return '';
  const span = (id, name) => html`<button class="seg" data-span="${id}" aria-pressed="${ui.span === id}">${t(name)}</button>`;
  return html`<section class="card ${d.sources.length ? 'c8' : 'c12'}">${head('intrusions', t('probe'), '', k.probeLegend())}<div class="segs">${span('hours', 'probes24')}${span('days', 'probes7')}</div><br>${ui.span === 'days' ? k.days() : k.hours(true)}</section>
    ${d.sources.length ? html`<section class="card c4">${head('globe', t('sources'))}${k.sources()}</section>` : ''}
    ${decoys.length ? html`<section class="card c12">${head('file', t('decoys'), '', d.login_decoys.length ? '' : html`<span class="go-end">${decoyButton(t, d)}</span>`)}<ul class="things">${decoys.map(k.decoy)}</ul></section>` : ''}
    ${d.events.length ? html`<section class="card c12">${head('list', t('recent'))}${events(k, FEW)}${k.more(d.events.length - FEW, 'intrusions/events')}</section>` : ''}`;
}

export function intrusionsTrail({ t, d }, [part, ...rest]) {
  if (part === 'honeypots') return honeypotTrail(t, d, rest);
  if (part === 'events' && d.events.length) return [t('recent')];
  if (part === 'logins' && d.login_decoys.length) return [t('dLogin')];
  return at(d, part) ? [at(d, part).host] : [];
}
export function intrusionsPage(k, [part, ...rest]) {
  const { t, d } = k;
  if (part === 'honeypots' && d.honeypots) return honeypotPage(t, d, rest);
  if (part === 'events' && d.events.length) return html`<div class="grid"><section class="card c12">${events(k)}</section></div>`;
  if (part === 'logins' && d.login_decoys.length) return html`<div class="grid">${decoyList(k)}</div>`;
  if (at(d, part)) return html`<div class="grid">${open(k, at(d, part))}</div>`;
  const x = d.intrusion || d.intrusions[0];
  return html`<div class="grid">${x ? open(k, x) : lead(...(k.blind() ? [d.servers.length ? 'eye' : 'assets', k.calm()] : missed(d).length ? ['ask', `${k.calm()} · ${missedTitle(t, d)}`] : seeingAll(d) ? ['okRing', k.calm(), 'good'] : ['ask', k.calm()]))}
    ${d.decoys.every(isLogin) && !d.login_decoys.length ? decoyOffer(t, d) : ''}${decoyList(k, FEW)}${honeypots(t, d, k)}${probes(k)}</div>`;
}
