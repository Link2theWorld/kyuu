// The daily summary: when it is made, where it goes, what it says now, and those of the last days.
import { badge } from './charts.js';
import { html } from './html.js';
import { fill } from './i18n.js';
import { icon } from './icons.js';
import { api, menu } from './page.js';
import { act, day, line, muted, pill } from './settings.js';
import { providerName } from './ai.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  morning: ['早上', 'Morning', '아침', '朝'],
  evening: ['晚上', 'Evening', '저녁', '夜'],
  on: ['开', 'On', '켬', 'オン'],
  off: ['关', 'Off', '끔', 'オフ'],
  slept: ['那时电脑睡着，醒来 12 小时内补上。再晚就并进下一份。', 'If the computer sleeps then, the summary comes when it wakes, up to 12 hours late. After that it joins the next one.', '그때 컴퓨터가 잠자기 상태면 깨어난 뒤 12시간 안에 보냅니다. 더 늦으면 다음 요약에 합칩니다.', 'その時刻にスリープ中なら、12 時間以内に復帰したときに作ります。それより遅いと次の回にまとめます。'],
  where: ['放在哪', 'Where it goes', '받을 곳', '届け先'],
  onlyHere: ['只在这里看', 'Only here', '여기서만 보기', 'ここでだけ見る'],
  sendMe: ['发给我', 'Send it to me', '나에게 보내기', '自分に送る'],
  needChannel: ['先设好通知', 'Set up notifications first', '먼저 알림 설정', '先に通知を設定'],
  sends: ['会发出下面的原文，里面有服务器名。', 'The message is the text below, with the names of your servers.', '아래 내용을 그대로 보내며, 서버 이름이 들어 있습니다.', '下の文をそのまま送ります。サーバー名が入っています。'],
  sendsLess: ['只发各类有几件，不带服务器名和告警内容。', 'The message has only the numbers, no server names and no alert titles.', '종류별 건수만 보내고, 서버 이름과 경고 내용은 넣지 않습니다.', '種類ごとの件数だけを送り、サーバー名やアラートの内容は含めません。'],
  aiWrite: ['让 {ai} 写成一段话', 'Let {ai} write it as text', '{ai}에게 글로 쓰게 하기', '{ai} に文章にしてもらう'],
  anAI: ['AI', 'the AI', 'AI', 'AI'],
  aiGets: ['发给 {ai} 的只有件数和告警类型，没有服务器名和地址。没有新事就不用 AI。', 'Only the numbers and the kinds of alerts go to {ai}, no server names or addresses. Without news it is not used.', '{ai}에는 건수와 경고 종류만 보내고, 서버 이름과 주소는 보내지 않습니다. 새 일이 없으면 AI를 쓰지 않습니다.', '{ai} に送るのは件数とアラートの種類だけで、サーバー名やアドレスは送りません。新しいことがなければ AI は使いません。'],
  aiCost: ['每份用一次 AI，算进 AI 预算。', 'Each summary uses the AI once and counts toward the AI budget.', '요약마다 AI를 한 번 쓰며 AI 예산에 포함됩니다.', '1 回ごとに AI を 1 度使い、AI の予算に含まれます。'],
  aiUsed: ['用了 {n} token', '{n} tokens used', '{n} 토큰 사용', '{n} トークン使用'],
  aiNone: ['先在对话页接上 AI', 'Connect an AI on the chat page first', '먼저 대화 페이지에서 AI 연결', '先にチャットのページで AI を接続'],
  aiMinimal: ['设了只发件数，不用 AI', 'Only numbers are sent, so no AI is used', '건수만 보내므로 AI를 쓰지 않습니다', '件数だけを送る設定のため AI は使いません'],
  aiSees: ['发给 AI 的内容', 'What the AI gets', 'AI에 보내는 내용', 'AI に送る内容'],
  tryAI: ['试写一段', 'Try it once', '한 번 써 보기', '試しに書く'],
  writing: ['正在写', 'Writing', '쓰는 중', '作成中'],
  aiBad: ['AI 没写成，只用固定的几行', 'No usable text from the AI. The fixed lines are used', 'AI가 쓸 만한 글을 내지 못해 고정 문구만 사용합니다', 'AI から使える文が得られず、定型の行だけを使います'],
  byAI: ['{ai} 写的', 'Written by {ai}', '{ai} 작성', '{ai} が作成'],
  next: ['下一份 {time}', 'Next: {time}', '다음: {time}', '次回: {time}'],
  looks: ['现在发会是这样', 'Sent now, it would say', '지금 보내면', '今送るとこうなります'],
  reading: ['正在汇总', 'Adding it up', '정리 중', '集計中'],
  unread: ['没汇总出来', 'It could not be added up', '정리하지 못했습니다', '集計できませんでした'],
  past: ['最近 7 天', 'Last 7 days', '최근 7일', '過去 7 日間'],
  none: ['还没有小结', 'No summary yet', '아직 요약이 없습니다', 'まとめはまだありません'],
  'd:sent': ['发出去了', 'Sent', '보냄', '送信済み'],
  'd:page': ['没往外发', 'Not sent anywhere', '외부로 보내지 않음', '外部には送信なし'],
  'd:waiting': ['没发出去，会再试', 'Not sent yet, KYUU tries again', '보내지 못함, 다시 시도', '未送信、再試行します'],
  'd:sending': ['正在发', 'Sending', '보내는 중', '送信中'],
  'd:unsent': ['没发出去', 'Not sent', '보내지 못함', '送信できず'],
  'd:unsure': ['不确定发没发到', 'May not have arrived', '도착 여부 불확실', '届いたか不明'],
  noServers: ['先添加服务器', 'Add a server first', '먼저 서버 추가', '先にサーバーを追加'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const HOURS = { morning: [5, 6, 7, 8, 9, 10, 11], evening: [17, 18, 19, 20, 21, 22, 23] };
const USUAL = { morning: 8, evening: 20 };
const TIMES = Object.keys(HOURS);
const runs = (g) => TIMES.some((x) => g[x] !== null);
const hour = (t, h) => new Intl.DateTimeFormat(t.lang.tag, { timeStyle: 'short' }).format(new Date(2026, 0, 1, h));

/* ---------- What the summaries say ---------- */
// As with the sizes of the disk, they are not in home: they change with every audit.
const FRESH = 10000;
let draw = () => {};
let view; // null when it cannot be read
let at = 0;
let of = ''; // the settings and the last summary that it belongs to
let asking;
let trying = false; // the AI writes for the page
const forget = () => { [at, asking] = [0, undefined]; };
function look(d) {
  const now = JSON.stringify(d.upkeep.digest);
  if (now !== of) forget();
  if (asking || Date.now() - at < FRESH) return;
  of = now;
  const mine = api('upkeep/digests');
  asking = mine;
  const end = (next) => {
    if (asking !== mine) return;
    [view, at, asking] = [next, Date.now(), undefined];
    draw();
  };
  mine.then(end, (e) => { console.warn(e); end(null); });
}

/* ---------- The part of the settings ---------- */
export function digestState({ t }, { digest: g }) {
  if (!runs(g)) return ['', say(t, 'off')];
  if (g.failed) return ['soon', say(t, 'd:unsent')];
  return ['good', TIMES.filter((x) => g[x] !== null).map((x) => `${say(t, x)} ${hour(t, g[x])}`).join(' · ')];
}

export function digestPart(k) {
  const { t, d, d: { upkeep: { here, digest: g } } } = k;
  if (!d.servers.length) return line('mail', say(t, 'noServers'), '', html`<a class="btn small quiet" href="#assets">${t('assets')}</a>`);
  if (here) look(d);
  const seen = here && view;
  return html`${TIMES.map((x) => time(k, x))}${runs(g) ? html`${muted12(say(t, 'slept'))}${where(k)}${byAI(k)}` : ''}${here ? preview(k) : ''}${seen && (runs(g) || seen.past.length) ? past(k) : ''}`;
}
const muted12 = (text) => html`<p class="muted c12 aside">${text}</p>`;
const two = (k, what, on, names) => html`<div class="segs">${[['0', !on], ['1', on]].map(([v, is], i) => html`<button class="seg" data-upkeep="${what}:${v}" aria-pressed="${is}"${k.d.upkeep.here ? '' : ' disabled'}>${say(k.t, names[i])}</button>`)}</div>`;
function time(k, x) {
  const { t, d: { upkeep: { here, digest: g } } } = k;
  const h = g[x];
  const pick = h !== null && (here ? menu(k.ui.menu === x, x, html`${hour(t, h)}${icon('chev', 15, 2.2, 'down')}`, say(t, x), HOURS[x].map((n) => ({ attr: html`data-upkeep="${x}:${n}"`, label: hour(t, n), on: n === h }))) : html`<p>${hour(t, h)}</p>`);
  return line(x === 'morning' ? 'sun' : 'moon', say(t, x), pick || '', html`<div class="segs">${[['', 'off'], [USUAL[x], 'on']].map(([v, name]) => html`<button class="seg" data-upkeep="${x}:${name === 'on' && h !== null ? h : v}" aria-pressed="${(h !== null) === (name === 'on')}"${here ? '' : ' disabled'}>${say(t, name)}</button>`)}</div>`, h === null ? '' : 'good');
}
// PagerDuty takes only intrusions.
const channels = ({ kind, others }) => [kind, ...others].filter((x) => x && x !== 'pagerduty');
function where(k) {
  const { t, d: { upkeep: { here, digest: g, notify: n } } } = k;
  const some = channels(n).length > 0;
  const first = html`<a class="btn small quiet" href="#settings/notify">${say(t, 'needChannel')}</a>`;
  if (!some && !g.send) return line('mail', say(t, 'where'), muted(say(t, 'onlyHere')), first);
  const sub = g.send && (some ? (n.minimal || here) && muted(say(t, n.minimal ? 'sendsLess' : 'sends')) : html`<p>${pill('soon', say(t, 'needChannel'))}</p>`);
  return line('mail', say(t, 'where'), html`${sub || ''}${some ? '' : first}`, two(k, 'digestsend', g.send, ['onlyHere', 'sendMe']), g.send ? (some ? 'good' : 'soon') : '');
}

const by = (k, id) => providerName(id) || (id !== 'api' && k.d.engines.some((e) => e.id === id) ? k.engineName(id) : say(k.t, 'anAI'));
const aiName = (k) => providerName(k.d.engines.find((e) => e.id === k.d.engine)?.provider) || by(k, k.d.engine);
function byAI(k) {
  const { t, d, d: { upkeep: { here, digest: g, notify: n } } } = k;
  const none = !d.engine || d.engine === 'rules';
  const ai = none ? say(t, 'anAI') : aiName(k);
  const title = say(t, 'aiWrite', { ai });
  if (n.minimal) return line('spark', title, muted(say(t, 'aiMinimal')), '');
  if (none) return line('spark', title, '', html`<a class="btn small quiet" href="#chat">${say(t, 'aiNone')}</a>`);
  const gets = here && g.ai && view?.ai_gets;
  return line('spark', title, html`${muted(say(t, 'aiGets', { ai }))}${muted(say(t, 'aiCost'))}
    ${gets ? html`<details data-fold="ai gets"><summary>${say(t, 'aiSees')}</summary><pre class="mono">${JSON.stringify(gets, null, 2)}</pre></details>${trying ? pill('', say(t, 'writing'), true) : act(k, 'digesttry', say(t, 'tryAI'), 'btn small quiet')}` : ''}`, two(k, 'digestai', g.ai, ['off', 'on']), g.ai ? 'good' : '');
}

const text = (title, lines, before = '') => html`<div class="note">${title ? html`<p><b>${title}</b></p>` : ''}${before}${lines.map((x) => html`<p>${x}</p>`)}</div>`;
// What an AI wrote, and what that took.
const wrote = (k, x) => (x?.text ? html`<p class="wrote">${x.text}</p>` : '');
function credit(k, x) {
  const { t } = k;
  if (!x?.by) return '';
  const used = x.tokens > 0 && say(t, 'aiUsed', { n: new Intl.NumberFormat(t.lang.tag).format(x.tokens) });
  return muted([x.failed ? say(t, 'aiBad') : say(t, 'byAI', { ai: by(k, x.by) }), used].filter(Boolean).join(' · '));
}
function preview(k) {
  const { t, d: { upkeep: { digest: g } } } = k;
  const head = html`<div class="head"><h2>${say(t, 'looks')}</h2>${runs(g) && g.next ? html`<span class="legend">${say(t, 'next', { time: day(t, g.next) })}</span>` : ''}</div>`;
  if (!view) return html`<section class="card c12 digest">${head}${muted(say(t, view === null ? 'unread' : 'reading'))}</section>`;
  // A message has the language that the page had when the owner chose it.
  const sent = runs(g) && g.send;
  const lang = sent ? view.language : t.at;
  const tried = g.ai && !view.minimal && view.tried;
  return html`<section class="card c12 digest">${head}${text(view.now.title[lang], sent && view.minimal ? view.count : view.now.lines.map((x) => x[lang]), wrote(k, tried))}${credit(k, tried)}</section>`;
}
// The list has a heading, so its rows leave out "Summary:".
const bare = (title) => title.replace(/^[^:：]+[:：] ?/, '').replace(/^[a-z]/, (c) => c.toUpperCase());
function past(k) {
  const { t } = k;
  const one = (x) => html`<li><details data-fold="digest ${x.slot}"><summary class="row">${badge('mail', x.tone, 20)}<span class="grow"><b>${bare(x.title[t.at])}</b><span class="sub">${day(t, x.slot)} · ${say(t, `d:${x.state}`)}</span></span>${icon('chev', 18, 1.8, 'chev')}</summary>
    ${text('', x.lines.map((l) => l[t.at]), wrote(k, x))}${credit(k, x)}${muted(`${day(t, x.since)} – ${day(t, x.until)}`)}</details></li>`;
  return html`<section class="card c12 digest"><div class="head"><h2>${say(t, 'past')}</h2></div>${view.past.length ? html`<ul class="rows">${view.past.map(one)}</ul>` : muted(say(t, 'none'))}</section>`;
}

/* ---------- On the overview ---------- */
export function digestCard(k) {
  const { t, d: { upkeep: u } } = k;
  const last = u && runs(u.digest) && u.digest.last;
  if (!last) return '';
  const failed = u.digest.failed && ` · ${say(t, 'd:unsent')}`;
  return html`<a class="card c12 setting" href="#settings/digest">${badge('mail', last.tone)}<div><h2>${last.title[t.at]}</h2>${muted(`${day(t, last.slot)}${failed || ''}`)}</div>${icon('chev', 18, 2, 'chev')}</a>`;
}

/* ---------- What the buttons do ---------- */
export function digestButtons({ show, send }) {
  draw = () => show();
  const change = async (t, d, next) => {
    const { morning, evening, send: out, ai } = d.upkeep.digest;
    forget();
    await send('upkeep/digest', { morning, evening, send: out, ai, language: t.lang.id, ...next });
  };
  const at = (x) => (v, t, d) => change(t, d, { [x]: v === '' ? null : Number(v) });
  return {
    morning: at('morning'),
    evening: at('evening'),
    digestsend: (v, t, d) => change(t, d, { send: v === '1' }),
    digestai: (v, t, d) => change(t, d, { ai: v === '1' }),
    async digesttry() {
      trying = true;
      show();
      try {
        await send('upkeep/digest/try', {});
      } finally {
        trying = false;
        forget();
        show();
      }
    },
  };
}
