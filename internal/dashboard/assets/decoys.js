// Fake logins on the servers: what the pages say about them, and the dialog that places, tests and removes them. KYUU only
// prepares the command for that. The person runs it.
import { badge } from './charts.js';
import { sameDialog, showDialog } from './dialog.js';
import { fill, nameOf } from './i18n.js';
import { html, put, renew } from './html.js';
import { icon } from './icons.js';
import { command, groups } from './page.js';
import { say as says, toShell, whyStopped } from './servers.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  open: ['放诱饵', 'Place decoys', '미끼 놓기', 'おとりを置く'],
  tried: ['有人拿去登录', 'Someone tries it', '누군가 로그인 시도', '誰かがログインに使う'],
  tells: ['KYUU 报警', 'KYUU alerts you', 'KYUU가 알림', 'KYUU が知らせる'],
  what: ['每台放一个文件，里面是另一台的地址和假密码。不建账号。', 'Each server gets one file with the address of another server and a fake password. No account is added.', '서버마다 파일 하나를 놓습니다. 다른 서버의 주소와 가짜 비밀번호가 들어 있습니다. 계정은 만들지 않습니다.', '各サーバーにファイルを 1 つ置きます。中身は別のサーバーのアドレスと偽のパスワードです。アカウントは作りません。'],
  whatAlone: ['放一个文件，里面是这台自己的地址和假密码。不建账号。', 'The server gets one file with its own address and a fake password. No account is added.', '파일 하나를 놓습니다. 이 서버의 주소와 가짜 비밀번호가 들어 있습니다. 계정은 만들지 않습니다.', 'ファイルを 1 つ置きます。中身はこのサーバー自身のアドレスと偽のパスワードです。アカウントは作りません。'],
  alone: ['只有一台，容易被识破', 'Only one server, so easy to spot', '서버가 하나뿐이라 들키기 쉬움', '1 台だけなので見破られやすい'],
  windows: ['Windows 服务器还不能放', 'Not available for Windows servers yet', 'Windows 서버에는 아직 놓을 수 없습니다', 'Windows サーバーにはまだ置けません'],
  account: ['KYUU 用的不是自己的只读账号，不能放', 'KYUU does not use its own read-only account here', 'KYUU 전용 읽기 계정을 쓰지 않아 놓을 수 없습니다', 'KYUU 専用のアカウントではないため置けません'],
  elsewhere: ['在运行 KYUU 的电脑上打开这个页面，才能放诱饵', 'To place decoys, open this page on the computer that runs KYUU', '미끼를 놓으려면 KYUU를 실행 중인 컴퓨터에서 이 페이지를 여세요', 'おとりを置くには、KYUU を実行しているコンピューターでこのページを開きます'],
  edit: ['改', 'Change', '변경', '変更'],
  wrong: ['看看登录账号有没有写错', 'Check the login account for a typing mistake', '로그인 계정에 오타가 없는지 확인하세요', 'ログインのアカウントに誤りがないか確認します'],
  guess: ['默认', 'default', '기본값', '既定'],
  go: ['放到 {n} 台', 'Place on {n} server{s}', '서버 {n}대에 놓기', '{n} 台に置く'],
  swap: ['换一个', 'Replace', '바꾸기', '取り替える'],
  swapOne: ['换一个诱饵', 'Replace the decoy', '미끼 바꾸기', 'おとりを取り替える'],
  swapSub: ['删掉旧文件，放一个新的。', 'The old file goes, and a new one takes its place.', '이전 파일을 지우고 새 파일을 놓습니다.', '古いファイルを削除し、新しいファイルを置きます。'],
  off: ['撤掉诱饵', 'Remove decoys', '미끼 치우기', 'おとりを撤去'],
  offOne: ['撤掉', 'Remove', '치우기', '撤去'],
  offAll: ['全部撤掉', 'Remove all', '모두 치우기', 'すべて撤去'],
  offSub: ['从服务器上删掉这些文件。', 'This deletes the files from the servers.', '서버에서 이 파일을 삭제합니다.', 'サーバーからこのファイルを削除します。'],
  kept: ['被人改过的文件会留在原处。', 'A file that someone changed stays.', '누군가 바꾼 파일은 그대로 둡니다.', '変更されたファイルは残ります。'],
  offGo: ['从 {n} 台撤掉', 'Remove from {n} server{s}', '서버 {n}대에서 치우기', '{n} 台から撤去'],

  term: ['会打开终端，要密码时在那里输。', 'This opens Terminal. Type the password there if it asks.', '터미널이 열립니다. 비밀번호를 물으면 거기에 입력합니다.', 'ターミナルが開きます。パスワードを聞かれたら、そこに入力します。'],
  paste: ['在运行 KYUU 的电脑上新开一个终端窗口，粘贴后按回车。要密码时在那里输。', 'On the computer that runs KYUU, open a new terminal window, paste it and press Enter. Type the password there if it asks.', 'KYUU를 실행 중인 컴퓨터에서 새 터미널 창을 열고 붙여 넣은 뒤 Enter를 누르세요. 비밀번호를 물으면 거기에 입력합니다.', 'KYUU を実行しているコンピューターで新しいターミナルを開き、貼り付けて Enter を押します。パスワードを聞かれたら、そこに入力します。'],
  // How far the command is with a server, when it places and when it removes
  wait: ['还没轮到', 'Waiting', '대기 중', '待機中'],
  run: ['正在放', 'Placing', '놓는 중', '設置中'],
  done: ['放好了', 'In place', '설치됨', '設置済み'],
  failed: ['没放上', 'Not placed', '놓지 못함', '置けませんでした'],
  'off:run': ['正在撤', 'Removing', '치우는 중', '撤去中'],
  'off:done': ['撤掉了', 'Removed', '치웠습니다', '撤去しました'],
  'off:failed': ['没撤掉', 'Not removed', '치우지 못함', '撤去できませんでした'],
  all: ['{n} 台都放好了', 'Decoys are in place on {n} server{s}', '서버 {n}대에 모두 놓았습니다', '{n} 台すべてに置きました'],
  some: ['{m} 台放好了，{n} 台没放上', '{m} placed, {n} not placed', '{m}대 완료, {n}대 실패', '完了 {m} 台、失敗 {n} 台'],
  none: ['{n} 台没放上', 'Not placed on {n} server{s}', '서버 {n}대에 놓지 못했습니다', '{n} 台に置けませんでした'],
  'off:all': ['都撤掉了', 'All removed', '모두 치웠습니다', 'すべて撤去しました'],
  'off:some': ['{m} 台撤掉了，{n} 台没撤掉', '{m} removed, {n} not removed', '{m}대 완료, {n}대 실패', '完了 {m} 台、失敗 {n} 台'],
  'off:none': ['{n} 台没撤掉', 'Not removed from {n} server{s}', '서버 {n}대에서 치우지 못했습니다', '{n} 台から撤去できませんでした'],
  again: ['再试这 {n} 台', 'Try {n} again', '{n}대 다시 시도', '{n} 台をもう一度'],
  relogin: ['改登录账号', 'Change the login', '로그인 계정 변경', 'ログインを変更'],
  stays: ['有人改过 {file}，它还在原处。', 'Someone changed {file}, so it stays.', '누군가 {file}을(를) 바꿔서 그대로 두었습니다.', '{file} は変更されていたため、残しました。'],
  left: ['旧文件还在', 'The old file is still there', '이전 파일이 남아 있음', '古いファイルが残っています'],
  reason: ['看原因', 'See why', '이유 보기', '理由を見る'],
  taken: ['同名文件已经在那里，没有动它。再试一次会换个位置。', 'A file with that name was there and was left alone. Try again to use another place.', '같은 이름의 파일이 있어 그대로 두었습니다. 다시 시도하면 다른 위치에 놓습니다.', '同じ名前のファイルがあったため、そのままにしました。もう一度試すと別の場所に置きます。'],
  real: ['真有人用时，会出现在“入侵”里。', 'A real one shows up under Intrusions.', '실제로 사용되면 ‘침입’에 나타납니다.', '実際に使われると「侵入」に表示されます。'],
  notify: ['还没设通知，去设置', 'Notifications are off. Set them up', '알림이 꺼져 있습니다. 설정하기', '通知が未設定です。設定する'],

  test: ['试一下', 'Test', '테스트', '試す'],
  tests: ['用一个不存在的账号登录 {host} 一次。', 'One login to {host} with an account that does not exist.', '없는 계정으로 {host}에 한 번 로그인합니다.', '存在しないアカウントで {host} に 1 回ログインします。'],
  tries: ['试着登录', 'Tries to log in', '로그인 시도', 'ログインを試行'],
  log: ['登录日志', 'Login log', '로그인 로그', 'ログイン記録'],
  looks: ['正在看', 'Looking', '확인 중', '確認中'],
  saw: ['看到了', 'Seen', '감지함', '検知'],
  missed: ['没看到', 'Not seen', '감지 못함', '検知できず'],
  seen: ['看到了，用了 {n} 秒', 'Seen after {n} s', '{n}초 만에 감지', '{n} 秒で検知'],
  not_seen: ['没看到这次登录', 'KYUU did not see this login', '이 로그인을 감지하지 못했습니다', 'このログインを検知できませんでした'],

  to: ['写着 {host} 的地址', 'Points to {host}', '{host} 주소가 적혀 있음', '{host} のアドレスを記載'],
  unused: ['没人用过', 'Not used', '사용 안 됨', '未使用'],
  unseen: ['看不到', 'Cannot see', '확인 불가', '確認不可'],
  checking: ['正在看登录日志', 'Reading the login log', '로그인 로그 확인 중', 'ログイン記録を確認中'],
  blind: ['放好了，但看不到有没有人用', 'In place, but KYUU cannot see whether it is used', '설치됐지만 사용 여부를 알 수 없습니다', '設置済みですが、使われたかどうかは分かりません'],
  cut: ['中间有一段可能漏看', 'Part of the log may be missing', '일부 기록이 빠졌을 수 있음', '一部の記録が抜けている可能性'],
  dark: ['{n} 个诱饵看不到', 'KYUU cannot see {n} decoy{s}', '미끼 {n}개 확인 불가', 'おとり {n} 個は確認できません'],
  // Why KYUU sees nothing. host is where the login would be tried.
  no_log: ['看不到 {host} 的登录日志。看看 SSH 的日志级别是不是 INFO。', 'Cannot read the login log of {host}. Check that the log level of SSH is INFO.', '{host}의 로그인 로그를 읽을 수 없습니다. SSH 로그 수준이 INFO인지 확인하세요.', '{host} のログイン記録を読めません。SSH のログレベルが INFO か確認します。'],
  unreachable: ['连不上 {host}', 'Cannot reach {host}', '{host}에 연결할 수 없음', '{host} に接続できません'],
  login: ['{host} 不让 KYUU 登录', '{host} does not let KYUU log in', '{host}에 KYUU가 로그인할 수 없음', '{host} に KYUU がログインできません'],
  locked: ['KYUU 还锁着，先输入口令', 'KYUU is locked. Enter the passphrase first', 'KYUU가 잠겨 있습니다. 먼저 암호를 입력하세요', 'KYUU はロック中です。先にパスフレーズを入力します'],
  old_script: ['{host} 上的脚本太旧，在那里放个新诱饵就会更新', 'The script on {host} is old. A new decoy there updates it', '{host}의 스크립트가 오래됐습니다. 그 서버에 새 미끼를 놓으면 업데이트됩니다', '{host} のスクリプトが古いです。そこに新しいおとりを置くと更新されます'],
  gone: ['KYUU 不再查看 {host}，换一个', 'KYUU no longer watches {host}. Replace this decoy', 'KYUU가 더 이상 {host}을(를) 확인하지 않습니다. 미끼를 바꾸세요', 'KYUU は {host} をもう確認していません。おとりを取り替えます'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const FEW = 5; // servers in a form whose list has no box for all of them
const BLIND = ['no_log', 'unreachable', 'login', 'locked', 'old_script', 'gone'];
const why = (t, name, host) => say(t, BLIND.includes(name) ? name : 'blind', { host });

/* ---------- What the pages say ---------- */
export const isLogin = (x) => x.n === 'dLogin'; // of the list of all decoys
// While part of the login log may be missing, KYUU does not say that nobody used a decoy.
const gap = (x) => x.state === 'on' && x.why === 'cut';
// How many decoys there are whose use KYUU sees, and how many whose use it does not.
function sight(d) {
  const on = d.login_decoys.filter((x) => x.state === 'on');
  return { on, seen: d.decoys.filter((x) => !isLogin(x)).length + on.length, unseen: d.login_decoys.length - on.length };
}
// Whether KYUU would see an intrusion at all, and whether it sees the use of every decoy.
export const seeing = (d) => sight(d).seen > 0;
export const seeingAll = (d) => { const { on, seen, unseen } = sight(d); return seen > 0 && !unseen && !on.some(gap); };
// What there is to say while no decoy was used. It is empty without decoys.
export function quiet(t, d) {
  const { on, seen, unseen } = sight(d);
  if (!seen) return !unseen ? '' : d.login_decoys.some((x) => x.state === 'checking') ? say(t, 'checking') : t('decoysBlind');
  if (on.some(gap)) return [say(t, 'cut'), unseen && say(t, 'dark', { n: unseen })].filter(Boolean).join(' · ');
  return unseen ? t('decoysSome', { n: seen, m: unseen }) : t('decoysUnused');
}

const ways = (d) => (d.interactive && d.setup?.ways) || [];
const has = (d, id) => d.login_decoys.some((x) => x.server === id);
const free = (d) => ways(d).filter((w) => !w.no && !has(d, w.id));
// The command that the person has not run to its end.
const waits = (d) => (d.interactive && d.setup?.decoys && !d.setup.decoys.finished ? d.setup.decoys : null);
// One that removes is left out: the buttons for that make a new one.
const placing = (d) => waits(d) && !waits(d).off;
// A decoy holds the address of another server that gets one too, or whose login log KYUU reads. Without one it holds its own.
const alone = (d, ids) => new Set([...ids, ...ways(d).filter((w) => w.read).map((w) => w.id)]).size < 2;

// The way to a decoy on the server with this ID, or on all that have none.
export const decoyButton = (t, d, id = '') => ((id ? free(d).some((w) => w.id === id) : free(d).length || placing(d))
  ? html`<button class="btn small" data-decoys="${id}">${icon('key', 18)}${say(t, 'open')}</button>` : '');
// Why there is no such button.
export function decoyHint(t, d) {
  const [no] = ways(d).map((w) => w.no);
  const text = d.interactive && !d.setup && d.upkeep?.here === false && !d.sample && d.servers.length ? say(t, 'elsewhere') : no && ways(d).every((w) => w.no === no) ? say(t, no) : '';
  return text && html`<p class="muted hint">${text}</p>`;
}

// Where the last command did not do what it should. The person may have closed the dialog before its end.
function leftover(t, d) {
  const p = d.interactive && d.setup?.decoys?.finished && d.setup.decoys;
  if (!p || p.servers.every((s) => s.step === 'done' && !s.why)) return '';
  const line = (list, text) => (list.length ? html`<li class="row">${badge('assets', 'soon', 20)}<span class="grow"><b>${list.map((s) => nameOf(s.id)).join(', ')}</b><span class="sub">${say(t, text)}</span></span><span class="acts-line"><button class="btn small quiet" data-decoys="" data-act="why">${say(t, 'reason')}</button></span></li>` : '');
  return html`${line(p.servers.filter((s) => s.step !== 'done'), p.off ? 'off:failed' : 'failed')}${line(p.servers.filter((s) => s.why === 'stays'), 'left')}`;
}

const stop = (ic, name, sub = '', tone = '') => html`<div class="stop ${tone}"><i>${icon(ic, 26)}</i><b>${name}</b>${sub ? html`<span>${sub}</span>` : ''}</div>`;
// From the file on a server to the alert, in three pictures.
const lure = (t) => html`<div class="route lure">${stop('key', t('dLogin'), '', 'work')}<div class="wire"></div>${stop('thief', say(t, 'tried'))}<div class="wire"></div>${stop('alerts', say(t, 'tells'), '', 'now')}</div>`;
// What the page about intrusions has instead of decoys.
export function decoyOffer(t, d) {
  const button = decoyButton(t, d);
  if (!button) return decoyHint(t, d) && html`<div class="c12">${decoyHint(t, d)}</div>`;
  return html`<section class="card c12 offer">${lure(t)}<div><p>${say(t, alone(d, free(d).map((w) => w.id)) ? 'whatAlone' : 'what')}</p>${button}</div></section>`;
}

const STATE = { on: ['good', 'unused'], gap: ['', 'cut'], checking: ['', 'checking'], blind: ['soon', 'unseen'] };
function row(t, d, x) {
  const [tone, state] = x.used ? ['intr', ''] : STATE[gap(x) ? 'gap' : x.state];
  const act = (what, label, cls = ' quiet', id = x.server) => html`<button class="btn small${cls}" data-decoys="${id}" data-act="${what}" aria-label="${say(t, label)} ${nameOf(id)}">${say(t, label)}</button>`;
  // A test cannot help where only another decoy does. The script gets new with a decoy on the same server.
  const fix = x.state !== 'blind' ? '' : x.why === 'gone' ? act('swap', 'swap', '')
    : x.why === 'old_script' ? (has(d, x.points_to) ? act('swap', 'swap', '', x.points_to) : decoyButton(t, d, x.points_to)) : '';
  return html`<li class="row">${badge('key', tone, 20)}<span class="grow"><b>${nameOf(x.server)} <span class="pill ${tone}">${state ? say(t, state) : t('dUsed')}</span></b><span class="sub">${say(t, 'to', { host: x.points_to })} · <span class="mono">${x.file}</span></span>${x.state === 'blind' ? html`<span class="sub">${why(t, x.why, x.points_to)}</span>` : ''}${x.used && gap(x) ? html`<span class="sub">${say(t, 'cut')}</span>` : ''}${x.alone ? html`<span class="sub">${say(t, 'alone')}</span>` : ''}</span>${ways(d).length ? html`<span class="acts-line">${fix || html`${act('test', 'test')}${act('swap', 'swap')}`}${act('off', 'offOne')}</span>` : ''}</li>`;
}
const ORDER = { blind: 0, checking: 1, gap: 2, on: 3 };
const order = (x) => ORDER[gap(x) ? 'gap' : x.state];
const sorted = (d) => [...d.login_decoys].sort((a, b) => b.used - a.used || order(a) - order(b));
// The fake logins, what KYUU sees of them, and what the person can do about each.
export function decoyList(k, few) {
  const { t, d, head, more } = k;
  const all = sorted(d);
  const left = leftover(t, d);
  if (!all.length) return left && html`<section class="card c12"><ul class="rows">${left}</ul></section>`;
  const list = few ? all.slice(0, few) : all;
  const off = ways(d).length && all.length > 1 ? html`<button class="btn small quiet" data-decoys="" data-act="off">${say(t, 'offAll')}</button>` : '';
  const foot = list.length < all.length ? [] : [few ? '' : decoyButton(t, d), off].filter(Boolean);
  return html`<section class="card c12">${few ? head('key', t('dLogin'), '', html`<span class="go-end">${decoyButton(t, d)}</span>`) : ''}<ul class="rows">${left}${list.map((x) => row(t, d, x))}</ul>${more(all.length - list.length, 'intrusions/logins')}${foot.length ? html`<div class="acts-line foot">${foot}</div>` : ''}</section>`;
}
export const loginsOn = (d, s) => d.login_decoys.filter((x) => x.server === s.id);
export const loginsHere = (t, d, s) => (loginsOn(d, s).length ? html`<section class="card c12"><ul class="rows">${loginsOn(d, s).map((x) => row(t, d, x))}</ul></section>` : '');

/* ---------- The dialog ---------- */
// send posts a change, shows the new data on the page and returns it. post only posts it. words says why something failed.
export function createDecoys(box, { send, post, words }) {
  let t;
  let d;
  let view = ''; // a key of DRAW, or '' while the dialog is closed or belongs to another form
  let act = ''; // off, swap, or '' to place new ones
  let listed = []; // the servers that the form shows
  let chosen = [];
  let typed = {}; // how the person logs in, by the server
  let batch; // the command that has ended
  let decoy; // that is tested
  let result; // of the test: undefined until there is one, or an error

  const shell = () => globalThis.webkit?.messageHandlers?.kyuu;
  const off = (key) => (act === 'off' && T[`off:${key}`] ? `off:${key}` : key);
  // Nobody gets a message about a decoy without a channel.
  const noChannel = () => (d.upkeep && !d.upkeep.notify.kind && !d.upkeep.notify.others.length
    ? html`<a class="more-link" href="#settings/notify">${say(t, 'notify')}${icon('chev', 16)}</a>` : '');
  const quietly = (what, text) => html`<button type="button" class="btn quiet" data-act="${what}">${text}</button>`;
  const secret = (name, text) => html`<label><span>${says(t, text)}</span><input name="${name}" type="password" autocomplete="off" required></label>`;
  const label = (n) => (act === 'swap' ? say(t, 'swap') : say(t, act === 'off' ? 'offGo' : 'go', { n }));
  const what = (ids) => (act === 'off' ? `${say(t, 'offSub')}${t.at % 3 ? ' ' : ''}${say(t, 'kept')}` : act === 'swap' ? say(t, 'swapSub') : say(t, alone(d, ids) ? 'whatAlone' : 'what'));
  const warn = (ids) => (act !== 'off' && ids.length === 1 && alone(d, ids) ? html`<span class="pill soon">${say(t, 'alone')}</span>` : '');

  // One server of the form, with the account that KYUU thinks the person uses there.
  function choice(w) {
    const { login, key_file: key } = typed[w.id] || w;
    const input = (name, text, value, hint) => html`<label><span>${says(t, text)}</span><input name="${name} ${w.id}" value="${value}" placeholder="${hint}" autocomplete="off" autocapitalize="off" spellcheck="false"></label>`;
    const on = chosen.includes(w.id);
    const one = listed.length === 1;
    return html`<li class="bait${w.no ? ' off' : ''}"><label><input type="checkbox" name="id" value="${w.id}"${on ? ' checked' : ''}${w.no ? ' disabled' : ''}${one ? ' hidden' : ''}><b>${nameOf(w.id)}</b><small>${w.no ? say(t, w.no) : `${login}${w.sure || typed[w.id] ? '' : ` · ${say(t, 'guess')}`}`}</small></label>
      ${w.no ? '' : html`<button type="button" class="btn small quiet" data-act="edit" aria-expanded="false" aria-label="${say(t, 'edit')} ${nameOf(w.id)}">${say(t, 'edit')}</button><div hidden>${input('login', 'login', login, 'root')}${input('key', 'key', key, '~/.ssh/id_ed25519')}</div>`}</li>`;
  }
  const STEP = { wait: ['', html`<i class="dot miss"></i>`], run: ['work', icon('again', 14, 2.2, 'turn')], done: ['good', icon('check', 14, 2.6)], failed: ['soon', icon('bang', 14, 2.6)] };
  const steps = (p) => html`${p.servers.map((s) => html`<li class="pill ${STEP[s.step][0]}">${STEP[s.step][1]}${nameOf(s.id)} <span class="sr">${say(t, off(s.step))}</span></li>`)}`;
  // Servers with the same trouble share a line.
  function trouble(failed) {
    const reason = (s) => (['taken', 'stays'].includes(s.why) ? { title: say(t, s.why, { file: s.file }) }
      : whyStopped(t, s.why, { login: s.login, address: d.setup?.connected.find((x) => x.id === s.id)?.address || s.id }));
    return html`<ul class="rows">${groups(failed, (s) => Object.values(reason(s)).join(' ')).map(([, list]) => {
      const { title, todo } = reason(list[0]);
      return html`<li class="row">${badge('assets', 'soon', 20)}<span class="grow"><b>${list.map((s) => nameOf(s.id)).join(', ')}</b><span class="sub">${title}</span>${todo ? html`<span class="sub">${todo}</span>` : ''}</span></li>`;
    })}</ul>`;
  }
  const lost = () => batch.servers.filter((s) => s.step !== 'done');
  const stays = () => batch.servers.filter((s) => s.why === 'stays');
  // The decoy of the last command that a test can use.
  const fresh = () => d.login_decoys.find((x) => batch.servers.some((s) => s.id === x.server) && x.state !== 'blind');

  const DRAW = {
    pick() {
      const { passphrase } = d.setup;
      const show = ways(d).filter((w) => listed.includes(w.id)).sort((a, b) => !!a.no - !!b.no);
      return html`<form class="decoys"><h2>${say(t, act === 'off' ? 'off' : act === 'swap' ? 'swapOne' : 'open')}</h2>
        ${act ? '' : lure(t)}<p data-piece="what">${what(chosen)}</p>
        <section>${chosen.length > FEW ? html`<label class="every"><input type="checkbox" name="every" checked><b>${t('all')}</b></label>` : ''}<ul class="baits">${show.map(choice)}</ul><div data-piece="warn">${warn(chosen)}</div>
        ${passphrase === 'new' ? html`${secret('passphrase', 'newPass')}${secret('same', 'samePass')}<p class="muted">${says(t, 'passNote')}</p>` : passphrase === 'old' ? secret('passphrase', 'oldPass') : ''}</section>
        <p class="bad" role="alert" data-piece="why" hidden></p><div><button class="btn"${chosen.length ? '' : ' disabled'}>${label(chosen.length)}</button>${quietly('close', t('cancel'))}</div></form>`;
    },
    command() {
      const p = waits(d);
      return html`<form class="decoys"><h2>${says(t, 'run')}</h2><p>${say(t, shell() ? 'term' : 'paste')}</p>
        <section>${shell() ? html`<button type="button" class="btn" data-act="terminal" autofocus>${says(t, 'inTerminal')}</button>` : ''}
        ${command(t, 'decoys', p.command, shell() ? says(t, 'orPaste') : '')}</section>
        <ul class="chips" data-piece="steps" role="status"></ul>
        <details><summary>${says(t, 'script')}</summary><pre class="mono">${p.script}</pre></details>
        <div>${quietly('back', says(t, 'change'))}${quietly('close', t('cancel'))}</div></form>`;
    },
    done() {
      const [failed, old] = [lost(), stays()];
      const n = failed.length + (act === 'off' ? old.length : 0);
      const m = batch.servers.length - n;
      if (!n) {
        const test = act !== 'off' && fresh();
        return html`<form role="status"><h2 class="ok">${icon('okRing', 26, 2)}${say(t, off(m > 1 ? 'all' : 'done'), { n: m })}</h2>${act === 'off' ? '' : html`<p>${say(t, 'real')}</p>${noChannel()}`}${old.length ? html`<section>${trouble(old)}</section>` : ''}
          <div>${test ? html`<button type="button" class="btn" data-act="test">${say(t, 'test')}</button>` : ''}${quietly('close', t('sDone'))}</div></form>`;
      }
      const account = failed.some((s) => ['login', 'sudo'].includes(s.why));
      return html`<form class="decoys" role="status"><h2>${say(t, off(m ? 'some' : n > 1 ? 'none' : 'failed'), { n, m })}</h2><section>${trouble([...failed, ...old])}</section>${m && act !== 'off' ? noChannel() : ''}
        <div>${failed.length ? html`<button type="button" class="btn" data-act="again">${say(t, 'again', { n: failed.length })}</button>` : ''}${account ? quietly('back', say(t, 'relogin')) : ''}${quietly('close', says(t, 'close'))}</div></form>`;
    },
    test() {
      const host = decoy.points_to;
      const [ic, name, tone] = !result ? ['eye', 'looks', ''] : result.seen ? ['check', 'saw', 'good'] : ['ask', 'missed', 'now'];
      const text = !result ? say(t, 'tests', { host }) : result.seen ? say(t, 'real') : result.why === 'not_seen' ? '' : why(t, result.why, host);
      return html`<form class="decoys" role="status"><h2>${!result ? say(t, 'test') : result.seen ? say(t, 'seen', { n: result.seconds }) : say(t, 'not_seen')}</h2>
        <div class="route lure${result ? '' : ' live'}">${stop('key', 'KYUU', say(t, 'tries'), 'work')}<div class="wire"></div>${stop('assets', nameOf(host), say(t, 'log'))}<div class="wire"></div>${stop(ic, 'KYUU', say(t, name), tone)}</div>
        ${text ? html`<p>${text}</p>` : ''}<div>${quietly('close', result ? t('sDone') : t('cancel'))}</div></form>`;
    },
    // Such as a test too soon after the last one.
    refused: () => html`<form><h2>${say(t, 'test')}</h2><p class="bad" role="alert">${words(result.code)}</p><div>${quietly('close', says(t, 'close'))}</div></form>`,
  };
  const part = (name) => box.querySelector(`[data-piece="${name}"]`);
  function show(next) {
    view = next;
    put(box, DRAW[view]());
    if (view === 'command') renew(part('steps'), steps(waits(d)));
    if (!box.open) showDialog(box, () => { view = ''; });
    box.querySelector('[autofocus]')?.focus();
  }

  // What the person typed is part of the request only where it says something new.
  function read(form) {
    const data = new FormData(form);
    chosen = data.getAll('id');
    for (const w of ways(d)) {
      if (!data.has(`login ${w.id}`)) continue;
      const now = { login: data.get(`login ${w.id}`).trim(), key_file: data.get(`key ${w.id}`).trim() };
      if (now.login !== w.login || now.key_file !== w.key_file) typed[w.id] = now;
      else delete typed[w.id];
    }
    return data;
  }
  const order = (passphrase = '') => send('servers/decoys', { ids: chosen, off: act === 'off', ways: Object.fromEntries(chosen.filter((id) => typed[id]).map((id) => [id, typed[id]])), passphrase, lang: t.lang.id });
  // In the form for a new server this code is about the address. Here only the account can be wrong.
  const complain = (code) => {
    part('why').textContent = code === 'server' ? say(t, 'wrong') : code === 'differ' ? says(t, code) : words(code);
    part('why').hidden = false;
  };
  async function test(x) {
    [decoy, result] = [x, undefined];
    show('test');
    const here = sameDialog(box);
    try {
      result = await post('servers/decoys/test', { id: x.id });
    } catch (err) {
      console.warn(err);
      result = err;
    }
    if (here() && view === 'test' && decoy === x) show(result instanceof Error ? 'refused' : 'test');
  }
  // The same servers once more, with a new file.
  async function again(button) {
    chosen = listed = lost().map((s) => s.id);
    if (d.setup.passphrase) {
      show('pick');
      return;
    }
    button.disabled = true;
    const here = sameDialog(box);
    try {
      d = await order();
    } catch (err) {
      console.warn(err);
      if (!here() || view !== 'done') return;
      show('pick');
      complain(err.code);
      return;
    }
    if (here() && view === 'done') show('command');
  }

  box.addEventListener('change', (e) => {
    if (view !== 'pick' || !['id', 'every'].includes(e.target.name)) return;
    const can = [...box.querySelectorAll('[name="id"]:enabled')];
    const every = box.querySelector('[name="every"]');
    if (e.target === every) for (const x of can) x.checked = every.checked;
    chosen = can.filter((x) => x.checked).map((x) => x.value);
    if (every) {
      every.checked = chosen.length === can.length;
      every.indeterminate = chosen.length > 0 && !every.checked;
    }
    const button = box.querySelector('.btn:not([type])');
    button.textContent = label(chosen.length);
    button.disabled = !chosen.length;
    put(part('what'), what(chosen));
    put(part('warn'), warn(chosen));
  });
  box.addEventListener('submit', async (e) => {
    if (!view) return;
    e.preventDefault();
    if (view !== 'pick') return;
    const data = read(e.target);
    if (data.has('same') && data.get('same') !== data.get('passphrase')) {
      complain('differ');
      return;
    }
    const button = box.querySelector('.btn:not([type])');
    button.disabled = true;
    const here = sameDialog(box);
    try {
      d = await order(data.get('passphrase') || '');
    } catch (err) {
      console.warn(err);
      if (!here() || view !== 'pick') return;
      complain(err.code);
      button.disabled = false;
      return;
    }
    if (here() && view === 'pick') show('command');
  });
  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button, a');
    if (!view || !b) return;
    if (b.href) {
      box.close();
      return;
    }
    const what = b.dataset.act;
    if (what === 'close') box.close();
    else if (what === 'edit') {
      const fields = b.nextElementSibling;
      fields.hidden = !fields.hidden;
      b.ariaExpanded = String(!fields.hidden);
      if (!fields.hidden) fields.querySelector('input').focus();
    } else if (what === 'back') {
      if (view === 'done') chosen = listed = lost().map((s) => s.id);
      show('pick');
      if (chosen.length === 1) box.querySelector('[data-act="edit"]').click();
    } else if (what === 'terminal') toShell('decoys');
    else if (what === 'again') await again(b);
    else if (what === 'test') await test(fresh());
    else if ('copy' in b.dataset) {
      const text = b.parentElement.querySelector('pre');
      try {
        await navigator.clipboard.writeText(text.textContent);
        put(b, icon('check', 19));
        setTimeout(() => put(b, icon('copy', 19)), 1500);
      } catch {
        getSelection().selectAllChildren(text);
      }
    }
  });

  return {
    // Opens the dialog. id is a server, or '' for all. what is test, swap, off, or nothing to place decoys.
    open(nextT, nextD, id, what = '') {
      [t, d] = [nextT, nextD];
      if (what === 'test') return test(d.login_decoys.find((x) => x.server === id));
      typed = {};
      if (what === 'why') {
        batch = d.setup.decoys;
        act = batch.off ? 'off' : '';
        return show('done');
      }
      if (!what && placing(d) && (!id || waits(d).servers.some((s) => s.id === id))) {
        act = '';
        chosen = listed = waits(d).servers.map((s) => s.id);
        return show('command');
      }
      act = what;
      const all = act === 'off' ? ways(d).filter((w) => has(d, w.id)) : free(d);
      chosen = id ? [id] : all.map((w) => w.id);
      listed = id && act ? [id] : [...all, ...(act ? [] : ways(d).filter((w) => w.no))].map((w) => w.id);
      return show('pick');
    },
    // New data for the page: the command may be further, or done.
    update(nextT, nextD) {
      [t, d] = [nextT, nextD];
      if (view !== 'command') return;
      if (waits(d)) renew(part('steps'), steps(waits(d)));
      else if (d.setup?.decoys) {
        batch = d.setup.decoys;
        show('done');
      } else box.close();
    },
  };
}
