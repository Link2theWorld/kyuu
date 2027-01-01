// How a site is found: what search engines and AI assistants see of it, and the work of an AI on its source code.
import { badge, dial } from './charts.js';
import { sameDialog, showDialog } from './dialog.js';
import { fill } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';
import { api, command } from './page.js';
import { ITEMS } from './searchcopy.js';
import { toShell } from './servers.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  title: ['被搜到、被 AI 引用', 'Found and quoted', '검색과 AI 인용', '検索と AI での引用'],
  check: ['检查', 'Check', '점검', '点検'],
  checking: ['正在检查', 'Checking', '점검 중', '点検中'],
  again: ['再检查', 'Check again', '다시 점검', 'もう一度点検'],
  read: ['看了 {n} 个页面', '{n} page{s} read', '페이지 {n}개 확인', '{n} ページを確認'],
  fine: ['该做的都做了', 'All in place', '모두 갖췄습니다', 'すべて整っています'],
  toDo: ['{n} 项可以改', '{n} thing{s} to improve', '고칠 점 {n}개', '直せる点 {n} 件'],
  passed: ['过了 {n} 项', '{n} passed', '{n}개 통과', '{n} 件合格'],
  unread: ['{n} 项没查到', '{n} not read', '{n}개 확인 못 함', '{n} 件は未確認'],
  now: ['现在就改', 'Now', '지금', '今すぐ'],
  soon: ['尽快', 'Soon', '곧', '早めに'],
  later: ['有空再说', 'Later', '나중에', '余裕のあるとき'],
  search: ['出现在搜索和回答里', 'In results and answers', '검색 결과와 답변', '検索結果と回答'],
  train: ['拿去训练模型', 'Used to train models', '모델 학습에 사용', 'モデルの学習に使用'],
  open: ['放行', 'Allowed', '허용', '許可'],
  shut: ['挡住', 'Kept out', '차단', '拒否'],
  trainStop: ['不让它们拿去训练', 'Keep it out of training', '학습에 쓰지 못하게 하기', '学習に使わせない'],
  trainNote: ['加在 robots.txt 最前面。不影响搜索。', 'Put it at the top of robots.txt. It does not affect search.', 'robots.txt 맨 앞에 추가합니다. 검색에는 영향이 없습니다.', 'robots.txt の先頭に加えます。検索には影響しません。'],
  morePages: ['还有 {n} 页', '{n} more', '{n}페이지 더', 'ほか {n} ページ'],
  away: ['在服务器或 Cloudflare 上改', 'Changed on the server or at Cloudflare', '서버나 Cloudflare에서 고칩니다', 'サーバーか Cloudflare で変更します'],

  unreachable: ['打不开网站', 'The site does not open', '사이트가 열리지 않습니다', 'サイトを開けません'],
  unfinished: ['没查完', 'The check did not finish', '점검을 마치지 못했습니다', '点検が終わりませんでした'],
  notRead: ['没看到页面', 'No page seen', '페이지를 보지 못했습니다', 'ページを見られませんでした'],
  challenge: ['网站要求先验证是不是真人，KYUU 没看到页面', 'The site asks for proof of a human, so KYUU saw no page', '사이트가 사람인지 확인하고 있어 KYUU가 페이지를 보지 못했습니다', 'サイトが人間かどうかの確認を求めるため、KYUU はページを見られませんでした'],
  status: ['网站回了 {n}，KYUU 没看到页面', 'The site answered {n}, so KYUU saw no page', '사이트가 {n}으로 응답해 KYUU가 페이지를 보지 못했습니다', 'サイトの応答は {n} で、KYUU はページを見られませんでした'],
  elsewhere: ['这个域名转到了别的网站：{at}', 'This domain leads to another site: {at}', '이 도메인은 다른 사이트로 이동합니다: {at}', 'このドメインは別のサイトに転送されます：{at}'],
  not_html: ['首页不是网页', 'The home page is no web page', '홈페이지가 웹 페이지가 아닙니다', 'トップページがウェブページではありません'],

  fix: ['让 AI 改', 'Have an AI change it', 'AI에게 맡기기', 'AI に直してもらう'],
  brief: ['复制给别的 AI', 'Copy for another AI', '다른 AI용으로 복사', '別の AI 用にコピー'],
  briefSub: ['源代码不在这台电脑上，就把这段话交给写代码的 AI。', 'For source code that is not on this computer: hand this to a coding AI.', '소스 코드가 이 컴퓨터에 없다면 이 내용을 코딩 AI에 전달하세요.', 'ソースコードがこのコンピューターにない場合は、これをコーディング AI に渡します。'],
  what: ['改哪些', 'What to change', '고칠 항목', '直す項目'],
  folder: ['网站源代码在哪个文件夹', 'Folder with the source code of the site', '사이트 소스 코드 폴더', 'サイトのソースコードのフォルダー'],
  choose: ['选择', 'Choose', '선택', '選択'],
  who: ['交给谁', 'Who does it', '누구에게', '担当'],
  cost: ['源代码会发给 {ai}，用你的额度。认得出的密码和密钥会先抹掉。', 'The source code goes to {ai} and uses your plan. Passwords and keys that KYUU recognizes are masked first.', '소스 코드가 {ai}에 전송되고 내 요금제를 사용합니다. KYUU가 알아본 비밀번호와 키는 먼저 가립니다.', 'ソースコードは {ai} に送られ、あなたの利用枠を使います。KYUU が見分けたパスワードと鍵は先に伏せます。'],
  copyFirst: ['它改的是副本，你看过才写进文件夹。', 'It works on a copy. Nothing reaches your folder before you have seen it.', '사본에서 작업합니다. 확인한 뒤에만 폴더에 반영됩니다.', '作業はコピー上で行い、確認するまでフォルダーには反映しません。'],
  noCoder: ['先装好 Claude Code 或 Codex', 'Install Claude Code or Codex first', '먼저 Claude Code나 Codex를 설치하세요', '先に Claude Code か Codex を入れてください'],
  start: ['开始改', 'Start', '시작', '始める'],
  starting: ['正在复制源代码', 'Copying the source code', '소스 코드 복사 중', 'ソースコードをコピーしています'],
  other: ['这个文件夹里没有提到 {site}', 'Nothing in this folder mentions {site}', '이 폴더에는 {site}에 대한 내용이 없습니다', 'このフォルダーに {site} の記述がありません'],
  sure: ['就是它，继续', 'It is the right one, go on', '맞습니다, 계속', 'これで合っている、続ける'],

  working: ['{ai} 正在改', '{ai} is at work', '{ai} 작업 중', '{ai} が作業中'],
  's:read': ['看了 {file}', 'Read {file}', '{file} 확인', '{file} を確認'],
  's:search': ['在代码里找', 'Searched the code', '코드 검색', 'コードを検索'],
  's:write': ['改了 {file}', 'Changed {file}', '{file} 수정', '{file} を変更'],
  's:list': ['看了文件清单', 'Read the list of files', '파일 목록 확인', 'ファイル一覧を確認'],
  stop: ['停', 'Stop', '중지', '停止'],
  ready: ['改好了 {n} 个文件，等你看', '{n} changed file{s} to look at', '바뀐 파일 {n}개를 확인하세요', '変更したファイル {n} 個を確認してください'],
  partly: ['没有做完，只改了一部分：{n} 个文件', 'Not finished, only a part is changed: {n} file{s}', '끝내지 못하고 일부만 바꿨습니다: 파일 {n}개', '完了できず、一部だけ変更しました：{n} ファイル'],
  look: ['看改动', 'See the changes', '변경 보기', '変更を見る'],
  drop: ['不要了', 'Discard', '버리기', '破棄'],
  nothing: ['没有改任何东西', 'Nothing was changed', '바뀐 것이 없습니다', '変更はありません'],
  retry: ['再试一次', 'Try again', '다시 시도', 'もう一度'],
  'y:stopped': ['你停下了它', 'You stopped it', '직접 중지했습니다', '自分で停止しました'],
  'y:restart': ['KYUU 重新启动了，没有改完', 'KYUU restarted before it was done', '끝나기 전에 KYUU가 다시 시작됐습니다', '終わる前に KYUU が再起動しました'],
  'y:late': ['时间用完了，一个文件都没改', 'Time ran out before a file was changed', '파일을 바꾸기 전에 시간이 다 됐습니다', 'ファイルを変更する前に時間切れになりました'],
  'y:short': ['时间用完了', 'Time ran out', '시간이 다 됐습니다', '時間切れになりました'],
  'y:ai': ['在终端里打开 {ai} 一次，看看是不是要重新登录，或者额度用完了。', 'Open {ai} in a terminal once: it may need a new login, or your plan is used up.', '터미널에서 {ai}를 한 번 열어 다시 로그인해야 하는지, 사용량이 다 됐는지 확인하세요.', 'ターミナルで {ai} を一度開き、再ログインが必要か、利用枠を使い切っていないか確認してください。'],
  failed: ['没改成', 'Not done', '완료하지 못했습니다', '完了できませんでした'],
  gaveUp: ['AI 没改成', 'The AI did not finish', 'AI가 완료하지 못했습니다', 'AI は完了できませんでした'],
  applied: ['已写进文件夹，{n} 个文件', '{n} file{s} written to the folder', '폴더에 파일 {n}개를 반영했습니다', 'フォルダーに {n} ファイルを書き込みました'],
  publish: ['网站要你自己发布。发布后再检查一次。', 'Publish the site yourself, then check again.', '사이트는 직접 배포하세요. 배포한 뒤 다시 점검합니다.', 'サイトの公開は自分で行い、そのあともう一度点検します。'],
  undo: ['撤回', 'Undo', '되돌리기', '元に戻す'],
  keep: ['好了', 'Done', '완료', '完了'],
  left: ['这些文件后来又改过，没有撤回', 'These files changed since and were left as they are', '이후에 바뀐 파일은 그대로 두었습니다', '次のファイルはその後変更されたため、そのままです'],
  apply: ['写进文件夹', 'Write to the folder', '폴더에 반영', 'フォルダーに書き込む'],
  pickFiles: ['先勾选要写入的文件', 'Choose the files to write first', '먼저 반영할 파일을 선택하세요', '先に書き込むファイルを選んでください'],
  pickItems: ['先勾选要改的项', 'Choose what to change first', '먼저 고칠 항목을 선택하세요', '先に直す項目を選んでください'],
  fresh: ['新文件', 'New', '새 파일', '新規'],
  'l:outside': ['提到了别的网站', 'Names another site', '다른 사이트가 언급됨', '別のサイトの記述あり'],
  'l:runs': ['加了会运行的代码', 'Adds code that runs', '실행되는 코드 추가', '実行されるコードを追加'],
  'l:builds': ['构建网站时会运行', 'Runs when the site is built', '사이트를 빌드할 때 실행됨', 'サイトのビルド時に実行'],
  'l:hidden': ['有看不见的字符', 'Has invisible characters', '보이지 않는 문자 있음', '見えない文字あり'],
  'l:secret': ['里面有密码', 'Holds a password', '비밀번호가 들어 있음', 'パスワードを含む'],
  masked: ['这一行有密码，没给 AI', 'A password is on this line. The AI did not get it', '비밀번호가 있는 줄이라 AI에 보내지 않았습니다', 'パスワードのある行のため AI には渡していません'],
  'l:removes': ['删得多', 'Removes a lot', '많이 삭제함', '削除が多い'],
  'l:cut': ['太长，没显示全', 'Too long to show whole', '너무 길어 일부만 표시', '長いため一部のみ表示'],

  add: ['网站', 'Website', '웹사이트', 'ウェブサイト'],
  addTitle: ['添加网站', 'Add a website', '웹사이트 추가', 'ウェブサイトを追加'],
  address: ['网址', 'Address', '주소', 'アドレス'],
  forget: ['移除', 'Remove', '제거', '取り除く'],
  forgetAsk: ['移除 {site}', 'Remove {site}', '{site} 제거', '{site} を取り除く'],
  lostCheck: ['检查结果会一起删掉。', 'What the check found is deleted too.', '점검 결과도 함께 삭제됩니다.', '点検の結果も削除されます。'],
  lostWork: ['等你看的改动会一起删掉。', 'The changes that wait for you are deleted too.', '확인을 기다리는 변경도 함께 삭제됩니다.', '確認待ちの変更も削除されます。'],
  lostUndo: ['撤回用的原文件会一起删掉，写进文件夹的改动不能再撤回。', 'The original files are deleted too, so what was written to the folder can no longer be undone.', '되돌리기용 원본 파일도 함께 삭제되어, 폴더에 반영한 변경은 더 이상 되돌릴 수 없습니다.', '元に戻すための元ファイルも削除され、フォルダーに書き込んだ変更は元に戻せなくなります。'],
};
const say = (t, key, v) => fill(T[key][t.at], v);

const AI = { 'claude-code': 'Claude Code', codex: 'Codex' };
const coders = (d) => d.engines.filter((e) => AI[e.id] && e.state === 'ready').map((e) => e.id);
const URGENT = ['now', 'soon', 'later'];
const wrong = (r) => r.items.filter((x) => URGENT.includes(x.state));
const worst = (r) => URGENT.find((u) => r.items.some((x) => x.state === u)) || 'good';
const wording = (t, item, part) => fill(ITEMS[item.id][part][t.at], item.vars);
const known = (item) => ITEMS[item.id];
const act = (x, what, label, cls = 'btn small quiet', off = false) => html`<button class="${cls}" data-find="${what}" data-site="${x.id}"${off ? ' disabled' : ''}>${label}</button>`;
const busy = (text) => html`<span class="pill work">${icon('again', 14, 2.2, 'turn')}${text}</span>`;

// An address as people write it. What cannot be seen in a text stays a number.
const readable = (at) => {
  try {
    return decodeURI(at).replace(/[\p{C}\p{Z}]/gu, (c) => encodeURIComponent(c));
  } catch {
    return at;
  }
};

/* ---------- What the crawlers may do ---------- */
// The companies by the names that people know.
const WHO = { OpenAI: 'ChatGPT', Anthropic: 'Claude', Microsoft: 'Bing', Google: 'Google', Perplexity: 'Perplexity', Apple: 'Apple' };
const FIRST = ['Google', 'Microsoft', 'OpenAI', 'Anthropic', 'Perplexity', 'Apple'];
function crawlers(t, r) {
  if (!r.crawlers) return '';
  const by = (use) => r.crawlers.filter((c) => c.use === use).sort((a, b) => (FIRST.indexOf(a.company) + 9) % 9 - (FIRST.indexOf(b.company) + 9) % 9);
  const chip = (c, judged) => html`<span class="chip gate ${judged ? (c.allowed ? 'good' : 'now') : ''}" data-tip="${`${c.agent}\n${say(t, c.allowed ? 'open' : 'shut')}`}">${icon(c.allowed ? 'check' : 'block', 15, 2.2)}${WHO[c.company] || c.company}</span>`;
  const training = by('train');
  const rules = [...training.filter((c) => c.allowed).map((c) => `User-agent: ${c.agent}`), 'Disallow: /'].join('\n');
  return html`<div class="gates"><h3>${say(t, 'search')}</h3><div class="chips">${by('search').map((c) => chip(c, true))}</div>
    <h3>${say(t, 'train')}</h3><div class="chips">${training.map((c) => chip(c, false))}</div>
    ${training.some((c) => c.allowed) ? html`<details data-fold="train ${r.site}"><summary>${say(t, 'trainStop')}</summary><p class="muted">${say(t, 'trainNote')}</p>${command(t, `train ${r.site}`, rules)}</details>` : ''}</div>`;
}

/* ---------- What was found ---------- */
function item(t, r, x) {
  const more = (x.count || 0) - (x.pages?.length || 0);
  return html`<li><details data-fold="${r.site} ${x.id}"><summary class="row">${badge(x.away ? 'assets' : 'code', x.state, 20)}<span class="grow"><b>${wording(t, x, 0)}</b>${x.away ? html`<span class="sub">${say(t, 'away')}</span>` : ''}</span>${x.count ? html`<span class="pill">${icon('doc', 14)}${x.count}</span>` : ''}${icon('chev', 18, 2, 'chev')}</summary>
    <div class="part"><p>${wording(t, x, 1)}</p>${x.pages ? html`<div class="chips">${x.pages.map((p) => html`<span class="chip mono path" data-tip="${readable(p)}">${readable(p)}</span>`)}${more > 0 ? html`<span class="chip">${say(t, 'morePages', { n: more })}</span>` : ''}</div>` : ''}${x.code ? command(t, `${r.site} ${x.id}`, x.code) : ''}</div></details></li>`;
}
const list = (t, r) => URGENT.map((u) => {
  const of = r.items.filter((x) => x.state === u && known(x));
  return of.length ? html`<h3 class="urgency">${say(t, u)} <span class="num">${of.length}</span></h3><ul class="rows">${of.map((x) => item(t, r, x))}</ul>` : '';
});

/* ---------- The work of the AI ---------- */
const lines = (f) => html`<span class="num plus">+${f.added}</span> <span class="num minus">−${f.removed}</span>`;
const came = (t, f) => say(t, f.why ? 'partly' : 'ready', { n: f.files });
const cause = (t, f) => say(t, f.why === 'late' && f.files ? 'y:short' : `y:${f.why || 'ai'}`, { ai: AI[f.engine] });
const WORK = {
  running: (t, x, f) => html`<div><h3>${say(t, 'working', { ai: AI[f.engine] })} ${icon('again', 17, 2.2, 'turn')}</h3><ul class="steps">${(f.steps || []).map((s) => html`<li>${icon(s.what === 'write' ? 'pen' : 'eye', 15)}${say(t, s.what === 'read' && !s.file ? 's:list' : `s:${s.what}`, { file: s.file })}</li>`)}</ul></div>${act(x, 'stop', say(t, 'stop'))}`,
  ready: (t, x, f) => html`<div><h3>${came(t, f)} ${lines(f)}</h3>${f.why ? html`<p>${cause(t, f)}</p>` : ''}${f.said ? html`<p>${f.said}</p>` : ''}</div><div class="acts-line">${act(x, 'look', say(t, 'look'), 'btn small')}${act(x, 'drop', say(t, 'drop'))}</div>`,
  nothing: (t, x, f) => html`<div><h3>${say(t, 'nothing')}</h3>${f.said ? html`<p>${f.said}</p>` : ''}</div>${act(x, 'drop', say(t, 'keep'))}`,
  failed: (t, x, f) => html`<div><h3>${say(t, 'failed')}</h3><p>${f.said || cause(t, f)}</p></div><div class="acts-line">${x.search.report?.failed ? '' : act(x, 'fix', say(t, 'retry'), 'btn small')}${act(x, 'drop', say(t, 'keep'))}</div>`,
  applied: (t, x, f) => html`<div><h3>${say(t, 'applied', { n: f.files })} ${lines(f)}</h3><p>${say(t, 'publish')}</p></div><div class="acts-line">${x.search.checking ? busy(say(t, 'checking')) : act(x, 'check', say(t, 'again'), 'btn small')}${act(x, 'undo', say(t, 'undo'))}${act(x, 'drop', say(t, 'keep'))}</div>`,
  undone: (t, x, f) => html`<div><h3>${say(t, 'left')}</h3><div class="chips">${(f.left || []).map((p) => html`<span class="chip mono">${p}</span>`)}</div></div>${act(x, 'drop', say(t, 'keep'))}`,
};
const work = (t, x) => {
  const f = x.search?.fix;
  return f && WORK[f.state] ? html`<section class="card c12 site-work ${f.state}">${WORK[f.state](t, x, f)}</section>` : '';
};

/* ---------- On the pages ---------- */
// What was found is old news once an AI has changed the code.
const written = ({ fix: f, report: r }) => f?.state === 'applied' && !(Date.parse(f.at) <= Date.parse(r?.at));
// One line on the card of a site: the work of the AI before what was found.
export function searchLine(t, x) {
  const r = x.search?.report;
  const f = x.search?.fix;
  const line = (sign, text, cls = '') => html`<span class="pips">${icon(sign, 15, 2, cls)}${text}</span>`;
  if (f?.state === 'running') return line('again', say(t, 'working', { ai: AI[f.engine] }), 'turn');
  if (x.search?.checking) return line('again', say(t, 'checking'), 'turn');
  if (f?.state === 'ready') return line('eye', came(t, f));
  if (f?.state === 'failed') return line('spark', say(t, 'gaveUp'));
  if (f && written(x.search)) return line('check', say(t, 'applied', { n: f.files }));
  if (!r) return '';
  if (r.failed) return line('globe', say(t, ['unreachable', 'unfinished'].includes(r.failed) ? r.failed : 'notRead'));
  const n = wrong(r).length;
  return html`<span class="pips">${icon('globe', 15)}${n ? say(t, 'toDo', { n }) : say(t, 'fine')}</span>`;
}
export function searchPart(k, x) {
  const { t, d, head, when } = k;
  const s = x.search;
  const r = s?.report;
  if (!r && !d.takes_site) return '';
  const may = d.takes_site;
  const checkButton = (label, cls) => (s?.checking ? busy(say(t, 'checking')) : may ? act(x, 'check', label, cls) : '');
  if (!r) return html`<section class="card c12 setting">${badge('globe')}<div><h2>${say(t, 'title')}</h2></div>${checkButton(say(t, 'check'), 'btn')}</section>`;
  if (r.failed) {
    return html`${work(t, x)}<section class="card c12 setting">${badge('globe', 'miss')}<div><h2>${say(t, r.failed, { n: r.status, at: readable(r.address || '') })}</h2><p class="muted">${when(r.at)}</p></div>${s.fix?.state === 'applied' ? '' : checkButton(say(t, 'again'), 'btn small')}</section>`;
  }
  const bad = wrong(r).filter(known);
  const good = r.items.filter((i) => i.state === 'good').length;
  const unread = r.items.filter((i) => i.state === 'unread').length;
  const done = written(s);
  const free = !done && !['running', 'ready'].includes(s.fix?.state);
  const code = bad.some((i) => !i.away);
  return html`${work(t, x)}<section class="card c12">${head('globe', say(t, 'title'), '', html`<span class="muted when">${[say(t, 'read', { n: r.pages }), when(r.at)].join(' · ')}</span>`)}
    <div class="found"><div class="found-dial">${dial((good / Math.max(1, good + bad.length)) * 100, worst(r), html`<b class="num">${bad.length || icon('check', 54, 2)}</b><span>${bad.length ? say(t, 'toDo', { n: bad.length }).replace(/^\d+\s*/, '') : say(t, 'fine')}</span>`)}
      <p class="muted">${[say(t, 'passed', { n: good }), unread && say(t, 'unread', { n: unread })].filter(Boolean).join(' · ')}</p></div>${crawlers(t, r)}</div>
    <div class="acts-line">${may && code && free ? act(x, 'fix', html`${icon('spark', 18)}${say(t, 'fix')}`, 'btn') : ''}${done ? '' : checkButton(say(t, 'again'), 'btn quiet')}${may && code ? act(x, 'brief', say(t, 'brief'), 'btn quiet') : ''}</div>
    ${list(t, r)}</section>`;
}
export const addSite = (t) => ({ attr: html`data-find="add"`, label: say(t, 'add') });
export const forgetSite = (t, d, x) => (x.added && d.takes_site ? html`<button class="round" data-find="forget" data-site="${x.id}" aria-label="${say(t, 'forget')}">${icon('bin', 19)}<span>${say(t, 'forget')}</span></button>` : '');

/* ---------- What the buttons do ---------- */
// send posts a change and shows the new data. words says why something failed. redraw shows a site that changed.
export function createSearch(box, { send, words, redraw }) {
  let t;
  let d;
  let x;
  let view = ''; // a key of FORM, or '' while the dialog is closed or belongs to something else
  let typed = {};
  let sure = false;
  let found; // the changes and the brief of the site

  const cancel = () => html`<button type="button" class="btn quiet" data-act="close">${t('cancel')}</button>`;
  const why = (text) => html`<p class="bad" role="alert" data-why${text ? '' : ' hidden'}>${text}</p>`;
  const inApp = () => document.documentElement.dataset.shell === 'mac';

  const diff = (c) => html`<pre class="mono diff">${c.lines.map((l) => (l.kind === '…' ? html`<span class="gap">…</span>` : html`<span class="${l.kind === '+' ? 'plus' : l.kind === '-' ? 'minus' : ''}">${l.kind === ' ' ? ' ' : l.kind === '-' ? '−' : '+'} ${/^\[KYUU left out secret \d+ here\]$/.test(l.text) ? say(t, 'masked') : l.text ?? ''}</span>`))}</pre>`;
  const FORM = {
    fix(failed = '') {
      const ai = coders(d);
      const on = typed.engine || ai[0];
      const items = wrong(x.search.report).filter((i) => known(i) && !i.away);
      return html`<form class="wide"><h2>${say(t, 'fix')}</h2>
        ${ai.length ? '' : html`<p class="bad">${say(t, 'noCoder')}</p>`}
        <section><label><span>${say(t, 'folder')}</span><span class="with"><input name="folder" value="${typed.folder ?? x.search.folder ?? ''}" placeholder="~/my-site" required autocomplete="off" autocapitalize="off" spellcheck="false" autofocus>${inApp() ? html`<button type="button" class="btn small quiet" data-act="choose">${icon('folder', 17)}${say(t, 'choose')}</button>` : ''}</span></label>
          ${ai.length > 1 ? html`<fieldset><legend>${say(t, 'who')}</legend><div class="cf-picks">${ai.map((id) => html`<label class="cf-pick"><input type="radio" name="engine" value="${id}"${id === on ? ' checked' : ''}><b>${AI[id]}</b></label>`)}</div></fieldset>` : ''}
          <details data-fold="what"><summary>${say(t, 'what')} <span class="num">${items.length}</span></summary><div class="cf-picks">${items.map((i) => html`<label class="cf-pick"><input type="checkbox" name="item" value="${i.id}"${!typed.items || typed.items.includes(i.id) ? ' checked' : ''}><span>${wording(t, i, 0)}</span></label>`)}</div></details>
          <p class="muted">${say(t, 'cost', { ai: AI[on] || 'AI' })} ${say(t, 'copyFirst')}</p></section>
        ${why(failed)}<div><button class="btn"${ai.length ? '' : ' disabled'}>${say(t, sure ? 'sure' : 'start')}</button>${cancel()}</div></form>`;
    },
    look(failed = '') {
      return html`<form class="wide changes"><h2>${say(t, 'look')}</h2>${x.search.fix?.why ? html`<p class="bad">${came(t, x.search.fix)}</p><p class="muted">${cause(t, x.search.fix)}</p>` : ''}<ul class="rows">${found.changes.map((c, i) => html`<li><div class="row"><input type="checkbox" name="file" value="${c.file}" aria-label="${c.file}"${(typed.files ? typed.files.includes(c.file) : !c.look?.some((l) => l !== 'secret')) ? ' checked' : ''}><details data-fold="diff ${c.file}"${i < 2 ? ' open' : ''}><summary><b class="mono">${c.file}</b> ${lines(c)}${c.new ? html` <span class="pill">${say(t, 'fresh')}</span>` : ''}${(c.look || []).map((l) => html` <span class="pill soon">${say(t, `l:${l}`)}</span>`)}</summary>${diff(c)}</details></div></li>`)}</ul>
        ${why(failed)}<div><button class="btn">${say(t, 'apply')}</button><button type="button" class="btn quiet" data-act="drop">${say(t, 'drop')}</button>${cancel()}</div></form>`;
    },
    brief: () => html`<form class="wide"><h2>${say(t, 'brief')}</h2><p class="muted">${say(t, 'briefSub')}</p><section class="brief">${command(t, 'brief', found.brief)}</section><div><button type="button" class="btn" data-act="close">${say(t, 'keep')}</button></div></form>`,
    add: (failed = '') => html`<form><h2>${say(t, 'addTitle')}</h2><section><label><span>${say(t, 'address')}</span><input name="site" value="${typed.site || ''}" placeholder="example.com" required autocomplete="off" autocapitalize="off" spellcheck="false" autofocus></label></section>${why(failed)}<div><button class="btn">${say(t, 'check')}</button>${cancel()}</div></form>`,
    forget(failed = '') {
      const s = x.search || {};
      const lost = [s.fix?.state === 'ready' && 'lostWork', s.undo && 'lostUndo'].filter(Boolean);
      return html`<form><h2>${say(t, 'forgetAsk', { site: x.name || x.id })}</h2>${(lost.length ? lost : ['lostCheck']).map((l) => html`<p>${say(t, l)}</p>`)}${why(failed)}<div><button class="btn">${say(t, 'forget')}</button>${cancel()}</div></form>`;
    },
  };
  function show(next, failed) {
    view = next;
    put(box, FORM[view](failed));
    if (!box.open) showDialog(box, () => { view = ''; typed = {}; sure = false; found = undefined; });
    box.querySelector('[autofocus]')?.focus();
  }
  const read = () => {
    const f = new FormData(box.querySelector('form'));
    typed = { folder: f.get('folder') ?? undefined, engine: f.get('engine') ?? coders(d)[0], site: f.get('site') ?? undefined, items: view === 'fix' ? f.getAll('item') : undefined, files: view === 'look' ? f.getAll('file') : undefined };
  };

  async function submit() {
    const was = view;
    const same = sameDialog(box);
    read();
    const button = box.querySelector('.btn:not(.quiet)');
    button.disabled = true;
    if (was === 'fix') button.textContent = say(t, 'starting');
    let added;
    try {
      if (was === 'fix') await send({ do: 'fix', site: x.id, folder: typed.folder, engine: typed.engine, items: typed.items, lang: t.lang.id, sure });
      else if (was === 'look') await send({ do: 'apply', site: x.id, files: typed.files, seal: found.seal });
      else if (was === 'forget') await send({ do: 'forget', site: x.id });
      else if (was === 'add') {
        const before = new Set(d.sites.map((y) => y.id));
        const { sites } = await send({ do: 'check', site: typed.site });
        added = (sites.find((y) => !before.has(y.id)) || sites.find((y) => typed.site.toLowerCase().includes(y.id)))?.id;
      }
    } catch (e) {
      console.warn(e);
      if (!same()) return;
      sure = was === 'fix' && ['other_site', 'part_only'].includes(e.code);
      if (e.code === 'work_changed') {
        found = await api(`sites/${encodeURIComponent(x.id)}`);
        typed = {};
        if (!same()) return;
      }
      show(was, e.code === 'other_site' ? say(t, 'other', { site: x.id }) : words(e.code));
      return;
    }
    if (same()) box.close();
    if (added) location.hash = `assets/.sites/${encodeURIComponent(added)}`;
    if (was === 'forget') location.hash = 'assets/.sites';
  }
  const tell = (text) => {
    const line = box.querySelector('[data-why]');
    line.textContent = text;
    line.hidden = !text;
  };
  box.addEventListener('submit', (e) => {
    if (!view) return;
    e.preventDefault();
    if (view === 'look' && !box.querySelector('[name="file"]:checked')) tell(say(t, 'pickFiles'));
    else if (view === 'fix' && !box.querySelector('[name="item"]:checked')) {
      box.querySelector('[data-fold="what"]').open = true;
      tell(say(t, 'pickItems'));
    } else submit();
  });
  box.addEventListener('change', (e) => {
    if (view && e.target.type === 'checkbox' && !sure) tell('');
    if (view !== 'fix') return;
    if (e.target.name === 'engine') { read(); show('fix'); }
    if (e.target.name === 'folder') sure = false;
  });
  box.addEventListener('click', async (e) => {
    const b = view && e.target.closest('button');
    if (!b) return;
    if (b.dataset.act === 'close') box.close();
    else if (b.dataset.act === 'choose') toShell('folder');
    else if (b.dataset.act === 'drop') {
      const same = sameDialog(box);
      try {
        await send({ do: 'drop', site: x.id });
        if (same()) box.close();
      } catch (err) {
        console.warn(err);
        if (!same()) return;
        read();
        show('look', words(err.code));
      }
    } else if ('copy' in b.dataset) {
      await navigator.clipboard.writeText(b.parentElement.querySelector('pre').textContent).then(() => put(b, icon('check', 19)), () => {});
    }
  });
  // The Mac app answers with the folder that the person chose.
  document.addEventListener('kyuufolder', (e) => {
    const field = view === 'fix' && box.querySelector('[name="folder"]');
    if (field) { field.value = e.detail; sure = false; }
  });

  // While an AI works on the site of this page, its steps come one after the other.
  let asking = false;
  setInterval(async () => {
    const id = location.hash.startsWith('#assets/.sites/') && decodeURIComponent(location.hash.split('/')[2] || '');
    const site = id && d?.sites.find((y) => y.id === id);
    if (!site?.search?.fix || site.search.fix.state !== 'running' || asking || document.hidden) return;
    asking = true;
    try {
      const { changes: _, brief: __, ...now } = await api(`sites/${encodeURIComponent(id)}`);
      if (JSON.stringify(now.fix) !== JSON.stringify(site.search.fix)) redraw(id, now);
    } catch (e) {
      console.warn(e);
    }
    asking = false;
  }, 1500);

  return {
    bind(nextT, nextD) { t = nextT; d = nextD; },
    // Opens a dialog, or returns what to send at once.
    async click({ find, site }) {
      x = d.sites.find((y) => y.id === site);
      typed = {};
      sure = false;
      if (['add', 'fix', 'forget'].includes(find)) return show(find);
      if (find === 'look' || find === 'brief') {
        found = await api(`sites/${encodeURIComponent(site)}`);
        return show(find);
      }
      await send({ do: find, site });
      return undefined;
    },
  };
}
