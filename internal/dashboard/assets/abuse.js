// Reports to the networks that attackers come from: what waits for a person, what a letter says, and what came of it.
import { html, put } from './html.js';
import { icon } from './icons.js';
import { api, command, groups, whyMissed } from './page.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  title: ['举报攻击来源', 'Report attackers', '공격 출처 신고', '攻撃元の通報'],
  about: ['给攻击来源的机房写信，附上日志', 'A letter with your logs to the network of each attacker', '공격 출처의 네트워크마다 로그를 첨부한 신고 메일', '攻撃元の事業者ごとに、ログを添えた通報メール'],
  prepare: ['整理材料', 'Prepare letters', '메일 준비', 'メールを準備'],
  preparing: ['正在整理', 'Preparing', '준비 중', '準備中'],
  sending: ['正在寄', 'Sending', '보내는 중', '送信中'],
  send: ['寄出 {n} 封', 'Send {n}', '{n}통 보내기', '{n} 通を送信'],
  pick: ['选上', 'Select', '선택', '選択'],
  found: ['没有要举报的', 'Nobody to report', '신고할 대상 없음', '通報対象なし'],
  past: ['举报过的', 'Reported', '신고 내역', '通報履歴'],

  // One report
  one: ['{ip}', '{ip}', '{ip}', '{ip}'],
  many: ['{ip} 等 {n} 个地址', '{ip} and {more} more', '{ip} 외 {more}개 주소', '{ip} ほか {more} 件'],
  lines: ['{n} 条日志', '{n} log lines', '로그 {n}줄', 'ログ {n} 行'],
  letter: ['信的内容', 'Letter', '메일 내용', 'メールの内容'],
  file: ['要改内容，改这个文件', 'To change it, edit this file', '내용을 바꾸려면 이 파일을 수정', '内容を変えるにはこのファイルを編集'],
  answer: ['对方服务器的回答', 'Answer of the mail server', '상대 메일 서버의 응답', '相手のメールサーバーの応答'],
  form: ['打开举报网页', 'Open the form', '신고 양식 열기', '通報フォームを開く'],
  done: ['我已经举报过', 'I reported it myself', '직접 신고했음', '自分で通報済み'],
  drop: ['不举报', 'Do not report', '신고하지 않음', '通報しない'],

  // Status of a report
  's:ready': ['等你确认', 'Waits for you', '확인 대기', '確認待ち'],
  's:form': ['要在网页上填', 'Takes a form', '웹 양식으로 접수', 'フォームで受付'],
  's:failed': ['没寄出去', 'Not sent', '보내지 못함', '送信できず'],
  's:refused': ['对方拒收', 'Refused', '수신 거부됨', '受信拒否'],
  's:sending': ['正在寄', 'Sending', '보내는 중', '送信中'],
  's:unsure': ['不确定寄到没有', 'Arrival unknown', '도착 여부 불명', '到着不明'],
  's:sent': ['已寄出', 'Sent', '보냄', '送信済み'],
  's:by_hand': ['已举报', 'Reported', '신고함', '通報済み'],

  // What an attacker did
  'a:ssh_login': ['猜 SSH 密码', 'guessed SSH passwords', 'SSH 비밀번호 추측', 'SSH パスワードの推測'],
  'a:site_login': ['猜网站密码', 'guessed site passwords', '사이트 비밀번호 추측', 'サイトのパスワードの推測'],
  'a:secrets': ['找密码文件', 'looked for password files', '비밀번호 파일 탐색', 'パスワードファイルの探索'],
  'a:exploit': ['利用漏洞', 'used known weaknesses', '취약점 공격', '脆弱性への攻撃'],
  'a:scan': ['扫描漏洞', 'scanned for weaknesses', '취약점 스캔', '脆弱性スキャン'],
  'a:tool': ['用工具试探', 'ran an attack tool', '공격 도구 사용', '攻撃ツールの使用'],

  // Who is in no letter
  left: ['没写进信里的 {n} 个地址', '{n} addresses in no letter', '메일에서 뺀 주소 {n}개', 'メールに含めない {n} 件'],
  'l:signed_in': ['从那里登录成功过，先看看是谁', 'Somebody logged in from there. Look who that was', '그곳에서 로그인에 성공함. 누구인지 먼저 확인', 'そこからログイン成功あり。まず誰かを確認'],
  'l:nobody': ['查不到举报邮箱', 'No mailbox for reports', '신고 메일 주소 없음', '通報先が見つからない'],
  'l:no_answer': ['登记处没有回答，稍后再整理', 'The registry did not answer. Prepare again later', '등록 기관이 응답하지 않음. 나중에 다시 준비', '登録機関の応答なし。後でもう一度準備'],
  'l:too_many': ['超过一次的数量', 'Over the limit for one time', '한 번에 처리할 수를 넘음', '一度の上限を超過'],
  'l:reported': ['最近举报过', 'Reported recently', '최근 신고함', '最近通報済み'],
  'l:own': ['自己的地址', 'Your own', '내 주소', '自分のアドレス'],
  'l:proxy': ['网站前面的代理', 'A proxy in front of the site', '사이트 앞의 프록시', 'サイト前段のプロキシ'],

  // What is missing
  needLogs: ['先写上日志在哪', 'Where the logs are', '로그 위치', 'ログの場所'],
  needMail: ['填好这些才能寄', 'Needed to send', '보내려면 필요한 설정', '送信に必要な設定'],
  password: ['存邮箱密码', 'Store the password of the mailbox', '메일 비밀번호 저장', 'メールのパスワードを保存'],
  check: ['检查能不能寄', 'Check whether letters can leave', '보낼 수 있는지 확인', '送信できるか確認'],
  'f:prepare': ['没整理成，运行它看原因', 'Not prepared. Run it for the reason', '준비하지 못함. 실행해 원인 확인', '準備できず。実行して原因を確認'],
  'f:send': ['没寄完，运行它看原因', 'Not all sent. Run it for the reason', '다 보내지 못함. 실행해 원인 확인', '送信が完了せず。実行して原因を確認'],

  // Before they leave
  ask: ['寄出 {n} 封？寄出后收不回来', 'Send {n}? They cannot be called back', '{n}통을 보낼까요? 보낸 뒤에는 취소할 수 없습니다', '{n} 通を送信しますか？送信後は取り消せません'],
  by: ['落款 {who}', 'Signed {who}', '보내는 사람 {who}', '差出人 {who}'],
};
const say = (t, key, v) => T[key][t.at].replace(/\{(\w+)\}/g, (_, k) => v?.[k] ?? '');
// Copy for a name that the server sends, or nothing.
const about = (t, kind, name) => (T[`${kind}:${name}`] ? say(t, `${kind}:${name}`) : '');
const number = (t, n) => new Intl.NumberFormat(t.lang.tag).format(n);

const EXAMPLE = {
  'abuse.name': 'name: Ada Example',
  'abuse.from': 'from: ada@example.org',
  'abuse.smtp': 'smtp: smtp.example.org:587',
  'abuse.password_vault_ref': 'password_vault_ref: mail_password',
  'abuse.helo': 'helo: mail.example.org',
};
const LOGS = 'auto_defense:\n  access_log_paths: [/var/log/nginx/access.log]\n  ssh_log_paths: [/var/log/auth.log]';
const TONE = { sending: ' work', sent: ' good', by_hand: ' good', unsure: '' };

const letters = {}; // by the number of the report
const picks = new Map(); // what the person selected, or not, by the number of the report
let open = 0;

const waits = (r) => r.status === 'ready' || r.status === 'refused';
const state = (r) => (r.status !== 'ready' ? r.status : r.form ? 'form' : r.answer ? 'failed' : 'ready');
const canSend = (d) => d.interactive && !d.abuse.missing.length;
// A letter that was refused goes out again only when somebody selects it.
const picked = (r) => picks.get(r.id) ?? r.status === 'ready';
const chosen = (d) => d.abuse.reports.filter((r) => waits(r) && !r.form && picked(r));
// The reports that wait for a person, for the menu.
export const waitingReports = (d) => (d.interactive && d.abuse?.waiting) || 0;

function row(t, d, r, when) {
  const isOpen = open === r.id;
  const who = say(t, r.addresses > 1 ? 'many' : 'one', { ip: r.address, n: number(t, r.addresses), more: number(t, r.addresses - 1) });
  const facts = [who, ...r.attacks.map((a) => about(t, 'a', a)), say(t, 'lines', { n: number(t, r.lines) }), when(r.sent || r.last)].filter(Boolean).join(' · ');
  const tick = waits(r) && !r.form && canSend(d)
    ? html`<button class="tick" data-abuse="pick" data-report="${r.id}" aria-pressed="${picked(r)}" aria-label="${say(t, 'pick')}">${icon('check', 17, 2.4)}</button>` : '';
  return html`<li><div class="letter">${tick}<button class="row" data-abuse="open" data-report="${r.id}" aria-expanded="${isOpen}">
    <span class="grow"><b>${r.network || r.to[0]}</b><span class="sub">${facts}</span></span>
    <span class="pill${TONE[state(r)] ?? ' soon'}">${about(t, 's', state(r)) || r.status}</span>${icon('chev', 18, 1.8, 'chev')}</button></div>
    ${isOpen ? opened(t, d, r) : ''}</li>`;
}
function opened(t, d, r) {
  const { text, file } = letters[r.id] || {};
  const act = (what, cls) => html`<button class="btn small ${cls}" data-abuse="${what}" data-report="${r.id}">${say(t, what)}</button>`;
  return html`<div class="more">${r.answer ? html`<div class="note"><h3>${say(t, 'answer')}</h3><p class="mono">${r.answer}</p></div>` : ''}
    ${text ? command(t, `letter ${r.id}`, text, say(t, 'letter')) : ''}
    ${file && waits(r) ? html`<div class="facts"><span>${say(t, 'file')} <b class="mono">${file}</b></span></div>` : ''}
    <div class="acts-line">${r.form ? html`<a class="btn small" href="${r.form}" target="_blank" rel="noreferrer">${say(t, 'form')}</a>` : ''}
    ${waits(r) && d.interactive ? html`${act('done', r.form ? '' : 'quiet')}${act('drop', 'quiet')}` : ''}</div></div>`;
}
function leftOut(t, a) {
  if (!a.left_out.length) return '';
  const byWhy = groups(a.left_out, (l) => l.why);
  const names = (list) => `${list.slice(0, 5).map((l) => l.address).join(', ')}${list.length > 5 ? ` … ${number(t, list.length)}` : ''}`;
  return html`<details class="hint" data-fold="left-out"><summary>${say(t, 'left', { n: number(t, a.left_out.length) })}</summary><ul class="rows">${byWhy.map(([why, list]) => html`<li class="row"><i class="dot ${why === 'signed_in' ? 'now' : 'miss'}"></i><span class="grow"><b>${about(t, 'l', why) || why}</b><span class="sub">${names(list)}</span></span></li>`)}</ul></details>`;
}
// What a person has to write in kyuu.yaml before a letter can leave.
function settings(t, a) {
  const yaml = ['abuse:', ...a.missing.map((m) => `  ${EXAMPLE[m] || `${m.replace('abuse.', '')}:`}`)].join('\n');
  return html`<div class="needs hint">${command(t, 'abuse settings', yaml, `${say(t, 'needMail')} · kyuu.yaml`)}
    ${a.missing.includes('abuse.password_vault_ref') ? command(t, 'abuse password', a.commands.password, say(t, 'password')) : ''}
    ${command(t, 'abuse check', a.commands.check, say(t, 'check'))}</div>`;
}

// The card on the page.
export function reports(t, d, head, when) {
  const a = d.abuse;
  if (!a || (!d.interactive && !a.reports.length)) return '';
  const waiting = a.reports.filter(waits);
  const over = a.reports.filter((r) => !waits(r));
  const busy = a.working !== '';
  const mails = waiting.some((r) => !r.form);
  const n = chosen(d).length;
  const look = d.interactive && a.logs ? html`<button class="btn small quiet go-end" data-abuse="prepare" aria-disabled="${busy}">${icon('again', 18, 2, a.working === 'prepare' ? 'turn' : '')}${say(t, a.working === 'prepare' ? 'preparing' : 'prepare')}</button>` : '';
  const none = !waiting.length && html`<p class="muted">${say(t, a.looked && !busy ? 'found' : 'about')}</p>`;
  return html`<section class="card c12">${head('mail', say(t, 'title'), '', look)}
    ${a.logs || !d.interactive ? none : command(t, 'abuse logs', LOGS, `${say(t, 'needLogs')} · kyuu.yaml`)}
    ${waiting.length ? html`<ul class="rows">${waiting.map((r) => row(t, d, r, when))}</ul>` : ''}
    ${mails && canSend(d) ? html`<button class="btn small hint" data-abuse="send" aria-disabled="${busy || !n}">${icon('mail', 18)}${a.working === 'send' ? say(t, 'sending') : say(t, 'send', { n: number(t, n) })}</button>` : ''}
    ${a.failed ? html`<div class="hint">${command(t, 'abuse failed', a.failed === 'send' ? a.commands.check : a.commands.prepare, say(t, `f:${a.failed}`))}</div>` : ''}
    ${mails && d.interactive && a.missing.length ? settings(t, a) : ''}
    ${a.unread.length ? html`<ul class="rows hint">${a.unread.map((m) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b class="mono">${m.id}</b><span class="sub">${m.why === 'other' ? t('inTerminal') : whyMissed(t, d, { why: m.why })}</span></span></li>`)}</ul>` : ''}
    ${leftOut(t, a)}
    ${over.length ? html`<details class="hint" data-fold="reported"><summary>${say(t, 'past')} ${number(t, a.reported)}</summary><ul class="rows">${over.map((r) => row(t, d, r, when))}</ul></details>` : ''}</section>`;
}

// Asks before letters leave. True only after the person has pressed the button that sends them.
function confirmed(t, d, box, list) {
  put(box, html`<form method="dialog"><h2>${say(t, 'ask', { n: number(t, list.length) })}</h2>
    <p>${say(t, 'by', { who: `${d.abuse.name} <${d.abuse.from}>` })}</p><ul class="rows">${list.map((r) => html`<li class="row"><span class="grow"><b>${r.network || r.to[0]}</b><span class="sub">${r.to.join(', ')}</span></span></li>`)}</ul>
    <div><button class="btn" value="yes">${say(t, 'send', { n: number(t, list.length) })}</button><button class="btn quiet" value="" autofocus>${t('cancel')}</button></div></form>`);
  box.returnValue = '';
  box.showModal();
  return new Promise((done) => { box.onclose = () => done(box.returnValue === 'yes'); });
}

// Does what a button of the card says. Returns the new data of the page, or nothing.
export async function report(t, d, box, { abuse: what, report: id }) {
  id = Number(id);
  if (what === 'pick') {
    picks.set(id, !picked(d.abuse.reports.find((r) => r.id === id)));
  } else if (what === 'open') {
    if (open !== id) letters[id] = await api(`abuse/${id}`);
    open = open === id ? 0 : id;
  } else if (what === 'prepare') {
    return api('abuse/prepare', {});
  } else if (what === 'send') {
    const list = chosen(d);
    if (!list.length || !await confirmed(t, d, box, list)) return null;
    for (const r of list) picks.delete(r.id);
    return api('abuse/send', { ids: list.map((r) => r.id) });
  } else {
    return api(`abuse/${id}/${what}`, {});
  }
  return null;
}
