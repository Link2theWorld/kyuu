// Reports to the networks that attackers come from: choose what to report, watch progress, read and send letters,
// and set up mail without editing kyuu.yaml by hand.
import { sameDialog, showDialog } from './dialog.js';
import { html, put } from './html.js';
import { nameOf } from './i18n.js';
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
  reportBtn: ['举报', 'Report', '신고', '通報'],
  close: ['关闭', 'Close', '닫기', '閉じる'],
  back: ['上一步', 'Back', '이전', '戻る'],

  // Choose what to report
  chooseTitle: ['举报哪一段的攻击', 'Choose what to report', '신고할 대상 선택', '通報する対象を選ぶ'],
  today: ['今天', 'Today', '오늘', '今日'],
  yesterday: ['昨天', 'Yesterday', '어제', '昨日'],
  week: ['近 7 天', 'Last 7 days', '최근 7일', '過去 7 日'],
  period: ['自选时段', 'Period', '기간 지정', '期間を指定'],
  event: ['单条事件', 'One event', '단일 사건', '1 件の出来事'],
  fromTime: ['开始时间', 'From', '시작 시각', '開始日時'],
  toTime: ['结束时间', 'To', '종료 시각', '終了日時'],
  pickEvent: ['事件', 'Event', '사건', '出来事'],
  noEvents: ['暂无记录到的事件', 'No recorded events yet', '기록된 사건 없음', '記録された出来事はありません'],
  logSpan: ['日志只保留了 {from} 到 {to}', 'Logs cover {from} – {to}', '로그는 {from} ~ {to}만 남아 있습니다', 'ログは {from} ～ {to} のみ残っています'],
  logAfter: ['日志从 {from} 才开始，这段时间没有日志', 'Logs start at {from}; none in this period', '로그가 {from}부터 시작해 이 기간에는 로그가 없습니다', 'ログは {from} から始まり、この期間のログはありません'],

  // Steps of prepare
  'p:read': ['读取记录', 'Reading records', '기록 읽는 중', '記録を読み取り中'],
  'p:pick': ['筛选地址', 'Picking addresses', '주소 고르는 중', 'アドレスを選定中'],
  'p:lookup': ['查找所属机房', 'Finding the network', '네트워크 찾는 중', '事業者を検索中'],
  'p:write': ['撰写举报信', 'Writing letters', '메일 작성 중', 'メールを作成中'],

  // Review letters
  reviewTitle: ['准备好的举报信', 'Letters ready to send', '보낼 준비가 된 신고 메일', '送信できる通報メール'],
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

  // Mail setup
  setupMail: ['设置发信邮箱', 'Set up mail', '메일 설정', 'メールを設定'],
  mailTitle: ['发信设置', 'Mail setup', '메일 설정', 'メール設定'],
  yourName: ['落款姓名', 'Name', '이름', '名前'],
  yourEmail: ['发信邮箱', 'E-mail address', '이메일 주소', 'メールアドレス'],
  how: ['发信方式', 'How to send', '보내는 방법', '送信方法'],
  byMailbox: ['用我的邮箱', 'My mailbox', '내 메일함', '自分のメール'],
  byPort25: ['用这台电脑的 25 端口', 'Port 25 of this computer', '이 컴퓨터의 25번 포트', 'このコンピューターの 25 番ポート'],
  port25Note: ['使用运行 KYUU 的这台电脑的 25 端口。', 'Uses port 25 on the computer that runs KYUU.', 'KYUU를 실행하는 이 컴퓨터의 25번 포트를 사용합니다.', 'KYUU を実行しているこのコンピューターの 25 番ポートを使います。'],
  smtpHost: ['发信服务器', 'Mail server', '메일 서버', 'メールサーバー'],
  smtpAuto: ['留空自动查找', 'Empty to look up automatically', '비워 두면 자동 조회', '空欄で自動検索'],
  mailPass: ['应用密码或授权码', 'App password', '앱 비밀번호', 'アプリパスワード'],
  confirmSmtp: ['域名记录里写的发信服务器是 {host}，确认是你的邮箱服务商，再继续', 'The DNS names {host} as the mail server. Go on if that is your provider', 'DNS에 적힌 메일 서버는 {host}입니다. 사용하는 메일 업체가 맞으면 계속하세요', 'DNS に書かれたメールサーバーは {host} です。利用中の事業者で間違いなければ続けてください'],
  keepPass: ['已保存，留空不改', 'Saved; leave empty to keep', '저장됨 (비워 두면 유지)', '保存済み（空欄で維持）'],
  passVault: ['只加密存在本地保险库里。', 'Stored encrypted in the local vault only.', '로컬 금고에만 암호화되어 저장됩니다.', 'ローカルの金庫にのみ暗号化して保存します。'],
  appPassLink: ['去获取应用密码', 'Get an app password', '앱 비밀번호 발급', 'アプリパスワードを取得'],
  outlookNo: ['Outlook 和 Hotmail 不再支持用密码通过 SMTP 发信，无法使用。', 'Outlook and Hotmail no longer take a password over SMTP and cannot be used.', 'Outlook과 Hotmail은 더 이상 SMTP 비밀번호 로그인을 지원하지 않아 사용할 수 없습니다.', 'Outlook と Hotmail は SMTP のパスワード認証に対応しておらず使えません。'],
  moreMail: ['登录用户名', 'Sign-in name', '로그인 이름', 'ログイン名'],
  mailUser: ['用户名（与邮箱相同就留空）', 'Username (empty if same as e-mail)', '사용자 이름 (이메일과 같으면 비워 둠)', 'ユーザー名（メールと同じなら空欄）'],
  helo: ['这台电脑的域名', 'Hostname of this computer', '이 컴퓨터의 도메인 이름', 'このコンピューターのホスト名'],
  selector: ['DKIM 选择器', 'DKIM selector', 'DKIM 선택자', 'DKIM セレクター'],
  newPass: ['给 KYUU 设一个口令（至少 10 个字符）', 'Choose a passphrase for KYUU (at least 10 characters)', 'KYUU 암호 정하기 (10자 이상)', 'KYUU のパスフレーズを決める（10 文字以上）'],
  samePass: ['再输一遍', 'The same passphrase again', '암호 다시 입력', 'もう一度入力'],
  oldPass: ['KYUU 的口令', 'Passphrase of KYUU', 'KYUU 암호', 'KYUU のパスフレーズ'],
  differ: ['两次输入的口令不一样', 'The two passphrases differ', '두 암호가 서로 다릅니다', '2 つのパスフレーズが一致しません'],
  test: ['测试', 'Test', '테스트', 'テスト'],
  testing: ['正在测试', 'Testing', '테스트 중', 'テスト中'],
  save: ['保存', 'Save', '저장', '保存'],
  testOK: ['测试通过，没有寄出任何信。', 'Check passed. Nothing was sent.', '확인 완료. 메일은 보내지 않았습니다.', '確認できました。メールは送信していません。'],
  sendLetter: ['寄一封给自己', 'Send one to yourself', '내게 한 통 보내기', '自分に 1 通送る'],
  letterSent: ['寄出了，去 {address} 看看', 'Sent. Look in {address}', '{address}로 보냈습니다. 받은편지함을 확인하세요', '{address}に送りました。受信トレイを確認してください'],
  port25Blocked: ['这台电脑的 25 端口连不出去，无法直接寄信。', 'Port 25 on this computer is blocked.', '이 컴퓨터의 25번 포트가 막혀 있습니다.', 'このコンピューターの 25 番ポートは遮断されています。'],
  useMailbox: ['改用我的邮箱', 'Use my mailbox instead', '내 메일함으로 전환', '自分のメールを使う'],
  dnsRecord: ['需要添加的 DNS TXT 记录 · {part}', 'DNS TXT record to add · {part}', '추가할 DNS TXT 레코드 · {part}', '追加する DNS TXT レコード · {part}'],
  'c:sign_in': ['登录邮箱', 'Sign-in', '로그인', 'サインイン'],
  'c:name': ['域名解析', 'Hostname', '호스트 이름', 'ホスト名'],
  'c:reverse': ['反向解析 (PTR)', 'Reverse DNS', '역방향 DNS', '逆引き DNS'],
  'c:answers': ['收信测试', 'Mail host', '메일 호스트', 'メールホスト'],
  'c:port_25': ['25 端口', 'Port 25', '25번 포트', '25 番ポート'],
  'c:spf': ['SPF 记录', 'SPF', 'SPF', 'SPF'],
  'c:dkim': ['DKIM 记录', 'DKIM', 'DKIM', 'DKIM'],
  'c:dmarc': ['DMARC 记录', 'DMARC', 'DMARC', 'DMARC'],

  'n:name': ['这个域名没有指向公网地址', 'The name leads to no public address', '이 도메인이 공인 주소를 가리키지 않음', 'このドメインは公開アドレスを指していません'],
  'n:reverse': ['服务器地址没有反查到这个域名，去服务商后台设置', 'The address does not lead back to the name. Your hosting provider sets it', '서버 주소가 이 도메인으로 역조회되지 않음. 호스팅 업체에서 설정', 'サーバーのアドレスからこのドメインを逆引きできません。事業者の管理画面で設定します'],
  'n:answers': ['这个邮箱域名收不了信，对方没法回复', 'The domain of the mailbox takes no mail, so nobody can answer', '이 메일 도메인은 메일을 받지 못해 회신을 받을 수 없음', 'このメールドメインは受信できないため、返信を受け取れません'],
  'n:port_25': ['25 端口连不出去', 'Port 25 leads nowhere', '25번 포트로 나갈 수 없음', '25 番ポートから外へつながりません'],
  'n:spf': ['还没有允许这台服务器发信', 'Does not allow this server to send yet', '이 서버의 발송이 아직 허용되지 않음', 'このサーバーからの送信がまだ許可されていません'],
  'n:dkim': ['还没加这条记录', 'Not there yet', '아직 레코드 없음', 'まだこのレコードがありません'],
  'n:dmarc': ['还没加这条记录', 'Not there yet', '아직 레코드 없음', 'まだこのレコードがありません'],

  // What is missing
  needLogs: ['先写上日志在哪', 'Where the logs are', '로그 위치', 'ログの場所'],
  'f:prepare': ['没整理成，运行它看原因', 'Not prepared. Run it for the reason', '준비하지 못함. 실행해 원인 확인', '準備できず。実行して原因を確認'],
  'f:send': ['没寄完，运行它看原因', 'Not all sent. Run it for the reason', '다 보내지 못함. 실행해 원인 확인', '送信が完了せず。実行して原因を確認'],

  // Before they leave (card confirmation)
  ask: ['寄出 {n} 封？寄出后收不回来', 'Send {n}? They cannot be called back', '{n}통을 보낼까요? 보낸 뒤에는 취소할 수 없습니다', '{n} 通を送信しますか？送信後は取り消せません'],
  by: ['落款 {who}', 'Signed {who}', '보내는 사람 {who}', '差出人 {who}'],
};
const say = (t, key, v) => T[key][t.at].replace(/\{(\w+)\}/g, (_, k) => v?.[k] ?? '');
const about = (t, kind, name) => (T[`${kind}:${name}`] ? say(t, `${kind}:${name}`) : '');
const number = (t, n) => new Intl.NumberFormat(t.lang.tag).format(n);

const LOGS = 'auto_defense:\n  access_log_paths: [/var/log/nginx/access.log]\n  ssh_log_paths: [/var/log/auth.log]';
const TONE = { sending: ' work', sent: ' good', by_hand: ' good', unsure: '' };
const STEPS = ['read', 'pick', 'lookup', 'write'];

// Mail provider settings come from the server (d.abuse.providers), so no external URL lives in the script.
function providerFor(d, email) {
  const domain = (email || '').trim().toLowerCase().split('@')[1] || '';
  if (!domain) return {};
  if (domain === 'msn.com' || domain.startsWith('outlook.') || domain.startsWith('hotmail.') || domain.startsWith('live.')) {
    return { unsupported: true };
  }
  return d?.abuse?.providers?.[domain] || {};
}

const letters = {}; // by report ID
const picks = new Map(); // card selections by report ID
let open = 0;

const waits = (r) => r.status === 'ready' || r.status === 'refused';
const state = (r) => (r.status !== 'ready' ? r.status : r.form ? 'form' : r.answer ? 'failed' : 'ready');
const canSend = (d) => d.interactive && !d.abuse.missing.length;
const picked = (r) => picks.get(r.id) ?? r.status === 'ready';
const chosen = (d) => d.abuse.reports.filter((r) => waits(r) && !r.form && picked(r));
const hasSource = (a) => a.logs || a.has_records;
export const waitingReports = (d) => (d.interactive && d.abuse?.waiting) || 0;
export const reportLabel = (t) => say(t, 'reportBtn');
export const reportsName = (t) => say(t, 'title');

const fmtTime = (t, iso) => {
  if (!iso) return '';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return new Intl.DateTimeFormat(t.lang.tag, { dateStyle: 'short', timeStyle: 'short' }).format(dt);
};
const localInput = (dt) => {
  const pad = (n) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
};

function logSpanNotice(t, a) {
  if (!a.log_from) return '';
  const from = fmtTime(t, a.log_from);
  if (a.period_to && new Date(a.log_from) > new Date(a.period_to)) {
    return html`<p class="muted hint">${say(t, 'logAfter', { from })}</p>`;
  }
  return html`<p class="muted hint">${say(t, 'logSpan', { from, to: fmtTime(t, a.period_to || new Date().toISOString()) })}</p>`;
}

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

// The card on the Protection page.
export function reports(t, d, head, when) {
  const a = d.abuse;
  if (!a || (!d.interactive && !a.reports.length)) return '';
  const waiting = a.reports.filter(waits);
  const over = a.reports.filter((r) => !waits(r));
  const busy = a.working !== '';
  const mails = waiting.some((r) => !r.form);
  const n = chosen(d).length;
  const look = d.interactive && hasSource(a) ? html`<button class="btn small quiet go-end" data-abuse="prepare" aria-disabled="${busy}">${icon('again', 18, 2, a.working === 'prepare' ? 'turn' : '')}${say(t, a.working === 'prepare' ? 'preparing' : 'prepare')}</button>` : '';
  const none = !waiting.length && html`<p class="muted">${say(t, a.looked && !busy ? 'found' : 'about')}</p>`;
  return html`<section class="card c12">${head('mail', say(t, 'title'), '', look)}
    ${hasSource(a) || !d.interactive ? none : command(t, 'abuse logs', LOGS, `${say(t, 'needLogs')} · kyuu.yaml`)}
    ${logSpanNotice(t, a)}
    ${waiting.length ? html`<ul class="rows">${waiting.map((r) => row(t, d, r, when))}</ul>` : ''}
    ${mails && canSend(d) ? html`<div class="acts-line hint"><button class="btn small" data-abuse="send" aria-disabled="${busy || !n}">${icon('mail', 18)}${a.working === 'send' ? say(t, 'sending') : say(t, 'send', { n: number(t, n) })}</button><button class="btn small quiet" data-abuse="mail">${say(t, 'mailTitle')}</button></div>` : ''}
    ${mails && d.interactive && a.missing.length ? html`<div class="acts-line hint"><button class="btn small" data-abuse="mail">${icon('mail', 18)}${say(t, 'setupMail')}</button></div>` : ''}
    ${a.failed ? html`<div class="hint">${command(t, 'abuse failed', a.failed === 'send' ? a.commands.check : a.commands.prepare, say(t, `f:${a.failed}`))}</div>` : ''}
    ${a.unread.length ? html`<ul class="rows hint">${a.unread.map((m) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b class="mono">${m.id}</b><span class="sub">${m.why === 'other' ? t('inTerminal') : whyMissed(t, d, { why: m.why })}</span></span></li>`)}</ul>` : ''}
    ${leftOut(t, a)}
    ${over.length ? html`<details class="hint" data-fold="reported"><summary>${say(t, 'past')} ${number(t, a.reported)}</summary><ul class="rows">${over.map((r) => row(t, d, r, when))}</ul></details>` : ''}</section>`;
}

// Old card confirmation modal (kept for sending from the Protection card).
function confirmed(t, d, box, list) {
  put(box, html`<form method="dialog"><h2>${say(t, 'ask', { n: number(t, list.length) })}</h2>
    <p>${say(t, 'by', { who: `${d.abuse.name} <${d.abuse.from}>` })}</p><ul class="rows">${list.map((r) => html`<li class="row"><span class="grow"><b>${r.network || r.to[0]}</b><span class="sub">${r.to.join(', ')}</span></span></li>`)}</ul>
    <div><button class="btn" value="yes">${say(t, 'send', { n: number(t, list.length) })}</button><button class="btn quiet" value="" autofocus>${t('cancel')}</button></div></form>`);
  box.returnValue = '';
  box.showModal();
  return new Promise((done) => { box.onclose = () => done(box.returnValue === 'yes'); });
}

/* ---------- Dialog: choose -> working -> review -> mail setup ---------- */
let dlgBox;
let dlgOps = { send: (p, b) => api(p, b), reload: async () => dlgD, words: () => '' };
let dlgT;
let dlgD;
let view = ''; // '', 'choose', 'working', 'review', 'mail'
let returnTo = '';
let failed = '';
let mode = '7d'; // today | yesterday | 7d | period | event
let chosenEvent = '';
let periodFrom = '';
let periodTo = '';
let dlgOpenLetter = 0;
const dlgPicks = new Map();
let mailForm = {};
let testResult = null;
let testing = false;
let letterBusy = false;
let letterSentTo = '';
let pollTimer = null;

function stopPoll() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function recordedEvents(t, d) {
  const out = [];
  const seen = new Set();
  const push = (id, label) => {
    if (!id || seen.has(id)) return;
    seen.add(id);
    out.push({ id, label });
  };
  const others = (list) => (list || []).filter((x) => !x.from_server); // nobody reports a server of their own
  for (const x of others(d.intrusions)) {
    push(`intrusion:${x.id}`, `${nameOf(x.host)} · ${x.ip} · ${fmtTime(t, x.at)}`);
  }
  for (const inc of d.incidents || []) {
    if (inc.intrusions?.length > 1) {
      push(`incident:${inc.id}`, `${inc.hosts.map(nameOf).join(', ')} · ${inc.ips.length} · ${fmtTime(t, inc.at)}`);
    }
  }
  for (const k of d.blocking?.attacks || []) {
    push(`attack:${k.id}`, `${nameOf(k.host)} · ${number(t, k.sources)}`);
  }
  for (const k of d.blocking?.allowed || []) {
    push(`attack:${k.id}`, nameOf(k.host));
  }
  for (const e of others(d.events)) {
    if (e.id) push(`trap:${e.id}`, `${e.ip} · ${e.path} · ${fmtTime(t, e.at)}`);
  }
  return out;
}

function periodRange(kind) {
  const now = new Date();
  const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  if (kind === 'today') return { from: startToday.toISOString(), to: now.toISOString() };
  if (kind === 'yesterday') {
    const startYest = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
    return { from: startYest.toISOString(), to: startToday.toISOString() };
  }
  if (kind === 'period') {
    const f = new Date(periodFrom);
    const to = new Date(periodTo);
    if (Number.isNaN(f.getTime()) || Number.isNaN(to.getTime()) || to < f) return null;
    return { from: f.toISOString(), to: to.toISOString() };
  }
  return { from: new Date(now.getTime() - 7 * 864e5).toISOString(), to: now.toISOString() };
}

function reviewList(d) {
  const ids = d.abuse?.prepared || [];
  if (!ids.length) return [];
  const byId = new Map((d.abuse.reports || []).map((r) => [r.id, r]));
  return ids.map((id) => byId.get(id)).filter(Boolean);
}

const dlgPicked = (r) => dlgPicks.get(r.id) ?? (waits(r) && !r.form);

function initMailForm(d) {
  const a = d.abuse || {};
  mailForm = {
    name: a.name || '',
    from: a.from || '',
    method: a.method || 'smtp',
    smtp: a.smtp || '',
    user: a.user || '',
    helo: a.helo || '',
    dkim_selector: a.dkim_selector || 'kyuu',
    password: '',
    passphrase: '',
    same: '',
  };
  const prov = providerFor(d, mailForm.from);
  if (!mailForm.smtp && prov.smtp) mailForm.smtp = prov.smtp;
  testResult = null;
  testing = false;
  letterBusy = false;
  letterSentTo = '';
}

// The part of the mail form that depends on the provider of the address.
function mailboxPart() {
  const [t, a] = [dlgT, dlgD.abuse];
  const prov = providerFor(dlgD, mailForm.from);
  const link = prov.app_password_url || testResult?.app_password_url || '';
  if (prov.unsupported || testResult?.unsupported) return html`<p class="bad" role="alert">${say(t, 'outlookNo')}</p>`;
  // The saved password is only for the mailbox that it belongs to.
  const kept = a.has_password && mailForm.smtp === a.smtp && (mailForm.user || mailForm.from) === (a.user || a.from);
  return html`
    <label><span>${say(t, 'smtpHost')}</span><input name="smtp" value="${mailForm.smtp}" placeholder="${say(t, 'smtpAuto')}" autocomplete="off" autocapitalize="off" spellcheck="false"${testResult?.need_smtp ? ' required' : ''}></label>
    <label><span>${say(t, 'mailPass')}</span><input name="password" type="password" value="${mailForm.password}" placeholder="${kept ? say(t, 'keepPass') : ''}" autocomplete="off"${kept ? '' : ' required'}></label>
    <p class="muted">${say(t, 'passVault')}${link ? html` <a class="more-link" href="${link}" target="_blank" rel="noreferrer">${say(t, 'appPassLink')}</a>` : ''}</p>
    <details${mailForm.user ? ' open' : ''}><summary>${say(t, 'moreMail')}</summary><section><label><span>${say(t, 'mailUser')}</span><input name="user" value="${mailForm.user}" autocomplete="off" autocapitalize="off" spellcheck="false"></label></section></details>`;
}

function drawDialog() {
  if (!view || !dlgBox) return;
  const t = dlgT;
  const d = dlgD;
  const a = d.abuse;
  const trouble = () => (failed ? html`<p class="bad" role="alert">${failed}</p>` : '');
  const quiet = (act, label) => html`<button type="button" class="btn quiet" data-act="${act}">${label}</button>`;

  if (view === 'choose') {
    const events = recordedEvents(t, d);
    if (chosenEvent && !events.some((e) => e.id === chosenEvent)) events.unshift({ id: chosenEvent, label: chosenEvent });
    if (mode === 'event' && !chosenEvent && events.length) chosenEvent = events[0].id;
    const seg = (k, disabled = false) => html`<button type="button" class="seg" data-pick-mode="${k}" aria-pressed="${mode === k}"${disabled ? ' disabled' : ''}>${say(t, k === '7d' ? 'week' : k)}</button>`;
    const canGo = hasSource(a) && (mode !== 'event' || Boolean(chosenEvent));
    put(dlgBox, html`<form class="abuse-dlg"><h2>${say(t, 'chooseTitle')}</h2>
      ${hasSource(a) ? html`<section>
        <div class="segs">${seg('today')}${seg('yesterday')}${seg('7d')}${seg('period')}${seg('event', !events.length)}</div>
        ${mode === 'period' ? html`<div class="pair-eq"><label><span>${say(t, 'fromTime')}</span><input type="datetime-local" name="from" value="${periodFrom}" required></label>
          <label><span>${say(t, 'toTime')}</span><input type="datetime-local" name="to" value="${periodTo}" required></label></div>` : ''}
        ${mode === 'event' ? html`<label><span>${say(t, 'pickEvent')}</span>${events.length
          ? html`<select name="event">${events.map((e) => html`<option value="${e.id}"${e.id === chosenEvent ? ' selected' : ''}>${e.label}</option>`)}</select>`
          : html`<p class="muted">${say(t, 'noEvents')}</p>`}</label>` : ''}
      </section>` : html`<section>${command(t, 'abuse logs dlg', LOGS, `${say(t, 'needLogs')} · kyuu.yaml`)}</section>`}
      ${trouble()}
      <div>${canGo ? html`<button class="btn" autofocus>${say(t, 'prepare')}</button>` : ''}${quiet('close', t('cancel'))}</div></form>`);
  } else if (view === 'working') {
    const idx = Math.max(0, STEPS.indexOf(a.step || 'read'));
    put(dlgBox, html`<form class="abuse-dlg"><h2>${say(t, 'preparing')}</h2>
      <ol class="abuse-steps">${STEPS.map((s, i) => {
        const done = i < idx;
        const active = i === idx;
        return html`<li class="${done ? 'done' : active ? 'active' : ''}"><i>${done ? icon('check', 16, 2.4) : active ? icon('again', 16, 2, 'turn') : html`<span class="dot"></span>`}</i><span>${say(t, `p:${s}`)}</span></li>`;
      })}</ol>
      <div>${quiet('close', say(t, 'close'))}</div></form>`);
  } else if (view === 'review') {
    const list = reviewList(d);
    const selected = list.filter((r) => waits(r) && !r.form && dlgPicked(r));
    const hasEmail = list.some((r) => waits(r) && !r.form);
    const letterRow = (r) => {
      const isOpen = dlgOpenLetter === r.id;
      const addrs = (r.sources?.length ? r.sources : [r.address]).join(', ');
      const deeds = r.attacks.map((k) => about(t, 'a', k)).filter(Boolean).join(' · ');
      const dest = r.form ? say(t, 's:form') : r.to.join(', ');
      const tick = waits(r) && !r.form
        ? html`<button type="button" class="tick" data-act="tick" data-id="${r.id}" aria-pressed="${dlgPicked(r)}" aria-label="${say(t, 'pick')}">${icon('check', 17, 2.4)}</button>` : '';
      const text = letters[r.id]?.text || '';
      return html`<li><div class="letter">${tick}<button type="button" class="row" data-act="read" data-id="${r.id}" aria-expanded="${isOpen}">
        <span class="grow"><b>${r.network || dest}</b><span class="sub">${[dest, addrs, deeds].filter(Boolean).join(' · ')}</span></span>
        ${icon('chev', 18, 1.8, 'chev')}</button></div>
        ${isOpen ? html`<div class="more">${text ? html`<pre class="mono abuse-letter">${text}</pre>` : ''}${r.form ? html`<div class="acts-line"><a class="btn small" href="${r.form}" target="_blank" rel="noreferrer">${say(t, 'form')}</a><button type="button" class="btn small quiet" data-act="done" data-id="${r.id}">${say(t, 'done')}</button></div>` : ''}</div>` : ''}</li>`;
    };
    put(dlgBox, html`<form class="abuse-dlg"><h2>${say(t, 'reviewTitle')}</h2>
      ${logSpanNotice(t, a)}
      ${list.length ? html`<ul class="rows">${list.map(letterRow)}</ul>` : html`<p class="muted">${say(t, 'found')}</p>`}
      ${leftOut(t, a)}
      ${hasEmail && !a.missing.length ? html`<p class="muted">${say(t, 'by', { who: `${a.name} <${a.from}>` })}</p>` : ''}
      ${trouble()}
      <div>
        ${hasEmail && a.missing.length ? html`<button type="button" class="btn" data-act="to-mail" autofocus>${icon('mail', 18)}${say(t, 'setupMail')}</button>` : ''}
        ${hasEmail && !a.missing.length ? html`<button type="button" class="btn" data-act="send-now"${selected.length ? '' : ' disabled'} autofocus>${icon('mail', 18)}${say(t, 'send', { n: number(t, selected.length) })}</button>` : ''}
        ${quiet('back-choose', say(t, 'back'))}
        ${quiet('close', say(t, 'close'))}
      </div></form>`);
  } else if (view === 'mail') {
    const prov = providerFor(d, mailForm.from);
    const unsupported = Boolean(prov.unsupported || testResult?.unsupported);
    const isSMTP = mailForm.method !== 'direct';
    const passMode = a.passphrase;
    const checks = testResult?.checks || [];
    const dnsMissing = checks.filter((c) => !c.ok && c.record?.[0]);
    const seg = (m, key) => html`<button type="button" class="seg" data-mail-method="${m}" aria-pressed="${mailForm.method === m}">${say(t, key)}</button>`;
    put(dlgBox, html`<form class="abuse-dlg"><h2>${say(t, 'mailTitle')}</h2>
      <section>
        <label><span>${say(t, 'yourName')}</span><input name="name" value="${mailForm.name}" placeholder="Ada Example" autocomplete="off" required></label>
        <label><span>${say(t, 'yourEmail')}</span><input name="from" type="email" value="${mailForm.from}" placeholder="ada@example.org" autocomplete="off" autocapitalize="off" spellcheck="false" required></label>
        <div><span class="lbl">${say(t, 'how')}</span><div class="segs">${seg('smtp', 'byMailbox')}${seg('direct', 'byPort25')}</div></div>
        ${isSMTP ? html`<div data-part="mailbox">${mailboxPart()}</div>`
          : html`<p class="muted">${say(t, 'port25Note')}</p>
            <div class="pair"><label><span>${say(t, 'helo')}</span><input name="helo" value="${mailForm.helo}" placeholder="mail.example.org" autocomplete="off" autocapitalize="off" spellcheck="false" required></label>
            <label><span>${say(t, 'selector')}</span><input name="dkim_selector" value="${mailForm.dkim_selector}" placeholder="kyuu" autocomplete="off" autocapitalize="off" spellcheck="false"></label></div>`}
        ${passMode === 'new' ? html`<label><span>${say(t, 'newPass')}</span><input name="passphrase" type="password" value="${mailForm.passphrase}" autocomplete="off" required></label>
          <label><span>${say(t, 'samePass')}</span><input name="same" type="password" value="${mailForm.same}" autocomplete="off" required></label>`
          : passMode === 'old' ? html`<label><span>${say(t, 'oldPass')}</span><input name="passphrase" type="password" value="${mailForm.passphrase}" autocomplete="off" required></label>` : ''}
      </section>
      ${testResult?.port25_blocked ? html`<div class="note hint"><p class="bad">${say(t, 'port25Blocked')}</p><button type="button" class="btn small quiet hint" data-act="use-mailbox">${say(t, 'useMailbox')}</button></div>` : ''}
      ${testResult?.ready ? html`${letterSentTo ? html`<p class="ok-line hint" data-letter-sent="">${icon('check', 17, 2.4)}${say(t, 'letterSent', { address: letterSentTo })}</p>` : html`<p class="ok-line hint">${icon('check', 17, 2.4)}${say(t, 'testOK')}</p>`}<div><button type="button" class="btn small quiet" data-act="letter"${letterBusy || unsupported ? ' disabled' : ''}>${say(t, letterBusy ? 'sending' : 'sendLetter')}</button></div>` : ''}
      ${checks.length ? html`<ul class="rows">${checks.map((c) => html`<li class="row"><i class="dot ${c.ok ? 'good' : 'now'}"></i><span class="grow"><b>${about(t, 'c', c.part) || c.part}</b>${c.ok ? '' : html`<span class="sub">${about(t, 'n', c.part) || c.detail}</span>`}</span></li>`)}</ul>` : ''}
      ${dnsMissing.map((c, i) => command(t, `dns ${i}`, `${c.record[0]}\n${c.record[1]}`, say(t, 'dnsRecord', { part: about(t, 'c', c.part) || c.part })))}
      ${trouble()}
      <div>
        <button type="button" class="btn quiet" data-act="test-mail"${unsupported || testing ? ' disabled' : ''}>${say(t, testing ? 'testing' : 'test')}</button>
        <button class="btn"${unsupported || testing ? ' disabled' : ''}>${say(t, 'save')}</button>
        ${returnTo ? quiet('back-review', say(t, 'back')) : ''}
        ${quiet('close', t('cancel'))}
      </div></form>`);
  }

  if (!dlgBox.open) {
    showDialog(dlgBox, () => {
      view = '';
      returnTo = '';
      stopPoll();
    });
  }
}

function readMailInputs(form) {
  if (!form) return;
  const fd = new FormData(form);
  for (const key of ['name', 'from', 'smtp', 'user', 'password', 'helo', 'dkim_selector', 'passphrase', 'same']) {
    if (fd.has(key)) mailForm[key] = String(fd.get(key) || '');
  }
}

function mailPayload() {
  return {
    name: mailForm.name.trim(),
    from: mailForm.from.trim(),
    method: mailForm.method,
    smtp: mailForm.smtp.trim(),
    user: mailForm.user.trim(),
    password: mailForm.password,
    helo: mailForm.helo.trim(),
    dkim_selector: mailForm.dkim_selector.trim(),
    passphrase: mailForm.passphrase,
  };
}

function openDialog(nextT, nextD, box, { event = '', start = 'choose' } = {}) {
  [dlgT, dlgD] = [nextT, nextD];
  if (box) dlgBox = box;
  if (!dlgBox || !dlgD?.abuse) return;
  failed = '';
  dlgOpenLetter = 0;
  dlgPicks.clear();
  const now = new Date();
  periodFrom = localInput(new Date(now.getTime() - 24 * 36e5));
  periodTo = localInput(now);
  if (event) {
    mode = 'event';
    chosenEvent = event;
  } else {
    mode = '7d';
    chosenEvent = '';
  }
  if (start === 'mail') {
    returnTo = '';
    initMailForm(dlgD);
    view = 'mail';
  } else if (dlgD.abuse.working === 'prepare') {
    view = 'working';
    startPoll();
  } else {
    view = 'choose';
  }
  drawDialog();
}

function startPoll() {
  stopPoll();
  pollTimer = setInterval(() => {
    if (view !== 'working') {
      stopPoll();
      return;
    }
    dlgOps.reload().catch(() => {});
  }, 1500);
}

// Binds the shared <dialog> element once from app.js.
export function bindAbuse(box, ops) {
  dlgBox = box;
  dlgOps = ops;
  if (!box) return;

  box.addEventListener('input', (e) => {
    if (!view) return;
    if (view === 'choose') {
      if (e.target.name === 'from') periodFrom = e.target.value;
      else if (e.target.name === 'to') periodTo = e.target.value;
      else if (e.target.name === 'event') chosenEvent = e.target.value;
      return;
    }
    if (view === 'mail') {
      const before = providerFor(dlgD, mailForm.from);
      readMailInputs(e.target.closest('form'));
      if (e.target.name !== 'from') return;
      const now = providerFor(dlgD, mailForm.from);
      const part = box.querySelector('[data-part="mailbox"]');
      if (!part || JSON.stringify(now) === JSON.stringify(before)) return;
      if (!mailForm.smtp || mailForm.smtp === before.smtp) mailForm.smtp = now.smtp || '';
      testResult = null;
      letterSentTo = '';
      put(part, mailboxPart()); // a new address field would lose the caret
      for (const b of box.querySelectorAll('[data-act="test-mail"], button.btn:not(.quiet)')) b.disabled = Boolean(now.unsupported);
      const letterBtn = box.querySelector('[data-act="letter"]');
      if (letterBtn) letterBtn.disabled = true;
    }
  });

  box.addEventListener('change', (e) => {
    if (view === 'choose' && e.target.name === 'event') chosenEvent = e.target.value;
  });

  box.addEventListener('submit', async (e) => {
    if (!view) return;
    e.preventDefault();
    failed = '';
    const here = sameDialog(box);
    if (view === 'choose') {
      let body;
      if (mode === 'event') {
        if (!chosenEvent) { failed = dlgOps.words('no_event'); drawDialog(); return; }
        body = { event: chosenEvent };
      } else {
        const span = periodRange(mode);
        if (!span) { failed = dlgOps.words('bad_period'); drawDialog(); return; }
        body = span;
      }
      const btn = box.querySelector('.btn');
      if (btn) btn.disabled = true;
      try {
        const home = await dlgOps.send('abuse/prepare', body);
        if (home) dlgD = home;
      } catch (err) {
        if (!here()) return;
        failed = dlgOps.words(err.code);
        drawDialog();
        return;
      }
      if (!here()) return;
      dlgPicks.clear();
      dlgOpenLetter = 0;
      if (dlgD.abuse?.working === 'prepare') {
        view = 'working';
        startPoll();
      } else {
        view = 'review';
      }
      drawDialog();
      return;
    }
    if (view === 'mail') {
      readMailInputs(e.target);
      if (dlgD.abuse.passphrase === 'new' && mailForm.passphrase !== mailForm.same) {
        failed = say(dlgT, 'differ');
        drawDialog();
        return;
      }
      if (mailForm.method === 'smtp' && !mailForm.smtp.trim()) { // KYUU looks for the server, and the person sees which it is
        await tryMail();
        return;
      }
      const btn = box.querySelector('button.btn:not(.quiet)');
      if (btn) btn.disabled = true;
      const saved = mailForm;
      try {
        const home = await dlgOps.send('abuse/mail/save', mailPayload());
        if (home) dlgD = home;
      } catch (err) {
        if (!here()) return;
        failed = dlgOps.words(err.code);
        drawDialog();
        return;
      }
      Object.assign(saved, { password: '', passphrase: '', same: '' });
      if (!here()) return;
      if (returnTo === 'review') {
        view = 'review';
        returnTo = '';
        drawDialog();
      } else {
        box.close();
      }
    }
  });

  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!view || !b) return;
    if (b.dataset.pickMode) {
      mode = b.dataset.pickMode;
      failed = '';
      drawDialog();
      return;
    }
    if (b.dataset.mailMethod) {
      readMailInputs(b.closest('form'));
      mailForm.method = b.dataset.mailMethod;
      testResult = null;
      letterSentTo = '';
      failed = '';
      drawDialog();
      return;
    }
    if ('copy' in b.dataset) {
      e.preventDefault();
      const text = b.parentElement.querySelector('pre');
      try {
        await navigator.clipboard.writeText(text.textContent);
        put(b, icon('check', 19));
        setTimeout(() => put(b, icon('copy', 19)), 1500);
      } catch {
        getSelection().selectAllChildren(text);
      }
      return;
    }
    const act = b.dataset.act;
    const here = sameDialog(box);
    if (act === 'close') { box.close(); return; }
    if (act === 'back-choose') { view = 'choose'; failed = ''; drawDialog(); return; }
    if (act === 'back-review') { view = 'review'; returnTo = ''; failed = ''; drawDialog(); return; }
    if (act === 'to-mail') { returnTo = 'review'; initMailForm(dlgD); view = 'mail'; failed = ''; drawDialog(); return; }
    if (act === 'use-mailbox') {
      readMailInputs(b.closest('form'));
      mailForm.method = 'smtp';
      const prov = providerFor(dlgD, mailForm.from);
      if (!mailForm.smtp && prov.smtp) mailForm.smtp = prov.smtp;
      testResult = null;
      failed = '';
      drawDialog();
      return;
    }
    if (act === 'tick') {
      const id = Number(b.dataset.id);
      const r = reviewList(dlgD).find((x) => x.id === id);
      if (r) dlgPicks.set(id, !dlgPicked(r));
      drawDialog();
      return;
    }
    if (act === 'read') {
      const id = Number(b.dataset.id);
      if (dlgOpenLetter === id) {
        dlgOpenLetter = 0;
        drawDialog();
        return;
      }
      try {
        letters[id] = await api(`abuse/${id}`);
        if (!here()) return;
        dlgOpenLetter = id;
      } catch (err) {
        if (!here()) return;
        failed = dlgOps.words(err.code);
      }
      drawDialog();
      return;
    }
    if (act === 'done') {
      const id = Number(b.dataset.id);
      try {
        const home = await dlgOps.send(`abuse/${id}/done`, {});
        if (home) dlgD = home;
      } catch (err) {
        if (!here()) return;
        failed = dlgOps.words(err.code);
      }
      drawDialog();
      return;
    }
    if (act === 'send-now') {
      // The review screen is the confirmation; no second question here.
      const list = reviewList(dlgD).filter((r) => waits(r) && !r.form && dlgPicked(r));
      if (!list.length) return;
      b.disabled = true;
      try {
        const home = await dlgOps.send('abuse/send', { ids: list.map((r) => r.id) });
        if (home) dlgD = home;
      } catch (err) {
        if (!here()) return;
        failed = dlgOps.words(err.code);
        drawDialog();
        return;
      }
      if (here()) box.close();
      return;
    }
    if (act === 'letter') {
      if (letterBusy) return;
      readMailInputs(b.closest('form'));
      letterBusy = true;
      letterSentTo = '';
      failed = '';
      drawDialog();
      const address = mailForm.from.trim();
      try {
        await dlgOps.send('abuse/mail/letter', { ...mailPayload(), lang: dlgT.lang?.id || 'en' });
        if (!here()) return;
        letterSentTo = address;
      } catch (err) {
        if (!here()) return;
        failed = dlgOps.words(err.code);
      }
      letterBusy = false;
      drawDialog();
      return;
    }
    if (act === 'test-mail') {
      readMailInputs(b.closest('form'));
      if (dlgD.abuse.passphrase === 'new' && mailForm.passphrase !== mailForm.same) {
        failed = say(dlgT, 'differ');
        drawDialog();
        return;
      }
      await tryMail();
    }
  });
}

async function tryMail() {
  testing = true;
  failed = '';
  drawDialog();
  const here = sameDialog(dlgBox);
  try {
    const result = await api('abuse/mail/test', mailPayload());
    if (!here()) return;
    testResult = result;
    if (testResult.smtp && !mailForm.smtp) mailForm.smtp = testResult.smtp;
    if (testResult.need_smtp) failed = testResult.smtp ? say(dlgT, 'confirmSmtp', { host: testResult.smtp }) : dlgOps.words('need_smtp');
  } catch (err) {
    if (!here()) return;
    testResult = null;
    failed = dlgOps.words(err.code);
  }
  testing = false;
  drawDialog();
}

// Updates the live dialog when new home data arrives over SSE or polling.
export function updateAbuse(nextT, nextD) {
  [dlgT, dlgD] = [nextT, nextD];
  if (!view || !dlgD?.abuse) return;
  if (view === 'working') {
    if (dlgD.abuse.working === 'prepare') {
      drawDialog();
      return;
    }
    stopPoll();
    if (dlgD.abuse.failed === 'prepare') {
      failed = say(dlgT, 'f:prepare');
      view = 'choose';
    } else {
      view = 'review';
    }
    drawDialog();
  }
}

// Opens the report dialog with one recorded event chosen.
// Accepts either (eventId) after bindAbuse, or (t, d, box, eventId).
export function reportEvent(a, b, c, eventId) {
  if (typeof a === 'string') {
    openDialog(dlgT, dlgD, dlgBox, { event: a });
    return;
  }
  openDialog(a, b, c, { event: eventId });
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
    openDialog(t, d, box, { start: 'choose' });
  } else if (what === 'mail') {
    openDialog(t, d, box, { start: 'mail' });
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
