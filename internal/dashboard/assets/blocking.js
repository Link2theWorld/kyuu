// Blocking: how the rules on the servers compare with the records, what a card says about an action, and the addresses
// that KYUU does not block by itself.
import { showDialog } from './dialog.js';
import { COPY_KEYS, fill, nameOf } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  // Source code for a chat
  codeTitle: ['让 AI 读你的代码', 'Let the AI read your code', 'AI에게 코드 읽히기', 'AI にコードを読ませる'],
  codeCost: ['代码会发给你选的 AI。密钥文件和认得出的密码不发，有的密码可能认不出来。', 'The code goes to the AI you chose. Key files and passwords that KYUU recognizes stay here. It may miss some.', '코드는 선택한 AI로 전송됩니다. 키 파일과 KYUU가 알아본 비밀번호는 보내지 않지만, 놓치는 것이 있을 수 있습니다.', 'コードは選んだ AI に送られます。鍵ファイルと KYUU が見分けたパスワードは送りませんが、見落とすことがあります。'],
  codeFolder: ['代码文件夹', 'Folder with the code', '코드 폴더', 'コードのフォルダー'],
  codeUse: ['用这个文件夹', 'Use this folder', '이 폴더 사용', 'このフォルダーを使う'],
  codeDrop: ['不再读', 'Stop reading it', '그만 읽기', '読むのをやめる'],
  // Records and rules
  same: ['读到的规则和 KYUU 的记录一致', 'The rules that were read match the records of KYUU', '읽은 규칙이 KYUU의 기록과 일치함', '読み取ったルールは KYUU の記録と一致'],
  comparedAt: ['{time}核对', 'Compared {time}', '{time} 대조', '{time}に照合'],
  readLast: ['上次读到是{time}', 'Last read {time}', '마지막으로 읽은 때: {time}', '最後に読み取り: {time}'],
  neverRead: ['还没读到过', 'Not read yet', '아직 읽지 못함', 'まだ読み取れていません'],
  apart: ['{n} 条规则和 KYUU 的记录不一致', '{n} rule{s} not as in the records of KYUU', '규칙 {n}건이 KYUU의 기록과 다름', '{n} 件のルールが KYUU の記録と不一致'],
  auto: ['近 30 天自动拦截 {n} 次，错了 {m} 次', '{n} automatic blocks in 30 days, {m} wrong', '최근 30일 자동 차단 {n}회, 잘못된 차단 {m}회', '過去 30 日の自動ブロック {n} 回、誤り {m} 回'],

  // Why something could not be done on a server. Other reasons use the copy under "w:".
  'f:journal': ['读不到登录记录', 'The login records cannot be read', '로그인 기록을 읽을 수 없음', 'ログイン記録を読み取れません'],
  'f:ss': ['看不到现在谁登录着', 'Who is logged in now cannot be read', '지금 누가 로그인해 있는지 읽을 수 없음', '今ログインしている人を読み取れません'],
  'f:flock': ['服务器缺少 flock 命令，装上 util-linux', 'The command flock is missing on the server. Install util-linux', '서버에 flock 명령이 없습니다. util-linux를 설치하세요', 'サーバーに flock コマンドがありません。util-linux をインストールしてください'],
  'f:sources': ['名单里的地址都不能拦', 'None of the addresses in the list can be blocked', '목록의 주소를 모두 차단할 수 없음', 'リストのアドレスはどれもブロックできません'],
  'f:edge_rules': ['Cloudflare 套餐的规则用完了，删掉几条再试', 'The site has used all rules of its Cloudflare plan. Delete some, then try again', 'Cloudflare 요금제의 규칙을 모두 사용했습니다. 몇 개를 삭제한 뒤 다시 시도하세요', 'Cloudflare プランのルールを使い切っています。いくつか削除してからやり直します'],
  'f:other': ['运行 kyuu enforce status 看原因', 'Run kyuu enforce status for the reason', 'kyuu enforce status를 실행해 원인 확인', 'kyuu enforce status を実行して原因を確認'],

  // The firewall of a Mac that does not read the rules
  pf: ['让 Mac 的防火墙读取 KYUU 的规则', 'Make the firewall of the Mac read the rules of KYUU', 'Mac의 방화벽이 KYUU의 규칙을 읽게 하기', 'Mac のファイアウォールに KYUU のルールを読み込ませる'],
  pfCost: ['第二条命令会重新载入 /etc/pf.conf，别的程序后来加进去的规则会丢失，要等它们再加一次。', 'The second command loads /etc/pf.conf again. Rules that other programs added since are lost until they add them again.', '두 번째 명령은 /etc/pf.conf를 다시 불러옵니다. 다른 프로그램이 그 뒤에 추가한 규칙은 다시 추가할 때까지 사라집니다.', '2 番目のコマンドは /etc/pf.conf を読み込み直します。ほかのプログラムが後から加えたルールは、もう一度加えられるまで失われます。'],
  pfAgain: ['Mac 重启后，再运行一次最后一条。', 'After a restart of the Mac, run the last one again.', 'Mac을 다시 시작한 뒤에는 마지막 명령을 다시 실행하세요.', 'Mac を再起動したら、最後のコマンドをもう一度実行してください。'],

  // States of an open action
  undoing: ['还没撤掉，KYUU 每分钟再试一次', 'Not undone yet. KYUU tries again every minute', '아직 해제되지 않음. KYUU가 1분마다 다시 시도', 'まだ解除できていません。KYUU が 1 分ごとに再試行します'],
  trial: ['试用中，服务器和网站都正常才会留下', 'On trial. It stays if the server and its sites still answer', '시험 중. 서버와 사이트가 정상이면 유지', '試用中。サーバーとサイトが正常なら残します'],
  unsure: ['结果还没确认，KYUU 每分钟核对一次', 'Not confirmed yet. KYUU checks every minute', '아직 확인되지 않음. KYUU가 1분마다 확인', '結果は未確認です。KYUU が 1 分ごとに確認します'],
  skipped: ['试用时没检查：{list}', 'Not checked during the trial: {list}', '시험 때 확인하지 못함: {list}', '試用時に未確認: {list}'],
  'n:login': ['能不能登录服务器', 'logging in to the server', '서버 로그인', 'サーバーへのログイン'],
  'n:sites': ['网站', 'the sites', '사이트', 'サイト'],
  'n:logins': ['谁正登录着', 'who is logged in', '로그인 중인 사람', 'ログイン中の人'],

  // A short block while a person decides
  hold: ['先拦 {n} 分钟再问', 'Block for {n} minutes, then ask', '{n}분 먼저 차단하고 확인', '{n} 分ブロックしてから確認'],
  holdCost: ['看准的攻击先拦，同时问你。认错的话，对方有一阵打不开网站。', 'Clear attacks are blocked while KYUU asks you. If it is wrong, that visitor cannot open the site for a while.', '확실한 공격은 먼저 차단하고 물어봅니다. 잘못 짚으면 그 방문자는 잠시 사이트를 열 수 없습니다.', '明らかな攻撃は先にブロックして確認します。誤りの場合、その訪問者はしばらくサイトを開けません。'],
  on: ['开', 'On', '켬', 'オン'],
  off: ['关', 'Off', '끔', 'オフ'],
  held: ['已经先拦着，{time}自动解除', 'Blocked for now. It lifts {time}', '우선 차단됨, {time} 자동 해제', '先にブロック中、{time}に自動解除'],
  holding: ['等你决定时先拦着', 'Blocked while you decide', '결정하는 동안 차단 중', '決定を待つ間ブロック中'],

  // A client that sees the decoy site
  decoyCost: ['认错的话，这位访客看到的是假内容，直到解除。', 'If it is wrong, that visitor sees made-up pages until it ends.', '잘못 짚으면 그 방문자는 해제될 때까지 가짜 내용을 봅니다.', '誤りの場合、その訪問者には解除まで偽の内容が表示されます。'],

  // Why an action was wrong
  'e:mistake': ['拦错了，已撤回', 'Blocked by mistake, undone', '잘못 차단하여 되돌림', '誤ったブロックのため取り消し'],
  'e:owner': ['是你的地址，已撤回', 'Your address, undone', '내 주소여서 되돌림', 'あなたのアドレスのため取り消し'],
  'e:worse': ['服务器或网站打不开了，已撤回', 'The server or a site stopped answering, undone', '서버나 사이트가 응답하지 않아 되돌림', 'サーバーかサイトが応答しなくなったため取り消し'],
  stays: ['服务器已移除，拦截留到到期', 'Server removed, the block stays until it expires', '서버는 제거됨, 차단은 만료될 때까지 유지', 'サーバーは取り除き済み、ブロックは期限まで残ります'],

  // What a source did, see core.Deed. It is said of one address and of several alike
  'd:got_in': ['攻击之后登录成功了', 'Attacked, then signed in', '공격한 뒤 로그인함', '攻撃した後、ログインしました'],
  'd:secrets_taken': ['拿走了含密码的文件', 'Took files with passwords', '비밀번호가 든 파일을 가져감', 'パスワードの入ったファイルを取得しました'],
  'd:decoy': ['用了诱饵', 'Used a decoy', '미끼를 사용함', 'おとりを使いました'],
  'd:exploit': ['发来了攻击代码', 'Sent attack code', '공격 코드를 보냄', '攻撃コードを送ってきました'],
  'd:turns': ['和很多地址轮流来', 'Took turns with many other addresses', '여러 주소와 번갈아 접속함', '多くのアドレスと交代でアクセスしました'],
  'd:passwords': ['试了很多次密码', 'Tried many passwords', '비밀번호를 여러 번 시도함', 'パスワードを何度も試しました'],
  'd:secrets': ['找过含密码的文件', 'Looked for files with passwords', '비밀번호가 든 파일을 찾음', 'パスワードの入ったファイルを探しました'],
  'd:probes': ['找过漏洞', 'Looked for weak spots', '취약점을 찾음', '弱点を探しました'],
  'd:flood': ['同一时间发来大量请求', 'Came with a flood of requests', '한꺼번에 많은 요청을 보냄', '大量のリクエストを一斉に送ってきました'],
  // What a block does not undo, and what to think of before it
  'l:got_in': ['拦截后它仍然登录着：让这个账号退出登录，再换掉密码和密钥', 'It stays signed in after a block. Sign the account out, and replace its password and keys', '차단해도 로그인은 유지됩니다. 계정을 로그아웃시키고 비밀번호와 키를 바꾸세요', 'ブロックしてもログインは続きます。アカウントをログアウトさせ、パスワードとキーを変えてください'],
  'l:secrets_taken': ['拦截后文件仍在它手里：换掉里面的密码和密钥', 'It keeps the files after a block. Replace the passwords and keys in them', '차단해도 파일은 상대에게 남습니다. 안에 있는 비밀번호와 키를 바꾸세요', 'ブロックしてもファイルは相手の手元に残ります。中のパスワードとキーを交換してください'],
  'l:flood': ['如果你刚发了会有很多人打开的链接，先别批准', 'Do not approve this if you just shared a link that many people open', '방금 많은 사람이 여는 링크를 공유했다면 승인하지 마세요', '多くの人が開くリンクを共有した直後なら、承認しないでください'],

  // An address that is blocked on several servers: what is different on one of them
  'o:host': ['{host} 上拦不了，KYUU 在那里只能看', 'Not on {host}: KYUU can only look there', '{host}에서는 차단 불가: KYUU가 보기만 할 수 있음', '{host} ではブロック不可：KYUU は見るだけです'],
  'o:no_channel': ['{host} 上拦不了', 'KYUU cannot block on {host}', '{host}에서는 차단할 수 없음', '{host} ではブロックできません'],
  'o:past': ['只拦经过 Cloudflare 的访问，直接连 {host} 的不拦', 'Only what comes through Cloudflare is blocked, not connections to {host} itself', 'Cloudflare를 거치는 접속만 차단하고, {host}에 직접 연결하는 접속은 차단하지 않음', 'Cloudflare 経由のアクセスだけをブロックし、{host} への直接の接続はブロックしません'],
  'o:failed': ['{host} 上没拦成：{why}', 'Not blocked on {host}: {why}', '{host}에서 차단하지 못함: {why}', '{host} でブロックできず：{why}'],

  // An attack from many addresses
  many: ['拦截攻击 {host} 的 {n} 个地址', 'Block {n} addresses that attack {host}', '{host}을(를) 공격하는 주소 {n}개 차단', '{host} を攻撃する {n} 個のアドレスをブロック'],
  later: ['批准后，24 小时内做同样事情的新地址也会直接拦截', 'If approved, new addresses that do the same are blocked too for 24 hours', '승인하면 24시간 동안 같은 행동을 하는 새 주소도 바로 차단합니다', '承認すると、24 時間は同じことをする新しいアドレスも直接ブロックします'],
  working: ['正在拦截', 'Blocking them now', '차단하는 중', 'ブロックしています'],
  approveAll: ['全部批准', 'Approve all', '모두 승인', 'すべて承認'],
  denyAll: ['全部拒绝', 'Reject all', '모두 거부', 'すべて却下'],
  showAll: ['查看地址', 'Show the addresses', '주소 보기', 'アドレスを見る'],
  hideAll: ['收起', 'Hide', '접기', '閉じる'],
  report: ['举报', 'Report', '신고', '通報'],
  allowed: ['正在拦截攻击 {host} 的新地址', 'New addresses that attack {host} are blocked', '{host}을(를) 공격하는 새 주소를 차단하는 중', '{host} を攻撃する新しいアドレスをブロック中'],
  endsAt: ['{time}结束', 'Ends {time}', '{time} 종료', '{time}に終了'],
  stop: ['停止', 'Stop', '중지', '停止'],

  // Why KYUU acts, or asks first
  'y:decoy_used': ['它用了诱饵', 'It used a decoy', '미끼를 사용함', 'おとりを使いました'],
  'y:attack_seen': ['日志里有它的攻击', 'The logs show an attack from it', '로그에 이 주소의 공격이 있음', 'ログにこのアドレスからの攻撃があります'],
  'y:anomaly_rate_limit': ['日志里有对这个端口的攻击', 'The logs show an attack on this port', '로그에 이 포트에 대한 공격이 있음', 'ログにこのポートへの攻撃があります'],
  'y:no_auth': ['这个服务不用登录就能用', 'The service works without a login', '로그인 없이 쓸 수 있는 서비스', 'ログインなしで使えるサービスです'],
  'y:oob_core_host': ['服务器连过攻击者常用的收信网站', 'The server contacted a site that attackers use to receive data', '서버가 공격자가 데이터를 받을 때 쓰는 사이트에 접속함', 'サーバーが攻撃者のデータ受信に使われるサイトへ接続しました'],
  'y:critical_reversible': ['有入侵迹象', 'There are signs of a break-in', '침입 징후가 있음', '侵入の兆候があります'],
  'y:rule_allow': ['kyuu.yaml 里的规则允许', 'A rule in kyuu.yaml allows it', 'kyuu.yaml의 규칙이 허용함', 'kyuu.yaml のルールで許可されています'],
  'y:by_hand': ['手动执行', 'Started by a person', '사람이 직접 실행함', '人が実行しました'],
  'y:owner_address': ['这是你的地址', 'This is your address', '내 주소', 'あなたのアドレスです'],
  'y:visitors_address': ['很多访客共用这个地址', 'Many visitors share this address', '여러 방문자가 함께 쓰는 주소', '多くの訪問者が共用するアドレスです'],
  'y:undone_before': ['上次的拦截被拒绝或撤回了', 'The last block was refused or undone', '지난번 차단은 거절되었거나 되돌려짐', '前回のブロックは拒否または取り消されました'],
  'y:worse_before': ['上次拦截后，服务器或网站打不开', 'After the last block the server or a site did not answer', '지난번 차단 뒤 서버나 사이트가 응답하지 않음', '前回のブロック後、サーバーかサイトが応答しませんでした'],
  'y:logins_unread': ['读不到这台服务器的登录记录', 'KYUU could not read who signs in to the server', '이 서버의 로그인 기록을 읽을 수 없음', 'このサーバーのログイン記録を読み取れません'],
  'y:unsure_server': ['日志没写是哪台服务器', 'The log does not say which server it is about', '로그에 어느 서버인지 적혀 있지 않음', 'ログにどのサーバーか書かれていません'],
  'y:no_expiry': ['在 Mac 上，KYUU 每次都先问你', 'On a Mac KYUU always asks you first', 'Mac에서는 KYUU가 항상 먼저 확인', 'Mac では KYUU が毎回先に確認します'],
  'y:maybe_owner': ['可能是管理这台服务器的人', 'It may be somebody who runs the server', '이 서버를 관리하는 사람일 수 있음', 'このサーバーを管理する人かもしれません'],
  'y:many_people': ['好几个人从这个地址登录过', 'Several people signed in from this address', '여러 사람이 이 주소에서 로그인함', '複数の人がこのアドレスからログインしました'],
  'y:known_account': ['可能是服务器上有账号的人', 'It may be somebody with an account on the server', '서버에 계정이 있는 사람일 수 있음', 'サーバーにアカウントを持つ人かもしれません'],
  'y:outside_decoy': ['它只碰了谁都能找到的诱饵', 'It only touched decoys that anybody can find', '누구나 찾을 수 있는 미끼만 건드림', '誰でも見つけられるおとりに触れただけです'],
  'y:unsure_source': ['日志里的地址可能是伪造的', 'The address in the log may be made up', '로그에 적힌 주소가 위조되었을 수 있음', 'ログのアドレスは偽装の可能性があります'],
  'y:all_visitors': ['这条规则对所有访客生效', 'The rule is about every visitor', '모든 방문자에게 적용되는 규칙', 'すべての訪問者に適用されるルールです'],
  // What a rule about one page does to its visitors
  'p:cloudflare': ['打开这个页面的每个人都要先过 Cloudflare 的验证。应用、程序和网页在后台发的请求过不去', 'Everybody who asks for this page has to pass a check of Cloudflare first. Apps, programs and requests that a page sends in the background do not pass it', '이 페이지를 요청하는 모든 사람은 먼저 Cloudflare의 확인을 통과해야 합니다. 앱, 프로그램, 페이지가 뒤에서 보내는 요청은 통과하지 못합니다', 'このページを開く人は全員、先に Cloudflare の確認を通る必要があります。アプリ、プログラム、ページが裏で送るリクエストは通れません'],
  'p:nginx': ['每分钟只放行 {limit} 次，访客和攻击者一起算，其余的会被拒绝。按现在的攻击，大约 {one_in} 次里放行 1 次', '{limit} requests a minute pass, of visitors and attackers together. The others are turned away. At the rate of the attack about 1 of {one_in} passes', '방문자와 공격자를 합쳐 1분에 {limit}건만 통과하고 나머지는 거부됩니다. 지금 공격 속도라면 약 {one_in}건 중 1건이 통과합니다', '通すのは訪問者と攻撃者を合わせて 1 分に {limit} 件だけで、残りは拒否します。今の攻撃の勢いでは、およそ {one_in} 件に 1 件が通ります'],
  'p:caddy': ['每 {one_in} 次请求放行 1 次，不分访客和攻击者，其余的会被拒绝。攻击提前停了也这样，直到规则结束', '1 of {one_in} requests passes, whoever sends it. The others are turned away, also when the attack is over before the rule ends', '누가 보냈든 요청 {one_in}건 중 1건만 통과하고 나머지는 거부됩니다. 공격이 먼저 끝나도 규칙이 끝날 때까지 그렇습니다', '誰が送ったかに関係なく、{one_in} 件に 1 件だけ通し、残りは拒否します。攻撃が先に止まっても、ルールが終わるまで続きます'],
  'p:seen': ['日志里这个页面平时一分钟最多 {usual} 次，攻击时 {seen} 次', 'The log has at most {usual} requests a minute for this page before the attack, and {seen} in it', '로그에서 이 페이지는 평소 1분에 최대 {usual}건, 공격 중에는 {seen}건입니다', 'ログでは、このページは普段 1 分に最大 {usual} 件、攻撃中は {seen} 件です'],
  'p:lasts': ['规则 {minutes} 分钟后自动结束，也可以随时撤回', 'The rule ends by itself after {minutes} minutes, and can be undone at any time', '규칙은 {minutes}분 뒤 스스로 끝나며, 언제든 되돌릴 수 있습니다', 'ルールは {minutes} 分後に自動で終わり、いつでも取り消せます'],
  'y:unknown_kind': ['KYUU 不认识这种操作', 'KYUU does not know this kind of action', 'KYUU가 모르는 종류의 작업', 'KYUU の知らない種類の操作です'],
  'y:unconfirmed': ['来源地址还没核实', 'The source address is not verified', '출처 주소가 확인되지 않음', '送信元アドレスは未確認です'],
  'y:network_range': ['这是一整段地址', 'This is a whole range of addresses', '주소 대역 전체', 'アドレス範囲全体です'],
  'y:shared_range': ['这类地址由很多人共用', 'Many people share addresses like this', '여러 사람이 함께 쓰는 종류의 주소', '多くの人が共用する種類のアドレスです'],
  'y:evidence_below_high': ['风险不算高', 'The risk is not high', '위험도가 높지 않음', 'リスクは高くありません'],
  'y:auth_unknown': ['不确定这个服务要不要登录', 'It is not known whether the service needs a login', '이 서비스에 로그인이 필요한지 알 수 없음', 'このサービスにログインが必要か不明です'],
  'y:non_core_host': ['这台服务器没有标为重要', 'The server is not marked as important', '중요 서버로 지정되지 않음', '重要なサーバーに指定されていません'],
  'y:below_critical': ['迹象还不够明确', 'The signs are not clear enough', '징후가 아직 뚜렷하지 않음', '兆候はまだ明確ではありません'],
  'y:irreversible': ['不能撤回', 'Cannot be undone', '되돌릴 수 없음', '取り消せません'],
  'y:rule_ask': ['kyuu.yaml 里的规则要求先问你', 'A rule in kyuu.yaml asks you first', 'kyuu.yaml의 규칙에 따라 먼저 확인', 'kyuu.yaml のルールで先に確認します'],

  // Addresses that KYUU does not block by itself
  ownersName: ['你的地址', 'Your addresses', '내 주소', 'あなたのアドレス'],
  yours: ['这些是你', 'These are you', '내 주소', 'あなたのアドレス'],
  asksFirst: ['要拦截这些地址，KYUU 会先问你', 'KYUU asks you before it blocks these addresses', '이 주소를 차단하기 전에 KYUU가 먼저 확인합니다', 'これらのアドレスをブロックする前に KYUU が確認します'],
  noneYours: ['还没有认出你的地址', 'None of your addresses is known yet', '아직 알아낸 내 주소가 없음', 'あなたのアドレスはまだ見つかっていません'],
  shared: ['很多访客共用的地址', 'Addresses that many visitors share', '여러 방문자가 함께 쓰는 주소', '多くの訪問者が共用するアドレス'],
  'h:key': ['用钥匙登录过 {server}', 'Logged in to {server} with a key', '{server}에 키로 로그인함', '{server} に鍵でログイン'],
  'h:console': ['用过这个控制台', 'Used this console', '이 콘솔을 사용함', 'このコンソールを使用'],
  'h:server': ['你的服务器 {server}', 'Your server {server}', '내 서버 {server}', '自分のサーバー {server}'],
  'h:hand': ['手动添加', 'Added by hand', '직접 추가함', '手動で追加'],
  'h:password': ['正用密码登录着 {server}', 'Logged in to {server} now, with a password', '{server}에 비밀번호로 로그인 중', '{server} にパスワードでログイン中'],
  'h:login': ['正登录着 {server}', 'Logged in to {server} now', '{server}에 로그인 중', '{server} にログイン中'],
  'h:visitors': ['网站访客在用', 'Visitors of a site use it', '사이트 방문자가 사용함', 'サイトの訪問者が使用'],
  lastSeen: ['最近一次是{time}', 'Last seen {time}', '마지막 사용: {time}', '最終確認: {time}'],
  notMe: ['不是我', 'Not me', '내가 아님', '自分ではない'],
  takeOff: ['去掉', 'Remove', '제거', '外す'],
  addOne: ['加一个地址', 'Add an address', '주소 추가', 'アドレスを追加'],
  add: ['添加', 'Add', '추가', '追加'],
  takeOffTitle: ['去掉 {address}？以后 KYUU 可以直接拦截它', 'Remove {address}? KYUU can then block it by itself', '{address}을(를) 제거할까요? 이후 KYUU가 바로 차단할 수 있습니다', '{address} を外しますか？以後 KYUU が直接ブロックできます'],

  // Undo
  undoWhy: ['为什么撤回？', 'Why undo it?', '되돌리는 이유는?', '取り消す理由は？'],
  mistake: ['拦错了', 'Blocked by mistake', '잘못 차단함', '誤ったブロック'],
  noNeed: ['不再需要', 'No longer needed', '더 이상 필요 없음', 'もう不要'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
// Copy for a name that the server sends, or nothing.
const about = (t, kind, name, v) => (T[`${kind}:${name}`] ? say(t, `${kind}:${name}`, v) : '');
export const deed = (t, a) => about(t, 'd', a.deed);
export const failure = (t, code, host) => (code === 'old_script' ? t('oldScript', { host }) : code === 'no_tool' ? t('noTool', { host }) : code === 'pf' ? t('pfUnread') : about(t, 'f', code) || (COPY_KEYS.includes(`w:${code}`) ? t(`w:${code}`) : say(t, 'f:other')));
const join = (list) => list.filter(Boolean).join(' · ').replace(/[。.] · /g, ' · ');
// These say themselves what is about which server.
const WHOLE = ['old_script', 'no_tool'];

/* ---------- Records and rules ---------- */
// The numbers are those of the servers that were read. The others are named: nobody knows what is on them.
export function comparison(t, { rules }, when) {
  const read = rules.filter((r) => r.read);
  const differ = read.reduce((n, r) => n + r.differ, 0);
  const rows = rules.filter((r) => !r.read || r.why || r.logins === 'old_script').map((r) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b>${nameOf(r.id)}</b><span class="sub">${join([
    r.read && r.differ && say(t, 'apart', { n: r.differ }),
    (r.why || r.logins === 'old_script') && failure(t, r.why || r.logins, r.id),
    !r.read && (r.at ? say(t, 'readLast', { time: when(r.at) }) : say(t, 'neverRead')),
  ])}</span></span></li>`);
  const oldest = read.map((r) => r.at).sort()[0];
  return html`${oldest ? html`<p class="hint">${differ ? say(t, 'apart', { n: differ }) : say(t, 'same')} <span class="muted">· ${say(t, 'comparedAt', { time: when(oldest) })}</span></p>` : ''}${rows.length ? html`<ul class="rows">${rows}</ul>` : ''}`;
}
// The commands for a Mac whose firewall does not read the rules, until something works there.
export function firewall(t, d, command, undo) {
  const tried = d.actions.filter((a) => a.failure || a.status !== 'pending');
  const last = tried.filter((a, i) => tried.findIndex((b) => b.target_id === a.target_id) === i);
  if (![...last.map((a) => a.failure), ...d.blocking.attacks.map((k) => k.failure), ...d.blocking.rules.map((r) => r.why)].includes('pf')) return '';
  const notes = ['pfCost', 'pfAgain'].map((k) => html`<p>${say(t, k)}</p>`);
  return html`<div class="hint">${command(t, 'pf', d.blocking.pf_setup.join('\n'), say(t, 'pf'), notes)}${undo(t, { id: 'pf', undo: d.blocking.pf_undo })}</div>`;
}
// What KYUU did by itself, and what of it was wrong.
export function automatic(t, d, card) {
  if (!d.blocking.auto) return '';
  const wrong = d.actions.filter((a) => a.auto && about(t, 'e', a.ended));
  return html`<p class="muted hint">${say(t, 'auto', { n: d.blocking.auto, m: d.blocking.wrong })}</p>${wrong.length ? html`<div class="acts hint">${wrong.map(card)}</div>` : ''}`;
}

/* ---------- Actions ---------- */
// Why KYUU acts or asks. A reason without copy says nothing, and neither does one that says less than the deed.
const LESS = ['attack_seen', 'decoy_used'];
// An open login with a password. An attacker can have guessed it.
const GUESS = ['password', 'login'];
export const because = (t, a) => {
  const deed = about(t, 'd', a.deed);
  if (a.owner && a.owner.how !== 'visitors') return join([say(t, GUESS.includes(a.owner.how) ? 'y:maybe_owner' : 'y:owner_address'), sign(t, a.owner), deed]);
  const tried = a.status === 'pending' && a.failure && failure(t, a.failure, a.target_id);
  return join([tried, deed, a.owner ? say(t, 'y:visitors_address') : !(deed && LESS.includes(a.reason) || a.status === 'pending' && a.reason === 'by_hand') && about(t, 'y', a.reason)]);
};
// The requests of a page: each attack with several of them or with a list that grows, and the others one by one.
export function requests(d) {
  const attacks = d.blocking.attacks.filter((k) => k.requests > 1 || k.sources > 1 || k.deed === 'flood');
  const pending = d.actions.filter((a) => a.status === 'pending' && !a.with);
  const alone = pending.filter((a) => !attacks.some((k) => k.id === a.attack));
  return { attacks, alone, count: attacks.length + d.blocking.waiting - attacks.reduce((n, k) => n + k.requests, 0) };
}
// One attack, which one answer decides.
export function attack(t, d, k, { open, card, reason }) {
  const rows = d.actions.filter((a) => a.status === 'pending' && a.attack === k.id && !a.with);
  const more = k.requests - rows.length;
  return html`<div class="need"><span class="pill soon">${t('sAsk')}</span><b>${say(t, 'many', { host: k.host, n: k.sources })}</b><span>${about(t, 'd', k.deed)}</span>
    ${T[`l:${k.deed}`] ? html`<p>${say(t, `l:${k.deed}`)}</p>` : ''}${k.unsure ? html`<p>${say(t, 'y:unsure_server')}</p>` : ''}<p>${k.working ? say(t, 'working') : k.failure ? failure(t, k.failure, k.host) : k.blocked ? reason(k.blocked, { target_id: k.host }) : say(t, 'later')}</p>
    <div>${!d.interactive || k.working ? '' : html`${k.blocked ? '' : html`<button class="btn" data-verb="approve" data-id="${k.id}">${say(t, 'approveAll')}</button>`}<button class="btn quiet" data-verb="deny" data-id="${k.id}">${say(t, 'denyAll')}</button>`}<button class="btn quiet" data-open="${k.id}" aria-expanded="${open}">${say(t, open ? 'hideAll' : 'showAll')}</button>${d.interactive && d.abuse ? html`<button class="btn quiet" data-report-event="attack:${k.id}">${say(t, 'report')}</button>` : ''}</div></div>
    ${open ? html`${rows.map(card)}${more > 0 ? html`<p class="muted">${t('more', { n: more })}</p>` : ''}` : ''}`;
}
// The attacks whose new sources are blocked because the person said so.
export const allowed = (t, d, when) => d.blocking.allowed.map((k) => html`<div class="did">${icon('protection', 22)}<span><b>${say(t, 'allowed', { host: k.host })}</b><small>${about(t, 'd', k.deed)}</small><small>${say(t, 'endsAt', { time: when(k.until) })}</small></span>${d.interactive && d.abuse ? html`<button data-report-event="attack:${k.id}">${say(t, 'report')}</button>` : ''}${d.interactive ? html`<button data-verb="deny" data-id="${k.id}">${say(t, 'stop')}</button>` : ''}</div>`);
export const ending = (t, a) => (a.ended === 'removed' && a.failure ? say(t, 'stays') : about(t, 'e', a.ended));
// An open action that no server has confirmed, or whose end none has.
export const unsettled = (a) => a.state === 'undoing' || a.state === 'unsure';
// The servers that the title of a card names, and a line about each of the others that the same question is about.
const LIVE = ['active', 'applying'];
const alike = (a) => (s) => (a.status === 'pending' ? s.status === 'pending' && !s.blocked === !a.approve_blocked : LIVE.includes(a.status) ? LIVE.includes(s.status) && (s.state || '') === (a.state || '') : s.status === a.status);
const single = (a, by = a.channel ? a.channel.split(',') : ['host']) => ({ id: a.target_id, status: a.status, state: a.state, blocked: a.approve_blocked, edge: a.target_id === 'edge' || by.includes('edge'), host: a.target_id !== 'edge' && by.includes('host') });
const places = (a) => (a.servers ? a.servers.filter(alike(a)) : [single(a)]);
export const placeNames = (a) => [...new Set(places(a).flatMap((s) => [s.host && nameOf(s.id), s.edge && 'Cloudflare']))].filter(Boolean).join(' + ') || nameOf(a.target_id);
// Where only Cloudflare blocks, whoever goes to the server itself still gets in.
const pastEdge = (a, s) => a.kind === 'block_source' && !a.decoy && s.id !== 'edge' && s.edge && !s.host && !s.blocked && (s.status === 'pending' || LIVE.includes(s.status));
export const elsewhere = (t, a, { reason, ended }) => (a.servers || [single(a)]).filter((s) => a.servers && !alike(a)(s) || pastEdge(a, s)).map((s) => {
  const host = s.id === 'edge' ? 'Cloudflare' : nameOf(s.id);
  const line = (text) => ({ id: s.id, text });
  if (alike(a)(s)) return { ...line(say(t, 'o:past', { host })), looks: true };
  if (s.blocked) return { ...line(T[`o:${s.blocked}`] ? say(t, `o:${s.blocked}`, { host }) : reason(s.blocked, { target_id: s.id })), looks: s.blocked === 'host' };
  if (s.status === 'failed') return line(WHOLE.includes(s.failure) ? failure(t, s.failure, s.id) : say(t, 'o:failed', { host, why: failure(t, s.failure, s.id) }));
  return line(join([host, s.status === 'pending' ? t('sAsk') : LIVE.includes(s.status) ? join([s.state ? say(t, s.state) : t('blocked'), unsettled(s) && s.failure && failure(t, s.failure, s.id)]) : ended(s)]));
});
export function lines(t, a, when) {
  const state = a.state
    ? join([say(t, a.state), unsettled(a) && a.failure && failure(t, a.failure, a.target_id)])
    : a.expires_at && t('lifts', { time: when(a.expires_at) });
  const skipped = (a.not_checked || []).map((n) => about(t, 'n', n)).join(t.at % 3 ? ', ' : '、');
  return [a.hold && say(t, 'holding'), state, because(t, a), skipped && say(t, 'skipped', { list: skipped })].filter(Boolean).map((x) => html`<small>${x}</small>`);
}

// Until when the source of a request is blocked already.
export const held = (t, a, when) => a.held_until && say(t, 'held', { time: when(a.held_until) });
// Whether KYUU blocks for a short time before it asks. Where it may not, kyuu.yaml has to say so.
export function hold(t, { interactive, blocking: b }) {
  if (b.mode !== 'approve_only' || !b.enabled || !b.hold && !b.hold_choice) return '';
  const button = (v) => html`<button class="seg" data-hold="${v}" aria-pressed="${b.hold === (v === 'on')}"${interactive ? '' : ' disabled'}>${say(t, v)}</button>`;
  return html`<div class="hold"><span><b>${say(t, 'hold', { n: b.hold_for })}</b><small class="muted">${say(t, 'holdCost')}</small></span><div class="segs">${['on', 'off'].map(button)}</div></div>`;
}

// What a rule about one page costs its visitors.
export const cost = (t, a) => (a.decoy ? [say(t, 'decoyCost')] : a.page_rule ? [about(t, 'p', a.page_rule.engine, a.page_rule), a.page_rule.seen && say(t, 'p:seen', a.page_rule), say(t, 'p:lasts', a.page_rule)].filter(Boolean) : []);

// The addresses of a list.
export const addresses = (t, a) => a.sources?.length > 1 && html`<details data-fold="${a.id} list"><summary>${say(t, 'showAll')}</summary><p>${a.sources.join(t.at % 3 ? ', ' : '、')}${a.count > a.sources.length ? html` ${t('more', { n: a.count - a.sources.length })}` : ''}</p></details>`;

/* ---------- Addresses ---------- */
export const ownersName = (t) => say(t, 'ownersName');
const sign = (t, o) => about(t, 'h', o.how, { server: o.server });
// A login that is open now has no last time, and an address added by hand was not seen.
const seen = (t, o, when) => ['key', 'console', 'visitors'].includes(o.how) && say(t, 'lastSeen', { time: when(o.last) });
export function owners(t, d, head, when) {
  const { rules, owners: all, enabled } = d.blocking;
  if (!enabled && !all.length && !rules.length) return '';
  const list = (rows, label) => html`<ul class="rows">${rows.map((o) => html`<li class="row"><i class="dot good"></i><span class="grow"><b>${o.address}</b><span class="sub">${join([sign(t, o), seen(t, o, when)])}</span></span>${d.interactive ? html`<button class="btn small quiet" data-owner="${o.address}">${say(t, label)}</button>` : ''}</li>`)}</ul>`;
  const mine = all.filter((o) => o.how !== 'visitors');
  const visitors = all.filter((o) => o.how === 'visitors');
  const unread = rules.filter((r) => r.logins && r.logins !== 'old_script');
  return html`<section class="card c12">${head('person', say(t, 'yours'))}<p class="muted">${say(t, mine.length ? 'asksFirst' : 'noneYours')}</p>${list(mine, 'notMe')}
    ${unread.length ? html`<ul class="rows">${unread.map((r) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b>${nameOf(r.id)}</b><span class="sub">${failure(t, r.logins, r.id)}</span></span></li>`)}</ul>` : ''}
    ${visitors.length ? html`<h3 class="hint">${say(t, 'shared')}</h3>${list(visitors, 'takeOff')}` : ''}
    ${d.interactive ? html`<button class="btn small hint" data-owner="">${icon('plus', 18)}${say(t, 'addOne')}</button>` : ''}</section>`;
}

/* ---------- Questions ---------- */
// Asks in the dialog. The answer is the value of the button, or '' when the person leaves. A second Enter must not
// answer a question that the first one asked, so the focus begins at the way out.
export function ask(box, title, buttons, field = '') {
  put(box, html`<form method="dialog"><h2>${title}</h2>${field}<div>${buttons.map(([value, label]) => html`<button class="btn${value ? '' : ' quiet'}" value="${value}"${value || field ? '' : ' autofocus'}>${label}</button>`)}</div></form>`);
  box.returnValue = '';
  return new Promise((done) => { showDialog(box, () => done(box.returnValue)); });
}
// What to send for a change of the list, or nothing.
export async function askOwner(t, box, address) {
  const cancel = ['', t('cancel')];
  if (address) return await ask(box, say(t, 'takeOffTitle', { address }), [['yes', say(t, 'takeOff')], cancel]) && { address, remove: true };
  const field = html`<input name="address" aria-label="${say(t, 'addOne')}" placeholder="192.0.2.10" autocomplete="off" spellcheck="false">`;
  return await ask(box, say(t, 'addOne'), [['yes', say(t, 'add')], cancel], field) && { address: box.querySelector('input').value };
}
// What to send for an undo, or nothing.
export async function askUndo(t, box) {
  const why = await ask(box, say(t, 'undoWhy'), [['mistake', say(t, 'mistake')], ['done', say(t, 'noNeed')], ['', t('cancel')]]);
  return why && (why === 'mistake' ? { reason: why } : {});
}
// The folder with source code for a chat. Empty takes it away, and nothing leaves it as it is.
export async function askCode(t, box, now) {
  const field = html`<p>${say(t, 'codeCost')}</p><input name="folder" aria-label="${say(t, 'codeFolder')}" value="${now}" placeholder="~/my-site" autocomplete="off" autocapitalize="off" spellcheck="false">`;
  const did = await ask(box, say(t, 'codeTitle'), [['yes', say(t, 'codeUse')], ...(now ? [['no', say(t, 'codeDrop')]] : []), ['', t('cancel')]], field);
  return { yes: box.querySelector('input').value.trim() || undefined, no: '' }[did];
}
