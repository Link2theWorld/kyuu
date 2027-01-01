// The pages about KYUU itself: messages, the daily summary, news about versions, known flaws, backups, staying on, and the disk.
import { badge } from './charts.js';
import { digestButtons, digestPart, digestState } from './digest.js';
import { sameDialog, showDialog } from './dialog.js';
import { html, put } from './html.js';
import { fill } from './i18n.js';
import { icon } from './icons.js';
import { habitChoice, habitName, habitSub } from './habit.js';
import { toShell } from './servers.js';
import { diskLow, spaceButtons, spacePart, spaceState } from './space.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  notify: ['通知', 'Notifications', '알림', '通知'],
  digest: ['每日小结', 'Daily summary', '매일 요약', '毎日のまとめ'],
  release: ['新版本', 'New versions', '새 버전', '新しいバージョン'],
  compare: ['已知漏洞', 'Known flaws', '알려진 취약점', '既知の脆弱性'],
  backup: ['备份', 'Backup', '백업', 'バックアップ'],
  alive: ['一直开着', 'Staying on', '계속 켜 두기', '動かし続ける'],
  space: ['KYUU 自己', 'KYUU itself', 'KYUU 자체', 'KYUU 自体'],

  on: ['开', 'On', '켬', 'オン'],
  off: ['关', 'Off', '끔', 'オフ'],
  unset: ['还没选', 'Not chosen yet', '아직 선택 안 함', '未選択'],
  elsewhere: ['在运行 KYUU 的电脑上才能改', 'Change this on the computer that runs KYUU', 'KYUU를 실행 중인 컴퓨터에서만 바꿀 수 있습니다', 'KYUU を実行しているコンピューターで変更します'],

  daily: ['每天查一次新版本', 'Look for a new version every day', '매일 새 버전 확인', '毎日、新しいバージョンを確認'],
  dailyCost: ['会连 GitHub，它看得到你的网络地址。', 'This contacts GitHub, which sees your network address.', 'GitHub에 연결하며, GitHub가 내 네트워크 주소를 볼 수 있습니다.', 'GitHub に接続します。GitHub には自分のネットワークアドレスが見えます。'],
  using: ['正在用 {v}', 'You have {v}', '사용 중인 버전 {v}', '使用中のバージョン {v}'],
  newer: ['有新版本 {v}', 'Version {v} is out', '새 버전 {v}', '新しいバージョン {v}'],
  security: ['有安全修复', 'Has security fixes', '보안 수정 포함', 'セキュリティ修正あり'],
  latest: ['已是最新', 'Up to date', '최신 버전', '最新です'],
  notes: ['看更新内容和下载', 'See what is new and download', '변경 내용 보기와 내려받기', '変更点とダウンロードを見る'],
  look: ['现在查', 'Look now', '지금 확인', '今すぐ確認'],

  flaws: ['每天比对一次已知漏洞', 'Compare with known flaws every day', '매일 알려진 취약점과 비교', '毎日、既知の脆弱性と照合'],
  flawsCost: ['服务器的系统版本、软件名和版本，还有你自己代码里用到的软件包名，会发给 osv.dev。查到的漏洞编号会发给 osv.dev 和 first.org。用 Fedora 的服务器，版本号还会发给 fedoraproject.org。', 'The system version, and the names and versions of the software on your servers go to osv.dev, with the names of the packages that your own code uses. The numbers of the flaws found go to osv.dev and first.org. For servers on Fedora, its release also goes to fedoraproject.org.', '서버의 시스템 버전, 소프트웨어 이름과 버전, 내 코드가 쓰는 패키지 이름이 osv.dev로 전송됩니다. 찾은 취약점 번호는 osv.dev와 first.org로 전송됩니다. Fedora를 쓰는 서버는 버전 번호가 fedoraproject.org로도 전송됩니다.', 'サーバーのシステムのバージョン、ソフトウェアの名前とバージョン、自分のコードが使うパッケージの名前が osv.dev に送られます。見つかった脆弱性の番号は osv.dev と first.org に送られます。Fedora のサーバーでは、バージョン番号が fedoraproject.org にも送られます。'],
  flawsOn: ['比对已知漏洞', 'Compare with known flaws', '알려진 취약점과 비교', '既知の脆弱性と照合'],
  everyTime: ['每比对一次就发一遍。', 'This happens with every comparison.', '비교할 때마다 전송됩니다.', '照合のたびに送られます。'],
  exposed: ['外面连得到的软件', 'Software that strangers reach', '외부에서 접속할 수 있는 소프트웨어', '外部から届くソフトウェア'],
  exposedSub: ['开着的端口、网站，还有系统内核。', 'Behind open ports and websites, and the kernel.', '열린 포트와 웹사이트 뒤의 소프트웨어, 그리고 커널입니다.', '開いているポートやサイトの裏側と、カーネルです。'],
  rest: ['其余软件', 'Other software', '나머지 소프트웨어', 'その他のソフトウェア'],
  restSub: ['只在服务器里面用，外面连不到。', 'Only used inside the server.', '서버 안에서만 쓰입니다.', 'サーバーの中だけで使われます。'],
  unfixed: ['没补丁的大漏洞也提醒', 'Big flaws without an update, too', '업데이트가 없는 큰 취약점도 알림', '修正版のない重大な脆弱性も通知'],
  unfixedSub: ['评分 9 以上、外面打得到的才提醒。补丁出来前只能先挡着，出来后会再提醒一次。', 'Only flaws rated 9 or more that others can reach. Until the update is out, you can only shield the server. You hear again when it is.', '평점 9 이상이고 외부에서 닿을 수 있는 것만 알립니다. 업데이트가 나오기 전에는 막아 두는 방법뿐이며, 나오면 다시 알립니다.', '評価 9 以上で外部から届くものだけを通知します。修正版が出るまでは防ぐことしかできません。出たらもう一度通知します。'],
  lastTime: ['上次比对：{time}', 'Last compared {time}', '마지막 비교: {time}', '前回の照合: {time}'],
  e60: ['每小时', 'Hourly', '매시간', '1 時間ごと'],
  e360: ['每 6 小时', 'Every 6 hours', '6시간마다', '6 時間ごと'],
  e1440: ['每天', 'Daily', '매일', '毎日'],
  comparing: ['正在比对', 'Comparing', '비교 중', '照合中'],
  compared: ['比对过了', 'Compared', '비교 완료', '照合済み'],
  compareFailed: ['上次没查成', 'The last look did not work', '지난번에는 확인하지 못했습니다', '前回は調べられませんでした'],
  compareNow: ['现在比对', 'Compare now', '지금 비교', '今すぐ照合'],
  turnOn: ['开启', 'Turn on', '켜기', 'オンにする'],
  notNow: ['不开', 'Leave off', '켜지 않기', 'オフのまま'],
  choose: ['要不要让 KYUU 多做这些', 'What else may KYUU do', 'KYUU가 더 할 일 선택', 'KYUU に追加でまかせること'],

  tell: ['出事时通知你', 'Tell you when something happens', '일이 생기면 알리기', '何か起きたら知らせる'],
  tellSub: ['入侵、要立即处理的告警和等你点头的动作，发到手机、聊天软件或邮箱。', 'Intrusions, alerts to fix now and actions that wait for your OK go to your phone, a chat app or your mailbox.', '침입, 즉시 처리할 경고, 동의를 기다리는 작업을 휴대폰, 채팅 앱, 메일로 보냅니다.', '侵入、今すぐ対応するアラート、承認待ちの操作を、スマホ、チャットアプリ、メールに送ります。'],
  where: ['发到哪里', 'Where to', '보낼 곳', '送り先'],
  whatFull: ['会发出服务器名、攻击者地址、出了什么事、该做什么。', 'A message names the server, the address of the attacker, what happened and what to do.', '서버 이름, 공격자 주소, 일어난 일, 할 일을 보냅니다.', 'サーバー名、攻撃者のアドレス、起きたこと、すべきことを送ります。'],
  whatLess: ['只发出了什么类型的事、有几件，不带服务器名和地址。', 'A message has only the kind and the number, no names or addresses.', '종류와 건수만 보내고, 서버 이름과 주소는 넣지 않습니다.', '種類と件数だけを送り、サーバー名やアドレスは含めません。'],
  noNotify: ['还没设', 'Not set up', '설정 안 함', '未設定'],
  to: ['发到 {where}', 'Goes to {where}', '보내는 곳: {where}', '送信先: {where}'],
  lastSent: ['上次发送：{time}', 'Last sent {time}', '마지막 발송: {time}', '前回の送信: {time}'],
  notSent: ['上次没发出去', 'The last one did not go out', '마지막 알림을 보내지 못했습니다', '前回は送信できませんでした'],
  nothing: ['三样都关着', 'All three are off', '세 가지 모두 꺼짐', '3 つともオフ'],
  inFile: ['在 kyuu.yaml 里设的，每条消息都发。', 'Set in kyuu.yaml, gets every message.', 'kyuu.yaml에서 설정했으며 모든 메시지를 보냅니다.', 'kyuu.yaml で設定済み。すべてのメッセージを送ります。'],
  endNotify: ['关掉', 'Turn off', '끄기', 'オフにする'],
  inUse: ['在用', 'In use', '사용 중', '使用中'],
  change: ['改', 'Change', '변경', '変更'],
  nIntrusions: ['入侵', 'Intrusions', '침입', '侵入'],
  nUrgent: ['要立即处理的告警', 'Alerts to fix now', '즉시 처리할 경고', '今すぐ対応するアラート'],
  nApprovals: ['等你点头的动作', 'Actions that wait for your OK', '동의를 기다리는 작업', '承認待ちの操作'],
  email: ['邮件', 'E-mail', '이메일', 'メール'],
  's:ntfy': ['手机推送，不用注册。', 'A push to your phone, without an account.', '휴대폰 푸시, 가입이 필요 없습니다.', 'スマホにプッシュ通知。登録は不要です。'],
  's:telegram': ['你自己的机器人发给你。', 'Your own bot writes to you.', '내 봇이 메시지를 보냅니다.', '自分のボットから届きます。'],
  's:discord': ['发到你的一个频道。', 'To a channel of yours.', '내 채널로 보냅니다.', '自分のチャンネルに届きます。'],
  's:slack': ['发到你的一个频道。', 'To a channel of yours.', '내 채널로 보냅니다.', '自分のチャンネルに届きます。'],
  's:teams': ['发到你的一个频道。', 'To a channel of yours.', '내 채널로 보냅니다.', '自分のチャンネルに届きます。'],
  's:email': ['用你的邮箱寄给你自己。', 'From your mailbox to yourself.', '내 메일로 나에게 보냅니다.', '自分のメールから自分に届きます。'],
  'h:ntfy': ['手机上装 ntfy，订阅下面这个名字。知道名字的人都看得到通知。', 'Install ntfy on your phone and subscribe to this name. Whoever knows the name can read the messages.', '휴대폰에 ntfy를 설치하고 아래 이름을 구독하세요. 이름을 아는 사람은 알림을 볼 수 있습니다.', 'スマホに ntfy を入れ、下の名前を購読します。名前を知っている人は通知を読めます。'],
  'h:telegram': ['在 Telegram 里找 @BotFather 建一个机器人，再给你的机器人发一句话。', 'In Telegram, create a bot with @BotFather, then send your bot a message.', 'Telegram에서 @BotFather로 봇을 만든 뒤, 그 봇에게 메시지를 하나 보내세요.', 'Telegram の @BotFather でボットを作り、そのボットに一言送ります。'],
  'h:discord': ['在频道设置的“整合”里新建一个 Webhook，复制它的网址。', 'In the settings of the channel, open Integrations, create a webhook and copy its URL.', '채널 설정의 연동에서 웹후크를 만들고 URL을 복사하세요.', 'チャンネル設定の「連携サービス」でウェブフックを作り、URL をコピーします。'],
  'h:slack': ['在 Slack 里给频道添加 Incoming Webhook，复制它的网址。', 'In Slack, add an incoming webhook to the channel and copy its URL.', 'Slack에서 채널에 Incoming Webhook을 추가하고 URL을 복사하세요.', 'Slack でチャンネルに Incoming Webhook を追加し、URL をコピーします。'],
  'h:teams': ['在频道的“工作流”里新建一个 Webhook，复制它的网址。', 'In the workflows of the channel, create a webhook and copy its URL.', '채널의 워크플로에서 웹후크를 만들고 URL을 복사하세요.', 'チャンネルの「ワークフロー」で Webhook を作り、URL をコピーします。'],
  'h:email': ['要填的是应用专用密码（授权码），不是登录密码。在邮箱的安全设置里生成。', 'This takes an app password, not your normal one. Create it in the security settings of your mailbox.', '로그인 비밀번호가 아니라 앱 비밀번호가 필요합니다. 메일의 보안 설정에서 만드세요.', 'ログイン用ではなく、アプリパスワードが必要です。メールのセキュリティ設定で作成します。'],
  topic: ['名字，或自建服务器上的网址', 'Name, or an address on your own server', '이름 또는 자체 서버의 주소', '名前、または自前サーバーのアドレス'],
  botToken: ['机器人的令牌', 'Token of the bot', '봇 토큰', 'ボットのトークン'],
  chatId: ['你的编号，@userinfobot 会告诉你', 'Your ID, which @userinfobot tells you', '내 ID (@userinfobot이 알려 줍니다)', '自分の ID（@userinfobot が教えてくれます）'],
  hookUrl: ['Webhook 网址', 'Webhook URL', '웹후크 URL', 'Webhook の URL'],
  mailbox: ['邮箱地址', 'E-mail address', '이메일 주소', 'メールアドレス'],
  appPass: ['应用专用密码', 'App password', '앱 비밀번호', 'アプリパスワード'],
  mailServer: ['发信服务器', 'Mail server', '발신 메일 서버', '送信サーバー'],
  tryIt: ['发一条试试', 'Send a test', '테스트 보내기', 'テスト送信'],
  sending: ['正在发', 'Sending', '보내는 중', '送信中'],
  sentIt: ['发出去了', 'It is on its way', '보냈습니다', '送信しました'],
  sentSub: ['去 {where} 看看收到没有。', 'Look for it in {where}.', '{where}에서 확인하세요.', '{where} で届いたか確認します。'],
  gotIt: ['收到了', 'It arrived', '받았습니다', '届いた'],
  notGot: ['没收到，重新填', 'Nothing came, enter it again', '안 왔습니다, 다시 입력', '届かない、入力し直す'],
  onMac: ['在这台 Mac 上弹通知', 'Show notifications on this Mac', '이 Mac에 알림 표시', 'この Mac に通知を表示'],
  onMacSub: ['入侵和要立即处理的新告警。', 'Intrusions and new alerts to fix now.', '침입과 즉시 처리할 새 경고.', '侵入と、今すぐ対応する新しいアラート。'],

  noBackup: ['还没有备份', 'No backup yet', '아직 백업이 없습니다', 'バックアップはまだありません'],
  lastBackup: ['上次备份', 'Last backup', '마지막 백업', '前回のバックアップ'],
  make: ['备份', 'Back up', '백업하기', 'バックアップする'],
  making: ['正在备份', 'Backing up', '백업 중', 'バックアップ中'],
  makeSub: ['一个加密文件，装着设置、记录和服务器的登录钥匙。', 'One encrypted file with the settings, the records and the login keys of your servers.', '설정, 기록, 서버 로그인 키를 담은 암호화 파일 하나입니다.', '設定、記録、サーバーのログイン用の鍵が入った、暗号化されたファイル 1 つです。'],
  filePass: ['给备份设一个口令，至少 10 个字符', 'Choose a password for the backup, 10 characters or more', '백업 암호 정하기 (10자 이상)', 'バックアップのパスワードを決める（10 文字以上）'],
  again: ['再输一遍', 'The same again', '다시 입력', 'もう一度入力'],
  filePassNote: ['忘了没法找回。拿到文件和口令的人，能用 KYUU 的账号登录你的服务器。开了拦截的，还能改防火墙。', 'Nobody can recover it. With the file and the password, somebody can log in to your servers with the accounts of KYUU, and change the firewall where blocking is on.', '잊으면 복구할 수 없습니다. 파일과 암호를 가진 사람은 KYUU의 계정으로 서버에 로그인할 수 있고, 차단을 켠 서버에서는 방화벽도 바꿀 수 있습니다.', '忘れると復元できません。ファイルとパスワードを手に入れた人は、KYUU のアカウントでサーバーにログインでき、ブロックを有効にしたサーバーではファイアウォールも変更できます。'],
  vaultPass: ['KYUU 的口令', 'Passphrase of KYUU', 'KYUU 암호', 'KYUU のパスフレーズ'],
  newVaultPass: ['给这台电脑上的 KYUU 设一个口令', 'Choose a passphrase for KYUU on this computer', '이 컴퓨터의 KYUU 암호 정하기', 'このコンピューターの KYUU のパスフレーズを決める'],
  differ: ['两次输入的不一样', 'The two entries differ', '두 입력이 서로 다릅니다', '2 回の入力が一致しません'],
  ready: ['备份好了', 'The backup is ready', '백업이 준비됐습니다', 'バックアップができました'],
  download: ['下载（{size}）', 'Download ({size})', '내려받기 ({size})', 'ダウンロード（{size}）'],
  later: ['先不下载', 'Not now', '나중에', 'あとで'],
  notTaken: ['备份还没下载', 'The backup is not downloaded yet', '백업을 아직 내려받지 않았습니다', 'バックアップはまだダウンロードされていません'],
  until: ['{time} 前下载，过后会删掉。', 'Download it before {time}. Then it is deleted here.', '{time}까지 내려받으세요. 이후 삭제됩니다.', '{time} までにダウンロードします。その後は削除されます。'],
  readySub: ['一小时内下载，别和口令放在一起。', 'Download it within an hour, and keep the password somewhere else.', '한 시간 안에 내려받고, 암호는 다른 곳에 보관하세요.', '1 時間以内にダウンロードし、パスワードは別の場所に保管します。'],

  restore: ['从备份恢复', 'Restore a backup', '백업에서 복원', 'バックアップから復元'],
  restoreSub: ['换电脑，或者数据坏了的时候用。', 'For a new computer, or when the data is broken.', '컴퓨터를 바꾸거나 데이터가 손상됐을 때 사용합니다.', 'コンピューターを替えるときや、データが壊れたときに使います。'],
  file: ['备份文件', 'Backup file', '백업 파일', 'バックアップファイル'],
  filePassOld: ['备份的口令', 'Password of the backup', '백업 암호', 'バックアップのパスワード'],
  openIt: ['打开', 'Open', '열기', '開く'],
  opening: ['正在打开', 'Opening', '여는 중', '開いています'],
  replace: ['换成这份备份', 'Use this backup', '이 백업으로 바꾸기', 'このバックアップに切り替える'],
  made: ['备份时间', 'Made', '백업 시각', '作成日時'],
  servers: ['服务器', 'Servers', '서버', 'サーバー'],
  version: ['KYUU 版本', 'KYUU version', 'KYUU 버전', 'KYUU のバージョン'],
  replaceSub: ['KYUU 会重新启动。现在的数据会挪到旁边的文件夹，不会删。', 'KYUU starts again. The data of today moves to a folder next to it and is not deleted.', 'KYUU가 다시 시작됩니다. 지금 데이터는 옆 폴더로 옮겨지며 삭제되지 않습니다.', 'KYUU が再起動します。今のデータは隣のフォルダーに移り、削除されません。'],
  restored: ['已恢复', 'Restored', '복원했습니다', '復元しました'],
  restoredSub: ['换下来的数据在这里', 'The data from before is here', '이전 데이터 위치', '以前のデータの場所'],
  sameMode: ['工作模式还是“{mode}”', 'The working mode is still {mode}', '작업 모드는 그대로 ‘{mode}’입니다', '動作モードは「{mode}」のままです'],
  asksFirst: ['还是先问你再拦', 'KYUU still asks you before it blocks', '여전히 먼저 물어본 뒤 차단합니다', '今まで通り、確認してからブロックします'],
  notRestored: ['没恢复成，数据没有变', 'Not restored. The data did not change', '복원하지 못했습니다. 데이터는 그대로입니다', '復元できませんでした。データは変わっていません'],

  window: ['关掉窗口后继续防护', 'Keep protecting after the window closes', '창을 닫아도 계속 보호', 'ウインドウを閉じても防御を続ける'],
  windowSub: ['KYUU 留在屏幕上方的菜单栏里。', 'KYUU stays in the menu bar at the top of the screen.', 'KYUU가 화면 위쪽 메뉴 막대에 남습니다.', 'KYUU は画面上部のメニューバーに残ります。'],
  login: ['登录电脑时打开', 'Open when you log in to the computer', '컴퓨터에 로그인할 때 열기', 'コンピューターへのログイン時に開く'],
  loginSub: ['登录后自动开始防护。', 'Protection starts when you log in.', '로그인하면 보호가 시작됩니다.', 'ログインすると防御が始まります。'],
  ping: ['KYUU 停了，让别的服务通知你', 'Let another service tell you when KYUU stops', 'KYUU가 멈추면 다른 서비스가 알려 주기', 'KYUU が止まったら別のサービスから知らせる'],
  pingSub: ['KYUU 每 5 分钟向一个监测服务报到。没报到，那边就会通知你。', 'KYUU calls a monitoring service every 5 minutes. When the calls stop, the service tells you.', 'KYUU가 5분마다 모니터링 서비스에 신호를 보냅니다. 신호가 끊기면 서비스가 알려 줍니다.', 'KYUU が 5 分ごとに監視サービスへ合図を送ります。合図が途切れると、サービスが知らせます。'],
  pingWhere: ['在 Healthchecks、Uptime Kuma 这类服务里新建一个监测，把它给的网址填进来。', 'Create a check in a service such as Healthchecks or Uptime Kuma, and enter the address it gives you.', 'Healthchecks나 Uptime Kuma 같은 서비스에서 모니터를 만들고, 받은 주소를 입력합니다.', 'Healthchecks や Uptime Kuma などのサービスで監視を作り、表示されたアドレスを入力します。'],
  pingAddress: ['监测服务给的网址', 'Address from the monitoring service', '모니터링 서비스가 준 주소', '監視サービスのアドレス'],
  pingSet: ['设置', 'Set up', '설정', '設定'],
  pingEnd: ['不再报到', 'Stop the calls', '신호 중지', '合図をやめる'],
  pingOk: ['在报到', 'Calling', '신호 보내는 중', '合図を送信中'],
  pingFailed: ['上次没报到成', 'The last call failed', '마지막 신호 실패', '前回の合図は失敗'],
  noPing: ['停了不会有人通知', 'Nobody hears when it stops', '멈춰도 알림이 없습니다', '止まっても知らせはありません'],
  pingTry: ['试一次并保存', 'Try it and save', '시험해 보고 저장', '試して保存'],
  trying: ['正在试', 'Trying', '시험 중', '試しています'],

  'p:stopped': ['KYUU 关了 {long}', 'KYUU was off for {long}', 'KYUU가 {long} 동안 꺼져 있었습니다', 'KYUU は {long} 停止していました'],
  'p:crashed': ['KYUU 意外停了 {long}', 'KYUU ended unexpectedly and was off for {long}', 'KYUU가 예기치 않게 멈춰 {long} 동안 꺼져 있었습니다', 'KYUU が予期せず終了し、{long} 停止していました'],
  'p:slept': ['电脑睡了 {long}', 'The computer slept for {long}', '컴퓨터가 {long} 동안 잠자기 상태였습니다', 'コンピューターが {long} スリープしていました'],
  unwatched: ['这段时间没有防护', 'Nothing was protected during that time', '그동안 보호되지 않았습니다', 'その間は防御していませんでした'],
};
const say = (t, key, v) => fill(T[key][t.at], v);

const shell = () => document.documentElement.dataset; // the window of the Mac app writes its state here
const inApp = () => shell().shell === 'mac';

// A length of time in its largest fitting unit.
function long(t, { from, to }) {
  const min = Math.max(1, Math.round((new Date(to) - new Date(from)) / 6e4));
  const [size, unit] = min < 90 ? [1, 'minute'] : min < 2880 ? [60, 'hour'] : [1440, 'day'];
  return new Intl.NumberFormat(t.lang.tag, { style: 'unit', unit, unitDisplay: 'long' }).format(Math.round(min / size));
}
export function size(t, n) {
  const [by, unit] = n < 1e6 ? [1e3, 'kilobyte'] : n < 1e9 ? [1e6, 'megabyte'] : [1e9, 'gigabyte'];
  return new Intl.NumberFormat(t.lang.tag, { style: 'unit', unit, maximumFractionDigits: n / by < 10 ? 1 : 0 }).format(n / by);
}
export const day = (t, at) => new Intl.DateTimeFormat(t.lang.tag, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(at));

const clock = (t, at) => new Intl.DateTimeFormat(t.lang.tag, { timeStyle: 'short' }).format(new Date(at));
// The window of the Mac app asks where the file goes: it says itself when that is done.
const fetchIt = (t, b) => html`<a class="btn" href="/api/v1/upkeep/backup/${b.id}${inApp() ? '?asks' : ''}" download="${b.name}" autofocus>${say(t, 'download', { size: size(t, b.size) })}</a>`;

/* ---------- The parts ---------- */
// What a message can be about, and the channels that the page can set.
const KINDS = ['intrusions', 'urgent', 'approvals'];
const CHANNELS = { ntfy: 'ntfy', telegram: 'Telegram', discord: 'Discord', slack: 'Slack', teams: 'Teams', email: '' };
const channel = (t, kind) => (kind === 'email' ? say(t, 'email') : CHANNELS[kind] || kind);
export const pill = (tone, text, turning) => html`<span class="pill ${tone}">${turning ? icon('again', 14, 2.2, 'turn') : ''}${text}</span>`;
// What a part says about itself in one mark and a few words.
const STATE = {
  notify: ({ t, when }, { notify: n }) => (n.failed ? ['soon', say(t, 'notSent')]
    : !n.kind && !n.others.length ? ['', say(t, 'noNotify')]
      : n.kind && !KINDS.some((x) => n[x]) ? ['', say(t, 'nothing')]
        : ['good', say(t, 'to', { where: [n.kind, ...n.others].filter(Boolean).map((x) => channel(t, x)).join(', ') }), n.at && when(n.at)]),
  digest: digestState,
  release: ({ t, when }, u) => (u.release ? ['soon', say(t, 'newer', { v: u.release.version })]
    : u.releases === null ? ['', say(t, 'unset')]
      : !u.releases ? ['', say(t, 'off')]
        : u.checked_at ? ['good', say(t, 'latest'), when(u.checked_at)] : ['', say(t, 'on')]),
  compare: ({ t, when }, u) => (u.comparing ? ['', say(t, 'comparing')]
    : u.compare === null ? ['', say(t, 'unset')]
      : !u.compare ? ['', say(t, 'off')]
        : u.compare_failed ? ['soon', say(t, 'compareFailed')]
          : u.exposed_at ? ['good', say(t, 'compared'), when(u.exposed_at)] : ['', say(t, 'on')]),
  backup: ({ t, when }, u) => (waits(u) ? ['soon', say(t, 'notTaken')] : u.backup_at ? ['good', say(t, 'lastBackup'), when(u.backup_at)] : ['', say(t, 'noBackup')]),
  alive: ({ t }, u) => (u.pause?.why === 'crashed' ? ['soon', say(t, 'p:crashed', { long: long(t, u.pause) })]
    : u.ping_failed ? ['soon', say(t, 'pingFailed')]
      : u.ping ? ['good', say(t, 'pingOk')]
        : ['', say(t, 'noPing')]),
  space: spaceState,
};
const waits = (u) => u.backup && !u.backup.taken;
const SIGNS = { notify: 'alerts', digest: 'mail', release: 'up', compare: 'box', backup: 'archive', alive: 'power', space: 'db' };
const spot = (k, part) => {
  const [tone, text, at] = STATE[part](k, k.d.upkeep);
  return html`<a class="spot" href="#settings/${part}"><span class="spot-top">${badge(SIGNS[part], tone)}${icon('chev', 18, 2, 'chev')}</span><b>${say(k.t, part)}</b><span class="muted">${[text, at].filter(Boolean).join(' · ')}</span></a>`;
};
// One of several values. what is the data-upkeep of the buttons, up to their value.
const pick = (k, what, now, values) => html`<div class="segs">${values.map(([v, is, name]) => html`<button class="seg" data-upkeep="${what}:${v}" aria-pressed="${now === is}"${k.d.upkeep.here ? '' : ' disabled'}>${say(k.t, name)}</button>`)}</div>`;
export const toggle = (k, what, on) => pick(k, what, on, [['1', true, 'on'], ['0', false, 'off']]);
const pace = (k, what, now) => pick(k, what, now, [60, 360, 1440].map((n) => [n, n, `e${n}`]));
const shellToggle = (k, what) => html`<div class="segs">${['on', 'off'].map((v) => html`<button class="seg" data-shell="${what}-${v}" aria-pressed="${shell()[what] === v}">${say(k.t, v)}</button>`)}</div>`;
export const line = (ic, title, sub, right, tone = '') => html`<section class="card c12 setting">${badge(ic, tone)}<div><h2>${title}</h2>${sub}</div>${right}</section>`;
export const muted = (text) => (text ? html`<p class="muted">${text}</p>` : '');
// What a restore left as it was, because the backup lets KYUU do more by itself.
const stays = (k, r) => html`${muted(r.mode && say(k.t, 'sameMode', { mode: k.t(k.modes().find((m) => m.mode === r.mode)?.key || 'mWatch') }))}${muted(r.asks_first && say(k.t, 'asksFirst'))}`;
export const act = (k, what, label, cls = 'btn small', busy = false) => (k.d.upkeep.here ? html`<button class="${cls}" data-upkeep="${what}" aria-disabled="${busy}">${label}</button>` : '');

const DRAW = {
  notify(k) {
    const { t, d: { upkeep: { here, notify: n } } } = k;
    const [tone, text] = STATE.notify(k, k.d.upkeep);
    const sent = n.at && say(t, 'lastSent', { time: k.when(n.at) });
    const now = n.kind && line('alerts', say(t, 'to', { where: channel(t, n.kind) }), html`${tone === 'good' ? '' : html`<p>${pill(tone, text)}</p>`}${muted(sent)}`, act(k, 'unnotify', say(t, 'endNotify'), 'btn small quiet'), tone);
    const others = n.others.length > 0 && line('file', n.others.map((x) => channel(t, x)).join(', '), muted(say(t, 'inFile')), '', 'good');
    const about = n.kind && html`${line('intrusions', say(t, 'nIntrusions'), '', toggle(k, 'intrusions', n.intrusions))}${line('warn', say(t, 'nUrgent'), '', toggle(k, 'urgent', n.urgent))}${line('ask', say(t, 'nApprovals'), '', toggle(k, 'approvals', n.approvals))}`;
    const way = (x) => html`<div><h3>${icon(x === 'ntfy' ? 'alerts' : x === 'email' ? 'mail' : 'chat', 22)}${channel(t, x)}${x === n.kind ? pill('good', say(t, 'inUse')) : ''}</h3><p>${say(t, `s:${x}`)}</p><div class="acts-line"><button class="btn small quiet" data-upkeep="notify:${x}">${say(t, x === n.kind ? 'change' : 'pingSet')}</button></div></div>`;
    const ways = here && html`<section class="card c12 ask-once"><h2>${say(t, 'where')}</h2>${muted(say(t, n.minimal ? 'whatLess' : 'whatFull'))}<div class="ways">${Object.keys(CHANNELS).map(way)}</div></section>`;
    const mac = inApp() && line('web', say(t, 'onMac'), muted(say(t, 'onMacSub')), shellToggle(k, 'notices'));
    return html`${now || ''}${others || ''}${about || ''}${ways || ''}${mac || ''}`;
  },
  digest: digestPart,
  release(k) {
    const { t, d: { upkeep: u } } = k;
    const news = u.release;
    const top = news
      ? line('up', say(t, 'newer', { v: news.version }), html`${muted(say(t, 'using', { v: u.version }))}${news.security ? html`<p>${pill('soon', say(t, 'security'))}</p>` : ''}`, html`<a class="btn" href="${news.url}" target="_blank" rel="noopener noreferrer">${say(t, 'notes')}</a>`, 'soon')
      : line('up', say(t, 'using', { v: u.version }), muted(u.checked_at ? `${say(t, 'latest')} · ${k.when(u.checked_at)}` : ''), act(k, 'look', say(t, 'look'), 'btn small quiet'), u.checked_at ? 'good' : '');
    return html`${top}${line('again', say(t, 'daily'), muted(say(t, 'dailyCost')), toggle(k, 'releases', u.releases))}`;
  },
  compare(k) {
    const { t, d: { upkeep: u } } = k;
    const last = (at) => muted(at && say(t, 'lastTime', { time: k.when(at) }));
    const [tone, text] = STATE.compare(k, u);
    const now = u.compare ? line('box', text, '', u.comparing ? icon('again', 24, 2, 'turn') : act(k, 'compare', say(t, 'compareNow'), 'btn small quiet'), tone) : '';
    const paces = u.compare ? html`${line('globe', say(t, 'exposed'), html`${muted(say(t, 'exposedSub'))}${last(u.exposed_at)}`, pace(k, 'exposed_every', u.exposed_every))}
      ${line('lock', say(t, 'rest'), html`${muted(say(t, 'restSub'))}${last(u.compared_at)}`, pace(k, 'compare_every', u.compare_every))}
      ${line('alerts', say(t, 'unfixed'), muted(say(t, 'unfixedSub')), toggle(k, 'unfixed', u.unfixed))}` : '';
    return html`${now}${paces}${line('again', say(t, 'flawsOn'), html`${muted(say(t, 'flawsCost'))}${muted(say(t, 'everyTime'))}`, toggle(k, 'compared', u.compare))}`;
  },
  backup(k) {
    const { t, d: { upkeep: u } } = k;
    const back = u.restored && line(u.restored.kept ? 'check' : 'warn', say(t, u.restored.kept ? 'restored' : 'notRestored'),
      u.restored.kept ? html`${stays(k, u.restored)}${muted(say(t, 'restoredSub'))}<pre class="mono">${u.restored.kept}</pre>` : '', '', u.restored.kept ? 'good' : 'soon');
    const [tone, text, at] = STATE.backup(k, u);
    const wait = waits(u) && line('archive', text, muted(say(t, 'until', { time: clock(t, u.backup.until) })), u.here && fetchIt(t, u.backup), tone);
    return html`${back || ''}${wait || line('archive', at ? `${text} · ${at}` : text, muted(say(t, 'makeSub')), act(k, 'backup', say(t, 'make'), 'btn'), tone)}
      ${line('undo', say(t, 'restore'), muted(say(t, 'restoreSub')), act(k, 'restore', say(t, 'restore'), 'btn quiet'))}`;
  },
  alive(k) {
    const { t, d: { upkeep: u } } = k;
    const gap = u.pause && line('power', say(t, `p:${u.pause.why}`, { long: long(t, u.pause) }), muted(`${day(t, u.pause.from)} – ${day(t, u.pause.to)} · ${say(t, 'unwatched')}`), '', u.pause.why === 'crashed' ? 'soon' : 'miss');
    const app = inApp() && html`${line('web', say(t, 'window'), muted(say(t, 'windowSub')), shellToggle(k, 'background'))}${line('power', say(t, 'login'), muted(say(t, 'loginSub')), shellToggle(k, 'login'))}`;
    const state = u.ping ? html`<p>${u.ping_failed ? pill('soon', say(t, 'pingFailed')) : pill('good', [say(t, 'pingOk'), u.ping_at && k.when(u.ping_at)].filter(Boolean).join(' · '))}</p>` : '';
    return html`${gap || ''}${app || ''}${line('bolt', say(t, 'ping'), html`${muted(say(t, 'pingSub'))}${state}`, u.ping ? act(k, 'unping', say(t, 'pingEnd'), 'btn small quiet') : act(k, 'ping', say(t, 'pingSet')))}`;
  },
  space: spacePart,
};
const PARTS = Object.keys(DRAW);
export const settingsTrail = ({ t }, [part]) => (PARTS.includes(part) ? [say(t, part)] : []);
export function settingsPage(k, [part], words) {
  const { t, d } = k;
  const far = d.upkeep.here ? '' : html`<p class="muted c12">${say(t, 'elsewhere')}</p>`;
  return PARTS.includes(part) ? html`<div class="grid">${far}${DRAW[part](k, words)}</div>` : html`<div class="grid">${far}${line(k.ui.habit === 'type' ? 'prompt' : 'pointer', habitName(t), muted(habitSub(t, k.ui)), habitChoice(t, k.ui))}<div class="spots c12">${PARTS.map((p) => spot(k, p))}</div></div>`;
}

/* ---------- On other pages ---------- */
// What the person decides once. Known flaws need a server.
export function upkeepAsks(k) {
  const { t, d } = k;
  const u = d.upkeep;
  if (!u?.here || d.intrusion) return '';
  const ask = (ic, what, title, cost) => html`<div><h3>${icon(ic, 22)}${say(t, title)}</h3><p>${say(t, cost)}</p><div class="acts-line"><button class="btn small" data-upkeep="${what}:1">${say(t, 'turnOn')}</button><button class="btn small quiet" data-upkeep="${what}:0">${say(t, 'notNow')}</button></div></div>`;
  const open = [
    u.notify.ask && d.servers.length > 0 && html`<div><h3>${icon('alerts', 22)}${say(t, 'tell')}</h3><p>${say(t, 'tellSub')}</p><div class="acts-line"><a class="btn small" href="#settings/notify">${say(t, 'pingSet')}</a><button class="btn small quiet" data-upkeep="unnotify">${say(t, 'notNow')}</button></div></div>`,
    u.releases === null && ask('up', 'releases', 'daily', 'dailyCost'),
    u.compare === null && d.servers.length > 0 && ask('box', 'compared', 'flaws', 'flawsCost'),
  ].filter(Boolean);
  return open.length ? html`<section class="card c12 ask-once"><h2>${say(t, 'choose')}</h2><div class="ways">${open}</div></section>` : '';
}
// One line each for what a person should hear about without looking for it.
export function upkeepNews(k) {
  const { t, d } = k;
  const u = d.upkeep;
  if (!u) return '';
  const news = [
    u.disk_low && ['space', [diskLow(t)]],
    u.notify.failed && ['notify', [say(t, 'notify'), say(t, 'notSent')]],
    u.release && ['release', [say(t, 'newer', { v: u.release.version }), u.release.security && say(t, 'security')]],
    u.pause && ['alive', [say(t, `p:${u.pause.why}`, { long: long(t, u.pause) }), k.when(u.pause.to)]],
    u.restored && ['backup', [say(t, u.restored.kept ? 'restored' : 'notRestored'), k.when(u.restored.at)]],
  ].filter(Boolean);
  return news.map(([part, words]) => html`<a class="gaps c12" href="#settings/${part}">${icon(SIGNS[part], 16)}${words.filter(Boolean).join(' · ')}${icon('chev', 16)}</a>`);
}
// Software that nobody has compared yet, on the page of its server. '' where the page cannot start that.
export function compareHere(t, d) {
  const u = d.upkeep;
  if (!u?.here) return '';
  if (u.comparing) return html`<p>${pill('', say(t, 'comparing'), true)}</p>`;
  return html`${u.compare_failed ? muted(say(t, 'compareFailed')) : ''}<button class="btn small" data-upkeep="compare">${say(t, 'compareNow')}</button>`;
}

// What the button of compareHere asks the server for: a path and a body.
export const comparing = () => ['upkeep/compare', {}];

/* ---------- What the buttons do ---------- */
// send posts a change and shows the new data on the page. show draws the page, with new data when there is some. words says
// why something failed.
export function createSettings(box, { send, show: redraw, words }) {
  let t;
  let d;
  let view = ''; // a key of FORM, or '' while the dialog is closed or belongs to a question
  let kind = ''; // the channel of the forms notify and sent

  const secret = (name, label, rest = '') => html`<label><span>${say(t, label)}</span><input name="${name}" type="password" autocomplete="off" required ${rest}></label>`;
  // The vault of KYUU, when it is locked. A new one gets its passphrase twice.
  const vault = (fresh) => (d.upkeep.passphrase === 'old' ? secret('passphrase', 'vaultPass')
    : fresh && d.upkeep.passphrase === 'new' ? html`${secret('passphrase', 'newVaultPass')}${secret('same', 'again')}` : '');
  const foot = (label) => html`<p class="bad" role="alert" data-why hidden></p><div><button class="btn">${say(t, label)}</button><button type="button" class="btn quiet" data-act="close">${t('cancel')}</button></div>`;
  const facts = (list) => html`<ul class="rows">${list.map(([name, value]) => html`<li class="row"><span class="grow">${name}</span><b class="num">${value}</b></li>`)}</ul>`;

  const FORM = {
    backup: () => html`<h2>${say(t, 'make')}</h2><p class="muted">${say(t, 'makeSub')}</p>
      <section>${secret('password', 'filePass', html`minlength="10" autofocus`)}${secret('same', 'again')}<p class="muted">${say(t, 'filePassNote')}</p>${vault()}</section>${foot('make')}`,
    ready() {
      return html`<h2 class="ok">${icon('okRing', 26, 2)} ${say(t, 'ready')}</h2><p class="muted">${say(t, 'readySub')}</p><div>${fetchIt(t, d.upkeep.backup)}<button type="button" class="btn quiet" data-act="close">${say(t, 'later')}</button></div>`;
    },
    restore: () => html`<h2>${say(t, 'restore')}</h2><p class="muted">${say(t, 'restoreSub')}</p>
      <section><label><span>${say(t, 'file')}</span><input name="file" type="file" required autofocus></label>${secret('password', 'filePassOld')}</section>${foot('openIt')}`,
    replace() {
      const o = d.upkeep.opened;
      return html`<h2>${say(t, 'replace')}</h2>${facts([[say(t, 'made'), day(t, o.made)], [say(t, 'servers'), o.servers], [say(t, 'version'), o.version]])}
        <p class="muted">${say(t, 'replaceSub')}</p><section>${vault(o.secrets)}</section>${foot('replace')}`;
    },
    ping: () => html`<h2>${say(t, 'ping')}</h2><p class="muted">${say(t, 'pingWhere')}</p>
      <section><label><span>${say(t, 'pingAddress')}</span><input name="url" type="url" autocomplete="off" autocapitalize="off" spellcheck="false" required autofocus></label>${vault(true)}</section>${foot('pingTry')}`,
    notify: () => html`<h2>${say(t, 'to', { where: channel(t, kind) })}</h2><p class="muted">${say(t, `h:${kind}`)}</p><section>${FIELDS[kind]?.() ?? hook()}${vault(true)}</section>${foot('tryIt')}`,
    sent: () => html`<h2 class="ok">${icon('okRing', 26, 2)} ${say(t, 'sentIt')}</h2><p class="muted">${say(t, 'sentSub', { where: channel(t, kind) })}</p><div><button type="button" class="btn" data-act="close" autofocus>${say(t, 'gotIt')}</button><button type="button" class="btn quiet" data-act="again">${say(t, 'notGot')}</button></div>`,
  };
  const typed = (name, label, rest = '') => html`<label><span>${say(t, label)}</span><input name="${name}" autocomplete="off" autocapitalize="off" spellcheck="false" ${rest}></label>`;
  const hook = () => typed('secret', 'hookUrl', html`type="url" required autofocus`);
  const FIELDS = {
    // Whoever guesses the name reads along.
    ntfy: () => typed('secret', 'topic', html`value="kyuu-${[...crypto.getRandomValues(new Uint8Array(10))].map((n) => 'abcdefghjkmnpqrstuvwxyz23456789'[n % 31]).join('')}" required autofocus`),
    telegram: () => html`${secret('secret', 'botToken', html`autofocus`)}${typed('to', 'chatId', html`required`)}`,
    email: () => html`${typed('to', 'mailbox', html`type="email" required autofocus`)}${secret('secret', 'appPass')}<div data-server hidden>${typed('server', 'mailServer', html`placeholder="smtp.example.com:465"`)}</div>`,
  };
  function show(next) {
    view = next;
    put(box, html`<form>${FORM[view]()}</form>`);
    if (!box.open) {
      showDialog(box, () => {
        if (view === 'replace') send('upkeep/drop', {}).catch(console.warn);
        view = '';
      });
    }
    box.querySelector('[autofocus]')?.focus();
  }
  const SEND = {
    backup: ({ password, passphrase }) => send('upkeep/backup', { password, passphrase }),
    restore: ({ password, file }) => {
      const form = new FormData(); // the password has to come first
      form.append('password', password);
      form.append('file', file);
      return send('upkeep/open', form);
    },
    replace: ({ passphrase }) => send('upkeep/restore', { passphrase }),
    ping: ({ url, passphrase }) => send('upkeep/ping', { url, passphrase }),
    notify: (typed) => send('upkeep/notify', { kind, lang: t.lang.id, ...typed }),
  };
  const NEXT = { backup: 'ready', restore: 'replace', notify: 'sent' };
  const WAIT = { backup: 'making', restore: 'opening', replace: 'opening', ping: 'trying', notify: 'sending' };

  // What was typed stays when something fails.
  box.addEventListener('submit', async (e) => {
    if (!view) return;
    e.preventDefault();
    const { same, ...typed } = Object.fromEntries(new FormData(e.target));
    const was = view;
    const current = sameDialog(box);
    const button = box.querySelector('.btn');
    const why = box.querySelector('[data-why]');
    const trouble = (text) => {
      why.textContent = text;
      why.hidden = !text;
    };
    if (button.disabled) return;
    if (same !== undefined && same !== (was === 'backup' ? typed.password : typed.passphrase)) {
      trouble(say(t, 'differ'));
      return;
    }
    trouble('');
    const label = button.textContent;
    button.disabled = true;
    put(button, html`${icon('again', 18, 2, 'turn')}${say(t, WAIT[was])}`);
    try {
      const next = await SEND[was]({ passphrase: '', ...typed });
      if (!current()) return;
      d = next;
    } catch (err) {
      console.warn(err);
      if (!current()) return;
      trouble(words(err.code));
      if (err.code === 'need_smtp') box.querySelector('[data-server]').hidden = false;
      put(button, label);
      button.disabled = false;
      return;
    }
    if (NEXT[was]) {
      show(NEXT[was]);
      return;
    }
    view = '';
    box.close();
  });
  box.addEventListener('click', (e) => {
    if (!view) return;
    // A click on the link starts the download, and the page then says whether the file arrived.
    if (e.target.closest('[data-act="close"], a[download]')) box.close();
    else if (e.target.closest('[data-act="again"]')) show('notify');
  });

  const post = (path, body) => send(`upkeep/${path}`, body);
  const more = { ...spaceButtons(box, { send, show: redraw }), ...digestButtons({ send, show: redraw }) };
  const NOW = {
    releases: (v) => post('choose', { releases: v === '1' }),
    compared: (v) => post('choose', { compare: v === '1' }),
    exposed_every: (v) => post('choose', { exposed_every: Number(v) }),
    compare_every: (v) => post('choose', { compare_every: Number(v) }),
    unfixed: (v) => post('choose', { unfixed: v === '1' }),
    look: () => post('release', {}),
    compare: () => post('compare', {}),
    unping: () => post('ping', { url: '' }),
    unnotify: () => post('notify', {}),
    ...Object.fromEntries(KINDS.map((name) => [name, (v) => {
      const { intrusions, urgent, approvals } = d.upkeep.notify;
      return post('notify/kinds', { intrusions, urgent, approvals, [name]: v === '1' });
    }])),
  };
  return {
    bind(nextT, nextD) { [t, d] = [nextT, nextD]; },
    // Runs the button with this data-upkeep. It opens the dialog, or changes something at once.
    async click(what) {
      const [name, value] = what.split(':');
      if (NOW[name]) await NOW[name](value);
      else if (more[name]) await more[name](value, t, d);
      else {
        if (name === 'notify') kind = value;
        show(name);
      }
    },
    // The Mac app has put the backup where the person wants it.
    saved: async () => d?.upkeep?.backup && post('taken', { id: d.upkeep.backup.id }),
  };
}
