// UI copy. Each entry is [zh, en, ko, ja].
export const LANGS = [
  { id: 'zh', tag: 'zh-CN', name: '中文' },
  { id: 'en', tag: 'en-US', name: 'English' },
  { id: 'ko', tag: 'ko-KR', name: '한국어' },
  { id: 'ja', tag: 'ja-JP', name: '日本語' },
];

const T = {
  // Navigation
  overview: ['总览', 'Overview', '개요', '概要'],
  intrusions: ['入侵', 'Intrusions', '침입', '侵入'],
  alerts: ['告警', 'Alerts', '경고', 'アラート'],
  assets: ['资产', 'Assets', '자산', '資産'],
  protection: ['防护', 'Protection', '보호', '防御'],
  chat: ['对话', 'Chat', '대화', 'チャット'],

  // Chrome
  language: ['语言', 'Language', '언어', '言語'],
  theme: ['深浅色', 'Light or dark', '밝기 모드', '表示モード'],

  // Status card
  heroIntrusion: ['发现入侵', 'Intrusion detected', '침입 감지', '侵入を検知'],
  heroIntrusionSub: [
    '有人用了 {host} 上的假密码',
    'Someone used the fake password planted on {host}',
    '누군가 {host}에 심어 둔 가짜 비밀번호를 사용했습니다',
    '{host} に置いた偽パスワードが使われました',
  ],
  heroRisk: ['{n} 个问题要尽快处理', '{n} problems need attention', '빨리 처리할 문제 {n}개', '早めに対応する問題が {n} 件'],
  heroRiskSub: ['没有发现入侵', 'No intrusion found', '침입은 발견되지 않았습니다', '侵入は見つかっていません'],
  heroSafe: ['一切正常', 'All clear', '모두 정상', 'すべて正常'],
  heroSafeSub: [
    '没有入侵，也没有要处理的问题',
    'No intrusion and nothing to fix',
    '침입도, 처리할 문제도 없습니다',
    '侵入も対応する問題もありません',
  ],
  handleNow: ['开始处理', 'Start response', '대응 시작', '対応を始める'],
  seeAlerts: ['去处理', 'Fix now', '처리하기', '対応する'],

  // Attack route
  attacker: ['攻击者', 'Attacker', '공격자', '攻撃者'],
  server: ['服务器', 'Server', '서버', 'サーバー'],
  touched: ['碰到诱饵', 'Hit a decoy', '미끼를 건드림', 'おとりに接触'],

  // Score
  score: ['安全分', 'Security score', '보안 점수', '安全スコア'],
  scoreLow: ['需要加固', 'Needs work', '보강 필요', '強化が必要'],
  scoreHigh: ['很好', 'Strong', '양호', '良好'],
  checked: ['已检查 {n}/6 项', '{n} of 6 checked', '6개 중 {n}개 점검', '6 項目中 {n} 項目を確認'],
  notChecked: ['未检查', 'Not checked', '점검 안 함', '未確認'],
  sixAreas: ['六项防护', 'Six areas', '6가지 보호 영역', '6 つの防御項目'],
  law1: ['密码和密钥', 'Passwords and keys', '비밀번호와 키', 'パスワードと鍵'],
  law2: ['对外入口', 'Public entry points', '외부 노출 지점', '外部への入口'],
  law3: ['管理员登录', 'Admin sign-in', '관리자 로그인', '管理者ログイン'],
  law4: ['内网隔离', 'Internal separation', '내부망 분리', '内部の分離'],
  law5: ['登录会话', 'Sign-in sessions', '로그인 세션', 'ログインセッション'],
  law6: ['容器权限', 'Container privileges', '컨테이너 권한', 'コンテナの権限'],

  // Urgency
  now: ['立即处理', 'Fix now', '즉시 처리', '今すぐ対応'],
  soon: ['尽快处理', 'Fix soon', '빨리 처리', '早めに対応'],
  later: ['有空处理', 'Fix later', '나중에 처리', '後で対応'],
  all: ['全部', 'All', '전체', 'すべて'],
  todo: ['先做这几件', 'Start here', '먼저 할 일', '最初にやること'],
  byServer: ['哪台服务器问题多', 'Problems by server', '서버별 문제', 'サーバー別の問題'],
  noAlerts: ['没有要处理的问题', 'Nothing to fix', '처리할 문제가 없습니다', '対応する問題はありません'],
  fix: ['修复命令', 'Fix', '수정 명령', '修正コマンド'],
  fixFirst: ['先做这一步', 'First', '먼저 할 일', '先にすること'],
  fixAfter: ['改完以后', 'Afterwards', '변경 후', '変更したあと'],
  confirm: ['确认能重新登录后运行。不运行的话，10 分钟后或服务器重启时自动恢复', 'Run after you can log in again. Otherwise the change is undone in 10 minutes or when the server restarts', '다시 로그인되는지 확인한 뒤 실행하세요. 실행하지 않으면 10분 뒤나 서버가 다시 시작될 때 원래대로 돌아갑니다', '再ログインできることを確認してから実行します。実行しないと 10 分後かサーバーの再起動時に元へ戻ります'],
  copy: ['复制', 'Copy', '복사', 'コピー'],
  copied: ['已复制', 'Copied', '복사됨', 'コピーしました'],
  rawName: ['技术名称', 'Technical name', '기술 명칭', '技術名'],
  number: ['编号', 'ID', '번호', '番号'],

  // Probes
  probes24: ['24 小时试探', 'Probes in 24 hours', '24시간 탐색 시도', '24 時間の探り'],
  probes7: ['7 天试探', 'Probes in 7 days', '7일 탐색 시도', '7 日間の探り'],
  probe: ['试探', 'Probes', '탐색 시도', '探り'],
  intrusion: ['入侵', 'Intrusion', '침입', '侵入'],
  times: ['{n} 次', '{n}', '{n}회', '{n} 回'],
  sources: ['来自哪里', 'Where from', '어디에서', 'どこから'],
  recent: ['最近动静', 'Recent activity', '최근 활동', '最近の動き'],
  now24: ['现在', 'Now', '지금', '現在'],
  h24: ['24 小时前', '24 h ago', '24시간 전', '24 時間前'],
  noIntrusion: ['没有入侵', 'No intrusion', '침입 없음', '侵入なし'],
  evUsed: ['用了假密码', 'Used the fake password', '가짜 비밀번호 사용', '偽パスワードを使用'],
  evTried: ['试探 {p}', 'Tried {p}', '{p} 탐색', '{p} を探索'],

  // Response steps
  steps: ['处理步骤', 'Response steps', '대응 순서', '対応手順'],
  step1: ['隔离 {host}', 'Isolate {host}', '{host} 격리', '{host} を隔離'],
  step2: ['封锁 {ip}', 'Block {ip}', '{ip} 차단', '{ip} をブロック'],
  step3: ['更换密码', 'Change passwords', '비밀번호 교체', 'パスワードを変更'],
  step4: ['检查登录记录', 'Review sign-ins', '로그인 기록 확인', 'ログイン履歴を確認'],

  // Decoys
  decoys: ['诱饵', 'Decoys', '미끼', 'おとり'],
  dEnv: ['假密码文件', 'Fake password file', '가짜 비밀번호 파일', '偽パスワードファイル'],
  dDoc: ['假运维文档', 'Fake admin notes', '가짜 운영 문서', '偽の運用メモ'],
  dWeb: ['假网页入口', 'Fake web page', '가짜 웹 페이지', '偽の Web ページ'],
  dUsed: ['被使用', 'Used', '사용됨', '使用された'],
  dQuiet: ['没人碰', 'Quiet', '조용함', '反応なし'],

  // Assets
  servers: ['服务器', 'Servers', '서버', 'サーバー'],
  sites: ['网址', 'Websites', '웹 주소', 'サイト'],
  openDoors: ['对外开放', 'Open to internet', '외부에 열림', '外部に公開'],
  internet: ['互联网', 'Internet', '인터넷', 'インターネット'],
  insideOnly: ['仅内部可用', 'Internal only', '내부 전용', '内部のみ'],
  running: ['运行中', 'Running', '실행 중', '稼働中'],
  assetMap: ['外面能看到什么', 'What the internet can see', '외부에서 보이는 것', '外から見えるもの'],
  hacked: ['被入侵', 'Intruded', '침입됨', '侵入された'],
  ok: ['正常', 'Healthy', '정상', '正常'],

  // Protection
  blocking: ['拦截方式', 'Blocking', '차단 방식', 'ブロック方法'],
  mWatch: ['只观察', 'Watch only', '관찰만', '監視のみ'],
  mAsk: ['先问我', 'Ask me first', '먼저 확인', '確認してから'],
  mAuto: ['自动拦截', 'Block automatically', '자동 차단', '自動ブロック'],
  waiting: ['等你确认', 'Waiting for you', '확인 대기', '確認待ち'],
  blocked: ['已拦截', 'Blocked', '차단됨', 'ブロック済み'],
  none: ['暂无', 'None', '없음', 'なし'],

  // Connection and empty states
  offline: ['连接断开', 'Disconnected', '연결 끊김', '接続が切れました'],
  noPage: ['没有这个页面', 'Page not found', '페이지가 없습니다', 'ページがありません'],
  noAlert: ['没有这条告警', 'Alert not found', '해당 경고가 없습니다', 'このアラートはありません'],
  alertGone: ['这条告警已处理', 'This alert is resolved', '이미 처리된 경고입니다', 'このアラートは対応済みです'],
  noServers: ['还没有服务器', 'No servers yet', '아직 서버가 없습니다', 'サーバーはまだありません'],
  firstCheck: ['正在做第一次体检', 'Running the first check', '첫 점검 진행 중', '最初の点検を実行中'],
  firstCheckFailed: ['第一次体检没有完成', 'The first check did not finish', '첫 점검을 완료하지 못했습니다', '最初の点検が完了しませんでした'],
  seeWhy: ['查看原因', 'See why', '원인 보기', '理由を見る'],
  auditAgain: ['再体检一次', 'Check again', '다시 점검', 'もう一度点検'],
  auditing: ['正在体检', 'Checking', '점검 중', '点検中'],
  levels: ['闯关', 'Levels', '스테이지', 'ステージ'],
  levelsSub: ['守住三台服务器，顺便学会 KYUU', 'Defend three servers and learn KYUU on the way', '서버 세 대를 지키며 KYUU를 배웁니다', 'サーバー 3 台を守りながら KYUU を覚えます'],
  play: ['开始闯关', 'Start playing', '시작하기', 'はじめる'],
  connect: ['接入你的服务器', 'Connect your server', '내 서버 연결하기', '自分のサーバーを接続'],
  connectSub: ['拿到第一份真实体检报告', 'Get your first real checkup report', '첫 번째 실제 점검 결과를 받습니다', '最初の本物の点検結果を受け取ります'],
  noScore: ['还没评分', 'No score yet', '아직 점수가 없습니다', 'スコアはまだありません'],
  unknownPlace: ['未知地区', 'Unknown', '알 수 없는 지역', '地域不明'],
  more: ['还有 {n} 个', '{n} more', '{n}개 더 보기', 'ほか {n} 件'],
  others: ['其他入侵', 'Other intrusions', '다른 침입', 'ほかの侵入'],
  readOnly: ['只读', 'Read only', '읽기 전용', '閲覧のみ'],
  chatOff: ['用这条命令启动后可以对话', 'Start KYUU with this command to chat', '이 명령으로 시작하면 대화할 수 있습니다', 'このコマンドで起動するとチャットできます'],
  seeFix: ['查看详情', 'See details', '자세히 보기', '詳細を見る'],
  aiNote: ['AI 说明', 'AI notes', 'AI 설명', 'AI の説明'],
  ticket: ['工单', 'Ticket', '티켓', 'チケット'],
  dKey: ['假云密钥', 'Fake cloud key', '가짜 클라우드 키', '偽のクラウドキー'],
  evDecoy: ['用了诱饵', 'Used a decoy', '미끼 사용', 'おとりを使用'],
  heroDecoySub: ['有人动了 {host} 上的诱饵', 'Someone used a decoy planted on {host}', '누군가 {host}에 심어 둔 미끼를 사용했습니다', '{host} に置いたおとりが使われました'],

  // Port names sent by the server
  'p:ssh': ['远程登录', 'Remote login', '원격 로그인', 'リモートログイン'],
  'p:web': ['网站', 'Website', '웹사이트', 'Web サイト'],
  'p:rdp': ['远程桌面', 'Remote desktop', '원격 데스크톱', 'リモートデスクトップ'],
  'p:share': ['文件共享', 'File sharing', '파일 공유', 'ファイル共有'],
  'p:winrm': ['远程管理', 'Remote management', '원격 관리', 'リモート管理'],
  'p:mail': ['邮件', 'Mail', '메일', 'メール'],
  'p:dns': ['域名解析', 'DNS', 'DNS', 'DNS'],

  // Blocking
  modeLimit: ['在 kyuu.yaml 里开启', 'Enable in kyuu.yaml', 'kyuu.yaml에서 켜기', 'kyuu.yaml で有効化'],
  askWatch: ['切到只观察，会撤掉 {n} 个拦截', 'Watch only drops {n} blocks', '관찰만으로 바꾸면 차단 {n}개가 취소됩니다', '監視のみにすると、ブロック {n} 件が取り消されます'],
  switchTo: ['切换', 'Switch', '전환', '切り替える'],
  cancel: ['取消', 'Cancel', '취소', 'キャンセル'],
  acSource: ['封锁 {x}', 'Block {x}', '{x} 차단', '{x} をブロック'],
  acPort: ['关上 {host} 的 {x} 端口', 'Close port {x} on {host}', '{host}의 {x} 포트 닫기', '{host} のポート {x} を閉じる'],
  acRate: ['限制 {host} 的 {x} 端口访问次数', 'Limit requests to port {x} on {host}', '{host}의 {x} 포트 요청 제한', '{host} のポート {x} のアクセス回数を制限'],
  acEgress: ['禁止 {host} 连接 {x}', 'Stop {host} from reaching {x}', '{host}의 {x} 연결 차단', '{host} から {x} への接続を禁止'],
  acChat: ['停用 {host} 上的 {x}', 'Disable {x} on {host}', '{host}의 {x} 비활성화', '{host} の {x} を無効化'],
  acKey: ['停用 AI 网关密钥 {x}', 'Disable AI gateway key {x}', 'AI 게이트웨이 키 {x} 비활성화', 'AI ゲートウェイのキー {x} を無効化'],
  acWaf: ['网站拦截规则：{x}', 'Website blocking rule: {x}', '웹사이트 차단 규칙: {x}', 'サイトのブロック規則：{x}'],
  acWafAny: ['网站拦截规则', 'Website blocking rule', '웹사이트 차단 규칙', 'サイトのブロック規則'],
  lifts: ['{time}自动解除', 'Lifts {time}', '{time} 자동 해제', '{time}に自動解除'],
  xExpired: ['已到期解除', 'Expired', '만료되어 해제됨', '期限切れで解除'],
  xLate: ['超时未确认', 'Approval timed out', '확인 시간 초과', '確認の期限切れ'],
  xDraft: ['只写了脚本，没有执行', 'Script written, not run', '스크립트만 작성, 실행 안 함', 'スクリプトのみ作成、未実行'],
  xDry: ['只演练，没有执行', 'Dry run, not applied', '모의 실행만 함', '予行のみ、未実行'],
  xRefused: ['安全规则不允许', 'Stopped by safety rules', '안전 규칙이 막음', '安全規則により中止'],
  xFailed: ['没有成功', 'Failed', '실패', '失敗'],

  // Why something is not possible
  noRuntime: ['拦截还没开启。在 kyuu.yaml 里把 enforcement.mode 设为 approve_only，再重启 KYUU。', 'Blocking is not set up. Set enforcement.mode to approve_only in kyuu.yaml, then restart KYUU.', '차단이 설정되지 않았습니다. kyuu.yaml에서 enforcement.mode를 approve_only로 설정하고 KYUU를 다시 시작하세요.', 'ブロックが未設定です。kyuu.yaml の enforcement.mode を approve_only にして、KYUU を再起動してください。'],
  noHost: ['{host} 上没有写入账号。在 {host} 上运行 kyuu-target-init.sh --enforce，在 kyuu.yaml 里填写 enforce_key_vault_ref，再重启 KYUU。', '{host} has no write account. Run kyuu-target-init.sh --enforce on {host}, set enforce_key_vault_ref in kyuu.yaml, then restart KYUU.', '{host}에 쓰기 계정이 없습니다. {host}에서 kyuu-target-init.sh --enforce를 실행하고, kyuu.yaml에 enforce_key_vault_ref를 설정한 뒤 KYUU를 다시 시작하세요.', '{host} に書き込み用アカウントがありません。{host} で kyuu-target-init.sh --enforce を実行し、kyuu.yaml に enforce_key_vault_ref を設定して、KYUU を再起動してください。'],
  noEdge: ['还没接入 Cloudflare。在 kyuu.yaml 的 cloudflare.waf 里填写 enabled、zone_id、waf_token_vault_ref 和 allowed_approvers，再重启 KYUU。', 'Cloudflare is not connected. Set enabled, zone_id, waf_token_vault_ref and allowed_approvers under cloudflare.waf in kyuu.yaml, then restart KYUU.', 'Cloudflare가 연결되지 않았습니다. kyuu.yaml의 cloudflare.waf에 enabled, zone_id, waf_token_vault_ref, allowed_approvers를 설정하고 KYUU를 다시 시작하세요.', 'Cloudflare に接続していません。kyuu.yaml の cloudflare.waf に enabled、zone_id、waf_token_vault_ref、allowed_approvers を設定して、KYUU を再起動してください。'],
  noLocalWaf: ['本机的网站拦截没有开启。在 kyuu.yaml 里把 enforcement.local_waf.enabled 设为 true，再重启 KYUU。', 'Website blocking on this machine is off. Set enforcement.local_waf.enabled to true in kyuu.yaml, then restart KYUU.', '이 컴퓨터의 웹사이트 차단이 꺼져 있습니다. kyuu.yaml에서 enforcement.local_waf.enabled를 true로 설정하고 KYUU를 다시 시작하세요.', 'このマシンのサイトのブロックが無効です。kyuu.yaml の enforcement.local_waf.enabled を true にして、KYUU を再起動してください。'],
  noModify: ['还不能修改网站规则。在 kyuu.yaml 里把 auto_defense.allow_waf_modify 设为 true，再重启 KYUU。', 'Website rules cannot be changed yet. Set auto_defense.allow_waf_modify to true in kyuu.yaml, then restart KYUU.', '아직 웹사이트 규칙을 변경할 수 없습니다. kyuu.yaml에서 auto_defense.allow_waf_modify를 true로 설정하고 KYUU를 다시 시작하세요.', 'サイトの規則はまだ変更できません。kyuu.yaml の auto_defense.allow_waf_modify を true にして、KYUU を再起動してください。'],
  noApprover: ['控制台没有批准网站规则的权限。在 kyuu.yaml 的 cloudflare.waf.allowed_approvers 里加上 {id}，再重启 KYUU。', 'The console may not approve website rules. Add {id} to cloudflare.waf.allowed_approvers in kyuu.yaml, then restart KYUU.', '콘솔에 웹사이트 규칙 승인 권한이 없습니다. kyuu.yaml의 cloudflare.waf.allowed_approvers에 {id}를 추가하고 KYUU를 다시 시작하세요.', 'コンソールにサイトの規則を承認する権限がありません。kyuu.yaml の cloudflare.waf.allowed_approvers に {id} を追加して、KYUU を再起動してください。'],
  notNow: ['现在不执行拦截。先把拦截方式切到“{mode}”。', 'Blocking is off right now. Switch it to “{mode}” first.', '지금은 차단을 실행하지 않습니다. 먼저 차단 방식을 “{mode}” 모드로 바꾸세요.', '現在、ブロックは実行されません。先にブロック方法を「{mode}」に切り替えてください。'],
  handled: ['这个动作已经处理过了。', 'This action was already handled.', '이미 처리된 조치입니다.', 'この操作は処理済みです。'],
  ruleChanged: ['规则按现在的设置变了，这一条没有执行。新的规则等你批准。', 'The rule changed under the current settings, so this one was not applied. The new rule needs your approval.', '현재 설정에 따라 규칙이 바뀌어 이 규칙은 적용하지 않았습니다. 새 규칙을 승인해 주세요.', '現在の設定で規則が変わったため、これは適用していません。新しい規則を承認してください。'],
  unconfirmed: ['结果还没确认，几分钟后再看。', 'Not confirmed yet. Check again in a few minutes.', '아직 결과가 확인되지 않았습니다. 몇 분 후 다시 확인하세요.', '結果はまだ確認できていません。数分後にもう一度確認してください。'],
  chatBusy: ['这次任务还在进行。', 'This task is still running.', '아직 작업이 진행 중입니다.', 'まだ作業中です。'],
  signIn: ['登录已过期，请重新登录。', 'Your session has expired. Sign in again.', '로그인이 만료되었습니다. 다시 로그인하세요.', 'ログインの有効期限が切れました。もう一度ログインしてください。'],

  // Chat: agents
  aLead: ['指挥', 'Lead', '총괄', '指揮'],
  aSurface: ['入口检查', 'Ports', '노출 점검', '公開範囲'],
  aIdentity: ['账号检查', 'Accounts', '계정 점검', 'アカウント'],
  aDeception: ['诱饵', 'Decoys', '미끼', 'おとり'],
  aForensics: ['取证', 'Evidence', '증거 수집', '証拠保全'],
  aResponse: ['处置', 'Response', '조치', '対処'],
  sIdle: ['待命', 'Standby', '대기', '待機中'],
  sWork: ['进行中', 'Working', '진행 중', '作業中'],
  sDone: ['完成', 'Done', '완료', '完了'],
  sFail: ['没完成', 'Incomplete', '미완료', '未完了'],
  sAsk: ['等你决定', 'Needs you', '결정 필요', '確認待ち'],

  gLead: ['正在分派任务', 'Assigning tasks', '작업 배정 중', '作業を割り当て中'],
  gSurface: ['正在看对外端口', 'Checking public ports', '외부 포트 확인 중', '公開ポートを確認中'],
  gIdentity: ['正在看账号和钥匙', 'Checking accounts and keys', '계정과 키 확인 중', 'アカウントと鍵を確認中'],
  gDeception: ['正在看诱饵', 'Checking decoys', '미끼 확인 중', 'おとりを確認中'],
  gResponse: ['正在准备处置', 'Preparing the response', '조치 준비 중', '対処を準備中'],
  gForensics: ['正在封存证据', 'Sealing evidence', '증거 봉인 중', '証拠を保全中'],

  // Chat: frame
  chats: ['对话记录', 'Chats', '대화 목록', 'チャット履歴'],
  newChat: ['新对话', 'New chat', '새 대화', '新しいチャット'],
  team: ['团队', 'Team', '팀', 'チーム'],
  teamOut: ['派出 {n} 个智能体', '{n} agents started', '에이전트 {n}개 투입', 'エージェント {n} 体を起動'],
  say: ['说说你想做什么', 'What do you need done?', '무엇을 할까요?', '何をしますか？'],
  send: ['发送', 'Send', '보내기', '送信'],
  stop: ['停止', 'Stop', '중지', '停止'],
  stopped: ['已停止。', 'Stopped.', '중지했습니다.', '停止しました。'],
  askAI: ['交给 AI 处理', 'Hand to AI', 'AI에게 맡기기', 'AI に任せる'],
  approve: ['批准', 'Approve', '승인', '承認'],
  reject: ['拒绝', 'Reject', '거절', '拒否'],
  undo: ['撤回', 'Undo', '되돌리기', '取り消す'],
  undone: ['已撤回', 'Undone', '되돌렸습니다', '取り消しました'],
  rejected: ['已拒绝', 'Rejected', '거절했습니다', '拒否しました'],
  canUndo: ['可以撤回', 'Can be undone', '되돌릴 수 있음', '取り消し可能'],
  aiEngine: ['使用的 AI', 'AI', '사용할 AI', '使用する AI'],
  aiReady: ['已安装', 'Installed', '설치됨', 'インストール済み'],
  aiSet: ['已设置', 'Set up', '설정됨', '設定済み'],
  aiMissing: ['未安装', 'Not installed', '설치 안 됨', '未インストール'],
  aiLocal: ['本机运行', 'Runs locally', '로컬 실행', 'ローカル実行'],
  aiKey: ['需要密钥', 'Needs a key', '키 필요', 'キーが必要'],
  aiApi: ['密钥接入', 'API key', 'API 키', 'API キー'],
  aiRules: ['固定规则', 'Built-in rules', '내장 규칙', '内蔵ルール'],
  aiNone: ['不用 AI', 'No AI', 'AI 미사용', 'AI なし'],

  // Chat: suggestions
  q1: ['检查所有服务器', 'Check all servers', '모든 서버 점검', 'すべてのサーバーを点検'],
  q2: ['哪个问题最急？', 'What is most urgent?', '가장 급한 문제는?', '一番急ぐ問題は？'],
  q3: ['有没有人入侵？', 'Has anyone broken in?', '침입이 있었나요?', '侵入された形跡は？'],
  q4: ['能修的先修', 'Fix what you can', '고칠 수 있는 것부터 수정', '直せるものから直して'],

  // Chat: what the team reports. The server sends these keys.
  cIntrAsk: ['{host} 被入侵了，帮我处理', '{host} was broken into. Handle it.', '{host}에 침입이 있었어요. 처리해 주세요', '{host} に侵入されました。対応して'],
  uDecoy: ['{ip} 用了 {file} 里的假密码', '{ip} used the fake password in {file}', '{ip}에서 {file}의 가짜 비밀번호를 사용했습니다', '{ip} が {file} の偽パスワードを使いました'],
  uLure: ['{ip} 碰了诱饵', '{ip} touched a decoy', '{ip}에서 미끼를 건드렸습니다', '{ip} がおとりに触れました'],
  uNet: ['检查了 {n} 个对外开放的端口', 'Checked {n} public ports', '외부에 열린 포트 {n}개를 점검했습니다', '公開ポート {n} 件を点検しました'],
  uAcc: ['检查了 {n} 台服务器的账号', 'Checked accounts on {n} servers', '서버 {n}대의 계정을 점검했습니다', 'サーバー {n} 台のアカウントを点検しました'],
  uTrap: ['布置了 {n} 个诱饵', '{n} decoys are in place', '미끼 {n}개가 설치되어 있습니다', 'おとりを {n} 個設置しています'],
  uNoTrap: ['还没有诱饵', 'No decoys yet', '아직 미끼가 없습니다', 'おとりはまだありません'],
  uSealed: ['证据已封存', 'Evidence is sealed', '증거를 봉인했습니다', '証拠を保全しました'],
  uNoSeal: ['没有取到证据', 'No evidence collected', '증거를 수집하지 못했습니다', '証拠を取得できませんでした'],
  uPlan: ['整理了 {n} 条修复命令', '{n} fixes prepared', '수정 명령 {n}개를 정리했습니다', '修正を {n} 件用意しました'],
  uActs: ['准备了 {n} 个拦截动作', '{n} blocking actions prepared', '차단 조치 {n}개를 준비했습니다', 'ブロックを {n} 件用意しました'],
  uMissed: ['没查到：{hosts}', 'Not checked: {hosts}', '점검하지 못함: {hosts}', '確認できず: {hosts}'],
  lTop: ['最急的是这个。', 'This one is most urgent.', '가장 급한 문제입니다.', '一番急ぐのはこれです。'],
  lIntrFound: ['{host} 被入侵，另有 {n} 个问题。', '{host} was broken into. {n} other problems found.', '{host}에 침입이 있었고, 다른 문제가 {n}개 있습니다.', '{host} に侵入の形跡があります。ほかに問題が {n} 件あります。'],
  lNoIntr: ['没有发现入侵。', 'No intrusion found.', '침입은 발견되지 않았습니다.', '侵入は見つかっていません。'],
  lAsk: ['下面的动作需要你批准。', 'These actions need your approval.', '아래 조치는 승인이 필요합니다.', '次の操作には承認が必要です。'],
  lActed: ['已经拦截。接下来请更换 {host} 上的密码。', 'Blocked. Next, change the passwords on {host}.', '차단했습니다. 이제 {host}의 비밀번호를 교체해 주세요.', 'ブロックしました。次に {host} のパスワードを変更してください。'],
  lNoAct: ['拦截没有开启，请按步骤手动处理。', 'Blocking is off. Follow the steps by hand.', '차단이 꺼져 있습니다. 순서대로 직접 처리해 주세요.', 'ブロックが無効です。手順に沿って手動で対応してください。'],
  lByHand: ['KYUU 没有能用的拦截方式，请按步骤手动处理。', 'KYUU has no way to block this. Follow the steps by hand.', 'KYUU가 차단할 방법이 없습니다. 순서대로 직접 처리해 주세요.', 'KYUU にはブロックする手段がありません。手順に沿って手動で対応してください。'],
  lBlocked: ['已经拦截。', 'Blocked.', '차단했습니다.', 'ブロックしました。'],
  lManual: ['剩下的需要你来运行命令。', 'Run these commands for the rest.', '나머지는 직접 명령을 실행해 주세요.', '残りはコマンドを実行してください。'],
  lNothing: ['没有可以自动处理的问题。', 'Nothing can be fixed automatically.', '자동으로 처리할 문제가 없습니다.', '自動で直せる問題はありません。'],
  lHelp: ['我可以检查服务器、查看入侵、处理告警。', 'I can check servers, review intrusions and fix alerts.', '서버 점검, 침입 확인, 경고 처리를 할 수 있습니다.', 'サーバーの点検、侵入の確認、アラートの対応ができます。'],
  lNoAI: ['AI 没有回应，这次用固定规则。', 'The AI did not answer. Using built-in rules.', 'AI가 응답하지 않아 내장 규칙으로 진행합니다.', 'AI が応答しないため、内蔵ルールで進めます。'],
  lNoBudget: ['AI 用量到上限了，这次用固定规则。', 'The AI token budget is used up. Using built-in rules.', 'AI 사용량 한도에 도달해 내장 규칙으로 진행합니다.', 'AI の利用上限に達したため、内蔵ルールで進めます。'],
  lError: ['没有完成：{why}', 'Not finished: {why}', '완료하지 못했습니다: {why}', '完了できませんでした: {why}'],
  lCut: ['KYUU 重启过，这次任务中断了。', 'KYUU restarted and this run was cut short.', 'KYUU가 재시작되어 작업이 중단되었습니다.', 'KYUU の再起動により中断しました。'],
  lFound: ['有 {n} 个问题，其中 {m} 个要立即处理。', '{n} problems found, {m} to fix now.', '문제 {n}개 중 {m}개는 즉시 처리해야 합니다.', '問題は {n} 件、うち {m} 件は今すぐ対応が必要です。'],
  lClean: ['没有发现问题。', 'No problems found.', '문제가 없습니다.', '問題はありません。'],
  lFix: ['在 {host} 上运行这些命令。', 'Run these commands on {host}.', '{host}에서 다음 명령을 실행하세요.', '{host} で次のコマンドを実行してください。'],
};

export const COPY_KEYS = Object.keys(T);

// The copy for each code in internal/dashboard/codes.go. A failure without a code reads "xFailed".
export const REASONS = {
  runtime: 'noRuntime', host: 'noHost', edge: 'noEdge', local_waf: 'noLocalWaf', no_channel: 'lByHand',
  waf_modify: 'noModify', approver: 'noApprover', paused: 'notNow', handled: 'handled', late: 'xLate',
  refused: 'xRefused', changed: 'ruleChanged', unconfirmed: 'unconfirmed', busy: 'chatBusy', sign_in: 'signIn',
  offline: 'offline',
};

export function makeT(lang) {
  const at = Math.max(0, LANGS.findIndex((l) => l.id === lang));
  const t = (key, v) => {
    if (!T[key]) throw new Error(`missing copy: ${key}`);
    return T[key][at].replace(/\{(\w+)\}/g, (_, k) => v?.[k] ?? '');
  };
  return Object.assign(t, { at, lang: LANGS[at] });
}
