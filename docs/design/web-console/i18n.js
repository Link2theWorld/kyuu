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
  preview: ['预览', 'Preview', '미리보기', 'プレビュー'],
  stIntrusion: ['有入侵', 'Intrusion', '침입 발생', '侵入あり'],
  stRisk: ['有风险', 'At risk', '위험 있음', 'リスクあり'],
  stSafe: ['正常', 'All clear', '정상', '正常'],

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
  step2: ['更换密码', 'Change passwords', '비밀번호 교체', 'パスワードを変更'],
  step3: ['检查登录记录', 'Review sign-ins', '로그인 기록 확인', 'ログイン履歴を確認'],
  step4: ['封锁 {ip}', 'Block {ip}', '{ip} 차단', '{ip} をブロック'],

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
  pSsh: ['远程登录', 'Remote login', '원격 로그인', 'リモートログイン'],
  pWeb: ['网站', 'Website', '웹사이트', 'Web サイト'],

  // Protection
  blocking: ['拦截方式', 'Blocking', '차단 방식', 'ブロック方法'],
  mWatch: ['只观察', 'Watch only', '관찰만', '監視のみ'],
  mAsk: ['先问我', 'Ask me first', '먼저 확인', '確認してから'],
  mAuto: ['自动拦截', 'Block automatically', '자동 차단', '自動ブロック'],
  waiting: ['等你确认', 'Waiting for you', '확인 대기', '確認待ち'],
  blocked: ['已拦截', 'Blocked', '차단됨', 'ブロック済み'],
  none: ['暂无', 'None', '없음', 'なし'],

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
  sAsk: ['等你决定', 'Needs you', '결정 필요', '確認待ち'],

  gLead: ['正在分派任务', 'Assigning tasks', '작업 배정 중', '作業を割り当て中'],
  gSurface: ['正在看对外端口', 'Checking public ports', '외부 포트 확인 중', '公開ポートを確認中'],
  gIdentity: ['正在看账号和钥匙', 'Checking accounts and keys', '계정과 키 확인 중', 'アカウントと鍵を確認中'],
  gDeception: ['正在看诱饵', 'Checking decoys', '미끼 확인 중', 'おとりを確認中'],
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
  ttl24: ['24 小时后自动解除', 'Lifts after 24 hours', '24시간 후 자동 해제', '24 時間後に自動解除'],
  aiEngine: ['使用的 AI', 'AI', '사용할 AI', '使用する AI'],
  aiReady: ['已安装', 'Installed', '설치됨', 'インストール済み'],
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

  // Chat: sample runs
  cIntr: ['处理 {host} 入侵', 'Handle the {host} intrusion', '{host} 침입 대응', '{host} の侵入に対応'],
  cIntrAsk: ['{host} 被入侵了，帮我处理', '{host} was broken into. Handle it.', '{host}에 침입이 있었어요. 처리해 주세요', '{host} に侵入されました。対応して'],
  uDecoy: ['{ip} 用了 {file} 里的假密码', '{ip} used the fake password in {file}', '{ip}에서 {file}의 가짜 비밀번호를 사용했습니다', '{ip} が {file} の偽パスワードを使いました'],
  uKey: ['deploy_old 的登录钥匙没人认领', 'Nobody owns the login key for deploy_old', 'deploy_old의 로그인 키에 주인이 없습니다', 'deploy_old のログイン鍵に持ち主がいません'],
  uSsh: ['{host} 的远程登录对全网开放', 'Remote login on {host} is open to the internet', '{host}의 원격 로그인이 인터넷에 열려 있습니다', '{host} のリモートログインが外部に公開されています'],
  uSealed: ['证据已封存', 'Evidence is sealed', '증거를 봉인했습니다', '証拠を保全しました'],
  lIntr: ['先封锁攻击者，再停用这把钥匙。', 'Block the attacker first, then disable that key.', '먼저 공격자를 차단하고, 그 키를 비활성화하겠습니다.', 'まず攻撃者をブロックし、次にこの鍵を無効化します。'],
  apBlock: ['封锁 {ip}', 'Block {ip}', '{ip} 차단', '{ip} をブロック'],
  apKey: ['停用 deploy_old 的登录钥匙', 'Disable the deploy_old login key', 'deploy_old 로그인 키 비활성화', 'deploy_old のログイン鍵を無効化'],
  dBlock: ['已封锁 {ip}', '{ip} is blocked', '{ip}을(를) 차단했습니다', '{ip} をブロックしました'],
  dKey: ['已停用 deploy_old 的登录钥匙', 'The deploy_old login key is disabled', 'deploy_old 로그인 키를 비활성화했습니다', 'deploy_old のログイン鍵を無効化しました'],
  lIntrEnd: ['处理完了。接下来请更换 {host} 上的密码。', 'Done. Next, change the passwords on {host}.', '처리했습니다. 이제 {host}의 비밀번호를 교체해 주세요.', '対応しました。次に {host} のパスワードを変更してください。'],
  lNo: ['好，先不动。', 'OK, leaving it as is.', '알겠습니다. 그대로 두겠습니다.', '了解です。このままにします。'],
  cRisk: ['检查 {host}', 'Check {host}', '{host} 점검', '{host} を点検'],
  cRiskAsk: ['{host} 为什么有风险？能修的先修', 'Why is {host} at risk? Fix what you can.', '{host}는 왜 위험한가요? 고칠 수 있는 것부터 고쳐 주세요', '{host} はなぜ危険？直せるものから直して'],
  uOpen: ['Redis 和 Jenkins 对全网开放', 'Redis and Jenkins are open to the internet', 'Redis와 Jenkins가 인터넷에 열려 있습니다', 'Redis と Jenkins が外部に公開されています'],
  uOld: ['旧账号 backup_test 还能登录', 'The old account backup_test still works', '오래된 계정 backup_test가 아직 살아 있습니다', '古いアカウント backup_test がまだ使えます'],
  lRisk: ['先关上 Redis 的对外端口。', 'Close the public Redis port first.', '먼저 외부에 열린 Redis 포트를 닫겠습니다.', 'まず Redis の公開ポートを閉じます。'],
  apPort: ['关上 {host} 的 6379 端口', 'Close port 6379 on {host}', '{host}의 6379 포트 닫기', '{host} のポート 6379 を閉じる'],
  dPort: ['已关上 {host} 的 6379 端口', 'Port 6379 on {host} is closed', '{host}의 6379 포트를 닫았습니다', '{host} のポート 6379 を閉じました'],
  lRiskEnd: ['Jenkins 需要你来升级，命令在这里。', 'Jenkins needs you to upgrade it. Here is the command.', 'Jenkins는 직접 업그레이드해야 합니다. 명령은 다음과 같습니다.', 'Jenkins の更新はお願いします。コマンドはこちらです。'],
  cWeek: ['每周检查', 'Weekly check', '주간 점검', '週次点検'],
  uNet: ['检查了 {n} 个对外开放的端口', 'Checked {n} public ports', '외부에 열린 포트 {n}개를 점검했습니다', '公開ポート {n} 件を点検しました'],
  uAcc: ['检查了 {n} 台服务器的账号', 'Checked accounts on {n} servers', '서버 {n}대의 계정을 점검했습니다', 'サーバー {n} 台のアカウントを点検しました'],
  uTrap: ['{n} 个诱饵都在工作', 'All {n} decoys are active', '미끼 {n}개가 모두 작동 중입니다', 'おとり {n} 個はすべて稼働中です'],
  lFound: ['有 {n} 个问题，其中 {m} 个要立即处理。', '{n} problems found, {m} to fix now.', '문제 {n}개 중 {m}개는 즉시 처리해야 합니다.', '問題は {n} 件、うち {m} 件は今すぐ対応が必要です。'],
  lIntrFound: ['{host} 被入侵，另有 {n} 个问题。', '{host} was broken into. {n} other problems found.', '{host}에 침입이 있었고, 다른 문제가 {n}개 있습니다.', '{host} に侵入の形跡があります。ほかに問題が {n} 件あります。'],
  lClean: ['没有发现问题。', 'No problems found.', '문제가 없습니다.', '問題はありません。'],
  lFix: ['在 {host} 上运行这些命令。', 'Run these commands on {host}.', '{host}에서 다음 명령을 실행하세요.', '{host} で次のコマンドを実行してください。'],
};

// Plain-language title and action for each alert, keyed by finding ID.
const FLAW = ['{p} 有已知漏洞', '{p} has a known flaw', '{p}에 알려진 취약점이 있습니다', '{p} に既知の脆弱性があります'];
const UP = ['升级到 {v}', 'Upgrade to {v}', '{v}(으)로 업그레이드', '{v} に更新'];
const UP0 = ['升级', 'Upgrade', '업그레이드', '更新'];

export const ALERT_COPY = {
  cdd284b2: {
    t: ['Jenkins 全网可访问，还有黑客正在用的漏洞', 'Jenkins is open to the internet with a flaw attackers already use', 'Jenkins가 인터넷에 열려 있고, 공격에 쓰이는 취약점이 있습니다', 'Jenkins が外部に公開され、攻撃に使われている脆弱性があります'],
    a: ['升级 Jenkins', 'Upgrade Jenkins', 'Jenkins 업그레이드', 'Jenkins を更新'],
  },
  '6c6ffcf2': {
    t: ['谁都能连上 Redis 数据库', 'Anyone can reach the Redis database', '누구나 Redis 데이터베이스에 접속할 수 있습니다', '誰でも Redis データベースに接続できます'],
    a: ['改为仅本机可连', 'Allow local access only', '로컬 접속만 허용', 'ローカル接続のみ許可'],
  },
  bcff90f1: {
    t: ['deploy_old 的登录钥匙没人认领', 'Nobody owns the login key for deploy_old', 'deploy_old의 로그인 키에 주인이 없습니다', 'deploy_old のログイン鍵に持ち主がいません'],
    a: ['删除这把钥匙', 'Remove the key', '키 삭제', '鍵を削除'],
  },
  '2d77a1f2': {
    t: ['dev_temp 不用密码就能当管理员', 'dev_temp can become admin without a password', 'dev_temp이 비밀번호 없이 관리자가 될 수 있습니다', 'dev_temp がパスワードなしで管理者になれます'],
    a: ['锁定这个账号', 'Lock the account', '계정 잠금', 'アカウントをロック'],
  },
  '3f1b65b5': {
    t: ['2 个容器能控制整台服务器', '2 containers can control the whole server', '컨테이너 2개가 서버 전체를 제어할 수 있습니다', '2 つのコンテナがサーバー全体を操作できます'],
    a: ['收回权限', 'Drop the privileges', '권한 회수', '権限を外す'],
  },
  '402a7427': {
    t: ['数据库密码明文写在配置文件里', 'The database password sits in a config file in plain text', '설정 파일에 데이터베이스 비밀번호가 그대로 적혀 있습니다', '設定ファイルにデータベースのパスワードがそのまま書かれています'],
    a: ['换掉密码', 'Change the password', '비밀번호 교체', 'パスワードを変更'],
  },
  '5677d96d': {
    t: ['远程登录对全网开放', 'Remote login is open to the internet', '원격 로그인이 인터넷에 열려 있습니다', 'リモートログインが外部に公開されています'],
    a: ['改为仅内网可登录', 'Allow private network only', '내부망에서만 허용', '内部ネットワークのみ許可'],
  },
  '0f8d0090': {
    t: ['旧账号 backup_test 还能登录', 'The old account backup_test still works', '오래된 계정 backup_test가 아직 살아 있습니다', '古いアカウント backup_test がまだ使えます'],
    a: ['停用账号', 'Disable the account', '계정 비활성화', 'アカウントを無効化'],
  },
  '0cb0aa52': {
    t: ['.env 里的密钥永不过期', 'Keys in .env never expire', '.env의 키가 만료되지 않습니다', '.env のキーに有効期限がありません'],
    a: ['更换密钥', 'Replace the keys', '키 교체', 'キーを交換'],
  },
  '0d73c569': { t: FLAW, a: UP0, p: 'PostgreSQL 15' },
  ced2a411: { t: FLAW, a: UP, p: 'golang.org/x/net', v: 'v0.23.0' },
  '688de761': { t: FLAW, a: UP, p: 'semver', v: '7.5.2' },
  '76211c78': { t: FLAW, a: UP, p: 'axios', v: '1.6.0' },
  '68321e2b': { t: FLAW, a: UP0, p: 'curl' },
};

export function makeT(lang) {
  const i = Math.max(0, LANGS.findIndex((l) => l.id === lang));
  const fill = (s, v) => s.replace(/\{(\w+)\}/g, (_, k) => (v && k in v ? v[k] : ''));
  const t = (key, v) => {
    if (!T[key]) throw new Error(`missing copy: ${key}`);
    return fill(T[key][i], v);
  };
  t.alert = (id) => {
    const c = ALERT_COPY[id];
    return { title: fill(c.t[i], c), action: fill(c.a[i], c) };
  };
  return t;
}
