// Plain-language alert copy, keyed by rule ID. Each entry is [zh, en, ko, ja].
// {u} account, {p} service or package, {v} fixed version, {f} file, {port} port, {n} count, {ip} address.
// An unknown rule keeps the technical title.

// Used when the finding does not carry the value.
const FALLBACK = {
  u: ['某个账号', 'an account', '한 계정', 'あるアカウント'],
  p: ['某个服务', 'a service', '한 서비스', 'あるサービス'],
  f: ['配置文件', 'a config file', '설정 파일', '設定ファイル'],
  ip: ['多个地址', 'several addresses', '여러 주소', '複数のアドレス'],
};

const DO = {
  restart: ['重启这个服务', 'Restart the service', '서비스 재시작', 'サービスを再起動'],
  upTo: ['升级到 {v}', 'Upgrade to {v}', '{v}(으)로 업그레이드', '{v} に更新'],
  wait: ['等修好的版本', 'Wait for a fixed version', '수정 버전 기다리기', '修正版を待つ'],
  shut: ['补丁没出，先关 {port} 端口', 'No update yet, close port {port}', '업데이트가 나올 때까지 {port} 포트 닫기', '修正版が出るまでポート {port} を閉じる'],
  local: ['改为仅本机可连', 'Allow local access only', '로컬 접속만 허용', 'ローカル接続のみ許可'],
  inside: ['改为仅内网可用', 'Allow private network only', '내부망에서만 허용', '内部ネットワークのみ許可'],
  keys: ['改为只用钥匙登录', 'Allow key login only', '키 로그인만 허용', '鍵でのログインのみ許可'],
  delKey: ['删除这把钥匙', 'Remove the key', '키 삭제', '鍵を削除'],
  ask: ['改为要输密码', 'Ask for the password', '비밀번호를 묻도록 변경', 'パスワードを求める'],
  off: ['停用账号', 'Disable the account', '계정 비활성화', 'アカウントを無効化'],
  drop: ['收回权限', 'Drop the privileges', '권한 회수', '権限を外す'],
  pass: ['换掉密码', 'Change the password', '비밀번호 교체', 'パスワードを変更'],
  secret: ['更换密钥', 'Replace the key', '키 교체', 'キーを交換'],
  move: ['移出代码仓库', 'Take them out', '저장소에서 빼기', 'リポジトリから外す'],
  hide: ['不让访客下载', 'Refuse the download', '다운로드 막기', 'ダウンロードを拒否'],
  mfa: ['打开两步验证', 'Turn on two-step sign-in', '2단계 인증 켜기', '2 段階認証を有効化'],
  wall: ['打开防火墙', 'Turn on the firewall', '방화벽 켜기', 'ファイアウォールを有効化'],
  outbound: ['限制对外连接', 'Limit outbound traffic', '외부 연결 제한', '外部への通信を制限'],
  who: ['确认是不是自己人', 'Check whether it was your team', '내부 작업인지 확인', '自分たちの操作か確認'],
  keep: ['确认保留', 'Confirm the change', '변경 확정', '変更を確定'],
  isolate: ['隔离后检查', 'Isolate and inspect', '격리 후 점검', '隔離して調査'],
  edit: ['修改配置', 'Change the setting', '설정 변경', '設定を変更'],
  login: ['加上登录', 'Require sign-in', '로그인 요구', 'ログインを必須に'],
  expire: ['设置有效期', 'Set an expiry', '유효 기간 설정', '有効期限を設定'],
  limit: ['限制访问次数', 'Limit request rate', '요청 횟수 제한', 'アクセス回数を制限'],
  rules: ['加强密码要求', 'Tighten password rules', '비밀번호 규칙 강화', 'パスワード規則を強化'],
  review: ['核对名单', 'Review the list', '목록 확인', '一覧を確認'],
  claim: ['一把一把确认', 'Go through the keys', '키를 하나씩 확인', '鍵を一つずつ確認'],
  export: ['导出后再查一次', 'Export and check again', '내보낸 뒤 다시 점검', 'エクスポートして再確認'],
  captcha: ['加上验证码', 'Add a captcha', '보안 문자 추가', 'CAPTCHA を追加'],
  shield: ['打开流量防护', 'Turn on flood protection', '트래픽 방어 켜기', 'アクセス急増への防御を有効化'],
};

const FLAW = ['{p} 有已知漏洞', '{p} has a known flaw', '{p}에 알려진 취약점이 있습니다', '{p} に既知の脆弱性があります'];
const SHARED_FILE = ['服务器上的每个账号都能读 {f} 里的密码', 'Every account on the server can read the passwords in {f}', '서버의 모든 계정이 {f}의 비밀번호를 읽을 수 있습니다', 'サーバーのどのアカウントでも {f} のパスワードを読めます'];
const PLAINKEY = ['{f} 里写着明文密钥', '{f} holds a key in plain text', '{f}에 키가 그대로 적혀 있습니다', '{f} にキーがそのまま書かれています'];
const OWNS = ['容器 {p} 能控制整台服务器', 'Container {p} can control the whole server', '컨테이너 {p}이(가) 서버 전체를 제어할 수 있습니다', 'コンテナ {p} がサーバー全体を操作できます'];
const ROOT = ['容器 {p} 以管理员身份运行', 'Container {p} runs as administrator', '컨테이너 {p}이(가) 관리자 권한으로 실행됩니다', 'コンテナ {p} が管理者権限で動いています'];
const FILES = ['容器 {p} 能读写服务器上的重要文件', 'Container {p} can read and write important server files', '컨테이너 {p}이(가) 서버의 중요한 파일을 읽고 쓸 수 있습니다', 'コンテナ {p} がサーバーの重要なファイルを読み書きできます'];
const POWER = ['容器 {p} 的权限过大', 'Container {p} has too much power', '컨테이너 {p}의 권한이 지나치게 큽니다', 'コンテナ {p} の権限が大きすぎます'];
const SHARED = ['容器 {p} 没有和服务器隔开', 'Container {p} is not separated from the server', '컨테이너 {p}이(가) 서버와 분리되어 있지 않습니다', 'コンテナ {p} がサーバーから分離されていません'];
const OPEN = ['{p} 对全网开放', '{p} is open to the internet', '{p}이(가) 인터넷에 열려 있습니다', '{p} が外部に公開されています'];

const RULES = {
  // What the logs show now
  'live.secret_served': [['{ip} 从网站拿走了 {f}', '{ip} downloaded {f} from the website', '{ip}에서 웹사이트의 {f}을(를) 내려받았습니다', '{ip} がサイトから {f} をダウンロードしました'], 'hide'],
  'live.gateway_change': [['{ip} 改动了 AI 网关', '{ip} changed the AI gateway', '{ip}에서 AI 게이트웨이를 변경했습니다', '{ip} が AI ゲートウェイを変更しました'], 'who'],
  'live.signed_in': [['{ip} 试错 {n} 次密码后登录成功', '{ip} signed in after {n} wrong passwords', '{ip}에서 비밀번호를 {n}번 틀린 뒤 로그인했습니다', '{ip} がパスワードを {n} 回間違えた後にログインしました'], 'who'],
  'live.own_server': [['你自己的服务器 {ip} 在攻击这个网站', 'A server of yours, {ip}, attacks this website', '내 서버 {ip}이(가) 이 웹사이트를 공격하고 있습니다', '自分のサーバー {ip} がこのサイトを攻撃しています'], 'who'],
  'live.behind_proxy': [['有人经过代理攻击网站，KYUU 现在拦不住', 'An attack comes through a proxy, and KYUU cannot stop it now', '프록시를 거쳐 온 공격을 KYUU가 지금은 막지 못합니다', 'プロキシ経由の攻撃があり、KYUU は今は止められません'], 'edit'],
  'live.sign_ups': [['{ip} 接连注册了很多账号', '{ip} registered account after account', '{ip}에서 계정을 잇달아 만들었습니다', '{ip} からアカウントが次々に登録されました'], 'captcha'],
  'live.refused': [['{ip} 的密码或密钥接连被拒 {n} 次', 'The site turned down {ip} {n} times in a row', '{ip}의 비밀번호나 키가 {n}번 연달아 거부되었습니다', '{ip} のパスワードやキーが {n} 回続けて拒否されました'], 'who'],
  'live.crowd_claims': [['{n} 个地址各来一次，只为注册或领取', '{n} addresses came once each, only to register or claim', '주소 {n}곳이 한 번씩만 와서 가입하거나 혜택을 받아 갔습니다', '{n} 個のアドレスが 1 回ずつ来て、登録や受け取りだけをしました'], 'captcha'],
  'live.crowd_sign_ins': [['{n} 个地址各试了一两次密码', '{n} addresses tried a password or two each', '주소 {n}곳이 비밀번호를 한두 번씩 시도했습니다', '{n} 個のアドレスがパスワードを 1、2 回ずつ試しました'], 'mfa'],
  'live.traffic_surge': [['访问量突然变大：1 分钟至少 {n} 次', 'Traffic jumped to at least {n} requests a minute', '방문이 갑자기 늘었습니다: 1분에 {n}회 이상', 'アクセスが急増しました: 1 分間に {n} 回以上'], 'shield'],

  // Fixes
  'fix.unconfirmed': [['有一处修复还没确认，会自动撤回', 'A fix is not confirmed yet and will be undone', '아직 확정하지 않은 수정이 있어 자동으로 되돌아갑니다', 'まだ確定していない修正があり、自動で元に戻ります'], 'keep'],

  // Known flaws
  'nday.kev_reachable': [['{p} 全网可访问，还有黑客正在用的漏洞', '{p} is open to the internet with a flaw attackers already use', '{p}이(가) 인터넷에 열려 있고, 공격에 쓰이는 취약점이 있습니다', '{p} が外部に公開され、攻撃に使われている脆弱性があります'], 'upTo'],
  'nday.vuln_package': [FLAW, 'upTo'],
  'nday.vuln_dependency': [FLAW, 'upTo'],
  'ci.vulnerable_dependency': [FLAW, 'upTo'],
  'forensics.old_version_running': [['{p} 更新了，运行的还是旧版本', '{p} was updated, the old version still runs', '{p}이(가) 업데이트되었지만 이전 버전이 실행 중입니다', '{p} は更新済みですが、古いバージョンが動いています'], 'restart'],

  // Open to the internet
  'zt02.public_database': [['谁都能连上 {p} 数据库', 'Anyone can reach the {p} database', '누구나 {p} 데이터베이스에 접속할 수 있습니다', '誰でも {p} データベースに接続できます'], 'local'],
  'zt02.private_cache': [['内网里谁都能读写 {p}，它没有密码', 'Anyone in the private network can read and change {p}, which has no password', '내부 네트워크의 누구나 비밀번호 없는 {p}을(를) 읽고 바꿀 수 있습니다', '社内ネットワークの誰でも、パスワードのない {p} を読み書きできます'], 'local'],
  'zt02.public_ssh': [['远程登录对全网开放', 'Remote login is open to the internet', '원격 로그인이 인터넷에 열려 있습니다', 'リモートログインが外部に公開されています'], 'inside'],
  'zt02.ssh_password_login': [['远程登录可以用密码，会被反复猜', 'Remote login accepts passwords, which attackers keep guessing', '원격 로그인에 비밀번호를 쓸 수 있어 계속 추측 공격을 받습니다', 'リモートログインがパスワードを受け付け、総当たりで狙われます'], 'keys'],
  'zt02.public_rdp': [['远程桌面对全网开放', 'Remote desktop is open to the internet', '원격 데스크톱이 인터넷에 열려 있습니다', 'リモートデスクトップが外部に公開されています'], 'inside'],
  'zt02.public_smb': [['文件共享对全网开放', 'File sharing is open to the internet', '파일 공유가 인터넷에 열려 있습니다', 'ファイル共有が外部に公開されています'], 'inside'],
  'zt02.public_winrm': [['远程管理对全网开放', 'Remote management is open to the internet', '원격 관리가 인터넷에 열려 있습니다', 'リモート管理が外部に公開されています'], 'inside'],
  'zt02.public_management_panel': [['{p} 管理后台对全网开放', 'The {p} admin panel is open to the internet', '{p} 관리 화면이 인터넷에 열려 있습니다', '{p} の管理画面が外部に公開されています'], 'inside'],
  'zt02.ai_service_config': [['AI 服务 {p} 的设置不安全', 'The AI service {p} has unsafe settings', 'AI 서비스 {p}의 설정이 안전하지 않습니다', 'AI サービス {p} の設定が安全ではありません'], 'edit'],
  'zt02.cloudflare_unprotected_mgmt': [['管理后台或数据库有公开的域名', 'An admin page or a database has a public name', '관리 화면이나 데이터베이스에 공개 도메인이 있습니다', '管理画面かデータベースに公開された名前があります'], 'inside'],
  'zt02.windows_firewall_disabled': [['防火墙没有完全打开', 'The firewall is not fully on', '방화벽이 완전히 켜져 있지 않습니다', 'ファイアウォールが完全には有効になっていません'], 'wall'],
  'network.nonstandard_origin_api_exposed': [['{port} 端口绕过了防护，直接对外', 'Port {port} bypasses protection and faces the internet', '{port} 포트가 보호를 우회해 외부에 열려 있습니다', 'ポート {port} が防御を迂回して外部に公開されています'], 'inside'],
  'k8s.exposed_management_service': [OPEN, 'inside'],
  'cloud.sg_unrestricted_mgmt_port': [['云防火墙让全网都能连管理端口', 'The cloud firewall lets anyone reach an admin port', '클라우드 방화벽이 관리 포트를 모두에게 열어 두었습니다', 'クラウドのファイアウォールが管理ポートを全開にしています'], 'inside'],
  'cloud.sg_open_port': [['云防火墙对所有人放开了 {port} 端口', 'The cloud firewall lets everybody in on port {port}', '클라우드 방화벽이 {port} 포트를 모두에게 열어 두었습니다', 'クラウドのファイアウォールがポート {port} を誰にでも開けています'], 'review'],
  'zt04.eastwest_unsegmented_service': [['另一台内部机器能连上 {p}', 'Another internal machine can reach {p}', '내부의 다른 서버가 {p}에 접속할 수 있습니다', '内部の別のマシンから {p} に接続できます'], 'inside'],

  // Accounts and keys
  'identity.orphan_ssh_key': [['{u} 的登录钥匙没人认领', 'Nobody owns the login key for {u}', '{u}의 로그인 키에 주인이 없습니다', '{u} のログイン鍵に持ち主がいません'], 'delKey'],
  'identity.orphan_ssh_key_privileged': [['{u} 的登录钥匙没人认领', 'Nobody owns the login key for {u}', '{u}의 로그인 키에 주인이 없습니다', '{u} のログイン鍵に持ち主がいません'], 'delKey'],
  'identity.no_trust_baseline': [['这些登录钥匙是你的吗', 'Are these login keys yours', '이 로그인 키들은 본인 것인가요', 'これらのログイン鍵は自分のものですか'], 'claim'],
  'identity.nopasswd_sudo_legacy_account': [['{u} 不用密码就能当管理员', '{u} can become admin without a password', '{u}이(가) 비밀번호 없이 관리자가 될 수 있습니다', '{u} がパスワードなしで管理者になれます'], 'ask'],
  'identity.legacy_account_naming': [['旧账号 {u} 还能登录', 'The old account {u} still works', '오래된 계정 {u}이(가) 아직 살아 있습니다', '古いアカウント {u} がまだ使えます'], 'off'],
  'identity.stale_account': [['账号 {u} 很久没人用了', 'Nobody has used {u} for a long time', '계정 {u}이(가) 오랫동안 쓰이지 않았습니다', 'アカウント {u} は長く使われていません'], 'off'],
  'identity.offboarded_user_active_credential': [['已离职的 {u} 还能登录', '{u} has left but can still sign in', '퇴사한 {u}이(가) 아직 로그인할 수 있습니다', '退職した {u} がまだログインできます'], 'off'],
  'idp.privileged_mfa_disabled': [['管理员 {u} 没开两步验证', 'Admin {u} has no two-step sign-in', '관리자 {u}이(가) 2단계 인증을 쓰지 않습니다', '管理者 {u} が 2 段階認証を使っていません'], 'mfa'],
  'idp.password_spray': [['有人在挨个账号试密码', 'Somebody is trying passwords on one account after another', '누군가 계정마다 비밀번호를 시도하고 있습니다', '誰かがアカウントごとにパスワードを試しています'], 'mfa'],
  'idp.sign_in_after_spray': [['有人试了很多次，{u} 的密码对上了', 'After many guesses, the password of {u} was accepted', '여러 번 시도한 끝에 {u}의 비밀번호가 맞았습니다', '何度も試された後、{u} のパスワードが通りました'], 'pass'],
  'idp.service_principal_sign_in_after_failures': [['程序账号 {u} 失败几次后登录成功', 'The program account {u} signed in after failures', '프로그램 계정 {u}이(가) 몇 번 실패한 뒤 로그인했습니다', 'プログラムのアカウント {u} が何度か失敗した後にログインしました'], 'who'],
  'idp.service_principals_one_source': [['好几个程序账号从同一个地方登录', 'Several program accounts sign in from one place', '여러 프로그램 계정이 한 곳에서 로그인합니다', '複数のプログラム用アカウントが同じ場所からログインしています'], 'who'],
  'idp.service_principal_new_network': [['程序账号 {u} 从没见过的网络登录', 'The program account {u} signed in from a new network', '프로그램 계정 {u}이(가) 처음 보는 네트워크에서 로그인했습니다', 'プログラムのアカウント {u} が初めてのネットワークからログインしました'], 'who'],
  'idp.app_credential_added': [['应用 {u} 多了一把密钥', 'The app {u} has a new key', '앱 {u}에 새 키가 추가되었습니다', 'アプリ {u} に新しいキーが追加されました'], 'who'],
  'org.admin_2fa_disabled': [['代码仓库管理员 {u} 没开两步验证', 'Code admin {u} has no two-step sign-in', '코드 저장소 관리자 {u}이(가) 2단계 인증을 쓰지 않습니다', 'コード管理者 {u} が 2 段階認証を使っていません'], 'mfa'],
  'org.member_2fa_disabled': [['代码仓库成员 {u} 没开两步验证', 'Code member {u} has no two-step sign-in', '코드 저장소 멤버 {u}이(가) 2단계 인증을 쓰지 않습니다', 'コードのメンバー {u} が 2 段階認証を使っていません'], 'mfa'],
  'org.outside_collaborator_access': [['外部人员 {u} 没开两步验证', 'Outsider {u} has no two-step sign-in', '외부인 {u}이(가) 2단계 인증을 쓰지 않습니다', '外部の {u} が 2 段階認証を使っていません'], 'mfa'],
  'org.deploy_key_read_write': [['有把部署钥匙能改代码', 'A deploy key can change your code', '배포 키로 코드를 바꿀 수 있습니다', 'デプロイ用の鍵でコードを変更できます'], 'drop'],
  'cloud.iam_privileged_missing_mfa': [['云账号 {u} 没开两步验证', 'Cloud account {u} has no two-step sign-in', '클라우드 계정 {u}이(가) 2단계 인증을 쓰지 않습니다', 'クラウドのアカウント {u} が 2 段階認証を使っていません'], 'mfa'],
  'cloud.iam_stale_access_key': [['云账号的旧密钥还能用', 'An old cloud key still works', '오래된 클라우드 키가 아직 살아 있습니다', '古いクラウドのキーがまだ使えます'], 'secret'],

  // Passwords and secrets
  'secrets.plaintext_compose_credential': [SHARED_FILE, 'drop'],
  'ci.plaintext_secret': [PLAINKEY, 'secret'],
  'secrets.credential_file': [['别的账号能读到 {f} 里的密钥', 'Other accounts can read the keys in {f}', '다른 계정이 {f}의 키를 읽을 수 있습니다', '他のアカウントが {f} のキーを読めます'], 'drop'],
  'secrets.hardcoded_repo_secret': [['代码里写着明文密钥（{f}）', 'A key is written into the code ({f})', '코드에 키가 그대로 적혀 있습니다 ({f})', 'コードにキーが書かれています（{f}）'], 'secret'],
  'secrets.static_env_token': [SHARED_FILE, 'drop'],
  'secrets.in_git': [['代码仓库收进了带密码的文件 {f}', 'The code repository holds {f}, a file with passwords', '코드 저장소에 비밀번호가 든 파일 {f}이(가) 들어 있습니다', 'コードのリポジトリに、パスワードの入ったファイル {f} が入っています'], 'move'],
  'secrets.on_website': [['网站访客能下载 {f}', 'Visitors of the website can download {f}', '웹사이트 방문자가 {f}을(를) 내려받을 수 있습니다', 'サイトの訪問者が {f} をダウンロードできます'], 'hide'],
  'secrets.default_password': [['容器 {p} 用的是公开的默认密码', 'Container {p} uses a default password that everyone knows', '컨테이너 {p}이(가) 누구나 아는 기본 비밀번호를 쓰고 있습니다', 'コンテナ {p} が誰でも知っている初期パスワードを使っています'], 'pass'],
  'secrets.llm_gateway_key': [['别人能拿到 AI 网关的密钥', 'Others can get the key of the AI gateway', '다른 사람이 AI 게이트웨이의 키를 얻을 수 있습니다', '他の人が AI ゲートウェイのキーを手に入れられます'], 'secret'],

  // Containers
  'zt06.container_privileged_and_docker_sock': [['{n} 个容器能控制整台服务器', '{n} containers can control the whole server', '컨테이너 {n}개가 서버 전체를 제어할 수 있습니다', '{n} 個のコンテナがサーバー全体を操作できます'], 'drop'],
  'ci.container_privileged': [OWNS, 'drop'],
  'ci.container_docker_sock': [OWNS, 'drop'],
  'ci.container_runs_as_root': [ROOT, 'drop'],
  'ci.container_dangerous_cap': [POWER, 'drop'],
  'ci.container_sensitive_mount': [FILES, 'drop'],
  'ci.k8s_host_namespace': [SHARED, 'drop'],
  'k8s.privileged_pod': [OWNS, 'drop'],
  'k8s.dangerous_capabilities': [POWER, 'drop'],
  'k8s.sensitive_hostpath': [FILES, 'drop'],
  'k8s.host_namespace_sharing': [SHARED, 'drop'],
  'k8s.cluster_open_to_everyone': [['谁都能管理整个集群', 'Anyone can manage the whole cluster', '누구나 클러스터 전체를 관리할 수 있습니다', '誰でもクラスター全体を管理できます'], 'drop'],
  'k8s.cluster_admin_binding': [['{u} 能管理整个集群', '{u} can manage the whole cluster', '{u}이(가) 클러스터 전체를 관리할 수 있습니다', '{u} がクラスター全体を管理できます'], 'drop'],

  // Websites and sessions
  'zt05.unauthenticated_admin_route': [['管理网址前面没有加登录', 'No sign-in in front of an admin address', '관리 주소 앞에 로그인이 없습니다', '管理用 URL の手前にログインがありません'], 'login'],
  'zt05.missing_rate_limit': [['网站接口可以被无限次尝试', 'The website allows unlimited attempts', '웹사이트에 무제한으로 시도할 수 있습니다', 'サイトに無制限に試行できます'], 'limit'],
  'zt05.token_missing_expiration': [['登录凭证或密钥很久都不过期', 'Sign-ins or keys last very long, or forever', '로그인이나 키의 유효 기간이 없거나 너무 깁니다', 'ログインや鍵の有効期限がないか、長すぎます'], 'expire'],
  'zt05.windows_rdp_without_nla': [['远程桌面少一道登录验证', 'Remote desktop skips a sign-in check', '원격 데스크톱에 로그인 확인 단계가 빠져 있습니다', 'リモートデスクトップのログイン確認が不足しています'], 'edit'],
  'zt05.windows_smb1_enabled': [['还在用不安全的旧版文件共享', 'An old, unsafe file sharing version is on', '안전하지 않은 옛 파일 공유가 켜져 있습니다', '安全でない古いファイル共有が有効です'], 'edit'],
  'proxy.visitors_hidden': [['网站日志里只有代理的地址，看不出访客是谁', 'The website log has only the address of a proxy, not of its visitors', '웹사이트 로그에 방문자가 아니라 프록시 주소만 남습니다', 'サイトのログに残るのがプロキシのアドレスだけで、訪問者が分かりません'], 'edit'],
  'proxy.scripts_in_uploads': [['上传文件的目录里能运行脚本', 'Scripts run in the upload directory of a website', '웹사이트의 업로드 디렉터리에서 스크립트가 실행됩니다', 'サイトのアップロード用ディレクトリでスクリプトが実行されます'], 'edit'],
  'proxy.version_shown': [['网站告诉所有人它用的软件版本', 'The website tells everybody its software version', '웹사이트가 누구에게나 소프트웨어 버전을 알려 줍니다', 'サイトが使用中のソフトのバージョンを誰にでも伝えています'], 'edit'],
  'proxy.missing_ssl_reject_handshake': [['网站证书会暴露其他网址', 'The website certificate reveals other addresses', '웹사이트 인증서에 다른 주소가 드러납니다', 'サイトの証明書から別の URL が分かります'], 'edit'],
  'l0.tls_ip_cert_leak': [['网站证书会暴露其他网址', 'The website certificate reveals other addresses', '웹사이트 인증서에 다른 주소가 드러납니다', 'サイトの証明書から別の URL が分かります'], 'edit'],
  'l0.ai_recon_metadata_leak': [['网站公开了内部说明', 'The website publishes internal details', '웹사이트에 내부 설명이 공개되어 있습니다', 'サイトが内部の説明を公開しています'], 'edit'],
  'l0.source_map_exposed': [['网站公开了给开发者用的文件', 'The website publishes files made for developers', '웹사이트에 개발자용 파일이 공개되어 있습니다', 'サイトが開発者用のファイルを公開しています'], 'edit'],
  'l0.bundle_secret': [['网页代码里有密钥，谁都能看到', 'The code of the website holds a key that anyone can read', '웹페이지 코드에 누구나 볼 수 있는 키가 있습니다', 'ページのコードに、誰でも読めるキーがあります'], 'secret'],
  'l0.bundle_public_key': [['网页代码里的密钥要限制用途', 'Limit what the keys in the website can do', '웹페이지에 있는 키의 사용 범위를 제한해야 합니다', 'ページ内のキーの用途を制限する必要があります'], 'review'],
  'l0.config_endpoint_exposed': [['谁都能看到网站的内部设置', 'Anyone can read internal settings of the website', '누구나 웹사이트의 내부 설정을 볼 수 있습니다', '誰でもサイトの内部設定を見られます'], 'edit'],
  'l0.error_page_disclosure': [['出错页面会泄露内部细节', 'The error page reveals internal details', '오류 페이지에 내부 정보가 드러납니다', 'エラーページから内部の情報が分かります'], 'edit'],
  'l0.bundle_api_inventory': [['网页代码里有接口地址或内部主机名', 'The code of the website names API addresses or internal hosts', '웹페이지 코드에 API 주소나 내부 호스트 이름이 있습니다', 'ページのコードに API のアドレスか内部のホスト名があります'], 'review'],

  // Outbound traffic
  'egress.allow_all_outbound': [['服务器可以随意连外网', 'The server can connect anywhere', '서버가 어디로든 연결할 수 있습니다', 'サーバーがどこにでも接続できます'], 'outbound'],
  'egress.bare_public_ip_connection': [['{p} 在连一个陌生地址', '{p} is connecting to an unknown address', '{p}이(가) 낯선 주소에 연결하고 있습니다', '{p} が見知らぬアドレスに接続しています'], 'who'],
  'egress.suspicious_long_connection': [['{p} 一直连着一个陌生地址', '{p} keeps a long connection to an unknown address', '{p}이(가) 낯선 주소에 계속 연결되어 있습니다', '{p} が見知らぬアドレスに接続し続けています'], 'who'],
  'egress.unauthorized_external_endpoint': [['{p} 连了不该连的地址', '{p} connected to an address it should not', '{p}이(가) 연결하면 안 되는 주소에 연결했습니다', '{p} が接続すべきでないアドレスに接続しました'], 'who'],
  'egress.newly_registered_domain': [['服务器在访问刚注册的网址', 'The server visits a newly registered address', '서버가 새로 등록된 주소에 접속합니다', 'サーバーが登録直後のドメインに接続しています'], 'who'],
  'egress.oob_service_endpoint': [['服务器连过 {p}，这类服务会存下收到的内容', 'The server contacted {p}, which keeps what it is sent', '서버가 받은 내용을 저장하는 서비스 {p}에 연결했습니다', 'サーバーが、受け取った内容を保存する {p} に接続しました'], 'who'],
  'egress.tunnel_tool': [['{p} 能让外面的人绕过防火墙进来', '{p} can let people in past the firewall', '{p}(으)로 외부에서 방화벽을 우회해 들어올 수 있습니다', '{p} は外部からファイアウォールを迂回して入る道になります'], 'who'],
  'egress.model_api_connection': [['{p} 连着一个 AI 服务', '{p} is connected to an AI service', '{p}이(가) AI 서비스에 연결되어 있습니다', '{p} が AI サービスに接続しています'], 'who'],

  // Signs of an attack
  'forensics.outbound_c2_process': [['{p} 连着一个陌生地址', '{p} is connected to an unknown address', '{p}이(가) 낯선 주소에 연결되어 있습니다', '{p} が見知らぬアドレスに接続しています'], 'who'],
  'forensics.deleted_or_memfd_binary': [['{p} 在运行，硬盘上却没有它的文件', '{p} runs, but has no file on the disk', '{p}이(가) 실행 중이지만 디스크에 파일이 없습니다', '{p} が動いていますが、ディスクにファイルがありません'], 'isolate'],
  'forensics.suspicious_shell_lineage': [['{p} 启动了可疑命令', '{p} started a suspicious command', '{p}이(가) 의심스러운 명령을 실행했습니다', '{p} が不審なコマンドを起動しました'], 'isolate'],
  'forensics.suspicious_persistence': [['有可疑程序会自动运行', 'A suspicious program starts by itself', '의심스러운 프로그램이 자동으로 실행됩니다', '不審なプログラムが自動起動します'], 'isolate'],
  'forensics.ld_preload_hook': [['每个程序都会加载一个来历不明的文件', 'Every program loads a file of unknown origin', '모든 프로그램이 출처를 알 수 없는 파일을 불러옵니다', 'すべてのプログラムが出所不明のファイルを読み込みます'], 'isolate'],
  'forensics.kernel_thread_name_on_program': [['有程序用着系统进程的名字', 'A program carries the name of a system process', '프로그램이 시스템 프로세스의 이름을 쓰고 있습니다', 'プログラムがシステムプロセスの名前を使っています'], 'isolate'],
  'forensics.container_layer_tamper': [['容器 {p} 里的文件被改过', 'Files inside container {p} were changed', '컨테이너 {p} 안의 파일이 변경되었습니다', 'コンテナ {p} 内のファイルが変更されています'], 'isolate'],
  'forensics.webroot_script_suspicious': [['网站里有来历不明的脚本', 'The website holds a script of unknown origin', '웹사이트에 출처를 알 수 없는 스크립트가 있습니다', 'サイトに出所不明のスクリプトがあります'], 'isolate'],
  'forensics.windows_web_script': [['网站里有来历不明的脚本', 'The website holds a script of unknown origin', '웹사이트에 출처를 알 수 없는 스크립트가 있습니다', 'サイトに出所不明のスクリプトがあります'], 'isolate'],
  'forensics.payment_page_script': [['付款页的代码往一个藏起来的地址发数据', 'The code of a payment page sends data to a hidden address', '결제 페이지의 코드가 숨겨진 주소로 데이터를 보냅니다', '支払いページのコードが隠されたアドレスにデータを送っています'], 'who'],
  'forensics.agent_probe_artifact': [['有文件、账号或程序的名字和攻击程序用的一样', 'A file, account or program has a name that an attack program uses', '공격 프로그램이 쓰는 이름의 파일, 계정 또는 프로그램이 있습니다', '攻撃プログラムが使う名前のファイル、アカウント、またはプログラムがあります'], 'isolate'],
  'forensics.windows_probe_artifact': [['有文件或账号的名字和攻击程序留下的一样', 'A file or account has a name that an attack program leaves behind', '공격 프로그램이 남기는 이름의 파일이나 계정이 있습니다', '攻撃プログラムが残す名前のファイルかアカウントがあります'], 'isolate'],
  'forensics.database_log_in_webroot': [['数据库把日志写进了网站目录', 'The database writes its log into the website', '데이터베이스가 웹사이트 폴더에 로그를 씁니다', 'データベースがサイトのフォルダーにログを書き込んでいます'], 'edit'],
  'forensics.tunnel_tool': [['{p} 能让外面的人绕过防火墙进来', '{p} can let people in past the firewall', '{p}(으)로 외부에서 방화벽을 우회해 들어올 수 있습니다', '{p} は外部からファイアウォールを迂回して入る道になります'], 'who'],
  'forensics.model_api_connection': [['{p} 连着一个 AI 服务', '{p} is connected to an AI service', '{p}이(가) AI 서비스에 연결되어 있습니다', '{p} が AI サービスに接続しています'], 'who'],
  'forensics.chat_ui_malicious_code': [['AI 聊天工具里有可疑代码', 'The AI chat tool contains suspicious code', 'AI 채팅 도구에 의심스러운 코드가 있습니다', 'AI チャットツールに不審なコードがあります'], 'who'],
  'forensics.chat_ui_pipe_command_exec': [['AI 聊天工具能运行系统命令', 'The AI chat tool can run system commands', 'AI 채팅 도구가 시스템 명령을 실행할 수 있습니다', 'AI チャットツールがシステムコマンドを実行できます'], 'who'],
  'forensics.llm_gateway_callback_credential_exfil': [['AI 网关的设置指向一个陌生地址', 'A setting of the AI gateway points to an unknown address', 'AI 게이트웨이 설정이 낯선 주소를 가리킵니다', 'AI ゲートウェイの設定が見知らぬアドレスを指しています'], 'who'],
  'forensics.llm_gateway_custom_code': [['AI 网关里有来历不明的代码', 'The AI gateway runs unknown code', 'AI 게이트웨이에 출처를 알 수 없는 코드가 있습니다', 'AI ゲートウェイに出所不明のコードがあります'], 'who'],
  'forensics.llm_gateway_mcp_stdio_command': [['AI 网关能运行系统命令', 'The AI gateway can run system commands', 'AI 게이트웨이가 시스템 명령을 실행할 수 있습니다', 'AI ゲートウェイがシステムコマンドを実行できます'], 'who'],
  'forensics.llm_gateway_minted_key': [['AI 网关多了一把来历不明的密钥', 'The AI gateway has an unknown new key', 'AI 게이트웨이에 출처를 알 수 없는 키가 생겼습니다', 'AI ゲートウェイに出所不明のキーがあります'], 'secret'],
  'forensics.llm_gateway_store_model_in_db': [['AI 网关的设置存在数据库里，还没有检查', 'The AI gateway keeps settings in its database, which was not checked', 'AI 게이트웨이 설정이 데이터베이스에 있어 점검하지 못했습니다', 'AI ゲートウェイの設定はデータベースにあり、未確認です'], 'export'],
  'forensics.llm_gateway_unapproved_model_route': [['AI 网关把请求发给了名单外的地址', 'The AI gateway sends requests to an unlisted address', 'AI 게이트웨이가 목록에 없는 주소로 요청을 보냅니다', 'AI ゲートウェイが許可リスト外に送信しています'], 'who'],
  'zt06.windows_defender_realtime_off': [['杀毒软件的实时保护关着', 'Real-time virus protection is off', '실시간 바이러스 보호가 꺼져 있습니다', 'ウイルス対策のリアルタイム保護が無効です'], 'edit'],
  'zt06.windows_user_writable_autostart': [['开机程序谁都能换掉', 'Anyone can replace a startup program', '누구나 시작 프로그램을 바꿀 수 있습니다', '誰でも自動起動プログラムを差し替えられます'], 'drop'],

  // Windows domain
  'ad.admincount_orphan': [['{u} 还带着以前当管理员的标记', '{u} still carries the mark of a former admin', '{u}에 예전 관리자 표시가 남아 있습니다', '{u} に以前の管理者の印が残っています'], 'edit'],
  'ad.asrep_roastable_account': [['{u} 的密码可以被离线破解', 'The password of {u} can be cracked offline', '{u}의 비밀번호를 오프라인으로 풀 수 있습니다', '{u} のパスワードはオフラインで解読できます'], 'edit'],
  'ad.kerberoastable_account': [['{u} 的密码可以被离线破解', 'The password of {u} can be cracked offline', '{u}의 비밀번호를 오프라인으로 풀 수 있습니다', '{u} のパスワードはオフラインで解読できます'], 'pass'],
  'ad.des_only_kerberos': [['{u} 用的加密方式太旧', '{u} uses outdated encryption', '{u}이(가) 오래된 암호화를 쓰고 있습니다', '{u} の暗号方式が古すぎます'], 'edit'],
  'ad.disabled_account_ssh_key': [['{u} 已停用，登录钥匙还能用', '{u} is disabled but its login key still works', '{u}은(는) 비활성인데 로그인 키가 살아 있습니다', '{u} は無効なのにログイン鍵が使えます'], 'delKey'],
  'ad.krbtgt_password_age': [['域的主密钥很久没换了', 'The domain master key is very old', '도메인 마스터 키가 오래되었습니다', 'ドメインのマスターキーが長く更新されていません'], 'pass'],
  'ad.laps_missing': [['电脑的管理员密码没有定期更换', 'Computer admin passwords are not changed regularly', '컴퓨터 관리자 비밀번호가 정기적으로 바뀌지 않습니다', 'PC の管理者パスワードが定期更新されていません'], 'edit'],
  'ad.machine_account_quota': [['普通员工能把电脑加进域', 'Ordinary users can add computers to the domain', '일반 사용자가 컴퓨터를 도메인에 추가할 수 있습니다', '一般ユーザーが PC をドメインに追加できます'], 'edit'],
  'ad.privileged_group_members': [['高权限组 {u} 里有成员', 'The powerful group {u} has members', '권한이 높은 그룹 {u}에 구성원이 있습니다', '強い権限を持つグループ {u} にメンバーがいます'], 'review'],
  'ad.privileged_not_protected_users': [['有管理员没加上额外保护', 'Some admins have no extra protection', '추가 보호가 없는 관리자가 있습니다', '追加の保護がない管理者がいます'], 'edit'],
  'ad.privileged_password_never_expires': [['管理员 {u} 的密码很久没换了', 'The password of admin {u} is very old', '관리자 {u}의 비밀번호가 오래되었습니다', '管理者 {u} のパスワードが長く変更されていません'], 'pass'],
  'ad.privileged_password_not_required': [['管理员 {u} 可以没有密码', 'Admin {u} may have no password', '관리자 {u}은(는) 비밀번호가 없어도 됩니다', '管理者 {u} はパスワードなしでも使えます'], 'pass'],
  'ad.reversible_password_encryption': [['{u} 的密码能被还原出来', 'The password of {u} can be recovered', '{u}의 비밀번호를 복원할 수 있습니다', '{u} のパスワードは復元できます'], 'pass'],
  'ad.stale_privileged_account': [['管理员 {u} 很久没登录了', 'Admin {u} has not signed in for a long time', '관리자 {u}이(가) 오랫동안 로그인하지 않았습니다', '管理者 {u} は長くログインしていません'], 'off'],
  'ad.unconstrained_delegation': [['{u} 能冒充登录它的人', '{u} can act as anyone who signs in to it', '{u}이(가) 로그인한 사람으로 가장할 수 있습니다', '{u} はログインした人になりすませます'], 'drop'],
  'ad.weak_password_policy': [['域的密码要求太松', 'Domain password rules are too weak', '도메인 비밀번호 규칙이 너무 약합니다', 'ドメインのパスワード規則が弱すぎます'], 'rules'],
};

// What strangers reach, where the rule alone does not say it. {kind} of a finding picks the title.
const CAN = ['谁都能通过 {p} 控制这台服务器', 'Anyone can control this server through {p}', '누구나 {p}(으)로 이 서버를 제어할 수 있습니다', '誰でも {p} からこのサーバーを操作できます'];
const DATA = ['谁都能读写 {p} 里的数据', 'Anyone can read and change the data in {p}', '누구나 {p}의 데이터를 읽고 바꿀 수 있습니다', '誰でも {p} のデータを読み書きできます'];
const SHARES = ['{p} 文件共享对全网开放', '{p} file sharing is open to the internet', '{p} 파일 공유가 인터넷에 열려 있습니다', '{p} のファイル共有が外部に公開されています'];
const KINDS = {
  'own_server_ssh': [['你自己的服务器 {ip} 一直登录不上这台服务器', 'A server of yours, {ip}, keeps failing to sign in to this one', '내 서버 {ip}이(가) 이 서버에 계속 로그인하지 못하고 있습니다', '自分のサーバー {ip} がこのサーバーへのログインに失敗し続けています'], 'who'],
  'database_open': [DATA, 'local'],
  'store': [['谁都能连上 {p}', 'Anyone can reach {p}', '누구나 {p}에 접속할 수 있습니다', '誰でも {p} に接続できます'], 'local'],
  'store_open': [DATA, 'local'],
  'files': [SHARES, 'inside'],
  'files_open': [SHARES, 'inside'],
  'control_open': [CAN, 'inside'],
  'desktop': [['{p} 远程桌面对全网开放', '{p} remote desktop is open to the internet', '{p} 원격 데스크톱이 인터넷에 열려 있습니다', '{p} のリモートデスクトップが外部に公開されています'], 'inside'],
  'desktop_open': [CAN, 'inside'],
  'admin_open': [['{p} 管理后台不用登录就能进', 'The {p} admin panel opens without sign-in', '{p} 관리 화면이 로그인 없이 열립니다', '{p} の管理画面がログインなしで開けます'], 'inside'],
  'monitoring': [['{p} 监控接口对全网开放', '{p} monitoring is open to the internet', '{p} 모니터링이 인터넷에 열려 있습니다', '{p} の監視情報が外部に公開されています'], 'inside'],
  'monitoring_open': [['谁都能看到 {p} 的监控数据', 'Anyone can read the monitoring data of {p}', '누구나 {p}의 모니터링 데이터를 볼 수 있습니다', '誰でも {p} の監視データを見られます'], 'inside'],
  'used': [['{p} 有黑客正在用的漏洞', '{p} has a flaw attackers already use', '{p}에 공격에 쓰이는 취약점이 있습니다', '{p} に攻撃で使われている脆弱性があります'], 'upTo'],
  'app': [OPEN, 'inside'],
  'app_open': [OPEN, 'inside'],
  'guess': [['{port} 端口对全网开放，看起来是 {p}', 'Port {port} is open to the internet and looks like {p}', '{port} 포트가 인터넷에 열려 있고 {p}(으)로 보입니다', 'ポート {port} が外部に公開されています（{p} と思われます）'], 'inside'],
};

export const RULE_IDS = Object.keys(RULES);

// Returns { title, action } for an alert from GET /api/v1/home. i is the language column.
export function alertCopy(a, i, t) {
  const rule = KINDS[a.vars?.kind] ?? RULES[a.rule];
  if (!rule) return { title: a.raw, action: t('seeFix') };
  const vars = { ...a.vars };
  if (vars.p?.startsWith('p:')) vars.p = t(vars.p);
  const fill = (s) => s.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? FALLBACK[k]?.[i] ?? '');
  let act = rule[1];
  if (act === 'upTo' && !vars.v) {
    const shut = a.before?.find((n) => n.code === 'close_until_fixed');
    act = shut ? 'shut' : 'wait';
    vars.port ??= shut?.args.port;
  }
  const title = fill(rule[0][i]);
  // An account name at the start keeps its own case.
  const named = vars[rule[0][i].match(/^\{(\w+)\}/)?.[1]];
  return { title: named ? title : title[0].toUpperCase() + title.slice(1), action: fill(DO[act][i]) };
}
// One problem on several servers is one row: the same rule with the same title and advice. A server that has it twice is in
// two rows. A row is as urgent as the first of its alerts, which come sorted, and they keep their IDs.
export function alertRows(alerts, i, t) {
  const rows = [];
  for (const a of alerts) {
    const { title, action } = alertCopy(a, i, t);
    const name = JSON.stringify([a.rule, title, action]);
    const row = rows.find((r) => r.name === name && r.alerts.every((x) => x.host !== a.host));
    if (row) row.alerts.push(a);
    else rows.push({ name, u: a.u, alerts: [a] });
  }
  return rows;
}
