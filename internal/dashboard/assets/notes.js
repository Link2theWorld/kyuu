// What to do before a fix, or why there is none, keyed by the codes of internal/remediation/notes.go.
// Each entry is [zh, en, ko, ja]. An unknown code keeps the English text of the server.
const NOTES = {
  no_access: ['命令要看服务器的情况。先用 kyuu init 把它加进来，再运行 kyuu audit。', 'The commands depend on the host. Add it with kyuu init, then run kyuu audit.', '명령은 서버 상태에 따라 달라집니다. kyuu init으로 서버를 추가한 뒤 kyuu audit을 실행하세요.', 'コマンドはサーバーの状態によって変わります。kyuu init で追加してから kyuu audit を実行してください。'],
  need_systemd: ['这些命令需要 systemd，这台服务器没有。', 'The commands need systemd, which this host does not run.', '이 명령에는 systemd가 필요하지만 이 서버에는 없습니다.', 'これらのコマンドには systemd が必要ですが、このサーバーにはありません。'],
  ssh_port: ['管理员从 {port} 端口登录，所以不关它。', 'Administrators log in on port {port}, so it stays open.', '관리자가 {port} 포트로 로그인하므로 닫지 않습니다.', '管理者がポート {port} でログインするため、閉じません。'],
  need_tunnel: ['先让这台服务器接入 Tailscale 或 WireGuard，从内网地址登录一次，再运行 kyuu audit。没有内网通道时关掉 {port} 端口，自己也登录不了。', 'Connect this host to Tailscale or WireGuard, log in over it, then run kyuu audit again. Without a tunnel, closing port {port} locks you out.', '먼저 이 서버를 Tailscale이나 WireGuard에 연결해 내부 주소로 로그인한 뒤 kyuu audit을 다시 실행하세요. 내부 통로 없이 {port} 포트를 닫으면 본인도 로그인할 수 없습니다.', 'まずこのサーバーを Tailscale か WireGuard につなぎ、内部アドレスでログインしてから kyuu audit を再実行してください。内部の経路がないままポート {port} を閉じると、自分もログインできなくなります。'],
  login_over_tunnel: ['先从内网登录一次：{login}', 'Log in over the tunnel first: {login}', '먼저 내부망으로 로그인하세요: {login}', '先に内部ネットワーク経由でログインします: {login}'],
  need_key: ['还没有管理员能用钥匙登录。在自己电脑上运行这条命令，生成钥匙并加到服务器，再运行 kyuu audit：{command}', 'No administrator can log in with a key. Create one on your computer and add it to the server, then run kyuu audit again: {command}', '아직 키로 로그인할 수 있는 관리자가 없습니다. 내 컴퓨터에서 이 명령으로 키를 만들어 서버에 추가한 뒤 kyuu audit을 다시 실행하세요: {command}', '鍵でログインできる管理者がまだいません。自分のパソコンでこのコマンドを実行して鍵を作り、サーバーに追加してから kyuu audit を再実行してください: {command}'],
  keys_off: ['这台服务器不接受钥匙登录。先从登录设置里删掉 PubkeyAuthentication no 这一行，重新加载 sshd，再运行 kyuu audit。', 'sshd refuses keys. Remove the line PubkeyAuthentication no from its settings, reload it, then run kyuu audit again.', '이 서버의 sshd는 키를 거부합니다. 설정에서 PubkeyAuthentication no 줄을 지우고 sshd를 다시 불러온 뒤 kyuu audit을 다시 실행하세요.', 'この sshd は鍵を受け付けません。設定から PubkeyAuthentication no の行を削除して再読み込みし、kyuu audit を再実行してください。'],
  login_with_key: ['先在自己电脑上确认钥匙能登录：{login}', 'Check from your computer that the key gets you in: {login}', '먼저 내 컴퓨터에서 키로 로그인되는지 확인하세요: {login}', '先に自分のパソコンから鍵でログインできることを確認します: {login}'],
  loses_login: ['这些账号没有钥匙，改完就不能远程登录：{accounts}', 'These accounts have no key and can no longer log in over SSH: {accounts}', '키가 없어 변경 후 원격 로그인할 수 없는 계정: {accounts}', '鍵がなく、変更後はリモートログインできなくなるアカウント: {accounts}'],
  match_blocks: ['登录设置里有 {count} 个 Match 段，可能仍允许某些登录用密码。这次改动不包括它们。', 'Match blocks in the settings of sshd can still allow passwords for some logins: {count}. The change does not cover them.', 'sshd 설정의 Match 블록 {count}개가 일부 로그인에 비밀번호를 계속 허용할 수 있습니다. 이번 변경에는 포함되지 않습니다.', 'sshd の設定にある {count} 個の Match ブロックが、一部のログインでパスワードを許可し続ける場合があります。今回の変更には含まれません。'],
  kyuu_over_tunnel: ['KYUU 从 {old} 登录。把 kyuu.yaml 里的地址换成 {new}。', 'kyuu logs in to {old}. Set the host to {new} in kyuu.yaml.', 'KYUU는 {old}(으)로 로그인합니다. kyuu.yaml의 주소를 {new}(으)로 바꾸세요.', 'KYUU は {old} にログインしています。kyuu.yaml のアドレスを {new} に変えてください。'],
  clients_cut_off: ['这些公网地址正连着 {port} 端口，改完会断开：{clients}', 'Connected to port {port} over the internet now, and cut off by the change: {clients}', '지금 인터넷에서 {port} 포트에 연결되어 있고 변경하면 끊어지는 주소: {clients}', '今インターネットからポート {port} に接続中で、変更すると切断されるアドレス: {clients}'],
  only_over_ssh: ['改完后只能通过 SSH 打开它。先在自己电脑上运行这条命令，不要关掉：{command}', 'Afterwards it opens only over SSH. Run this on your computer first and keep it running: {command}', '변경 후에는 SSH로만 열 수 있습니다. 먼저 내 컴퓨터에서 이 명령을 실행해 두세요: {command}', '変更後は SSH 経由でしか開けません。先に自分のパソコンでこのコマンドを実行したままにします: {command}'],
  local_address: ['把平时用的地址里的 IP 或域名换成 127.0.0.1，能打开再继续。', 'In the address you use for it, put 127.0.0.1 in place of the IP or domain. Go on when it opens.', '평소 쓰는 주소에서 IP나 도메인을 127.0.0.1로 바꿔 열리면 계속하세요.', '普段使うアドレスの IP またはドメインを 127.0.0.1 に変え、開けたら続けてください。'],
  need_ssh: ['这台服务器没有开 SSH 登录，{port} 端口可能是唯一的入口。先装好 SSH 并登录一次，再运行 kyuu audit。', 'SSH does not run on this server, so port {port} may be the only way in. Set SSH up and log in over it, then run kyuu audit again.', '이 서버에는 SSH가 없어 {port} 포트가 유일한 통로일 수 있습니다. SSH를 설치해 한 번 로그인한 뒤 kyuu audit을 다시 실행하세요.', 'このサーバーでは SSH が動いていないため、ポート {port} が唯一の入口かもしれません。SSH を用意して一度ログインしてから kyuu audit を再実行してください。'],
  over_ssh: ['要在自己电脑上用 {port} 端口，保持这条命令运行：{command}', 'To use port {port} from your computer, keep this running: {command}', '내 컴퓨터에서 {port} 포트를 쓰려면 이 명령을 실행해 두세요: {command}', '自分のパソコンからポート {port} を使うには、このコマンドを実行したままにします: {command}'],
  cloudflare_only: ['Cloudflare 照常能访问 {port} 端口，公网上的其他地址不能。', 'Cloudflare goes on reaching port {port}. Other addresses on the internet do not.', 'Cloudflare는 계속 {port} 포트에 접속할 수 있고, 인터넷의 다른 주소는 접속할 수 없습니다.', 'Cloudflare は引き続きポート {port} に接続できます。インターネット上の他のアドレスは接続できません。'],
  tried: ['在 {systems} 上试过', 'Tried on {systems}', '{systems}에서 시험함', '{systems} で試行済み'],
  not_tried: ['没有在 {system} 上试过', 'Not tried on {system}', '{system}에서는 시험하지 않음', '{system} では未試行'],
  behind_proxy: ['{file} 里的网站 {name} 会把访客转过去，关掉它的端口没有用。', 'The site {name} in {file} passes visitors on to it. Closing its port does not change that.', '{file}의 사이트 {name}이(가) 방문자를 이곳으로 넘깁니다. 포트를 닫아도 달라지지 않습니다.', '{file} のサイト {name} が訪問者をここへ渡します。ポートを閉じても変わりません。'],
};

export const NOTE_CODES = Object.keys(NOTES);

// Returns the sentence for a note of an alert. i is the language column.
export const noteCopy = (n, i) => (NOTES[n.code] ? NOTES[n.code][i].replace(/\{(\w+)\}/g, (_, k) => n.args?.[k] ?? '') : n.text);
