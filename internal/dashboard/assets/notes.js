// What to do before a fix, or why there is none, keyed by the codes of internal/remediation/notes.go.
// Each entry is [zh, en, ko, ja]. An unknown code keeps the English text of the server.
const NOTES = {
  no_access: ['命令要看服务器的情况。先用 kyuu init 把它加进来，再运行 kyuu audit。', 'The commands depend on the host. Add it with kyuu init, then run kyuu audit.', '명령은 서버 상태에 따라 달라집니다. kyuu init으로 서버를 추가한 뒤 kyuu audit을 실행하세요.', 'コマンドはサーバーの状態によって変わります。kyuu init で追加してから kyuu audit を実行してください。'],
  need_systemd: ['这些命令需要 systemd，这台服务器没有。', 'The commands need systemd, which this host does not run.', '이 명령에는 systemd가 필요하지만 이 서버에는 없습니다.', 'これらのコマンドには systemd が必要ですが、このサーバーにはありません。'],
  ssh_port: ['管理员从 {port} 端口登录，所以不关它。', 'Administrators log in on port {port}, so it stays open.', '관리자가 {port} 포트로 로그인하므로 닫지 않습니다.', '管理者がポート {port} でログインするため、閉じません。'],
  need_tunnel: ['先让这台服务器接入 Tailscale 或 WireGuard，从内网地址登录一次，再运行 kyuu audit。没有内网通道时关掉 {port} 端口，自己也登录不了。', 'Connect this host to Tailscale or WireGuard, log in over it, then run kyuu audit again. Without a tunnel, closing port {port} locks you out.', '먼저 이 서버를 Tailscale이나 WireGuard에 연결해 내부 주소로 로그인한 뒤 kyuu audit을 다시 실행하세요. 내부 통로 없이 {port} 포트를 닫으면 본인도 로그인할 수 없습니다.', 'まずこのサーバーを Tailscale か WireGuard につなぎ、内部アドレスでログインしてから kyuu audit を再実行してください。内部の経路がないままポート {port} を閉じると、自分もログインできなくなります。'],
  login_over_tunnel: ['先从内网登录一次：{login}', 'Log in over the tunnel first: {login}', '먼저 내부망으로 로그인하세요: {login}', '先に内部ネットワーク経由でログインします: {login}'],
  kyuu_over_tunnel: ['KYUU 从 {old} 登录。把 kyuu.yaml 里的地址换成 {new}。', 'kyuu logs in to {old}. Set the host to {new} in kyuu.yaml.', 'KYUU는 {old}(으)로 로그인합니다. kyuu.yaml의 주소를 {new}(으)로 바꾸세요.', 'KYUU は {old} にログインしています。kyuu.yaml のアドレスを {new} に変えてください。'],
  clients_cut_off: ['这些公网地址正连着 {port} 端口，改完会断开：{clients}', 'Connected to port {port} over the internet now, and cut off by the change: {clients}', '지금 인터넷에서 {port} 포트에 연결되어 있고 변경하면 끊어지는 주소: {clients}', '今インターネットからポート {port} に接続中で、変更すると切断されるアドレス: {clients}'],
  over_ssh: ['要在自己电脑上用 {port} 端口，保持这条命令运行：{command}', 'To use port {port} from your computer, keep this running: {command}', '내 컴퓨터에서 {port} 포트를 쓰려면 이 명령을 실행해 두세요: {command}', '自分のパソコンからポート {port} を使うには、このコマンドを実行したままにします: {command}'],
  cloudflare_only: ['Cloudflare 照常能访问 {port} 端口，公网上的其他地址不能。', 'Cloudflare goes on reaching port {port}. Other addresses on the internet do not.', 'Cloudflare는 계속 {port} 포트에 접속할 수 있고, 인터넷의 다른 주소는 접속할 수 없습니다.', 'Cloudflare は引き続きポート {port} に接続できます。インターネット上の他のアドレスは接続できません。'],
  behind_proxy: ['{file} 里的网站 {name} 会把访客转过去，关掉它的端口没有用。', 'The site {name} in {file} passes visitors on to it. Closing its port does not change that.', '{file}의 사이트 {name}이(가) 방문자를 이곳으로 넘깁니다. 포트를 닫아도 달라지지 않습니다.', '{file} のサイト {name} が訪問者をここへ渡します。ポートを閉じても変わりません。'],
};

export const NOTE_CODES = Object.keys(NOTES);

// Returns the sentence for a note of an alert. i is the language column.
export const noteCopy = (n, i) => (NOTES[n.code] ? NOTES[n.code][i].replace(/\{(\w+)\}/g, (_, k) => n.args?.[k] ?? '') : n.text);
