// What to do before a fix, or why there is none, keyed by the codes of internal/remediation/notes.go.
// Each entry is [zh, en, ko, ja]. An unknown code keeps the English text of the server.
const NOTES = {
  no_access: ['命令要看服务器的情况。先用 kyuu init 把它加进来，再运行 kyuu audit。', 'The commands depend on the host. Add it with kyuu init, then run kyuu audit.', '명령은 서버 상태에 따라 달라집니다. kyuu init으로 서버를 추가한 뒤 kyuu audit을 실행하세요.', 'コマンドはサーバーの状態によって変わります。kyuu init で追加してから kyuu audit を実行してください。'],
  need_systemd: ['这些命令需要 systemd，这台服务器没有。', 'The commands need systemd, which this host does not run.', '이 명령에는 systemd가 필요하지만 이 서버에는 없습니다.', 'これらのコマンドには systemd が必要ですが、このサーバーにはありません。'],
  ssh_port: ['管理员从 {port} 端口登录，所以不关它。', 'Administrators log in on port {port}, so it stays open.', '관리자가 {port} 포트로 로그인하므로 닫지 않습니다.', '管理者がポート {port} でログインするため、閉じません。'],
  need_tunnel: ['先让这台服务器接入 Tailscale 或 WireGuard，从内网地址登录一次，再运行 kyuu audit。没有内网通道时关掉 {port} 端口，自己也登录不了。', 'Connect this host to Tailscale or WireGuard, log in over it, then run kyuu audit again. Without a tunnel, closing port {port} locks you out.', '먼저 이 서버를 Tailscale이나 WireGuard에 연결해 내부 주소로 로그인한 뒤 kyuu audit을 다시 실행하세요. 내부 통로 없이 {port} 포트를 닫으면 본인도 로그인할 수 없습니다.', 'まずこのサーバーを Tailscale か WireGuard につなぎ、内部アドレスでログインしてから kyuu audit を再実行してください。内部の経路がないままポート {port} を閉じると、自分もログインできなくなります。'],
  login_over_tunnel: ['先从内网登录一次：{login}', 'Log in over the tunnel first: {login}', '먼저 내부망으로 로그인하세요: {login}', '先に内部ネットワーク経由でログインします: {login}'],
  kyuu_over_tunnel: ['KYUU 现在从 {old} 登录。改完后把 kyuu.yaml 里的地址换成 {new}。', 'kyuu logs in to {old}. Set the host to {new} in kyuu.yaml after the change.', 'KYUU는 지금 {old}(으)로 로그인합니다. 변경한 뒤 kyuu.yaml의 주소를 {new}(으)로 바꾸세요.', 'KYUU は今 {old} にログインしています。変更後、kyuu.yaml のアドレスを {new} に変えてください。'],
};

export const NOTE_CODES = Object.keys(NOTES);

// Returns the sentence for a note of an alert. i is the language column.
export const noteCopy = (n, i) => (NOTES[n.code] ? NOTES[n.code][i].replace(/\{(\w+)\}/g, (_, k) => n.args?.[k] ?? '') : n.text);
