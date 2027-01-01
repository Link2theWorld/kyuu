// Connecting a server: a form, then the one command that a person runs in a terminal. The same for taking KYUU off a
// server, a new address, and what the window of the Mac app can do about them.
import { sameDialog, showDialog } from './dialog.js';
import { fill, nameOf } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';
import { auditButton, command } from './page.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  add: ['添加服务器', 'Add a server', '서버 추가', 'サーバーを追加'],
  again: ['重新接入', 'Connect it again', '다시 연결', '接続し直す'],
  account: ['KYUU 会在服务器上建一个账号 kyuu-ro，它只能做体检。', 'KYUU adds the account kyuu-ro to the server. It can only run checks.', 'KYUU가 서버에 kyuu-ro 계정을 만듭니다. 이 계정은 점검만 할 수 있습니다.', 'KYUU がサーバーにアカウント kyuu-ro を作ります。このアカウントは点検しかできません。'],
  host: ['服务器地址', 'Server address', '서버 주소', 'サーバーのアドレス'],
  login: ['你的登录账号', 'You log in as', '로그인 계정', 'ログインするアカウント'],
  port: ['端口', 'Port', '포트', 'ポート'],
  key: ['你的密钥文件（用密码登录就留空）', 'Your key file (empty if you use a password)', '내 키 파일 (비밀번호로 로그인하면 비워 두세요)', '自分の鍵ファイル（パスワードでログインするなら空欄）'],
  newPass: ['给 KYUU 设一个口令（至少 10 个字符）', 'Choose a passphrase for KYUU (at least 10 characters)', 'KYUU 암호 정하기 (10자 이상)', 'KYUU のパスフレーズを決める（10 文字以上）'],
  samePass: ['再输一遍', 'The same passphrase again', '암호 다시 입력', 'もう一度入力'],
  passNote: ['它锁住 KYUU 的登录钥匙，每次启动 KYUU 都要输入。忘了没法找回。', 'It locks the login key of KYUU, which asks for it at every start. Nobody can recover it.', 'KYUU의 로그인 키를 잠그며, KYUU를 시작할 때마다 입력합니다. 잊으면 복구할 수 없습니다.', 'KYUU のログイン用の鍵を守るもので、KYUU を起動するたびに入力します。忘れると復元できません。'],
  oldPass: ['KYUU 的口令', 'Passphrase of KYUU', 'KYUU 암호', 'KYUU のパスフレーズ'],
  differ: ['两次输入的口令不一样', 'The two passphrases differ', '두 암호가 서로 다릅니다', '2 つのパスフレーズが一致しません'],
  next: ['下一步', 'Next', '다음', '次へ'],
  connected: ['已接入', 'Connected', '연결됨', '接続済み'],
  remove: ['移除', 'Remove', '제거', '取り除く'],
  anyway: ['直接移除', 'Remove it anyway', '그대로 제거', 'そのまま取り除く'],
  removeAsk: ['移除 {id}', 'Remove {id}', '{id} 제거', '{id} を取り除く'],
  removeSub: ['KYUU 不再体检它。', 'KYUU no longer checks it.', 'KYUU가 더 이상 점검하지 않습니다.', 'KYUU はこのサーバーを点検しなくなります。'],
  left: ['清掉服务器上的 KYUU', 'Take KYUU off the server', '서버에서 KYUU 지우기', 'サーバーから KYUU を消す'],
  leftSub: ['{host} 上还有 KYUU 的账号和脚本。在终端里运行这条命令，用你自己的账号登录，就能删掉它们。', 'The accounts and scripts of KYUU are still on {host}. Run this command in a terminal and log in with your own account. It deletes them.', '{host}에 KYUU의 계정과 스크립트가 남아 있습니다. 터미널에서 이 명령을 실행하고 내 계정으로 로그인하면 지워집니다.', '{host} には KYUU のアカウントとスクリプトが残っています。ターミナルでこのコマンドを実行し、自分のアカウントでログインすると消えます。'],
  close: ['关闭', 'Close', '닫기', '閉じる'],
  move: ['改地址', 'Change the address', '주소 바꾸기', 'アドレスを変更'],
  save: ['保存', 'Save', '저장', '保存'],
  lastRead: ['上次查到：{time}', 'Last checked: {time}', '마지막 점검: {time}', '最後の点検：{time}'],

  run: ['在终端里运行一条命令', 'Run one command in a terminal', '터미널에서 명령 하나 실행', 'ターミナルでコマンドを 1 つ実行'],
  runSub: ['在运行 KYUU 的电脑上新开一个终端窗口，粘贴后按回车。它会登录 {login}，要密码时在终端里输入。', 'On the computer that runs KYUU, open a new terminal window, paste it and press Enter. It logs in as {login}. Type the password there if it asks.', 'KYUU를 실행 중인 컴퓨터에서 새 터미널 창을 열고 붙여 넣은 뒤 Enter를 누르세요. {login}(으)로 로그인하며, 비밀번호는 터미널에 입력합니다.', 'KYUU を実行しているコンピューターで新しいターミナルを開き、貼り付けて Enter を押します。{login} としてログインします。パスワードを聞かれたら、ターミナルに入力します。'],
  inTerminal: ['打开终端运行', 'Run in Terminal', '터미널에서 실행', 'ターミナルで実行'],
  inShellSub: ['它会登录 {login}，要密码时在终端里输入。', 'It logs in as {login}. Type the password there if it asks.', '{login}(으)로 로그인하며, 비밀번호는 터미널에 입력합니다.', '{login} としてログインします。パスワードを聞かれたら、ターミナルに入力します。'],
  term: ['会打开终端，要密码时在那里输。', 'This opens Terminal. Type the password there if it asks.', '터미널이 열립니다. 비밀번호를 물으면 거기에 입력합니다.', 'ターミナルが開きます。パスワードを聞かれたら、そこに入力します。'],
  paste: ['在运行 KYUU 的电脑上新开一个终端窗口，粘贴后按回车。要密码时在那里输。', 'On the computer that runs KYUU, open a new terminal window, paste it and press Enter. Type the password there if it asks.', 'KYUU를 실행 중인 컴퓨터에서 새 터미널 창을 열고 붙여 넣은 뒤 Enter를 누르세요. 비밀번호를 물으면 거기에 입력합니다.', 'KYUU を実行しているコンピューターで新しいターミナルを開き、貼り付けて Enter を押します。パスワードを聞かれたら、そこに入力します。'],
  orPaste: ['或者自己粘贴运行', 'Or paste it yourself', '또는 직접 붙여 넣기', 'または自分で貼り付けて実行'],
  waiting: ['运行完，体检会自动开始', 'The check starts when the command is done', '명령이 끝나면 점검이 시작됩니다', 'コマンドが終わると、点検が始まります'],
  notSaved: ['服务器接好了，但 KYUU 没能把它记下来。再运行一次这条命令。', 'The server is ready, but KYUU could not save it. Run the command again.', '서버는 준비됐지만 KYUU가 저장하지 못했습니다. 이 명령을 다시 실행하세요.', 'サーバーの準備はできましたが、KYUU が保存できませんでした。このコマンドをもう一度実行します。'],
  'e:login': ['账号、密码或钥匙不对', 'Wrong account, password or key', '계정, 비밀번호 또는 키가 맞지 않음', 'アカウント、パスワード、鍵のどれかが違います'],
  'e:copy': ['文件没有传过去', 'The files did not arrive', '파일을 보내지 못했습니다', 'ファイルを送れませんでした'],
  'e:sudo': ['没有拿到管理员权限', 'No administrator rights', '관리자 권한을 얻지 못했습니다', '管理者権限を得られませんでした'],
  'e:setup': ['服务器上的设置没做完', 'The setup on the server did not finish', '서버 설정을 마치지 못했습니다', 'サーバーでの設定が終わりませんでした'],
  'e:stopped': ['命令中途停了', 'The command was stopped', '명령이 중간에 멈췄습니다', 'コマンドが途中で止まりました'],
  'e:other': ['没有接上', 'Not connected', '연결하지 못했습니다', '接続できませんでした'],
  // What to do about each reason
  'do:refused': ['看看端口号对不对，服务器的 SSH 开着没有。', 'Check the port number, and that SSH runs on the server.', '포트 번호가 맞는지, 서버에서 SSH가 실행 중인지 확인하세요.', 'ポート番号と、サーバーで SSH が動いているかを確認します。'],
  'do:timeout': ['看看服务器开着没有，防火墙有没有放行这个端口。', 'Check that the server is on, and that its firewall lets this port through.', '서버가 켜져 있는지, 방화벽이 이 포트를 허용하는지 확인하세요.', 'サーバーが起動しているか、ファイアウォールがこのポートを通しているかを確認します。'],
  cutOne: ['KYUU 正在这台上拦 {address}。这台电脑要是刚换到这个地址，换个网络再试。', 'KYUU blocks {address} on this server. If this computer has just moved to that address, try from another network.', 'KYUU가 이 서버에서 {address}을(를) 차단하고 있습니다. 이 컴퓨터가 방금 그 주소로 바뀌었다면 다른 네트워크에서 시도하세요.', 'KYUU はこのサーバーで {address} をブロックしています。このコンピューターがそのアドレスに変わったばかりなら、別のネットワークで試してください。'],
  cutMany: ['KYUU 正在这台上拦 {n} 个地址。这台电脑要是刚换过网络，换一个再试。', 'KYUU blocks {n} addresses on this server. If this computer has just changed networks, try from another one.', 'KYUU가 이 서버에서 주소 {n}개를 차단하고 있습니다. 이 컴퓨터의 네트워크가 방금 바뀌었다면 다른 네트워크에서 시도하세요.', 'KYUU はこのサーバーで {n} 個のアドレスをブロックしています。このコンピューターのネットワークを変えたばかりなら、別のネットワークで試してください。'],
  'do:no_name': ['看看地址有没有打错。', 'Check the address for a typing mistake.', '주소를 잘못 입력하지 않았는지 확인하세요.', 'アドレスの打ち間違いがないか確認します。'],
  'do:no_route': ['看看这台电脑的网络和 VPN。', 'Check the network and the VPN of this computer.', '이 컴퓨터의 네트워크와 VPN을 확인하세요.', 'このコンピューターのネットワークと VPN を確認します。'],
  'do:closed': ['看看端口号对不对，服务器有没有限制谁能登录。', 'Check the port number, and whether the server limits who may log in.', '포트 번호가 맞는지, 서버가 접속을 제한하는지 확인하세요.', 'ポート番号と、サーバーが接続元を制限していないかを確認します。'],
  'do:host_key_changed': ['重装过系统，就先运行 {forget}，再试一次。没有重装过，先别登录。', 'If the system was installed again, run {forget} and try again. If not, do not log in.', '시스템을 다시 설치했다면 {forget} 실행 후 다시 시도하세요. 아니라면 로그인하지 마세요.', 'システムを入れ直したなら、{forget} を実行してからやり直します。入れ直していないなら、ログインしないでください。'],
  'do:host_key': ['再运行一次，问到时输入 yes。', 'Run it again, and type yes when it asks.', '다시 실행하고, 물어보면 yes를 입력하세요.', 'もう一度実行し、聞かれたら yes と入力します。'],
  'do:login': ['看看账号 {login}、密码和密钥文件对不对。', 'Check the account {login}, the password and the key file.', '계정 {login}, 비밀번호, 키 파일이 맞는지 확인하세요.', 'アカウント {login}、パスワード、鍵ファイルを確認します。'],
  'do:copy': ['看看服务器的磁盘满了没有。', 'Check whether the disk of the server is full.', '서버 디스크가 가득 찼는지 확인하세요.', 'サーバーのディスクがいっぱいでないか確認します。'],
  'do:sudo': ['看看 sudo 密码，或者换成 root 登录。', 'Check the sudo password, or log in as root.', 'sudo 비밀번호를 확인하거나 root로 로그인하세요.', 'sudo のパスワードを確認するか、root でログインします。'],
  'do:setup': ['原因在终端里。改好后再运行一次。', 'The reason is in the terminal. Run it again after the fix.', '원인은 터미널에 있습니다. 고친 뒤 다시 실행하세요.', '理由はターミナルに出ています。直してから、もう一度実行します。'],
  'do:stopped': ['再运行一次就行。', 'Run it again.', '다시 실행하세요.', 'もう一度実行します。'],
  'do:ports': ['服务器上要有 ss 这个命令。装上 iproute2（Fedora、Rocky、CentOS 上叫 iproute），再体检一次。', 'The server needs the command ss. Install iproute2 (iproute on Fedora, Rocky and CentOS), then check again.', '서버에 ss 명령이 있어야 합니다. iproute2(Fedora, Rocky, CentOS에서는 iproute)를 설치한 뒤 다시 점검하세요.', 'サーバーに ss コマンドが必要です。iproute2（Fedora、Rocky、CentOS では iproute）を入れてから、もう一度点検します。'],
  'do:other': ['原因在终端里。改好后再运行一次。', 'The reason is in the terminal. Run it again after the fix.', '원인은 터미널에 있습니다. 고친 뒤 다시 실행하세요.', '理由はターミナルに出ています。直してから、もう一度実行します。'],
  script: ['看这条命令的脚本', 'See the script of this command', '이 명령의 스크립트 보기', 'このコマンドのスクリプトを見る'],
  change: ['上一步', 'Back', '이전', '戻る'],

  sample: ['示例数据', 'Sample data', '예시 데이터', 'サンプルデータ'],
  mine: ['接入我的服务器', 'Connect my server', '내 서버 연결하기', '自分のサーバーを接続'],
  seeSample: ['看示例数据', 'See sample data', '예시 데이터 보기', 'サンプルデータを見る'],
};
export const say = (t, key, v) => fill(T[key][t.at], v);

// The window of the Mac app. It opens the sample data or the own servers, and the script in a terminal.
const shell = globalThis.webkit?.messageHandlers?.kyuu;
export const toShell = (what) => shell?.postMessage(what);
// What a page offers about the sample data: its name, and in the Mac app the way to the own servers.
export const samplePill = (t, d) => (d.sample ? html`<span class="pill work">${say(t, 'sample')}</span>` : '');
export const toMine = (t, d, cls) => (d.sample && shell ? html`<button class="${cls}" data-shell="mine">${icon('assets', 19)}<span>${say(t, 'mine')}</span></button>` : '');
export const toSample = (t, d) => (d.sample || !shell ? '' : html`<button class="more-link" data-shell="sample">${say(t, 'seeSample')}${icon('chev', 16)}</button>`);
export const addButton = (t, d, cls) => (d.setup ? html`<button class="${cls}" data-server="" aria-label="${say(t, 'add')}">${icon('plus', 19)}<span>${say(t, 'add')}</span></button>` : '');
// Servers with this reason get their setup again.
export const SETUP = ['no_key', 'login', 'host_key', 'host_key_changed'];
export const againButton = (t, d, id) => (known(d, id) ? html`<button class="btn small" data-server="${id}">${say(t, 'again')}</button>` : '');

// Buttons and lines on the page of a server.
const known = (d, id) => d.setup?.connected.some((s) => s.id === id);
export const removeButton = (t, d, id) => (known(d, id) ? html`<button class="round" data-server="${id}" data-act="ask" aria-label="${say(t, 'remove')}">${icon('bin', 19)}<span>${say(t, 'remove')}</span></button>` : '');
const moveButton = (t, d, id) => (known(d, id) ? html`<button class="btn small quiet" data-server="${id}" data-act="move">${say(t, 'move')}</button>` : '');
export const reachButtons = (t, d, s) => (['unreachable', 'ports'].includes(s.why) ? html`<div class="acts-line">${auditButton(t, d, 'btn small')}${s.why === 'ports' ? '' : moveButton(t, d, s.id)}</div>` : '');
// The owner may have moved to an address that KYUU blocks there, such as that of a phone. Nobody gets an answer then.
function cutOff(t, d, s) {
  const on = s.how === 'timeout' ? d.actions.filter((a) => a.kind.startsWith('block_source') && a.target_id === s.id && ['active', 'applying'].includes(a.status) && a.channel !== 'edge') : [];
  const n = on.reduce((sum, a) => sum + (a.count || 1), 0);
  return n ? html`<p>${n > 1 ? say(t, 'cutMany', { n }) : say(t, 'cutOne', { address: on[0].subject })} <a class="more-link" href="#protection/blocked">${t('blocked')}${icon('chev', 16)}</a></p>` : '';
}
export const howToReach = (t, d, s, when) => (s.why === 'ports' ? html`<p class="muted">${say(t, 'do:ports')}</p>` : s.how ? html`${cutOff(t, d, s)}<p class="muted">${say(t, `do:${s.how}`)}</p>${s.read ? html`<p class="muted">${say(t, 'lastRead', { time: when(s.read) })}</p>` : ''}` : '');

// The field of a form that an error is about.
const FIELDS = { server: 'host', same_host: 'host', other_host: 'host', no_key_file: 'key_file', passphrase: 'passphrase', too_short: 'passphrase', differ: 'same' };
export const toField = (box, code) => (box.querySelector(`[name="${FIELDS[code]}"]`) || box.querySelector('[autofocus]'))?.focus();

// Host and port of an address that has both.
const hostPort = (address) => /^\[?(.+?)\]?:(\d+)$/.exec(address.includes('[') || address.split(':').length === 2 ? address : '')?.slice(1) || [];
// Why the command for a server failed, and what to do. address has the port, unless that is 22.
export function whyStopped(t, name, { login, address }) {
  const why = `do:${name}` in T ? name : 'other';
  const [host, port] = hostPort(address);
  return {
    title: `e:${why}` in T ? say(t, `e:${why}`) : t(`w:${why}`),
    todo: say(t, `do:${why}`, { login, forget: `ssh-keygen -R '${port ? `[${host}]:${port}` : address}'` }),
  };
}
export function stopped(t, p) {
  const { title, todo } = whyStopped(t, p.why, { login: p.login, address: p.port === 22 ? p.host : `[${p.host}]:${p.port}` });
  return html`<section role="alert"><p class="bad">${title}</p><p>${todo}</p></section>`;
}

// The dialog. send posts a change, shows the new data on the page and returns it. post only posts it. words says why
// something failed.
export function createServers(box, { send, post, words }) {
  let t;
  let d;
  let view = ''; // a key of DRAW, or '' while the dialog is closed or belongs to a question
  let typed = {};
  let failed = '';
  let shown; // the reason in the view command
  let of; // the server that is to be removed or moved
  let anyway; // whether that one is removed although its blocks stay
  let left; // the command that takes KYUU off the removed server

  const waits = () => (d.setup.pending?.block ? null : d.setup.pending); // the other command is that of guard.js
  const input = (name, label, rest = '') => html`<label><span>${say(t, label)}</span><input name="${name}" value="${typed[name] || ''}" autocomplete="off" autocapitalize="off" spellcheck="false" ${rest}></label>`;
  const secret = (name, label) => html`<label><span>${say(t, label)}</span><input name="${name}" type="password" autocomplete="off" required></label>`;
  const trouble = () => (failed ? html`<p class="bad" role="alert">${failed}</p>` : '');
  const quiet = (what, label) => html`<button type="button" class="btn quiet" data-act="${what}">${label}</button>`;

  // The command, with a button that runs it where the window can. which is what the Mac app calls it.
  const toRun = (text, which) => html`<section>${shell ? html`<button type="button" class="btn" data-act="${which}" autofocus>${say(t, 'inTerminal')}</button>` : ''}
        ${command(t, 'connect', text, shell ? say(t, 'orPaste') : '')}</section>`;
  const script = (text) => html`<details><summary>${say(t, 'script')}</summary><pre class="mono">${text}</pre></details>`;

  const DRAW = {
    form() {
      const { passphrase, connected } = d.setup;
      return html`<form><h2>${say(t, 'add')}</h2><p class="muted">${say(t, 'account')}</p>
        <section>${input('host', 'host', html`placeholder="203.0.113.10" required autofocus`)}
        <div class="pair">${input('login', 'login', html`placeholder="root"`)}${input('port', 'port', html`placeholder="22" inputmode="numeric"`)}</div>
        ${input('key_file', 'key', html`placeholder="~/.ssh/id_ed25519"`)}
        ${passphrase === 'new' ? html`${secret('passphrase', 'newPass')}${secret('same', 'samePass')}<p class="muted">${say(t, 'passNote')}</p>` : passphrase === 'old' ? secret('passphrase', 'oldPass') : ''}</section>
        ${trouble()}<div><button class="btn">${say(t, 'next')}</button>${quiet('close', t('cancel'))}</div>
        ${connected.length ? html`<details><summary>${say(t, 'connected')} ${connected.length}</summary><ul class="rows">${connected.map((s) => html`<li class="row"><span class="grow"><b>${nameOf(s.id)}</b><span class="sub">${s.address}</span></span><button type="button" class="btn small quiet" data-act="ask" data-id="${s.id}">${say(t, 'remove')}</button></li>`)}</ul></details>` : ''}</form>`;
    },
    command() {
      const p = d.setup.pending;
      const login = `${p.login}@${p.host}`;
      return html`<form><h2>${say(t, 'run')}</h2><p>${say(t, shell ? 'inShellSub' : 'runSub', { login })}</p>
        ${p.why ? stopped(t, p) : ''}${toRun(p.command, 'terminal')}
        ${p.why ? '' : p.failed ? html`<p class="bad" role="alert">${say(t, 'notSaved')}</p>` : html`<p class="wait" role="status">${icon('again', 18, 2, 'turn')}${say(t, 'waiting')}</p>`}
        ${script(p.script)}
        <div>${quiet('back', say(t, 'change'))}${quiet('close', t('cancel'))}</div></form>`;
    },
    remove: () => html`<form><h2>${say(t, 'removeAsk', { id: nameOf(of) })}</h2><p>${say(t, 'removeSub')}</p>${trouble()}
      <div><button class="btn">${say(t, anyway ? 'anyway' : 'remove')}</button>${quiet('close', t('cancel'))}</div></form>`,
    left: () => html`<form><h2>${say(t, 'left')}</h2><p>${say(t, 'leftSub', { host: of })}</p>
      ${toRun(left.command, 'cleanup')}${script(left.script)}
      <div>${quiet('close', say(t, 'close'))}</div></form>`,
    move: () => html`<form><h2>${say(t, 'move')}</h2>
      <section>${input('host', 'host', html`required autofocus`)}${input('port', 'port', html`placeholder="22" inputmode="numeric"`)}</section>
      ${trouble()}<div><button class="btn">${say(t, 'save')}</button>${quiet('close', t('cancel'))}</div></form>`,
  };
  function show(next, why = '', code = '') {
    view = next;
    shown = d.setup?.pending?.why;
    failed = why;
    put(box, DRAW[view]());
    if (!box.open) showDialog(box, () => { view = ''; });
    toField(box, code);
  }

  box.addEventListener('submit', async (e) => {
    if (!view) return;
    e.preventDefault();
    const { passphrase = '', same, ...rest } = Object.fromEntries(new FormData(e.target));
    const was = view;
    const button = box.querySelector('.btn');
    if (was !== 'remove') typed = rest;
    if (was === 'form') {
      if (same !== undefined && same !== passphrase) {
        show('form', say(t, 'differ'), 'differ');
        return;
      }
    }
    button.disabled = true;
    const here = sameDialog(box);
    try {
      if (was === 'remove') left = await post('servers/remove', { id: of, lang: t.lang.id, anyway });
      else if (was === 'move') await send('servers/move', { id: of, host: rest.host, port: Number(rest.port) || 0 });
      else d = await send('servers', { ...rest, port: Number(rest.port) || 0, passphrase, lang: t.lang.id });
    } catch (err) {
      console.warn(err);
      if (here() && view === was) {
        anyway = ['blocks_stay', 'no_firewall'].includes(err.code);
        show(was, words(err.code), err.code);
      }
      return;
    }
    if (!here() || view !== was) return;
    if (was === 'form') show('command');
    else if (was === 'remove' && left.command) show('left');
    else box.close();
  });
  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!view || !b) return;
    if (b.dataset.act === 'close') box.close();
    else if (b.dataset.act === 'back') {
      const p = d.setup.pending;
      if (p) typed = { host: p.host, login: p.login, port: p.port === 22 ? '' : p.port, key_file: p.key_file };
      show('form');
    }
    else if (['terminal', 'cleanup'].includes(b.dataset.act)) toShell(b.dataset.act);
    else if (b.dataset.act === 'ask') {
      of = b.dataset.id;
      anyway = false;
      show('remove');
    } else if ('copy' in b.dataset) {
      const text = b.parentElement.querySelector('pre');
      try {
        await navigator.clipboard.writeText(text.textContent);
        put(b, icon('check', 19));
        setTimeout(() => put(b, icon('copy', 19)), 1500);
      } catch {
        getSelection().selectAllChildren(text);
      }
    }
  });

  return {
    // Opens the dialog. id is a server whose setup is repeated, or that act removes or moves.
    open(nextT, nextD, id, act) {
      [t, d] = [nextT, nextD];
      const server = d.setup.connected.find((s) => s.id === id);
      if (act) {
        of = id;
        anyway = false;
        const [host = server.address, port] = hostPort(server.address);
        typed = { host, port };
        show(act === 'ask' ? 'remove' : 'move');
        return;
      }
      typed = server ? { host: server.address } : {};
      show(waits() && !server ? 'command' : 'form');
    },
    // New data for the page: the command may be done.
    update(nextT, nextD) {
      [t, d] = [nextT, nextD];
      if (view !== 'command' || !d.setup) return;
      const p = waits();
      if (p) {
        if (p.failed || p.why !== shown) show('command');
        return;
      }
      typed = {};
      box.close();
    },
  };
}
