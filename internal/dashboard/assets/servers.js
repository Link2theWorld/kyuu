// Connecting a server: a form, then the one command that a person runs in a terminal, and what the window of the Mac
// app can do about both.
import { sameDialog, showDialog } from './dialog.js';
import { fill, nameOf } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';
import { command } from './page.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  add: ['添加服务器', 'Add a server', '서버 추가', 'サーバーを追加'],
  again: ['重新接入', 'Connect it again', '다시 연결', '接続し直す'],
  account: ['KYUU 会在服务器上建一个账号 kyuu-ro，它只能做体检。', 'KYUU adds the account kyuu-ro to the server. It can only run checks.', 'KYUU가 서버에 kyuu-ro 계정을 만듭니다. 이 계정은 점검만 할 수 있습니다.', 'KYUU がサーバーにアカウント kyuu-ro を作ります。このアカウントは点検しかできません。'],
  host: ['服务器地址', 'Server address', '서버 주소', 'サーバーのアドレス'],
  login: ['你的登录账号', 'You log in as', '로그인 계정', 'ログインするアカウント'],
  port: ['端口', 'Port', '포트', 'ポート'],
  key: ['你的密钥文件（用密码登录就留空）', 'Your key file (empty if you use a password)', '내 키 파일 (비밀번호로 로그인하면 비워 두세요)', '自分の鍵ファイル（パスワードでログインするなら空欄）'],
  newPass: ['给 KYUU 设一个口令', 'Choose a passphrase for KYUU', 'KYUU 암호 정하기', 'KYUU のパスフレーズを決める'],
  samePass: ['再输一遍', 'The same passphrase again', '암호 다시 입력', 'もう一度入力'],
  passNote: ['它锁住 KYUU 的登录钥匙，每次启动 KYUU 都要输入。忘了没法找回。', 'It locks the login key of KYUU, which asks for it at every start. Nobody can recover it.', 'KYUU의 로그인 키를 잠그며, KYUU를 시작할 때마다 입력합니다. 잊으면 복구할 수 없습니다.', 'KYUU のログイン用の鍵を守るもので、KYUU を起動するたびに入力します。忘れると復元できません。'],
  oldPass: ['KYUU 的口令', 'Passphrase of KYUU', 'KYUU 암호', 'KYUU のパスフレーズ'],
  differ: ['两次输入的口令不一样', 'The two passphrases differ', '두 암호가 서로 다릅니다', '2 つのパスフレーズが一致しません'],
  next: ['下一步', 'Next', '다음', '次へ'],
  connected: ['已接入', 'Connected', '연결됨', '接続済み'],
  remove: ['移除', 'Remove', '제거', '取り除く'],
  removeAsk: ['移除 {id}', 'Remove {id}', '{id} 제거', '{id} を取り除く'],
  removeSub: ['KYUU 不再体检它。服务器上的账号 kyuu-ro 会留着。', 'KYUU no longer checks it. The account kyuu-ro stays on the server.', 'KYUU가 더 이상 점검하지 않습니다. 서버의 kyuu-ro 계정은 남습니다.', 'KYUU はこのサーバーを点検しなくなります。サーバーのアカウント kyuu-ro は残ります。'],

  run: ['在终端里运行一条命令', 'Run one command in a terminal', '터미널에서 명령 하나 실행', 'ターミナルでコマンドを 1 つ実行'],
  runSub: ['在运行 KYUU 的电脑上打开终端，粘贴后按回车。它会登录 {login}，要密码时在终端里输入。', 'On the computer that runs KYUU, open a terminal, paste it and press Enter. It logs in as {login}. Type the password there if it asks.', 'KYUU를 실행 중인 컴퓨터에서 터미널을 열고 붙여 넣은 뒤 Enter를 누르세요. {login}(으)로 로그인하며, 비밀번호는 터미널에 입력합니다.', 'KYUU を実行しているコンピューターでターミナルを開き、貼り付けて Enter を押します。{login} としてログインします。パスワードを聞かれたら、ターミナルに入力します。'],
  inTerminal: ['打开终端运行', 'Run in Terminal', '터미널에서 실행', 'ターミナルで実行'],
  inShellSub: ['它会登录 {login}，要密码时在终端里输入。', 'It logs in as {login}. Type the password there if it asks.', '{login}(으)로 로그인하며, 비밀번호는 터미널에 입력합니다.', '{login} としてログインします。パスワードを聞かれたら、ターミナルに入力します。'],
  orPaste: ['或者自己粘贴运行', 'Or paste it yourself', '또는 직접 붙여 넣기', 'または自分で貼り付けて実行'],
  waiting: ['运行完，体检会自动开始', 'The check starts when the command is done', '명령이 끝나면 점검이 시작됩니다', 'コマンドが終わると、点検が始まります'],
  notSaved: ['服务器接好了，但 KYUU 没能把它记下来。再运行一次这条命令。', 'The server is ready, but KYUU could not save it. Run the command again.', '서버는 준비됐지만 KYUU가 저장하지 못했습니다. 이 명령을 다시 실행하세요.', 'サーバーの準備はできましたが、KYUU が保存できませんでした。このコマンドをもう一度実行します。'],
  script: ['这条命令做了什么', 'What the command does', '이 명령이 하는 일', 'このコマンドの内容'],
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
const connected = (d, id) => d.setup?.connected.some((s) => s.id === id);
export const removeButton = (t, d, id) => (connected(d, id) ? html`<button class="round" data-leave="${id}" aria-label="${say(t, 'remove')}">${icon('bin', 19)}<span>${say(t, 'remove')}</span></button>` : '');
export const againButton = (t, d, id) => (connected(d, id) ? html`<button class="btn small" data-server="${id}">${say(t, 'again')}</button>` : '');

// The dialog. send posts a change, shows the new data on the page and returns it. words says why something failed.
export function createServers(box, { send, words }) {
  let t;
  let d;
  let view = ''; // form, command, remove, or '' while the dialog is closed or belongs to a question
  let typed = {};
  let failed = '';
  let leaving; // the server that is to be removed
  let direct; // whether the question about it came without the form

  const input = (name, label, rest = '') => html`<label><span>${say(t, label)}</span><input name="${name}" value="${typed[name] || ''}" autocomplete="off" autocapitalize="off" spellcheck="false" ${rest}></label>`;
  const secret = (name, label) => html`<label><span>${say(t, label)}</span><input name="${name}" type="password" autocomplete="off" required></label>`;
  const trouble = () => (failed ? html`<p class="bad" role="alert">${failed}</p>` : '');
  const quiet = (what, label) => html`<button type="button" class="btn quiet" data-act="${what}">${label}</button>`;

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
        <section>${shell ? html`<button type="button" class="btn" data-act="terminal" autofocus>${say(t, 'inTerminal')}</button>` : ''}
        ${command(t, 'connect', p.command, shell ? say(t, 'orPaste') : '')}</section>
        ${p.failed ? html`<p class="bad" role="alert">${say(t, 'notSaved')}</p>` : html`<p class="wait" role="status">${icon('again', 18, 2, 'turn')}${say(t, 'waiting')}</p>`}
        <details><summary>${say(t, 'script')}</summary><pre class="mono">${p.script}</pre></details>
        <div>${quiet('back', say(t, 'change'))}${quiet('close', t('cancel'))}</div></form>`;
    },
    remove: () => html`<form><h2>${say(t, 'removeAsk', { id: nameOf(leaving) })}</h2><p>${say(t, 'removeSub')}</p>${trouble()}
      <div><button class="btn">${say(t, 'remove')}</button>${quiet(direct ? 'close' : 'back', t('cancel'))}</div></form>`,
  };
  function show(next, why = '') {
    view = next;
    failed = why;
    put(box, DRAW[view]());
    if (!box.open) showDialog(box, () => { view = ''; });
    box.querySelector('[autofocus]')?.focus();
  }

  box.addEventListener('submit', async (e) => {
    if (!view) return;
    e.preventDefault();
    const { passphrase = '', same, ...rest } = Object.fromEntries(new FormData(e.target));
    const was = view;
    const button = box.querySelector('.btn');
    if (was === 'form') {
      typed = rest;
      if (same !== undefined && same !== passphrase) {
        show('form', say(t, 'differ'));
        return;
      }
    }
    button.disabled = true;
    const here = sameDialog(box);
    try {
      if (was === 'remove') await send('servers/remove', { id: leaving });
      else d = await send('servers', { ...rest, port: Number(rest.port) || 0, passphrase, lang: t.lang.id });
    } catch (err) {
      console.warn(err);
      if (here() && view === was) show(was, words(err.code));
      return;
    }
    if (!here() || view !== was) return;
    if (was === 'remove') box.close();
    else show('command');
  });
  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!view || !b) return;
    if (b.dataset.act === 'close') box.close();
    else if (b.dataset.act === 'back') show('form');
    else if (b.dataset.act === 'terminal') toShell('terminal');
    else if (b.dataset.act === 'ask') {
      [leaving, direct] = [b.dataset.id, false];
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
    // Opens the dialog. id is a server whose setup is repeated.
    open(nextT, nextD, id) {
      [t, d] = [nextT, nextD];
      const server = d.setup.connected.find((s) => s.id === id);
      if (server) typed = { host: server.address };
      show(d.setup.pending && !server ? 'command' : 'form');
    },
    remove(nextT, nextD, id) {
      [t, d, leaving, direct] = [nextT, nextD, id, true];
      show('remove');
    },
    // New data for the page: the command may be done.
    update(nextT, nextD) {
      [t, d] = [nextT, nextD];
      if (view !== 'command' || !d.setup) return;
      const p = d.setup.pending;
      if (p) {
        if (p.failed) show('command');
        return;
      }
      typed = {};
      box.close();
    },
  };
}
