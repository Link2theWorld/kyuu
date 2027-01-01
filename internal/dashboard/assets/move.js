// Moving in with servers that the person already has: which ones, the one command that connects them all, and what becomes of
// the addresses that their fail2ban blocks or never blocks. KYUU only prepares commands. The person runs them.
import { badge } from './charts.js';
import { sameDialog, showDialog } from './dialog.js';
import { habitChoice, habitName } from './habit.js';
import { fill, nameOf } from './i18n.js';
import { html, put, renew } from './html.js';
import { icon } from './icons.js';
import { command, copyNear, groups } from './page.js';
import { say as says, toShell, whyStopped } from './servers.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  move: ['搬家', 'Move in', '이사', '引っ越し'],
  found: ['在 {file} 里找到 {n} 台', '{n} server{s} found in {file}', '{file}에서 서버 {n}대를 찾았습니다', '{file} に {n} 台見つかりました'],
  nothing: ['{file} 里没有服务器', 'No servers in {file}', '{file}에 서버가 없습니다', '{file} にサーバーがありません'],
  paste: ['贴一份名单，每行一台', 'Paste a list, one server per line', '목록 붙여 넣기 (한 줄에 한 대)', '一覧を貼り付ける（1 行に 1 台）'],
  'no:connected': ['已接入', 'Connected', '연결됨', '接続済み'],
  'no:jump': ['要经跳板机，接不了', 'Behind a jump host, not possible', '점프 서버를 거쳐야 해서 불가', '踏み台経由のため不可'],
  'no:address': ['地址看不懂', 'No usable address', '주소를 읽을 수 없음', 'アドレスを読み取れません'],
  wrong: ['名单里有看不懂的地址', 'The list has an address that KYUU cannot read', '목록에 읽을 수 없는 주소가 있습니다', '一覧に読み取れないアドレスがあります'],
  connect: ['接入 {n} 台', 'Connect {n} server{s}', '서버 {n}대 연결', '{n} 台を接続'],
  block: ['让 KYUU 在 {n} 台上封地址', 'Let KYUU block on {n} server{s}', '서버 {n}대에서 KYUU가 차단하도록 설정', '{n} 台で KYUU がブロックできるようにする'],
  remove: ['从 {n} 台清掉 KYUU', 'Take KYUU off {n} server{s}', '서버 {n}대에서 KYUU 지우기', '{n} 台から KYUU を取り除く'],
  once: ['运行一次，{n} 台一起做', 'One run does all {n}', '한 번 실행하면 {n}대를 모두 처리합니다', '1 回の実行で {n} 台すべて'],
  // How far the command is with a server
  wait: ['还没轮到', 'Waiting', '대기 중', '待機中'],
  run: ['正在做', 'Working', '작업 중', '作業中'],
  done: ['做好了', 'Done', '완료', '完了'],
  failed: ['没做成', 'Not done', '실패', '失敗'],
  left: ['{n} 台没做成。改好后再运行一次，只做这几台。', '{n} not done. Run it again after the fix: it does only these.', '{n}대를 마치지 못했습니다. 고친 뒤 다시 실행하면 이 서버만 처리합니다.', '{n} 台が終わりませんでした。直してからもう一度実行すると、その分だけ行います。'],
  goOn: ['先继续', 'Go on', '계속', '先に進む'],

  old: ['原来的设置', 'What was set up before', '기존 설정', '以前の設定'],
  looking: ['正在看服务器上原来的设置', 'Looking at what was set up on the servers', '서버의 기존 설정을 확인 중', 'サーバーの以前の設定を確認中'],
  skip: ['不等了', 'Do not wait', '기다리지 않기', '待たない'],
  never: ['这些地址永远不封', 'Never block these addresses', '이 주소는 절대 차단하지 않음', 'これらのアドレスは決してブロックしない'],
  'no:name': ['是域名，带不过来', 'A name, not an address', '도메인이라 가져올 수 없음', 'ドメイン名のため不可'],
  'no:wide': ['范围太大，带不过来', 'Too wide', '범위가 너무 넓음', '範囲が広すぎます'],
  has: ['{hosts} 上已经有 fail2ban 在封地址', 'fail2ban already blocks addresses on {hosts}', '{hosts}에서 fail2ban이 이미 주소를 차단 중', '{hosts} では fail2ban がすでにアドレスをブロック中'],
  keep: ['原样留着', 'Keep it', '그대로 두기', 'そのまま残す'],
  keepSub: ['它继续封，KYUU 只报警', 'It goes on blocking, and KYUU only alerts you', 'fail2ban이 계속 차단하고 KYUU는 알리기만 합니다', 'fail2ban がブロックを続け、KYUU は知らせるだけです'],
  replace: ['换成 KYUU', 'Use KYUU instead', 'KYUU로 바꾸기', 'KYUU に替える'],
  replaceSub: ['停掉它，由 KYUU 来封，随时能换回去。KYUU 关着时没人封。', 'It stops, and KYUU blocks. You can switch back at any time. While KYUU is off, nobody blocks.', 'fail2ban을 멈추고 KYUU가 차단합니다. 언제든 되돌릴 수 있습니다. KYUU가 꺼져 있으면 아무도 차단하지 않습니다.', 'fail2ban を止め、KYUU がブロックします。いつでも戻せます。KYUU が止まっている間は、何もブロックされません。'],
  replaceAsk: ['现在每次封都要你同意。', 'For now every block waits for your OK.', '지금은 차단할 때마다 동의가 필요합니다.', '現在は、ブロックのたびに承認が必要です。'],
  replaceOff: ['工作模式是“只读”，换不了', 'Not possible while the working mode is Read only', '작업 모드가 ‘읽기 전용’이라 바꿀 수 없습니다', '動作モードが「読み取りのみ」のため替えられません'],
  both: ['两个都开', 'Use both', '둘 다 켜기', '両方使う'],
  bothSub: ['同一个地址可能封两次，解封也要解两次', 'An address can be blocked twice, and then has to be unblocked twice', '같은 주소가 두 번 차단될 수 있고, 해제도 두 번 해야 합니다', '同じアドレスが二重にブロックされることがあり、解除も 2 回必要です'],
  take: ['搬过来', 'Move over', '옮기기', '引き継ぐ'],
  later: ['以后再说', 'Later', '나중에', 'あとで'],

  end: ['搬好了', 'You are in', '이사 완료', '引っ越し完了'],
  nServers: ['接入的服务器', 'Connected servers', '연결한 서버', '接続したサーバー'],
  nNever: ['永远不封的地址', 'Addresses never blocked', '차단하지 않는 주소', 'ブロックしないアドレス'],
  blocking: ['自动封锁', 'Automatic blocking', '자동 차단', '自動ブロック'],
  see: ['看服务器', 'See the servers', '서버 보기', 'サーバーを見る'],
  undo: ['全部撤回', 'Undo all of it', '모두 되돌리기', 'すべて元に戻す'],
  undoSub: ['KYUU 不再管这 {n} 台，停掉的 fail2ban 重新打开，带过来的地址也去掉。', 'KYUU forgets these {n} server{s}, starts the fail2ban that it stopped, and drops the addresses that came along.', 'KYUU가 이 {n}대를 더 이상 관리하지 않고, 멈췄던 fail2ban을 다시 켜고, 가져온 주소도 지웁니다.', 'KYUU はこの {n} 台の管理をやめ、止めた fail2ban を再開し、引き継いだアドレスも外します。'],
  undone: ['都撤回了', 'All undone', '모두 되돌렸습니다', 'すべて元に戻しました'],

  // The fail2ban of a server
  on: ['fail2ban 在封', 'fail2ban blocks', 'fail2ban이 차단 중', 'fail2ban がブロック中'],
  two: ['fail2ban 和 KYUU 都在封', 'fail2ban and KYUU both block', 'fail2ban과 KYUU가 모두 차단 중', 'fail2ban と KYUU の両方がブロック中'],
  waits: ['KYUU 能封了就接替 fail2ban', 'KYUU replaces fail2ban as soon as it can block', 'KYUU가 차단할 수 있게 되면 fail2ban을 대신합니다', 'KYUU がブロックできるようになれば fail2ban と交代します'],
  kyuu: ['KYUU 代替 fail2ban 在封', 'KYUU blocks in place of fail2ban', 'KYUU가 fail2ban 대신 차단 중', 'KYUU が fail2ban の代わりにブロック中'],
  stuck: ['没能切换 fail2ban，KYUU 会再试', 'fail2ban could not be switched. KYUU tries again', 'fail2ban을 전환하지 못했습니다. KYUU가 다시 시도합니다', 'fail2ban を切り替えられませんでした。KYUU が再試行します'],
  choose: ['改', 'Change', '변경', '変更'],
  back: ['换回 fail2ban', 'Back to fail2ban', 'fail2ban으로 되돌리기', 'fail2ban に戻す'],
  more: ['fail2ban 还有 {n} 个永远不封的地址', '{n} more on the never-block list of fail2ban', 'fail2ban이 절대 차단하지 않는 주소 {n}개가 더 있습니다', 'fail2ban が決してブロックしないアドレスがあと {n} 件あります'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const FEW = 5; // servers in a form whose list has no box for all of them

const names = (list) => list.map((x) => nameOf(x.id ?? x)).join(', ');
const bansOf = (d) => d.setup?.fail2ban || [];
const undecided = (s) => ['on', 'free'].includes(s.state) && !s.blocks && !s.waits;
const fresh = (d) => (d.setup?.never || []).filter((n) => !n.no);
const stateOf = (s) => (s.failed ? 'stuck' : s.state === 'kyuu' ? 'kyuu' : s.waits ? 'waits' : s.blocks ? 'two' : 'on');

export const moveButton = (t, d, cls) => (d.setup ? html`<button class="${cls}" data-move="" aria-label="${say(t, 'move')}">${icon('move', 19)}<span>${say(t, 'move')}</span></button>` : '');
// The servers whose fail2ban KYUU knows, on the page about protection.
export function bans(t, d, head) {
  const more = fresh(d).length;
  if (!bansOf(d).length && !more) return '';
  const row = (s) => {
    const state = stateOf(s);
    const back = ['kyuu', 'waits'].includes(state) || state === 'stuck' && s.state === 'kyuu';
    return html`<li class="row">${badge('assets', state === 'stuck' ? 'soon' : '', 20)}<span class="grow"><b>${nameOf(s.id)}</b><span class="sub">${say(t, state)}</span></span>${d.interactive ? html`<span class="acts-line"><button class="btn small quiet" data-move="${s.id}" data-act="${back ? 'back' : 'old'}" aria-label="${say(t, back ? 'back' : 'choose')} ${nameOf(s.id)}">${say(t, back ? 'back' : 'choose')}</button></span>` : ''}</li>`;
  };
  return html`<section class="card c12">${head('block', 'fail2ban')}<ul class="rows">${bansOf(d).map(row)}${more && d.interactive ? html`<li class="row">${badge('person', '', 20)}<span class="grow">${say(t, 'more', { n: more })}</span><span class="acts-line"><button class="btn small quiet" data-move="" data-act="never">${say(t, 'take')}</button></span></li>` : ''}</ul></section>`;
}

/* ---------- The dialog ---------- */
// send posts a change, shows the new data on the page and returns it. post only posts it. words says why something failed.
// habit sets how the person likes to work, which ui knows.
export function createMove(box, { send, post, words, habit, ui }) {
  let t;
  let d;
  let view = ''; // a key of DRAW, or '' while the dialog is closed or belongs to another form
  let found; // what the SSH settings of the person have
  let chosen = new Set();
  let lines = '';
  let old = { ids: [], never: [] }; // what the view of the same name asks about
  let dropped = new Set(); // addresses there that the person does not want
  let way = '';
  let moved = { ids: [], never: [], way: '' }; // what came over since the person began, for the way back
  let had; // the servers from before that, unless the page was loaded since

  const shell = () => globalThis.webkit?.messageHandlers?.kyuu;
  const waits = () => d.setup?.bring;
  const open = (p = waits()) => p && !(p.finished && p.servers.every((s) => s.step === 'done'));
  const quiet = (what, text) => html`<button type="button" class="btn quiet" data-act="${what}">${text}</button>`;
  const secret = (name, text) => html`<label><span>${says(t, text)}</span><input name="${name}" type="password" autocomplete="off" required></label>`;
  const secrets = () => ({ new: html`${secret('passphrase', 'newPass')}${secret('same', 'samePass')}<p class="muted">${says(t, 'passNote')}</p>`, old: secret('passphrase', 'oldPass') }[d.setup.passphrase] || '');
  const why = html`<p class="bad" role="alert" data-piece="why" hidden></p>`;
  const free = () => found.servers.filter((s) => !s.no);
  const typedLines = () => lines.split('\n').filter((x) => x.trim()).length;
  const blocks = (id) => bansOf(d).some((s) => s.id === id && s.blocks);
  const many = () => chosen.size + typedLines();
  const address = (s) => `${s.login}@${s.port === 22 ? s.host : `${s.host.includes(':') ? `[${s.host}]` : s.host}:${s.port}`}`;

  const STEP = { wait: ['', html`<i class="dot miss"></i>`], run: ['work', icon('again', 14, 2.2, 'turn')], done: ['good', icon('check', 14, 2.6)], failed: ['soon', icon('bang', 14, 2.6)] };
  const chips = (p) => html`${p.servers.map((s) => html`<li class="pill ${STEP[s.step][0]}">${STEP[s.step][1]}${nameOf(s.id)} <span class="sr">${say(t, s.step)}</span></li>`)}`;
  // Servers with the same trouble share a line.
  function trouble(p) {
    const failed = p.finished ? p.servers.filter((s) => s.step !== 'done') : [];
    if (!failed.length) return '';
    const reason = (s) => whyStopped(t, s.why, { login: s.login, address: s.address });
    return html`<section role="alert"><p class="bad">${say(t, 'left', { n: failed.length })}</p><ul class="rows">${groups(failed, (s) => Object.values(reason(s)).join(' ')).map(([, list]) => html`<li class="row">${badge('assets', 'soon', 20)}<span class="grow"><b>${names(list)}</b><span class="sub">${reason(list[0]).title}</span><span class="sub">${reason(list[0]).todo}</span></span></li>`)}</ul></section>`;
  }
  const pick = (name, value, on, title, sub, off) => html`<li class="bait${off ? ' off' : ''}"><label><input type="checkbox" name="${name}" value="${value}"${on ? ' checked' : ''}${off ? ' disabled' : ''}><b>${title}</b><small>${sub}</small></label></li>`;

  const DRAW = {
    wait: () => html`<form><h2>${say(t, 'move')}</h2><p class="wait" role="status">${icon('again', 18, 2, 'turn')}~/.ssh/config</p><div>${quiet('close', t('cancel'))}</div></form>`,
    pick() {
      const can = free();
      return html`<form class="decoys"><h2>${say(t, 'move')}</h2><p class="muted">${say(t, found.servers.length ? 'found' : 'nothing', { file: found.file, n: found.servers.length })}</p>
        <section>${can.length > FEW ? html`<label class="every"><input type="checkbox" name="every"${can.every((s) => chosen.has(s.name)) ? ' checked' : ''}><b>${t('all')}</b></label>` : ''}
        ${found.servers.length ? html`<ul class="baits">${found.servers.map((s) => pick('name', s.name, chosen.has(s.name), s.name, s.no ? say(t, `no:${s.no}`) : address(s), s.no))}</ul>` : ''}
        ${found.servers.length ? html`<details${lines ? ' open' : ''}><summary>${say(t, 'paste')}</summary>${list()}</details>` : html`<label><span>${say(t, 'paste')}</span>${list()}</label>`}
        ${secrets()}</section>
        ${why}<div><button class="btn"${many() ? '' : ' disabled'}>${say(t, 'connect', { n: many() })}</button>${quiet('close', t('cancel'))}</div></form>`;
    },
    command() {
      const p = waits();
      const n = p.servers.length;
      const on = p.do === 'connect' && p.finished && p.servers.some((s) => s.known);
      return html`<form class="decoys"><h2>${say(t, p.do, { n })}</h2><p>${n > 1 ? html`${say(t, 'once', { n })}${t.at % 3 ? '. ' : '。'}` : ''}${says(t, shell() ? 'term' : 'paste')}</p>
        <div data-piece="trouble">${trouble(p)}</div>
        <section>${shell() ? html`<button type="button" class="btn" data-act="terminal" autofocus>${says(t, 'inTerminal')}</button>` : ''}
        ${command(t, 'move', p.command, shell() ? says(t, 'orPaste') : '')}</section>
        <ul class="chips" data-piece="steps" role="status"></ul>
        <details><summary>${says(t, 'script')}</summary><pre class="mono">${p.script}</pre></details>
        <div>${on ? html`<button type="button" class="btn" data-act="on">${say(t, 'goOn')}</button>` : ''}${p.do === 'connect' ? quiet('back', says(t, 'change')) : p.do === 'block' || p.finished ? quiet('back', say(t, 'move')) : ''}${quiet('close', says(t, 'close'))}</div></form>`;
    },
    looking: () => html`<form><h2>${say(t, 'old')}</h2><p class="wait" role="status">${icon('again', 18, 2, 'turn')}${say(t, 'looking')}</p><div>${quiet('end', say(t, 'skip'))}</div></form>`,
    old() {
      const mode = d.blocking.mode;
      const choice = (id, sub, off) => html`<label class="way${off ? ' off' : ''}"><input type="radio" name="way" value="${id}"${way === id ? ' checked' : ''}${off ? ' disabled' : ''}><span><b>${say(t, id)}</b><small>${sub}</small></span></label>`;
      return html`<form class="decoys"><h2>${say(t, 'old')}</h2>
        ${old.never.length ? html`<section><h3>${say(t, 'never')}</h3><ul class="baits">${old.never.map((n) => pick('never', n.address, !n.no && !dropped.has(n.address), n.address, n.no ? say(t, `no:${n.no}`) : names(n.servers), n.no))}</ul></section>` : ''}
        ${old.ids.length ? html`<section><h3>${say(t, 'has', { hosts: names(old.ids) })}</h3><div class="picks" role="radiogroup" aria-label="fail2ban">
        ${old.ids.some(blocks) ? '' : choice('keep', say(t, 'keepSub'))}${choice('replace', mode === 'observe' ? say(t, 'replaceOff') : `${say(t, 'replaceSub')}${mode === 'auto' ? '' : `${t.at % 3 ? ' ' : ''}${say(t, 'replaceAsk')}`}`, mode === 'observe')}${choice('both', say(t, 'bothSub'))}</div></section>` : ''}
        ${d.setup.passphrase ? html`<fieldset data-piece="secrets"${['replace', 'both'].includes(way) ? '' : ' hidden disabled'}><section>${secrets()}</section></fieldset>` : ''}
        ${why}<div><button class="btn"${old.ids.length && !way ? ' disabled' : ''}>${say(t, 'take')}</button>${quiet(moved.ids.length ? 'end' : 'close', say(t, 'later'))}</div></form>`;
    },
    end() {
      return html`<form role="status"><h2 class="ok">${icon('okRing', 26, 2)}${moved.ids.length ? say(t, 'end') : t('sDone')}</h2><section><ul class="rows" data-piece="sum"></ul>${moved.ids.length ? html`<h3>${habitName(t)}</h3><div data-piece="habit">${habitChoice(t, ui)}</div>` : ''}</section>
        <div>${moved.ids.length ? html`<button type="button" class="btn" data-act="see">${say(t, 'see')}</button>${had ? quiet('undo', say(t, 'undo')) : ''}` : quiet('close', says(t, 'close'))}</div></form>`;
    },
    undo: () => html`<form><h2>${say(t, 'undo')}</h2><p>${say(t, 'undoSub', { n: moved.ids.length })}</p>${why}<div><button class="btn">${say(t, 'undo')}</button>${quiet('end', t('cancel'))}</div></form>`,
    undone: () => html`<form role="status"><h2 class="ok">${icon('okRing', 26, 2)}${say(t, 'undone')}</h2><div>${quiet('close', says(t, 'close'))}</div></form>`,
  };
  // What came over, and who blocks on each server by now.
  function sum() {
    const mine = bansOf(d).filter((s) => moved.ids.includes(s.id) || old.ids.includes(s.id));
    const line = (name, value, sub = '') => html`<li class="row"><span class="grow">${name}${sub ? html`<br><span class="sub">${sub}</span>` : ''}</span><b>${value}</b></li>`;
    return html`${moved.ids.length ? line(say(t, 'nServers'), moved.ids.length) : ''}${moved.never.length ? line(say(t, 'nNever'), moved.never.length) : ''}${groups(mine, stateOf).map(([state, all]) => line(say(t, 'blocking'), say(t, state), names(all)))}`;
  }
  const list = () => html`<textarea name="lines" rows="4" class="mono" placeholder="root@203.0.113.10" autocomplete="off" autocapitalize="off" spellcheck="false">${lines}</textarea>`;
  const part = (name) => box.querySelector(`[data-piece="${name}"]`);
  let shown = ''; // what the view command says about failures
  const said = (p) => JSON.stringify([p.do, p.finished, p.finished && p.servers.map((s) => [s.step, s.why, s.known])]);
  function show(next) {
    view = next;
    put(box, DRAW[view]());
    if (view === 'command') {
      shown = said(waits());
      renew(part('steps'), chips(waits()));
    }
    if (view === 'end') renew(part('sum'), sum());
    if (!box.open) showDialog(box, () => { view = ''; });
    box.querySelector('[autofocus]')?.focus();
  }
  const complain = (code) => {
    part('why').textContent = code === 'server' ? say(t, 'wrong') : code === 'differ' ? says(t, code) : words(code);
    part('why').hidden = false;
  };

  // What to do next, once the servers are connected: the first check has to read them.
  const read = () => moved.ids.every((id) => {
    const s = d.servers.find((x) => x.id === id);
    return s && !(s.why === 'no_results' && (d.audits?.now || d.audits?.running));
  });
  function settle() {
    if (!read()) return show('looking');
    const mine = (s) => moved.ids.includes(s.id);
    old = { ids: bansOf(d).filter((s) => mine(s) && undecided(s)).map((s) => s.id), never: d.setup.never.filter((n) => n.servers.some((id) => moved.ids.includes(id))) };
    way = '';
    return show(old.ids.length || old.never.some((n) => !n.no) ? 'old' : 'end');
  }
  function follow() {
    const p = waits();
    if (p?.do === 'connect') {
      moved = { ids: p.servers.filter((s) => s.known && !had?.includes(s.id)).map((s) => s.id), never: [], way: '' };
      return settle();
    }
    return show(p?.do === 'remove' ? 'undone' : 'end');
  }

  // Runs one step of the form, and says what went wrong.
  async function step(work, next) {
    const was = view;
    const button = box.querySelector('.btn:not([type])');
    button.disabled = true;
    const here = sameDialog(box);
    try {
      await work();
    } catch (err) {
      console.warn(err);
      if (here() && view === was) {
        complain(err.code);
        button.disabled = false;
      }
      return;
    }
    if (here() && view === was) next();
  }
  const SUBMIT = {
    pick(data) {
      had = d.setup.connected.map((s) => s.id);
      return step(async () => { d = await send('servers/bring', { names: [...chosen], lines, passphrase: data.get('passphrase') || '', lang: t.lang.id }); }, () => show('command'));
    },
    old(data) {
      const never = data.getAll('never');
      const doing = old.ids.length && way !== 'keep' ? way : '';
      return step(async () => { d = await send('servers/fail2ban', { ids: doing ? old.ids : [], do: doing, never, passphrase: data.get('passphrase') || '', lang: t.lang.id }); }, () => {
        moved = { ...moved, never: [...new Set([...moved.never, ...never])], way };
        show(doing && open() && waits().do === 'block' ? 'command' : 'end');
      });
    },
    undo() {
      return step(async () => { d = await send('servers/undo', { ids: moved.ids, never: moved.never, lang: t.lang.id }); }, () => {
        moved = { ids: [], never: [], way: '' };
        show(open() ? 'command' : 'undone');
      });
    },
  };

  box.addEventListener('submit', (e) => {
    if (!view) return;
    e.preventDefault();
    const data = new FormData(e.target);
    const asked = view === 'pick' || view === 'old' && ['replace', 'both'].includes(way);
    if (asked && data.has('same') && data.get('same') !== data.get('passphrase')) complain('differ');
    else SUBMIT[view]?.(data);
  });
  function count() {
    const button = box.querySelector('.btn:not([type])');
    button.textContent = say(t, 'connect', { n: many() });
    button.disabled = !many();
  }
  box.addEventListener('change', ({ target }) => {
    if (view === 'pick') {
      const every = box.querySelector('[name="every"]');
      const all = [...box.querySelectorAll('[name="name"]:enabled')];
      if (target === every) for (const x of all) x.checked = every.checked;
      chosen = new Set(all.filter((x) => x.checked).map((x) => x.value));
      if (every) {
        every.checked = chosen.size === all.length;
        every.indeterminate = chosen.size > 0 && !every.checked;
      }
      count();
    } else if (view === 'old' && target.name === 'never') dropped[target.checked ? 'delete' : 'add'](target.value);
    else if (view === 'old' && target.name === 'way') {
      way = target.value;
      box.querySelector('.btn:not([type])').disabled = false;
      const ask = part('secrets');
      if (ask) ask.hidden = ask.disabled = way === 'keep';
    }
  });
  box.addEventListener('input', ({ target }) => {
    if (view !== 'pick' || target.name !== 'lines') return;
    lines = target.value;
    count();
  });
  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!view || !b) return;
    const what = b.dataset.act;
    if (what === 'close') box.close();
    else if (what === 'see') {
      box.close();
      location.hash = 'assets';
    } else if (what === 'back') await start();
    else if (what === 'on') follow();
    else if (what === 'end' || what === 'undo') show(what);
    else if (what === 'terminal') toShell('bring');
    else if (b.dataset.habit) {
      habit(b.dataset.habit);
      put(part('habit'), habitChoice(t, ui));
    }
    else if ('copy' in b.dataset) await copyNear(b, t);
  });

  async function start() {
    show('wait');
    const here = sameDialog(box);
    let now;
    try {
      now = await post('servers/found', {});
    } catch (err) {
      console.warn(err);
      now = { file: '~/.ssh/config', servers: [] };
    }
    if (!here() || view !== 'wait') return;
    const first = !found;
    found = now;
    chosen = new Set(free().map((s) => s.name).filter((name) => first || chosen.has(name)));
    show('pick');
  }

  return {
    // Opens the dialog. what is old or never for the settings from before, of the server with this ID or of all.
    async open(nextT, nextD, id, what = '') {
      [t, d] = [nextT, nextD];
      dropped = new Set();
      way = '';
      if (what) {
        moved = { ids: [], never: [], way: '' };
        if (id && blocks(id)) way = 'both'; // as it is now
        old = { ids: id ? [id] : [], never: id ? d.setup.never.filter((n) => n.servers.includes(id)) : d.setup.never };
        show('old');
        return;
      }
      if (open()) show('command');
      else await start();
    },
    // New data for the page: the command may be further, or the first check is done.
    update(nextT, nextD) {
      [t, d] = [nextT, nextD];
      if (view === 'looking' && read()) settle();
      if (view === 'end') renew(part('sum'), sum());
      if (view !== 'command') return;
      const p = waits();
      if (!p) box.close();
      else if (!open()) follow();
      else if (said(p) !== shown) show('command');
      else renew(part('steps'), chips(p));
    },
  };
}
