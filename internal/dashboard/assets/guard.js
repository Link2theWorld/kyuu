// Where KYUU can block: what the pages say about each server, and the dialog that lets KYUU block on one more. KYUU only
// prepares the command for that. The person runs it.
import { deed, failure } from './blocking.js';
import { badge } from './charts.js';
import { sameDialog, showDialog } from './dialog.js';
import { fill, nameOf } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';
import { command } from './page.js';
import { say as says, stopped, toField, toShell } from './servers.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  now: ['现在 {n} 台里 {m} 台能拦', 'KYUU can block on {m} of {n} servers now', '지금 서버 {n}대 중 {m}대에서 차단 가능', '今ブロックできるサーバーは {n} 台中 {m} 台'],
  can: ['能拦', 'Can block', '차단 가능', 'ブロックできる'],
  looks: ['只能看', 'Can only look', '보기만 가능', '見るだけ'],
  open: ['开启拦截', 'Turn on blocking', '차단 켜기', 'ブロックを有効にする'],
  elsewhere: ['在运行 KYUU 的电脑上打开这个页面，才能开启拦截', 'To turn on blocking, open this page on the computer that runs KYUU', '차단을 켜려면 KYUU를 실행 중인 컴퓨터에서 이 페이지를 여세요', 'ブロックを有効にするには、KYUU を実行しているコンピューターでこのページを開きます'],
  unable: ['没能拦下', 'Not blocked', '차단하지 못함', 'ブロックできず'],

  account: ['KYUU 会在服务器上再建一个账号 kyuu-enforce，它只能改防火墙规则。', 'KYUU adds one more account to the server, kyuu-enforce. It can only change firewall rules.', 'KYUU가 서버에 kyuu-enforce 계정을 하나 더 만듭니다. 이 계정은 방화벽 규칙만 바꿀 수 있습니다.', 'KYUU がサーバーにもう 1 つアカウント kyuu-enforce を作ります。このアカウントはファイアウォールのルールしか変更できません。'],
  'in:auto': ['工作模式是“自动”：KYUU 会直接封锁攻击者，再告诉你。', 'The working mode is Automatic: KYUU blocks attackers by itself, then tells you.', '작업 모드가 ‘자동’입니다. KYUU가 공격자를 바로 차단한 뒤 알립니다.', '動作モードは「自動」です。KYUU が攻撃者をすぐにブロックし、その後で知らせます。'],
  'in:approve_only': ['工作模式是“先问我”：每次封锁都等你同意。', 'The working mode is Ask me first: every block waits for your OK.', '작업 모드가 ‘먼저 확인’입니다. 차단할 때마다 동의를 기다립니다.', '動作モードは「確認してから」です。ブロックのたびに同意を待ちます。'],
  'in:observe': ['工作模式是“只读”：换成别的模式才会封锁。', 'The working mode is Read only: nothing is blocked until you change it.', '작업 모드가 ‘읽기 전용’입니다. 다른 모드로 바꿔야 차단합니다.', '動作モードは「読み取りのみ」です。別のモードに変えるまでブロックしません。'],
  waiting: ['运行完，KYUU 会检查能不能拦', 'KYUU checks the server when the command is done', '명령이 끝나면 KYUU가 차단 가능 여부를 확인합니다', 'コマンドが終わると、ブロックできるか KYUU が確認します'],
  notSaved: ['账号建好了，但 KYUU 没能把它记下来。再运行一次这条命令。', 'The account is ready, but KYUU could not save it. Run the command again.', '계정은 만들었지만 KYUU가 저장하지 못했습니다. 이 명령을 다시 실행하세요.', 'アカウントはできましたが、KYUU が保存できませんでした。このコマンドをもう一度実行します。'],
  checking: ['正在检查 {host} 的防火墙', 'Checking the firewall of {host}', '{host}의 방화벽 확인 중', '{host} のファイアウォールを確認中'],
  works: ['{host} 能拦了', 'KYUU can block on {host}', '{host}에서 차단할 수 있습니다', '{host} でブロックできます'],
  again: ['再设置一次', 'Set it up again', '다시 설정', 'もう一度設定'],
  close: ['关闭', 'Close', '닫기', '閉じる'],
  fails: ['{host} 还不能拦', 'KYUU cannot block on {host} yet', '{host}에서 아직 차단할 수 없습니다', '{host} ではまだブロックできません'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
export const unableName = (t) => say(t, 'unable');

/* ---------- What the pages say ---------- */
const rulesOf = (d, id) => d.blocking.rules.find((r) => r.id === id);
// KYUU looks at the firewall every minute. Where that fails it can block nothing.
const works = (d, id) => {
  const r = rulesOf(d, id);
  return d.blocking.servers.includes(id) && (!r || r.read || !r.tried);
};
export const guarded = (d) => d.servers.filter((s) => works(d, s.id)).length;
// Whether KYUU can block anywhere.
export const canBlock = (d) => d.blocking.edge || d.servers.some((s) => works(d, s.id));
export const reachText = (t, d) => say(t, 'now', { n: d.servers.length, m: guarded(d) });

// What is wrong on a server that was set up for blocking. An old script there can block, but not everything.
const trouble = (d, id) => {
  const r = d.blocking.servers.includes(id) && rulesOf(d, id);
  return r && r.tried && (r.why || !r.read && 'unreachable' || r.logins === 'old_script' && r.logins) || '';
};
const open = (d) => (d.interactive && d.setup?.connected || []).filter((s) => !works(d, s.id) || trouble(d, s.id));
// The way to one more server, or to the one with this ID.
export const guardButton = (t, d, id = '') => (id ? open(d).some((s) => s.id === id) : open(d).length)
  ? html`<button class="btn small" data-guard="${id}">${icon('protection', 18)}${say(t, (id ? [id] : open(d).map((s) => s.id)).every((x) => d.blocking.servers.includes(x)) ? 'again' : 'open')}</button>` : '';
export const guardHint = (t, d) => (d.interactive && !d.setup && !d.sample && !d.servers.every((s) => works(d, s.id)) ? html`<p class="muted hint">${say(t, 'elsewhere')}</p>` : '');

// Each server, by whether KYUU can block there.
export function reach(t, d) {
  if (!d.servers.length || d.blocking.mode === 'observe') return '';
  const site = d.cloudflare?.length || d.blocking.edge ? ['Cloudflare'] : [];
  const chip = (on) => (name) => html`<span class="pill${on ? ' good' : ''}">${icon(on ? 'protection' : 'eye', 15)}${name}</span>`;
  const group = (key, names) => (names.length ? html`<h3>${say(t, key)}</h3><div class="chips">${names.map(chip(key === 'can'))}</div>` : '');
  const broken = d.servers.filter((s) => trouble(d, s.id));
  const names = (on) => [...d.servers.filter((s) => works(d, s.id) === on && (on || !broken.includes(s))).map((s) => nameOf(s.id)), ...(d.blocking.edge === on ? site : [])];
  return html`<div class="gates"><div class="hold"><span><b>${reachText(t, d)}</b></span>${guardButton(t, d)}</div>${group('can', names(true))}${group('looks', names(false))}${broken.length ? html`<ul class="rows">${broken.map((s) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b>${nameOf(s.id)}</b><span class="sub">${failure(t, trouble(d, s.id), s.id)}</span></span>${guardButton(t, d, s.id)}</li>`)}</ul>` : ''}${guardHint(t, d)}</div>`;
}
// The attackers that KYUU could not block, because it can only look at their server.
export function unable(k, few) {
  const { t, d, when, head, more } = k;
  const all = d.blocking.unable;
  if (!all.length) return '';
  const list = few ? all.slice(0, few) : all;
  return html`<section class="card c12">${head('block', say(t, 'unable'), few ? 'protection/unable' : '')}<ul class="rows">${list.map((a) => html`<li class="row">${badge('person', 'soon', 20)}<span class="grow"><b>${a.subject}</b><span class="sub">${[nameOf(a.target_id), deed(t, a), say(t, 'looks'), when(a.created_at)].filter(Boolean).join(' · ')}</span></span>${guardButton(t, d, a.target_id)}</li>`)}</ul>${more(all.length - list.length, 'protection/unable')}</section>`;
}
// What the first page says while the working mode promises more than KYUU can do.
export function guardNote(k) {
  const { t, d } = k;
  const missed = d.blocking.unable.length;
  if (!d.servers.length || !missed && (d.blocking.mode !== 'auto' || guarded(d) === d.servers.length)) return '';
  const mode = { auto: 'mAuto', approve_only: 'mAsk' }[d.blocking.mode] || 'mWatch';
  return html`<section class="card c12 setting">${badge('protection', 'soon')}<div><h2>${reachText(t, d)}</h2><p class="facts"><span>${t('blocking')} · ${t(mode)}</span>${missed ? html`<a href="#protection/unable">${say(t, 'unable')} ${missed}</a>` : ''}</p></div>${guardButton(t, d) || html`<a class="btn small quiet" href="#protection">${t('protection')}</a>`}</section>`;
}

/* ---------- The dialog ---------- */
// send posts a change, shows the new data on the page and returns it. look asks for new data, and words says why
// something failed.
export function createGuard(box, { send, look, words }) {
  let t;
  let d;
  let view = ''; // form, command, done, or '' while the dialog is closed or belongs to another form
  let of = ''; // the server
  let typed = {};
  let failed = '';
  let shown; // the reason in the view command

  const shell = () => globalThis.webkit?.messageHandlers?.kyuu;
  const waits = () => (d.setup?.pending?.block ? d.setup.pending : null);
  // How the person logs in there, where KYUU knows it.
  const wayTo = (id) => {
    const w = d.setup.ways?.find((x) => x.id === id && x.sure);
    return w ? { login: w.login, key_file: w.key_file } : {};
  };
  const quiet = (what, label) => html`<button type="button" class="btn quiet" data-act="${what}">${label}</button>`;
  const input = (name, label, rest) => html`<label><span>${says(t, label)}</span><input name="${name}" value="${typed[name] || ''}" autocomplete="off" autocapitalize="off" spellcheck="false" ${rest}></label>`;
  const secret = (name, label, rest = '') => html`<label><span>${says(t, label)}</span><input name="${name}" type="password" autocomplete="off" required ${rest}></label>`;

  const DRAW = {
    form() {
      const { passphrase } = d.setup;
      const focus = (here) => (here === !!typed.login ? html`autofocus` : '');
      return html`<form><h2>${say(t, 'open')}</h2><p class="muted">${say(t, 'account')}</p>
        <section><label><span>${t('server')}</span><select name="id">${open(d).map((s) => html`<option value="${s.id}"${s.id === of ? ' selected' : ''}>${nameOf(s.id)}</option>`)}</select></label>
        ${input('login', 'login', html`placeholder="root" ${focus(false)}`)}${input('key_file', 'key', html`placeholder="~/.ssh/id_ed25519"`)}
        ${passphrase === 'new' ? html`${secret('passphrase', 'newPass', focus(true))}${secret('same', 'samePass')}<p class="muted">${says(t, 'passNote')}</p>` : passphrase === 'old' ? secret('passphrase', 'oldPass', focus(true)) : ''}
        <p>${say(t, `in:${d.blocking.mode}`)}</p></section>
        ${failed ? html`<p class="bad" role="alert">${failed}</p>` : ''}<div><button class="btn">${says(t, 'next')}</button>${quiet('close', t('cancel'))}</div></form>`;
    },
    command() {
      const p = waits();
      const login = `${p.login}@${p.host}`;
      return html`<form><h2>${says(t, 'run')}</h2><p>${says(t, shell() ? 'inShellSub' : 'runSub', { login })}</p>
        ${p.why ? stopped(t, p) : ''}<section>${shell() ? html`<button type="button" class="btn" data-act="terminal" autofocus>${says(t, 'inTerminal')}</button>` : ''}
        ${command(t, 'guard', p.command, shell() ? says(t, 'orPaste') : '')}</section>
        ${p.why ? '' : p.failed ? html`<p class="bad" role="alert">${say(t, 'notSaved')}</p>` : html`<p class="wait" role="status">${icon('again', 18, 2, 'turn')}${say(t, 'waiting')}</p>`}
        <details><summary>${says(t, 'script')}</summary><pre class="mono">${p.script}</pre></details>
        <div>${quiet('back', says(t, 'change'))}${quiet('close', t('cancel'))}</div></form>`;
    },
    done() {
      const r = rulesOf(d, of);
      const [ic, title, sub] = r?.read ? ['okRing', 'works', say(t, `in:${d.blocking.mode}`)] : r?.tried ? ['warn', 'fails', failure(t, r.why, of)] : ['again', 'checking', ''];
      return html`<form role="status"><h2>${say(t, title, { host: of })}</h2><p class="wait">${icon(ic, 22, 2, ic === 'again' ? 'turn' : '')}${sub}</p>
        <div>${title === 'fails' ? html`<button type="button" class="btn" data-act="back">${say(t, 'again')}</button>` : ''}${quiet('close', title === 'works' ? t('sDone') : say(t, 'close'))}</div></form>`;
    },
  };
  function show(next, why = '', code = '') {
    view = next;
    shown = waits()?.why;
    failed = why;
    put(box, DRAW[view]());
    if (!box.open) showDialog(box, () => { view = ''; });
    toField(box, code);
  }

  // The result of the first look at the firewall comes without a notice.
  async function follow() {
    const here = sameDialog(box);
    while (here() && view === 'done' && !rulesOf(d, of)?.tried) {
      await new Promise((next) => setTimeout(next, 3000));
      await look();
    }
  }

  box.addEventListener('submit', async (e) => {
    if (!view) return;
    e.preventDefault();
    if (view !== 'form') return;
    const { passphrase = '', same, ...rest } = Object.fromEntries(new FormData(e.target));
    typed = rest;
    of = rest.id;
    if (same !== undefined && same !== passphrase) {
      show('form', says(t, 'differ'), 'differ');
      return;
    }
    box.querySelector('.btn').disabled = true;
    const here = sameDialog(box);
    try {
      d = await send('servers/blocking', { ...rest, passphrase, lang: t.lang.id });
    } catch (err) {
      console.warn(err);
      if (here() && view === 'form') show('form', words(err.code), err.code);
      return;
    }
    if (here() && view === 'form') show('command');
  });
  box.addEventListener('change', (e) => {
    if (view !== 'form' || e.target.name !== 'id') return;
    of = e.target.value;
    const { login = '', key_file = '' } = typed = wayTo(of);
    Object.assign(e.target.form.elements.login, { value: login }); // what else was typed stays
    Object.assign(e.target.form.elements.key_file, { value: key_file });
  });
  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!view || !b) return;
    if (b.dataset.act === 'close') box.close();
    else if (b.dataset.act === 'back') show('form');
    else if (b.dataset.act === 'terminal') toShell('terminal');
    else if ('copy' in b.dataset) {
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
    // Opens the dialog, for the server with this ID or for any.
    open(nextT, nextD, id) {
      [t, d] = [nextT, nextD];
      const p = waits();
      of = id || p?.block || open(d)[0]?.id || '';
      if (typed.id !== of) typed = wayTo(of);
      show(p && p.block === of ? 'command' : 'form');
    },
    // New data for the page: the command may be done, or KYUU has looked at the firewall.
    update(nextT, nextD) {
      [t, d] = [nextT, nextD];
      if (view === 'command' && waits()) {
        if (waits().failed || waits().why !== shown) show('command');
      } else if (view === 'command' || view === 'done') {
        const first = view === 'command';
        if (d.blocking.servers.includes(of)) show('done');
        else box.close();
        if (first) follow();
      }
    },
  };
}
