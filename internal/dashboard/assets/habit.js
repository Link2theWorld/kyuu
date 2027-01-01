// How the person likes to work: with the mouse, or with a command line on every page. The commands do what the buttons do, and
// are called like those of kyuu in a terminal. Nothing runs that is not written out in the line.
import { fill, nameOf } from './i18n.js';
import { html, put, renew } from './html.js';
import { icon } from './icons.js';
import { requests } from './blocking.js';
import { loginTo, matches, saved, showTip } from './page.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  habit: ['操作习惯', 'How you work', '조작 방식', '操作スタイル'],
  click: ['点着用', 'Click', '클릭', 'クリック'],
  type: ['敲命令', 'Type', '명령어', 'コマンド'],
  typeSub: ['每页顶上多一行命令，键盘就能用完，还会写出规则名和终端里的命令。', 'Every page gets a command line, works with the keyboard alone, and shows rule names and the commands for a terminal.', '모든 페이지에 명령줄이 생겨 키보드만으로 쓸 수 있고, 규칙 이름과 터미널 명령도 보입니다.', 'どのページにもコマンド行が付き、キーボードだけで使えます。ルール名とターミナルのコマンドも表示します。'],
  clickSub: ['用按钮和链接，看大白话。', 'Buttons and links, in plain words.', '버튼과 링크, 쉬운 말로 봅니다.', 'ボタンとリンクで、わかりやすい言葉で見ます。'],
  hint: ['按 / 敲命令', 'Press / to type a command', '/ 키를 눌러 명령 입력', '/ でコマンドを入力'],
  line: ['命令', 'Command', '명령', 'コマンド'],
  same: ['在终端里', 'In a terminal', '터미널에서', 'ターミナルでは'],
  keys: ['/ 命令行 · j k 上下 · 回车打开 · u 上一层 · g 加字母换页', '/ command line · j k up and down · Enter opens · u one level up · g and a letter for a page', '/ 명령줄 · j k 위아래 · Enter 열기 · u 상위로 · g와 글자로 페이지 이동', '/ コマンド行 · j k で上下 · Enter で開く · u で上の階層 · g と文字でページ移動'],
  unknown: ['没有这条命令：{x}', 'No such command: {x}', '없는 명령입니다: {x}', 'このコマンドはありません: {x}'],
  lacks: ['{x} 后面要写清楚是哪个', '{x} needs to know which one', '{x} 뒤에 대상을 써야 합니다', '{x} の後に対象を書いてください'],
  ok: ['好了：{x}', 'Done: {x}', '완료: {x}', '完了: {x}'],
  copied: ['已复制：{x}', 'Copied: {x}', '복사함: {x}', 'コピーしました: {x}'],

  // What the commands do
  'c:audit': ['再体检一次', 'Check the servers again', '다시 점검', 'もう一度点検'],
  'c:show': ['打开一条告警或一台服务器', 'Open an alert or a server', '경고나 서버 열기', 'アラートやサーバーを開く'],
  'c:fix': ['把一条告警交给 KYUU', 'Hand an alert to KYUU', '경고를 KYUU에 맡기기', 'アラートを KYUU に任せる'],
  'c:ssh': ['复制登录一台服务器的命令', 'Copy the command that logs in to a server', '서버 로그인 명령 복사', 'サーバーにログインするコマンドをコピー'],
  'c:approve': ['同意一次拦截', 'Approve a block', '차단 승인', 'ブロックを承認'],
  'c:deny': ['不同意一次拦截', 'Turn a block down', '차단 거부', 'ブロックを却下'],
  'c:rollback': ['撤掉一次拦截', 'Undo a block', '차단 해제', 'ブロックを取り消す'],
  'c:owners': ['把一个地址加进“永远不封”', 'Never block an address', '주소를 절대 차단하지 않기', 'アドレスを決してブロックしない'],
  'c:mode': ['换工作模式', 'Change the working mode', '작업 모드 변경', '動作モードを変更'],
  'c:move': ['搬家：接入 ~/.ssh/config 里的服务器', 'Move in with the servers in ~/.ssh/config', '이사: ~/.ssh/config의 서버 연결', '引っ越し: ~/.ssh/config のサーバーを接続'],
  'c:add': ['添加一台服务器', 'Add a server', '서버 추가', 'サーバーを追加'],
  'c:ask': ['问 KYUU 一句话', 'Ask KYUU something', 'KYUU에게 질문', 'KYUU に質問'],
  'c:click': ['换回“点着用”', 'Back to clicking', '클릭 방식으로 돌아가기', 'クリック操作に戻す'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const MAX = 8;
const KEPT = 50; // commands that the arrow up brings back
const PAGE_KEYS = { overview: 'o', chat: 'c', intrusions: 'i', alerts: 'a', assets: 's', protection: 'p', settings: ',' };
const MODES = { observe: 'mWatch', approve_only: 'mAsk', auto: 'mAuto' };

export const firstHabit = () => (saved('kyuuHabit') === 'type' ? 'type' : 'click');
export const types = (ui) => ui.habit === 'type';
// The choice, with what each of the two means.
export const habitChoice = (t, ui) => html`<div class="segs">${['click', 'type'].map((h) => html`<button type="button" class="seg" data-habit="${h}" aria-pressed="${ui.habit === h}">${icon(h === 'type' ? 'prompt' : 'pointer', 18)}${say(t, h)}</button>`)}</div>`;
// The same choice at the top of every page.
export const habitButton = (t, ui) => {
  const to = types(ui) ? 'click' : 'type';
  return html`<button class="round to-habit" data-habit="${to}" aria-label="${say(t, 'habit')}: ${say(t, to)}" data-tip="${say(t, to)}">${icon(types(ui) ? 'pointer' : 'prompt', 20)}</button>`;
};
export const habitName = (t) => say(t, 'habit');
export const habitSub = (t, ui) => say(t, `${ui.habit}Sub`);

/* ---------- The commands ---------- */
// What each takes, as [word, what it stands for]. An empty list hides the command.
const waiting = (d) => { const { attacks, alone } = requests(d); return [...attacks.map((k) => [k.id, k.host]), ...alone.map((a) => [a.short_id || a.id, a.subject, a.id])]; };
const alerts = (d, copy) => d.alerts.map((a) => [a.id, `${nameOf(a.host)} · ${copy(a).title}`]);
const servers = (d) => d.servers.map((s) => [s.id, [s.name, s.address !== s.id && s.address, s.os].filter(Boolean).join(' · ')]);
const COMMANDS = {
  audit: { on: (d) => d.interactive && d.audits },
  show: { of: (d, copy) => [...alerts(d, copy), ...servers(d)] },
  fix: { on: (d) => d.interactive, of: alerts },
  ssh: { of: (d) => servers(d).filter(([id]) => loginTo(d, id)) },
  approve: { on: (d) => d.interactive, of: (d) => waiting(d).filter(([, , id]) => !id || d.actions.find((a) => a.id === id)?.can_approve) },
  deny: { on: (d) => d.interactive, of: waiting },
  rollback: { on: (d) => d.interactive, of: (d) => d.actions.filter((a) => a.can_rollback && !a.with && a.status === 'active').map((a) => [a.short_id || a.id, a.subject, a.id]) },
  owners: { on: (d) => d.interactive, free: true },
  mode: { on: (d) => d.interactive, of: (d, copy, t, modes) => modes.filter((m) => !m.off).map((m) => [m.mode, t(MODES[m.mode])]) },
  move: { on: (d) => d.setup },
  add: { on: (d) => d.setup },
  ask: { on: (d) => d.interactive, free: true },
  click: {},
};

/* ---------- The line ---------- */
// run does what a command says and fails with an Error that has words. kit is that of app.js.
export function createLine(box, kit, run) {
  let past = [];
  let back = 0; // how far the arrow up went
  let at = -1; // the chosen line of the list
  let told = ''; // what became of the last command
  let lang = '';

  const input = () => box.querySelector('input');
  const pages = () => kit.pages().map((p) => [p, kit.t(p)]);
  function choices(text) {
    const { t, d, copy } = kit;
    const line = text.replace(/^\s*(kyuu\s+)?(enforce\s+)?/, '').replace(/^(owners\s+)add\s+/, '$1'); // as in a terminal
    const [, word, rest] = /^(\S*)(?:\s+(.*))?$/s.exec(line) || ['', line];
    const c = Object.hasOwn(COMMANDS, word) && COMMANDS[word];
    if (c && rest !== undefined) {
      const all = c.of?.(d, copy, t, kit.modes()) || [];
      const exact = all.find(([x, , id]) => x === rest.trim() || id === rest.trim());
      return { word, rest: rest.trim(), c, exact, list: (exact ? [exact] : all.filter((x) => matches(rest, [x[0], x[1]]))).map(([x, about]) => ({ text: `${word} ${x}`, name: x, about })) };
    }
    const names = [...Object.entries(COMMANDS).filter(([, x]) => (!x.on || x.on(d)) && (!x.of || x.of(d, copy, t, kit.modes()).length)).map(([name, x]) => ({ text: x.of || x.free ? `${name} ` : name, name, about: say(t, `c:${name}`) })), ...pages().map(([p, about]) => ({ text: p, name: p, about }))];
    const first = names.filter((x) => x.name.startsWith(word.toLowerCase()));
    return { word, c, page: pages().some(([p]) => p === word), list: [...first, ...names.filter((x) => !first.includes(x) && matches(word, [x.about]))] };
  }
  const helps = (text) => ['?', 'help'].includes(text.trim());
  function show() {
    const el = input();
    const open = document.activeElement === el;
    const help = helps(el.value);
    const { list } = choices(help ? '' : el.value);
    const some = help ? list : list.slice(0, MAX);
    at = Math.min(at, some.length - 1);
    renew(box.querySelector('.hits'), open && some.length ? html`${some.map((x, i) => html`<button type="button" tabindex="-1" role="option" id="hit-${i}" aria-selected="${i === at}" data-take="${x.text}"><b class="mono">${x.name}</b><span>${x.about}</span></button>`)}${help || !el.value ? html`<p>${say(kit.t, 'keys')}</p>` : ''}` : '');
    el.setAttribute('aria-expanded', String(open && some.length > 0));
    if (at >= 0) el.setAttribute('aria-activedescendant', `hit-${at}`);
    else el.removeAttribute('aria-activedescendant');
    box.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
    return some;
  }
  const tell = (text, bad = false) => {
    told = text;
    renew(box.querySelector('.told'), text ? html`<span class="${bad ? 'bad' : ''}">${text}</span>` : '');
  };
  const take = (text) => {
    const el = input();
    el.value = text;
    at = -1;
    el.focus();
    show();
  };
  async function enter() {
    const { t } = kit;
    const el = input();
    const text = el.value.trim();
    if (!text || helps(text)) return show();
    const hits = show();
    if (at >= 0) return take(hits[at].text);
    const { word, rest = '', c, exact, page } = choices(text);
    if (!c && !page) return hits.length ? take(hits[0].text) : tell(say(t, 'unknown', { x: word }), true);
    if (c && c.on && !c.on(kit.d)) return tell(say(t, 'unknown', { x: word }), true);
    if (c?.of && !exact) return rest && hits.length ? take(hits[0].text) : tell(say(t, 'lacks', { x: word }), true);
    if (c?.free && !rest) return tell(say(t, 'lacks', { x: word }), true);
    past = [text, ...past.filter((x) => x !== text)].slice(0, KEPT);
    back = 0;
    el.value = '';
    show();
    try {
      const said = await run(page && !c ? 'go' : word, page && !c ? word : exact ? exact[2] || exact[0] : rest);
      tell(said === false ? '' : said?.copied ? say(t, 'copied', { x: said.copied }) : say(t, 'ok', { x: text }));
    } catch (err) {
      console.warn(err);
      tell(err.words || err.message, true);
    }
    return undefined;
  }

  box.addEventListener('input', () => { at = -1; tell(''); show(); });
  box.addEventListener('focusin', () => show());
  box.addEventListener('focusout', () => setTimeout(show));
  box.addEventListener('mousedown', (e) => { if (e.target.closest('[data-take]')) e.preventDefault(); }); // the focus stays in the line
  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    e.stopPropagation(); // these are not buttons of the page
    if (b.dataset.take) take(b.dataset.take);
    else if ('same' in b.dataset) {
      await navigator.clipboard?.writeText(b.dataset.same).catch(() => {});
      showTip(b, kit.t('copied'));
    }
  });
  box.addEventListener('keydown', (e) => {
    if (e.target !== input() || e.isComposing) return;
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (e.key === 'Enter') enter();
    else if (e.key === 'Tab' && !e.shiftKey && input().value.trim()) {
      const hits = show();
      const next = hits[Math.max(at, 0)]?.text;
      if (!next || next === input().value) return; // the focus goes on
      take(next);
    } else if (step) {
      const hits = show();
      if (step < 0 && at < 0 && past.length) {
        take(past[back]);
        back = Math.min(back + 1, past.length - 1);
      } else {
        at = Math.max(-1, Math.min(at + step, hits.length - 1));
        show();
      }
    } else if (e.key === 'Escape') {
      if (input().value) take('');
      else input().blur();
    } else return;
    e.preventDefault();
    e.stopPropagation();
  });

  // Keys that work outside of every field. They lead somewhere, and change nothing.
  let pressed = 0; // when g was pressed
  document.addEventListener('keydown', (e) => {
    if (!types(kit.ui) || e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || e.isComposing || e.target.closest('input, textarea, select, dialog, [contenteditable]')) return;
    const go = Date.now() - pressed < 1500 && Object.keys(PAGE_KEYS).find((p) => PAGE_KEYS[p] === e.key && kit.pages().includes(p));
    pressed = 0;
    if (go) location.hash = go;
    else if (e.key === 'g') pressed = Date.now();
    else if (e.key === '/' || e.key === '?') take(e.key === '?' ? '?' : '');
    else if (e.key === 'j' || e.key === 'k') {
      const all = [...document.querySelectorAll('#page :is(a.row, a.spot, a.fact, a.law, a.tile)')].filter((x) => x.offsetParent);
      const now = all.indexOf(document.activeElement);
      all[now < 0 ? 0 : Math.max(0, Math.min(now + (e.key === 'j' ? 1 : -1), all.length - 1))]?.focus();
    } else if (e.key === 'u') document.querySelector('#top .back')?.click();
    else return;
    e.preventDefault();
  });

  return {
    // Draws the line for the page on screen. same is the command of a terminal that shows the same, and how it is written here.
    draw(same) {
      const { t, ui } = kit;
      box.hidden = !types(ui);
      if (box.hidden) return;
      if (lang !== t.lang.id) {
        const typed = input()?.value || '';
        lang = t.lang.id;
        put(box, html`<label><b class="mono" aria-hidden="true">kyuu</b><input class="mono" role="combobox" aria-expanded="false" aria-controls="hits" aria-autocomplete="list" aria-label="${say(t, 'line')}" placeholder="${say(t, 'hint')}" autocomplete="off" autocapitalize="off" spellcheck="false"></label><span class="same"></span><div class="hits" id="hits" role="listbox" aria-label="${say(t, 'line')}"></div><div class="told" role="status"></div>`);
        input().value = typed;
        tell(told);
      }
      renew(box.querySelector('.same'), same ? html`<button type="button" class="mono" data-same="${same[0]}" data-tip="${`${say(t, 'same')}\n${same[0]}`}" aria-label="${say(t, 'same')}: ${same[1]}">${icon('copy', 15)}<span>${same[1]}</span></button>` : '');
      if (document.activeElement === input()) show();
    },
  };
}
