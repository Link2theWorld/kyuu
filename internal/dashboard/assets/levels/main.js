// /levels: the start, the map, the levels and the own server.
import { COMPANY, LEVELS } from './levels.js';
import { TEXT } from './copy.js';
import { play } from './play.js';
import { choose, ending, settle, stateOf, VIEWS } from './own.js';
import { boardSection, copyImage, recordSection, saveImage } from './record.js';
import { REASONS } from '../i18n.js';
import { html, put } from '../html.js';
import { icon, mark } from '../icons.js';
import { api, copyNear, inOrder, isNew, keepFocus, languages, menu, onNews, openIntrusion, saved, showTip, showTips, story, themes, unsure } from '../page.js';
import { createServers, toShell } from '../servers.js';
import { comparing } from '../settings.js';
import { $, OWN, bird, cleared, fill, hearts, keep, newRun, parts, run, save, setLang, sky, still, t, town, tx, ui } from './stage.js';

let d;
let game = null;
let screen;
let state; // of the own server
let shown; // the markup of the page, as long as only new data redraws it

/* ---------- Data ---------- */
const begin = inOrder();
// Whether the data changed. undefined: too late, as an answer or as a failure.
async function load(path, body) {
  let newest = begin();
  let home;
  try {
    home = await api(path, body);
  } catch (e) {
    if (body || newest()) throw e;
    return undefined;
  }
  if (body) newest = begin(); // the answer to an action is newer than every request before it
  if (!newest()) return undefined;
  const before = JSON.stringify(save.own);
  await settle(home);
  if (!newest()) return undefined;
  d = home;
  return isNew(home) || JSON.stringify(save.own) !== before;
}
async function refresh() {
  let changed;
  let offline = false;
  try {
    changed = await load('home');
    if (changed === undefined) return;
  } catch {
    offline = true;
  }
  const was = ui.offline;
  ui.offline = offline;
  if (Boolean(openIntrusion(d)) !== (screen === 'stop')) go();
  else if (changed && DRAW[screen]) keepFocus(DRAW[screen]);
  if (was !== ui.offline) keepFocus(top);
  if (changed) servers.update(t, d);
}

const servers = createServers($('#ask'), {
  send: async (path, body) => {
    await load(path, body);
    keepFocus(DRAW.own);
    return d;
  },
  words: (code) => t(REASONS[code] || 'xFailed'),
});

/* ---------- Heartbeat line: flat until the level before it is cleared ---------- */
const FLAT = ['M0 20H100', 'M20 0V100'];
const BEAT = ['M0 20H32L39 20L45 5L53 36L59 13L63 20H100', 'M20 0V32L20 39L35 45L4 53L27 59L20 63V100'];
const beatLine = (on) =>
  ['h', 'v'].map((dir, i) => html`<svg class="beatline ${dir}${on ? ' on' : ''}" viewBox="${i ? '0 0 40 100' : '0 0 100 40'}" preserveAspectRatio="none" fill="none" aria-hidden="true"><path d="${(on ? BEAT : FLAT)[i]}"${on ? html` stroke="url(#ribbon${i})"` : ''} vector-effect="non-scaling-stroke"/></svg>`);

/* ---------- Screens ---------- */
function top() {
  const link = (href, text) => html`<a class="g-link" href="${href}">${tx(text)}</a>`;
  const [home, name] = screen === 'stop' ? ['/', TEXT.console] : ['#map', TEXT.map];
  put($('#top'), html`<a class="logo" href="${home}" aria-label="${tx(name)}">${mark(38)}<span class="word"></span></a>
    ${ui.offline ? html`<span class="pill soon">${t('offline')}</span>` : ''}
    ${screen === 'level' || screen === 'own' ? link('#map', TEXT.map) : ''}
    ${screen === 'level' ? link(`#level-${OWN}`, TEXT.mine) : link('/', TEXT.console)}
    ${screen === 'map' && cleared() ? menu(ui.menu === 'reset', 'reset', html`${icon('undo', 18)}<span>${tx(TEXT.startOver)}</span>`, tx(TEXT.startOver), [{ attr: html`data-reset`, label: tx(TEXT.forget) }]) : ''}
    ${screen === 'level' ? '' : languages(t, ui.menu === 'lang')}${themes(t, ui.theme)}`);
}
// Before the first audit ends, the page does not know the servers of kyuu.yaml yet.
const known = () => (d.servers.length > 0 && !d.sample) || d.audit === 'running' || d.locked;
const toOwn = () => tx(known() ? TEXT.mine : TEXT.connectMine);

// Puts the page there. Data that changes nothing on it leaves a selection and the focus on a link alone.
function show(view) {
  if (view.text === shown) return false;
  shown = view.text;
  put($('#page'), view);
  return true;
}

/* ---------- Record picture and leaderboard ---------- */
let board;
let boardShown;
let boardBusy = false;
let boardError = '';
let boardUrl = '';
let boardDraft = saved('kyuuBoardName') || '';

function drawBoard() {
  const slot = $('#board-slot');
  if (!slot) return;
  const before = $('#board-name');
  if (before && typeof before.value === 'string') boardDraft = before.value;
  const activeId = document.activeElement?.id;
  const view = boardSection(board, { mine: saved('kyuuBoardName'), value: boardDraft, error: boardError, url: boardUrl, join: d.interactive });
  if (view.text === boardShown) return;
  boardShown = view.text;
  put(slot, view);
  if (activeId === 'board-name' || activeId === 'board-join') document.getElementById(activeId)?.focus({ preventScroll: true });
}
async function openBoard(b) {
  b.disabled = true;
  boardError = '';
  try {
    board = await api('board');
  } catch (e) {
    boardError = t(REASONS[e.code] || 'xFailed');
    b.disabled = false;
  }
  drawBoard();
}
async function picture(b, save) {
  if (b.disabled || !d?.record) return;
  b.disabled = true;
  try {
    if (save) await saveImage(d.record);
    else await copyImage(d.record);
    const text = save ? TEXT.imageSaved[t.at] : t('copied');
    if ($('.record-said')) $('.record-said').textContent = text;
    $('#said').textContent = text;
  } catch (e) {
    const text = t(REASONS[e.code] || 'xFailed');
    if ($('.record-said')) $('.record-said').textContent = text;
  } finally {
    b.disabled = false;
  }
}
async function joinBoard() {
  if (boardBusy || screen !== 'map') return;
  const name = (boardDraft || '').trim();
  if (!name) return $('#board-name')?.focus();
  boardBusy = true;
  boardError = '';
  boardUrl = '';
  drawBoard();
  try {
    const res = await api('board', { name });
    boardUrl = res.url;
    boardDraft = name;
    saved('kyuuBoardName', name);
    globalThis.open?.(boardUrl, '_blank', 'noopener');
  } catch (e) {
    boardError = t(REASONS[e.code] || 'xFailed');
  } finally {
    boardBusy = false;
    drawBoard();
  }
}

const DRAW = {
  // A real intrusion takes the place of the game.
  stop() {
    put($('#page'), html`<section class="own card"><h1>${story(openIntrusion(d), t)}</h1><a class="btn" href="/#intrusions">${t('handleNow')}</a></section>`);
  },
  start() {
    put($('#page'), html`<section class="g-start"><h1>${tx(TEXT.tonight)}</h1><p>${tx(TEXT.tonightSub)}</p>
      <div class="choices"><a class="btn" href="#level-1">${t('play')}</a><a class="btn quiet" href="#level-${OWN}">${toOwn()}</a></div></section>
      <div class="scene">${mark(104, 'perch')}${town(true)}<div class="ground"></div></div>`);
  },
  map() {
    const done = cleared();
    const all = done === LEVELS.length;
    const items = LEVELS.map((l, i) => {
      const best = save.best[l.n];
      const next = i === done;
      const how = best ? 'done' : next ? 'open' : 'shut';
      const foot = best
        ? html`${hearts(best, 18)}<a class="g-link" href="#level-${l.n}">${tx(TEXT.replay)}</a>`
        : next ? html`<a class="btn small" href="#level-${l.n}">${tx(done ? TEXT.goOn : TEXT.begin)}</a>` : html`<span class="muted">${tx(TEXT.locked)}</span>`;
      return html`<li class="${how}">${beatLine(Boolean(best))}<i class="node">${icon(how === 'shut' ? 'lock' : l.icon, 30)}</i><div><h2>${tx(l.name)}</h2><p>${tx(best ? l.learn : l.goal)}</p><div class="foot">${foot}</div></div></li>`;
    });
    // The own server is open at any time.
    const own = save.best[OWN] = ending(d);
    const now = stateOf(d);
    const about = own === 'done' ? tx(TEXT.mineDone) : own ? t('noAlerts') : !known() ? t('connectSub')
      : now === 'locked' ? t('locked') : now === 'live' ? tx(TEXT.onlyLogs) : ['fix', 'report', 'done'].includes(now) ? tx(TEXT.mineGoal) : t(unsure(d));
    const end = html`<li class="end ${own ? 'done' : all ? 'open' : ''}"><i class="node">${icon('home', 30)}</i><div><h2>${known() ? tx(TEXT.mine) : t('connect')}</h2><p>${about}</p><div class="foot"><a class="${all && !own ? 'btn small' : 'g-link'}" href="#level-${OWN}">${tx(all && !own ? TEXT.begin : TEXT.look)}</a></div></div></li>`;
    const fresh = show(html`<section><div class="map-head">${bird()}<div><h1>${tx(all ? TEXT.defended : TEXT.yours)}</h1><p>${tx(COMPANY[done].news)}</p></div>
      <dl><div><dt>${t('score')}</dt><dd class="num">${COMPANY[done].score}</dd></div><div><dt>${tx(TEXT.problems)}</dt><dd class="num">${COMPANY[done].problems}</dd></div></dl></div>
      <ol class="path">${items}${end}</ol>${recordSection(d.record)}${d.record ? html`<div id="board-slot"></div>` : ''}</section>
      <div class="scene small">${town(true, LEVELS.slice(0, done).flatMap((l) => l.fixes || []))}<div class="ground"></div></div>`);
    if (fresh) boardShown = null;
    drawBoard();
    fill($('.bird'), parts());
  },
  own() {
    const was = state;
    state = stateOf(d);
    const before = parts();
    const done = state === 'done' || state === 'clean';
    save.best[OWN] = ending(d);
    if (state === 'done') save.own.told = true;
    keep();
    show(html`<section class="own card">${bird()}${VIEWS[state](d)}</section>`);
    fill($('.bird'), done ? before : parts());
    $('#said').textContent = $('#page .reply')?.textContent || '';
    if (state === was) return;
    scrollTo(0, 0);
    if (was) $('#page').focus({ preventScroll: true }); // the button that led here is gone
    if (done) grow($('.bird'), state === 'done' || before < parts());
  },
};
// The bird takes on its new colour. When happy, it beats twice and lets go of a handful of hearts.
function grow(el, happy) {
  requestAnimationFrame(() => requestAnimationFrame(() => fill(el, parts())));
  if (!happy || still.matches) return;
  el.animate([1, 1.14, .97, 1.1, 1].map((s) => ({ transform: `scale(${s})` })), { duration: 900, delay: 1100, easing: 'ease-in-out' });
  for (let i = 0; i < 14; i++) {
    const h = document.createElement('i');
    h.className = 'spark';
    put(h, icon('heart', 14 + (i % 3) * 6));
    el.append(h);
    const a = (Math.PI * (i + .5)) / 14;
    h.animate([{ transform: 'translate(0, 0) scale(0)', opacity: 1 }, { opacity: 1, offset: .6 }, { transform: `translate(${-Math.cos(a) * 190}px, ${-Math.sin(a) * 74 - 4}px) scale(1)`, opacity: 0 }], { duration: 1300, delay: 1150 + (i % 4) * 70, easing: 'cubic-bezier(.15,.8,.4,1)', fill: 'both' }).onfinish = () => h.remove();
  }
}

/* ---------- Level cleared ---------- */
const STAT = { score: () => t('score'), problems: () => tx(TEXT.problems), decoys: () => t('decoys') };
// result: what level 5 shows, where no number of the company changes.
function win(l, left, result) {
  const before = parts();
  save.best[l.n] = Math.max(left, save.best[l.n] || 0);
  keep();
  const names = {
    alerts: t('alerts'), assets: t('assets'), intrusions: t('intrusions'),
    trapPlan: html`<code class="mono">${d.commands.trapPlan}</code>`, interactive: html`<code class="mono whole">--dashboard-interactive</code>`,
    mode: html`<code class="mono">enforcement.mode: approve_only</code>`,
  };
  const box = $('#clear');
  put(box, html`${bird()}<h2 id="clear-title">${tx(l.title)}</h2>${hearts(left, 34)}
    <p class="learn">${tx(l.learn)}</p>
    <dl><div><dt>${result ? result.name : STAT[l.stat]()}</dt><dd class="num">${result ? '' : html`${COMPANY[l.n - 1][l.stat]}${icon('chev', 18, 2.4)}`}<b>${result ? result.value : COMPANY[l.n][l.stat]}</b></dd></div><div><dt>${tx(TEXT.onYours)}</dt><dd class="use">${tx(l.use, names)}</dd></div></dl>
    ${l.hook ? html`<p class="hook">${tx(l.hook)}</p>` : ''}
    <div class="choices"><a class="btn" href="#level-${l.n + 1}">${l.next ? tx(l.next) : toOwn()}</a><a class="btn quiet" href="#map">${tx(TEXT.toMap)}</a></div>`);
  fill($('.bird', box), before);
  box.showModal();
  grow($('.bird', box));
}

/* ---------- Routing and events ---------- */
function draw() {
  document.documentElement.lang = t.lang.tag;
  document.title = screen === 'stop' ? 'KYUU' : `${t('levels')} · KYUU`;
  document.body.dataset.screen = screen;
  top();
  DRAW[screen]?.();
}
function go() {
  newRun();
  game = null;
  state = null;
  shown = null;
  $('#clear').close();
  sky(false);
  scrollTo(0, 0);
  const n = Number(location.hash.match(/^#level-(\d)$/)?.[1]);
  if (openIntrusion(d)) screen = 'stop';
  else if (n === OWN) screen = 'own';
  else if (n && n <= cleared() + 1) screen = 'level';
  else screen = location.hash || cleared() ? 'map' : 'start';
  // A fix is told once. The next visit begins with the next problem.
  if (screen === 'own' && save.own?.told) choose();
  draw();
  if (screen === 'level') game = play[n - 1](run, win);
}
// The button that led here is gone.
function enter() {
  go();
  $('#page').focus({ preventScroll: true });
}
async function change(b, path, body) {
  if (b.ariaDisabled === 'true') return;
  b.ariaDisabled = 'true';
  try {
    await load(path, body);
    keepFocus(DRAW.own, b);
  } catch (e) {
    b.ariaDisabled = 'false';
    showTip(b, t(REASONS[e.code] || 'xFailed'));
  }
}
document.addEventListener('click', (e) => {
  if (e.target.closest('#ask')) return;
  const b = e.target.closest('button');
  const k = b?.dataset || {};
  const was = ui.menu;
  ui.menu = k.menu && was !== k.menu ? k.menu : null;
  if (k.lang) {
    setLang(k.lang);
    draw();
  } else if ('themeToggle' in k) {
    ui.theme = saved('kyuuTheme', ui.theme === 'dark' ? 'light' : 'dark');
    sky(false);
  } else if ('reset' in k) {
    save.best = {};
    choose();
    history.replaceState(null, '', location.pathname);
    enter();
  } else if ('again' in k) enter();
  else if (k.copy) copyNear(b, t);
  else if ('audit' in k) change(b, 'audits', {});
  else if (k.upkeep) change(b, ...comparing(k.upkeep));
  else if ('server' in k) servers.open(t, d, k.server);
  else if (k.shell) toShell(k.shell);
  else if ('fix' in k) {
    choose(d.alerts.find((a) => a.id === k.fix));
    DRAW.own();
  } else if ('recordSave' in k) picture(b, true);
  else if ('recordCopy' in k) picture(b, false);
  else if ('board' in k) openBoard(b);
  else if (k.act) game?.act(k.act);
  else if (k.p) game?.pick(k.p);
  else if (k.door) game?.door(k.door);
  else if (k.room) game?.room(k.room);
  else if (k.ip) game?.ip(k.ip, b);
  if (was || ui.menu || 'themeToggle' in k) keepFocus(top, b);
});
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape' || !ui.menu) return;
  ui.menu = null;
  keepFocus(top);
});
document.addEventListener('input', (e) => {
  if (e.target.id === 'board-name') boardDraft = e.target.value;
});
document.addEventListener('submit', (e) => {
  if (e.target.id !== 'board-form') return;
  e.preventDefault();
  boardDraft = $('#board-name')?.value || boardDraft;
  joinBoard();
});
$('#clear').addEventListener('cancel', (e) => { e.preventDefault(); location.hash = 'map'; });
addEventListener('hashchange', enter);
showTips();

async function start() {
  try {
    await load('home');
  } catch (e) {
    put($('#page'), html`<section class="card empty">${t(REASONS[e.code] || 'xFailed')}</section>`);
    setTimeout(start, 5000);
    return;
  }
  go();
  onNews(refresh);
  setInterval(refresh, 60000);
  // Another terminal can finish an audit, and no event tells this page.
  setInterval(() => { if (screen === 'own') refresh(); }, 4000);
}
start();
