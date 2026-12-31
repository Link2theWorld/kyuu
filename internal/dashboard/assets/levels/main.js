// /levels: the start, the town, the rounds, what the player collects, and the own server.
import { CARDS, HATS, NIGHTS } from './nights.js';
import { TEXT } from './copy.js';
import { patrol, patrolOpen, round } from './play.js';
import { choose, ending, settle, stateOf, VIEWS } from './own.js';
import { boardSection, copyImage, recordSection, saveImage } from './record.js';
import { play as sound, sound as sounds, toggleSound } from './sound.js';
import { REASONS } from '../i18n.js';
import { html, put } from '../html.js';
import { icon, mark } from '../icons.js';
import { api, copyNear, inOrder, isNew, keepFocus, languages, menu, onNews, openIntrusion, saved, showTip, showTips, story, themes, unsure } from '../page.js';
import { createServers, toShell } from '../servers.js';
import { comparing } from '../settings.js';
import { $, $$, STOPS, art, bird, forget, held, hop, isOpen, keep, mix, newRun, nextStop, nights, pay, preload, purse, ribbons, run, save, setLang, shake, starRow, still, t, tx, ui, wait } from './stage.js';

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
    keepFocus(DRAW.mine);
    return d;
  },
  words: (code) => t(REASONS[code] || 'xFailed'),
});

/* ---------- Screens ---------- */
const TABS = [['town', 'town', 'home'], ['cards', 'cards', 'box'], ['nest', 'nest', 'heart'], ['record', 'recordTitle', 'flag']];
const tabs = () => html`<nav class="tabs">${TABS.filter(([to]) => to !== 'record' || d.record).map(([to, name, ic]) => html`<a href="#${to}"${to === screen ? html` aria-current="page"` : ''}>${icon(ic, 21)}<span>${tx(TEXT[name])}</span></a>`)}</nav>`;
const speaker = () => html`<button class="round" data-sound aria-label="${tx(TEXT.sound)}" aria-pressed="${sounds.on}">${icon(sounds.on ? 'sound' : 'silent', 20)}</button>`;
function top() {
  if (screen === 'play') return put($('#top'), ''); // a round has a bar of its own
  const bare = screen === 'stop' || screen === 'start';
  put($('#top'), html`<a class="logo" href="${bare ? '/' : '#town'}" aria-label="${tx(bare ? TEXT.console : TEXT.town)}">${mark(38)}<span class="word"></span></a>
    ${bare ? '' : tabs()}
    ${ui.offline ? html`<span class="pill soon">${t('offline')}</span>` : ''}
    ${bare ? '' : purse()}
    <a class="g-link" href="/">${tx(TEXT.console)}</a>
    ${speaker()}${languages(t, ui.menu === 'lang')}${themes(t, ui.theme)}`);
  return undefined;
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
  if (boardBusy || screen !== 'record') return;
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

/* ---------- The town: five houses, four stops at each ---------- */
const stopName = ({ kind }) => tx(kind === 'c' ? TEXT.chest : kind === 'b' ? TEXT.boss : TEXT.lesson, { n: kind });
const stopFace = ({ kind }, stars) => (kind === 'c' ? art(stars ? 'chest-open' : 'chest-shut') : kind === 'b' ? art('coon-boss') : html`<b class="num">${kind}</b>`);
function stopNode(stop, next) {
  const stars = save.stars[stop.id];
  const cls = `node ${stop.kind === 'c' ? 'chest' : stop.kind === 'b' ? 'boss' : ''} ${stars ? 'done' : stop === next ? 'ripe' : 'shut'}`;
  const label = [...tx(TEXT.night, { n: stop.night.n }), ...tx(TEXT.comma), ...stopName(stop)].join('');
  if (!isOpen(stop)) return html`<span class="${cls}" role="img" aria-label="${label}${stars ? '' : html`${tx(TEXT.comma)}${tx(TEXT.locked)}`}">${stopFace(stop, stars)}</span>`;
  return html`<a class="${cls}" href="#go-${stop.id}" aria-label="${label}">${stopFace(stop, stars)}${stars ? starRow(stars) : ''}${stop === next ? html`<em>${tx(TEXT.begin)}</em>` : ''}</a>`;
}
const reset = () => menu(ui.menu === 'reset', 'reset', html`${icon('undo', 18)}<span>${tx(TEXT.startOver)}</span>`, tx(TEXT.startOver), [{ attr: html`data-reset`, label: tx(TEXT.forget) }]);
// The night whose light has just come on: shown once.
let lit = 0;

const DRAW = {
  // A real intrusion takes the place of the game.
  stop() {
    put($('#page'), html`<section class="own card"><h1>${story(openIntrusion(d), t)}</h1><a class="btn" href="/#intrusions">${t('handleNow')}</a></section>`);
  },
  start() {
    put($('#page'), html`<section class="poster">${art('town', 'view')}<div class="cast"><span class="figure coon">${art('coon')}</span><span class="figure bird">${bird('bird-worried')}</span></div>
      <div class="poster-text"><h1>${tx(TEXT.tonight)}</h1><p>${tx(TEXT.tonightSub)}</p><div class="choices"><a class="btn huge" href="#go-1-1">${tx(TEXT.guard)}</a><a class="g-link" href="#mine">${toOwn()}</a></div></div></section>`);
  },
  town() {
    const next = nextStop();
    const now = next?.night;
    // The own server is open at any time.
    const own = save.home = ending(d);
    const state = stateOf(d);
    const about = own === 'done' ? tx(TEXT.mineDone) : own ? t('noAlerts') : !known() ? t('connectSub')
      : state === 'locked' ? t('locked') : state === 'live' ? tx(TEXT.onlyLogs) : ['fix', 'report', 'done'].includes(state) ? tx(TEXT.mineGoal) : t(unsure(d));
    const place = (night) => html`<li class="place p${night.n}${held(night) ? ' held' : night === now ? ' now' : ''}"><div class="stops">${STOPS.filter((s) => s.night === night).map((s) => stopNode(s, next))}</div><h2>${tx(night.name)}</h2></li>`;
    const fresh = show(html`<section class="town-page"><header class="town-head${now ? '' : ' all'}"><div><h1>${now ? html`${tx(TEXT.night, { n: now.n })}<span>${tx(now.name)}</span>` : tx(TEXT.safe)}</h1>${now ? '' : html`<p>${tx(TEXT.safeSub)}</p>`}</div>
        <a class="btn huge" href="${next ? `#go-${next.id}` : '#mine'}">${next ? tx(Object.keys(save.stars).length ? TEXT.goOn : TEXT.begin) : toOwn()}</a></header>
      <div class="town-scroll" id="town"><div class="town${now ? '' : ' safe'}">${art('town', 'view')}${NIGHTS.filter(held).map((night) => html`<i class="light l${night.n}${night.n === lit ? ' new' : ''}">${art('town')}</i>`)}
        ${now ? html`<span class="walker w${now.n}">${art('coon')}</span>` : ''}<ol class="places">${NIGHTS.map(place)}</ol></div></div>
      <div class="beyond">
        ${patrolOpen() ? html`<a class="slab" href="#patrol">${art('lantern')}<span><b>${tx(TEXT.patrol)}</b><small>${tx(save.patrol.best ? TEXT.best : TEXT.patrolSub, { n: save.patrol.best })}</small></span>${save.patrol.day === today() ? icon('chev', 20) : html`<i class="gift">${art('chest-shut')}</i>`}</a>`
    : html`<span class="slab shut">${art('lantern-off')}<span><b>${tx(TEXT.patrol)}</b><small>${tx(TEXT.patrolLocked)}</small></span>${icon('lock', 20)}</span>`}
        <a class="slab end${own ? ' done' : ''}" href="#mine">${art('server')}<span><b>${known() ? tx(TEXT.mine) : t('connect')}</b><small>${about}</small></span>${icon(own ? 'check' : 'chev', 20, own ? 2.6 : 1.8)}</a>
        <a class="slab" href="#cards">${art('card-crack')}<span><b>${tx(TEXT.cards)}</b><small class="num">${save.cards.length} / ${CARDS.length}</small></span>${icon('chev', 20)}</a>
      </div>${Object.keys(save.stars).length ? html`<div class="over">${reset()}</div>` : ''}</section>`);
    if (!fresh) return;
    // On a phone the town is wider than the screen: the house of tonight comes first.
    const box = $('#town');
    const at = $(`.p${lit || now?.n || 1}`);
    if (box && at) box.scrollLeft = at.offsetLeft - box.clientWidth / 2; // offsetLeft is its middle
    if (lit) {
      sound('chest');
      lit = 0;
    }
  },
  cards() {
    show(html`<section><header class="page-head"><h1>${tx(TEXT.cards)}</h1><p>${tx(TEXT.cardsSub)}</p><b class="num">${save.cards.length} / ${CARDS.length}</b></header>
      <ul class="cards">${CARDS.map((c) => html`<li>${save.cards.includes(c.id) ? cardView(c) : html`<span class="trick shut" role="img" aria-label="${tx(TEXT.unknown)}"><span class="front">${art(`card-${c.id}`)}<b>?</b></span></span>`}</li>`)}</ul></section>`);
  },
  nest() {
    show(html`<section class="nest"><div class="perch" id="perch">${bird(save.hat ? 'bird-happy' : 'bird')}</div><div><header class="page-head"><h1>${tx(TEXT.nest)}</h1><p>${tx(TEXT.nestSub)}</p></header>
      <ul class="hats">${HATS.map((h) => {
        const mine = save.hats.includes(h.id);
        const on = save.hat === h.id;
        const left = h.price - save.feathers;
        return html`<li><button class="${on ? 'on' : ''}${mine ? ' mine' : left > 0 ? ' dear' : ''}" data-hat="${h.id}" aria-pressed="${on}">${art(`hat-${h.id}`)}<b>${tx(h.name)}</b><small>${mine ? tx(on ? TEXT.off : TEXT.wear) : html`${art('feather')}<span class="num">${h.price}</span>`}</small></button></li>`;
      })}</ul></div></section>`);
  },
  record() {
    const fresh = show(html`<section class="record-page">${recordSection(d.record)}${d.record ? html`<div id="board-slot"></div>` : ''}</section>`);
    if (fresh) boardShown = null;
    drawBoard();
  },
  mine() {
    const was = state;
    state = stateOf(d);
    const good = state === 'done' || state === 'clean';
    const before = save.home;
    save.home = ending(d);
    if (state === 'done') save.own.told = true;
    keep();
    show(html`<section class="own card"><div class="own-view">${art('place-home', 'view')}${bird(good ? 'bird-happy' : state === 'fix' ? 'bird-think' : 'bird')}</div>${VIEWS[state](d)}</section>`);
    $('#said').textContent = $('#page .reply')?.textContent || '';
    if (state === was) return;
    scrollTo(0, 0);
    if (was) $('#page').focus({ preventScroll: true }); // the button that led here is gone
    if (state === 'done' || (good && !before)) {
      sound('win');
      ribbons($('.own-view .bird'));
    }
  },
};
const today = () => new Date().toDateString();

/* ---------- Cards, chests and the end of a round ---------- */
const cardOf = (id) => CARDS.find((c) => c.id === id);
const cardText = (c) => html`<small>${tx(TEXT.tell)}</small><span>${tx(c.tell)}</span><small>${tx(TEXT.beat)}</small><span>${tx(c.beat)}</span>`;
const cardView = (c) => html`<button class="trick" data-card="${c.id}" aria-pressed="false"><span class="front">${art(`card-${c.id}`)}<b>${tx(c.name)}</b></span><span class="behind"><b>${tx(c.name)}</b>${cardText(c)}</span></button>`;
// A card just won: both sides at once.
const cardWon = (c) => html`<div class="catch">${art(`card-${c.id}`)}<div><b>${tx(c.name)}</b>${cardText(c)}</div></div>`;
// A card that is not there yet, if one is left. Those of the nights come from their showdowns.
const draw1 = () => mix(CARDS.slice(NIGHTS.length).filter((c) => !save.cards.includes(c.id)))[0];
const some = (from, to) => from + Math.floor(Math.random() * (to - from + 1));

// A chest: one tap, then feathers and perhaps a card.
function chest(me, go, finish) {
  put($('#page'), html`<section class="game prize"><div class="bar"><span></span>${purse()}</div><button class="box" id="box" data-box aria-label="${tx(TEXT.openChest)}">${art('chest-shut')}</button><h1 id="prize">${tx(TEXT.openChest)}</h1><div id="found"></div><div class="choices" id="on"></div></section>`);
  preload(['chest-open']);
  let open = false;
  return {
    async open() {
      if (open) return;
      open = true;
      const box = $('#box');
      sound('hit');
      shake(box);
      await wait(380);
      if (me !== run) return;
      const card = draw1();
      const feathers = some(12, 25);
      save.feathers += feathers;
      if (card) save.cards.push(card.id);
      finish();
      keep();
      put(box, art('chest-open'));
      box.disabled = true;
      hop(box, 40);
      ribbons(box);
      sound('chest');
      pay(box, feathers, save.feathers);
      await wait(420);
      if (me !== run) return;
      if (card) sound('card');
      put($('#prize'), card ? tx(TEXT.newCard) : tx(TEXT.feathers, { n: feathers }));
      $('.prize').classList.toggle('with-card', Boolean(card));
      put($('#found'), card ? cardWon(card) : '');
      put($('#on'), html`<a class="btn huge" href="${go.to}">${tx(go.name)}</a>`);
      $('#on a').focus({ preventScroll: true });
    },
    key(k) {
      if (open || (k !== 'Enter' && k !== ' ')) return false;
      this.open();
      return true;
    },
  };
}

const NEXT_NAME = { 1: TEXT.toLesson, 2: TEXT.toLesson, c: TEXT.toChest, b: TEXT.toBoss };
function ended(stop, { stars, feathers }) {
  const { night } = stop;
  const boss = stop.kind === 'b';
  const first = !save.stars[stop.id];
  const bonus = stars * 2 + (boss && first ? 10 : 0);
  save.stars[stop.id] = Math.max(stars, save.stars[stop.id] || 0);
  save.feathers += feathers + bonus;
  if (boss && !save.cards.includes(night.card)) save.cards.push(night.card);
  if (boss && first) lit = night.n;
  keep();
  newRun();
  const next = STOPS[STOPS.indexOf(stop) + 1];
  const card = boss && cardOf(night.card);
  const end = boss && night === NIGHTS[NIGHTS.length - 1]; // the raccoon gets away four times
  const page = { page: t(night.page) };
  put($('#page'), html`<section class="game won${boss ? ' boss' : ''}"><div class="bar"><span></span>${purse(save.feathers - bonus)}</div>
    <div class="won-top">${boss ? art(end ? 'coon-caught' : 'coon-dizzy', 'caught') : ''}${bird('bird-happy')}</div>
    <h1>${tx(end ? TEXT.caught : boss ? TEXT.dawn : stars === 3 ? TEXT.flawless : TEXT.held)}</h1>${starRow(stars)}
    ${boss ? html`<div class="won-more">${first ? cardWon(card) : ''}<div class="lesson"><b>${tx(night.learn)}</b><small>${tx(TEXT.onYours)}</small><p>${tx(night.use, page)}</p></div></div>` : ''}
    <div class="choices">${boss && first ? html`<a class="btn huge" href="#town">${tx(TEXT.light)}</a>` : first ? html`<a class="btn huge" href="#go-${next.id}">${tx(NEXT_NAME[next.kind])}</a>` : html`<a class="btn huge" href="#town">${tx(TEXT.toTown)}</a>`}
      ${first ? '' : html`<button class="btn huge quiet" data-again>${tx(TEXT.again)}</button>`}</div></section>`);
  celebrate(stars, bonus);
}
async function celebrate(stars, bonus) {
  const me = run;
  sound('win');
  hop($('.won-top .bird'), 44);
  ribbons($('.won-top .bird'));
  $('.choices .btn')?.focus({ preventScroll: true });
  if (still.matches) return pay(null, bonus, save.feathers);
  const list = $$('.won > .stars .on');
  list.forEach((el, i) => el.animate([{ transform: 'scale(0) rotate(-90deg)' }, { transform: 'scale(1.35) rotate(8deg)', offset: .7 }, { transform: 'none' }], { duration: 420, delay: 380 + i * 190, easing: 'ease-out', fill: 'backwards' }));
  for (let i = 0; i < stars; i++) {
    await wait(i ? 190 : 520);
    if (me !== run) return undefined;
    sound('star', i);
  }
  return pay($('.won > .stars'), bonus, save.feathers);
}

function patrolled(score) {
  const best = score > save.patrol.best;
  const gift = save.patrol.day !== today() && score > 4;
  save.feathers += score;
  if (best) save.patrol.best = score;
  keep();
  newRun();
  put($('#page'), html`<section class="game won"><div class="bar"><span></span>${purse(save.feathers - score)}</div><div class="won-top">${bird('bird-happy')}</div>
    <h1>${best ? tx(TEXT.record) : tx(TEXT.score, { n: score })}</h1><p class="final num">${score}</p>${best ? '' : html`<p class="muted">${tx(TEXT.best, { n: save.patrol.best })}</p>`}
    <div class="choices">${gift ? html`<a class="btn huge" href="#gift">${tx(TEXT.daily)}</a>` : html`<button class="btn huge" data-again>${tx(TEXT.again)}</button><a class="btn huge quiet" href="#town">${tx(TEXT.toTown)}</a>`}</div></section>`);
  sound(best ? 'win' : 'star', 0);
  if (best) ribbons($('.won-top .bird'));
  pay($('.final'), score, save.feathers);
  $('.choices .btn')?.focus({ preventScroll: true });
}

/* ---------- Routing and events ---------- */
function draw() {
  document.documentElement.lang = t.lang.tag;
  document.title = screen === 'stop' ? 'KYUU' : `${t('levels')} · KYUU`;
  document.body.dataset.screen = screen;
  document.documentElement.dataset.theme = ui.theme;
  top();
  DRAW[screen]?.();
}
const PAGES = ['town', 'cards', 'nest', 'record', 'mine'];
function go() {
  newRun();
  game = null;
  state = null;
  shown = null;
  scrollTo(0, 0);
  const hash = location.hash.slice(1);
  const stop = STOPS.find((s) => hash === `go-${s.id}`);
  const gift = hash === 'gift' && save.patrol.best > 4 && save.patrol.day !== today();
  if (openIntrusion(d)) screen = 'stop';
  else if (isOpen(stop) || (hash === 'patrol' && patrolOpen()) || gift) screen = 'play';
  else if (PAGES.includes(hash)) screen = hash;
  else screen = hash || nextStop() !== STOPS[0] ? 'town' : 'start';
  // A fix is told once. The next visit begins with the next problem.
  if (screen === 'mine' && save.own?.told) choose();
  draw();
  if (screen !== 'play') return;
  if (gift) game = chest(run, { to: '#town', name: TEXT.toTown }, () => { save.patrol.day = today(); });
  else if (!stop) game = patrol(run, patrolled);
  else if (stop.kind === 'c') game = chest(run, { to: `#go-${stop.night.n}-b`, name: TEXT.toBoss }, () => { save.stars[stop.id] = 1; });
  else game = round(run, stop, (result) => ended(stop, result));
}
// The button that led here is gone.
function enter() {
  go();
  if (screen !== 'play') $('#page').focus({ preventScroll: true });
}
async function change(b, path, body) {
  if (b.ariaDisabled === 'true') return;
  b.ariaDisabled = 'true';
  try {
    await load(path, body);
    keepFocus(DRAW.mine, b);
  } catch (e) {
    b.ariaDisabled = 'false';
    showTip(b, t(REASONS[e.code] || 'xFailed'));
  }
}
function hat(id, b) {
  const h = HATS.find((x) => x.id === id);
  if (!save.hats.includes(id)) {
    if (save.feathers < h.price) {
      sound('wrong');
      shake(b);
      return showTip(b, tx(TEXT.short, { n: h.price - save.feathers }).join(''));
    }
    save.feathers -= h.price;
    save.hats.push(id);
    save.hat = id;
    sound('win');
  } else {
    save.hat = save.hat === id ? '' : id;
    sound('card');
  }
  keep();
  keepFocus(() => { top(); DRAW.nest(); }, b);
  hop($('#perch .bird'));
  return undefined;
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
    document.documentElement.dataset.theme = ui.theme;
  } else if ('sound' in k) {
    toggleSound();
    sound('right');
    keepFocus(top, b);
  } else if ('reset' in k) {
    forget();
    choose();
    history.replaceState(null, '', location.pathname);
    enter();
  } else if ('again' in k) enter();
  else if ('a' in k) game?.answer(Number(k.a), b);
  else if ('next' in k) game?.next();
  else if (k.tool) game?.tool(k.tool);
  else if ('torch' in k) game?.torch();
  else if (k.call) game?.call(k.call);
  else if ('box' in k) game?.open();
  else if (k.hat) hat(k.hat, b);
  else if (k.card) {
    sound('card');
    b.setAttribute('aria-pressed', b.classList.toggle('turned'));
  } else if (k.copy) copyNear(b, t);
  else if ('audit' in k) change(b, 'audits', {});
  else if (k.upkeep) change(b, ...comparing(k.upkeep));
  else if ('server' in k) servers.open(t, d, k.server);
  else if (k.shell) toShell(k.shell);
  else if ('fix' in k) {
    choose(d.alerts.find((a) => a.id === k.fix));
    DRAW.mine();
  } else if ('recordSave' in k) picture(b, true);
  else if ('recordCopy' in k) picture(b, false);
  else if ('board' in k) openBoard(b);
  if (was || ui.menu || 'themeToggle' in k) keepFocus(top, b);
  if (screen === 'town' && [was, ui.menu].includes('reset')) keepFocus(DRAW.town, b);
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && ui.menu) {
    ui.menu = null;
    return keepFocus(draw);
  }
  // Enter on a button or link that has the focus works by itself.
  if (e.repeat || e.metaKey || e.ctrlKey || e.altKey || ((e.key === 'Enter' || e.key === ' ') && e.target.closest('a, button'))) return undefined;
  if (game?.key?.(e.key)) e.preventDefault();
  return undefined;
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
  setInterval(() => { if (screen === 'mine') refresh(); }, 4000);
}
start();
