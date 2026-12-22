import { COMPANY, LEVELS } from './levels.js';
import { $, still, icon, hearts, town, sky, myTheme, run, newRun } from './stage.js';
import * as play from './play.js';

/* ---------- Saved progress ---------- */
const KEY = 'kyuuLevels';
let save = JSON.parse(localStorage.getItem(KEY) || '{"best":{}}');
const store = () => localStorage.setItem(KEY, JSON.stringify(save));
const cleared = () => LEVELS.filter((l) => save.best[l.n]).length;

/* ---------- Brand ---------- */
const logo = '<img src="kyuu-mark.png" width="38" height="38" alt=""><span class="word" role="img" aria-label="KYUU"></span>';
// The KYUU bird fills with colour, one fifth per cleared level.
const bird = (n) =>
  `<span class="bird" role="img" aria-label="已完成 ${n} 关，共 ${LEVELS.length} 关" data-fill="${n}"><img src="kyuu-mark.png" alt=""><img src="kyuu-mark.png" alt=""></span>`;
const fill = (el, n) => el.style.setProperty('--fill', n ? 8.6 + (82.8 * n) / LEVELS.length : 0);

/* ---------- Heartbeat line: flat until the level before it is cleared ---------- */
const FLAT = ['M0 20H100', 'M20 0V100'];
const BEAT = ['M0 20H32L39 20L45 5L53 36L59 13L63 20H100', 'M20 0V32L20 39L35 45L4 53L27 59L20 63V100'];
const beatLine = (on) =>
  ['h', 'v'].map((dir, i) => `<svg class="beatline ${dir}${on ? ' on' : ''}" viewBox="${i ? '0 0 40 100' : '0 0 100 40'}" preserveAspectRatio="none" fill="none" aria-hidden="true"><path d="${(on ? BEAT : FLAT)[i]}"${on ? ` stroke="url(#ribbon${i})"` : ''} vector-effect="non-scaling-stroke"/></svg>`).join('');

function top(where) {
  const dark = myTheme() === 'dark';
  $('#top').innerHTML = `<a class="logo" href="${where === 'start' ? location.pathname : '#map'}">${logo}</a>
    ${where === 'level' ? '<a class="g-link" href="#map">关卡地图</a>' : ''}
    ${where === 'map' ? `<button class="g-link" data-reset>${icon('undo', 18)}从头再玩</button>` : ''}
    ${where === 'start' ? '' : '<a class="g-link" href="../web-console/">普通模式</a>'}
    <button class="round" data-theme-toggle aria-label="深浅色">${icon(dark ? 'sun' : 'moon', 20)}</button>`;
}

/* ---------- Screens ---------- */
function start() {
  top('start');
  $('#page').innerHTML = `<section class="g-start"><h1>今晚有人要来</h1><p>三台服务器刚归你管。守住它们，顺便学会 KYUU。</p>
    <div class="acts"><button class="btn" data-mode="play">开始闯关</button><a class="btn quiet" href="../web-console/" data-mode="plain">直接进控制台</a></div></section>
    <div class="scene"><img class="perch" src="kyuu-mark.png" alt="">${town(true)}<div class="ground"></div></div>`;
}

function map() {
  top('map');
  const done = cleared();
  const all = done === LEVELS.length;
  const now = COMPANY[done];
  const items = LEVELS.map((l, i) => {
    const best = save.best[l.n];
    const next = i === done;
    const state = best ? 'done' : next ? 'open' : 'shut';
    const foot = best
      ? `${hearts(best, 18)}<a class="g-link" href="#level-${l.n}">再玩一次</a>`
      : next ? `<a class="btn small" href="#level-${l.n}">${done ? '接着玩' : '开始'}</a>` : '<span class="muted">未解锁</span>';
    return `<li class="${state}">${beatLine(Boolean(best))}<i class="node">${icon(state === 'shut' ? 'lock' : l.icon, 30)}</i><div><h2>${l.name}</h2><p>${best ? l.learn : l.goal}</p><div class="foot">${foot}</div></div></li>`;
  });
  $('#page').innerHTML = `<section class="g-map"><div class="map-head">${bird(done)}<div><h1>${all ? '三台服务器都守住了' : '三台服务器归你管了'}</h1><p>${now.news}</p></div>
    <dl><div><dt>安全分</dt><dd class="num">${now.score}</dd></div><div><dt>问题</dt><dd class="num">${now.problems}</dd></div></dl></div>
    <ol class="path">${items.join('')}<li class="end${all ? ' open' : ''}"><i class="node">${icon('home', 30)}</i><div><h2>接入你的服务器</h2><p>拿到第一份真实体检报告</p>${all ? '<div class="foot"><a class="btn small" href="../web-console/">进控制台</a></div>' : ''}</div></li></ol></section>
    <div class="scene small">${town(true, LEVELS.slice(0, done).flatMap((l) => l.fixes || []))}<div class="ground"></div></div>`;
  fill($('.bird'), done);
}

/* ---------- Level cleared ---------- */
const STAT = { score: '安全分', problems: '问题', decoys: '诱饵' };
function win(l, left, own) {
  save.best[l.n] = Math.max(left, save.best[l.n] || 0);
  store();
  const dlg = $('#clear');
  dlg.innerHTML = `${bird(l.n)}<h2 id="clear-title">${l.title}</h2>${hearts(left, 34)}
    <p class="learn">${l.learn}</p>
    <dl><div><dt>${own ? own.name : STAT[l.stat]}</dt><dd class="num">${own ? '' : `${COMPANY[l.n - 1][l.stat]}${icon('chev', 18, 2.4)}`}<b>${own ? own.value : COMPANY[l.n][l.stat]}</b></dd></div><div><dt>在你自己的服务器上</dt><dd class="use">${l.use}</dd></div></dl>
    ${l.hook ? `<p class="hook">${l.hook}</p>` : ''}
    <div class="acts">${l.next ? `<a class="btn" href="#level-${l.n + 1}">${l.next}</a><a class="btn quiet" href="#map">回地图</a>` : '<a class="btn" href="#map">接入我的服务器</a>'}</div>`;
  fill($('.bird', dlg), l.n - 1);
  dlg.showModal();
  requestAnimationFrame(() => requestAnimationFrame(() => fill($('.bird', dlg), l.n)));
  if (l.n === LEVELS.length && !still.matches) cheer($('.bird', dlg));
}
// The last level: the finished bird beats twice and lets go of a handful of hearts.
function cheer(el) {
  el.animate([1, 1.14, .97, 1.1, 1].map((s) => ({ transform: `scale(${s})` })), { duration: 900, delay: 1100, easing: 'ease-in-out' });
  for (let i = 0; i < 14; i++) {
    const h = document.createElement('i');
    h.className = 'spark';
    h.innerHTML = icon('heart', 14 + (i % 3) * 6);
    el.append(h);
    const a = (Math.PI * (i + .5)) / 14;
    h.animate([{ transform: 'translate(0, 0) scale(0)', opacity: 1 }, { opacity: 1, offset: .6 }, { transform: `translate(${-Math.cos(a) * 190}px, ${-Math.sin(a) * 74 - 4}px) scale(1)`, opacity: 0 }], { duration: 1300, delay: 1150 + (i % 4) * 70, easing: 'cubic-bezier(.15,.8,.4,1)', fill: 'both' });
  }
}

/* ---------- Routing and events ---------- */
let game = null;
function go() {
  newRun();
  game = null;
  if ($('#clear').open) $('#clear').close();
  scrollTo(0, 0);
  document.body.removeAttribute('data-night');
  document.documentElement.dataset.theme = myTheme();
  const n = Number(location.hash.match(/^#level-(\d)$/)?.[1]);
  const l = LEVELS.find((x) => x.n === n);
  if (l && n <= cleared() + 1) {
    document.body.dataset.screen = 'level';
    top('level');
    game = play[`level${n}`](run, win);
  } else if (l || location.hash === '#map' || save.mode) {
    document.body.dataset.screen = 'map';
    map();
  } else {
    document.body.dataset.screen = 'start';
    start();
  }
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('button, a');
  if (!b) return;
  const k = b.dataset;
  if (k.mode) {
    save.mode = k.mode;
    store();
    if (k.mode === 'play') location.hash = 'level-1';
  } else if ('themeToggle' in k) {
    localStorage.kyuuTheme = myTheme() === 'dark' ? 'light' : 'dark';
    sky(false);
    b.innerHTML = icon(myTheme() === 'dark' ? 'sun' : 'moon', 20);
  } else if ('reset' in k) {
    save = { best: {} };
    store();
    history.replaceState(null, '', location.pathname);
    go();
  } else if ('again' in k) go();
  else if (k.act) game?.act(k.act);
  else if (k.p) game?.pick(k.p);
  else if (k.door) game?.door(k.door);
  else if (k.room) game?.room(k.room);
  else if (k.ip) game?.ip(k.ip, b);
});
$('#clear').addEventListener('cancel', (e) => { e.preventDefault(); location.hash = 'map'; });
addEventListener('hashchange', go);
go();
