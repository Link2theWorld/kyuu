// Shared by the levels and the pages around them: icons, houses, people, day and night.
import { PROBLEMS, HOSTS } from './levels.js';

export const $ = (s, el = document) => el.querySelector(s);
export const $$ = (s, el = document) => [...el.querySelectorAll(s)];
export const still = matchMedia('(prefers-reduced-motion: reduce)');
export const wait = (ms) => new Promise((r) => setTimeout(r, still.matches ? Math.min(ms, 200) : ms));

/* ---------- Icons: same 24 grid and stroke as the console ---------- */
const P = {
  heart: '<path d="M12 20s-7.500-4.600-7.500-10.200A4.300 4.300 0 0 1 12 7a4.300 4.300 0 0 1 7.500 2.800C19.500 15.400 12 20 12 20z"/>',
  pulse: '<path d="M3 12h4l2.500-6 4.500 12 2.500-6H21"/>',
  door: '<path d="M6 20.500V6a2.500 2.500 0 0 1 2.500-2.500h7A2.500 2.500 0 0 1 18 6v14.500M3.500 20.500h17M14.500 12.500h.01"/>',
  key: '<circle cx="8" cy="15.500" r="4"/><path d="M11 12.500l8-8M16 7.500l2.500 2.500"/>',
  file: '<path d="M7 3.500h7l4.500 4.500v12.500H7z"/><path d="M13.500 3.500V8.500h5"/><circle cx="11.500" cy="14" r="1.700"/><path d="M13.200 14h3"/>',
  person: '<circle cx="12" cy="8.500" r="4"/><path d="M4.500 20c1-4 4-6 7.500-6s6.500 2 7.500 6"/>',
  thief: '<path d="M12 3C8.300 3 6.500 5.800 6.500 9.200c0 1.600.400 3 1.200 4C5.500 14.300 4 16.500 4 20.500h16c0-4-1.500-6.200-3.700-7.300.800-1 1.200-2.400 1.200-4C17.500 5.800 15.700 3 12 3z"/><path d="M8.800 8.500h6.400v1.300a1.500 1.500 0 0 1-2.800.600h-.800a1.500 1.500 0 0 1-2.800-.600z" fill="currentColor"/>',
  guest: '<circle cx="9.500" cy="7" r="3.500"/><path d="M3.500 20c.500-4.500 3-7 6-7 1.500 0 2.800.500 3.800 1.500"/><path d="M13.500 15.500h7l-.600 5h-5.800zM15.500 15.500v-1a1.500 1.500 0 0 1 3 0v1"/>',
  wrench: '<path d="M14.500 9.500a4.500 4.500 0 0 1 5.500-5l-2.700 2.700 2 2L22 6.500a4.500 4.500 0 0 1-6 5.300L8.300 19.500a2 2 0 0 1-2.900-2.900l7.700-7.700"/>',
  db: '<ellipse cx="12" cy="6.500" rx="7" ry="3"/><path d="M5 6.500v11c0 1.700 3.100 3 7 3s7-1.300 7-3v-11M5 12c0 1.700 3.100 3 7 3s7-1.300 7-3"/>',
  code: '<path d="M8.500 7.500L4 12l4.500 4.500M15.500 7.500L20 12l-4.500 4.500"/>',
  box: '<path d="M12 3.500l7.500 4v9l-7.500 4-7.500-4v-9z"/><path d="M4.500 7.500l7.500 4 7.500-4M12 11.500v9"/>',
  web: '<rect x="3.500" y="5" width="17" height="14" rx="2.500"/><path d="M3.500 9.500h17"/>',
  home: '<path d="M4 11.500L12 4.500l8 7M6 10v10h12V10"/>',
  bell: '<path d="M6.500 17V11a5.500 5.500 0 0 1 11 0v6l1.500 1.500H5z"/><path d="M10 21h4"/>',
  font: '<path d="M5 19.500L11.500 4.500h1L19 19.500M7.500 14h9"/>',
  folder: '<path d="M3.500 18V6.500A1.500 1.500 0 0 1 5 5h4.500l2 2.500H19a1.500 1.500 0 0 1 1.500 1.500v9a1.500 1.500 0 0 1-1.500 1.500H5A1.500 1.500 0 0 1 3.500 18z"/>',
  power: '<path d="M12 3.500v8M7.500 6.500a7.500 7.500 0 1 0 9 0"/>',
  bin: '<path d="M4.500 7h15M9.500 7V4.500h5V7M6.500 7l1 13h9l1-13M10.500 11v5M13.500 11v5"/>',
  steps: '<g fill="currentColor" stroke="none"><ellipse cx="8" cy="12" rx="2.700" ry="4"/><ellipse cx="8" cy="18.700" rx="2" ry="1.800"/><ellipse cx="16" cy="6.500" rx="2.700" ry="4"/><ellipse cx="16" cy="13.200" rx="2" ry="1.800"/></g>',
  lock: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V8a3.500 3.500 0 0 1 7 0v3"/>',
  check: '<path d="M5 12.500l4.500 4.500L19 7.500"/>',
  chev: '<path d="M9.500 6l6 6-6 6"/>',
  undo: '<path d="M8.500 5L4.500 9l4 4"/><path d="M4.500 9H14a5 5 0 0 1 0 10h-4"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.600 5.600L7 7M17 17l1.400 1.400M18.400 5.600L17 7M7 17l-1.400 1.400"/>',
  moon: '<path d="M19.500 14A8 8 0 0 1 10 4.500a8 8 0 1 0 9.500 9.500z"/>',
};
export const icon = (n, s = 22, w = 1.8) =>
  `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[n]}</svg>`;
export const hearts = (n, size = 22) =>
  `<span class="hearts" role="img" aria-label="${n} 颗心，满分 3 颗">${[1, 2, 3].map((i) => `<i class="${i <= n ? 'on' : ''}">${icon('heart', size, 2)}</i>`).join('')}</span>`;

/* ---------- Scene pieces ---------- */
export const roof = (h) => `<svg class="roof" viewBox="0 0 100 ${h}" preserveAspectRatio="none" aria-hidden="true"><path d="M5 ${h - 3}L50 4L95 ${h - 3}Z"/></svg>`;
export const house = (id, lit, fixed = []) => {
  const list = PROBLEMS.filter((p) => p.host === id);
  const wins = Array.from({ length: 6 }, (_, i) => {
    const p = list[i];
    if (!p || fixed.includes(p.id)) return '<span class="win"></span>';
    return lit ? `<span class="win lit">${icon(p.icon)}</span>` : `<button class="win" data-p="${p.id}" disabled aria-label="${p.t}">${icon(p.icon)}</button>`;
  });
  return `<div class="house3" data-host="${id}">${roof(30)}<div class="body"><div class="wins">${wins.join('')}</div><b class="mono">${id}</b><div class="tiny" aria-hidden="true">${'<i></i>'.repeat(HOSTS[id])}</div></div></div>`;
};
export const town = (lit, fixed) => `<div class="town">${Object.keys(HOSTS).map((h) => house(h, lit, fixed)).join('')}</div>`;
export const frame = (l, scene) => {
  $('#page').innerHTML = `<div class="lv-head"><h1>第 ${l.n} 关<span>${l.name}</span></h1><p>${l.goal}</p><div id="hearts">${hearts(3)}</div></div>
    <div class="play"><div class="scene">${scene}<div class="ground road" id="road"></div></div><div class="panel" id="panel" aria-live="polite"></div></div>`;
};
export const say = (html) => {
  const panel = $('#panel');
  panel.innerHTML = html;
  panel.scrollIntoView({ block: 'nearest', behavior: still.matches ? 'auto' : 'smooth' }); // On a phone the panel can start below the fold.
  if (!still.matches) panel.animate([{ opacity: .3 }, { opacity: 1 }], { duration: 160 });
};
// Out of hearts. The button restarts the level.
export const fail = (title, why) => say(`<h2>${title}</h2><p>${why}</p><button class="btn" data-again>再来一次</button>`);
export const setHearts = (n) => { $('#hearts').innerHTML = hearts(n); };
export const shake = (el) => {
  if (!still.matches) el.animate([0, -7, 6, -4, 3, 0].map((x) => ({ transform: `translateX(${x}px)` })), { duration: 340 });
};

/* ---------- People on the road ---------- */
const WHO = { bad: ['thief', '攻击者'], good: ['guest', '客人'], staff: ['person', '同事'], who: ['person', ''], kyuu: ['', 'KYUU'] };
export const become = (el, kind, name = WHO[kind][1]) => {
  el.className = `walker ${kind}`;
  el.innerHTML = `<i>${WHO[kind][0] ? icon(WHO[kind][0], 28) : '<img src="kyuu-mark.png" width="34" height="34" alt="">'}</i><small>${name}</small>`;
};
export const person = (kind, tag = 'span', name) => {
  const el = document.createElement(tag);
  become(el, kind, name);
  $('#road').append(el);
  return el;
};
export const spot = (target) => {
  const a = $('#road').getBoundingClientRect();
  const b = target.getBoundingClientRect();
  return b.left + b.width / 2 - a.left - 26;
};
export const move = async (el, to, ms = 380) => {
  const from = el.dataset.at || 'translateX(-90px)';
  el.dataset.at = to;
  el.classList.add('walk');
  const a = el.animate([{ transform: from }, { transform: to }], { duration: still.matches ? 1 : ms, easing: 'cubic-bezier(.4,0,.3,1)', fill: 'forwards' });
  await a.finished;
  el.style.transform = to;
  a.cancel();
  el.classList.remove('walk');
};
export const goTo = (el, x, ms) => move(el, `translateX(${x}px)`, ms);
export const enter = async (el, x) => { await move(el, `translate(${x}px, -92px) scale(.5)`, 300); el.classList.add('gone'); };
export const flee = async (el) => { el.classList.add('gone'); await goTo(el, -90, 420); };

/* ---------- Day and night ---------- */
export const myTheme = () => (localStorage.kyuuTheme === 'dark' ? 'dark' : 'light');
export const sky = (night) => {
  document.body.toggleAttribute('data-night', night);
  const theme = night ? 'dark' : myTheme();
  const root = document.documentElement;
  if (root.dataset.theme === theme) return;
  const set = () => { root.dataset.theme = theme; };
  if (document.startViewTransition && !still.matches) document.startViewTransition(set);
  else set();
};


// Changes on every screen change, so a running animation from the old screen stops.
export let run = 0;
export const newRun = () => { run += 1; };
