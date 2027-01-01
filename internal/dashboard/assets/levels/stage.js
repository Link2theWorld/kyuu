// What the screens of /levels share: language, progress, pictures and movement.
import { NIGHTS } from './nights.js';
import { TEXT } from './copy.js';
import { makeT } from '../i18n.js';
import { html, put } from '../html.js';
import { firstLang, firstTheme, saved } from '../page.js';

export const $ = (s, el = document) => el.querySelector(s);
export const $$ = (s, el = document) => [...el.querySelectorAll(s)];
export const still = matchMedia('(prefers-reduced-motion: reduce)');
export const wait = (ms) => new Promise((r) => { setTimeout(r, still.matches ? Math.min(ms, 60) : ms); });
export const mix = (list) => list.map((x) => [Math.random(), x]).sort((a, b) => a[0] - b[0]).map((x) => x[1]);

export const ui = { lang: firstLang(), theme: firstTheme(), menu: null, offline: false };
export let t = makeT(ui.lang);
export const setLang = (lang) => {
  ui.lang = saved('kyuuLang', lang);
  t = makeT(lang);
};
// A text of the levels in the chosen language. Values may be markup. The space between a number and the
// Chinese or Japanese word that counts does not break.
export const tx = (text, vars) => {
  const lines = text[t.at].split('\n').map((line) =>
    line.split(/\{(\w+)\}/).map((s, i) => (i % 2 ? vars[s] : s.replace(/(^|\d) (?=[\u3040-\u9fff])/g, '$1\u00a0'))));
  return lines.length > 1 ? lines.map((line) => html`<span class="one-line">${line}</span>`) : lines[0];
};
export const plain = (text, vars) => tx(text, vars).join('');

/* ---------- Progress, kept in the browser ---------- */
// stars: 1 to 3 for every stop that is done. missed: questions with a wrong answer. home: how the own server
// ended, done or clean. own: the problem chosen there. patrol.day: the last day with a chest.
const EMPTY = { v: 2, stars: {}, feathers: 0, cards: [], hats: [], hat: '', missed: [], patrol: { best: 0, day: '' }, home: '' };
export const save = structuredClone(EMPTY);
try {
  const old = JSON.parse(saved('kyuuLevels'));
  // The first game had five levels of its own. Only the own server goes on.
  if (old.v === EMPTY.v) Object.assign(save, old);
  else save.own = old.own;
} catch {
  // Nothing is kept yet.
}
export const keep = () => saved('kyuuLevels', JSON.stringify(save));
export const forget = () => Object.assign(save, structuredClone(EMPTY));

// Four stops a night: two lessons, a chest and the showdown.
export const STOPS = NIGHTS.flatMap((night) => ['1', '2', 'c', 'b'].map((kind) => ({ id: `${night.n}-${kind}`, night, kind })));
export const nextStop = () => STOPS.find((s) => !save.stars[s.id]);
// A chest opens once.
export const isOpen = (stop) => Boolean(stop && (save.stars[stop.id] ? stop.kind !== 'c' : stop === nextStop()));
export const held = (night) => Boolean(save.stars[`${night.n}-b`]);
export const nights = () => NIGHTS.filter(held).length;

// Changes with every screen, so work of the screen before stops.
export let run = 0;
export const newRun = () => { run += 1; };

/* ---------- Pictures ---------- */
const file = (name) => `/assets/levels/art/${name}.webp`;
export const art = (name, cls = '') => html`<img class="${cls}" src="${file(name)}" alt="" draggable="false">`;
// Three of the pictures of the answers are people of the town.
const PEOPLE = { bird: 'bird', coon: 'coon-laugh' };
export const thing = (name, cls = 'toy') => art(PEOPLE[name] || name, cls);
export const bird = (pose = 'bird', cls = '') =>
  html`<span class="bird ${cls}">${art(pose)}${save.hat ? art(`hat-${save.hat}`, `hat ${save.hat}`) : ''}</span>`;
export const pose = (el, name) => { $('img', el).src = file(name); };
export const preload = (names) => { if (globalThis.Image) for (const n of names) new Image().src = file(n); };

export const starRow = (n) =>
  html`<span class="stars" role="img" aria-label="${tx(TEXT.stars, { n })}">${[1, 2, 3].map((i) => html`<i class="${i <= n ? 'on' : ''}">${art('star')}</i>`)}</span>`;
export const purse = (n = save.feathers) => html`<span class="purse" id="purse" role="img" aria-label="${tx(TEXT.feathers, { n })}">${art('feather')}<b class="num">${n}</b></span>`;
export const note = (text, calm) => html`<p class="reply${calm ? ' calm' : ''}">${text}</p>`;

/* ---------- Movement ---------- */
const go = (el, frames, options) => (still.matches || !el?.animate ? null : el.animate(frames, options));
export const shake = (el) => go(el, [0, -9, 8, -6, 4, 0].map((x) => ({ transform: `translateX(${x}px)` })), { duration: 360 });
export const hop = (el, high = 26) => go(el, [{ transform: 'translateY(0) scale(1, 1)' }, { transform: 'translateY(0) scale(1.08, .9)', offset: .18 }, { transform: `translateY(-${high}px) scale(.96, 1.06)`, offset: .5 }, { transform: 'translateY(0) scale(1.06, .94)', offset: .82 }, { transform: 'translateY(0) scale(1, 1)' }], { duration: 480, easing: 'ease-out' });
export const pop = (el) => go(el, [1, 1.28, .94, 1].map((s) => ({ transform: `scale(${s})` })), { duration: 340, easing: 'ease-out' });

const flying = (view, at) => {
  const el = document.createElement('i');
  el.className = 'flying';
  put(el, view);
  el.style.left = `${at.x}px`;
  el.style.top = `${at.y}px`;
  document.body.append(el);
  return el;
};
const middle = (el) => {
  const r = el.getBoundingClientRect();
  return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
};
// Feathers fly from an element to the purse, and its number counts up.
export function pay(from, count, total) {
  const purseEl = $('#purse');
  const show = () => { if (purseEl) $('b', purseEl).textContent = total; };
  if (!purseEl || !from || still.matches) return show();
  const [a, b] = [middle(from), middle(purseEl)];
  for (let i = 0; i < Math.min(count, 8); i++) {
    const el = flying(art('feather'), a);
    const side = (Math.random() - .5) * 120;
    const flight = el.animate([
      { transform: 'translate(-50%, -50%) scale(.3) rotate(0deg)', opacity: 0 },
      { transform: `translate(calc(-50% + ${side}px), calc(-50% - 60px)) scale(1) rotate(${side / 3}deg)`, opacity: 1, offset: .35 },
      { transform: `translate(calc(-50% + ${b.x - a.x}px), calc(-50% + ${b.y - a.y}px)) scale(.5) rotate(60deg)`, opacity: 1 },
    ], { duration: 720, delay: i * 70, easing: 'cubic-bezier(.4, 0, .3, 1)', fill: 'both' });
    flight.onfinish = () => {
      el.remove();
      show();
      pop(purseEl);
    };
  }
  return undefined;
}
// Ribbons in the colours of the logo rain down once.
export function ribbons(from) {
  if (still.matches || !from) return;
  const a = middle(from);
  for (let i = 0; i < 34; i++) {
    const el = flying('', a);
    el.classList.add('strip', `s${i % 4}`);
    const angle = -Math.PI / 2 + (Math.random() - .5) * 2.4;
    const far = 140 + Math.random() * 240;
    const x = Math.cos(angle) * far;
    const y = Math.sin(angle) * far;
    el.animate([
      { transform: 'translate(-50%, -50%) rotate(0deg)', opacity: 1 },
      { transform: `translate(${x}px, ${y}px) rotate(${Math.random() * 360}deg)`, opacity: 1, offset: .35, easing: 'ease-in' },
      { transform: `translate(${x * 1.25}px, ${y + 460}px) rotate(${Math.random() * 900}deg)`, opacity: 0 },
    ], { duration: 1500 + Math.random() * 900, easing: 'cubic-bezier(.1, .8, .3, 1)', fill: 'both' }).onfinish = () => el.remove();
  }
}
