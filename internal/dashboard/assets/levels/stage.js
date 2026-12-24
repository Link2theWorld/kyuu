// What the screens of /levels share: language, progress, houses, people, day and night.
import { LEVELS, PROBLEMS, HOSTS } from './levels.js';
import { TEXT } from './copy.js';
import { makeT } from '../i18n.js';
import { html, put } from '../html.js';
import { icon, mark } from '../icons.js';
import { firstLang, firstTheme, saved } from '../page.js';

export const $ = (s, el = document) => el.querySelector(s);
export const $$ = (s, el = document) => [...el.querySelectorAll(s)];
export const still = matchMedia('(prefers-reduced-motion: reduce)');
export const wait = (ms) => new Promise((r) => { setTimeout(r, still.matches ? Math.min(ms, 200) : ms); });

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
  return lines.length > 1 ? lines.map((line) => html`<span class="line">${line}</span>`) : lines[0];
};

/* ---------- Progress, kept in the browser ---------- */
// best: hearts left per level, and for the own server how it ended: done or clean. own: the problem chosen there.
export const save = { best: {} };
try {
  const { best, own } = JSON.parse(saved('kyuuLevels'));
  Object.assign(save, { best: { ...best }, own });
} catch {
  // Nothing is kept yet.
}
export const keep = () => saved('kyuuLevels', JSON.stringify(save));

// Changes with every screen, so an animation of the screen before stops.
export let run = 0;
export const newRun = () => { run += 1; };

// The KYUU bird: colour rises in it, one part per level and one for the own server.
export const OWN = LEVELS.length + 1;
export const cleared = () => LEVELS.filter((l) => save.best[l.n]).length;
export const parts = () => cleared() + (save.best[OWN] ? 1 : 0);
export const bird = () => html`<span class="bird" role="img" aria-label="${tx(TEXT.progress, { n: parts(), m: OWN })}">${mark(116)}${mark(116)}</span>`;
export const fill = (el, n) => el.style.setProperty('--fill', n ? 8.6 + (82.8 * n) / OWN : 0);

export const hearts = (n, size = 22) =>
  html`<span class="hearts" role="img" aria-label="${tx(TEXT.hearts, { n })}">${[1, 2, 3].map((i) => html`<i class="${i <= n ? 'on' : ''}">${icon('heart', size, 2)}</i>`)}</span>`;

/* ---------- Scene ---------- */
export const roof = (h) => html`<svg class="roof" viewBox="0 0 100 ${h}" preserveAspectRatio="none" aria-hidden="true"><path d="M5 ${h - 3}L50 4L95 ${h - 3}Z"/></svg>`;
// The windows of a house are its problems. lit: all of them shine and none can be picked.
const house = (id, lit, fixed) => {
  const list = PROBLEMS.filter((p) => p.host === id);
  const wins = Array.from({ length: Math.max(6, list.length + (list.length % 2)) }, (_, i) => {
    const p = list[i];
    if (!p || fixed.includes(p.id)) return html`<span class="win"></span>`;
    return lit ? html`<span class="win lit">${icon(p.icon, 22)}</span>` : html`<button class="win" data-p="${p.id}" disabled aria-label="${tx(p.t)}">${icon(p.icon, 22)}</button>`;
  });
  return html`<div class="home" data-host="${id}">${roof(30)}<div class="walls"><div class="wins">${wins}</div><b class="mono">${id}</b><div class="tiny" aria-hidden="true">${Array.from({ length: HOSTS[id] }, () => html`<i></i>`)}</div></div></div>`;
};
export const town = (lit, fixed = []) => html`<div class="town">${Object.keys(HOSTS).map((h) => house(h, lit, fixed))}</div>`;
export const frame = (l, scene) => {
  put($('#page'), html`<div class="lv-head"><h1>${tx(TEXT.level, { n: l.n })}<span>${tx(l.name)}</span></h1><p>${tx(l.goal)}</p><div id="hearts">${hearts(3)}</div></div>
    <div class="play"><div class="scene">${scene}<div class="ground road" id="road"></div></div><div class="panel" id="panel" tabindex="-1" aria-live="polite"></div></div>`);
};
// Writes the panel. The focus stays in it, on the same button when there is one.
export const say = (view) => {
  const panel = $('#panel');
  const at = document.activeElement;
  const act = panel.contains(at) && (at.dataset.act || ' ');
  put(panel, view);
  if (act) ($(`[data-act="${act}"]:enabled`, panel) || $('button:enabled', panel) || panel).focus({ preventScroll: true });
  panel.scrollIntoView({ block: 'nearest', behavior: still.matches ? 'auto' : 'smooth' }); // On a phone the panel can start below the fold.
  if (!still.matches) panel.animate([{ opacity: .3 }, { opacity: 1 }], { duration: 160 });
};
export const note = (text, calm) => html`<p class="reply${calm ? ' calm' : ''}">${text}</p>`;
// Out of hearts. The button begins the level again.
export const fail = (title, why) => say(html`<h2>${title}</h2><p>${why}</p><button class="btn" data-again>${tx(TEXT.again)}</button>`);
export const setHearts = (n) => put($('#hearts'), hearts(n));
export const shake = (el) => {
  if (!still.matches) el.animate([0, -7, 6, -4, 3, 0].map((x) => ({ transform: `translateX(${x}px)` })), { duration: 340 });
};

/* ---------- People on the road ---------- */
export const FACE = { bad: 'thief', good: 'guest', staff: 'person', who: 'person' };
const NAME = { bad: () => t('attacker'), good: () => tx(TEXT.guest), staff: () => tx(TEXT.colleague), who: () => '', kyuu: () => 'KYUU' };
export const become = (el, kind, name = NAME[kind]()) => {
  el.className = `walker ${kind}`;
  put(el, html`<i>${FACE[kind] ? icon(FACE[kind], 28) : mark(34)}</i><small>${name}</small>`);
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
const move = async (el, to, ms = 380) => {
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
export const sky = (night) => {
  document.body.toggleAttribute('data-night', night);
  const theme = night ? 'dark' : ui.theme;
  const root = document.documentElement;
  if (root.dataset.theme === theme) return;
  const set = () => { root.dataset.theme = theme; };
  if (document.startViewTransition && !still.matches) document.startViewTransition(set);
  else set();
};
