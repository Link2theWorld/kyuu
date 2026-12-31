// Motion of the console, with the curves and times of Myntra. A page is drawn anew for every change, so what changed
// starts from where the drawing before had it, and what did not change goes on moving. CSS holds how a page arrives.
export const still = matchMedia('(prefers-reduced-motion: reduce)');
const all = (sel, root = document) => [...root.querySelectorAll(sel)];
const now = () => document.timeline.currentTime ?? 0;
const curve = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const RISE = [{ opacity: 0, translate: '0 14px' }, { opacity: 1, translate: '0 0' }];
const DROP = [{ opacity: 0, translate: '0 -8px' }, { opacity: 1, translate: '0 0' }];
const COUNT = 900;
const SLIDE = 600;

let arrived = 0; // when the page on show began to arrive
const run = (el, frames, duration = 380, options = {}) => el.animate(frames, { duration, easing: curve('--out'), fill: 'backwards', ...options });

// What goes on and on rests while the person is in another window.
const endless = (a) => a instanceof CSSAnimation && a.effect.getTiming().iterations === Infinity;
const rest = () => {
  for (const a of document.getAnimations().filter(endless)) {
    if (document.hasFocus()) a.play();
    else a.pause();
  }
};

/* ---------- What moves ---------- */
// The mark of the chosen item slides over from the one chosen before.
const CHOSEN = { '.nav a[aria-current]': ['::before', '::after'], '.segs .seg[aria-pressed="true"]': ['::before'] };
const slides = new Map();
// Counted from the first item, so that it stays put when the whole row moves.
const place = (sel) => {
  const el = document.querySelector(sel);
  const first = el?.parentElement.firstElementChild;
  return el && { x: el.offsetLeft - first.offsetLeft, y: el.offsetTop - first.offsetTop, w: el.offsetWidth };
};
function slide(sel, from) {
  const to = place(sel);
  if (from && to && (from.x !== to.x || from.y !== to.y)) slides.set(sel, { from, start: now() });
  const s = slides.get(sel);
  if (!to || !s || now() - s.start > SLIDE) return;
  for (const pseudoElement of CHOSEN[sel]) {
    const wide = pseudoElement === '::before';
    const at = (p) => ({ translate: `${p.x - to.x}px ${p.y - to.y}px`, ...(wide && { width: `${p.w}px` }) });
    run(document.querySelector(sel), [at(s.from), at(to)], SLIDE, { easing: curve('--glide'), pseudoElement }).startTime = s.start;
  }
  run(document.querySelector(sel), [{ color: 'var(--ink)' }, {}], 240, { easing: 'ease-in' }).startTime = s.start;
}

const SIZE = { h: (v) => ({ height: `${v}%` }), w: (v) => ({ width: `${v}%` }), grow: (v) => ({ flexGrow: v }), arc: (v) => ({ strokeDasharray: `${v} 200` }) };
const sizes = (k) => all(`#page [data-${k}]`).map((el) => +el.dataset[k]);
function resize(k, from) {
  const items = all(`#page [data-${k}]`);
  if (items.length !== from.length) return;
  items.forEach((el, i) => { if (+el.dataset[k] !== from[i]) run(el, [SIZE[k](from[i]), SIZE[k](+el.dataset[k])], 700); });
}

// Numbers run up from zero on a new page, and from the old value after that.
let counting = 0;
function count(from, start) {
  cancelAnimationFrame(counting);
  const step = () => {
    const p = Math.min(1, Math.max(0, now() - start) / COUNT);
    all('#page [data-n]').forEach((el, i) => {
      const to = +el.dataset.n;
      const text = String(Math.round(to + ((from[i] ?? to) - to) * (1 - p) ** 4));
      if (el.textContent !== text) el.textContent = text;
    });
    if (p < 1) counting = requestAnimationFrame(step);
  };
  step();
}

// Rows that open and close, or that a filter takes away: a row takes its new height, and everything below follows.
const name = (row) => row.dataset.open || row.getAttribute('href');
const lines = () => new Map(all('#page li:has(> :is([data-open], a.row))').map((li) => [name(li.firstElementChild), { li, top: li.offsetTop, height: li.offsetHeight, open: !!li.querySelector(':scope > .more') }]));
function fold(before) {
  const after = lines();
  const turned = [...after].filter(([id, a]) => before.has(id) && before.get(id).open !== a.open);
  for (const [id, a] of turned) {
    a.li.style.overflow = 'clip';
    run(a.li, [{ height: `${before.get(id).height}px` }, { height: `${a.height}px` }]).finished.then(() => { a.li.style.overflow = ''; }, () => {});
    const turn = ['rotate(0)', 'rotate(90deg)'].map((transform) => ({ transform }));
    run(a.li.querySelector('.chev'), a.open ? turn : turn.reverse());
    if (a.open) run(a.li.querySelector('.more'), DROP);
  }
  if (turned.length) return;
  let fresh = 0;
  for (const [id, a] of after) {
    const b = before.get(id);
    if (!b || Math.abs(b.top - a.top) > 2 * a.height) run(a.li, RISE, 420, { delay: 30 * Math.min(fresh++, 8) });
    else if (b.top !== a.top) run(a.li, [{ translate: `0 ${b.top - a.top}px` }, { translate: '0 0' }], SLIDE, { easing: curve('--glide') });
  }
}

const talk = () => {
  const said = all('#log > :not(.start)');
  return { of: document.querySelector('[data-conv][aria-current]')?.dataset.conv, said };
};
const texts = (sel) => new Map(all(sel).map((el) => [el.parentElement.getAttribute('href'), el.textContent]));
const done = () => new Set(all('[data-step][aria-pressed="true"]').map((el) => `${el.dataset.of} ${el.dataset.step}`));

/* ---------- Draw ---------- */
// Runs work, which draws all or part of the page. arriving: it is not the page that was on show.
export function morph(work, arriving = false) {
  if (still.matches) return work();
  const chosen = Object.keys(CHOSEN).map((sel) => [sel, place(sel)]);
  const old = {
    sizes: Object.keys(SIZE).map((k) => [k, sizes(k)]),
    numbers: all('#page [data-n]').map((el) => +el.textContent),
    lines: lines(), counts: texts('.nav .count'), menu: !!document.querySelector('.menu'), done: done(), talk: talk(),
  };
  work();
  if (arriving) arrived = now();
  // The same motion as before, at the same point.
  for (const a of document.getAnimations()) {
    if (a instanceof CSSAnimation && a.effect.target.closest('.shell')) a.startTime = endless(a) ? 0 : arrived;
  }
  if (!document.hasFocus()) rest();
  for (const [sel, from] of chosen) if (!arriving || sel.startsWith('.nav')) slide(sel, from);
  for (const [href, text] of texts('.nav .count')) {
    if (old.counts.size && old.counts.get(href) !== text) run(document.querySelector(`.nav a[href="${href}"] .count`), DROP, SLIDE, { easing: curve('--spring') });
  }
  const menu = document.querySelector('.menu');
  if (menu && !old.menu) run(menu, DROP, 240);
  const numbers = all('#page [data-n]');
  if (arriving) count(numbers.map(() => 0), arrived);
  else if (old.numbers.length === numbers.length && numbers.some((el, i) => +el.dataset.n !== old.numbers[i])) count(old.numbers, now());
  if (arriving) return undefined;
  for (const [k, from] of old.sizes) resize(k, from);
  fold(old.lines);
  for (const el of all('[data-step][aria-pressed="true"]')) {
    if (!old.done.has(`${el.dataset.of} ${el.dataset.step}`)) run(el.querySelector('path'), [{ strokeDasharray: '0 40' }, { strokeDasharray: '40 40' }], 420);
  }
  const { of, said } = talk();
  if (said.length > old.talk.said.length && (of === old.talk.of || !old.talk.of)) {
    said.slice(old.talk.said.length).forEach((el, i) => run(el, RISE, 420, { delay: 60 * Math.min(i, 6) }));
  }
  return undefined;
}

export function watchFocus() {
  addEventListener('focus', rest);
  addEventListener('blur', rest);
}

// Going into a thing enlarges it to its page, and going back shrinks the page to where the thing is. work draws the page
// at the address to.
export function zoom(from, to, work) {
  const into = to.startsWith(`${from}/`);
  if (still.matches || !document.startViewTransition || !(into || from.startsWith(`${to}/`))) return work();
  const thing = (address) => document.querySelector(`#page a[href="#${CSS.escape(address)}"]`);
  const page = () => document.querySelector('#page > .grid > *');
  if (thing(into ? to : from)?.closest('.tabs')) return work(); // the two lists stand side by side
  const mark = (el) => { if (el) el.style.viewTransitionName = 'thing'; };
  const root = document.documentElement;
  mark(into ? thing(to) : page());
  root.dataset.zoom = '';
  const done = () => {
    delete root.dataset.zoom;
    for (const el of all('#page [style*="view-transition-name"]')) el.style.viewTransitionName = '';
  };
  return document.startViewTransition(() => {
    work();
    mark(into ? page() : thing(from));
  }).finished.then(done, done);
}

// The colors of the page run into those of the other theme.
let turning;
export function turnTheme() {
  const root = document.documentElement;
  root.dataset.turning = '';
  clearTimeout(turning);
  turning = setTimeout(() => { delete root.dataset.turning; }, 500);
}
