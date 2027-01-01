// Drawings of the console. Sizes go in data-* and are applied after render, so the page needs no inline styles.
import { html } from './html.js';
import { fill } from './i18n.js';
import { icon } from './icons.js';
import { hostName, logo } from './providers.js';

/* ---------- Rings ---------- */
// One value from 0 to 100 on an arc of 270 degrees, with pathLength 100.
const ARC = 'M42.300 157.700A81.500 81.500 0 1 1 157.700 157.700';
export const dial = (value, tone, inside) => html`<div class="gauge"><svg viewBox="0 0 200 178" fill="none" stroke-width="15" stroke-linecap="round" aria-hidden="true">
    <path d="${ARC}" stroke="var(--inset)"/>${value ? html`<path d="${ARC}" stroke="var(--${tone || 'later'})" pathLength="100" stroke-dasharray="${value} 200" data-arc="${value}"/>` : ''}</svg>
    <div class="gauge-in">${inside}</div></div>`;

const RADIUS = 84;
const HALF = 22; // degrees on both sides of the middle of a piece. The round ends take up most of the gap
const at = (deg) => {
  const a = (deg * Math.PI) / 180;
  return `${(100 + RADIUS * Math.sin(a)).toFixed(2)} ${(100 - RADIUS * Math.cos(a)).toFixed(2)}`;
};
// Six values around one middle. Each piece leads to its page if it has one, and stands next to its name: the first three run down the
// left side and the others down the right.
const MIDDLES = [330, 270, 210, 30, 90, 150];
export const wheel = (parts, inside) => html`<div class="wheel"><svg viewBox="0 0 200 200" fill="none" stroke-width="17" stroke-linecap="round" aria-hidden="true">${parts.map((p, i) => {
    const d = `M${at(MIDDLES[i] - HALF)}A${RADIUS} ${RADIUS} 0 0 1 ${at(MIDDLES[i] + HALF)}`;
    const piece = html`<path d="${d}" stroke="var(--inset)"/>${p.value ? html`<path d="${d}" stroke="var(--${p.tone})" pathLength="100" stroke-dasharray="${p.value} 200" data-arc="${p.value}"/>` : ''}`;
    return p.href ? html`<a href="${p.href}" tabindex="-1" data-tip="${p.name}">${piece}</a>` : piece;
  })}</svg><div class="gauge-in">${inside}</div></div>`;

/* ---------- Areas ---------- */
const sum = (list) => list.reduce((n, x) => n + x.size, 0);
// Lays items with a size, the largest first, into a box of w by h so that each is as square as it can be. A strip along
// the short side takes the first ones, and the others share what is left of the box in the same way.
function lay(items, w, h, draw) {
  const scale = (w * h) / sum(items);
  const side = Math.min(w, h);
  // The worst shape in a strip: 1 is a square.
  const worst = (n) => {
    const deep = (sum(items.slice(0, n)) * scale) / side;
    return Math.max(...items.slice(0, n).map((x) => Math.max((x.size * scale) / deep ** 2, deep ** 2 / (x.size * scale))));
  };
  let n = 1;
  while (n < items.length && worst(n + 1) <= worst(n)) n += 1;
  const strip = items.slice(0, n);
  const rest = items.slice(n);
  const deep = (sum(strip) * scale) / side;
  const down = w >= h;
  return html`<div class="lay${down ? '' : ' down'}"><div class="lay${down ? ' down' : ''}" data-grow="${sum(strip)}">${strip.map(draw)}</div>${rest.length ? html`<div class="lay" data-grow="${sum(rest)}">${down ? lay(rest, w - deep, h, draw) : lay(rest, w, h - deep, draw)}</div>` : ''}</div>`;
}
// A map of areas: the larger one is, the more it counts. Each leads to its page. wide is its width for a height of 1.
export function areas(items, wide) {
  const most = items[0].size;
  const tone = (n) => (n > most * 0.6 ? 1 : n > most * 0.25 ? 2 : 3);
  return html`<div class="areas">${lay(items, wide, 1, (x) => html`<a class="area t${tone(x.size)}" href="${x.href}" data-grow="${x.size}" data-tip="${`${x.name}\n${x.note}`}" aria-label="${`${x.name}, ${x.note}`}"><span>${icon(x.icon, 22)}<b>${x.name}</b><small class="num">${x.count}</small></span></a>`)}</div>`;
}

// The same as a list, for a screen on which the areas would have no room for their names.
export const ranked = (items) => html`<ul class="rank">${items.map((x) => html`<li><a href="${x.href}"><span>${icon(x.icon, 18)}${x.name}</span><b class="num">${x.count}</b><div class="track"><i data-w="${(x.size / items[0].size) * 100}"></i></div></a></li>`)}</ul>`;

/* ---------- Columns ---------- */
const SPOKEN = ['共 {n}，最多在{at}：{top}', '{n} in all, most at {at}: {top}', '모두 {n}, 가장 많은 때 {at}: {top}', '合計 {n}、最多は{at}：{top}'];
// What a screen reader says for columns. label names the time of one.
export function spoken(t, values, label) {
  const number = (n) => new Intl.NumberFormat(t.lang.tag).format(n);
  const n = values.reduce((sum, v) => sum + v, 0);
  const top = Math.max(...values);
  return n ? fill(SPOKEN[t.at], { n: number(n), top: number(top), at: label(values.indexOf(top)) }) : '0';
}
// Small columns without an axis, for a tile.
export const mini = (values, tip) => {
  const max = Math.max(...values, 1);
  return html`<span class="mini" role="img" aria-label="${tip}" data-tip="${tip}">${values.map((v) => html`<i data-h="${Math.max(v ? 6 : 2, (v / max) * 100)}"></i>`)}</span>`;
};

/* ---------- Signs ---------- */
// What stands for a thing, in the color of its state. The small sign at the corner says the same without the color.
const SIGN = { good: 'check', now: 'bang', soon: 'bang', intr: 'heart', miss: 'ask' };
const corner = (tone) => (SIGN[tone] ? html`<b>${icon(SIGN[tone], 12, 3)}</b>` : '');
export const badge = (ic, tone = '', size = 26) => html`<i class="badge ${tone}">${icon(ic, size)}${corner(tone)}</i>`;
// A server has the logo of the company where it is.
export const serverBadge = (t, s, tone, size) => (s.provider
  ? html`<i class="badge logo ${tone}"><img src="${logo(s.provider)}" alt="${hostName(t, s.provider)}">${corner(tone)}</i>` : badge('assets', tone, size));
// A number that leads to what it counts. Without an address it is only a number.
export const fact = ({ ic, n, name, href, tone = '', mark = '' }) => {
  const inside = html`<span class="fact-top">${icon(ic, 22)}${href ? icon('chev', 16, 2, 'chev') : ''}</span><b class="num">${n}</b><span>${name}</span>${mark}`;
  return href ? html`<a class="fact ${tone}" href="${href}">${inside}</a>` : html`<div class="fact ${tone}">${inside}</div>`;
};
// One sentence at the top of a page that says how things are.
export const lead = (ic, text, tone, extra = '') => html`<div class="lead c12 ${tone}">${icon(ic, 30, 2)}<h2>${text}</h2>${extra}</div>`;
