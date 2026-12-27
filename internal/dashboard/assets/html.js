// HTML templates that escape by default. html`<b>${value}</b>` escapes value unless it is itself
// an html`` result. This is the only file that writes markup into the page.
class Markup {
  constructor(text) { this.text = text; }
}
const MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
function part(v) {
  if (v instanceof Markup) return v.text;
  if (Array.isArray(v)) return v.map(part).join('');
  return v === null || v === undefined || v === false ? '' : String(v).replace(/[&<>"']/g, (c) => MAP[c]);
}
// An attribute keeps false, as in aria-pressed="false": without a value it tells a screen reader nothing.
const attribute = (before, v) => (v === false && before.endsWith('="') ? 'false' : part(v));
export const html = (strings, ...values) => new Markup(strings.reduce((out, s, i) => out + attribute(strings[i - 1], values[i - 1]) + s));
// Constant markup from this codebase, such as icon paths. Never pass data here.
export const constant = (text) => new Markup(text);
export const put = (el, view) => { el.innerHTML = part(view); };

const drawn = new WeakMap(); // what renew and putEach left in an element
// Like put, but nothing happens when the same is there already. A click under way still finds its button.
export function renew(el, view) {
  const text = part(view);
  if (drawn.get(el) === text) return;
  drawn.set(el, text);
  el.innerHTML = text;
}
// Puts one element for each view into a box, and leaves alone those that are there already. A screen reader then reads
// only what is new.
export function putEach(box, views) {
  const texts = views.map(part).filter(Boolean);
  const old = drawn.get(box) || [];
  const gone = Math.max(0, old.indexOf(texts[0])); // a long conversation loses its first messages
  drawn.set(box, texts);
  for (const el of [...box.children].slice(0, gone)) el.remove();
  texts.forEach((text, i) => {
    if (text === old[gone + i]) return;
    const made = document.createElement('template');
    made.innerHTML = text;
    if (box.children[i]) box.children[i].replaceWith(made.content);
    else box.append(made.content);
  });
  for (const el of [...box.children].slice(texts.length)) el.remove();
}
