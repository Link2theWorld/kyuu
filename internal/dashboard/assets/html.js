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
