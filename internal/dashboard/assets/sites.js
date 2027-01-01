// The sites of the person: a card and a page for each main domain, with the names below it.
import { zoneFacts, zonePart, zoneState } from './cloudflare.js';
import { fill } from './i18n.js';
import { html } from './html.js';
import { icon } from './icons.js';
import { searchLine, searchPart } from './search.js';
import { toShell } from './servers.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  below: ['子域名', 'Subdomains', '하위 도메인', 'サブドメイン'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const FEW = 12;
const DAY = 864e5;

export const SITES = '.sites'; // no server has this name
export const siteLink = (id) => `#assets/${SITES}/${encodeURIComponent(id)}`;
export const siteName = (x) => x.name || x.id;
export const siteAt = (d, id) => d.sites.find((x) => x.id === id);
const zoneOf = (d, x) => (d.cloudflare || []).find((z) => z.name === x.id);

const shot = (x) => html`<span class="shot">${x.picture ? html`<img src="/api/v1/pictures/${x.id}?at=${x.picture}" alt="" decoding="sync">` : icon('web', 44, 1.4)}</span>`;
const cloud = (z) => (z ? html`<span class="pill ${zoneState(z)}">Cloudflare</span>` : '');
const title = (x) => html`<b>${siteName(x)}</b>${x.name ? html`<span class="muted">${x.id}</span>` : ''}`;

export function siteTile({ t, d }, x) {
  const z = zoneOf(d, x);
  return html`<a class="spot site" href="${siteLink(x.id)}">${shot(x)}<span class="site-name"><span class="grow">${title(x)}</span>${cloud(z)}</span>
    ${z ? zoneFacts(t, z) : ''}${x.below.length ? html`<span class="pips">${icon('globe', 15)}${say(t, 'below')} <b class="num">${x.below.length}</b></span>` : ''}${searchLine(t, x)}</a>`;
}
const chips = (list) => html`<div class="chips">${list.map((x) => html`<span class="chip">${icon('web', 15)}${x}</span>`)}</div>`;
export function sitePage(k, x) {
  const { t, d } = k;
  const z = zoneOf(d, x);
  const rest = x.below.length - FEW;
  const below = x.below.length ? html`<h3>${icon('globe', 18)}${say(t, 'below')} <b class="num">${x.below.length}</b></h3>${chips(x.below.slice(0, FEW))}${rest > 0 ? html`<details data-fold="below"><summary>${t('more', { n: rest })}</summary>${chips(x.below.slice(FEW))}</details>` : ''}` : '';
  const top = x.picture || z || below || x.name ? html`<section class="card c12 site-top">${shot(x)}<div>${x.name ? html`<b>${x.id}</b>` : ''}${cloud(z)}${below}</div></section>` : '';
  return html`<div class="grid">${top}${searchPart(k, x)}${z ? zonePart(t, d, z, k) : ''}</div>`;
}

// Has the Mac app take pictures of the home pages at Cloudflare, and of those that the person added. A name that only
// stands in a file on a server can belong to anybody.
export function askPictures(d) {
  if (d.sample || !d.interactive) return;
  const old = d.sites.filter((x) => (zoneOf(d, x) || x.added) && Date.now() - (x.picture || 0) * 1000 > DAY);
  if (old.length) toShell(`pictures ${old.map((x) => x.id).join(' ')}`);
}
