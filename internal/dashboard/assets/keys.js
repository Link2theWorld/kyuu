// Whose login keys these are. KYUU asks it once for all servers, and the answer is kept in kyuu.yaml.
import { html } from './html.js';
import { nameOf } from './i18n.js';
import { icon } from './icons.js';
import { command, plan, undo } from './page.js';

export const QUESTION = 'identity.no_trust_baseline';
export const asksWhose = (a) => a.rule === QUESTION && a.keys?.length > 0;

// ssh-keygen prints the whole fingerprint. Its beginning is enough to find it there.
const short = (fp) => (fp.length > 20 ? `${fp.slice(0, 19)}…` : fp);
const mine = (fp, label, cls = '') => html`<button class="btn small${cls}" data-mine="${fp}">${label}</button>`;

// Each key once, with every account that it opens on any of the servers.
const merged = (alerts) => {
  const keys = new Map();
  for (const a of alerts) {
    for (const k of a.keys) {
      const key = keys.get(k.fp) || { fp: k.fp, comment: '', on: [] };
      key.comment ||= k.comment || '';
      key.on.push(...k.accounts.map((x) => ({ ...x, id: `${a.id} ${k.fp} ${x.u}`, at: `${nameOf(a.host)} · ${x.u}` })));
      keys.set(k.fp, key);
    }
  }
  return [...keys.values()];
};

// foreign holds the keys that the person does not know. Their steps are for the person: KYUU deletes no key.
export function whose(t, alerts, foreign) {
  const own = alerts[0].before?.find((n) => n.code === 'own_keys')?.args?.command;
  const rows = merged(alerts).map((k) => {
    const not = foreign.has(k.fp);
    return html`<section class="part"><h3>${icon('key', 18)}${k.comment || t('noComment')}</h3>
      <p class="mono" data-tip="${k.fp}">${short(k.fp)}</p><div class="chips">${k.on.map((x) => html`<span class="chip">${icon('assets', 14)}${x.at}</span>`)}</div>
      <div class="acts-line">${mine(k.fp, t('keyMine'))}<button class="btn small quiet" data-foreign="${k.fp}" aria-expanded="${not}">${t('keyForeign')}</button></div>
      ${not ? k.on.map((x) => html`<h4>${x.at}</h4>${plan(t, x)}${undo(t, x)}`) : ''}</section>`;
  });
  return html`${rows}${own ? command(t, 'own_keys', own, t('ownKeys')) : ''}`;
}

// The way out of an alert about unknown keys that turn out to be known.
export const claims = (t, a) => (a.keys || []).map((k) => mine(k.fp, a.keys.length > 1 ? `${t('keyMine')} · ${k.comment || short(k.fp)}` : t('keyMine'), ' quiet'));
