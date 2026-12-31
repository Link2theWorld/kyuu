// The pages about protection: the score with its six areas, one area, the blocks and the reports.
import { reports, reportsName, waitingReports } from './abuse.js';
import { allowed, attack, automatic, comparison, firewall, hold, owners, ownersName, requests } from './blocking.js';
import { badge, dial, fact, wheel } from './charts.js';
import { html } from './html.js';
import { icon } from './icons.js';
import { auditButton, command, undo, unsure } from './page.js';

// What each area asks. Each entry is [zh, en, ko, ja].
const ASKS = {
  a1: ['密码和密钥有没有漏出去', 'Have passwords or keys leaked', '비밀번호나 키가 새어 나갔는지', 'パスワードや鍵が漏れていないか'],
  a2: ['哪些门对全网开着', 'What is open to the whole internet', '인터넷 전체에 열려 있는 것', 'インターネット全体に開いているもの'],
  a3: ['管理员账号够不够牢', 'How well admin accounts are guarded', '관리자 계정이 얼마나 안전한지', '管理者アカウントの守りは十分か'],
  a4: ['一台失守会不会连累别的', 'Whether one break-in spreads to other machines', '한 대가 뚫리면 다른 서버까지 번지는지', '1 台の侵害が他へ広がらないか'],
  a5: ['登录和接口有没有把好关', 'Whether sign-ins and APIs are guarded', '로그인과 API가 잘 지켜지는지', 'ログインと API が守られているか'],
  a6: ['容器和程序的权限大不大', 'Whether containers and programs have too much power', '컨테이너와 프로그램의 권한이 과한지', 'コンテナやプログラムの権限が強すぎないか'],
};
const SIGNS = ['key', 'open', 'person', 'wall', 'lock', 'box'];
const MODE_SIGN = { observe: 'eye', approve_only: 'chat', auto: 'bolt' };
const FIRST = 2; // requests on the first page

// The color of an area: that of its worst alert, or of its score.
function tone(d, i) {
  if (d.laws[i] === null) return '';
  const mine = d.alerts.filter((a) => a.law === i + 1);
  return ['now', 'soon'].find((u) => mine.some((a) => a.u === u)) || (d.laws[i] >= 80 ? 'good' : 'soon');
}
const area = ({ t, d }, i) => html`<a class="law" href="#protection/${i + 1}">${badge(SIGNS[i], d.laws[i] === null ? 'miss' : tone(d, i), 22)}<span><b>${t(`law${i + 1}`)}</b><small class="num">${d.laws[i] ?? t('notChecked')}</small></span></a>`;

const waitingCards = (k, few) => {
  const { t, d, ui } = k;
  const asked = requests(d);
  const cards = [...asked.attacks.map((x) => attack(t, d, x, { open: ui.open === x.id, card: k.action, reason: k.reason })), ...asked.alone.map(k.action)];
  const shown = few ? cards.slice(0, FIRST) : cards;
  return { count: asked.count, shown, rest: asked.count - shown.length };
};

function first(k) {
  const { t, d } = k;
  const [scoreTone, scoreText] = d.score === null ? ['', 'notChecked'] : k.verdict();
  const read = d.laws.filter((x) => x !== null).length;
  const parts = d.laws.map((value, i) => ({ value, tone: tone(d, i), href: `#protection/${i + 1}`, name: `${t(`law${i + 1}`)} ${value ?? t('notChecked')}` }));
  const middle = html`${d.score === null ? icon('protection', 44, 1.6) : html`<b>${k.num(d.score)}</b>`}<span class="tone ${scoreTone}">${t(scoreText)}</span>${read && read < 6 ? html`<small class="muted">${t('checked', { n: read })}</small>` : ''}`;
  const asks = waitingCards(k, true);
  const mode = ({ mode: m, key, off }) => html`<button class="seg" data-mode="${m}" aria-pressed="${d.blocking.mode === m}"${off ? ' disabled' : ''}>${icon(MODE_SIGN[m], 24)}${t(key)}</button>`;
  const others = [
    { ic: 'list', n: asks.count, name: t('waiting'), href: '#protection/waiting', tone: asks.count ? 'soon' : '' },
    { ic: 'block', n: d.blocking.active, name: t('blocked'), href: '#protection/blocked', tone: firewall(t, d, command, undo) ? 'soon' : '' },
    owners(t, d, k.head, k.when) && { ic: 'person', n: d.blocking.owners.filter((o) => o.how !== 'visitors').length, name: ownersName(t), href: '#protection/owners' },
    reports(t, d, k.head, k.when) && { ic: 'mail', n: waitingReports(d), name: reportsName(t), href: '#protection/reports' },
  ].filter(Boolean);
  return html`<div class="grid">${asks.count ? html`<section class="card c12">${k.head('list', t('waiting'), 'protection/waiting', html`<b class="go-end num">${asks.count}</b>`)}<div class="acts">${asks.shown}</div>${k.more(asks.rest, 'protection/waiting')}</section>` : ''}
    <section class="card c12 shield"><div class="laws">${[0, 1, 2].map((i) => area(k, i))}</div>${wheel(parts, middle)}<div class="laws">${[3, 4, 5].map((i) => area(k, i))}</div></section>
    ${k.gapLine(true)}
    <section class="card c12">${k.head('protection', t('blocking'), '', d.interactive ? '' : html`<span class="pill go-end">${t('readOnly')}</span>`)}<div class="segs modes">${k.modes().map(mode)}</div><p class="muted hint">${t(k.modeSub())}</p>${hold(t, d)}${k.modeHint()}</section>
    <div class="facts-grid c12">${others.map(fact)}</div></div>`;
}

function law(k, i) {
  const { t, d } = k;
  const score = d.laws[i];
  const rows = k.rowsNow().filter((r) => r.alerts.some((a) => a.law === i + 1));
  const nothing = score === null || unsure(d) ? html`<div class="empty">${t(score === null ? 'notChecked' : unsure(d))}${score === null ? auditButton(t, d, 'btn small') : ''}</div>` : html`<div class="empty">${icon('okRing', 44, 1.6)}${t('noAlerts')}</div>`;
  return html`<div class="grid"><section class="card c4"><div class="score">${dial(score, tone(d, i), score === null ? icon(SIGNS[i], 56, 1.6) : html`<b>${k.num(score)}</b><span class="muted">/ 100</span>`)}<p class="asks">${ASKS[`a${i + 1}`][t.at]}</p></div></section>
    <section class="card c8">${rows.length ? html`<ul class="rows">${rows.map(k.alertRow)}</ul>` : nothing}</section></div>`;
}

const none = (t) => html`<p class="muted">${t('none')}</p>`;
const PARTS = {
  waiting(k) {
    const { shown, rest } = waitingCards(k);
    return html`<section class="card c12">${shown.length ? html`<div class="acts">${shown}</div>` : none(k.t)}${rest > 0 ? html`<p class="muted hint">${k.t('more', { n: rest })}</p>` : ''}</section>`;
  },
  blocked(k) {
    const { t, d } = k;
    const active = d.actions.filter((a) => a.status === 'active' || a.status === 'applying');
    const cards = [...allowed(t, d, k.when), ...active.map(k.action)];
    const rest = d.blocking.active - active.length;
    return html`<section class="card c12">${cards.length ? html`<div class="acts">${cards}</div>` : none(t)}${rest > 0 ? html`<p class="muted hint">${t('more', { n: rest })}</p>` : ''}${automatic(t, d, k.action)}${comparison(t, d.blocking, k.when)}${firewall(t, d, command, undo)}</section>`;
  },
  owners: (k) => owners(k.t, k.d, k.head, k.when),
  reports: (k) => reports(k.t, k.d, k.head, k.when),
};

// A KYUU that blocks nothing has no addresses to spare, and one without the reports has none.
const drawn = (k, part) => PARTS[part]?.(k) || '';
export function protectionTrail(k, [part]) {
  const { t } = k;
  if (/^[1-6]$/.test(part)) return [t(`law${part}`)];
  if (!drawn(k, part)) return [];
  return [part === 'owners' ? ownersName(t) : part === 'reports' ? reportsName(t) : t(part)];
}
export function protectionPage(k, [part]) {
  if (/^[1-6]$/.test(part)) return law(k, part - 1);
  const body = drawn(k, part);
  return body ? html`<div class="grid">${body}</div>` : first(k);
}
