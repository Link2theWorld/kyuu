// The pages about protection: the score with its six areas, one area, the blocks and the reports.
import { reports, reportsName, waitingReports } from './abuse.js';
import { allowed, attack, automatic, comparison, firewall, hold, owners, ownersName, requests } from './blocking.js';
import { badge, dial, fact, wheel } from './charts.js';
import { stopped } from './cloudflare.js';
import { canBlock, guardButton, guardHint, reach, reachText, unable, unableName } from './guard.js';
import { html } from './html.js';
import { icon } from './icons.js';
import { bans } from './move.js';
import { auditButton, command, undo, unsure } from './page.js';
import { SITES } from './sites.js';

// What each area asks. Each entry is [zh, en, ko, ja].
const ASKS = {
  a1: ['密码和密钥有没有漏出去', 'Have passwords or keys leaked', '비밀번호나 키가 새어 나갔는지', 'パスワードや鍵が漏れていないか'],
  a2: ['哪些门对全网开着', 'What is open to the whole internet', '인터넷 전체에 열려 있는 것', 'インターネット全体に開いているもの'],
  a3: ['管理员账号够不够牢', 'How well admin accounts are guarded', '관리자 계정이 얼마나 안전한지', '管理者アカウントの守りは十分か'],
  a4: ['一台失守会不会连累别的', 'Whether one break-in spreads to other machines', '한 대가 뚫리면 다른 서버까지 번지는지', '1 台の侵害が他へ広がらないか'],
  a5: ['登录和接口有没有把好关', 'Whether sign-ins and APIs are guarded', '로그인과 API가 잘 지켜지는지', 'ログインと API が守られているか'],
  a6: ['容器和程序的权限大不大', 'Whether containers and programs have too much power', '컨테이너와 프로그램의 권한이 과한지', 'コンテナやプログラムの権限が強すぎないか'],
};
// What KYUU needs for the areas that an audit of servers says nothing about, and how to give it that.
const NEEDS = {
  a3: [['还需要：代码托管组织、云账号或统一登录的成员名单。', 'Still needed: the members of a code hosting organization, a cloud account or a single sign-on service.', '필요한 것: 코드 저장소 조직, 클라우드 계정 또는 통합 로그인의 구성원 목록.', '必要なもの：コードホスティングの組織、クラウドアカウント、またはシングルサインオンのメンバー一覧。'],
    'cloud:\n  orgs:\n    - provider: github\n      name: example\n      token_vault_ref: github_token'],
  a4: [['还需要：内网里要试连的端口，比如数据库。', 'Still needed: the internal ports to try, such as that of a database.', '필요한 것: 연결해 볼 내부 포트 (예: 데이터베이스).', '必要なもの：接続を試す内部のポート（データベースなど）。'],
    'zero_trust:\n  east_west:\n    enabled: true\n    targets:\n      - host: 10.0.0.5\n        port: 5432'],
  a5: [['还需要：网站配置文件的位置。', 'Still needed: where the configuration files of the websites are.', '필요한 것: 웹사이트 설정 파일의 위치.', '必要なもの：ウェブサイトの設定ファイルの場所。'],
    'zero_trust:\n  static_auth:\n    enabled: true\n    paths:\n      - /etc/nginx/nginx.conf'],
};
const T = {
  unused: ['你的环境用不上', 'Does not apply to your setup', '내 환경에는 해당 없음', 'この環境には当てはまりません'],
  without: ['没有这些，你的环境就用不上这一项。', 'Without these, it does not apply to your setup.', '이런 것이 없다면 내 환경에는 해당하지 않습니다.', 'これらがなければ、この環境には当てはまりません。'],
  oneServer: ['只有 1 台服务器', 'There is only one server', '서버가 1대뿐입니다', 'サーバーは 1 台だけです'],
  idle: ['能拦，现在没有拦着的', 'Ready. Nothing is blocked now', '차단 준비됨. 지금 차단한 것 없음', 'ブロックできます。今ブロック中のものはありません'],
  readOnly: ['工作模式是“只读”，不会拦截', 'The working mode is Read only. Nothing is blocked', '작업 모드가 ‘읽기 전용’이라 차단하지 않습니다', '動作モードが「読み取りのみ」のため、ブロックしません'],
};
const say = (t, key) => T[key][t.at];
const SIGNS = ['key', 'open', 'person', 'wall', 'lock', 'box'];
const MODE_SIGN = { observe: 'eye', approve_only: 'chat', auto: 'bolt' };
const FIRST = 2; // requests on the first page
const FEW = 3; // attackers there that KYUU could not block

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

// The six areas in a ring. An area that was not checked leaves its place empty.
export const ring = ({ t, d }, middle, leads = true) => wheel(d.laws.map((value, i) => ({ value, tone: tone(d, i), href: leads && `#protection/${i + 1}`, name: `${t(`law${i + 1}`)} ${value ?? t('notChecked')}` })), middle);

function first(k) {
  const { t, d } = k;
  const [scoreTone, scoreText] = d.score === null ? ['', 'notChecked'] : k.verdict();
  const middle = html`${d.score === null ? icon('protection', 44, 1.6) : html`<b>${k.num(d.score)}</b>`}${scoreText ? html`<span class="tone ${scoreTone}">${t(scoreText)}</span>` : ''}${k.areasRead()}`;
  const asks = waitingCards(k, true);
  const mode = ({ mode: m, key, off }) => html`<button class="seg" data-mode="${m}" aria-pressed="${d.blocking.mode === m}"${off ? ' disabled' : ''}>${icon(MODE_SIGN[m], 24)}${t(key)}</button>`;
  const away = stopped(t, d);
  const others = [
    { ic: 'list', n: asks.count, name: t('waiting'), href: '#protection/waiting', tone: asks.count ? 'soon' : '' },
    { ic: 'block', n: d.blocking.active, name: t('blocked'), href: '#protection/blocked', tone: firewall(t, d, command, undo) ? 'soon' : '' },
    away && { ic: 'web', n: k.many(away), name: `${away.name} · ${t('hours24')}`, href: `#assets/${SITES}` },
    owners(t, d, k.head, k.when) && { ic: 'person', n: d.blocking.owners.filter((o) => o.how !== 'visitors').length, name: ownersName(t), href: '#protection/owners' },
    reports(t, d, k.head, k.when) && { ic: 'mail', n: waitingReports(d), name: reportsName(t), href: '#protection/reports' },
  ].filter(Boolean);
  return html`<div class="grid">${asks.count ? html`<section class="card c12">${k.head('list', t('waiting'), 'protection/waiting', html`<b class="go-end num">${asks.count}</b>`)}<div class="acts">${asks.shown}</div>${k.more(asks.rest, 'protection/waiting')}</section>` : ''}${unable(k, FEW)}
    <section class="card c12 shield"><div class="laws">${[0, 1, 2].map((i) => area(k, i))}</div>${ring(k, middle)}<div class="laws">${[3, 4, 5].map((i) => area(k, i))}</div></section>
    ${k.gapLine(true)}
    <section class="card c12">${k.head('protection', t('blocking'), '', d.interactive ? '' : html`<span class="pill go-end">${t('readOnly')}</span>`)}<div class="segs modes">${k.modes().map(mode)}</div>${d.blocking.mode === 'observe' || canBlock(d) || !d.servers.length ? html`<p class="muted hint">${t(k.modeSub())}</p>` : ''}${hold(t, d)}${k.modeHint()}${reach(t, d)}</section>${bans(t, d, k.head)}
    <div class="facts-grid c12">${others.map(fact)}</div></div>`;
}

// Another check does not help an area that nothing is connected for.
function needs({ t, d }, i) {
  if (i === 3 && d.servers.length === 1) return html`<div class="empty"><span>${say(t, 'unused')}</span><small class="muted">${say(t, 'oneServer')}</small></div>`;
  const [text, yaml] = NEEDS[`a${i + 1}`];
  return html`<div class="empty"><span>${t('notChecked')}</span></div><p>${text[t.at]}</p><p class="muted">${say(t, 'without')}</p><details data-fold="needs"><summary>${t('modeLimit')}</summary><pre class="mono">${yaml}</pre></details>`;
}
function law(k, i) {
  const { t, d } = k;
  const score = d.laws[i];
  const rows = k.rowsNow().filter((r) => r.alerts.some((a) => a.law === i + 1));
  const nothing = score === null && NEEDS[`a${i + 1}`] ? needs(k, i) : score === null || unsure(d) ? html`<div class="empty"><span>${t(score === null ? 'notChecked' : unsure(d))}</span>${score === null ? auditButton(t, d, 'btn small') : ''}</div>` : html`<div class="empty">${icon('okRing', 44, 1.6)}${t('noAlerts')}</div>`;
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
    const active = d.actions.filter((a) => (a.status === 'active' || a.status === 'applying') && !a.with);
    const cards = [...allowed(t, d, k.when), ...active.map(k.action)];
    const rest = d.blocking.active - active.length;
    const why = d.blocking.mode === 'observe' ? say(t, 'readOnly') : canBlock(d) ? say(t, 'idle') : reachText(t, d);
    return html`<section class="card c12">${cards.length ? html`<div class="acts">${cards}</div>` : html`<p class="muted">${why}</p>${d.blocking.mode === 'observe' || canBlock(d) ? '' : html`<div class="acts-line hint">${guardButton(t, d)}</div>${guardHint(t, d)}`}`}${rest > 0 ? html`<p class="muted hint">${t('more', { n: rest })}</p>` : ''}${automatic(t, d, k.action)}${comparison(t, d.blocking, k.when)}${firewall(t, d, command, undo)}</section>`;
  },
  unable: (k) => unable(k),
  owners: (k) => owners(k.t, k.d, k.head, k.when),
  reports: (k) => reports(k.t, k.d, k.head, k.when),
};

// A KYUU that blocks nothing has no addresses to spare, and one without the reports has none.
const drawn = (k, part) => PARTS[part]?.(k) || '';
export function protectionTrail(k, [part]) {
  const { t } = k;
  if (/^[1-6]$/.test(part)) return [t(`law${part}`)];
  if (!drawn(k, part)) return [];
  return [part === 'owners' ? ownersName(t) : part === 'reports' ? reportsName(t) : part === 'unable' ? unableName(t) : t(part)];
}
export function protectionPage(k, [part]) {
  if (/^[1-6]$/.test(part)) return law(k, part - 1);
  const body = drawn(k, part);
  return body ? html`<div class="grid">${body}</div>` : first(k);
}
