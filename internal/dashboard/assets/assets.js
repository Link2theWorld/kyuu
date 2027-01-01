// The pages about what the person has: all servers and sites, one of them, and one group of things on it.
import { badge, fact, lead, serverBadge } from './charts.js';
import { decoyButton, isLogin, loginsHere, loginsOn } from './decoys.js';
import { fill, nameOf } from './i18n.js';
import { bait, baitUse, baitsOn, honeypotFact, honeypotHours, honeypotPill } from './honeypots.js';
import { html } from './html.js';
import { icon } from './icons.js';
import { hostName } from './providers.js';
import { MANY, findBox, lookUp, matches, missed, missedTitle, named, unsure, whyMissed } from './page.js';
import { SETUP, againButton, howToReach, reachButtons } from './servers.js';
import { compareHere } from './settings.js';
import { SITES, siteAt, siteName, sitePage, siteTile } from './sites.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  fine: ['{n} 台服务器，一切正常', '{n} server{s}, all fine', '서버 {n}대, 모두 정상', 'サーバー {n} 台、すべて正常'],
  some: ['{n} 台正常', '{n} fine', '정상 {n}대', '正常 {n} 台'],
  partly: ['{n} 台没查全', '{n} not fully checked', '일부만 점검됨 {n}대', '一部のみ確認 {n} 台'],
  care: ['{n} 台服务器要处理', '{n} server{s} to look after', '살펴볼 서버 {n}대', '対応が必要なサーバー {n} 台'],
  shut: ['没有对外的门', 'No open doors', '열린 문 없음', '開いているドアはありません'],
  // The states that the list can be narrowed to
  'is:care': ['要处理', 'To look after', '처리 필요', '要対応'],
  'is:miss': ['没查到', 'Not checked', '점검하지 못함', '確認できず'],
  'is:pot': ['蜜罐', 'Honeypots', '허니팟', 'ハニーポット'],
  'is:good': ['正常', 'Fine', '정상', '正常'],
  // Why a part of a server was not read
  root: ['KYUU 的账号没有权限看', 'The account of KYUU may not read it', 'KYUU 계정에 읽을 권한이 없습니다', 'KYUU のアカウントに読む権限がありません'],
  older: ['服务器上的检查脚本是旧版', 'The check script on the server is an old version', '서버의 점검 스크립트가 이전 버전입니다', 'サーバーの点検スクリプトが古い版です'],
  pending: ['还没和漏洞资料比对过', 'Not compared with vulnerability data yet', '아직 취약점 데이터와 비교하지 않았습니다', 'まだ脆弱性データと照合していません'],
  no_data: ['{about} 没有可比对的漏洞资料', 'There is no vulnerability data for {about}', '{about}은(는) 비교할 취약점 데이터가 없습니다', '{about} には照合できる脆弱性データがありません'],
  no_system: ['认不出系统版本，没有可比对的漏洞资料', 'The system version is unknown, so there is no vulnerability data to compare', '시스템 버전을 알 수 없어 비교할 취약점 데이터가 없습니다', 'システムのバージョンが不明なため、照合できる脆弱性データがありません'],
  ended: ['{about} 的漏洞资料已经停止更新', 'The vulnerability data for {about} is no longer updated', '{about}의 취약점 데이터는 더 이상 갱신되지 않습니다', '{about} の脆弱性データは更新が終わっています'],
  apps: ['在运行的软件', 'Running software', '실행 중인 소프트웨어', '動作中のソフトウェア'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const enc = encodeURIComponent;
const DOORS = 8;
const DOORS_NARROW = 4;

/* ---------- Services ---------- */
const SIGNS = { 'p:ssh': 'key', 'p:web': 'web', 'p:mail': 'mail', 'p:dns': 'globe', 'p:rdp': 'assets', 'p:share': 'folder', 'p:winrm': 'wrench' };
const sign = (n) => SIGNS[n] || (/sql|postgres|mongo|redis|maria|elastic/i.test(n) ? 'db' : /python|node|java|php|ruby|perl/i.test(n) ? 'code' : 'box');
// Ports of the same service are one thing. Those with an alert come first, then the services that have a name.
function services(k, ports) {
  const all = new Map();
  for (const p of ports) {
    const a = k.alertById(p.a);
    const key = `${a ? a.id : ''} ${p.n}`;
    const s = all.get(key) || { n: p.n, name: k.service(p.n), a, ports: [] };
    if (!s.ports.includes(p.port)) s.ports.push(p.port);
    all.set(key, s);
  }
  const order = (s) => (s.a ? 0 : s.n.startsWith('p:') ? 1 : 2);
  return [...all.values()].sort((a, b) => order(a) - order(b));
}
const few = (ports) => (ports.length > 2 ? `×${ports.length}` : ports.join(' · '));
function door(k, s) {
  const inside = html`${icon(s.a ? 'open' : sign(s.n), 20)}<span>${s.name}</span><small class="num">${few(s.ports)}</small>`;
  const tip = s.a ? k.copy(s.a).title : `${s.name}\n${s.ports.join(', ')}`;
  return s.a ? html`<a class="door ${s.a.u}" href="#alerts/${s.a.id}" data-tip="${tip}">${inside}</a>` : html`<div class="door" data-tip="${tip}">${inside}</div>`;
}

/* ---------- All ---------- */
const PIPS = 16;
// Each open door of a server is one square.
const pips = (k, s) => (s.open.length ? html`<span class="pips" data-tip="${`${k.t('openDoors')} ${s.open.length}`}">${icon('globe', 15)}${s.open.slice(0, PIPS).map((o) => html`<i class="${k.alertById(o.a)?.u || ''}"></i>`)}${s.open.length > PIPS ? html`<small class="num">+${s.open.length - PIPS}</small>` : ''}</span>` : '');
// What stands under the name of a server: its ID below a name of the person, and its address.
const where = (s, more) => [s.name && s.id, s.address !== s.id && s.address, more].filter(Boolean).join(' · ');
function tile(k, [s, st]) {
  const { t, d } = k;
  const calm = st.cls === 'good' || st.cls === 'miss' && s.why;
  return html`<a class="spot ${st.cls}" href="#assets/${enc(s.id)}"><span class="spot-top">${serverBadge(t, s, st.cls)}<span class="pills">${honeypotPill(t, s)}${calm ? '' : html`<span class="pill ${st.cls}">${st.label}</span>`}</span></span>
    <b>${nameOf(s.id)}</b>${where(s) ? html`<span class="muted">${where(s)}</span>` : ''}${s.why ? html`<span class="muted">${[...new Set([k.missName(s), whyMissed(t, d, s)])].join(' · ')}</span>` : ''}${pips(k, s)}${s.unread.length ? html`<span class="pips">${icon('ask', 15)}${t('unread')} ${s.unread.length}</span>` : ''}${baitUse(t, d, s)}${honeypotHours(t, d, s)}</a>`;
}
const gaps = (k) => (k.d.missed.length
  ? html`<section class="card c12">${k.head('warn', k.t('missed'))}<ul class="rows">${k.d.missed.map((m) => html`<li class="row"><i class="dot miss"></i><span class="grow"><b>${nameOf(m.id)}</b><span class="sub">${whyMissed(k.t, k.d, m)}</span></span></li>`)}</ul></section>` : '');
const empty = (text) => html`<section class="card c12"><div class="empty">${text}</div></section>`;
const STATES = {
  care: (s, st) => ['intr', 'now', 'soon'].includes(st.cls), miss: (s) => !!s.why, pot: (s) => s.honeypot, good: (s, st) => ['good', 'later'].includes(st.cls),
};
// One server as a line, where there are too many for tiles.
const line = (k, [s, st]) => html`<li><a class="row" href="#assets/${enc(s.id)}">${serverBadge(k.t, s, st.cls, 22)}<span class="grow"><b>${nameOf(s.id)}</b><span class="sub">${where(s, s.why && whyMissed(k.t, k.d, s))}</span></span>${honeypotPill(k.t, s)}${st.cls === 'good' ? '' : html`<span class="pill ${st.cls}">${st.label}</span>`}${icon('chev', 18, 1.8, 'chev')}</a></li>`;
function longList(k, list) {
  const { t, ui } = k;
  const found = list.filter(([s, st]) => matches(ui.find, [s.id, s.name, s.address, s.os, s.provider && hostName(t, s.provider), st.name, ...s.apps]));
  const n = Object.fromEntries(Object.entries(STATES).map(([id, is]) => [id, found.filter((x) => is(...x)).length]));
  const shown = n[ui.only] ? found.filter((x) => STATES[ui.only](...x)) : found;
  const seg = (id, name, count) => html`<button class="seg" data-only="${id}" aria-pressed="${(n[ui.only] ? ui.only : '') === id}">${name} <span class="num">${count}</span></button>`;
  return html`${findBox(t, ui.find)}<div class="segs c12">${seg('', t('all'), found.length)}${Object.keys(STATES).filter((id) => n[id]).map((id) => seg(id, say(t, `is:${id}`), n[id]))}</div>
    <section class="card c12">${shown.length ? html`<ul class="rows">${shown.map((x) => line(k, x))}</ul>` : html`<div class="empty">${t('notFound')}</div>`}</section>`;
}
function servers(k) {
  const { t, d } = k;
  const list = k.sortedServers();
  const care = list.filter(([, st]) => ['intr', 'now', 'soon'].includes(st.cls)).length;
  const partly = list.filter(([, st]) => st.cls === 'miss').length;
  const says = care ? lead('warn', say(t, 'care', { n: care }), 'now')
    : missed(d).length ? lead('warn', missedTitle(t, d), 'now')
      : partly ? lead('ask', [partly < list.length && say(t, 'some', { n: list.length - partly }), say(t, 'partly', { n: partly })].filter(Boolean).join(' · '), '')
        : list.length ? lead('okRing', say(t, 'fine', { n: list.length }), 'good') : '';
  return html`${says}${list.length > MANY ? longList(k, list) : list.length ? html`<div class="spots c12">${list.map((x) => tile(k, x))}</div>` : empty(t(d.audit === 'running' || d.audit === 'failed' ? unsure(d) : 'noServers'))}${gaps(k)}`;
}
// Servers and sites are two lists. While there is only one of them, nothing leads to the other.
function all(k, wantsSites) {
  const { t, d } = k;
  const both = (d.servers.length || d.missed.length) && d.sites.length;
  const sites = d.sites.length && (wantsSites || !both);
  const tab = (to, ic, name, n, on) => html`<a class="seg" href="${to}"${on ? html` aria-current="true"` : ''}>${icon(ic, 17)}${name} <span class="num">${n}</span></a>`;
  return html`<div class="grid">${both ? html`<nav class="tabs c12">${tab('#assets', 'assets', t('servers'), d.servers.length, !sites)}${tab(`#assets/${SITES}`, 'web', t('sites'), d.sites.length, sites)}</nav>` : ''}
    ${sites ? html`<div class="spots sites c12">${d.sites.map((x) => siteTile(k, x))}</div>` : servers(k)}</div>`;
}

/* ---------- One server ---------- */
const alertsOn = (k, s) => k.rowsNow().filter((r) => r.alerts.some((a) => a.host === s.id));
// The decoys of KYUU, and those that came with a honeypot.
const decoysOn = (d, s) => [...d.decoys.filter((x) => x.host === s.id && !isLogin(x)), ...baitsOn(d, s)];
const decoyCount = (d, s) => decoysOn(d, s).length + loginsOn(d, s).length;
function server(k, s) {
  const { t, d } = k;
  const st = k.serverState(s);
  const here = `#assets/${enc(s.id)}`;
  const doors = services(k, s.open);
  const fit = innerWidth < 760 ? DOORS_NARROW : DOORS;
  const shown = doors.length > fit ? doors.slice(0, fit - 1) : doors;
  const alerts = alertsOn(k, s);
  const decoys = decoyCount(d, s);
  const lure = !decoys && !['unreachable', ...SETUP].includes(s.why) && decoyButton(t, d, s.id);
  const facts = [
    alerts.length && { ic: 'alerts', n: alerts.length, name: t('alerts'), href: `${here}/alerts`, tone: alerts[0].u },
    s.open.length && { ic: 'open', n: s.open.length, name: t('openDoors'), href: `${here}/open` },
    s.inside.length && { ic: 'lock', n: s.inside.length, name: t('insideOnly'), href: `${here}/inside` },
    s.apps.length && { ic: 'box', n: s.apps.length, name: say(t, 'apps'), href: `${here}/apps` },
    decoys && { ic: 'file', n: decoys, name: t('decoys'), href: `${here}/decoys` },
    s.unread.length && { ic: 'ask', n: s.unread.length, name: t('unread'), href: `${here}/unread` },
  ].filter(Boolean);
  const shut = !s.open.length && !s.why && html`<div class="door shut">${icon('lock', 20)}<span>${say(t, 'shut')}</span></div>`;
  return html`<div class="grid"><section class="card c12 street"><div class="net">${icon('globe', 24)}${t('internet')}${d.intrusion?.host === s.id ? html`<span class="pill intr">${icon('person', 15)}${t('attacker')} · ${d.intrusion.from_server ? nameOf(d.intrusion.from_server) : k.country(d.intrusion.cc)}</span>` : ''}</div>
      <article class="house ${st.cls}"><div class="doors">${shown.map((x) => door(k, x))}${doors.length > shown.length ? html`<a class="door" href="${here}/open">${icon('list', 20)}<span>+${doors.length - shown.length}</span></a>` : ''}${shut}</div>
        <div class="room">${serverBadge(t, s, st.cls, 32)}<div><h2>${st.name}</h2>${s.why ? html`<p>${whyMissed(t, d, s)}</p>` : ''}${howToReach(t, d, s, k.when)}<span class="muted">${[s.name && s.id, s.address !== s.id && s.address, s.provider && hostName(t, s.provider), s.os].filter(Boolean).join(' · ')}</span></div>${honeypotPill(t, s)}${SETUP.includes(s.why) ? againButton(t, d, s.id) : ''}${reachButtons(t, d, s)}${lure ? html`<div class="acts-line">${lure}</div>` : ''}</div></article></section>
    <div class="facts-grid c12">${facts.map(fact)}${honeypotFact(t, d, s)}</div></div>`;
}

/* ---------- One group of things ---------- */
const thing = (k, s) => html`<li class="thing${s.a ? ` ${s.a.u}` : ''}">${badge(s.a ? 'open' : sign(s.n), s.a?.u, 22)}<div><b>${s.name}</b><div class="chips">${s.ports.map((p) => html`<span class="chip num">${p}</span>`)}</div></div>${s.a ? html`<a class="btn small quiet" href="#alerts/${s.a.id}">${k.t('seeFix')}</a>` : ''}</li>`;
const things = (list) => html`<ul class="things c12">${list}</ul>`;
const DRAW = {
  open: (k, s) => things(services(k, s.open).map((x) => thing(k, x))),
  inside: (k, s) => things(services(k, s.inside).map((x) => thing(k, x))),
  apps: (k, s) => things([...new Set(s.apps)].map((n) => html`<li class="thing">${badge('box', '', 22)}<div><b>${n}</b></div></li>`)),
  decoys: (k, s) => html`${loginsHere(k.t, k.d, s)}${decoysOn(k.d, s).length ? things(decoysOn(k.d, s).map((x) => (x.host ? k.decoy(x) : bait(k.t, x)))) : ''}${decoyButton(k.t, k.d, s.id)}`,
  alerts: (k, s) => html`<section class="card c12"><ul class="rows">${alertsOn(k, s).map(k.alertRow)}</ul></section>`,
  unread: (k, s) => html`<section class="card c12"><ul class="rows">${s.unread.map((p) => html`<li class="row">${badge('ask', '', 20)}<span class="grow"><b>${named(k.t, 'u:', p)}</b>${(s.gaps || []).filter((g) => g.part === p).map((g) => html`<span class="sub">${say(k.t, g.why, g)}</span>`)}</span></li>`)}</ul>${s.setup ? againButton(k.t, k.d, s.id) : ''}${s.sync ? compareHere(k.t, k.d) || lookUp(k.t, k.d, [s]) : ''}</section>`,
};
const NAMES = { open: 'openDoors', inside: 'insideOnly', decoys: 'decoys', alerts: 'alerts', unread: 'unread' };

// A group with nothing in it has no page of its own.
const partOf = (k, s, part) => Object.hasOwn(DRAW, part) && (part === 'decoys' ? decoyCount(k.d, s) : (part === 'alerts' ? alertsOn(k, s) : s[part]).length) > 0;

const serverAt = (d, id) => d.servers.find((s) => s.id === id);
// The site of an address. Links from before the list of sites have the domain where the server is now.
const siteOf = (d, [id, part]) => (id === SITES ? siteAt(d, part) : !serverAt(d, id) && siteAt(d, id));
// What the levels of an address are called. One that leads nowhere has none.
export function assetsTrail(k, path) {
  const { t, d } = k;
  const [id, part] = path;
  const site = siteOf(d, path);
  const s = serverAt(d, id);
  if (site) return id === SITES ? [t('sites'), siteName(site)] : [siteName(site)];
  return s ? [nameOf(id), ...(partOf(k, s, part) ? [NAMES[part] ? t(NAMES[part]) : say(t, part)] : [])] : [];
}
// The server or site that is open, for the button that renames it.
export function assetOpen(d, path) {
  const site = siteOf(d, path);
  if (site) return ['site', site.id];
  return serverAt(d, path[0]) && !path[1] ? ['server', path[0]] : undefined;
}
export function assetsPage(k, path) {
  const [id, part] = path;
  const site = siteOf(k.d, path);
  const s = serverAt(k.d, id);
  if (site) return sitePage(k, site);
  if (!s) return all(k, id === SITES);
  return partOf(k, s, part) ? html`<div class="grid">${DRAW[part](k, s)}</div>` : server(k, s);
}
