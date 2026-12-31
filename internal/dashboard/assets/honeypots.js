// What attackers did on the honeypots of the person. An attack on a honeypot is what it is for, so nothing here alarms.
import { areas, badge, fact, mini, ranked, spoken } from './charts.js';
import { fill, nameOf } from './i18n.js';
import { html } from './html.js';
import { icon } from './icons.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  honeypots: ['蜜罐', 'Honeypots', '허니팟', 'ハニーポット'],
  honeypot: ['蜜罐', 'Honeypot', '허니팟', 'ハニーポット'],
  who: ['个地址', 'sources', '개 주소', '個のアドレス'],
  hits: ['次', 'records', '회', '回'],
  came: ['24 小时来过的地址', 'Sources in 24 hours', '24시간 동안 온 주소', '24 時間に来たアドレス'],
  everyone: ['全部', 'All', '전체', 'すべて'],
  readAt: ['{time}读取', 'Read {time}', '{time} 읽음', '{time}に取得'],
  quiet: ['24 小时内没人来过', 'No visits in 24 hours', '24시간 동안 방문 없음', '24 時間アクセスなし'],
  cut: ['日志太大，只统计了最新的一部分', 'Only the newest part of the logs was counted', '로그가 커서 최근 부분만 집계했습니다', 'ログが大きいため、新しい部分だけを集計しました'],
  link: ['没有读取 {server} 上的 {path}：它是链接', '{path} on {server} was not read: it is a link', '{server}의 {path}을(를) 읽지 않았습니다: 링크입니다', '{server} の {path} は読み取っていません：リンクです'],
  refused: ['没有读取 {server} 上的 /etc/kyuu/decoy-logs：只能让 root 修改它和它所在的目录', '/etc/kyuu/decoy-logs on {server} was not read: only root may be able to change it and its directory', '{server}의 /etc/kyuu/decoy-logs를 읽지 않았습니다: 파일과 디렉터리를 root만 바꿀 수 있어야 합니다', '{server} の /etc/kyuu/decoy-logs は読み取っていません：ファイルとディレクトリを変更できるのは root だけにします'],
  commands: ['想运行命令或代码', 'Tried to run commands or code', '명령이나 코드 실행 시도', 'コマンドやコードの実行を試行'],
  bait: ['用了诱饵里的钥匙', 'Used a key that was bait', '미끼 키 사용', 'おとりの鍵を使用'],
  reads: ['想偷看服务器文件', 'Tried to read files of the server', '서버 파일 읽기 시도', 'サーバーのファイルの読み取りを試行'],
  files: ['上传或下载文件', 'Uploaded or downloaded files', '파일 올리기나 내려받기', 'ファイルを送受信'],
  tools: ['想用工具', 'Tried to use tools', '도구 사용 시도', 'ツールの使用を試行'],
  infer: ['想蹭用 AI 模型', 'Tried to use AI models', 'AI 모델 사용 시도', 'AI モデルの使用を試行'],
  models: ['找 AI 模型', 'Looked for AI models', 'AI 모델 찾기', 'AI モデルを探索'],
  secrets: ['找密码和密钥', 'Looked for passwords and keys', '비밀번호와 키 찾기', 'パスワードと鍵を探索'],
  login: ['想登录或注册', 'Tried to sign in or sign up', '로그인이나 가입 시도', 'ログインや登録を試行'],
  admin: ['找管理页面', 'Looked for admin pages', '관리 페이지 찾기', '管理画面を探索'],
  scan: ['扫描', 'Scanned', '스캔', 'スキャン'],
  rest: ['其他 {n} 类', '{n} more kinds', '그 외 {n}가지', 'ほか {n} 種類'],
  wanted: ['他们想干什么', 'What they were after', '무엇을 노렸나', '何が狙いか'],
  sources: ['{n} 个地址', '{n} source{s}', '주소 {n}개', '{n} 個のアドレス'],
  also: ['还有', 'Also', '그 외', 'ほかに'],
  first: ['第一次', 'First', '처음', '最初'],
  last: ['最近一次', 'Last', '마지막', '最後'],
  keys: ['假钥匙', 'Fake keys', '가짜 키', '偽の鍵'],
  papers: ['假文件', 'Fake files', '가짜 파일', '偽のファイル'],
  own: ['蜜罐自带', 'Came with the honeypot', '허니팟에 포함됨', 'ハニーポットに付属'],
  used: ['{n} 个地址用过', 'Used by {n}', '주소 {n}개가 사용', '{n} 個のアドレスが使用'],
  read: ['{n} 个地址看过', 'Read by {n}', '주소 {n}개가 열람', '{n} 個のアドレスが閲覧'],
  ports: ['端口', 'Ports', '포트', 'ポート'],
  away: ['把假钥匙拿到别处用', 'Used a fake key elsewhere', '가짜 키를 다른 곳에서 사용', '偽の鍵を別の場所で使用'],
  outside: ['假钥匙在别处', 'Fake keys elsewhere', '다른 곳의 가짜 키', '別の場所での偽の鍵'],
  trail: ['假钥匙去了哪', 'Where the fake keys went', '가짜 키의 행방', '偽の鍵の行方'],
  gaveDay: ['24 小时发出', 'Given in 24 hours', '24시간 동안 배포', '24 時間に配布'],
  usedHere: ['个地址在蜜罐里用过', 'sources used one here', '개 주소가 허니팟에서 사용', '個のアドレスがハニーポットで使用'],
  usedAway: ['个地址拿到别处用', 'sources used one elsewhere', '개 주소가 다른 곳에서 사용', '個のアドレスが別の場所で使用'],
  gave: ['一共发出 {n} 把', '{n} given in all', '모두 {n}개 배포', '全部で {n} 個配布'],
  gaveNew: ['24 小时 {n} 把', '{n} in 24 hours', '24시간 {n}개', '24 時間で {n} 個'],
  unused: ['24 小时内没人用', 'Not used in 24 hours', '24시간 동안 사용 없음', '24 時間使用なし'],
  mail: ['邮箱', 'Mail', '메일', 'メール'],
  database: ['数据库', 'Database', '데이터베이스', 'データベース'],
  vpn: ['VPN', 'VPN', 'VPN', 'VPN'],
  server: ['服务器', 'Server', '서버', 'サーバー'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const number = (t, n) => new Intl.NumberFormat(t.lang.tag).format(n);
const time = (t, options) => { const f = new Intl.DateTimeFormat(t.lang.tag, { hour: 'numeric', minute: '2-digit', ...options }); return (at) => f.format(new Date(at)); };
const comma = (t) => (t.at % 3 ? ', ' : '、');
const NAMED = 3;
// The server names the worst deeds first.
const deeds = (t, s) => s.did.filter((k) => T[k]).map((k) => say(t, k));
// Only English begins a sentence with a capital letter.
const inOneLine = (t, words) => words.map((w, i) => (i && t.at === 1 ? w[0].toLowerCase() + w.slice(1) : w)).join(comma(t));
// What a source did, in plain words. Without any, its first request stands for itself.
const did = (t, s) => inOneLine(t, deeds(t, s).slice(0, NAMED)) || s.samples[0] || s.ip;

const SIGN = { commands: 'code', bait: 'key', reads: 'file', files: 'folder', tools: 'wrench', infer: 'spark', models: 'chat', secrets: 'lock', login: 'person', admin: 'gauge', scan: 'globe' };
const PAGE = '#intrusions/honeypots';
const known = (h) => h.did.filter((x) => T[x.key]);
// The same deeds in as few words as an area has room for.
const SHORT = {
  commands: ['运行命令', 'Run commands', '명령 실행', 'コマンド実行'],
  bait: ['用假钥匙', 'Use fake keys', '가짜 키 사용', '偽の鍵を使用'],
  reads: ['偷看文件', 'Read files', '파일 읽기', 'ファイル閲覧'],
  files: ['上传下载', 'Move files', '파일 전송', 'ファイル送受信'],
  tools: ['用工具', 'Use tools', '도구 사용', 'ツール使用'],
  infer: ['蹭用 AI', 'Use AI models', 'AI 모델 사용', 'AI モデル利用'],
  models: ['找 AI 模型', 'Find AI models', 'AI 모델 찾기', 'AI モデル探し'],
  secrets: ['找密码和密钥', 'Find passwords', '비밀번호 찾기', 'パスワード探し'],
  login: ['登录或注册', 'Sign in', '로그인 시도', 'ログイン'],
  admin: ['找管理页面', 'Find admin pages', '관리 페이지 찾기', '管理画面探し'],
  scan: ['扫描', 'Scan', '스캔', 'スキャン'],
};
const ROOM = 0.045; // the share of the map in which a name fits
function wanted(t, h) {
  const all = known(h);
  if (!all.length) return '';
  const items = all.map((x) => ({ size: x.sources, name: (SHORT[x.key] || T[x.key])[t.at], count: number(t, x.sources), note: say(t, 'sources', { n: number(t, x.sources) }), icon: SIGN[x.key], href: `${PAGE}/${x.key}` }));
  const total = items.reduce((n, x) => n + x.size, 0);
  const small = items.filter((x) => x.size < total * ROOM);
  const map = small.length < 2 ? items : [...items.filter((x) => !small.includes(x)),
    { size: small.reduce((n, x) => n + x.size, 0), name: say(t, 'rest', { n: small.length }), count: '', note: small.map((x) => `${x.name} ${x.count}`).join('\n'), icon: 'list', href: PAGE }];
  return html`<div><h3>${say(t, 'wanted')}</h3>${innerWidth < 760 ? ranked(items) : areas(map.sort((a, b) => b.size - a.size), 2)}</div>`;
}

function sourceRow(t, s) {
  const at = time(t, { month: 'short', day: 'numeric' });
  return html`<li><details data-fold="honeypot ${s.ip}"><summary class="row">${badge(SIGN[s.did.find((x) => SIGN[x])] || 'globe', 'probe', 20)}<span class="grow"><b>${did(t, s)}</b><span class="sub">${s.ip} · ${s.servers.map(nameOf).join(comma(t))}</span></span><span class="sub num">${t('times', { n: number(t, s.count) })}</span>${icon('chev', 18, 1.8, 'chev')}</summary>
    <div class="more"><div class="facts"><span>${say(t, 'first')} <b>${at(s.first)}</b></span><span>${say(t, 'last')} <b>${at(s.last)}</b></span>${s.ports.length ? html`<span>${say(t, 'ports')} <b>${s.ports.join(', ')}</b></span>` : ''}</div>
    ${deeds(t, s).length > NAMED ? html`<p>${say(t, 'also')}${t.at % 3 ? ': ' : '：'}${inOneLine(t, deeds(t, s).slice(NAMED))}</p>` : ''}
    ${s.samples.length ? html`<ul class="asked mono">${s.samples.map((x) => html`<li>${x}</li>`)}</ul>` : ''}</div></details></li>`;
}

function hours(t, h) {
  const max = Math.max(...h.hours, 1);
  const start = +new Date(h.from);
  const at = time(t);
  const edge = time(t, { weekday: 'short' });
  return html`<div class="cols" role="img" aria-label="${spoken(t, h.hours, (i) => at(start + i * 36e5))}">${h.hours.map((n, i) => html`<div class="col" data-tip="${`${at(start + i * 36e5)}\n${t('times', { n: number(t, n) })}`}"><i data-h="${(n / max) * 88}"></i></div>`)}</div>
    <div class="axis"><span>${edge(start)}</span><span>${edge(h.read)}</span></div>`;
}

function notes(t, h) {
  const lines = h.servers.flatMap((s) => [
    ...(s.refused ? [say(t, 'refused', { server: s.id })] : []),
    ...(s.links || []).map((path) => say(t, 'link', { server: s.id, path })),
  ]);
  if (h.cut || h.keys?.cut) lines.unshift(say(t, 'cut'));
  return lines.map((line) => html`<p class="muted hint">${line}</p>`);
}

// The way of the fake keys: given to visitors, used on the honeypots, used elsewhere. A step that nothing counts is left out.
const FOR = { mail: 'mail', database: 'db', vpn: 'globe', server: 'assets' };
function trail(t, h) {
  const k = h.keys;
  if (!k) return '';
  const steps = [
    k.counted && { ic: 'key', n: k.day, name: say(t, 'gaveDay'), tip: say(t, 'gave', { n: number(t, k.given) }) },
    { ic: 'prints', n: k.used, name: say(t, 'usedHere'), href: k.used ? `${PAGE}/bait` : '' },
    k.watched && { ic: 'door', n: k.away, name: say(t, 'usedAway'), href: k.away ? `${PAGE}/away` : '' },
  ].filter(Boolean);
  const inside = (x) => html`${icon(x.ic, 24)}<span><b class="num">${number(t, x.n)}</b>${x.name}</span>`;
  return html`<div class="trail"><h3>${say(t, 'trail')}</h3><ol>${steps.map((x) => html`<li>${x.href ? html`<a class="leg" href="${x.href}">${inside(x)}</a>` : html`<div class="leg"${x.tip ? html` data-tip="${x.tip}"` : ''}>${inside(x)}</div>`}</li>`)}</ol></div>`;
}
// Who used a fake key somewhere else, and what the key was for.
function useRow(t, x) {
  const at = time(t, { month: 'short', day: 'numeric' });
  const what = x.for.filter((f) => FOR[f]);
  return html`<li class="row">${badge(FOR[what[0]] || 'key', 'probe', 20)}<span class="grow"><b>${inOneLine(t, what.map((f) => say(t, f))) || say(t, 'keys')}</b><span class="sub">${x.ip} · ${x.servers.map(nameOf).join(comma(t))}</span></span><span class="sub">${t('times', { n: number(t, x.count) })}<br>${at(x.last)}</span></li>`;
}

export const honeypotsName = (t) => say(t, 'honeypots');
// The section on the page about intrusions. It is empty when no server has honeypots.
export function honeypots(t, d, { head, when }) {
  const h = d.honeypots;
  if (!h) return '';
  const read = h.servers.some((s) => !s.refused);
  const some = read && h.records > 0;
  return html`<section class="card c12">${head('prints', say(t, 'honeypots'), some ? 'intrusions/honeypots' : '', read ? html`<span class="legend">${say(t, 'readAt', { time: when(h.read) })}</span>` : '')}
    ${some ? html`<div class="pots"><div><p class="big">${number(t, h.count)}<small>${say(t, 'who')}</small></p><p class="muted">${number(t, h.records)} ${say(t, 'hits')}</p>${hours(t, h)}</div>${wanted(t, h)}</div>${trail(t, h)}` : read ? html`<p>${say(t, 'quiet')}</p>` : ''}${read ? '' : notes(t, h)}</section>`;
}
// Everybody who came, or those who did one thing.
export function honeypotTrail(t, d, [key]) {
  if (!d.honeypots) return [];
  return known(d.honeypots).some((x) => x.key === key) || (key === 'away' && d.honeypots.keys?.watched) ? [say(t, 'honeypots'), say(t, key)] : [say(t, 'honeypots')];
}
export function honeypotPage(t, d, [key]) {
  const h = d.honeypots;
  const deeds = known(h);
  const away = h.keys?.away ? h.keys : null;
  const deed = deeds.find((x) => x.key === key);
  const list = deed ? h.sources.filter((s) => s.did.includes(key)) : h.sources;
  const there = key === 'away' && away;
  const rest = there ? away.more || 0 : (deed ? deed.sources : h.count) - list.length;
  const rows = there ? away.uses.map((x) => useRow(t, x)) : list.map((s) => sourceRow(t, s));
  const tab = (to, name, n, ic, on) => html`<a class="seg" href="${to}"${on ? html` aria-current="true"` : ''}>${ic ? icon(ic, 17) : ''}${name} <span class="num">${number(t, n)}</span></a>`;
  return html`<div class="grid"><nav class="tabs c12">${tab(PAGE, say(t, 'everyone'), h.count, '', !deed && !there)}${away ? tab(`${PAGE}/away`, say(t, 'away'), away.away, 'door', there) : ''}${deeds.map((x) => tab(`${PAGE}/${x.key}`, say(t, x.key), x.sources, SIGN[x.key], x === deed))}</nav>
    <section class="card c12">${rows.length ? html`<ul class="rows">${rows}</ul>` : ''}${rest > 0 ? html`<p class="muted hint">${t('more', { n: number(t, rest) })}</p>` : ''}${notes(t, h)}</section></div>`;
}

export const honeypotPill = (t, s) => (s.honeypot ? html`<span class="pill">${say(t, 'honeypot')}</span>` : '');
// The decoys that came with the honeypots of a server, among the other things on it.
const BAIT = { key: ['key', 'keys', 'used', `${PAGE}/bait`], file: ['file', 'papers', 'read', PAGE], away: ['door', 'outside', 'used', `${PAGE}/away`] };
export const baitsOn = (d, s) => (d.honeypots?.servers.find((x) => x.id === s.id)?.baits || []).filter((b) => BAIT[b.n]);
const taken = (t, b, how) => (b.sources ? say(t, how, { n: number(t, b.sources) }) : say(t, 'unused'));
export function bait(t, b) {
  const [ic, name, how, href] = BAIT[b.n];
  const inside = html`${badge(ic, 'probe', 22)}<div><b>${say(t, name)}</b><span class="muted">${b.given ? html`${say(t, 'gave', { n: number(t, b.given) })}<br>${say(t, 'gaveNew', { n: number(t, b.day || 0) })}` : say(t, 'own')}</span><span class="pill">${taken(t, b, how)}</span></div>`;
  return html`<li>${b.sources ? html`<a class="thing" href="${href}">${inside}</a>` : html`<div class="thing">${inside}</div>`}</li>`;
}
export function baitUse(t, d, s) {
  const b = baitsOn(d, s).find((x) => x.n === 'key');
  return b ? html`<span class="pips">${icon('key', 15)}${say(t, 'keys')} · ${taken(t, b, 'used')}</span>` : '';
}
const potsOn = (d, s) => d.honeypots?.servers.find((x) => x.id === s.id && x.records);
// The last 24 hours of the honeypots on a server.
const day = (t, x) => mini(x.hours, `${say(t, 'came')} ${number(t, x.count)}\n${number(t, x.records)} ${say(t, 'hits')}`);
export const honeypotHours = (t, d, s) => { const x = potsOn(d, s); return x ? day(t, x) : ''; };
export const honeypotFact = (t, d, s) => { const x = potsOn(d, s); return x ? fact({ ic: 'prints', n: number(t, x.count), name: say(t, 'came'), href: PAGE, mark: day(t, x) }) : ''; };
