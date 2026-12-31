// Connecting Cloudflare and drawing zone cards on the Assets page.
import { fact, lead, spoken } from './charts.js';
import { sameDialog, showDialog } from './dialog.js';
import { fill } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';
import { named } from './page.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  title: ['连接 Cloudflare', 'Connect Cloudflare', 'Cloudflare 연결', 'Cloudflare を接続'],
  step1: ['第 1 步：只读查看', 'Step 1: Watch', '1단계: 읽기 전용', 'ステップ 1：監視のみ'],
  openRead: ['去 Cloudflare 创建只读令牌', 'Create read token on Cloudflare', 'Cloudflare에서 읽기 토큰 만들기', 'Cloudflare で読み取りトークンを作成'],
  readToken: ['只读 API 令牌', 'Read-only API token', '읽기 전용 API 토큰', '読み取り専用 API トークン'],
  checking: ['正在检查', 'Checking', '확인 중', '確認中'],
  next: ['下一步', 'Next', '다음', '次へ'],
  zones: ['选择站点', 'Choose sites', '사이트 선택', 'サイトを選択'],
  noZones: ['这个令牌下没有启用的站点。', 'No active sites found for this token.', '이 토큰으로 볼 수 있는 활성 사이트가 없습니다.', 'このトークンで見つかる有効なサイトがありません。'],
  missing: ['以下内容没权限读取：{list}', 'Cannot read: {list}', '읽기 권한 없음: {list}', '読み取り権限がありません：{list}'],
  pZone: ['站点列表', 'Zones', '사이트 목록', 'ゾーン'],
  pDns: ['DNS 记录', 'DNS', 'DNS 기록', 'DNS'],
  pSettings: ['站点设置', 'Zone settings', '사이트 설정', 'ゾーン設定'],
  pAnalytics: ['攻击记录', 'Analytics', '공격 기록', '攻撃記録'],
  pAccess: ['访问登录', 'Access', '접근 제어', 'Access'],
  pWaf: ['防火墙规则', 'Zone WAF', '방화벽 규칙', 'Zone WAF'],
  saveWatch: ['只看攻击，保存', 'Save watch only', '관찰만 저장', '監視のみで保存'],
  addBlock: ['下一步：设置拦截', 'Next: blocking', '다음: 차단 설정', '次へ：ブロック設定'],
  setBlock: ['开启拦截', 'Set up blocking', '차단 설정', 'ブロックを設定'],
  step2: ['第 2 步：拦截（可选）', 'Step 2: Block (optional)', '2단계: 차단 (선택)', 'ステップ 2：ブロック（任意）'],
  openBlock: ['去 Cloudflare 创建拦截令牌', 'Create blocking token on Cloudflare', 'Cloudflare에서 차단 토큰 만들기', 'Cloudflare でブロック用トークンを作成'],
  tickWaf: ['在 Cloudflare 页面里再勾选：Zone → Zone WAF → Edit。', 'Also tick Zone → Zone WAF → Edit on that page.', '해당 페이지에서 Zone → Zone WAF → Edit도 선택하세요.', 'そのページで Zone → Zone WAF → Edit もチェックしてください。'],
  wafZone: ['要保护的站点', 'Site to protect', '보호할 사이트', '保護するサイト'],
  wafToken: ['拦截用 API 令牌', 'Blocking API token', '차단용 API 토큰', 'ブロック用 API トークン'],
  save: ['保存', 'Save', '저장', '保存'],
  saving: ['正在保存', 'Saving', '저장 중', '保存中'],
  skip: ['跳过，只保存查看', 'Skip, watch only', '건너뛰고 관찰만 저장', 'スキップして監視のみ保存'],
  back: ['上一步', 'Back', '이전', '戻る'],
  newPass: ['给 KYUU 设一个口令（至少 10 个字符）', 'Choose a passphrase for KYUU (at least 10 characters)', 'KYUU 암호 정하기 (10자 이상)', 'KYUU のパスフレーズを決める（10 文字以上）'],
  samePass: ['再输一遍', 'The same passphrase again', '암호 다시 입력', 'もう一度入力'],
  passNote: ['它锁住 KYUU 的密钥，每次启动 KYUU 都要输入。忘了没法找回。', 'It locks the secrets of KYUU, which asks for it at every start. Nobody can recover it.', 'KYUU의 비밀을 잠그며, KYUU를 시작할 때마다 입력합니다. 잊으면 복구할 수 없습니다.', 'KYUU の秘密を守るもので、KYUU を起動するたびに入力します。忘れると復元できません。'],
  oldPass: ['KYUU 的口令', 'Passphrase of KYUU', 'KYUU 암호', 'KYUU のパスフレーズ'],
  differ: ['两次输入的口令不一样', 'The two passphrases differ', '두 암호가 서로 다릅니다', '2 つのパスフレーズが一致しません'],
  connected: ['已接入的 Cloudflare', 'Connected Cloudflare', '연결된 Cloudflare', '接続済みの Cloudflare'],
  manage: ['设置', 'Manage', '설정', '管理'],
  remove: ['移除', 'Remove', '제거', '取り除く'],
  removeAsk: ['移除 Cloudflare', 'Remove Cloudflare', 'Cloudflare 제거', 'Cloudflare を取り除く'],
  removeSub: ['KYUU 不再读取 Cloudflare，并删除保存的令牌。', 'KYUU stops reading Cloudflare and deletes the saved tokens.', 'KYUU가 Cloudflare 읽기를 멈추고 저장된 토큰을 삭제합니다.', 'KYUU は Cloudflare の読み取りをやめ、保存したトークンを削除します。'],
  stoppedAll: ['Cloudflare 拦下', 'Stopped by Cloudflare', 'Cloudflare 차단', 'Cloudflare が阻止'],
  stopped24: ['24 小时拦截和验证', 'Blocked or challenged in 24h', '24시간 차단과 검증', '24 時間のブロックとチャレンジ'],
  stopped: ['拦截和验证', 'Blocked or challenged', '차단과 검증', 'ブロックとチャレンジ'],
  hours: ['24 小时', '24 hours', '24시간', '24 時間'],
  days: ['7 天', '7 days', '7일', '7 日間'],
  noRecord: ['还没开始记录', 'Not recorded yet', '기록 시작 전', '記録開始前'],
  atLeast: ['至少 {n}', 'At least {n}', '최소 {n}', '{n} 以上'],
  blocked: ['直接拦截', 'Blocked', '차단', 'ブロック'],
  challenged: ['要求验证', 'Challenged', '검증', 'チャレンジ'],
  logged: ['仅记录', 'Logged only', '기록만', '記録のみ'],
  topCountries: ['主要来源', 'Top countries', '주요 국가', '主な発信元'],
  readAt: ['{time}读取', 'Read {time}', '{time} 읽음', '{time}に取得'],
  readFailed: ['没读到：{why}', 'Could not read: {why}', '읽지 못함: {why}', '取得できませんでした：{why}'],
  wafOn: ['可拦截', 'Blocking on', '차단 가능', 'ブロック有効'],
  tryBlock: ['试一下拦截', 'Try a block', '차단 시험', '遮断を試す'],
  trying: ['正在试拦截', 'Trying a block', '차단 시험 중', '遮断を試しています'],
  tryMade: ['规则加上了', 'Rule added', '규칙을 추가했습니다', 'ルールを追加しました'],
  tryFound: ['在你的网站上生效了', 'Working on your site', '사이트에 적용됐습니다', 'サイトで有効になりました'],
  tryRemoved: ['又撤掉了', 'Removed again', '다시 제거했습니다', '元に戻しました'],
  tryLeft: ['没撤掉，KYUU 几分钟内会再撤一次', 'Not removed yet. KYUU tries again within minutes', '아직 제거하지 못했습니다. KYUU가 몇 분 안에 다시 시도합니다', 'まだ元に戻せていません。KYUU が数分以内にもう一度試します'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
// The plans of Cloudflare, which it names in English.
const PLANS = [[/^free\b/i, ['免费版', 'Free', '무료', '無料プラン']], [/^pro\b/i, ['专业版', 'Pro', '프로', 'プロプラン']], [/^business\b/i, ['商业版', 'Business', '비즈니스', 'ビジネスプラン']], [/^enterprise\b/i, ['企业版', 'Enterprise', '엔터프라이즈', 'エンタープライズプラン']]];
const planName = (t, plan) => PLANS.find(([name]) => name.test(plan))?.[1][t.at] ?? plan;

const PERM_KEY = {
  zone: 'pZone',
  dns: 'pDns',
  zone_settings: 'pSettings',
  analytics: 'pAnalytics',
  access: 'pAccess',
  waf: 'pWaf',
};

const number = (t, n) => new Intl.NumberFormat(t.lang.tag).format(n);
const fmtCount = (t, n, capped) => (capped ? say(t, 'atLeast', { n: number(t, n) }) : number(t, n));

// What Cloudflare stopped on all sites in 24 hours, for the pages about attacks. Nothing without a site that was read.
export function stopped(t, d) {
  const zones = (d.cloudflare || []).filter((z) => z.read_at && !z.why);
  return zones.length ? { n: zones.reduce((n, z) => n + z.stopped_24h, 0), capped: zones.some((z) => z.capped_24h), name: say(t, 'stoppedAll') } : null;
}
export const zoneState = (z) => (z.why ? 'miss' : z.read_at ? 'good' : '');
// A site among the servers.
export const zoneFacts = (t, z) => (z.why ? html`<span class="muted">${named(t, 'w:', z.why)}</span>` : html`<span class="pips">${icon('protection', 15)}${say(t, 'stopped24')} <b class="num">${fmtCount(t, z.stopped_24h || 0, z.capped_24h)}</b></span>`);
// One site: what Cloudflare stopped in one span of time, and from where.
export function zonePart(t, d, z, { ui, country, when, hourAt, dayAt, head }) {
  const useDays = ui.span === 'days';
  const [values, label, unit] = useDays ? [z.days || [], dayAt, 864e5] : [z.hours || [], hourAt, 36e5];
  const sum = useDays ? { n: z.stopped_7d, capped: z.capped_7d, blocked: z.blocked, challenged: z.challenged, logged: z.logged, countries: z.countries } : { n: z.stopped_24h, capped: z.capped_24h, ...z.day };
  const max = Math.max(...values, 1);
  // A slot that ended before the first record says nothing about attacks.
  const never = !z.read_at && !z.stopped_7d;
  const begun = z.since ? Date.parse(z.since) : 0;
  const unknown = (i) => never || Date.now() - (values.length - 1 - i) * unit < begun;
  const count = (n) => (never ? '–' : number(t, n || 0));
  const column = (v, i) => (unknown(i) ? html`<div class="col none" data-tip="${`${label(i)}\n${say(t, 'noRecord')}`}"><i></i></div>` : html`<div class="col" data-tip="${`${label(i)}\n${t('times', { n: number(t, v) })}`}"><i data-h="${(v / max) * 88}"></i></div>`);
  const span = (id) => html`<button class="seg" data-span="${id}" aria-pressed="${ui.span === id}">${say(t, id)}</button>`;
  const line = z.why ? say(t, 'readFailed', { why: named(t, 'w:', z.why) }) : z.read_at ? say(t, 'readAt', { time: when(z.read_at) }) : t('notChecked');
  const most = sum.countries?.[0]?.n;
  return html`${lead('protection', 'Cloudflare', '', html`<div class="segs">${span('hours')}${span('days')}</div>`)}<div class="facts-grid c12">
      ${fact({ ic: 'protection', n: never ? '–' : fmtCount(t, sum.n || 0, sum.capped), name: say(t, 'stopped') })}
      ${fact({ ic: 'block', n: count(sum.blocked), name: say(t, 'blocked') })}${fact({ ic: 'ask', n: count(sum.challenged), name: say(t, 'challenged') })}${fact({ ic: 'list', n: count(sum.logged), name: say(t, 'logged') })}</div>
    <section class="card ${most ? 'c7' : 'c12'}">${head('intrusions', say(t, 'stopped'))}<div class="cols tall" role="img" aria-label="${never ? say(t, 'noRecord') : spoken(t, values, label)}">${values.map(column)}</div>
      ${useDays ? html`<div class="axis days">${values.map((_, i) => html`<span>${dayAt(i)}</span>`)}</div>` : html`<div class="axis"><span>${t('h24')}</span><span>${t('now24')}</span></div>`}</section>
    ${most ? html`<section class="card c5">${head('globe', say(t, 'topCountries'))}<ul class="rank">${sum.countries.map((c) => html`<li><span>${country(c.cc)}</span><b class="num">${number(t, c.n)}</b><div class="track"><i data-w="${(c.n / most) * 100}"></i></div></li>`)}</ul></section>` : ''}
    <div class="acts-line c12 zone-foot"><span class="muted">${[planName(t, z.plan), line].filter(Boolean).join(' · ')}</span>${d.cf_setup ? html`<button class="btn small quiet" data-cloudflare="">${say(t, 'manage')}</button>` : ''}</div>`;
}

// Cloudflare setup dialog in the shared <dialog id="ask">.
export function createCloudflare(box, { check, send, words }) {
  let t;
  let d;
  let view = ''; // watch, zones, block, remove, or '' while closed / owned by another dialog
  let failed = '';
  let readToken = '';
  let checkedZones = [];
  let selectedIDs = [];
  let missing = [];
  let wafZoneID = '';
  let savedPass = '';
  let trial = null;
  let trying = false;

  const cross = html`<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>`;
  const tryLines = () => {
    if (!trial) return '';
    const line = (ok, key) => html`<p class="${ok ? 'ok-line' : 'bad'}">${ok ? icon('check', 17, 2.4) : cross}${say(t, key)}</p>`;
    const out = [line(trial.made, 'tryMade')];
    if (trial.made) {
      out.push(line(trial.found, 'tryFound'));
      out.push(line(trial.removed, trial.removed ? 'tryRemoved' : 'tryLeft'));
    }
    return html`<div class="cf-try">${out}</div>`;
  };

  const secret = (name, label, req = true, focus = false) =>
    html`<label><span>${say(t, label)}</span><input name="${name}" type="password" autocomplete="off"${req ? ' required' : ''}${focus ? ' autofocus' : ''}></label>`;
  const trouble = () => (failed ? html`<p class="bad" role="alert">${failed}</p>` : '');
  const quiet = (what, label) => html`<button type="button" class="btn quiet" data-act="${what}">${label}</button>`;
  const passFields = () => {
    const mode = d.cf_setup?.passphrase;
    if (!mode || savedPass) return '';
    if (mode === 'new') return html`${secret('passphrase', 'newPass')}${secret('same', 'samePass')}<p class="muted">${say(t, 'passNote')}</p>`;
    return secret('passphrase', 'oldPass');
  };

  const DRAW = {
    watch() {
      const s = d.cf_setup;
      return html`<form><h2>${say(t, 'title')}</h2><p class="muted">${say(t, 'step1')}</p>
        <section>
          ${s?.read_url ? html`<a class="btn quiet small" href="${s.read_url}" target="_blank" rel="noreferrer">${say(t, 'openRead')}</a>` : ''}
          ${secret('read_token', 'readToken', true, true)}
        </section>
        ${trouble()}
        <div><button class="btn">${say(t, 'next')}</button>${quiet('close', t('cancel'))}</div>
        ${s?.connected ? html`<details open><summary>${say(t, 'connected')} ${s.zones.length}</summary><ul class="rows">${s.zones.map((z) => html`<li class="row"><span class="grow"><b>${z.name}</b><span class="sub">${planName(t, z.plan) || z.id}${s.waf_enabled && s.waf_zone_id === z.id ? ` · ${say(t, 'wafOn')}` : ''}</span></span></li>`)}</ul><div class="cf-rem">${s.waf_enabled ? html`<button type="button" class="btn small quiet" data-act="tryBlock"${trying ? ' disabled' : ''}>${say(t, trying ? 'trying' : 'tryBlock')}</button>` : html`<button type="button" class="btn small quiet" data-act="blockOnly">${say(t, 'setBlock')}</button>`}<button type="button" class="btn small quiet" data-act="askRemove">${say(t, 'remove')}</button></div>${s.waf_enabled ? tryLines() : ''}</details>` : ''}</form>`;
    },
    zones() {
      const missText = missing.map((m) => say(t, PERM_KEY[m] || 'pZone')).join(t.at % 3 ? ', ' : '、');
      return html`<form><h2>${say(t, 'zones')}</h2>
        ${missText ? html`<p class="bad" role="status">${say(t, 'missing', { list: missText })}</p>` : ''}
        <section>
          ${checkedZones.length ? html`<div class="cf-picks">${checkedZones.map((z) => html`<label class="cf-pick"><input type="checkbox" name="zone" value="${z.id}"${selectedIDs.includes(z.id) ? ' checked' : ''}><span><b>${z.name}</b>${z.plan ? html` <small class="muted">${planName(t, z.plan)}</small>` : ''}</span></label>`)}</div>${passFields()}` : html`<p class="muted">${say(t, 'noZones')}</p>`}
        </section>
        ${trouble()}
        <div>${checkedZones.length ? html`<button class="btn">${say(t, 'saveWatch')}</button>${quiet('toBlock', say(t, 'addBlock'))}` : ''}${quiet('backWatch', say(t, 'back'))}${quiet('close', t('cancel'))}</div></form>`;
    },
    block() {
      const choices = checkedZones.filter((z) => selectedIDs.includes(z.id));
      const picked = wafZoneID || choices[0]?.id || '';
      return html`<form><h2>${say(t, 'step2')}</h2><p class="muted">${say(t, 'tickWaf')}</p>
        <section>
          ${d.cf_setup?.waf_url ? html`<a class="btn quiet small" href="${d.cf_setup.waf_url}" target="_blank" rel="noreferrer">${say(t, 'openBlock')}</a>` : ''}
          <label><span>${say(t, 'wafZone')}</span><select name="waf_zone_id">${choices.map((z) => html`<option value="${z.id}"${z.id === picked ? ' selected' : ''}>${z.name}</option>`)}</select></label>
          ${secret('waf_token', 'wafToken', true, true)}
          ${passFields()}
        </section>
        ${trouble()}
        <div><button class="btn">${say(t, 'save')}</button>${readToken ? html`${quiet('saveWatch', say(t, 'skip'))}${quiet('backZones', say(t, 'back'))}` : quiet('backWatch', say(t, 'back'))}${quiet('close', t('cancel'))}</div></form>`;
    },
    remove() {
      return html`<form><h2>${say(t, 'removeAsk')}</h2><p>${say(t, 'removeSub')}</p>
        ${d.cf_setup?.passphrase === 'old' ? html`<section>${secret('passphrase', 'oldPass', true, true)}</section>` : ''}
        ${trouble()}
        <div><button class="btn">${say(t, 'remove')}</button>${quiet('backWatch', t('cancel'))}</div></form>`;
    },
  };

  function show(next, why = '') {
    view = next;
    failed = why;
    put(box, DRAW[view]());
    if (!box.open) showDialog(box, () => { view = ''; readToken = ''; savedPass = ''; trial = null; trying = false; });
    box.querySelector('[autofocus]')?.focus();
  }

  function readFormZones(form) {
    return [...form.querySelectorAll('input[name="zone"]:checked')].map((el) => el.value);
  }

  function readPass(form) {
    const fd = new FormData(form);
    const passphrase = String(fd.get('passphrase') || savedPass || '');
    const same = fd.get('same');
    if (same !== null && String(same) !== passphrase) return { error: say(t, 'differ') };
    return { passphrase };
  }

  async function savePayload(payload, was) {
    const button = box.querySelector('.btn');
    button.disabled = true;
    put(button, say(t, 'saving'));
    const here = sameDialog(box);
    try {
      d = await send('cloudflare/save', payload);
    } catch (err) {
      console.warn(err);
      if (here() && view === was) show(was, words(err.code));
      return;
    }
    if (here() && view === was) box.close();
  }

  box.addEventListener('submit', async (e) => {
    if (!view) return;
    e.preventDefault();
    const form = e.target;
    const was = view;
    const here = sameDialog(box);

    if (was === 'watch') {
      const token = String(new FormData(form).get('read_token') || '').trim();
      const button = box.querySelector('.btn');
      button.disabled = true;
      put(button, say(t, 'checking'));
      try {
        const res = await check({ token, role: 'read' });
        if (!here() || view !== was) return;
        readToken = token;
        checkedZones = res.zones || [];
        selectedIDs = checkedZones.map((z) => z.id);
        missing = res.missing || [];
        wafZoneID = selectedIDs[0] || '';
      } catch (err) {
        console.warn(err);
        if (here() && view === was) show(was, words(err.code));
        return;
      }
      show('zones');
      return;
    }

    if (was === 'zones') {
      selectedIDs = readFormZones(form);
      if (!selectedIDs.length) {
        show('zones', words('cf_no_zones'));
        return;
      }
      const p = readPass(form);
      if (p.error) { show('zones', p.error); return; }
      await savePayload({ read_token: readToken, zone_ids: selectedIDs, passphrase: p.passphrase }, was);
      return;
    }

    if (was === 'block') {
      const fd = new FormData(form);
      wafZoneID = String(fd.get('waf_zone_id') || selectedIDs[0] || '');
      const wafToken = String(fd.get('waf_token') || '').trim();
      const p = readPass(form);
      if (p.error) { show('block', p.error); return; }
      await savePayload({ read_token: readToken, zone_ids: selectedIDs, waf_token: wafToken, waf_zone_id: wafZoneID, passphrase: p.passphrase }, was);
      return;
    }

    if (was === 'remove') {
      const passphrase = String(new FormData(form).get('passphrase') || '');
      const button = box.querySelector('.btn');
      button.disabled = true;
      try {
        d = await send('cloudflare/remove', { passphrase });
      } catch (err) {
        console.warn(err);
        if (here() && view === was) show(was, words(err.code));
        return;
      }
      if (here() && view === was) box.close();
    }
  });

  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!view || !b) return;
    const act = b.dataset.act;
    if (act === 'close') box.close();
    else if (act === 'tryBlock') {
      if (trying) return;
      trying = true;
      trial = null;
      show('watch');
      const here = sameDialog(box);
      let out;
      try {
        const res = await fetch('/api/v1/cloudflare/try', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        out = await res.json();
      } catch {
        out = { code: 'offline' };
      }
      if (!here()) return;
      trying = false;
      if (view !== 'watch') return;
      if (out && typeof out.made === 'boolean') {
        trial = { made: Boolean(out.made), found: Boolean(out.found), removed: Boolean(out.removed) };
        show('watch', out.code ? words(out.code) : '');
      } else {
        show('watch', words(out?.code));
      }
    }
    else if (act === 'backWatch') show('watch');
    else if (act === 'backZones') show('zones');
    else if (act === 'askRemove') show('remove');
    else if (act === 'blockOnly') { // the vault has the token for reading
      checkedZones = d.cf_setup.zones;
      selectedIDs = checkedZones.map((z) => z.id);
      readToken = '';
      show('block');
    }
    else if (act === 'toBlock') {
      const form = box.querySelector('form');
      selectedIDs = readFormZones(form);
      if (!selectedIDs.length) { show('zones', words('cf_no_zones')); return; }
      const p = readPass(form);
      if (p.error) { show('zones', p.error); return; }
      if (p.passphrase) savedPass = p.passphrase;
      if (!selectedIDs.includes(wafZoneID)) wafZoneID = selectedIDs[0] || '';
      show('block');
    } else if (act === 'saveWatch') {
      const form = box.querySelector('form');
      const p = readPass(form);
      if (p.error) { show('block', p.error); return; }
      await savePayload({ read_token: readToken, zone_ids: selectedIDs, passphrase: p.passphrase }, 'block');
    }
  });

  return {
    open(nextT, nextD) {
      [t, d] = [nextT, nextD];
      readToken = '';
      savedPass = '';
      trial = null;
      trying = false;
      checkedZones = [];
      selectedIDs = [];
      missing = [];
      wafZoneID = d.cf_setup?.waf_zone_id || '';
      show('watch');
    },
  };
}
