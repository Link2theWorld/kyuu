// What KYUU itself takes on the disk, how long its records stay, and the cleaning.
import { ask } from './blocking.js';
import { html } from './html.js';
import { fill } from './i18n.js';
import { api } from './page.js';
import { act, day, line, muted, pill, size } from './settings.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  used: ['占用 {size}', '{size} used', '{size} 사용', '使用量 {size}'],
  free: ['磁盘还剩 {free}，共 {total}', '{free} free of {total} on the disk', '디스크 {total} 중 {free} 남음', 'ディスクの空き {free}（全体 {total}）'],
  counting: ['正在算占用', 'Adding up the sizes', '사용량 계산 중', '使用量を計算中'],
  unread: ['没读到占用', 'The sizes could not be read', '사용량을 읽지 못했습니다', '使用量を読み取れませんでした'],
  's:records': ['记录', 'Records', '기록', '記録'],
  's:keys': ['钥匙和账本', 'Keys and ledger', '키와 감사 원장', '鍵と監査台帳'],
  's:evidence': ['取证和投诉', 'Evidence and reports', '증거와 신고', '証拠と通報'],
  's:backups': ['备份', 'Backups', '백업', 'バックアップ'],
  's:before': ['恢复前的旧数据', 'Data from before a restore', '복원 전 데이터', '復元前のデータ'],
  's:sites': ['网站改动', 'Website changes', '웹사이트 변경', 'サイトの変更'],
  's:intel': ['漏洞资料', 'Vulnerability data', '취약점 자료', '脆弱性データ'],
  's:logs': ['日志', 'Logs', '로그', 'ログ'],
  's:temp': ['临时文件', 'Temporary files', '임시 파일', '一時ファイル'],

  since: ['记录从 {day} 开始', 'Records since {day}', '{day}부터의 기록', '{day} からの記録'],
  keep: ['记录留多久', 'Keep records for', '기록 보관 기간', '記録の保存期間'],
  kept: ['记录留 {n} 天', 'Records stay for {n} days', '기록을 {n}일 보관', '記録を {n} 日保存'],
  days: ['{n} 天', '{n} days', '{n}일', '{n} 日'],
  keepSub: ['到期会删攻击记录、修好的告警、检查结果和小结。打开的告警、账本和累计次数一直留着。', 'After that, attack records, fixed alerts, check results and summaries are deleted. Open alerts, the ledger and the totals stay.', '기간이 지나면 공격 기록, 해결된 경고, 점검 결과, 요약을 삭제합니다. 열린 경고, 감사 원장, 누적 횟수는 남습니다.', '期限を過ぎると、攻撃の記録、解決済みのアラート、点検結果、まとめを削除します。未対応のアラート、監査台帳、累計は残ります。'],
  shorter: ['只留 {n} 天', 'Keep only {n} days', '{n}일만 보관', '{n} 日だけ残す'],
  loses: ['现在就会删掉这些，找不回来', 'These are deleted now and cannot be recovered', '지금 다음을 삭제하며 되돌릴 수 없습니다', '今すぐ次を削除します。元に戻せません'],
  losesNone: ['没有这么早的记录，现在不会删东西', 'No records are that old. Nothing is deleted now', '그만큼 오래된 기록이 없어 지금은 삭제하지 않습니다', 'それほど古い記録はなく、今は何も削除しません'],
  'w:traps': ['攻击记录 {n} 条', 'Attack records: {n}', '공격 기록 {n}건', '攻撃の記録 {n} 件'],
  'w:findings': ['修好的告警 {n} 条', 'Fixed alerts: {n}', '해결된 경고 {n}건', '解決済みのアラート {n} 件'],
  'w:facts': ['检查结果 {n} 项', 'Check results: {n}', '점검 결과 {n}건', '点検結果 {n} 件'],
  'w:blocks': ['结束的拦截 {n} 条', 'Ended blocks: {n}', '끝난 차단 {n}건', '終了した遮断 {n} 件'],
  'w:digests': ['小结 {n} 份', 'Summaries: {n}', '요약 {n}건', 'まとめ {n} 件'],
  'w:rest': ['其他旧记录 {n} 条', 'Other old records: {n}', '기타 오래된 기록 {n}건', 'その他の古い記録 {n} 件'],
  doShorter: ['删掉并保存', 'Delete and save', '삭제하고 저장', '削除して保存'],
  save: ['保存', 'Save', '저장', '保存'],

  clean: ['清理', 'Clean up', '정리', '整理'],
  cleanSub: ['约能清出 {size}，记录不动', 'Frees about {size}. Records stay', '약 {size} 확보, 기록은 그대로', '約 {size} を解放。記録はそのまま'],
  cleanNone: ['没有可清的', 'Nothing to clean up', '정리할 것이 없습니다', '整理するものはありません'],
  'c:temp': ['用剩的临时文件', 'Leftover temporary files', '남은 임시 파일', '残った一時ファイル'],
  'c:backup': ['已下载的备份', 'A backup that you downloaded', '내려받은 백업', 'ダウンロード済みのバックアップ'],
  'c:undo': ['不能再撤销的网站旧文件', 'Old website files that no undo needs', '되돌리기에 쓰이지 않는 웹사이트 옛 파일', '取り消しに使わないサイトの古いファイル'],
  'c:log': ['上一次的日志', 'The previous log', '이전 로그', '前回のログ'],
  'c:gaps': ['记录文件里的空隙', 'Empty space in the records file', '기록 파일의 빈 공간', '記録ファイルの空き領域'],
  cleaning: ['正在清理', 'Cleaning up', '정리 중', '整理中'],
  cleaned: ['清出了 {size}', '{size} freed', '{size} 확보', '{size} を解放'],
  needs: ['还要 {size} 空间', '{size} more space needed', '{size} 더 필요', 'あと {size} 必要'],
  dropOld: ['删掉这份旧数据', 'Delete this old data', '이 이전 데이터 삭제', 'この古いデータを削除'],
  dropOldSub: ['里面有恢复前的记录和钥匙，删了找不回来。', 'It holds the records and keys from before the restore. They cannot be recovered.', '복원 전의 기록과 키가 들어 있으며, 삭제하면 되돌릴 수 없습니다.', '復元前の記録と鍵が入っています。削除すると元に戻せません。'],
  diskLow: ['磁盘快满了，新的攻击可能记不下来', 'The disk is almost full. New attacks may not be recorded', '디스크가 거의 가득 찼습니다. 새 공격을 기록하지 못할 수 있습니다', 'ディスクの空きがわずかです。新しい攻撃を記録できないおそれがあります'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const total = (list) => list.reduce((n, x) => n + x.size, 0);
const many = (t, n) => new Intl.NumberFormat(t.lang.tag).format(n);

/* ---------- The sizes ---------- */
// They are not in home, where every new number would draw the page anew. The page asks for them when it shows them.
const FRESH = 10000;
let draw = () => {};
let use; // null when it cannot be read
let at = 0;
let asking;
let working = false; // a cleaning
let done; // what it came to
const forget = () => { [at, asking] = [0, undefined]; };
function look() {
  if (asking || Date.now() - at < FRESH) return;
  const mine = api('upkeep/space');
  asking = mine;
  const end = (next) => {
    if (asking !== mine) return;
    [use, at, asking] = [next, Date.now(), undefined];
    draw();
    if (next?.busy) setTimeout(() => { forget(); draw(); }, 2000);
  };
  mine.then(end, (e) => { console.warn(e); end(null); });
}

/* ---------- The part of the settings ---------- */
export function spaceState({ t }, u) {
  if (u.here) look();
  if (u.disk_low) return ['soon', say(t, 'diskLow')];
  return ['', u.here && use ? say(t, 'used', { size: size(t, total(use.parts)) }) : say(t, 'kept', { n: u.retention_days })];
}
export const diskLow = (t) => say(t, 'diskLow');

const KEEP = [30, 90, 180, 365];
export function spacePart(k, words) {
  const { t, d } = k;
  const u = d.upkeep;
  if (u.here) look();
  const low = u.disk_low && html`<p>${pill('soon', say(t, 'diskLow'))}</p>`;
  const sizes = u.here && html`<section class="card c12 space">${!use ? html`<h2>${say(t, use === null ? 'unread' : 'counting')}</h2>${low || ''}` : html`<div class="head"><h2>${say(t, 'used', { size: size(t, total(use.parts)) })}</h2>${use.disk.total ? html`<span class="legend">${say(t, 'free', { free: size(t, use.disk.free), total: size(t, use.disk.total) })}</span>` : ''}</div>${low || ''}
    <div class="split">${use.parts.map((p) => html`<i class="${p.kind}" data-grow="${p.size}" data-tip="${`${say(t, `s:${p.kind}`)} ${size(t, p.size)}`}"></i>`)}</div>
    <ul>${use.parts.map((p) => html`<li><i class="dot ${p.kind}"></i><span>${say(t, `s:${p.kind}`)}</span><b class="num">${size(t, p.size)}</b></li>`)}</ul>`}</section>`;
  const since = u.here && use?.since && say(t, 'since', { day: new Intl.DateTimeFormat(t.lang.tag, { dateStyle: 'long' }).format(new Date(use.since)) });
  const days = u.retention_days;
  const choices = [...new Set([...KEEP, days])].sort((a, b) => a - b); // kyuu.yaml can have another one
  const keep = line('db', say(t, 'keep'), html`${muted(say(t, 'keepSub'))}${muted(since)}`, html`<div class="segs">${choices.map((n) => html`<button class="seg" data-upkeep="keep:${n}" aria-pressed="${n === days}"${u.here ? '' : ' disabled'}>${say(t, 'days', { n })}</button>`)}</div>`);
  return html`${sizes || ''}${keep}${u.here && use ? html`${cleaning(k, words)}${use.before.map((b) => old(k, b))}` : ''}`;
}
function cleaning(k, words) {
  const { t } = k;
  const some = use.clean.length > 0;
  const kinds = some && html`<p class="legend">${use.clean.map((c) => html`<span>${say(t, `c:${c.kind}`)} <b>${size(t, c.size)}</b></span>`)}</p>`;
  const left = done?.left.map((x) => muted(`${say(t, `c:${x.kind}`)} · ${words(x.code)}${x.need ? ` ${say(t, 'needs', { size: size(t, x.need) })}` : ''}`));
  const result = done && html`${done.freed || !done.left.length ? html`<p>${pill('good', say(t, 'cleaned', { size: size(t, done.freed) }))}</p>` : ''}${left}`;
  const button = working ? pill('', say(t, 'cleaning'), true) : some && act(k, 'clean', say(t, 'clean'), 'btn', use.busy);
  return line('bin', say(t, 'clean'), html`${result || ''}${muted(say(t, some ? 'cleanSub' : 'cleanNone', { size: size(t, total(use.clean)) }))}${kinds || ''}`, button || '');
}
const old = (k, b) => line('archive', say(k.t, 's:before'), muted(`${day(k.t, b.at)} · ${size(k.t, b.size)}`), act(k, `dropold:${b.id}`, say(k.t, 'dropOld'), 'btn small quiet', use.busy || working));

/* ---------- What the buttons do ---------- */
// show draws the page, with a new home when there is one. The buttons get the copy and the home of the moment.
export function spaceButtons(box, { show, send }) {
  draw = () => show();
  // The question belongs to the page where it was asked, and another dialog may be open by now.
  const here = () => location.hash.startsWith('#settings/space') && !box.open;
  const sure = async (t, title, yes, body) => await ask(box, title, [['yes', yes], ['', t('cancel')]], body) === 'yes';
  const clean = async (body) => {
    working = true;
    done = undefined;
    show();
    let home;
    try {
      ({ home, ...done } = await api('upkeep/clean', body));
    } finally {
      working = false;
      forget();
      show(home);
    }
  };
  return {
    clean: () => clean({}),
    async dropold(id, t) {
      if (await sure(t, say(t, 'dropOld'), say(t, 'dropOld'), html`<p class="muted">${say(t, 'dropOldSub')}</p>`)) await clean({ before: id });
    },
    async keep(value, t, d) {
      const days = Number(value);
      if (days === d.upkeep.retention_days) return;
      if (days < d.upkeep.retention_days) {
        const { would } = await api('upkeep/retention', { days });
        if (!here()) return;
        const goes = Object.keys(would).filter((x) => would[x]);
        const body = html`<p class="muted">${say(t, goes.length ? 'loses' : 'losesNone')}</p>${goes.length ? html`<ul class="rows">${goes.map((x) => html`<li class="row">${say(t, `w:${x}`, { n: many(t, would[x]) })}</li>`)}</ul>` : ''}`;
        if (!await sure(t, say(t, 'shorter', { n: days }), say(t, goes.length ? 'doShorter' : 'save'), body)) return;
      }
      forget();
      await send('upkeep/retention', { days, sure: days < d.upkeep.retention_days });
    },
  };
}
