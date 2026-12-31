// The rank, the picture to keep or share, and the leaderboard on the map.
import { TEXT } from './copy.js';
import { html } from '../html.js';
import { saved } from '../page.js';
import { art, t, tx } from './stage.js';

const STEPS = [1, 2, 3, 4, 5];
// Where the next fact for each rank is earned in the console: the pages in app.js.
const NEXT = {
  0: [() => TEXT.next1, 'overview'],
  1: [() => TEXT.next2, 'alerts'],
  2: [() => TEXT.next3, 'assets'],
  3: [() => TEXT.next4, 'intrusions'],
  4: [() => TEXT.next5, 'protection'],
};
export const rankOf = (r) => Math.max(0, Math.min(5, Math.trunc(Number(r?.rank) || 0)));

// The browser offers it only to pages of this computer and to https.
const canCopyImage = () => Boolean(globalThis.navigator?.clipboard?.write && globalThis.ClipboardItem);

export function recordSection(r) {
  if (!r) return html``;
  const rank = rankOf(r);
  const next = NEXT[rank];
  return html`<section class="record card" aria-labelledby="record-title">
    <div class="record-head">
      <div class="record-title${rank ? '' : ' none'}">${art('trophy')}
        <h2 id="record-title">${tx(TEXT.recordTitle)}</h2>
        <p class="record-rank">${tx(TEXT.rankNames[rank])}</p>
      </div>
      <dl class="record-nums">
        <div><dt>${tx(TEXT.statFixed)}</dt><dd class="num">${r.fixed || 0}</dd></div>
        <div><dt>${t('decoys')}</dt><dd class="num">${r.decoys || 0}</dd></div>
        <div><dt>${tx(TEXT.statCaught)}</dt><dd class="num">${r.caught || 0}</dd></div>
        <div><dt>${tx(TEXT.statReported)}</dt><dd class="num">${r.reported || 0}</dd></div>
      </dl>
    </div>
    <ol class="r-steps">${STEPS.map((n) => html`<li class="${n <= rank ? 'on' : ''}"${n === rank ? html` aria-current="step"` : ''}><b class="num">${n}</b><span>${tx(TEXT.rankNames[n])}</span></li>`)}</ol>
    <div class="record-next"><p>${next ? tx(next[0]()) : tx(TEXT.allDone)}</p>${next ? html`<a class="g-link" href="/#${next[1]}">${tx(TEXT.openPage, { page: t(next[1]) })}</a>` : ''}</div>
    <div class="record-actions"><button class="btn small quiet" type="button" data-record-save>${tx(TEXT.saveImage)}</button>${canCopyImage() ? html`<button class="btn small quiet" type="button" data-record-copy>${tx(TEXT.copyImage)}</button>` : ''}</div>
    <p class="record-said muted" role="status"></p>
  </section>`;
}

// board is undefined until somebody asks for it, because it comes from the website of KYUU. The server sorts the rows.
export function boardSection(board, { mine = saved('kyuuBoardName'), value = mine || '', error = '', url = '', join = true } = {}) {
  const said = error ? html`<p class="board-msg" role="alert">${error}</p>` : '';
  if (!board?.open) {
    return html`<section class="board card" aria-labelledby="board-title"><h2 id="board-title">${tx(TEXT.boardTitle)}</h2>
      ${board ? html`<p class="muted">${tx(TEXT.boardClosed)}</p>` : html`<button class="btn small quiet" type="button" data-board>${tx(TEXT.boardOpen)}</button>`}${said}</section>`;
  }
  return html`<section class="board card" aria-labelledby="board-title">
    <h2 id="board-title">${tx(TEXT.boardTitle)}</h2>
    <div class="board-wrap"><table>
      <thead><tr><th scope="col" class="col-p">${tx(TEXT.placeCol)}</th><th scope="col">${tx(TEXT.nicknameLabel)}</th><th scope="col" class="col-n">${tx(TEXT.statCaught)}</th><th scope="col" class="col-n">${tx(TEXT.statReported)}</th></tr></thead>
      <tbody>${board.rows.map((row, i) => {
        const own = Boolean(mine) && row.name === mine;
        return html`<tr class="${own ? 'me' : ''}"><td class="num">${i + 1}</td><td class="board-name"><span>${row.name}</span>${own ? html`<span class="pill work">${tx(TEXT.meBadge)}</span>` : ''}</td><td class="num">${row.caught || 0}</td><td class="num">${row.reported || 0}</td></tr>`;
      })}</tbody>
    </table></div>
    ${join ? html`<form class="board-form" id="board-form">
      <div class="board-entry">
        <label for="board-name">${tx(TEXT.nicknameLabel)}</label>
        <div class="board-line"><input id="board-name" name="name" type="text" required autocomplete="off" value="${value}"><button class="btn" id="board-join" type="submit">${tx(TEXT.boardJoin)}</button></div>
      </div>
      <p class="board-facts muted">${tx(TEXT.boardFacts)}</p>
    </form>` : ''}
    ${said}
    ${url ? html`<p class="board-msg"><a class="g-link" href="${url}" target="_blank" rel="noopener noreferrer">${tx(TEXT.openFormLink)}</a></p>` : ''}
  </section>`;
}

/* ---------- The 1200 x 630 picture ---------- */
const PALETTE = {
  light: { bg: '#fff8f8', block: '#f5eced', ink: '#24191c', muted: '#564148', accent: '#b83a73', stepOff: '#eae0e1' },
  dark: { bg: '#292526', block: '#363132', ink: '#fff4f5', muted: '#dcbfc7', accent: '#f08bb6', stepOff: '#443f40' },
};
const FALLBACK_FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif';

function roundBox(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

// Shrinks a word until it fits its box, and caps the drawn width so nothing ever leaves the box.
function drawText(ctx, value, x, y, maxWidth, size, weight, color, family) {
  ctx.fillStyle = color;
  ctx.textAlign = 'left';
  for (let px = size; px >= 20; px -= 2) {
    ctx.font = `${weight} ${px}px ${family}`;
    if (ctx.measureText(value).width <= maxWidth) break;
  }
  ctx.fillText(value, x, y, maxWidth);
}

let birdReady;
const birdImage = () => (birdReady ||= new Promise((done) => {
  const img = new Image();
  img.onload = () => done(img);
  img.onerror = () => done(null);
  img.src = '/assets/kyuu-mark.png';
}));

export async function drawRecord(canvas, r) {
  canvas.width = 1200;
  canvas.height = 630;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('no 2d canvas');
  if (document.fonts?.ready) await document.fonts.ready;
  let family = FALLBACK_FONT;
  try {
    family = getComputedStyle(document.body).fontFamily || family;
  } catch {
    // The fallback stack already carries CJK fonts.
  }
  const p = document.documentElement.dataset.theme === 'dark' ? PALETTE.dark : PALETTE.light;
  const rank = rankOf(r);
  const rankName = TEXT.rankNames[rank][t.at];
  const nums = [
    [r.fixed || 0, TEXT.statFixed[t.at]],
    [r.decoys || 0, t('decoys')],
    [r.caught || 0, TEXT.statCaught[t.at]],
    [r.reported || 0, TEXT.statReported[t.at]],
  ];

  ctx.fillStyle = p.bg;
  ctx.fillRect(0, 0, 1200, 630);
  ctx.fillStyle = p.accent;
  ctx.fillRect(0, 0, 1200, 10);

  drawText(ctx, 'KYUU', 196, 118, 420, 46, 700, p.ink, family);
  drawText(ctx, TEXT.sinceLabel[t.at], 860, 82, 276, 22, 400, p.muted, family);
  drawText(ctx, String(r.since || ''), 860, 122, 276, 32, 700, p.ink, family);

  drawText(ctx, TEXT.rankNow[t.at], 64, 204, 600, 24, 400, p.muted, family);
  drawText(ctx, rankName, 64, 288, 1072, 78, 700, p.accent, family);
  for (let i = 0; i < 5; i++) {
    ctx.fillStyle = i < rank ? p.accent : p.stepOff;
    roundBox(ctx, 64 + i * 64, 314, 48, 10, 5);
    ctx.fill();
  }

  nums.forEach(([value, label], i) => {
    const x = 64 + i * 272;
    ctx.fillStyle = p.block;
    roundBox(ctx, x, 358, 256, 216, 22);
    ctx.fill();
    drawText(ctx, String(value), x + 24, 458, 208, 64, 700, p.ink, family);
    drawText(ctx, label, x + 24, 524, 208, 26, 600, p.muted, family);
  });

  const bird = await birdImage();
  if (bird) ctx.drawImage(bird, 64, 48, 112, 112);
  return canvas;
}

const toPng = (canvas) => new Promise((done, fail) => canvas.toBlob((b) => (b ? done(b) : fail(new Error('png failed'))), 'image/png'));

export async function saveImage(r) {
  const canvas = await drawRecord(document.createElement('canvas'), r);
  const blob = await toPng(canvas);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'kyuu-record.png';
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

export async function copyImage(r) {
  // Safari and the Mac app take the picture only when the write begins right at the click.
  await navigator.clipboard.write([new ClipboardItem({ 'image/png': drawRecord(document.createElement('canvas'), r).then(toPng) })]);
}
