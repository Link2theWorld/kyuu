// Ignoring an alert: for how long, and why.
import { sameDialog, showDialog } from './dialog.js';
import { fill } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  ignore: ['忽略', 'Ignore', '무시', '無視する'],
  ignoreAll: ['全部忽略', 'Ignore all', '모두 무시', 'すべて無視する'],
  why: ['为什么', 'Why', '이유', '理由'],
  meant: ['我故意这样设的', 'I set it up this way', '일부러 이렇게 설정함', '意図した設定'],
  false: ['误报', 'False alarm', '오탐', '誤検知'],
  until: ['忽略多久', 'For how long', '기간', '期間'],
  days: ['{n} 天', '{n} days', '{n}일', '{n} 日間'],
  always: ['一直', 'For good', '계속', 'ずっと'],
  worse: ['情况变糟时会重新提醒', 'It comes back when it gets worse', '상태가 나빠지면 다시 알립니다', '状況が悪化すると再び知らせます'],
};
const say = (t, key, v) => fill(T[key][t.at], v);

// ids are the alerts that the button is about.
export const ignoreButton = (t, d, ids, all = false) => (d.interactive
  ? html`<button class="btn small quiet" data-ignore="${ids.join(' ')}">${icon('silent', 18)}${say(t, all ? 'ignoreAll' : 'ignore')}</button>` : '');

// Asks, and sends the answer. words says why something failed.
export function askIgnore(t, box, ids, { send, words }) {
  const now = { reason: 'meant', days: '30' };
  const pick = (name, value, label, off) => html`<label class="cf-pick"><input type="radio" name="${name}" value="${value}"${now[name] === value ? ' checked' : ''}${off ? ' disabled' : ''}>${label}</label>`;
  function draw(failed = '') {
    // What a person wants to be so is looked at again: only a false alarm can be ignored for good.
    const meant = now.reason === 'meant';
    put(box, html`<form><h2>${say(t, ids.length > 1 ? 'ignoreAll' : 'ignore')}</h2>
      <section><fieldset><legend>${say(t, 'why')}</legend><div class="cf-picks">${pick('reason', 'meant', say(t, 'meant'))}${pick('reason', 'false', say(t, 'false'))}</div></fieldset>
      <fieldset><legend>${say(t, 'until')}</legend><div class="cf-picks">${['7', '30'].map((n) => pick('days', n, say(t, 'days', { n })))}${pick('days', '0', say(t, 'always'), meant)}</div></fieldset></section>
      <p class="muted">${say(t, 'worse')}</p>${failed ? html`<p class="bad" role="alert">${failed}</p>` : ''}
      <div><button class="btn">${say(t, 'ignore')}</button><button type="button" class="btn quiet" data-act="close">${t('cancel')}</button></div></form>`);
  }
  draw();
  showDialog(box, () => {});
  const here = sameDialog(box);
  const listen = () => {
    const f = box.querySelector('form');
    f.addEventListener('change', (e) => {
      now[e.target.name] = e.target.value;
      if (now.reason === 'meant' && now.days === '0') now.days = '30';
      const { name, value } = e.target;
      draw();
      listen();
      box.querySelector(`input[name="${name}"][value="${value}"]`)?.focus();
    });
    f.addEventListener('click', (e) => { if (e.target.closest('[data-act="close"]')) box.close(); });
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      f.querySelector('.btn').disabled = true;
      try {
        await send({ ids, reason: now.reason, days: Number(now.days) });
      } catch (err) {
        console.warn(err);
        if (!here()) return;
        draw(words(err.code));
        listen();
        return;
      }
      if (here()) box.close();
    });
  };
  listen();
}
