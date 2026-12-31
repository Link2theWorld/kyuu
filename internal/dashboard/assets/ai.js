// Entering the API key of an AI provider. KYUU tries it before it keeps it in its vault.
import { sameDialog, showDialog } from './dialog.js';
import { fill } from './i18n.js';
import { html, put } from './html.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  title: ['API 密钥', 'API key', 'API 키', 'API キー'],
  kept: ['密钥加密存在运行 KYUU 的电脑上。', 'The key stays encrypted on the computer that runs KYUU.', '키는 KYUU를 실행하는 컴퓨터에 암호화되어 저장됩니다.', 'キーは KYUU を実行するコンピューターに暗号化して保存します。'],
  key: ['密钥', 'Key', '키', 'キー'],
  provider: ['服务商', 'Provider', '제공업체', 'プロバイダー'],
  auto: ['自动识别', 'Detect it from the key', '키로 자동 인식', 'キーから自動判別'],
  other: ['其他（兼容 OpenAI 的接口）', 'Another one (compatible with OpenAI)', '기타 (OpenAI 호환)', 'その他（OpenAI 互換）'],
  more: ['接口地址、模型和用量', 'Address, model and usage', '주소, 모델, 사용량', 'アドレス、モデル、使用量'],
  daily: ['每天最多用多少 token', 'Tokens a day at most', '하루 최대 토큰 수', '1 日の上限トークン数'],
  address: ['接口地址', 'Address of the API', 'API 주소', 'API のアドレス'],
  model: ['模型', 'Model', '모델', 'モデル'],
  usual: ['留空就用默认的', 'Empty for the usual one', '비워 두면 기본값', '空欄なら既定値'],
  save: ['保存', 'Save', '저장', '保存'],
  trying: ['正在试', 'Trying it', '확인 중', '確認中'],
  remove: ['删除密钥', 'Delete the key', '키 삭제', 'キーを削除'],
  enter: ['填 API 密钥', 'Enter an API key', 'API 키 입력', 'API キーを入力'],
  use: ['用 {name}', 'Use {name}', '{name} 사용', '{name} を使う'],
};
const say = (t, key, v) => fill(T[key][t.at], v);
const PROVIDERS = { anthropic: 'Anthropic', openai: 'OpenAI', gemini: 'Google Gemini', deepseek: 'DeepSeek' };
export const providerName = (id) => PROVIDERS[id] || '';

// The entry below the list of AIs, and what a new chat offers while no AI is in use.
export const keyItem = (t, d) => (d.takes_key ? [{ attr: html`data-apikey`, label: say(t, 'enter') }] : []);
export const offers = (t, d, name) => {
  if (d.engine !== 'rules') return '';
  const ready = d.engines.filter((e) => e.state === 'ready' || e.state === 'set');
  return html`${ready.map((e) => html`<button class="seg" data-engine="${e.id}">${say(t, 'use', { name: name(e.id) })}</button>`)}${d.takes_key && !ready.some((e) => e.state === 'set') ? html`<button class="seg" data-apikey>${say(t, 'enter')}</button>` : ''}`;
};

// The dialog. send posts a change and shows the new data on the page. words says why something failed.
export function createKeyForm(box, { send, words }) {
  let t;
  let own; // the entry of the API in the list of AIs
  let on = false; // the dialog belongs to this form
  let typed = {};

  function show(why = '') {
    const field = (name, rest) => html`<label><span>${say(t, name === 'base_url' ? 'address' : name)}</span><input name="${name}" value="${typed[name] || ''}" autocomplete="off" autocapitalize="off" spellcheck="false" ${rest}></label>`;
    const option = (id, label) => html`<option value="${id}"${typed.provider === id ? ' selected' : ''}>${label}</option>`;
    put(box, html`<form><h2>${say(t, 'title')}</h2><p class="muted">${say(t, 'kept')}</p>
      <section><label><span>${say(t, 'key')}</span><input name="key" type="password" autocomplete="off" required autofocus></label>
      <label><span>${say(t, 'provider')}</span><select name="provider">${option('', say(t, 'auto'))}${Object.entries(PROVIDERS).map(([id, name]) => option(id, name))}${option('openai_compatible', say(t, 'other'))}</select></label></section>
      <details${typed.provider === 'openai_compatible' || typed.base_url || typed.model || typed.daily ? ' open' : ''}><summary>${say(t, 'more')}</summary><section>${field('base_url', html`placeholder="api.example.com/v1" inputmode="url"`)}${field('model', html`placeholder="${say(t, 'usual')}"`)}${field('daily', html`type="number" min="1000" step="1000" placeholder="${own.daily || ''}"`)}</section></details>
      ${why ? html`<p class="bad" role="alert">${why}</p>` : ''}
      <div><button class="btn">${say(t, 'save')}</button>${own.own ? html`<button type="button" class="btn quiet" data-act="remove">${say(t, 'remove')}</button>` : ''}<button type="button" class="btn quiet" data-act="close">${t('cancel')}</button></div></form>`);
    if (!box.open) showDialog(box, () => { on = false; });
    on = true;
    box.querySelector('[autofocus]').focus();
  }
  async function change(body) {
    const button = box.querySelector('.btn');
    button.disabled = true;
    put(button, say(t, 'trying'));
    const here = sameDialog(box);
    try {
      await send('settings/api', body);
    } catch (err) {
      console.warn(err);
      if (here()) show(words(err.code));
      return;
    }
    if (here()) box.close();
  }
  box.addEventListener('submit', (e) => {
    if (!on) return;
    e.preventDefault();
    const { key, ...rest } = Object.fromEntries(new FormData(e.target));
    typed = rest;
    change({ ...rest, key, daily: Number(rest.daily) || 0 });
  });
  box.addEventListener('change', (e) => {
    if (on && e.target.name === 'provider' && e.target.value === 'openai_compatible') box.querySelector('details').open = true;
  });
  box.addEventListener('click', (e) => {
    const what = on && e.target.closest('button')?.dataset.act;
    if (what === 'close') box.close();
    else if (what === 'remove') change({ remove: true });
  });

  return {
    open(nextT, d) {
      t = nextT;
      own = d.engines.find((e) => e.id === 'api');
      typed = {};
      show();
    },
  };
}
