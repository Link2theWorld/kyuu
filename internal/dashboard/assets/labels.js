// What a person calls a server or a site, and at which company a server is.
import { fill } from './i18n.js';
import { html, put } from './html.js';
import { icon } from './icons.js';
import { PROVIDERS, hostName, logo } from './providers.js';

// UI copy. Each entry is [zh, en, ko, ja].
const T = {
  edit: ['改名', 'Rename', '이름 변경', '名前を変更'],
  rename: ['给 {id} 改名', 'Rename {id}', '{id} 이름 변경', '{id} の名前を変更'],
  name: ['名字', 'Name', '이름', '名前'],
  provider: ['在哪家买的', 'Hosted at', '서버 업체', '契約している会社'],
  auto: ['自动', 'Automatic', '자동', '自動'],
  save: ['保存', 'Save', '저장', '保存'],
};
const say = (t, key, v) => fill(T[key][t.at], v);

export const renameButton = (t, d, kind, id) => (d.interactive ? html`<button class="round" data-label="${kind}" data-id="${id}" aria-label="${say(t, 'edit')}">${icon('pen', 19)}<span>${say(t, 'edit')}</span></button>` : '');

// The dialog. send posts the change and shows the new data on the page. words says why something failed.
export function createLabels(box, { send, words }) {
  let t;
  let of; // the server or site, while the dialog is open for it

  const choice = (id, face, on) => html`<label class="host-pick"><input type="radio" name="provider" value="${id}"${on ? ' checked' : ''}>${face}</label>`;
  const hosts = (x) => html`<fieldset><legend>${say(t, 'provider')}</legend><div class="host-picks">
    ${choice('', html`<i>${icon('assets', 22)}</i><span>${say(t, 'auto')}</span>`, !x.provider_set)}
    ${PROVIDERS.map((id) => choice(id, html`<i><img src="${logo(id)}" alt=""></i><span>${hostName(t, id).replace(/([a-z])([A-Z])/g, '$1\u200b$2')}</span>`, x.provider_set && x.provider === id))}</div></fieldset>`;
  function draw(typed, failed) {
    put(box, html`<form><h2>${say(t, 'rename', { id: of.x.id })}</h2>
      <section><label><span>${say(t, 'name')}</span><input name="name" value="${typed}" placeholder="${of.x.id}" maxlength="40" autocomplete="off" spellcheck="false" autofocus></label>${of.kind === 'server' ? hosts(of.x) : ''}</section>
      ${failed ? html`<p class="bad" role="alert">${failed}</p>` : ''}<div><button class="btn">${say(t, 'save')}</button><button type="button" class="btn quiet" data-act="close">${t('cancel')}</button></div></form>`);
  }

  box.addEventListener('submit', async (e) => {
    if (!of) return;
    e.preventDefault();
    const mine = of;
    const { name, provider = '' } = Object.fromEntries(new FormData(e.target));
    box.querySelector('.btn').disabled = true;
    try {
      await send('labels', { kind: mine.kind, id: mine.x.id, name, provider });
    } catch (err) {
      console.warn(err);
      if (of !== mine) return;
      mine.x = { ...mine.x, provider, provider_set: provider !== '' };
      draw(name, words(err.code));
      return;
    }
    if (of === mine) box.close();
  });
  box.addEventListener('click', (e) => { if (of && e.target.closest('[data-act="close"]')) box.close(); });

  return {
    open(nextT, d, kind, id) {
      const x = d[kind === 'server' ? 'servers' : 'sites'].find((y) => y.id === id);
      if (!x) return;
      t = nextT;
      of = { kind, x };
      draw(x.name || '');
      box.showModal();
      box.onclose = () => { of = undefined; };
      box.querySelector('[autofocus]').select();
    },
  };
}
