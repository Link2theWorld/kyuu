// The page to sign in. It stands at the address that the person opened, and gives way to it.
import { makeT } from './i18n.js';
import { html, put } from './html.js';
import { mark } from './icons.js';
import { firstLang, firstTheme, languages, saved, themes } from './page.js';

const $ = (id) => document.getElementById(id);
const asks = document.body.dataset.signIn === 'token';
let t = makeT(firstLang());
let theme = firstTheme();
let open = false;
let failed; // of the last try: a key of the copy and its values

function draw() {
  const typed = $('token')?.value || '';
  document.documentElement.lang = t.lang.tag;
  document.documentElement.dataset.theme = theme;
  document.title = `${t('signInTitle')} · KYUU`;
  put($('top'), html`${languages(t, open)}${themes(t, theme)}`);
  put($('page'), asks
    ? html`<form class="card">${mark(44)}<h1>${t('signInTitle')}</h1>
      <label>${t('token')}<input id="token" type="password" autocomplete="current-password" autocapitalize="none" spellcheck="false" required aria-describedby="why"></label>
      <p class="bad" id="why" role="alert">${failed ? t(...failed) : ''}</p><button class="btn">${t('signInGo')}</button></form>`
    : html`<section class="card">${mark(44)}<h1>${t('onlyHere')}</h1><p class="muted">${t('needsToken')}</p>${document.body.dataset.signIn === 'shell' && html`<p class="muted">${t('tunnelShell')}</p>`}</section>`);
  if (asks) $('token').value = typed;
}
function say(...why) {
  failed = why;
  $('why').textContent = t(...why);
}

document.addEventListener('click', (e) => {
  const k = e.target.closest('button')?.dataset || {};
  const was = open;
  open = k.menu === 'lang' && !was;
  if (k.lang) t = makeT(saved('kyuuLang', k.lang));
  else if ('themeToggle' in k) theme = saved('kyuuTheme', theme === 'dark' ? 'light' : 'dark');
  if (k.lang || 'themeToggle' in k || was !== open) draw();
});
document.addEventListener('submit', async (e) => {
  e.preventDefault();
  const button = e.target.querySelector('.btn');
  if (button.disabled) return;
  button.disabled = true;
  let pause = 0;
  try {
    const res = await fetch('/api/v1/session', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: $('token').value }) });
    if (res.ok) { location.reload(); return; }
    const out = await res.json();
    pause = out.seconds || 0;
    if (pause) say('tooOften', { n: pause });
    else say(res.status === 403 ? 'proxyHost' : 'wrongToken');
  } catch {
    say('offline');
  }
  setTimeout(() => { for (const b of document.querySelectorAll('form .btn')) b.disabled = false; }, pause * 1000);
  $('token').select();
});

draw();
$('token')?.focus();
