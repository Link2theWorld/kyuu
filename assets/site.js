const root = document.documentElement;
const shot = document.getElementById('shot');
let page = 'overview';

const draw = () => {
  if (shot) shot.src = `assets/console/${page}-${root.dataset.theme}.webp`;
};
if (root.dataset.theme === 'dark') draw();

document.getElementById('theme').addEventListener('click', () => {
  root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
  try { localStorage.kyuuSiteTheme = root.dataset.theme; } catch { /* storage blocked */ }
  draw();
});

// Arrow keys move between tabs, as in any tab list.
for (const list of document.querySelectorAll('[role="tablist"]')) {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const choose = (tab) => {
    for (const t of tabs) {
      t.setAttribute('aria-selected', String(t === tab));
      t.tabIndex = t === tab ? 0 : -1;
    }
    list.dispatchEvent(new CustomEvent('choose', { detail: tab }));
  };
  list.addEventListener('click', (e) => {
    const tab = e.target.closest('[role="tab"]');
    if (tab) choose(tab);
  });
  list.addEventListener('keydown', (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const next = tabs[(tabs.indexOf(e.target) + step + tabs.length) % tabs.length];
    choose(next);
    next.focus();
  });
}

document.getElementById('pages')?.addEventListener('choose', ({ detail: tab }) => {
  page = tab.dataset.page;
  draw();
  shot.alt = `KYUU web console, ${tab.textContent} page`;
  document.getElementById('caption').textContent = tab.dataset.caption;
  document.getElementById('start').textContent = tab.dataset.run;
});

const code = document.getElementById('code');
document.getElementById('commands')?.addEventListener('choose', ({ detail: tab }) => {
  code.textContent = document.getElementById(tab.dataset.from).content.textContent.trim();
});
document.getElementById('copy')?.addEventListener('click', async (e) => {
  const b = e.currentTarget;
  await navigator.clipboard.writeText(code.textContent);
  b.textContent = 'Copied';
  setTimeout(() => { b.textContent = 'Copy'; }, 1400);
});
