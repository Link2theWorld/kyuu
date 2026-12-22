import { COMPANY, LEVELS, PROBLEMS, HOSTS, DOORS, UPSTAIRS } from './levels.js';

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const still = matchMedia('(prefers-reduced-motion: reduce)');
const wait = (ms) => new Promise((r) => setTimeout(r, still.matches ? Math.min(ms, 200) : ms));

/* ---------- Saved progress ---------- */
const KEY = 'kyuuLevels';
let save = JSON.parse(localStorage.getItem(KEY) || '{"best":{}}');
const store = () => localStorage.setItem(KEY, JSON.stringify(save));
const cleared = () => LEVELS.filter((l) => save.best[l.n]).length;

/* ---------- Icons: same 24 grid and stroke as the console ---------- */
const P = {
  heart: '<path d="M12 20s-7.500-4.600-7.500-10.200A4.300 4.300 0 0 1 12 7a4.300 4.300 0 0 1 7.500 2.800C19.500 15.400 12 20 12 20z"/>',
  pulse: '<path d="M3 12h4l2.500-6 4.500 12 2.500-6H21"/>',
  door: '<path d="M6 20.500V6a2.500 2.500 0 0 1 2.500-2.500h7A2.500 2.500 0 0 1 18 6v14.500M3.500 20.500h17M14.500 12.500h.01"/>',
  key: '<circle cx="8" cy="15.500" r="4"/><path d="M11 12.500l8-8M16 7.500l2.500 2.500"/>',
  file: '<path d="M7 3.500h7l4.500 4.500v12.500H7z"/><path d="M13.500 3.500V8.500h5"/><circle cx="11.500" cy="14" r="1.700"/><path d="M13.200 14h3"/>',
  person: '<circle cx="12" cy="8.500" r="4"/><path d="M4.500 20c1-4 4-6 7.500-6s6.500 2 7.500 6"/>',
  thief: '<path d="M12 3C8.300 3 6.500 5.800 6.500 9.200c0 1.600.400 3 1.200 4C5.500 14.300 4 16.500 4 20.500h16c0-4-1.500-6.200-3.700-7.300.800-1 1.200-2.400 1.200-4C17.500 5.800 15.700 3 12 3z"/><path d="M8.800 8.500h6.400v1.300a1.500 1.500 0 0 1-2.800.600h-.800a1.500 1.500 0 0 1-2.800-.600z" fill="currentColor"/>',
  guest: '<circle cx="9.500" cy="7" r="3.500"/><path d="M3.500 20c.500-4.500 3-7 6-7 1.500 0 2.800.500 3.800 1.500"/><path d="M13.500 15.500h7l-.600 5h-5.800zM15.500 15.500v-1a1.500 1.500 0 0 1 3 0v1"/>',
  wrench: '<path d="M14.500 9.500a4.500 4.500 0 0 1 5.500-5l-2.700 2.700 2 2L22 6.500a4.500 4.500 0 0 1-6 5.300L8.300 19.500a2 2 0 0 1-2.900-2.900l7.700-7.700"/>',
  db: '<ellipse cx="12" cy="6.500" rx="7" ry="3"/><path d="M5 6.500v11c0 1.700 3.100 3 7 3s7-1.300 7-3v-11M5 12c0 1.700 3.100 3 7 3s7-1.300 7-3"/>',
  code: '<path d="M8.500 7.500L4 12l4.500 4.500M15.500 7.500L20 12l-4.500 4.500"/>',
  box: '<path d="M12 3.500l7.500 4v9l-7.500 4-7.500-4v-9z"/><path d="M4.500 7.500l7.500 4 7.500-4M12 11.500v9"/>',
  web: '<rect x="3.500" y="5" width="17" height="14" rx="2.500"/><path d="M3.500 9.500h17"/>',
  home: '<path d="M4 11.500L12 4.500l8 7M6 10v10h12V10"/>',
  lock: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V8a3.500 3.500 0 0 1 7 0v3"/>',
  check: '<path d="M5 12.500l4.500 4.500L19 7.500"/>',
  chev: '<path d="M9.500 6l6 6-6 6"/>',
  undo: '<path d="M8.500 5L4.500 9l4 4"/><path d="M4.500 9H14a5 5 0 0 1 0 10h-4"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.600 5.600L7 7M17 17l1.400 1.400M18.400 5.600L17 7M7 17l-1.400 1.400"/>',
  moon: '<path d="M19.500 14A8 8 0 0 1 10 4.500a8 8 0 1 0 9.500 9.500z"/>',
};
const icon = (n, s = 22, w = 1.8) =>
  `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[n]}</svg>`;
const hearts = (n, size = 22) =>
  `<span class="hearts" role="img" aria-label="${n} 颗心，满分 3 颗">${[1, 2, 3].map((i) => `<i class="${i <= n ? 'on' : ''}">${icon('heart', size, 2)}</i>`).join('')}</span>`;

/* ---------- Brand ---------- */
const logo = '<img src="kyuu-mark.png" width="38" height="38" alt=""><span class="word" role="img" aria-label="KYUU"></span>';
// The KYUU bird fills with colour, one fifth per cleared level.
const bird = (n) =>
  `<span class="bird" role="img" aria-label="已完成 ${n} 关，共 ${LEVELS.length} 关" data-fill="${n}"><img src="kyuu-mark.png" alt=""><img src="kyuu-mark.png" alt=""></span>`;
const fill = (el, n) => el.style.setProperty('--fill', n ? 8.6 + (82.8 * n) / LEVELS.length : 0);

/* ---------- Heartbeat line: flat until the level before it is cleared ---------- */
const FLAT = ['M0 20H100', 'M20 0V100'];
const BEAT = ['M0 20H32L39 20L45 5L53 36L59 13L63 20H100', 'M20 0V32L20 39L35 45L4 53L27 59L20 63V100'];
const beatLine = (on) =>
  ['h', 'v'].map((dir, i) => `<svg class="beatline ${dir}${on ? ' on' : ''}" viewBox="${i ? '0 0 40 100' : '0 0 100 40'}" preserveAspectRatio="none" fill="none" aria-hidden="true"><path d="${(on ? BEAT : FLAT)[i]}"${on ? ` stroke="url(#ribbon${i})"` : ''} vector-effect="non-scaling-stroke"/></svg>`).join('');

/* ---------- Scene pieces ---------- */
const FIXED_BY = { 1: ['cdd284b2'], 2: ['6c6ffcf2'] };
const roof = (h) => `<svg class="roof" viewBox="0 0 100 ${h}" preserveAspectRatio="none" aria-hidden="true"><path d="M5 ${h - 3}L50 4L95 ${h - 3}Z"/></svg>`;
const house = (id, lit, fixed = []) => {
  const list = PROBLEMS.filter((p) => p.host === id);
  const wins = Array.from({ length: 6 }, (_, i) => {
    const p = list[i];
    if (!p || fixed.includes(p.id)) return '<span class="win"></span>';
    return lit ? `<span class="win lit">${icon(p.icon)}</span>` : `<button class="win" data-p="${p.id}" disabled aria-label="${p.t}">${icon(p.icon)}</button>`;
  });
  return `<div class="house3" data-host="${id}">${roof(30)}<div class="body"><div class="wins">${wins.join('')}</div><b class="mono">${id}</b><div class="tiny" aria-hidden="true">${'<i></i>'.repeat(HOSTS[id])}</div></div></div>`;
};
const town = (lit, fixed) => `<div class="town">${Object.keys(HOSTS).map((h) => house(h, lit, fixed)).join('')}</div>`;
const frame = (l, scene) => {
  $('#page').innerHTML = `<div class="lv-head"><h1>第 ${l.n} 关<span>${l.name}</span></h1><p>${l.goal}</p><div id="hearts">${hearts(3)}</div></div>
    <div class="play"><div class="scene">${scene}<div class="ground road" id="road"></div></div><div class="panel" id="panel" aria-live="polite"></div></div>`;
};
const say = (html) => {
  const panel = $('#panel');
  panel.innerHTML = html;
  if (!still.matches) panel.animate([{ opacity: .3 }, { opacity: 1 }], { duration: 160 });
};
const setHearts = (n) => { $('#hearts').innerHTML = hearts(n); };
const shake = (el) => {
  if (!still.matches) el.animate([0, -7, 6, -4, 3, 0].map((x) => ({ transform: `translateX(${x}px)` })), { duration: 340 });
};

/* ---------- People on the road ---------- */
const person = (kind) => {
  const el = document.createElement('span');
  el.className = `walker ${kind}`;
  el.innerHTML = `<i>${icon(kind === 'bad' ? 'thief' : 'guest', 28)}</i><small>${kind === 'bad' ? '攻击者' : '客人'}</small>`;
  $('#road').append(el);
  return el;
};
const spot = (target) => {
  const a = $('#road').getBoundingClientRect();
  const b = target.getBoundingClientRect();
  return b.left + b.width / 2 - a.left - 26;
};
const move = async (el, to, ms = 380) => {
  const from = el.dataset.at || 'translateX(-90px)';
  el.dataset.at = to;
  el.classList.add('walk');
  await el.animate([{ transform: from }, { transform: to }], { duration: still.matches ? 1 : ms, easing: 'cubic-bezier(.4,0,.3,1)', fill: 'forwards' }).finished;
  el.classList.remove('walk');
};
const goTo = (el, x, ms) => move(el, `translateX(${x}px)`, ms);
const enter = async (el, x) => { await move(el, `translate(${x}px, -92px) scale(.5)`, 300); el.classList.add('gone'); };
const flee = async (el) => { el.classList.add('gone'); await goTo(el, -90, 420); };

/* ---------- Day and night ---------- */
const myTheme = () => (localStorage.kyuuTheme === 'dark' ? 'dark' : 'light');
const sky = (night) => {
  document.body.toggleAttribute('data-night', night);
  const theme = night ? 'dark' : myTheme();
  const root = document.documentElement;
  if (root.dataset.theme === theme) return;
  const set = () => { root.dataset.theme = theme; };
  if (document.startViewTransition && !still.matches) document.startViewTransition(set);
  else set();
};

function top(where) {
  const dark = myTheme() === 'dark';
  $('#top').innerHTML = `<a class="logo" href="${where === 'start' ? location.pathname : '#map'}">${logo}</a>
    ${where === 'level' ? '<a class="g-link" href="#map">关卡地图</a>' : ''}
    ${where === 'map' ? `<button class="g-link" data-reset>${icon('undo', 18)}从头再玩</button>` : ''}
    ${where === 'start' ? '' : '<a class="g-link" href="../web-console/">普通模式</a>'}
    <button class="round" data-theme-toggle aria-label="深浅色">${icon(dark ? 'sun' : 'moon', 20)}</button>`;
}

/* ---------- Screens ---------- */
let run = 0; // Bumped on every screen change, so a running animation from the old screen stops.

function start() {
  top('start');
  $('#page').innerHTML = `<section class="g-start"><h1>今晚有人要来</h1><p>三台服务器刚归你管。守住它们，顺便学会 KYUU。</p>
    <div class="acts"><button class="btn" data-mode="play">开始闯关</button><a class="btn quiet" href="../web-console/" data-mode="plain">直接进控制台</a></div></section>
    <div class="scene"><img class="perch" src="kyuu-mark.png" alt="">${town(true)}<div class="ground"></div></div>`;
}

function map() {
  top('map');
  const done = cleared();
  const now = COMPANY[done];
  const items = LEVELS.map((l, i) => {
    const best = save.best[l.n];
    const next = i === done;
    const state = best ? 'done' : next && l.built ? 'open' : 'shut';
    const foot = best
      ? `${hearts(best, 18)}<a class="g-link" href="#level-${l.n}">再玩一次</a>`
      : next && l.built ? `<a class="btn small" href="#level-${l.n}">${done ? '接着玩' : '开始'}</a>` : `<span class="muted">${next ? '设计中' : '未解锁'}</span>`;
    return `<li class="${state}">${beatLine(Boolean(best))}<i class="node">${icon(state === 'shut' ? 'lock' : l.icon, 30)}</i><div><h2>${l.name}</h2><p>${best ? l.learn : l.goal}</p><div class="foot">${foot}</div></div></li>`;
  });
  $('#page').innerHTML = `<section class="g-map"><div class="map-head">${bird(done)}<div><h1>三台服务器归你管了</h1><p>${now.news}</p></div>
    <dl><div><dt>安全分</dt><dd class="num">${now.score}</dd></div><div><dt>问题</dt><dd class="num">${now.problems}</dd></div></dl></div>
    <ol class="path">${items.join('')}<li class="end"><i class="node">${icon('home', 30)}</i><div><h2>接入你的服务器</h2><p>拿到第一份真实体检报告</p></div></li></ol></section>
    <div class="scene small">${town(true, LEVELS.slice(0, done).flatMap((l) => FIXED_BY[l.n]))}<div class="ground"></div></div>`;
  fill($('.bird'), done);
}

/* Level 1: the attacker is on the street. Find the one problem he will use before he gets there. */
function level1(me) {
  const l = LEVELS[0];
  const s = { left: 3, out: false, used: false, pick: null, tried: new Set() };
  const by = (id) => PROBLEMS.find((p) => p.id === id);
  const target = () => $('[data-host="host-02"]');
  frame(l, town(false));
  say('<h2>天快黑了。<br>先给三台服务器做个体检。</h2><button class="btn" data-act="scan">开始体检</button>');
  let thief;

  const matches = (p) => (!s.out || p.out) && (!s.used || p.used);
  const paint = () => {
    for (const w of $$('[data-p]')) {
      const p = by(w.dataset.p);
      w.classList.toggle('dim', !matches(p));
      w.classList.toggle('tried', s.tried.has(p.id));
      w.setAttribute('aria-pressed', s.pick === p.id);
    }
  };
  const lens = (k, ic, name, n, off) => `<button class="lens" data-act="${k}" aria-pressed="${s[k]}"${off ? ' disabled' : ''}>${icon(s[k] ? 'check' : ic, 20, 2)}<span>${name}</span><b class="num">${n}</b></button>`;
  const fact = (yes, a, b) => `<li class="pill ${yes ? 'now' : ''}">${yes ? a : b}</li>`;
  const ask = (note = '') => {
    const lit = PROBLEMS.filter((p) => !s.tried.has(p.id));
    const p = s.pick && by(s.pick);
    const n = lit.filter(matches).length;
    say(`<h2>${n === 1 ? '只剩这一个了。' : `<span class="num">${n}</span> 个问题，先修哪个？`}</h2>
      ${note ? `<p class="note">${note}</p>` : s.out ? '' : '<p>攻击者已经上街了，只来得及修一个。</p>'}
      <div class="lenses">${lens('out', 'door', '他在街上碰得到的', lit.filter((x) => x.out).length)}${lens('used', 'thief', '黑客正在用的', lit.filter((x) => x.used).length, !s.out)}</div>
      ${p ? `<div class="case"><h3>${p.t}</h3><ul>${fact(p.out, '外面碰得到', '外面碰不到')}${fact(p.used, '黑客正在用', '黑客没在用')}</ul>${s.tried.has(p.id) ? '' : '<button class="btn small" data-act="fix">就修这个</button>'}</div>` : '<p class="muted">点一扇亮着的窗。</p>'}`);
    paint();
  };
  const freeze = (on) => { for (const w of $$('[data-p]')) w.disabled = on; };
  // Two steps along the road, then he is at the door.
  const step = () => {
    const a = spot($('[data-host="host-01"]'));
    return s.left === 2 ? a : (a + spot(target())) / 2;
  };

  return {
    async act(k) {
      if (k === 'scan') {
        say('<h2>体检中</h2><p class="count"><b class="num" id="found">0</b> 个问题</p>');
        let found = 0;
        for (const w of $$('[data-p]')) {
          await wait(65);
          if (me !== run) return;
          w.classList.add('lit');
          $('#found').textContent = ++found;
        }
        thief = person('bad');
        goTo(thief, 10, 500);
        await wait(350);
        if (me !== run) return;
        freeze(false);
        ask();
      } else if (k === 'out' || k === 'used') {
        s[k] = !s[k];
        if (!s.out) s.used = false;
        if (s.pick && !matches(by(s.pick))) s.pick = null;
        ask();
        $(`[data-act="${k}"]`).focus({ preventScroll: true });
      } else if (k === 'again') {
        Object.assign(s, { left: 3, out: false, used: false, pick: null });
        s.tried.clear();
        setHearts(3);
        target().classList.remove('raid');
        thief.remove();
        thief = person('bad');
        goTo(thief, 10);
        freeze(false);
        ask();
      } else if (k === 'fix') {
        const p = by(s.pick);
        s.pick = null;
        if (!p.used) {
          s.tried.add(p.id);
          setHearts(--s.left);
          if (s.left) {
            goTo(thief, step());
            return ask(`${p.no}<b>他又近了一步。</b>`);
          }
          freeze(true);
          paint();
          const x = spot(target());
          await goTo(thief, x);
          await enter(thief, x);
          if (me !== run) return;
          target().classList.add('raid');
          shake(target());
          return say('<h2>他从 Jenkins 的漏洞进来了。</h2><p>他碰得到，又正在用的，最先出事。</p><button class="btn" data-act="again">再来一次</button>');
        }
        freeze(true);
        paint();
        const w = $(`[data-p="${p.id}"]`);
        w.classList.add('fixed');
        w.innerHTML = icon('check', 28, 2.6);
        say('<h2>Jenkins 升级好了。<br>看他还进不进得来。</h2>');
        await goTo(thief, spot(target()), 520);
        if (me !== run) return;
        shake(thief.firstChild);
        await wait(360);
        await flee(thief);
        if (me === run) win(l, s.left);
      }
    },
    pick(id) { s.pick = s.pick === id ? null : id; ask(); },
  };
}

/* Level 2: knock as the attacker at night, then close doors in the morning, then watch who gets in. */
function level2(me) {
  const l = LEVELS[1];
  const s = { left: 3, night: true, known: new Set(), shut: new Set(), busy: false };
  const gate = (id) => $(`[data-door="${id}"]`);
  frame(l, `<div class="big-house">${roof(16)}<div class="body"><b class="mono">host-02</b><div class="up" id="up"></div>
    <div class="doors2">${DOORS.map((d) => `<button class="gate" data-door="${d.id}"><b></b><small></small><span class="frame"><span class="in">${icon(d.icon, 30)}</span><span class="leaf"><i class="num">${d.port}</i></span></span></button>`).join('')}</div></div></div>`);

  const paint = () => {
    const inside = [...UPSTAIRS, ...DOORS.filter((d) => s.shut.has(d.id)).map((d) => ({ ...d, moved: true }))];
    $('#up').innerHTML = s.night
      ? UPSTAIRS.map(() => '<span class="room2 dark"></span>').join('')
      : `<span class="up-name">仅内部可用</span>${inside.map((u) => `<span class="room2${u.moved ? ' moved' : ''}">${icon(u.icon, 18)}${u.name}</span>`).join('')}`;
    for (const d of DOORS) {
      const known = s.known.has(d.id);
      const open = s.night ? known : !s.shut.has(d.id);
      const g = gate(d.id);
      const state = s.night ? (known ? '敲开了' : '敲门') : open ? '对外开放' : '已关上';
      g.className = `gate${open ? ' open' : ''}${s.night && !known ? ' ask' : ''}`;
      g.setAttribute('aria-label', `${known ? d.name : `端口 ${d.port}`}，${state}`);
      $('b', g).textContent = known ? d.name : '?';
      $('small', g).textContent = state;
    }
  };
  const knockText = (d) =>
    say(`<h2>天黑了，你是攻击者。<br>把每扇门都敲一遍。</h2>${d ? `<p class="note${d.id === 'web' ? ' calm' : ''}">${d.knock}</p>` : ''}
      ${s.known.size === DOORS.length ? '<button class="btn" data-act="day">天亮，换回自己</button>' : `<p class="muted num">敲开 ${s.known.size} / ${DOORS.length}</p>`}`);
  const dayText = (note = '') =>
    say(`<h2>哪些门该关？<br>官网要照常营业。</h2>${note ? `<p class="note">${note}</p>` : ''}
      <ul class="who">${DOORS.map((d) => `<li>${icon(d.icon, 20)}<b>${d.name}</b><span class="muted">${d.who}</span></li>`).join('')}</ul>
      <p class="muted">点一下门，就能开或关。</p><button class="btn" data-act="check">开门营业</button>`);

  sky(true);
  paint();
  knockText();
  let thief = person('bad');
  goTo(thief, 10, 500);

  async function visit(kind, id, delay) {
    await wait(delay);
    if (me !== run) return;
    const el = person(kind);
    const x = spot(gate(id));
    await goTo(el, x, 640);
    if (me !== run) return;
    const open = !s.shut.has(id);
    gate(id).classList.add((kind === 'good') === open ? 'fine' : 'bad');
    if (open) await enter(el, x);
    else {
      shake(gate(id));
      await wait(260);
      await flee(el);
    }
    el.remove();
  }

  return {
    async door(id) {
      if (s.busy) return;
      if (s.night) {
        if (s.known.has(id)) return;
        s.busy = true;
        await goTo(thief, spot(gate(id)), 260);
        if (me !== run) return;
        s.known.add(id);
        s.busy = false;
        paint();
        knockText(DOORS.find((d) => d.id === id));
      } else {
        s.shut.has(id) ? s.shut.delete(id) : s.shut.add(id);
        paint();
      }
    },
    async act(k) {
      if (k === 'day') {
        thief.remove();
        s.night = false;
        sky(false);
        paint();
        dayText();
      } else if (k === 'check' && !s.busy) {
        s.busy = true;
        say('<h2>看看今天谁进得来。</h2>');
        await Promise.all([visit('good', 'web', 0), visit('bad', 'redis', 220), visit('bad', 'jenkins', 440)]);
        if (me !== run) return;
        await wait(250);
        if (me !== run) return;
        s.busy = false;
        const wrong = [
          s.shut.has('web') && '官网关了，客人进不来。',
          !s.shut.has('redis') && '他从 Redis 进来了，那里没有密码。',
          !s.shut.has('jenkins') && '他在 Jenkins 里试密码。客人不用这扇门。',
        ].filter(Boolean);
        if (!wrong.length) return win(l, s.left);
        s.left = Math.max(1, s.left - 1);
        setHearts(s.left);
        paint();
        dayText(wrong.join('<br>'));
        $('[data-act="check"]').focus({ preventScroll: true });
      }
    },
  };
}

/* ---------- Level cleared ---------- */
function win(l, left) {
  save.best[l.n] = Math.max(left, save.best[l.n] || 0);
  store();
  const [from, to] = [COMPANY[l.n - 1][l.stat], COMPANY[l.n][l.stat]];
  const dlg = $('#clear');
  dlg.innerHTML = `${bird(l.n)}<h2 id="clear-title">${l.title}</h2>${hearts(left, 34)}
    <p class="learn">${l.learn}</p>
    <dl><div><dt>${l.stat === 'score' ? '安全分' : '问题'}</dt><dd class="num">${from}${icon('chev', 18, 2.4)}<b>${to}</b></dd></div><div><dt>在你自己的服务器上</dt><dd class="use">${l.use}</dd></div></dl>
    <p class="hook">${l.hook}</p>
    <div class="acts">${l.next ? `<a class="btn" href="#level-${l.n + 1}">${l.next}</a><a class="btn quiet" href="#map">回地图</a>` : '<a class="btn" href="#map">回地图</a>'}</div>`;
  fill($('.bird', dlg), l.n - 1);
  dlg.showModal();
  requestAnimationFrame(() => requestAnimationFrame(() => fill($('.bird', dlg), l.n)));
}

/* ---------- Routing and events ---------- */
let game = null;
function go() {
  run += 1;
  game = null;
  if ($('#clear').open) $('#clear').close();
  document.body.removeAttribute('data-night');
  document.documentElement.dataset.theme = myTheme();
  const n = Number(location.hash.match(/^#level-(\d)$/)?.[1]);
  const l = LEVELS.find((x) => x.n === n);
  if (l?.built && n <= cleared() + 1) {
    document.body.dataset.screen = 'level';
    top('level');
    game = (n === 1 ? level1 : level2)(run);
  } else if (l || location.hash === '#map' || save.mode) {
    document.body.dataset.screen = 'map';
    map();
  } else {
    document.body.dataset.screen = 'start';
    start();
  }
  scrollTo(0, 0);
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('button, a');
  if (!b) return;
  const k = b.dataset;
  if (k.mode) {
    save.mode = k.mode;
    store();
    if (k.mode === 'play') location.hash = 'level-1';
  } else if ('themeToggle' in k) {
    localStorage.kyuuTheme = myTheme() === 'dark' ? 'light' : 'dark';
    sky(false);
    b.innerHTML = icon(myTheme() === 'dark' ? 'sun' : 'moon', 20);
  } else if ('reset' in k) {
    save = { best: {} };
    store();
    history.replaceState(null, '', location.pathname);
    go();
  } else if (k.act) game?.act(k.act);
  else if (k.p) game?.pick(k.p);
  else if (k.door) game?.door(k.door);
});
$('#clear').addEventListener('cancel', (e) => { e.preventDefault(); location.hash = 'map'; });
addEventListener('hashchange', go);
go();
