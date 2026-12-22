import { LEVELS, PROBLEMS, HOSTS, DOORS, UPSTAIRS, KEYS, ROOMS, CROWD, RESPONSE } from './levels.js';
import { $, $$, run, still, wait, icon, roof, town, frame, say, setHearts, shake, person, become, fail, spot, goTo, enter, flee, sky } from './stage.js';

/* Level 1: the attacker is on the street. Find the one problem he will use before he gets there. */
export function level1(me, win) {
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
export function level2(me, win) {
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

/* Level 3: people queue at the login door, each with a key. Let them in, or take the key away. */
export function level3(me, win) {
  const l = LEVELS[2];
  const line = [...KEYS];
  const who = {};
  let left = 3;
  let busy = false;
  frame(l, `<div class="big-house one">${roof(16)}<div class="body"><b class="mono" id="host"></b>
    <div class="up"><span class="up-name">还能开门的钥匙</span>${KEYS.map((k) => `<span class="room2" data-key="${k.id}">${icon('key', 18)}<span>${k.id}</span></span>`).join('')}</div>
    <div class="doors2"><div class="gate"><b>远程登录</b><span class="frame"><span class="in">${icon('home', 30)}</span><span class="leaf"><i class="num">22</i></span></span></div></div></div></div>`);
  const gate = $('.gate');
  const hook = (k) => $(`[data-key="${k.id}"]`);
  const queue = () => line.forEach((k, i) => {
    who[k.id] ||= person('who');
    goTo(who[k.id], spot(gate) - i * 62, 300 + i * 40);
  });
  const ask = (note = '', calm = false) => {
    const k = line[0];
    $('#host').textContent = k.host;
    say(`<h2>放他进，还是收走钥匙？</h2>
      <div class="tag"><h3>${icon('key', 22)}<span class="mono">${k.id}</span></h3>
        <dl><div><dt>谁的</dt><dd>${k.owner}</dd></div><div><dt>上次用</dt><dd>${k.last}</dd></div><div><dt>能做什么</dt><dd>${k.can}</dd></div></dl></div>
      <div class="two"><button class="btn quiet" data-act="pass">${icon('door', 20)}放行</button><button class="btn quiet" data-act="take">${icon('lock', 20)}收走</button></div>
      ${note ? `<p class="note${calm ? ' calm' : ''}">${note}</p>` : ''}`);
  };
  queue();
  ask();

  return {
    async act(k) {
      if (busy) return;
      busy = true;
      const key = line.shift();
      const el = who[key.id];
      const take = k === 'take';
      const right = take !== Boolean(key.keep);
      $('.big-house').classList.remove('raid');
      become(el, key.who);
      if (take) {
        hook(key).classList.add('taken');
        shake(el.firstChild);
        await wait(240);
        flee(el);
      } else {
        gate.classList.add('open');
        await enter(el, spot(gate));
        gate.classList.remove('open');
      }
      if (me !== run) return;
      if (right) hook(key).classList.toggle('moved', !take);
      else {
        // Wrong calls come back to the end of the queue.
        setHearts(--left);
        delete who[key.id];
        line.push(key);
        $('.big-house').classList.toggle('raid', !take);
        if (!left) return fail(take ? '你把自己人关在外面了。' : '他拿着旧钥匙进来了。', key.no);
        hook(key).classList.remove('taken');
      }
      if (!line.length) {
        await wait(350);
        return me === run && win(l, left);
      }
      queue();
      ask(right ? key.yes : key.no, right);
      busy = false;
    },
  };
}

/* Level 4: watch who walks where, then leave fake passwords where only an attacker would look. */
export function level4(me, win) {
  const l = LEVELS[3];
  const put = new Set();
  const lures = ROOMS.filter((r) => r.lure).map((r) => r.id);
  const total = lures.length;
  let left = 3;
  let busy = true;
  frame(l, `<div class="big-house">${roof(16)}<div class="body"><div class="rooms" id="rooms">${ROOMS.map((r) => `<button class="spot4" data-room="${r.id}" aria-pressed="false">
    <span class="steps" aria-hidden="true"></span>${icon(r.icon, 24)}<b>${r.name}</b><small class="mono">${r.path}</small><span class="bait">${icon('file', 18, 2)}假密码</span></button>`).join('')}</div></div></div>`);
  const room = (id) => $(`[data-room="${id}"]`);

  // Walks someone through rooms. `seen` runs at each stop.
  async function visit(kind, ids, delay, seen) {
    await wait(delay);
    if (me !== run) return;
    const box = $('#rooms');
    const el = document.createElement('span');
    el.className = `mini ${kind}`;
    el.innerHTML = icon({ bad: 'thief', good: 'guest', staff: 'person' }[kind], 22, 2);
    box.append(el);
    let from = `translate(${box.offsetWidth / 2}px, ${box.offsetHeight + 40}px)`;
    for (const id of ids) {
      const r = room(id);
      const to = `translate(${r.offsetLeft + r.offsetWidth - 42}px, ${r.offsetTop + 8}px)`;
      await el.animate([{ transform: from }, { transform: to }], { duration: still.matches ? 1 : 260, easing: 'ease-in-out', fill: 'forwards' }).finished;
      if (me !== run) return;
      seen(id);
      from = to;
      await wait(150);
    }
    el.classList.add('gone');
    setTimeout(() => el.remove(), 300);
  }
  const track = (id) => { $('.steps', room(id)).innerHTML += icon('steps', 18); };
  const ring = (id) => { if (put.has(id)) room(id).classList.add('ring'); };

  const ask = (note = '') => {
    say(`<h2>摆 ${total} 份假密码。<br>谁用了，马上报警。</h2>${note ? `<p class="note">${note}</p>` : '<p>攻击者进来，只找密码。<br>有脚印的地方，天天有人走。</p>'}
      <p class="muted" id="rest"></p><button class="btn" data-act="night">过一夜</button>`);
    rest();
  };
  const rest = () => {
    const n = total - put.size;
    $('#rest').textContent = n ? `还有 ${n} 份，点一个房间放下。` : '都放好了。';
    $('[data-act="night"]').disabled = n > 0;
  };

  say('<h2>先看看平时，<br>谁会走到哪。</h2>');
  (async () => {
    await wait(250);
    await Promise.all([visit('staff', ['alice'], 0, track), visit('good', ['site'], 120, track), visit('staff', ['alice'], 380, track), visit('good', ['site'], 300, track), visit('good', ['site'], 480, track)]);
    if (me !== run) return;
    busy = false;
    ask();
  })();

  return {
    room(id) {
      const r = room(id);
      if (busy || r.classList.contains('kept')) return;
      if (put.has(id)) put.delete(id);
      else if (put.size < total) put.add(id);
      else return shake($('#rest'));
      r.setAttribute('aria-pressed', put.has(id));
      rest();
    },
    async act() {
      if (busy) return;
      busy = true;
      say('<h2>夜里，他来翻东西了。</h2>');
      sky(true);
      await visit('bad', lures, 200, ring);
      if (me !== run) return;
      sky(false);
      await Promise.all([visit('staff', ['alice'], 0, ring), visit('good', ['site'], 80, ring)]);
      if (me !== run) return;
      const wrong = [...put].filter((id) => !lures.includes(id));
      await wait(250);
      if (me !== run) return;
      if (!wrong.length) return win(l, left);
      left = Math.max(1, left - 1);
      setHearts(left);
      for (const r of $$('.spot4')) r.classList.remove('ring');
      for (const id of wrong) {
        put.delete(id);
        room(id).setAttribute('aria-pressed', false);
      }
      for (const id of put) room(id).classList.add('kept');
      busy = false;
      ask(wrong.map((id) => ROOMS.find((r) => r.id === id).no).join('<br>'));
    },
  };
}

/* Level 5: the alarm rings. Contain him, find him in the crowd, then clean up. */
export function level5(me, win) {
  const l = LEVELS[4];
  const hosts = Object.keys(HOSTS);
  const home = (i) => $(`[data-host="${hosts[i]}"]`);
  const since = performance.now();
  const tried = new Set();
  let left = 3;
  let at = 0; // the server he has reached
  let step = 'first';
  let busy = false;
  let secs = 0;
  frame(l, town(true, LEVELS.flatMap((x) => x.fixes || [])));
  sky(true);

  const thief = person('bad');
  thief.dataset.at = `translateX(${spot(home(0))}px)`;
  thief.style.transform = thief.dataset.at;
  let walk;
  const chase = () => {
    const x = at < 2 ? spot(home(at + 1)) : $('#road').clientWidth + 30;
    walk = thief.animate([{ transform: thief.dataset.at }, { transform: `translateX(${x}px)` }], { duration: 9000, fill: 'forwards' });
    walk.finished.then(() => { if (me === run) reach('你慢了一步。'); }, () => {});
  };
  // Freezes him where he is, so the next move starts from there.
  const stop = () => {
    thief.dataset.at = getComputedStyle(thief).transform;
    walk.cancel();
    thief.style.transform = thief.dataset.at;
  };
  const lose = (title, why) => {
    setHearts(--left);
    if (!left) fail(title, why);
    return !left;
  };
  async function reach(note) {
    stop();
    busy = true;
    at += 1;
    const x = at < 3 ? spot(home(at)) : $('#road').clientWidth + 30;
    await goTo(thief, x, 300);
    if (me !== run) return;
    if (lose('三台都被他走了一遍。', '先拦住他，别的都往后放。')) return;
    home(at).classList.add('raid');
    shake(home(at));
    busy = false;
    choose(`${note}<b>他到了 ${hosts[at]}。</b>`);
    chase();
  }

  const mix = (list) => list.map((x) => [Math.random(), x]).sort((a, b) => a[0] - b[0]).map((x) => x[1]);
  const order = { first: mix(RESPONSE.first.options), last: mix(RESPONSE.last.options) };
  const choose = (note = '') => {
    const r = RESPONSE[step];
    const named = (t) => t.replace('{h}', hosts.slice(0, at + 1).join('、'));
    say(`<h2>${named(r.title)}</h2>${note ? `<p class="note">${note}</p>` : `<p>${r.sub}</p>`}
      <div class="lenses">${order[step].map((o) => `<button class="lens" data-act="${o.id}"${tried.has(o.id) ? ' disabled' : ''}>${icon(o.icon, 20, 2)}<span>${named(o.t)}</span></button>`).join('')}</div>`);
  };
  const crowd = () => {
    const w = $('#road').clientWidth;
    mix(CROWD).forEach((c, i) => {
      const el = person('good', 'button', c.ip.replace(/^(\d+\.\d+\.)/, '$1<wbr>'));
      el.dataset.ip = c.ip;
      el.setAttribute('aria-label', `封锁 ${c.ip}`);
      goTo(el, (w * (i + .5)) / CROWD.length - 26, 380 + i * 70);
    });
  };
  const find = (note = '') => say(`<h2>他逃回街上，<br>混进人群了。</h2>${note ? `<p class="note">${note}</p>` : ''}
    <p>假密码是从这个地址用的：</p><p class="ip-big mono">${CROWD.find((c) => c.bad).ip}</p><p class="muted">在街上点出他，封锁。</p>`);

  home(0).classList.add('raid');
  shake(home(0));
  choose();
  chase();

  return {
    async act(id) {
      if (busy) return;
      const o = RESPONSE[step].options.find((x) => x.id === id);
      if (!o.ok) {
        tried.add(id);
        if (step === 'first') return reach(o.no);
        return lose('他还能再进来。', '抄走的密码不换，封了他也没用。') || choose(o.no);
      }
      busy = true;
      if (step === 'first') {
        stop();
        for (let i = 0; i <= at; i++) home(i).classList.add('cut');
        say('<h2>路断了，他过不去了。</h2>');
        shake(thief.firstChild);
        await wait(380);
        await flee(thief);
        if (me !== run) return;
        crowd();
        find();
      } else {
        for (const h of $$('.house3')) h.classList.remove('raid', 'cut');
        say('<h2>他抄走的密码，全作废了。</h2>');
        sky(false);
        await wait(650);
        if (me === run) win(l, left, { name: '从报警到封锁', value: `${secs} 秒` });
        return;
      }
      busy = false;
    },
    async ip(ip, el) {
      if (busy || el.classList.contains('gone')) return;
      busy = true;
      if (CROWD.find((c) => c.ip === ip).bad) {
        secs = Math.max(1, Math.round((performance.now() - since) / 1000));
        become(el, 'bad');
        el.classList.add('held');
        shake(el.firstChild);
        await wait(520);
        for (const c of $$('[data-ip]')) flee(c);
        await wait(200);
        if (me !== run) return;
        step = 'last';
        choose();
      } else {
        flee(el);
        if (lose('客人快被你封光了。', '封之前，把整个地址看完。')) return;
        find('封错了，这是客人。<b>看完整个地址再点。</b>');
      }
      busy = false;
    },
  };
}
