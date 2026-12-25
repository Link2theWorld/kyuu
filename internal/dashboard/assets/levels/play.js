// The five levels. Each function draws its level and returns what the clicks on it do.
// me is the run of the page at the start: a level that is no longer on screen stops at the next step.
import { LEVELS, PROBLEMS, HOSTS, DOORS, UPSTAIRS, KEYS, ROOMS, CROWD, RESPONSE } from './levels.js';
import { TEXT } from './copy.js';
import { html, put } from '../html.js';
import { icon } from '../icons.js';
import { $, $$, run, still, wait, t, tx, roof, town, frame, say, note, setHearts, shake, person, become, fail, spot, goTo, enter, flee, sky, FACE } from './stage.js';

const lines = (list) => list.map((x, i) => (i ? html`<br>${x}` : x));

/* Level 1: the attacker is on the street. Find the one problem he will use before he gets there. */
function level1(me, win) {
  const l = LEVELS[0];
  const s = { left: 3, out: false, used: false, pick: null, tried: new Set() };
  const by = (id) => PROBLEMS.find((p) => p.id === id);
  const way = PROBLEMS.find((p) => p.used); // how he gets in
  const target = () => $(`[data-host="${way.host}"]`);
  let busy = false;
  let thief;
  frame(l, town(false));
  say(html`<h2>${tx(TEXT.dusk)}</h2><button class="btn" data-act="scan">${tx(TEXT.scan)}</button>`);

  const matches = (p) => (!s.out || p.out) && (!s.used || p.used) && !s.tried.has(p.id);
  const paint = () => {
    for (const w of $$('[data-p]')) {
      const p = by(w.dataset.p);
      w.classList.toggle('dim', !matches(p));
      w.tabIndex = matches(p) ? 0 : -1;
      w.setAttribute('aria-pressed', s.pick === p.id);
    }
  };
  const lens = (k, ic, name, n, off) => html`<button class="lens" data-act="${k}" aria-pressed="${s[k]}"${off ? ' disabled' : ''}>${icon(s[k] ? 'check' : ic, 20, 2)}<span>${tx(name)}</span><b class="num">${n}</b></button>`;
  const fact = (yes, a, b) => html`<li class="pill ${yes ? 'now' : ''}">${tx(yes ? a : b)}</li>`;
  const ask = (said) => {
    const lit = PROBLEMS.filter((p) => !s.tried.has(p.id));
    const p = s.pick && by(s.pick);
    const n = lit.filter(matches).length;
    say(html`<h2>${n === 1 ? tx(TEXT.lastOne) : tx(TEXT.which, { n: html`<span class="num">${n}</span>` })}</h2>
      ${said ? note(said) : s.out ? '' : html`<p>${tx(TEXT.hurry)}</p>`}
      <div class="lenses">${lens('out', 'door', TEXT.outside, lit.filter((x) => x.out).length)}${lens('used', 'thief', TEXT.used, lit.filter((x) => x.used).length, !s.out)}</div>
      ${p ? html`<div class="case"><h3>${tx(p.t)}</h3><ul>${fact(p.out, TEXT.isOut, TEXT.notOut)}${fact(p.used, TEXT.isUsed, TEXT.notUsed)}</ul>${s.tried.has(p.id) ? '' : html`<button class="btn small" data-act="fix">${tx(TEXT.fixThis)}</button>`}</div>` : html`<p class="muted">${tx(TEXT.litWindow)}</p>`}`);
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
      if (busy) return;
      if (k === 'scan') {
        busy = true;
        say(html`<h2>${tx(TEXT.scanning)}</h2><p class="found">${tx(TEXT.found, { n: html`<b class="num" id="found">0</b>` })}</p>`);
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
        busy = false;
      } else if (k === 'out' || k === 'used') {
        s[k] = !s[k];
        if (!s.out) s.used = false;
        if (s.pick && !matches(by(s.pick))) s.pick = null;
        ask();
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
            return ask(html`${tx(p.no)}<b>${tx(TEXT.closer)}</b>`);
          }
          busy = true;
          freeze(true);
          paint();
          const x = spot(target());
          await goTo(thief, x);
          await enter(thief, x);
          if (me !== run) return;
          target().classList.add('raid');
          $(`[data-p="${way.id}"]`).classList.add('way');
          shake(target());
          busy = false;
          return say(html`<h2>${tx(TEXT.brokeIn)}</h2><p>${tx(TEXT.brokeInWhy)}</p><button class="btn" data-act="again">${tx(TEXT.again)}</button>`);
        }
        busy = true;
        freeze(true);
        paint();
        const w = $(`[data-p="${p.id}"]`);
        w.classList.add('fixed');
        put(w, icon('check', 28, 2.6));
        say(html`<h2>${tx(TEXT.upgraded)}</h2>`);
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

/* Level 2: knock as the attacker at night, close doors in the morning, then watch who gets in. */
function level2(me, win) {
  const l = LEVELS[1];
  const s = { left: 3, night: true, known: new Set(), shut: new Set() };
  let busy = false;
  const gate = (id) => $(`[data-door="${id}"]`);
  frame(l, html`<div class="big-house">${roof(16)}<div class="walls"><b class="mono">host-02</b><div class="up" id="up"></div>
    <div class="entries">${DOORS.map((d) => html`<button class="gate" data-door="${d.id}"><b></b><small></small><span class="arch"><span class="inside">${icon(d.icon, 30)}</span><span class="leaf"><i class="num">${d.port}</i></span></span></button>`)}</div></div></div>`);

  const paint = () => {
    const inside = [...UPSTAIRS, ...DOORS.filter((d) => s.shut.has(d.id)).map((d) => ({ ...d, moved: true }))];
    put($('#up'), s.night
      ? UPSTAIRS.map(() => html`<span class="space dark"></span>`)
      : html`<span class="up-name">${t('insideOnly')}</span>${inside.map((u) => html`<span class="space${u.moved ? ' moved' : ''}">${icon(u.icon, 18)}${tx(u.name)}</span>`)}`);
    for (const d of DOORS) {
      const known = s.known.has(d.id);
      const open = s.night ? known : !s.shut.has(d.id);
      const g = gate(d.id);
      const state = tx(s.night ? (known ? TEXT.answered : TEXT.knock) : open ? TEXT.facing : TEXT.shut).join('');
      g.className = `gate${open ? ' open' : ''}${s.night && !known ? ' ask' : ''}`;
      g.setAttribute('aria-label', [...(known ? tx(d.name) : tx(TEXT.port, { n: d.port })), ...tx(TEXT.comma), state].join(''));
      $('b', g).textContent = known ? tx(d.name).join('') : '?';
      $('small', g).textContent = state;
    }
  };
  const knockText = (d) => say(html`<h2>${tx(TEXT.knockAll)}</h2>${d ? note(tx(d.knock), d.id === 'web') : ''}
    ${s.known.size === DOORS.length ? html`<button class="btn" data-act="day">${tx(TEXT.morning)}</button>` : html`<p class="muted num">${tx(TEXT.knocked, { n: s.known.size, m: DOORS.length })}</p>`}`);
  const dayText = (said) => say(html`<h2>${tx(TEXT.whichDoors)}</h2>${said ? note(said) : ''}
    <ul class="uses">${DOORS.map((d) => html`<li>${icon(d.icon, 20)}<b>${tx(d.name)}</b><span class="muted">${tx(d.who)}</span></li>`)}</ul>
    <p class="muted">${tx(TEXT.tapDoor)}</p><button class="btn" data-act="check">${tx(TEXT.openUp)}</button>`);

  sky(true);
  paint();
  knockText();
  const thief = person('bad');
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
      if (busy) return;
      if (s.night) {
        if (s.known.has(id)) return;
        busy = true;
        await goTo(thief, spot(gate(id)), 260);
        if (me !== run) return;
        s.known.add(id);
        busy = false;
        paint();
        knockText(DOORS.find((d) => d.id === id));
      } else {
        if (!s.shut.delete(id)) s.shut.add(id);
        paint();
      }
    },
    async act(k) {
      if (busy) return;
      if (k === 'day') {
        thief.remove();
        s.night = false;
        sky(false);
        paint();
        dayText();
      } else if (k === 'check') {
        busy = true;
        say(html`<h2>${tx(TEXT.whoEnters)}</h2>`);
        await Promise.all([visit('good', 'web', 0), visit('bad', 'redis', 220), visit('bad', 'jenkins', 440)]);
        if (me !== run) return;
        await wait(250);
        if (me !== run) return;
        busy = false;
        const wrong = [
          s.shut.has('web') && tx(TEXT.siteShut),
          !s.shut.has('redis') && tx(TEXT.redisOpen),
          !s.shut.has('jenkins') && tx(TEXT.jenkinsOpen),
        ].filter(Boolean);
        if (!wrong.length) return win(l, s.left);
        s.left = Math.max(1, s.left - 1);
        setHearts(s.left);
        paint();
        dayText(lines(wrong));
      }
    },
  };
}

/* Level 3: people queue at the login door, each with a key. Let them in, or take the key away. */
function level3(me, win) {
  const l = LEVELS[2];
  const line = [...KEYS];
  const who = {};
  let left = 3;
  let busy = false;
  frame(l, html`<div class="big-house one">${roof(16)}<div class="walls"><b class="mono" id="host"></b>
    <div class="up"><span class="up-name">${tx(TEXT.stillOpen)}</span>${KEYS.map((k) => html`<span class="space" data-key="${k.id}">${icon('key', 18)}<span>${k.id}</span></span>`)}</div>
    <div class="entries"><div class="gate"><b>${t('p:ssh')}</b><span class="arch"><span class="inside">${icon('home', 30)}</span><span class="leaf"><i class="num">22</i></span></span></div></div></div></div>`);
  const house = $('.big-house');
  const gate = $('.gate');
  const hook = (k) => $(`[data-key="${k.id}"]`);
  const queue = () => line.forEach((k, i) => {
    who[k.id] ||= person('who');
    goTo(who[k.id], spot(gate) - i * 62, 300 + i * 40);
  });
  const ask = (said, calm) => {
    const k = line[0];
    $('#host').textContent = k.host;
    say(html`<h2>${tx(TEXT.passOrTake)}</h2>
      <div class="key-card"><h3>${icon('key', 22)}<span class="mono">${k.id}</span></h3>
        <dl><div><dt>${tx(TEXT.owner)}</dt><dd>${tx(k.owner)}</dd></div><div><dt>${tx(TEXT.lastUsed)}</dt><dd>${tx(k.last)}</dd></div><div><dt>${tx(TEXT.can)}</dt><dd>${tx(k.can)}</dd></div></dl></div>
      <div class="two"><button class="btn quiet" data-act="pass">${icon('door', 20)}${tx(TEXT.pass)}</button><button class="btn quiet" data-act="take">${icon('lock', 20)}${tx(TEXT.take)}</button></div>
      ${said ? note(said, calm) : ''}`);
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
      house.classList.remove('raid');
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
        house.classList.toggle('raid', !take);
        if (!left) return fail(tx(take ? TEXT.lockedOut : TEXT.oldKey), tx(key.no));
        hook(key).classList.remove('taken');
      }
      if (!line.length) {
        await wait(350);
        return me === run && win(l, left);
      }
      queue();
      ask(tx(right ? key.yes : key.no), right);
      busy = false;
    },
  };
}

/* Level 4: watch who walks where, then leave fake passwords where only an attacker would look. */
function level4(me, win) {
  const l = LEVELS[3];
  const placed = new Set();
  const lures = ROOMS.filter((r) => r.lure).map((r) => r.id);
  const total = lures.length;
  let left = 3;
  let busy = true;
  frame(l, html`<div class="big-house">${roof(16)}<div class="walls"><div class="rooms" id="rooms">${ROOMS.map((r) => html`<button class="place" data-room="${r.id}" aria-pressed="false">
    <span class="prints"></span>${icon(r.icon, 24)}<b>${tx(r.name)}</b><small class="mono">${r.path}</small><span class="bait">${icon('file', 18, 2)}${tx(TEXT.bait)}</span></button>`)}</div></div></div>`);
  const room = (id) => $(`[data-room="${id}"]`);

  // Walks someone through rooms. seen runs at each stop.
  async function visit(kind, ids, delay, seen) {
    await wait(delay);
    if (me !== run) return;
    const box = $('#rooms');
    const el = document.createElement('span');
    el.className = `mini ${kind}`;
    put(el, icon(FACE[kind], 22, 2));
    box.append(el);
    let from = `translate(${box.offsetWidth / 2}px, ${box.offsetHeight + 40}px)`;
    for (const id of ids) {
      const r = room(id);
      const to = `translate(${r.offsetLeft + r.offsetWidth - 42}px, ${r.offsetTop + 8}px)`;
      await el.animate([{ transform: from }, { transform: to }], { duration: still.matches ? 1 : 240, easing: 'ease-in-out', fill: 'forwards' }).finished;
      if (me !== run) return;
      seen(id);
      from = to;
      await wait(110);
    }
    el.classList.add('gone');
    setTimeout(() => el.remove(), 300);
  }
  const walked = {};
  const track = (id) => {
    walked[id] = (walked[id] || 0) + 1;
    put($('.prints', room(id)), html`<span role="img" aria-label="${tx(TEXT.steps, { n: walked[id] })}">${Array.from({ length: walked[id] }, () => icon('prints', 18))}</span>`);
  };
  const ring = (id) => { if (placed.has(id)) room(id).classList.add('ring'); };

  const rest = () => {
    const n = total - placed.size;
    return n ? tx(TEXT.leftToPlace, { n }) : tx(TEXT.allPlaced);
  };
  const ask = (said) =>
    say(html`<h2>${tx(TEXT.place, { n: total })}</h2>${said ? note(said) : html`<p>${tx(TEXT.footprints)}</p>`}
      <p class="muted" id="rest">${rest()}</p><button class="btn" data-act="night"${placed.size < total ? ' disabled' : ''}>${tx(TEXT.overnight)}</button>`);

  say(html`<h2>${tx(TEXT.watch)}</h2>`);
  (async () => {
    await wait(150);
    await Promise.all([visit('staff', ['alice'], 0, track), visit('good', ['site'], 100, track), visit('staff', ['alice'], 300, track), visit('good', ['site'], 220, track), visit('good', ['site'], 380, track)]);
    if (me !== run) return;
    busy = false;
    ask();
  })();

  return {
    room(id) {
      const r = room(id);
      if (busy || r.classList.contains('kept')) return;
      if (!placed.delete(id)) {
        if (placed.size === total) return shake($('#rest'));
        placed.add(id);
      }
      r.setAttribute('aria-pressed', placed.has(id));
      put($('#rest'), rest());
      $('[data-act="night"]').disabled = placed.size < total;
    },
    async act() {
      if (busy) return;
      busy = true;
      say(html`<h2>${tx(TEXT.searching)}</h2>`);
      sky(true);
      await visit('bad', lures, 120, ring);
      if (me !== run) return;
      sky(false);
      await Promise.all([visit('staff', ['alice'], 0, ring), visit('good', ['site'], 80, ring)]);
      if (me !== run) return;
      const wrong = [...placed].filter((id) => !lures.includes(id));
      await wait(150);
      if (me !== run) return;
      if (!wrong.length) return win(l, left);
      left = Math.max(1, left - 1);
      setHearts(left);
      for (const r of $$('.place')) r.classList.remove('ring');
      for (const id of wrong) {
        placed.delete(id);
        room(id).setAttribute('aria-pressed', false);
      }
      for (const id of placed) room(id).classList.add('kept');
      busy = false;
      ask(lines(wrong.map((id) => tx(ROOMS.find((r) => r.id === id).no))));
    },
  };
}

/* Level 5: the alarm rings. Contain him, find him in the crowd, then clean up. */
function level5(me, win) {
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
  const exit = () => (at < hosts.length - 1 ? spot(home(at + 1)) : $('#road').clientWidth + 30);
  let walk;
  // He walks to the next server while the question is open. With reduced motion he waits for a wrong answer.
  const chase = () => {
    if (still.matches) return;
    walk = thief.animate([{ transform: thief.dataset.at }, { transform: `translateX(${exit()}px)` }], { duration: 9000, fill: 'forwards' });
    walk.finished.then(() => { if (me === run) reach(tx(TEXT.tooSlow)); }, () => {});
  };
  // Freezes him where he is, so the next move starts from there.
  const stop = () => {
    if (!walk) return;
    thief.dataset.at = getComputedStyle(thief).transform;
    walk.cancel();
    thief.style.transform = thief.dataset.at;
  };
  const lose = (title, why) => {
    setHearts(--left);
    if (!left) fail(tx(title), tx(why));
    return !left;
  };
  async function reach(why) {
    stop();
    busy = true;
    await goTo(thief, exit(), 300);
    if (me !== run) return;
    at += 1;
    if (lose(TEXT.allLost, TEXT.stopFirst)) return;
    home(at).classList.add('raid');
    shake(home(at));
    busy = false;
    choose(html`${why}<b>${tx(TEXT.reached, { h: hosts[at] })}</b>`);
    chase();
  }

  const mix = (list) => list.map((x) => [Math.random(), x]).sort((a, b) => a[0] - b[0]).map((x) => x[1]);
  const order = { first: mix(RESPONSE.first.options), last: mix(RESPONSE.last.options) };
  const choose = (said) => {
    const r = RESPONSE[step];
    const h = hosts.slice(0, at + 1).map((x, i) => [i ? tx(TEXT.comma) : '', html`<span class="whole">${x}</span>`]);
    say(html`<h2>${tx(r.title, { h })}</h2>${said ? note(said) : html`<p>${tx(r.sub)}</p>`}
      <div class="lenses">${order[step].map((o) => html`<button class="lens" data-act="${o.id}"${tried.has(o.id) ? ' disabled' : ''}>${icon(o.icon, 20, 2)}<span>${tx(o.t, { h })}</span></button>`)}</div>`);
  };
  const crowd = () => {
    const w = $('#road').clientWidth;
    mix(CROWD).forEach((c, i) => {
      const [, net, rest] = c.ip.match(/^(\d+\.\d+\.)(.+)$/);
      const el = person('good', 'button', html`${net}<wbr>${rest}`);
      el.dataset.ip = c.ip;
      el.setAttribute('aria-label', t('acSource', { x: c.ip }));
      goTo(el, (w * (i + .5)) / CROWD.length - 26, 380 + i * 70);
    });
  };
  const find = (said) => say(html`<h2>${tx(TEXT.crowd)}</h2>${said ? note(said) : ''}
    <p>${tx(TEXT.usedFrom)}</p><p class="ip-big mono">${CROWD.find((c) => c.bad).ip}</p><p class="muted">${tx(TEXT.findHim)}</p>`);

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
        if (step === 'first') return reach(tx(o.no));
        return lose(TEXT.backAgain, TEXT.copied) || choose(tx(o.no));
      }
      busy = true;
      if (step === 'first') {
        stop();
        for (let i = 0; i <= at; i++) home(i).classList.add('cut');
        say(html`<h2>${tx(TEXT.cutOff)}</h2>`);
        shake(thief.firstChild);
        await wait(380);
        await flee(thief);
        if (me !== run) return;
        crowd();
        find();
      } else {
        for (const h of $$('.home')) h.classList.remove('raid', 'cut');
        say(html`<h2>${tx(TEXT.voided)}</h2>`);
        sky(false);
        await wait(650);
        if (me === run) win(l, left, { name: tx(TEXT.caughtIn), value: tx(TEXT.seconds, { n: secs }) });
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
        $('#panel').focus({ preventScroll: true }); // the crowd is gone
        choose();
      } else {
        flee(el);
        if (lose(TEXT.guestsGone, TEXT.readFirst)) return;
        find(html`${tx(TEXT.wrongGuest)}<b>${tx(TEXT.wholeAddress)}</b>`);
      }
      busy = false;
    },
  };
}

export const play = [level1, level2, level3, level4, level5];
