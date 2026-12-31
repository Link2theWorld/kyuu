// A round of questions, the showdown and the night patrol. Every task is one tap on an answer.
// me is the run of the page at the start: a round that is no longer on screen stops at the next step.
import { NIGHTS, TOOLS, VISITORS } from './nights.js';
import { TEXT } from './copy.js';
import { html, put } from '../html.js';
import { icon } from '../icons.js';
import { play as sound } from './sound.js';
import { $, $$, art, bird, hop, keep, mix, pay, plain, pop, pose, preload, purse, run, save, shake, still, thing, tx, wait } from './stage.js';

// Where the raccoon stands after 0 to 3 mistakes, as a share of the street.
const PLACES = [3, 19, 35, 52];
const HINT = 14000; // when a wrong answer fades by itself
const LETTERS = ['1', '2', '3', '4'];

const place = (el, at) => el.style.setProperty('--at', at);
const street = (scene, people) => html`<div class="street" id="street">${art(`place-${scene}`, 'view')}<div class="cast">${people}</div><div class="bubble" id="bubble" tabindex="-1"></div></div>`;
const figure = (who, view) => html`<span class="figure ${who}" id="${who}">${view}</span>`;
const bar = (inner) => html`<div class="bar"><a class="round" href="#town" aria-label="${tx(TEXT.leave)}">${icon('plus', 24, 2.2, 'cross')}</a>${inner}${purse()}</div>`;

/* ---------- Questions ---------- */
// The showdown asks its own questions, and two of the night again: first those that went wrong.
export function questionsOf(stop) {
  const { night, kind } = stop;
  if (kind !== 'b') return night.lessons[kind - 1];
  const before = night.lessons.flat();
  const again = [...mix(before.filter((x) => save.missed.includes(x.id))), ...mix(before.filter((x) => !save.missed.includes(x.id)))].slice(0, 2);
  const [first, ...rest] = night.boss;
  return [first, ...mix([...rest, ...again])];
}

export function round(me, stop, done) {
  const { night } = stop;
  const boss = stop.kind === 'b';
  const queue = questionsOf(stop).map((x) => ({ ...x, tries: 0 }));
  const total = queue.length;
  const s = { steps: 0, wrong: 0, row: 0, right: 0, life: total, again: false, feathers: 0, tool: '', torch: 0, bell: false, over: null };
  const purseAt = save.feathers;
  let hint;
  const alive = () => me === run;

  preload(['bird-happy', 'bird-worried', 'bird-think', 'coon-laugh', 'coon-dizzy', 'coon-caught']);
  put($('#page'), html`<section class="game${boss ? ' boss' : ''}">
    ${bar(html`<div class="meter" id="meter" role="progressbar" aria-valuemin="0" aria-valuemax="${total}">${boss ? art('coon', 'mug') : ''}<i></i></div><button class="torch" id="torch" data-torch hidden></button>`)}
    ${street(night.place, [figure('coon', art(boss ? 'coon-boss' : 'coon')), figure('guest', ''), figure('bird', bird('bird-think'))])}
    <div class="answers" id="answers"></div><div class="sheet" id="sheet" role="status"></div></section>`);
  const card = document.createElement('p');
  card.className = 'title-card';
  put(card, html`<b>${tx(TEXT.night, { n: night.n })}</b>${tx(boss ? TEXT.boss : night.name)}`);
  $('#street').append(card);
  setTimeout(() => card.remove(), 1700);
  place($('#coon'), PLACES[0]);

  const meter = () => {
    const share = boss ? s.life / total : s.right / total;
    const el = $('#meter');
    el.style.setProperty('--share', share);
    el.setAttribute('aria-valuenow', boss ? s.life : s.right);
    el.setAttribute('aria-label', plain(TEXT.progress, { n: boss ? s.life : s.right, m: total }));
  };
  const torch = () => {
    const b = $('#torch');
    b.hidden = !s.torch || s.over !== null;
    b.setAttribute('aria-label', plain(TEXT.torch, { n: s.torch }));
    put(b, html`${art('lantern')}<b class="num">${s.torch}</b>`);
  };
  // One wrong answer goes dark. The right one and one other stay.
  const dim = () => {
    const left = $$('#answers button').filter((b) => !b.disabled && b.dataset.a !== '0');
    if (left.length < 2) return false;
    const b = mix(left)[0];
    b.disabled = true;
    b.classList.add('dim');
    return true;
  };

  function ask() {
    const x = queue[0];
    s.over = null;
    pose($('#bird'), 'bird-think');
    if (!boss) pose($('#coon'), 'coon');
    else pose($('#coon'), 'coon-boss');
    const guest = ['cat', 'rabbit'].includes(x.who) ? x.who : '';
    put($('#guest'), guest ? art(guest) : '');
    const says = $('#bubble');
    says.className = `bubble by-${guest ? 'guest' : x.who}`;
    put(says, html`<h1>${tx(x.ask)}</h1>`);
    put($('#sheet'), '');
    $('#sheet').className = 'sheet';
    const box = $('#answers');
    const list = mix(x.opts.map((o, i) => [o, i]));
    box.className = `answers ${x.look || 'pics'} n${list.length}${x.mono ? ' code' : ''}${!save.stars['1-1'] && !s.right && !s.wrong ? ' starter' : ''}`;
    put(box, list.map(([[pic, text], i], at) => html`<button data-a="${i}"><kbd aria-hidden="true">${LETTERS[at]}</kbd>${pic ? thing(pic) : ''}<span>${tx(text)}</span></button>`));
    meter();
    torch();
    says.focus({ preventScroll: true });
    if (still.matches) return;
    says.animate([{ opacity: 0, translate: '0 10px', scale: .96 }, { opacity: 1, translate: '0 0', scale: 1 }], { duration: 260, easing: 'cubic-bezier(.2, 1.2, .4, 1)' });
    $$('button', box).forEach((b, i) => b.animate([{ opacity: 0, transform: 'translateY(22px)' }, { opacity: 1, transform: 'none' }], { duration: 300, delay: 90 + i * 60, easing: 'cubic-bezier(.2, 1.2, .4, 1)', fill: 'backwards' }));
    clearTimeout(hint);
    hint = setTimeout(() => { if (alive() && s.over === null) dim(); }, HINT);
  }

  const sheet = (kind, title, text) => {
    const el = $('#sheet');
    el.className = `sheet show ${kind}`;
    put(el, html`<div><div><b class="said">${title}</b><p>${text}</p></div><button class="btn" data-next>${tx(TEXT.next)}</button></div>`);
  };
  const oneOf = (list) => tx(list[Math.floor(Math.random() * list.length)]);

  async function answer(i, b) {
    if (s.over !== null || b.disabled) return;
    clearTimeout(hint);
    const x = queue.shift();
    const right = i === 0;
    s.over = right;
    for (const o of $$('#answers button')) {
      o.disabled = true;
      if (o.dataset.a === '0') o.classList.add('right');
      else if (o === b) o.classList.add('wrong');
    }
    torch();
    const coon = $('#coon');
    if (right) {
      s.row += 1;
      s.right += 1;
      const strong = s.tool === 'net' && s.row % 2 === 0;
      s.life = Math.max(0, s.life - (strong ? 2 : 1));
      const won = x.tries ? 0 : 1 + (s.row % 3 === 0 ? 1 : 0);
      s.feathers += won;
      if (!x.tries || boss) save.missed = save.missed.filter((id) => id !== x.id);
      sound('right', s.row);
      pose($('#bird'), 'bird-happy');
      hop($('#bird'));
      pose(coon, 'coon-dizzy');
      if (boss) sound('hit');
      shake(coon);
      if (won) pay(b, won, purseAt + s.feathers);
      meter();
      sheet('good', s.row > 2 ? tx(TEXT.combo, { n: s.row }) : oneOf(TEXT.right), tx(x.why));
      if (s.row > 2) pop($('.said'));
    } else {
      s.row = 0;
      x.tries += 1;
      queue.push(x);
      if (!save.missed.includes(x.id)) save.missed.push(x.id);
      const spared = s.bell;
      s.bell = false;
      s.wrong += spared ? 0 : 1;
      s.steps += spared ? 0 : 1;
      sound('wrong');
      shake(b);
      pose($('#bird'), 'bird-worried');
      pose(coon, 'coon-laugh');
      place(coon, PLACES[s.steps]);
      hop(coon, 14);
      setTimeout(() => { if (alive()) sound('snicker'); }, 320);
      sheet('bad', spared ? tx(TEXT.saved) : oneOf(TEXT.wrong), tx(x.why));
      $('#answers .right').scrollIntoView?.({ block: 'nearest', behavior: still.matches ? 'auto' : 'smooth' });
    }
    keep();
  }

  function broke() {
    s.steps = 0;
    s.again = true;
    s.over = true;
    sound('lose');
    put($('#guest'), '');
    put($('#sheet'), '');
    $('#sheet').className = 'sheet';
    put($('#answers'), html`<button data-next>${thing('bell')}<span>${tx(TEXT.chase)}</span></button>`);
    $('#answers').className = 'answers lost';
    $('#bubble').className = 'bubble by-coon';
    put($('#bubble'), html`<h1>${tx(TEXT.brokeIn)}</h1>`);
  }

  function next() {
    if (s.over === null) return;
    sound('tap');
    if (s.steps >= PLACES.length - 1) return broke();
    if (!queue.length || (boss && !s.life)) {
      clearTimeout(hint);
      const stars = s.again ? 1 : s.wrong === 0 ? 3 : s.wrong === 1 ? 2 : 1;
      done({ stars, feathers: s.feathers });
      return;
    }
    place($('#coon'), PLACES[s.steps]);
    ask();
  }

  // Before the showdown: one of three things to take along.
  function choose() {
    s.over = 0;
    meter();
    pose($('#bird'), 'bird');
    $('#bubble').className = 'bubble by-bird';
    put($('#bubble'), html`<h1>${tx(TEXT.take)}</h1>`);
    $('#answers').className = 'answers pics n3 kit';
    put($('#answers'), TOOLS.map((o, i) => html`<button data-tool="${o.id}"><kbd aria-hidden="true">${LETTERS[i]}</kbd>${thing(o.pic)}<span><b>${tx(o.name)}</b>${tx(o.does)}</span></button>`));
  }

  if (boss) choose();
  else ask();
  return {
    answer,
    next,
    tool(id) {
      Object.assign(s, { tool: id, torch: id === 'torch' ? 2 : 0, bell: id === 'bell' });
      sound('card');
      ask();
    },
    torch() {
      if (!s.torch || s.over !== null || !dim()) return;
      s.torch -= 1;
      sound('tick');
      torch();
    },
    key(k) {
      if (k === 'Enter' || k === ' ') return $('.game [data-next]') ? (next(), true) : false;
      const b = $$('#answers button')[LETTERS.indexOf(k)];
      if (b && !b.disabled) b.click();
      return Boolean(b);
    },
  };
}

/* ---------- The night patrol ---------- */
const TIME = 45000;
const LATE = 4000; // what a wrong call costs
export function patrol(me, done) {
  const alive = () => me === run;
  let queue = [];
  let now;
  let score = 0;
  let row = 0;
  let busy = false;
  let end = 0;
  let clock;
  put($('#page'), html`<section class="game patrol">
    ${bar(html`<div class="meter time" id="meter" role="timer"><i></i></div><b class="tally num" id="score">0</b>`)}
    ${street('gate', [figure('visitor', ''), figure('bird', bird('bird'))])}
    <div class="answers calls" id="answers"><button class="halt" data-call="stop"><kbd aria-hidden="true">←</kbd>${thing('fence')}<span>${tx(TEXT.stop)}</span></button><button class="pass" data-call="pass"><kbd aria-hidden="true">→</kbd>${thing('door-open')}<span>${tx(TEXT.pass)}</span></button></div>
    <p class="verdict" id="sheet" role="status"></p></section>`);

  const tick = () => {
    if (!alive()) return;
    const left = Math.max(0, end - performance.now());
    $('#meter').style.setProperty('--share', left / TIME);
    $('#meter').classList.toggle('short', left < 10000);
    if (left) clock = setTimeout(tick, 100);
    else if (!busy) finish();
  };
  const finish = () => {
    clearTimeout(clock);
    busy = true;
    done(score);
  };
  const come = () => {
    if (!queue.length) queue = mix(VISITORS.filter((v) => v !== now));
    now = queue.shift();
    put($('#visitor'), thing(now.pic, ''));
    $('#visitor').className = 'figure visitor';
    $('#bubble').className = 'bubble by-visitor';
    put($('#bubble'), html`<h1>${tx(now.t)}</h1>`);
    pose($('#bird'), 'bird-think');
    if (!still.matches) $('#visitor').animate([{ translate: '-140% 0', opacity: 0 }, { translate: '0 0', opacity: 1 }], { duration: 240, easing: 'cubic-bezier(.2, 1, .4, 1)' });
    busy = false;
  };
  end = performance.now() + TIME;
  come();
  tick();
  return {
    async call(k) {
      if (busy) return;
      busy = true;
      const right = (k === 'pass') === Boolean(now.ok);
      row = right ? row + 1 : 0;
      if (right) score += 1;
      else end -= LATE;
      sound(right ? 'right' : 'wrong', row);
      $('#score').textContent = score;
      pop($('#score'));
      pose($('#bird'), right ? 'bird-happy' : 'bird-worried');
      $('#visitor').classList.add(k === 'pass' ? 'in' : 'away');
      const ought = $(`[data-call="${now.ok ? 'pass' : 'stop'}"]`);
      ought.classList.toggle('ought', !right);
      const said = $('#sheet');
      said.className = `verdict show ${right ? 'good' : 'bad'}`;
      put(said, right ? (row > 2 ? tx(TEXT.combo, { n: row }) : tx(TEXT.right[row % TEXT.right.length])) : html`−${LATE / 1000}`);
      await wait(right ? 380 : 800);
      if (!alive()) return;
      said.className = 'verdict';
      ought.classList.remove('ought');
      if (end <= performance.now()) finish();
      else come();
    },
    key(k) {
      if (k !== 'ArrowLeft' && k !== 'ArrowRight') return false;
      this.call(k === 'ArrowRight' ? 'pass' : 'stop');
      return true;
    },
  };
}
export const patrolOpen = () => Boolean(save.stars[`${NIGHTS[0].n}-b`]);
