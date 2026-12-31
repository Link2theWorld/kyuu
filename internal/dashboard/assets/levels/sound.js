// The sounds of the game, made on the spot. The browser allows them from the first tap on.
import { saved } from '../page.js';

export const sound = { on: saved('kyuuSound') !== 'off' };
export const toggleSound = () => {
  sound.on = !sound.on;
  saved('kyuuSound', sound.on ? 'on' : 'off');
};

let ctx;
let out;
const ready = () => {
  const Context = globalThis.AudioContext || globalThis.webkitAudioContext;
  if (!sound.on || !Context) return false;
  if (!ctx) {
    ctx = new Context();
    out = ctx.createGain();
    out.gain.value = .22;
    out.connect(ctx.destination);
  }
  if (ctx.state === 'suspended') ctx.resume();
  return true;
};
// One note: pitch in Hz, start and length in seconds. to: the pitch at its end.
const note = (hz, at, len, { type = 'triangle', loud = 1, to } = {}) => {
  const t = ctx.currentTime + at;
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();
  osc.type = type;
  osc.frequency.setValueAtTime(hz, t);
  if (to) osc.frequency.exponentialRampToValueAtTime(to, t + len);
  gain.gain.setValueAtTime(0, t);
  gain.gain.linearRampToValueAtTime(loud, t + .008);
  gain.gain.exponentialRampToValueAtTime(.001, t + len);
  osc.connect(gain).connect(out);
  osc.start(t);
  osc.stop(t + len + .02);
};
// The notes of a major pentatonic scale. Every right answer in a row is one step higher.
const SCALE = [523, 587, 659, 784, 880, 1047, 1175, 1319, 1568];
const SOUNDS = {
  tap: () => note(420, 0, .06, { loud: .4 }),
  right: (n = 1) => {
    const i = Math.min(n - 1, SCALE.length - 3);
    note(SCALE[i], 0, .16);
    note(SCALE[i + 2], .08, .34);
  },
  wrong: () => { note(247, 0, .2, { type: 'sine' }); note(185, .12, .34, { type: 'sine' }); },
  hit: () => note(180, 0, .18, { type: 'square', loud: .35, to: 60 }),
  snicker: () => [0, .09, .18].forEach((at, i) => note(330 - i * 24, at, .07, { type: 'square', loud: .18 })),
  star: (n = 0) => note(SCALE[3 + n], 0, .4),
  chest: () => [0, .07, .14, .21, .28].forEach((at, i) => note(SCALE[i + 2], at, .3)),
  card: () => note(300, 0, .22, { type: 'sine', to: 900 }),
  win: () => [[523, 0], [659, .11], [784, .22], [1047, .36]].forEach(([hz, at]) => { note(hz, at, .5); note(hz / 2, at, .5, { type: 'sine', loud: .5 }); }),
  lose: () => note(330, 0, .6, { type: 'sine', to: 110 }),
  tick: () => note(900, 0, .04, { loud: .35 }),
};
export const play = (name, n) => { if (ready()) SOUNDS[name](n); };
