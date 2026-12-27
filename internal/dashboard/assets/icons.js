// Icons on a 24 grid with one stroke, and the logo.
import { constant, html } from './html.js';

const P = {
  overview: '<rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/>',
  chat: '<path d="M5.500 5h13a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H12l-4.500 3.500V17h-2a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z"/>',
  up: '<path d="M12 19V5.500M6 11l6-6 6 6"/>',
  stop: '<rect x="7" y="7" width="10" height="10" rx="2" fill="currentColor"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  undo: '<path d="M8.500 5L4.500 9l4 4"/><path d="M4.500 9H14a5 5 0 0 1 0 10h-4"/>',
  spark: '<path d="M12 4l1.900 5.100L19 11l-5.100 1.900L12 18l-1.900-5.100L5 11l5.100-1.900z"/><path d="M18.500 16.500v4M16.500 18.500h4"/>',
  wrench: '<path d="M14.500 9.500a4.500 4.500 0 0 1 5.500-5l-2.700 2.700 2 2L22 6.500a4.500 4.500 0 0 1-6 5.300L8.300 19.500a2 2 0 0 1-2.900-2.900l7.700-7.700"/>',
  intrusions: '<path d="M3 12h4l2.5-6 4.5 12 2.5-6H21"/>',
  alerts: '<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 1.5h-15z"/><path d="M10 21h4"/>',
  assets: '<rect x="4" y="4" width="16" height="7" rx="2.5"/><rect x="4" y="13" width="16" height="7" rx="2.5"/><path d="M8 7.5h.01M8 16.5h.01"/>',
  protection: '<path d="M12 3.5l7 2.5v5.5c0 4.5-3 7.5-7 9-4-1.500-7-4.500-7-9V6z"/>',
  heart: '<path d="M12 20s-7.500-4.600-7.500-10.200A4.300 4.300 0 0 1 12 7a4.300 4.300 0 0 1 7.500 2.800C19.500 15.400 12 20 12 20z"/>',
  warn: '<path d="M12 4.500l8.500 14.500h-17z"/><path d="M12 10.500v4M12 17h.01"/>',
  check: '<path d="M5 12.500l4.500 4.500L19 7.500"/>',
  okRing: '<circle cx="12" cy="12" r="8.500"/><path d="M8.500 12.300l2.500 2.500 4.800-5"/>',
  chev: '<path d="M9.500 6l6 6-6 6"/>',
  globe: '<circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c5 5 5 12 0 17M12 3.500c-5 5-5 12 0 17"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.600 5.600L7 7M17 17l1.400 1.400M18.400 5.600L17 7M7 17l-1.400 1.400"/>',
  moon: '<path d="M19.500 14A8 8 0 0 1 10 4.500a8 8 0 1 0 9.500 9.500z"/>',
  copy: '<rect x="8.500" y="8.500" width="11" height="11" rx="2.500"/><path d="M15.500 5.500a2 2 0 0 0-2-1h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 1 2"/>',
  person: '<circle cx="12" cy="8.500" r="4"/><path d="M4.500 20c1-4 4-6 7.500-6s6.500 2 7.500 6"/>',
  file: '<path d="M7 3.500h7l4.500 4.500v12.500H7z"/><path d="M13.500 3.500V8.500h5"/><circle cx="11.500" cy="14" r="1.700"/><path d="M13.200 14h3"/>',
  doc: '<path d="M6.500 3.500h7l4.500 4.500v12.500h-11.500z"/><path d="M9.500 12.500h5M9.500 16h5"/>',
  web: '<rect x="3.500" y="5" width="17" height="14" rx="2.500"/><path d="M3.500 9.500h17"/>',
  mail: '<rect x="3.500" y="5.500" width="17" height="13" rx="2.500"/><path d="M4.500 7.500l7.500 5.500 7.500-5.500"/>',
  key: '<circle cx="8.500" cy="12" r="4"/><path d="M12.500 12H20.500M17 12v3.500"/>',
  lock: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V8a3.500 3.500 0 0 1 7 0v3"/>',
  open: '<rect x="6" y="11" width="12" height="8.500" rx="2.500"/><path d="M8.500 11V7.500a3.500 3.500 0 0 1 6.800-1.200"/>',
  box: '<path d="M12 3.500l7.500 4v9l-7.500 4-7.500-4v-9z"/><path d="M4.500 7.500l7.500 4 7.500-4M12 11.500v9"/>',
  list: '<path d="M9 6.500h11M9 12h11M9 17.500h11M4.500 6.500h.01M4.500 12h.01M4.500 17.500h.01"/>',
  block: '<circle cx="12" cy="12" r="8.500"/><path d="M6 6l12 12"/>',
  archive: '<rect x="3.500" y="4.500" width="17" height="4.500" rx="1.500"/><path d="M5.500 9v8.500a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2V9M10 13h4"/>',
  again: '<path d="M19.500 12a7.500 7.500 0 1 1-2.400-5.500"/><path d="M17.500 3v4h-4"/>',
  flag: '<path d="M6 20.500V4M6 4.500h11.500L15 8.250 17.500 12H6"/>',
  // Only in the levels
  door: '<path d="M6 20.500V6a2.500 2.500 0 0 1 2.500-2.500h7A2.500 2.500 0 0 1 18 6v14.500M3.500 20.500h17M14.500 12.500h.01"/>',
  thief: '<path d="M12 3C8.300 3 6.500 5.800 6.500 9.200c0 1.600.400 3 1.200 4C5.500 14.300 4 16.500 4 20.500h16c0-4-1.500-6.200-3.700-7.300.800-1 1.200-2.400 1.200-4C17.500 5.800 15.700 3 12 3z"/><path d="M8.800 8.500h6.400v1.300a1.500 1.500 0 0 1-2.800.600h-.800a1.500 1.500 0 0 1-2.800-.600z" fill="currentColor"/>',
  guest: '<circle cx="9.500" cy="7" r="3.500"/><path d="M3.500 20c.500-4.500 3-7 6-7 1.500 0 2.800.500 3.800 1.500"/><path d="M13.500 15.500h7l-.600 5h-5.800zM15.500 15.500v-1a1.500 1.500 0 0 1 3 0v1"/>',
  db: '<ellipse cx="12" cy="6.500" rx="7" ry="3"/><path d="M5 6.500v11c0 1.700 3.100 3 7 3s7-1.300 7-3v-11M5 12c0 1.700 3.100 3 7 3s7-1.300 7-3"/>',
  code: '<path d="M8.500 7.500L4 12l4.500 4.500M15.500 7.500L20 12l-4.500 4.500"/>',
  home: '<path d="M4 11.500L12 4.500l8 7M6 10v10h12V10"/>',
  font: '<path d="M5 19.500L11.500 4.500h1L19 19.500M7.500 14h9"/>',
  folder: '<path d="M3.500 18V6.500A1.500 1.500 0 0 1 5 5h4.500l2 2.500H19a1.500 1.500 0 0 1 1.500 1.500v9a1.500 1.500 0 0 1-1.500 1.500H5A1.500 1.500 0 0 1 3.500 18z"/>',
  power: '<path d="M12 3.500v8M7.500 6.500a7.500 7.500 0 1 0 9 0"/>',
  bin: '<path d="M4.500 7h15M9.500 7V4.500h5V7M6.500 7l1 13h9l1-13M10.500 11v5M13.500 11v5"/>',
  prints: '<g fill="currentColor" stroke="none"><ellipse cx="8" cy="12" rx="2.700" ry="4"/><ellipse cx="8" cy="18.700" rx="2" ry="1.800"/><ellipse cx="16" cy="6.500" rx="2.700" ry="4"/><ellipse cx="16" cy="13.200" rx="2" ry="1.800"/></g>',
};

export const icon = (n, s = 20, w = 1.8, cls = '') =>
  html`<svg class="${cls}" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${constant(P[n])}</svg>`;
// The KYUU logo. Its heartbeat speeds up during an intrusion.
export const mark = (s, cls = '') => html`<img class="mark ${cls}" src="/assets/kyuu-mark.png" width="${s}" height="${s}" alt="">`;
