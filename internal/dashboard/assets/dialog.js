// The dialog that the forms share. An answer can come when the person has closed the form, or has opened another one.
import { twinOf } from './page.js';

const times = new WeakMap(); // how often it was opened

// closed runs when the person leaves the dialog.
export function showDialog(box, closed) {
  times.set(box, (times.get(box) || 0) + 1);
  box.showModal();
  box.onclose = () => { if (!box.open) closed(); }; // the event of the last closing can come after the next opening
}
// Returns a function that says whether the dialog is still open since now.
export function sameDialog(box) {
  const n = times.get(box);
  return () => box.open && times.get(box) === n;
}
// Names the dialog after the heading of its step. The focus stays on what the person used, or begins at the new step,
// and goes back to the button that opened the dialog in the end.
export function watchDialog(box) {
  let inside = () => undefined;
  let outside = inside;
  document.addEventListener('focusin', ({ target }) => {
    const find = twinOf(target.closest('button, a, summary'));
    if (box.contains(target)) inside = find;
    else outside = find;
  });
  new MutationObserver(() => {
    const title = box.querySelector('h2');
    if (title) {
      title.id = 'ask-title'; // aria-labelledby of the dialog
      title.tabIndex = -1;
    }
    if (!box.open || box.contains(document.activeElement)) return;
    const used = inside();
    (box.contains(used) && !used.disabled ? used : box.querySelector('[autofocus]') || title)?.focus();
  }).observe(box, { childList: true });
  box.addEventListener('close', () => {
    const lost = document.activeElement === document.body || box.contains(document.activeElement);
    if (!box.open && lost) outside()?.focus({ preventScroll: true });
  });
}
