// The dialog that the forms share. An answer can come when the person has closed the form, or has opened another one.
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
