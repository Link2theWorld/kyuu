package dashboard_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// runScript runs check in node, next to the scripts of the page.
func runScript(t *testing.T, check string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	files := dashboard.EmbeddedScripts()
	files["package.json"] = `{"type":"module"}`
	files["check.js"] = check
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "check.js")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestTemplateKeepsFalseInAttributes(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import { html, put } from './html.js';

const el = {};
put(el, html`+"`<b aria-pressed=\"${false}\">${false}</b>`"+`);
assert.equal(el.innerHTML, '<b aria-pressed="false"></b>');
`)
}

// openPage opens app.js on stand-ins for the page and the network. The script before it defines home, the data
// that the server sends, and hash, the address of the page; globalThis.answers holds what it sends for other
// addresses. The script after it can load new data with refresh, move to the page in location.hash with turn, and press
// a button with press. sent lists what the page sent.
const openPage = `
import assert from 'node:assert/strict';
import { makeT } from './i18n.js';

const said = []; // the elements in the log of a chat
const page = {
  tip: { style: {} },
  log: { children: said, append: (el) => said.push(el), closest: () => ({ classList: { toggle() {} } }), get innerHTML() { return said.map((el) => el.innerHTML).join(''); } },
};
globalThis.CSS = { escape: String };
globalThis.innerWidth = 800;
globalThis.matchMedia = () => ({ matches: true });
globalThis.MutationObserver = class { observe() {} };
globalThis.document = {
  body: { dataset: { locale: '', open: '', missing: '' } },
  documentElement: { dataset: { theme: 'light' } },
  getElementById: (id) => (page[id] ??= { addEventListener() {} }),
  querySelector: () => null,
  querySelectorAll: () => [],
  createElement: () => {
    const el = { replaceWith: (other) => said.splice(said.indexOf(el), 1, other), remove: () => said.splice(said.indexOf(el), 1) };
    el.content = el;
    return el;
  },
  addEventListener(kind, work) { this[kind] = work; },
};
const press = (dataset) => {
  const button = { dataset, closest: (what) => (what === 'button' ? button : null), getBoundingClientRect: () => ({ left: 0, top: 0, width: 0, bottom: 0 }) };
  return document.click({ target: button });
};
globalThis.location = { search: '?lang=en', hash };
globalThis.history = { replaceState: (state, title, address) => { location.hash = address; } };
globalThis.navigator ??= { language: 'en' };
let turn;
globalThis.addEventListener = (_, work) => { turn = work; };
globalThis.scrollTo = () => {};
let refresh;
globalThis.setInterval = (work) => { refresh = work; };
let online = true;
const sent = [];
globalThis.fetch = async (path, init) => {
  if (!online) throw new TypeError('no connection');
  if (init) sent.push([path, JSON.parse(init.body)]);
  return { ok: true, json: async () => (path === '/api/v1/home' ? home : globalThis.answers?.[path] || { chats: [] }) };
};
// app.js opens the event stream after its first render.
await new Promise((drawn) => {
  globalThis.EventSource = class { constructor() { drawn(); } addEventListener() {} };
  import('./app.js');
});
`

// A late chat list must not put an archived conversation back in the sidebar.
func TestChatArchiveDuringListRefresh(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import { createChat } from './chat.js';
import { put } from './html.js';
import { makeT } from './i18n.js';

const a = { id: 'A', title: 'First', group: 'talk', agents: {}, messages: [] };
const b = { ...a, id: 'B', title: 'Second' };
let list = { chats: [a, b] };
const chat = createChat({
  api: async (path) => {
    if (path === 'chats') return list;
    if (path === 'chats/A') return a;
    assert.equal(path, 'chats/A/archive');
    return { ...a, archived: true };
  },
  icon: () => '', mark: () => '', menus: () => '', onChange() {},
});
chat.bind(makeT('en'), { incidents: [] });
await chat.load();
let finish;
list = new Promise((yes) => { finish = yes; });
const earlier = chat.changed({ chat_id: 'B' });
list = { chats: [{ ...a, archived: true }, b] };
await chat.click({ archive: '' }, (work) => work());
const check = () => {
  const el = {};
  put(el, chat.view());
  assert.ok(el.innerHTML.includes('data-shelf'));
  assert.ok(!el.innerHTML.includes('data-conv="A"'));
  assert.ok(el.innerHTML.includes('data-conv="B"'));
};
check();
finish({ chats: [a, b] });
await earlier;
check();
`)
}

// The reproduction from issue #77.
func TestChatPageShowsALostConnection(t *testing.T) {
	srv, _ := newChatServer(t, &stubChat{})
	home := httptest.NewRecorder()
	srv.ServeHTTP(home, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if home.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/home = %d: %s", home.Code, home.Body)
	}
	runScript(t, "const home = "+home.Body.String()+"; const hash = '#chat';"+openPage+`
const offline = makeT('en')('offline');
assert.ok(!page.top.innerHTML.includes(offline), 'the header starts offline');
assert.ok(page.page.innerHTML.includes('id="saybox"'), 'the text box is missing');
page.page.innerHTML = 'as the person left it';
online = false;
await refresh();
assert.ok(page.top.innerHTML.includes(offline), 'the header does not show the lost connection');
online = true;
await refresh();
assert.ok(!page.top.innerHTML.includes(offline), 'the header still shows the lost connection');
assert.equal(page.page.innerHTML, 'as the person left it');
`)
}

// A reload on the page of the blocks used to leave the whole console empty. A page with broken data still leaves the
// ways to the other pages.
func TestConsoleIsNeverEmpty(t *testing.T) {
	blocks := strings.Replace(blockingPage, "'#protection'", "'#protection/blocked'", 1)
	runScript(t, "const homes = "+missedHomes(t)+blocks+"home = { ...same, actions: [block('a1')], blocking: blocking({ active: 1 }) };"+openPage+showPage+`
assert.ok(page.page.innerHTML.includes('198.51.100.7'), page.page.innerHTML);
for (const error of [console.error, console.warn]) console[error.name] = () => {};
assert.ok((await show({ ...home, blocking: { ...home.blocking, owners: [null] } }, '#protection/owners')).includes(t('notDrawn')));
for (const other of ['#overview', '#alerts']) assert.ok(page.side.innerHTML.includes(other), 'no way to ' + other);
assert.ok(!(await show(same, '#alerts')).includes(t('notDrawn')));
`)
}

// The reproductions from issue #80: a request ends after one that began later, or after an action.
func TestLateAnswerDoesNotReplaceNewerData(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+`;
const home = { ...homes.unread, interactive: true, engines: [] };
const hash = '#overview';
`+openPage+`
const waiting = [];
globalThis.fetch = () => new Promise((yes, no) => {
  waiting.push({ score: (score) => yes({ ok: true, json: async () => ({ ...home, score }) }), fail: () => no(new TypeError('no connection')) });
});
const isOffline = () => page.top.innerHTML.includes(makeT('en')('offline'));
const shows = (score, when) => {
  assert.ok(page.page.innerHTML.includes('>' + score + '</span></b>'), 'the score is not ' + score + ' after ' + when);
  assert.ok(!isOffline(), 'the page is offline after ' + when);
};
// Whoever asks during a request gets the answer to the next one, and there is one for all of them.
const asked = [refresh(), refresh(), refresh()];
assert.equal(waiting.length, 1);
waiting.shift().score(80);
await asked[0];
shows(80, 'the first answer');
await new Promise((go) => { setTimeout(go); });
assert.equal(waiting.length, 1);
waiting.shift().score(70);
await Promise.all(asked);
shows(70, 'the next answer');
assert.equal(waiting.length, 0);

const before = refresh();
const pressed = press({ engine: 'rules' });
const [older, action] = waiting.splice(0);
action.score(60);
await pressed;
shows(60, 'an action');
older.score(90);
await before;
shows(60, 'a request from before the action');

// The connection comes back.
const runs = [refresh(), refresh()];
waiting.shift().fail();
await runs[0];
assert.ok(isOffline(), 'the page does not show the lost connection');
await new Promise((go) => { setTimeout(go); });
waiting.shift().score(60);
await runs[1];
shows(60, 'the connection came back');
`)
}

// A server that the last audit did not read is never fine, and the page says why it was not read.
func TestPagesSayWhatWasNotChecked(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+"; let home = homes.missed; const hash = '#overview';"+openPage+showPage+`
for (const [name, address, shown, never] of [
  ['missed', '#overview',
    [t('heroMissedAny', { n: 6 }), 'web-2', t('w:login'), 'web-3', t('w:unreachable'), 'aws:prod', t('w:permission'), 'kyuu audit', '2/5', t('missed'), t('partly'), t('unreadOn', { n: 1 })],
    [t('heroSafe'), t('noAlerts'), t('scoreHigh')]],
  ['missed', '#assets', [t('heroMissedAny', { n: 6 }), 'web-2', 'web-3', t('missed'), t('partly'), 'GitHub'], []],
  ['missed', '#assets/web-2', [t('missed'), t('w:login')], [t('ok') + '<']],
  ['missed', '#assets/web-1/unread', [t('u:firewall'), t('u:services')], []],
  ['missed', '#alerts', [t('partly')], [t('noAlerts')]],
  ['missed', '#protection', [t('uMissed', { hosts: 'db-1, new-1, web-2, web-3, ' + t('more', { n: 2 }) })], []],
  ['urgent', '#overview',
    [t('heroRisk', { n: 1 }), t('uMissed', { hosts: 'db-1, new-1, web-2, web-3, ' + t('more', { n: 2 }) }), t('now') + ' · ' + t('missed')],
    [t('heroMissedAny', { n: 6 })]],
  ['urgent', '#assets', [t('missed') + ' · ' + t('w:login')], []],
  ['stopped', '#overview', [t('firstCheckFailed'), 'kyuu audit', t('notChecked'), '0/5'], [t('heroSafe'), t('noAlerts'), t('ok'), '/ 100']],
  ['stopped', '#assets', [t('w:no_results')], [t('ok')]],
  ['never', '#overview', [t('heroMissed', { n: 2 }), t('w:no_results'), 'kyuu audit', t('notChecked'), '0/2'], [t('heroSafe'), t('noAlerts'), t('ok'), t('seeWhy'), '/ 100']],
  ['never', '#intrusions', [t('notWatching')], [t('decoysUnused'), 'lead c12 good']],
  ['missed', '#intrusions', [t('notWatching')], [t('decoysUnused'), 'lead c12 good']],
  ['unread', '#intrusions', [t('notWatching')], [t('decoysUnused'), 'lead c12 good']],
  ['unread', '#overview', [t('noAlerts'), t('notWatching'), t('partly'), t('unreadOn', { n: 1 })], [t('missed'), t('heroSafe'), t('ok') + '<']],
  ['unread', '#assets', [t('unread') + ' 1'], [t('missed')]],
  ['unread', '#assets/web-1', [t('unread'), t('partly')], [t('missed'), t('ok') + '<']],
  ['unread', '#assets/web-1/unread', [t('u:firewall')], ['intel sync']],
  ['lookup', '#assets/web-1/unread', [t('u:advisories'), t('lookUp'), 'kyuu intel sync --inventory'], [t('u:other')]],
]) {
  const text = await show(homes[name], address);
  for (const s of shown) assert.ok(text.includes(s), name + ' ' + address + ' lacks "' + s + '"');
  for (const s of never) assert.ok(!text.includes(s), name + ' ' + address + ' shows "' + s + '"');
}
`)
}

// showPage draws the page of the console at an address with the data of home.
const showPage = `
const t = makeT('en');
const show = async (next, address) => {
  home = next;
  await refresh();
  location.hash = address;
  turn();
  return page.page.innerHTML;
};
`

// A console that can have KYUU audit again has a button for it, where a read-only one shows the command.
func TestConsoleOffersTheNextCheck(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+`;
const can = (d) => ({ ...d, interactive: true, engines: [], audits: { running: false, last: '' } });
let home = can(homes.missed);
const hash = '#chat';
globalThis.answers = {
  '/api/v1/chats': { chats: [{ id: 'c1', title: 'Check' }] },
  '/api/v1/chats/c1': { id: 'c1', title: 'Check', agents: {}, messages: [{ k: 'lead', text: { k: 'lFailed' } }] },
};
`+openPage+showPage+`
await new Promise((done) => setTimeout(done)); // the conversation comes after the first drawing
await refresh();
const chat = () => page.page.innerHTML + (page.log?.innerHTML || '');
for (const [name, address] of [['missed', '#overview'], ['stopped', '#overview'], ['never', '#overview'], ['missed', '#assets'], ['stopped', '#chat']]) {
  await show(can(homes[name]), address);
  const text = address === '#chat' ? chat() : page.page.innerHTML;
  if (address !== '#assets') assert.ok(text.includes('data-audit'), name + ' ' + address + ' has no button');
  assert.ok(!text.includes('kyuu audit'), name + ' ' + address + ' sends the person to a terminal');
}
assert.ok((await show(can(homes.missed), '#assets')).includes(t('inTerminal')), 'the reason without copy is nowhere');
await show({ ...can(homes.stopped), audits: null }, '#chat');
assert.match(chat(), /<pre class="mono">kyuu audit<\/pre>/, 'a KYUU without servers cannot audit');
`)
}

// After kyuu init, KYUU asks for the passphrase in its terminal. Until somebody types it, the page would otherwise
// go on asking for a server.
func TestConsoleSaysThatKyuuWaitsForThePassphrase(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+`;
let home = { ...homes.never, servers: [], locked: true };
const hash = '#overview';
`+openPage+showPage+`
const text = await show(home, '#overview');
assert.ok(text.split(t('locked')).length === 2 && text.includes(t('lockedSub')) && text.includes(t('notChecked')), text);
assert.ok(!text.includes('kyuu init') && !text.includes(t('noServers')), text);
`)
}

// The score is an average of what was checked. It is not strong with something to fix now, or with an area that was not checked.
func TestScoreIsNotStrongWithAnUrgentProblem(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+`;
let home = homes.unread;
const hash = '#overview';
`+openPage+showPage+`
const fine = { ...homes.unread, score: 95, laws: [95, 95, 95, 95, 95, 95] };
assert.ok((await show(fine, '#overview')).includes(t('scoreHigh')));
assert.ok((await show(fine, '#protection')).includes(t('scoreHigh')));
const urgent = { ...fine, alerts: homes.urgent.alerts };
assert.equal(urgent.alerts[0].u, 'now');
const intruded = { ...fine, intrusions: [{ id: 'i1', count: 1, host: 'web-1', ip: '192.0.2.1', cc: '', at: '2026-06-01T10:00:00Z', decoy: 'dEnv', file: '.env', steps: [false, false, false, false] }] };
const half = { ...fine, laws: [95, 95, null, null, null, 95] };
assert.ok((await show(half, '#overview')).includes(t('checked', { n: 3 })));
for (const d of [urgent, intruded, half]) {
  assert.ok(!(await show(d, '#overview')).includes(t('scoreHigh')));
  assert.ok(!(await show(d, '#protection')).includes(t('scoreHigh')));
}
`)
}

// The page shows how to turn on approvals. It never recommends to block without asking.
func TestBlockingHintStopsAtApproval(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+`;
let home = homes.unread;
const hash = '#protection';
`+openPage+showPage+`
for (const [interactive, enabled, limit, hint] of [
  [true, false, 'auto', false], [true, false, 'observe', true], [true, true, 'observe', true], [true, true, 'approve_only', false], [true, true, 'auto', false], [false, true, 'observe', false],
]) {
  const text = await show({ ...homes.unread, interactive, blocking: { ...homes.unread.blocking, enabled, limit, mode: 'observe' } }, '#protection');
  assert.equal(text.includes('enforcement:\n  mode: approve_only'), hint, limit + ' ' + interactive);
  assert.ok(!text.includes('mode: auto'), limit + ' recommends automatic blocking');
}
`)
}

// A live update for the conversation still on screen must not cancel a click on another one.
func TestChatSwitchDuringUpdate(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import { createChat } from './chat.js';
import { put } from './html.js';
import { makeT } from './i18n.js';

const chats = ['A', 'B', 'C'].map((id) => ({ id, title: id, group: 'talk', agents: {}, messages: [] }));
const details = Object.fromEntries(chats.map((v) => ['chats/' + v.id, v]));
const chat = createChat({
  api: async (path) => path === 'chats' ? { chats } : details[path],
  icon: () => '', mark: () => '', menus: () => '', onChange() {},
});
chat.bind(makeT('en'), { incidents: [] });
const open = (conv) => chat.click({ conv }, (work) => work());
const selected = (id) => {
  const el = {};
  put(el, chat.view());
  assert.ok(el.innerHTML.includes('data-conv="' + id + '" aria-current="true"'), 'expected ' + id);
};
await chat.load();
selected('A');
let finish;
details['chats/B'] = new Promise((yes) => { finish = yes; });
const b = open('B');
await chat.changed({ chat_id: 'A' });
finish(chats[1]);
await b;
selected('B');

details['chats/C'] = Promise.reject(new Error('offline'));
await assert.rejects(open('C'), /offline/);
details['chats/B'] = { ...chats[1], title: 'Updated' };
await chat.changed({ chat_id: 'B' });
const el = {};
put(el, chat.view());
assert.ok(el.innerHTML.includes('<h2>Updated</h2>'));

// Finishing the older click must not clear the newer one.
const first = open('A');
details['chats/C'] = new Promise((yes) => { finish = yes; });
const last = open('C');
await first;
await chat.changed({ chat_id: 'B' });
finish(chats[2]);
await last;
selected('C');
`)
}

func TestSettingsReplyAfterReopeningSameForm(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import { makeT } from './i18n.js';
globalThis.location = { search: '' };
const { createSettings } = await import('./settings.js');

const box = {
  addEventListener(name, listener) { this[name] = listener; },
  set innerHTML(_) { this.form = { button: {}, why: {}, url: '' }; },
  querySelector(selector) { return { '.btn': this.form.button, '[data-why]': this.form.why }[selector]; },
  contains(form) { return form === this.form; },
  showModal() { this.open = true; },
  close() { this.open = false; this.onclose(); },
};
globalThis.FormData = class { constructor(form) { return [['url', form.url]]; } };
const sent = [];
const settings = createSettings(box, {
  send: (path, body) => new Promise(resolve => sent.push({ path, body, resolve })),
});
const home = { upkeep: { passphrase: '' } };
settings.bind(makeT('en'), home);
const submit = () => box.submit({ target: box.form, preventDefault() {} });
await settings.click('ping');
box.form.url = 'https://first.example';
const first = submit();
box.close();
await settings.click('ping');
box.form.url = 'https://second.example';
sent[0].resolve(home);
await first;
assert.equal(sent.length, 1);
assert.equal(sent[0].body.url, 'https://first.example');
assert.equal(box.open, true);
assert.equal(box.form.url, 'https://second.example');

const second = submit();
assert.equal(sent[1].body.url, 'https://second.example');
sent[1].resolve(home);
await second;
assert.equal(box.open, false);
`)
}

// The forms share one dialog. What comes late for one of them must not touch the next.
func TestLateAnswersLeaveTheNextDialogAlone(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import { sameDialog, showDialog } from './dialog.js';
const box = { showModal() { this.open = true; } };
let closed = 0;
showDialog(box, () => closed++);
const first = sameDialog(box);
assert.ok(first());
box.open = false;
assert.ok(!first(), 'a closed dialog still takes the answer');
showDialog(box, () => closed++);
box.onclose(); // of the first one
assert.ok(!first() && sameDialog(box)() && closed === 0);
box.open = false;
box.onclose();
assert.equal(closed, 1);
`)
}

// The text box stays open while a message is on its way. Only what was sent may leave it.
func TestChatDraftDuringSend(t *testing.T) {
	const setup = `
import assert from 'node:assert/strict';
import { createChat } from './chat.js';

globalThis.document = { documentElement: { lang: 'en-US' } };
let answer;
let chats = async () => ({ chats: [] });
const chat = createChat({
  api: (path, body) => {
    if (body) return new Promise((yes, no) => { answer = { yes, no }; });
    return path === 'chats' ? chats() : Promise.resolve({ id: 'c2', messages: [], agents: {} });
  },
});
const accepted = { id: 'c1', running: true, messages: [], agents: {} };
chat.draft = 'first message';
const sending = chat.send();
`
	for name, check := range map[string]string{
		"nothing typed": `
answer.yes(accepted);
await sending;
assert.equal(chat.draft, '');
`,
		// The reproduction from issue #76.
		"another message typed": `
chat.draft = 'next draft typed while waiting';
answer.yes(accepted);
await sending;
assert.equal(chat.draft, 'next draft typed while waiting');
`,
		"more typed after the message": `
chat.draft = 'first message, and more';
answer.yes(accepted);
await sending;
assert.equal(chat.draft, ', and more');
`,
		"another conversation opened": `
await chat.click({ conv: 'c2' }, (work) => work());
chat.draft = 'for the other conversation';
answer.yes(accepted);
await sending;
assert.equal(chat.draft, 'for the other conversation');
`,
		"refused": `
chat.draft = 'first message, and more';
answer.no(new Error('refused'));
await assert.rejects(sending);
assert.equal(chat.draft, 'first message, and more');
`,
		"accepted, then the list does not load": `
chats = async () => { throw new Error('offline'); };
answer.yes(accepted);
await sending;
assert.equal(chat.draft, '');
`,
	} {
		t.Run(name, func(t *testing.T) { runScript(t, setup+check) })
	}
}

// The text of a stopped run can arrive after the next question. It must not look like the answer to that one.
func TestChatShowsOnlyTextOfTheRunOnScreen(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import { createChat } from './chat.js';

globalThis.document = { documentElement: { lang: 'en-US' } };
let tick;
globalThis.setInterval = (work) => { tick = work; return 1; };
globalThis.clearInterval = () => { tick = null; };
const messages = [{ k: 'me', text: { raw: 'first' }, at: '10:00' }, { k: 'lead', text: { k: 'stopped' }, at: '10:01' }, { k: 'me', text: { raw: 'second' }, at: '10:02' }];
const chat = createChat({ api: async (path, body) => (body ? { id: 'c1', running: true, messages, agents: {} } : { chats: [] }), still: { matches: true } });
chat.draft = 'second';
await chat.send();
const line = { textContent: '' };
const find = () => ({ querySelector: () => line });
const write = (after, text) => { chat.writes({ chat_id: 'c1', after, text }, find); while (tick) tick(); };

write('1 10:00', 'text of the run that was stopped');
assert.equal(line.textContent, '');
write('3 10:02', 'an answer that breaks off');
write('3 10:02', 'the second try');
assert.equal(line.textContent, 'the second try');
`)
}
