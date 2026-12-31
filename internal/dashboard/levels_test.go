package dashboard_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// Every text of the levels is written in four languages with the same variables. No language holds a text
// that was left in another one.
func TestLevelCopyIsCompleteInFourLanguages(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import * as nights from './levels/nights.js';
import * as copy from './levels/copy.js';

const vars = (s) => (s.match(/\{\w+\}/g) || []).sort().join();
let texts = 0;
const check = (at, text) => {
  texts += 1;
  assert.equal(text.length, 4, at + ' has ' + text.length + ' languages, want [zh, en, ko, ja]');
  const [zh, en, ko, ja] = text;
  for (const s of text) {
    assert.ok(s.trim(), at + ' is empty in one language');
    assert.equal(vars(s), vars(zh), at + ': ' + s + ' does not use the variables of ' + zh);
  }
  assert.doesNotMatch(zh, /[\u3040-\u30ff\uac00-\ud7af]/, at + ' is not Chinese: ' + zh);
  assert.doesNotMatch(en, /[\u3000-\u9fff\uac00-\ud7af\uff00-\uffef]/, at + ' is not English: ' + en);
  assert.doesNotMatch(ko, /[\u3040-\u30ff\u4e00-\u9fff]/, at + ' is not Korean: ' + ko);
  assert.doesNotMatch(ja, /[\uac00-\ud7af]/, at + ' is not Japanese: ' + ja);
};
const walk = (at, v) => {
  if (Array.isArray(v) && v.every((x) => typeof x === 'string')) check(at, v);
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(at + '.' + k, x);
};
for (const file of [nights, copy]) for (const [name, v] of Object.entries(file)) walk(name, v);
assert.ok(texts > 400, 'found only ' + texts + ' texts');
// The progress keeps the ids of questions.
const ids = nights.NIGHTS.flatMap((n) => [...n.lessons.flat(), ...n.boss]).map((x) => x.id);
assert.equal(new Set(ids).size, ids.length, 'two questions share an id');
`)
	// Text in the scripts themselves would be missing from the tables above.
	comment := regexp.MustCompile(`(?s)/\*.*?\*/|(?m)//.*$`)
	for _, name := range []string{"levels/main.js", "levels/own.js", "levels/play.js", "levels/stage.js", "levels/sound.js", "levels/record.js"} {
		js := dashboard.EmbeddedScripts()[name]
		if js == "" {
			t.Fatalf("%s is missing", name)
		}
		for _, r := range comment.ReplaceAllString(js, "") {
			if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) {
				t.Errorf("%s holds a text of its own near %q", name, r)
				break
			}
		}
	}
}

// levelsPage puts GET home of the seeded console and stand-ins for a browser in front of a script.
func levelsPage(t *testing.T, script string) string {
	t.Helper()
	st, _, _ := seedTestStore(t)
	srv, err := dashboard.NewServer(dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }, Audits: &stubAudits{state: dashboard.AuditState{Last: fixedNow}}})
	if err != nil {
		t.Fatal(err)
	}
	home := httptest.NewRecorder()
	srv.ServeHTTP(home, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if home.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/home = %d: %s", home.Code, home.Body)
	}
	return "const seeded = " + home.Body.String() + `;
import assert from 'node:assert/strict';
const page = {};
const element = () => ({
  dataset: {}, style: { setProperty() {} }, innerHTML: '',
  classList: { add() {}, remove() {}, toggle() {} }, querySelector: () => element(),
  addEventListener() {}, setAttribute() {}, toggleAttribute() {}, append() {}, remove() {}, contains: () => false, close() {}, focus() {}, scrollIntoView() {},
});
const get = (selector) => (page[selector] ??= element());
globalThis.document = { ...element(), body: element(), documentElement: element(), activeElement: null, querySelector: get, querySelectorAll: () => [], getElementById: (id) => get('#' + id), createElement: element };
document.body.dataset.locale = '';
document.documentElement.dataset.theme = 'light';
globalThis.location = { search: '?lang=en', hash: '' };
globalThis.matchMedia = () => ({ matches: true });
globalThis.scrollTo = () => {};
globalThis.requestAnimationFrame = () => {};
globalThis.localStorage = {};
globalThis.setInterval = () => {};
// What the page itself listens for: news of the server and a new address.
let news;
let route;
globalThis.EventSource = class { addEventListener(kind, work) { if (kind === 'intrusion') news = work; } };
globalThis.addEventListener = (kind, work) => { if (kind === 'hashchange') route = work; };
const until = async (test, what) => {
  for (let n = 0; n < 100; n++) {
    if (test()) return;
    await new Promise((done) => setTimeout(done, 20));
  }
  throw new Error('timed out: ' + what + '\n' + page['#page'].innerHTML);
};
const quiet = { ...seeded, intrusions: [] };
const server = { id: 'host-01', os: 'ubuntu', open: [], inside: [], apps: [], unread: [] };
` + script
}

// ownScreens draws the screens of the own server.
const ownScreens = `
const { VIEWS, choose, ending, settle, stateOf } = await import('./levels/own.js');
const { save, setLang } = await import('./levels/stage.js');
// Every screen in every language: text without gaps, and one next step at most. Returns the English one.
const drawn = (d) => {
  const state = stateOf(d);
  let last;
  for (const lang of ['zh', 'ko', 'ja', 'en']) {
    setLang(lang);
    last = VIEWS[state](d).text;
    assert.doesNotMatch(last, /undefined|NaN|\[object|\{\w+\}/, state + ' in ' + lang);
    assert.ok((last.match(/class="btn/g) || []).length <= 1, state + ' has more than one next step');
  }
  return last;
};
`

// The own server: which screen the data gets, and when the problem counts as gone.
func TestOwnServerScreens(t *testing.T) {
	runScript(t, levelsPage(t, ownScreens+`
let answer;
globalThis.fetch = async (path) => {
  if (!answer) throw new TypeError('no connection');
  assert.equal(path, '/api/v1/findings/' + save.own.id);
  return { ok: answer.ok ?? true, status: answer.ok === false ? 404 : 200, statusText: '', json: async () => answer };
};

const none = { ...quiet, alerts: [], servers: [], checked: 0, audit: 'none', audits: null };
assert.equal(stateOf(none), 'connect');
assert.match(drawn(none), /<pre class="mono">kyuu init<\/pre>/);
assert.equal(stateOf({ ...none, audit: 'running' }), 'running');
drawn({ ...none, audit: 'running' });
assert.equal(stateOf({ ...none, audit: 'failed' }), 'failed');
assert.match(drawn({ ...none, audit: 'failed' }), /<pre class="mono">kyuu audit<\/pre>/);
const clean = { ...none, servers: [server], checked: 1, audit: '' };
assert.equal(stateOf(clean), 'clean');
assert.doesNotMatch(drawn(clean), /passphrase/);
// The first server is in kyuu.yaml, and the terminal asks for the passphrase.
const locked = { ...none, locked: true };
assert.equal(stateOf(locked), 'locked');
assert.match(drawn(locked), /passphrase/);
assert.doesNotMatch(drawn(locked), /<pre/, 'the server is connected already');
assert.match(drawn({ ...clean, locked: true }), /passphrase/, 'a console that cannot audit yet does not say how to get regular checks');

// The report has every problem. The most urgent ones lead, and of these the ones with commands, then the ones that
// say what is missing.
const d = { ...quiet, interactive: true, servers: [server], audit: '' };
const able = d.alerts.filter((a) => a.cmd.length);
assert.ok(able.length > 1 && able.length < d.alerts.length, 'the seeded alerts do not try both kinds');
assert.equal(stateOf(d), 'report');
const mute = { ...d.alerts.find((a) => !a.cmd.length), u: 'soon' };
const tunnel = { ...mute, id: 'tunnel', before: [{ code: 'need_tunnel', args: { port: '22' } }] };
const order = (alerts) => [...drawn({ ...d, alerts }).matchAll(/data-fix="([^"]+)/g)].map((m) => m[1]);
const as = (u, id) => ({ ...able[0], u, id });
assert.deepEqual(order([as('later', 'a'), mute, tunnel, as('soon', 'b'), { ...mute, id: 'c', u: 'now' }]), ['c', 'b', 'tunnel', mute.id, 'a']);

// A problem without commands has a way on, and a way back to the others.
const missing = { ...d, alerts: [mute, tunnel] };
choose(tunnel);
assert.match(drawn(missing), /Tailscale/);
assert.match(drawn(missing), /data-fix=""/);
choose(mute);
assert.match(drawn(missing), /no ready-made commands/);
assert.match(drawn(missing), /data-fix=""/);
assert.doesNotMatch(drawn({ ...d, alerts: [mute] }), /data-fix/, 'offers another problem and there is none');
choose();

// What the logs show is no problem of the last check, but nothing is "fine" either.
const log = { ...mute, id: 'log', rule: 'live.secret_served', vars: { ip: '192.0.2.1', f: '.env' } };
const logs = { ...clean, alerts: [log] };
assert.equal(stateOf(logs), 'live');
assert.equal(ending(logs), '');
assert.match(drawn(logs), /The check found no problems[^]*look at: 1[^]*href="\/#alerts"/);
assert.match(drawn({ ...d, alerts: [mute, log] }), /look at: 1/);
assert.doesNotMatch(drawn({ ...d, alerts: [mute, log] }), /Only one problem/);
assert.equal(ending(clean), 'clean');
assert.equal(ending({ ...d, fixed: 1 }), 'done', 'a problem was fixed from another page');
assert.equal(ending({ ...d, fixed: 0 }), '');

// A chosen problem stays on the screen until an audit has read its server and did not find it.
const a = { ...able[0], seen: '2026-06-01T10:00:00Z' };
const now = (alerts, last) => ({ ...d, alerts, audits: { running: false, last } });
choose(a);
const chosen = now([a, ...able.slice(1)], a.seen);
await settle(chosen);
assert.equal(stateOf(chosen), 'fix');
assert.match(drawn(chosen), /data-audit/);
assert.doesNotMatch(drawn(chosen), /class="reply/);
assert.match(drawn({ ...chosen, interactive: false }), /<pre class="mono">kyuu audit<\/pre>/, 'a read-only console does not say how to check again');
assert.doesNotMatch(drawn({ ...chosen, interactive: false }), /data-audit/);
const reversible = { ...a, undo: ['ufw allow 6379/tcp'] };
assert.match(drawn({ ...chosen, alerts: [reversible] }), /data-audit[^]*<details[^]*ufw allow 6379/, 'the undo comes before the end of the fix');
const unreached = { ...now([a], '2026-06-01T10:05:00Z'), servers: [{ ...server, id: a.host, why: 'unreachable' }] };
assert.match(drawn(unreached), /could not read host/, 'an audit that did not read the server');
assert.match(drawn({ ...unreached, interactive: false, audits: null }), /could not read host/, 'an audit in a terminal that did not read the server');
assert.match(drawn(now([{ ...a, seen: '2026-06-01T10:05:00Z' }], '2026-06-01T10:05:00Z')), /still there/);

const gone = now(able.slice(1), '2026-06-01T10:05:00Z');
await settle(gone); // offline
assert.ok(save.own && !save.own.fixed, 'a lost connection ended the level');
answer = { status: 'fixed' };
await settle(gone);
assert.equal(stateOf(gone), 'done');
assert.match(drawn(gone), new RegExp('Problems left: ' + gone.alerts.length));
assert.equal(JSON.parse(localStorage.kyuuLevels).own.fixed, true);
drawn({ ...gone, alerts: [] });
await settle(chosen);
assert.equal(stateOf(chosen), 'fix', 'the problem came back');

// Nobody confirmed the fix, so it is not done.
choose(a);
answer = { status: 'fixed' };
const undone = { ...able[0], id: 'undone', rule: 'fix.unconfirmed', host: a.host, vars: {}, u: 'now', cmd: ['systemctl stop kyuu-undo-x.timer'] };
const unconfirmed = { ...now([undone], '2026-06-01T10:05:00Z'), fixed: 1 };
await settle(unconfirmed);
assert.equal(stateOf(unconfirmed), 'fix');
assert.equal(ending(unconfirmed), '');
assert.match(drawn(unconfirmed), /not confirmed yet[^]*kyuu-undo-x/);
await settle(now([a], '2026-06-01T10:20:00Z')); // it came undone
assert.equal(save.own.id, a.id, 'the problem that came back is not on the screen');
await settle(unconfirmed);
await settle({ ...unconfirmed, alerts: [] });
const confirmed = { ...now([], '2026-06-01T10:10:00Z'), fixed: 1 };
assert.equal(stateOf(confirmed), 'done');
assert.equal(ending(confirmed), 'done');
assert.doesNotMatch(drawn(confirmed), /not confirmed/, 'names the confirmation, not the problem');

// Somebody chose another problem while the answer was on its way.
choose(a);
const late = settle(gone);
choose(tunnel);
await late;
assert.equal(save.own.id, 'tunnel');

// Accepted by a person, or removed with the store: not fixed.
for (const other of [{ status: 'accepted' }, { ok: false }]) {
  choose(a);
  answer = other;
  await settle(gone);
  assert.equal(stateOf(gone), 'report');
}
`))
}

// No screen of the own server passes over what the last audit did not read: which server, why, and what to do.
func TestOwnServerSaysWhatWasNotChecked(t *testing.T) {
	runScript(t, levelsPage(t, "const homes = "+missedHomes(t)+";"+ownScreens+`
const { makeT } = await import('./i18n.js');
const { NEXT, TEXT } = await import('./levels/copy.js');
const t = makeT('en');
const seen = '2026-06-01T10:00:00Z';
const shows = (state, d, shown, never = []) => {
  assert.equal(stateOf(d), state);
  const text = drawn(d);
  for (const s of shown) assert.ok(text.includes(s), state + ' lacks "' + s + '":\n' + text);
  for (const s of never) assert.ok(!text.includes(s), state + ' shows "' + s + '":\n' + text);
};
// The same data in a console that can audit again.
const can = (d) => ({ ...d, interactive: true, audits: { running: false, last: '2026-06-01T10:05:00Z' } });
const fine = [t('noAlerts'), TEXT.noneLeft[1], TEXT.onlyThis[1]];
const command = '<pre class="mono">kyuu audit</pre>';
const setup = '<pre class="mono">kyuu init --ssh-key-only</pre>';
const reasons = [
  'web-2', t('w:login'), NEXT.login[1], setup, 'web-3', t('w:unreachable'), NEXT.unreachable[1],
  'db-1', t('w:ports'), NEXT.ports[1], 'new-1', t('w:no_results'), 'aws:prod', t('w:permission'), 'GitHub', t('inTerminal'),
];

shows('missed', can(homes.missed), [t('heroMissedAny', { n: 6 }), ...reasons, 'data-audit'], [...fine, command]);
shows('missed', homes.missed, [command, t('w:other')], ['data-audit']);
shows('missed', homes.never, [t('heroMissed', { n: 2 }), 'web-1, web-2', t('w:no_results'), command], fine);
shows('failed', can(homes.stopped), [t('firstCheckFailed'), t('inTerminal'), 'data-audit'], [...fine, command]);
shows('failed', homes.stopped, [t('firstCheckFailed'), command], fine);
for (const why of ['unreachable', 'login', 'no_key', 'host_key', 'host_key_changed', 'ports', 'not_found', 'empty']) {
  shows('missed', { ...homes.never, servers: [{ ...server, why }] }, [t('w:' + why), NEXT[why][1].replaceAll('"', '&quot;')]);
}

// A server that was read in part counts, with a line about the rest and how KYUU gets to read it.
const part = TEXT.parts[1].replace('{host}', 'web-1').replace('{parts}', t('u:firewall'));
const [web] = homes.unread.servers;
shows('clean', can(homes.unread), [t('noAlerts'), TEXT.serversChecked[1].replace('{n}', '1'), part, TEXT.readAgain[1], setup]);
shows('clean', can({ ...homes.unread, servers: [{ ...web, setup: false }] }), [part], [TEXT.readAgain[1], setup]);
shows('clean', can(homes.lookup), [part.replace(t('u:firewall'), t('u:advisories')), t('lookUp'), '<pre class="mono">kyuu intel sync --inventory</pre>'], [TEXT.readAgain[1], setup]);

// A list of problems comes with the same about what is not in it.
const all = 'web-1: ' + ['firewall', 'services', 'files', 'repo_paths', 'containers', 'proxy'].map((p) => t('u:' + p)).join(', ');
const under = ['<h3>' + t('missed') + '</h3>', ...reasons.slice(0, -1)];
shows('report', can(homes.urgent), [...under, all], fine);
shows('report', homes.urgent, [...under, t('w:other'), all], fine);
shows('report', { ...homes.unread, alerts: homes.urgent.alerts }, [part], ['<h3>' + t('missed')]);
const halted = { ...homes.stopped, alerts: homes.urgent.alerts };
shows('report', can(halted), [t('firstCheckFailed'), t('inTerminal')], [...fine, command, t('w:no_results')]);
shows('report', halted, [t('firstCheckFailed'), t('seeWhy'), command], [...fine, t('inTerminal')]);
shows('missed', can(homes.missed), [all]);

// A fix ends its problem, not the doubts about the rest.
const leak = homes.urgent.alerts[0];
choose(leak);
shows('fix', can({ ...homes.urgent, alerts: [{ ...leak, seen }] }), ['could not read web-2', t('w:login'), setup, 'data-audit'], [command]);
shows('fix', can(halted), [t('firstCheckFailed'), t('inTerminal'), 'data-audit'], [command]);
shows('fix', halted, [t('firstCheckFailed'), t('seeWhy'), command], [t('inTerminal')]);

// KYUU sees the problem again, but it cannot see everything that a fix changes. That is no reason to do it again.
const onWeb = { ...leak, host: 'web-1', seen };
const unsure = 'not certain yet that the problem is fixed';
choose(onWeb);
const at = (time, servers) => ({ ...can(homes.unread), servers, alerts: [{ ...onWeb, seen: time }], audits: { running: false, last: time } });
shows('fix', at(seen, [web]), [part, setup], [unsure, 'still there']);
shows('fix', at('2026-06-01T10:05:00Z', [web]), [unsure, part, setup, 'data-audit'], ['still there']);
shows('fix', at('2026-06-01T10:05:00Z', [{ ...web, unread: [], setup: false }]), ['still there'], [unsure, setup]);
save.own.fixed = true;
shows('done', can(homes.missed), ['web-2', t('w:login'), setup, 'web-3', 'data-audit'], fine);
shows('done', homes.missed, [command], fine);
shows('done', can(homes.urgent), ['Problems left: 1', ...under], fine);
shows('done', can(homes.stopped), [t('firstCheckFailed'), t('inTerminal'), 'data-audit'], [...fine, t('w:no_results')]);
shows('done', can(homes.unread), [TEXT.noneLeft[1], part]);
`))
}

// The last check kept a problem without a look at it. The page does not claim that it could not read the server.
func TestOwnServerSaysWhyACheckCannotTell(t *testing.T) {
	runScript(t, levelsPage(t, "const homes = "+missedHomes(t)+";"+ownScreens+`
const { makeT } = await import('./i18n.js');
const { TEXT } = await import('./levels/copy.js');
const t = makeT('en');
const a = { ...homes.urgent.alerts[0], host: 'web-1', seen: '2026-06-01T10:00:00Z' };
choose(a);
const [web] = homes.unread.servers;
const text = (servers, missed = []) => drawn({ ...homes.unread, alerts: [a], servers, missed, audits: { running: false, last: '2026-06-01T10:05:00Z' }, interactive: true });
const part = TEXT.parts[1].replace('{host}', 'web-1').replace('{parts}', t('u:firewall'));
const [inPart, whole, other] = [text([web]), text([{ ...web, unread: [], setup: false }]), text([{ ...web, unread: [], setup: false }], [{ kind: 'trust', id: 'GitHub', why: 'other' }])];
for (const s of [inPart, whole, other]) {
  assert.ok(s.includes('not certain yet that the problem is fixed'), s);
  assert.ok(!s.includes('could not read web-1') && !s.includes('still there'), s);
}
assert.ok(inPart.includes(part), inPart);
assert.ok(other.includes('<h3>' + t('missed') + '</h3>') && other.includes('GitHub') && other.includes(t('inTerminal')), other);
// Everything was read, so only an investigation looks for this problem.
const why = TEXT.notInCheck[1];
assert.ok(whole.includes(why) && !inPart.includes(why) && !other.includes(why), whole);
`))
}

// The town knows a server that was not read, and does not call it fine.
func TestTownSaysWhatWasNotChecked(t *testing.T) {
	runScript(t, levelsPage(t, "const homes = "+missedHomes(t)+`;
let home = homes.missed;
globalThis.fetch = async () => ({ ok: true, json: async () => home });
const best = () => JSON.parse(localStorage.kyuuLevels || '{}').home;
const go = (hash) => { location.hash = hash; route(); };
const drawn = () => page['#page'].innerHTML;
location.hash = '#mine';
await import('./levels/main.js');
await until(() => news, 'first screen');
assert.ok(!best(), 'a server that was not read ended the level');
home = homes.unread;
news();
await until(best, 'a server without a problem');
go('#town');
assert.match(drawn(), /class="slab end done"[^]*Nothing to fix/);
for (const [d, text] of [
  [homes.missed, 'Not fully checked'], [homes.stopped, 'The last check did not finish'], [homes.never, 'Not checked'],
  [{ ...homes.never, servers: [], audit: 'running' }, 'Running the first check'],
  [{ ...homes.never, servers: [], locked: true }, 'Waiting for the passphrase'],
]) {
  home = d;
  news();
  await until(() => drawn().includes(text), text);
  assert.doesNotMatch(drawn(), /class="slab end done"|Nothing to fix|onnect (your|my) server/);
}
home = { ...homes.never, servers: [], audit: 'none' };
news();
await until(() => drawn().includes('Connect your server'), 'no server at all');
process.exit(0); // the page would go on
`))
}

// A problem that went away while the page was closed is told once. Then comes the next one.
func TestFixIsToldOnTheNextVisit(t *testing.T) {
	runScript(t, levelsPage(t, `
const [gone, ...rest] = quiet.alerts.filter((a) => a.cmd.length);
localStorage.kyuuLevels = JSON.stringify({ best: {}, own: gone });
globalThis.fetch = async (path) => ({ ok: true, json: async () => (path.includes('/findings/') ? { status: 'fixed' } : { ...quiet, servers: [server], alerts: rest, fixed: 1 }) });
location.hash = '#mine';
await import('./levels/main.js');
await until(() => news, 'first screen');
assert.match(page['#page'].innerHTML, /class="good"/);
assert.equal(JSON.parse(localStorage.kyuuLevels).home, 'done');
route();
assert.match(page['#page'].innerHTML, new RegExp('<button class="btn" data-fix="' + rest[0].id));
process.exit(0); // the page would go on
`))
}

// The town tells a fix from a server that never had a problem.
func TestTownSaysHowTheOwnServerEnded(t *testing.T) {
	runScript(t, levelsPage(t, `
const own = { ...quiet, servers: [server], checked: 1, audit: '', alerts: [] };
const [a, ...rest] = quiet.alerts.filter((x) => x.cmd.length);
let home = own;
globalThis.fetch = async (path) => ({ ok: true, json: async () => (path.includes('/findings/') ? { status: 'fixed' } : home) });
const go = (hash) => { location.hash = hash; route(); };
const shows = (text) => () => page['#page'].innerHTML.includes(text);
location.hash = '#mine';
await import('./levels/main.js');
await until(() => news, 'first screen');
go('#town');
assert.match(page['#page'].innerHTML, /class="slab end done"[^]*Nothing to fix/);
home = { ...own, alerts: [a, ...rest] };
news();
await until(shows('Fix your first real problem'), 'the first problem');
go('#mine');
(await import('./levels/own.js')).choose(a);
home = { ...own, alerts: rest, fixed: 1 };
news();
await until(shows('class="good"'), 'the end');
go('#town');
assert.match(page['#page'].innerHTML, /Your first real problem is fixed/);
home = { ...own, alerts: [a, ...rest] };
news();
await until(shows('Fix your first real problem'), 'the problem that came back');
process.exit(0); // the page would go on
`))
}

// The second reproduction from issue #80, on /levels.
func TestLevelsIgnoreALateFailure(t *testing.T) {
	runScript(t, levelsPage(t, `
const offline = (await import('./i18n.js')).makeT('en')('offline');
globalThis.fetch = async () => ({ ok: true, json: async () => quiet });
await import('./levels/main.js');
await until(() => news, 'first screen');
const waiting = [];
globalThis.fetch = () => new Promise((yes, no) => { waiting.push({ yes, no }); });
news();
await until(() => waiting.length === 1, 'the older request');
news();
await until(() => waiting.length === 2, 'the newer request');
waiting[1].yes({ ok: true, json: async () => seeded });
await until(() => document.body.dataset.screen === 'stop', 'the newer answer');
waiting[0].no(new TypeError('no connection'));
await new Promise((done) => setTimeout(done, 20));
assert.ok(!page['#top'].innerHTML.includes(offline), 'a late failure shows a lost connection');
process.exit(0); // the page would go on
`))
}

// A real break-in takes the place of the game at once, also in the middle of a round.
func TestIntrusionStopsTheLevels(t *testing.T) {
	runScript(t, levelsPage(t, `
let home = quiet;
globalThis.fetch = async () => ({ ok: true, json: async () => home });
const drawn = () => page['#top'].innerHTML + page['#page'].innerHTML;
const GAME = /class="(town|bird|poster|game|tabs|purse)|#go-|#town/;
const stopped = () => {
  assert.ok(page['#page'].innerHTML.includes('href="/#intrusions"'));
  assert.ok(page['#page'].innerHTML.includes(seeded.intrusions[0].host));
  assert.doesNotMatch(drawn(), GAME);
};

await import('./levels/main.js');
await until(() => news, 'first screen');
assert.equal(document.body.dataset.screen, 'start');
assert.match(drawn(), GAME);

location.hash = '#go-1-1';
route();
assert.equal(document.body.dataset.screen, 'play');
home = seeded;
news();
await until(() => document.body.dataset.screen === 'stop', 'the end of the game');
stopped();
location.hash = '#mine';
route();
stopped();

home = { ...seeded, intrusions: seeded.intrusions.map((x) => ({ ...x, steps: [true, true, true, true] })) };
news();
await until(() => document.body.dataset.screen === 'mine', 'the game after the last step');
process.exit(0); // the page would go on
`))
}

// The record section shows only with real data, marks a prefix of ranks, and names the next step.
func TestLevelRecordSection(t *testing.T) {
	runScript(t, levelsPage(t, `
const { recordSection } = await import('./levels/record.js');
const { TEXT } = await import('./levels/copy.js');
const { setLang } = await import('./levels/stage.js');

assert.equal(recordSection(null).text, '');
const links = { 0: 'overview', 1: 'alerts', 2: 'assets', 3: 'intrusions', 4: 'protection' };
for (const [at, lang] of ['zh', 'en', 'ko', 'ja'].entries()) {
  setLang(lang);
  for (let rank = 0; rank <= 5; rank++) {
    const text = recordSection({ rank, fixed: 3, decoys: 2, caught: 1, reported: 1, since: '2026-12-01' }).text;
    assert.doesNotMatch(text, /undefined|NaN|\{\w+\}/);
    assert.equal((text.match(/<li /g) || []).length, 5);
    assert.equal((text.match(/class="on"/g) || []).length, rank, lang + ' rank ' + rank);
    assert.ok(text.includes(TEXT.rankNames[rank][at]), 'the rank name in ' + lang);
    if (links[rank]) assert.ok(text.includes('href="/#' + links[rank] + '"'), 'link for rank ' + rank);
    else assert.ok(!text.includes('href="/#'), 'no next page after the last rank');
  }
}

process.exit(0);
`))
}

// The leaderboard comes from the internet, so the page asks for it only after a click. An intrusion hides all of it.
func TestLeaderboardWaitsForAClick(t *testing.T) {
	runScript(t, levelsPage(t, `
let home = { ...quiet, interactive: true, record: { rank: 3, since: '2026-12-01', fixed: 4, decoys: 2, caught: 3, reported: 1 } };
let asked = 0;
localStorage.kyuuBoardName = 'me';
globalThis.fetch = async (path) => {
  if (path === '/api/v1/board') asked++;
  return { ok: true, json: async () => (path === '/api/v1/board' ? { open: true, rows: [{ name: 'someone', caught: 2, reported: 3 }, { name: 'me', caught: 1, reported: 2 }] } : home) };
};
let click;
document.addEventListener = (kind, work) => { if (kind === 'click') click = work; };
location.hash = '#record';
await import('./levels/main.js');
await until(() => page['#board-slot'].innerHTML.includes('data-board'), 'the button');
assert.equal(asked, 0);
const b = { disabled: false, dataset: { board: '' } };
click({ target: { closest: (what) => (what === 'button' ? b : null) } });
await until(() => page['#board-slot'].innerHTML.includes('<table>'), 'the rows');
assert.match(page['#board-slot'].innerHTML, /class="me"[^]*>2<[^]*me/);
assert.equal(asked, 1);

home = seeded;
news();
await until(() => document.body.dataset.screen === 'stop', 'the intrusion');
assert.doesNotMatch(page['#page'].innerHTML, /class="record|r-steps|board-/);
process.exit(0);
`))
}
