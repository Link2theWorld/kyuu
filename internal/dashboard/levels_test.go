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
import * as levels from './levels/levels.js';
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
  if (at.endsWith('.fixes')) return;
  if (Array.isArray(v) && v.every((x) => typeof x === 'string')) check(at, v);
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(at + '.' + k, x);
};
for (const file of [levels, copy]) for (const [name, v] of Object.entries(file)) walk(name, v);
assert.ok(texts > 200, 'found only ' + texts + ' texts');
`)
	// Text in the scripts themselves would be missing from the tables above.
	comment := regexp.MustCompile(`(?s)/\*.*?\*/|(?m)//.*$`)
	for _, name := range []string{"levels/main.js", "levels/own.js", "levels/play.js", "levels/stage.js"} {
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
  addEventListener() {}, toggleAttribute() {}, contains: () => false, close() {}, focus() {}, scrollIntoView() {},
});
const get = (selector) => (page[selector] ??= element());
globalThis.document = { ...element(), body: element(), documentElement: element(), activeElement: null, querySelector: get, querySelectorAll: () => [], getElementById: (id) => get('#' + id) };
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
const server = { id: 'host-01', os: 'ubuntu', open: [], inside: [], apps: [] };
` + script
}

// The own server: which screen the data gets, and when the problem counts as gone.
func TestOwnServerScreens(t *testing.T) {
	runScript(t, levelsPage(t, `
const { VIEWS, choose, settle, stateOf } = await import('./levels/own.js');
const { save, setLang } = await import('./levels/stage.js');
let answer;
globalThis.fetch = async (path) => {
  if (!answer) throw new TypeError('no connection');
  assert.equal(path, '/api/v1/findings/' + save.own.id);
  return { ok: answer.ok ?? true, status: answer.ok === false ? 404 : 200, statusText: '', json: async () => answer };
};
// Every screen in every language: text without gaps, and one next step at most.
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

const none = { ...quiet, alerts: [], servers: [], audit: 'none', audits: null };
assert.equal(stateOf(none), 'connect');
assert.match(drawn(none), /<pre class="mono">kyuu init<\/pre>/);
assert.equal(stateOf({ ...none, audit: 'running' }), 'running');
drawn({ ...none, audit: 'running' });
assert.equal(stateOf({ ...none, audit: 'failed' }), 'failed');
assert.match(drawn({ ...none, audit: 'failed' }), /<pre class="mono">kyuu audit<\/pre>/);
const clean = { ...none, servers: [server], audit: '' };
assert.equal(stateOf(clean), 'clean');
assert.match(drawn(clean), /Ctrl\+C/, 'a console that never audits does not say how to get regular checks');
assert.doesNotMatch(drawn({ ...clean, audits: quiet.audits }), /Ctrl\+C/);

// The report leads with the most urgent problem that has commands.
const d = { ...quiet, interactive: true, servers: [server], audit: '' };
const able = d.alerts.filter((a) => a.cmd.length);
assert.ok(able.length > 1 && able.length < d.alerts.length, 'the seeded alerts do not try both kinds');
assert.equal(stateOf(d), 'report');
assert.match(drawn(d), new RegExp('<button class="btn" data-fix="' + able[0].id));

// Without commands, the first one that says what is missing.
const mute = d.alerts.find((a) => !a.cmd.length);
const tunnel = { ...mute, id: 'tunnel', before: [{ code: 'need_tunnel', args: { port: '22' } }] };
const missing = { ...d, alerts: [mute, tunnel] };
assert.match(drawn({ ...d, alerts: [mute] }), new RegExp('data-fix="' + mute.id));
assert.match(drawn(missing), /data-fix="tunnel"/);
choose(tunnel);
assert.match(drawn(missing), /Tailscale/);
assert.doesNotMatch(drawn(missing), /data-fix/, 'offers another problem and there is none with commands');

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
assert.match(drawn(now([a], '2026-06-01T10:05:00Z')), /could not read host/, 'an audit that did not read the server');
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

// Accepted by a person, or removed with the store: not fixed.
for (const other of [{ status: 'accepted' }, { ok: false }]) {
  choose(a);
  answer = other;
  await settle(gone);
  assert.equal(stateOf(gone), 'report');
}
`))
}

// A problem that went away while the page was closed is told once. Then comes the next one.
func TestFixIsToldOnTheNextVisit(t *testing.T) {
	runScript(t, levelsPage(t, `
const [gone, ...rest] = quiet.alerts.filter((a) => a.cmd.length);
localStorage.kyuuLevels = JSON.stringify({ best: {}, own: gone });
globalThis.fetch = async (path) => ({ ok: true, json: async () => (path.includes('/findings/') ? { status: 'fixed' } : { ...quiet, servers: [server], alerts: rest }) });
location.hash = '#level-6';
await import('./levels/main.js');
await until(() => news, 'first screen');
assert.match(page['#page'].innerHTML, /class="good"/);
assert.equal(JSON.parse(localStorage.kyuuLevels).best[6], 'done');
route();
assert.match(page['#page'].innerHTML, new RegExp('<button class="btn" data-fix="' + rest[0].id));
process.exit(0); // the page would go on
`))
}

// The map tells a fix from a server that never had a problem.
func TestMapSaysHowTheOwnServerEnded(t *testing.T) {
	runScript(t, levelsPage(t, `
const own = { ...quiet, servers: [server], audit: '', alerts: [] };
const [a, ...rest] = quiet.alerts.filter((x) => x.cmd.length);
let home = own;
globalThis.fetch = async (path) => ({ ok: true, json: async () => (path.includes('/findings/') ? { status: 'fixed' } : home) });
const go = (hash) => { location.hash = hash; route(); };
const shows = (text) => () => page['#page'].innerHTML.includes(text);
location.hash = '#level-6';
await import('./levels/main.js');
await until(() => news, 'first screen');
go('#map');
assert.match(page['#page'].innerHTML, /class="end done"[^]*Nothing to fix/);
home = { ...own, alerts: [a, ...rest] };
news();
await until(shows('Fix your first real problem'), 'the first problem');
go('#level-6');
(await import('./levels/own.js')).choose(a);
home = { ...own, alerts: rest };
news();
await until(shows('class="good"'), 'the end');
go('#map');
assert.match(page['#page'].innerHTML, /Your first real problem is fixed/);
process.exit(0); // the page would go on
`))
}

// A real break-in takes the place of the game at once, also in the middle of a level.
func TestIntrusionStopsTheLevels(t *testing.T) {
	runScript(t, levelsPage(t, `
let home = quiet;
globalThis.fetch = async () => ({ ok: true, json: async () => home });
const drawn = () => page['#top'].innerHTML + page['#page'].innerHTML;
const GAME = /class="(town|bird|hearts|scene|path|lv-head)|#level-|#map/;
const stopped = () => {
  assert.ok(page['#page'].innerHTML.includes('href="/#intrusions"'));
  assert.ok(page['#page'].innerHTML.includes(seeded.intrusions[0].host));
  assert.doesNotMatch(drawn(), GAME);
};

await import('./levels/main.js');
await until(() => news, 'first screen');
assert.equal(document.body.dataset.screen, 'start');
assert.match(drawn(), GAME);

location.hash = '#level-1';
route();
assert.equal(document.body.dataset.screen, 'level');
home = seeded;
news();
await until(() => document.body.dataset.screen === 'stop', 'the end of the game');
stopped();
location.hash = '#level-6';
route();
stopped();

home = { ...seeded, intrusions: seeded.intrusions.map((x) => ({ ...x, steps: [true, true, true, true] })) };
news();
await until(() => document.body.dataset.screen === 'own', 'the game after the last step');
process.exit(0); // the page would go on
`))
}
