package dashboard_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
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
// that the server sends, and hash, the address of the page. The script after it can load new data with refresh
// and move to the page in location.hash with turn.
const openPage = `
import assert from 'node:assert/strict';
import { makeT } from './i18n.js';

const page = {};
globalThis.document = {
  body: { dataset: { locale: '', open: '', missing: '' } },
  documentElement: { dataset: { theme: 'light' } },
  getElementById: (id) => (page[id] ??= {}),
  querySelectorAll: () => [],
  addEventListener() {},
};
globalThis.location = { search: '?lang=en', hash };
globalThis.navigator ??= { language: 'en' };
let turn;
globalThis.addEventListener = (_, work) => { turn = work; };
globalThis.scrollTo = () => {};
let refresh;
globalThis.setInterval = (work) => { refresh = work; };
let online = true;
globalThis.fetch = async (path) => {
  if (!online) throw new TypeError('no connection');
  return { ok: true, json: async () => (path === '/api/v1/home' ? home : { chats: [] }) };
};
// app.js opens the event stream after its first render.
await new Promise((drawn) => {
  globalThis.EventSource = class { constructor() { drawn(); } addEventListener() {} };
  import('./app.js');
});
`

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

// A server that the last audit did not read is never fine, and the page says why it was not read.
func TestPagesSayWhatWasNotChecked(t *testing.T) {
	missed := missedConfig(t)
	urgent := missedConfig(t)
	if _, err := urgent.Store.UpsertPartialScanFindings(context.Background(), []core.Finding{envLeak("web-2")}, fixedNow, nil); err != nil {
		t.Fatal(err)
	}
	stopped := missedConfig(t)
	stopAudit(t, stopped.Store)
	unread := openEmptyStore(t)
	if _, err := unread.UpsertFacts(context.Background(), hostFacts("web-1", map[string]any{core.HostMetaUnread: []string{"firewall: needs root (nft list ruleset)"}})); err != nil {
		t.Fatal(err)
	}
	homes, err := json.Marshal(map[string]dashboard.HomeResponse{
		"missed": getHome(t, missed), "urgent": getHome(t, urgent), "stopped": getHome(t, stopped),
		"never":  getHome(t, consoleConfig(openEmptyStore(t), "web-1", "web-2")),
		"unread": getHome(t, consoleConfig(unread, "web-1")),
	})
	if err != nil {
		t.Fatal(err)
	}
	runScript(t, "const homes = "+string(homes)+"; let home = homes.missed; const hash = '#overview';"+openPage+`
const t = makeT('en');
const open = async (name, address) => {
  home = homes[name];
  await refresh();
  location.hash = address;
  turn();
  return page.page.innerHTML;
};
for (const [name, address, shown, never] of [
  ['missed', '#overview',
    [t('heroMissedAny', { n: 6 }), 'web-2', t('w:login'), 'web-3', t('w:unreachable'), 'aws:prod', t('w:permission'), 'kyuu audit', '2/5', t('missed'), t('partly'), t('unreadOn', { n: 1 })],
    [t('heroSafe'), t('noAlerts'), t('scoreHigh')]],
  ['missed', '#assets', ['2/5', t('w:login'), t('w:ports'), t('partly'), t('w:no_results'), t('u:firewall'), t('u:services'), 'GitHub', t('k:trust')], []],
  ['missed', '#alerts', [t('partly')], [t('noAlerts')]],
  ['missed', '#protection', [t('uMissed', { hosts: 'db-1, new-1, web-2, web-3, ' + t('more', { n: 2 }) })], []],
  ['urgent', '#overview',
    [t('heroRisk', { n: 1 }), t('uMissed', { hosts: 'db-1, new-1, web-2, web-3, ' + t('more', { n: 2 }) }), t('now') + ' · ' + t('missed')],
    [t('heroMissedAny', { n: 6 })]],
  ['urgent', '#assets', [t('missed') + ' · ' + t('w:login')], []],
  ['stopped', '#overview', [t('firstCheckFailed'), 'kyuu audit', t('notChecked'), '0/5'], [t('heroSafe'), t('noAlerts'), t('ok'), '/ 100']],
  ['stopped', '#assets', ['0/5', t('w:no_results')], [t('ok')]],
  ['never', '#overview', [t('heroMissed', { n: 2 }), t('w:no_results'), 'kyuu audit', t('notChecked'), '0/2'], [t('heroSafe'), t('noAlerts'), t('ok'), t('seeWhy'), '/ 100']],
  ['unread', '#overview', [t('heroSafe'), t('unreadOn', { n: 1 })], [t('missed'), t('partly')]],
  ['unread', '#assets', [t('unread'), t('u:firewall'), t('ok')], [t('missed')]],
]) {
  const text = await open(name, address);
  for (const s of shown) assert.ok(text.includes(s), name + ' ' + address + ' lacks "' + s + '"');
  for (const s of never) assert.ok(!text.includes(s), name + ' ' + address + ' shows "' + s + '"');
}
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
