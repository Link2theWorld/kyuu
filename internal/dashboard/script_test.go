package dashboard_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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

// The reproduction from issue #77. It runs app.js on stand-ins for the page and the network.
func TestChatPageShowsALostConnection(t *testing.T) {
	srv, _ := newChatServer(t, &stubChat{})
	home := httptest.NewRecorder()
	srv.ServeHTTP(home, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if home.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/home = %d: %s", home.Code, home.Body)
	}
	runScript(t, "const home = "+home.Body.String()+`;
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
globalThis.location = { search: '?lang=en', hash: '#chat' };
globalThis.navigator ??= { language: 'en' };
globalThis.addEventListener = () => {};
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
