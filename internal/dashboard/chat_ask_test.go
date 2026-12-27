package dashboard_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

func TestChatAskAnswerRoutes(t *testing.T) {
	chat := &stubChat{chats: []dashboard.Chat{{
		ChatSummary: dashboard.ChatSummary{ID: "c1", Title: "Run nuclei"},
		Messages: []dashboard.ChatMessage{{
			Kind: dashboard.ChatKindAsk,
			Ask:  &dashboard.ChatAsk{ID: "a1", Tool: "nuclei", Server: "web-1", Act: "probe", Cost: "costProbe", State: dashboard.ChatAskWaiting},
		}},
	}}}
	srv, _ := newChatServer(t, chat)

	// Cross-origin and non-JSON posts never reach the controller.
	for _, cross := range []bool{true, false} {
		req := postConsole("/api/v1/chats/c1/asks/a1", `{"yes":true}`)
		if cross {
			req.Header.Set("Origin", "https://evil.example")
		} else {
			req.Header.Set("Content-Type", "text/plain")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST ask (cross=%v) = %d, want 403", cross, rec.Code)
		}
	}
	chat.calls = nil

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/chats/c1/asks/a1", `{"yes":true}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("answer = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var got dashboard.Chat
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Messages[0].Ask.State != dashboard.ChatAskYes || got.Ask {
		t.Errorf("answered chat = %+v", got)
	}

	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/api/v1/chats/c1/asks/a1", `{"yes":true}`, http.StatusBadRequest}, // already answered
		{"/api/v1/chats/c1/asks/unknown", `{"yes":true}`, http.StatusNotFound},
		{"/api/v1/chats/c9/asks/a1", `{"yes":false}`, http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, postConsole(tc.path, tc.body))
		if rec.Code != tc.want {
			t.Errorf("POST %s = %d, want %d", tc.path, rec.Code, tc.want)
		}
	}
}

func TestChatAskCardAndListMark(t *testing.T) {
	runScript(t, `
import assert from 'node:assert/strict';
import { createChat } from './chat.js';
import { makeT } from './i18n.js';

const said = [];
const box = { children: said, append: (el) => said.push(el), closest: () => ({ classList: { toggle() {} } }), get innerHTML() { return said.map((el) => el.innerHTML).join(''); } };
globalThis.document = {
  createElement: () => {
    const el = { innerHTML: '', replaceWith(other) { said.splice(said.indexOf(el), 1, other); }, remove() { said.splice(said.indexOf(el), 1); } };
    el.content = el;
    return el;
  },
};
const els = { log: box, convs: {}, 'talk-top': {}, crew: {}, 'say-bar': {} };
const sent = [];
let chatJSON = {
  id: 'c1', title: 'Nuclei', running: true, agents: {},
  messages: [{ k: 'ask', ask: { id: 'a1', tool: '<img src=x onerror=1>', server: 'web-1', act: 'probe', cost: 'costProbe', state: 'waiting' } }],
};
const chat = createChat({
  api: async (path, body) => {
    sent.push({ path, body });
    if (path === 'chats') return { chats: [{ id: 'c1', title: 'Nuclei', group: 'check', ask: true }] };
    return chatJSON;
  },
  icon: () => '', mark: () => '', copy: () => ({ title: '' }), alertById: () => null,
  menus: () => '', offers: () => '', onChange: () => {}, still: { matches: true },
});
chat.bind(makeT('zh'), { interactive: true, actions: [], intrusions: [], incidents: [] });
await chat.load();
chat.repaint((id) => els[id]);
const text = box.innerHTML;
assert.ok(!text.includes('<img src=x'), 'tool name is escaped');
assert.ok(text.includes('同意') && text.includes('不用'), 'buttons shown');
assert.ok(els.convs.innerHTML.includes('class="dot soon"'), 'list marks the chat as asking');

await chat.click({ askId: 'a1', answer: 'yes' }, (work) => work());
assert.deepEqual(sent.find((s) => s.body), { path: 'chats/c1/asks/a1', body: { yes: true } });

chatJSON = { ...chatJSON, messages: [{ k: 'ask', ask: { id: 'a1', tool: 'nuclei', server: 'web-1', cost: 'costProbe', state: 'yes' } }] };
await chat.changed({ chat_id: 'c1' });
chat.repaint((id) => els[id]);
const quiet = box.innerHTML;
assert.ok(!quiet.includes('data-ask-id') && quiet.includes('nuclei') && quiet.includes('已同意运行'), 'answered card becomes one quiet line');
`)
}
