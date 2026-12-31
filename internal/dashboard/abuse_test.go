package dashboard_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

type stubAbuseDesk struct {
	state     dashboard.AbuseState
	lastPrep  dashboard.AbusePrepareRequest
	lastMail  dashboard.AbuseMailRequest
	sentIDs   []int64
	testRes   dashboard.AbuseMailTestResult
	letterErr error
	letterN   int
}

func (s *stubAbuseDesk) State() dashboard.AbuseState { return s.state }
func (s *stubAbuseDesk) Prepare(_ context.Context, req dashboard.AbusePrepareRequest) error {
	s.lastPrep = req
	return nil
}
func (s *stubAbuseDesk) Send(_ context.Context, ids []int64, _ string) error {
	s.sentIDs = append([]int64(nil), ids...)
	return nil
}
func (s *stubAbuseDesk) Mark(context.Context, int64, bool) error { return nil }
func (s *stubAbuseDesk) Letter(core.AbuseReport) (string, error) {
	return "To: abuse@example.org\nSubject: Test\n\nHello,\n", nil
}
func (s *stubAbuseDesk) TestMail(_ context.Context, req dashboard.AbuseMailRequest) (dashboard.AbuseMailTestResult, error) {
	s.lastMail = req
	return s.testRes, nil
}
func (s *stubAbuseDesk) SaveMail(_ context.Context, req dashboard.AbuseMailRequest) error {
	s.lastMail = req
	return nil
}
func (s *stubAbuseDesk) SendTestLetter(_ context.Context, req dashboard.AbuseMailRequest) error {
	s.letterN++
	s.lastMail = req
	return s.letterErr
}

// Abuse write routes require interactive mode, record to the audit ledger without leaking secrets,
// and ignore any addresses smuggled by the browser.
func TestAbuseRoutesGuardMutationsAndSecrets(t *testing.T) {
	st, _, _ := seedTestStore(t)
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	desk := &stubAbuseDesk{
		state:   dashboard.AbuseState{HasRecords: true, Name: "Ada", From: "ada@example.org"},
		testRes: dashboard.AbuseMailTestResult{Ready: true, SMTP: "smtp.gmail.com:587"},
	}

	// Read-only dashboard rejects abuse POST routes (405).
	roSrv, err := dashboard.NewServer(dashboard.Config{Store: st, Abuse: desk, Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/abuse/prepare", "/api/v1/abuse/mail/test", "/api/v1/abuse/mail/letter", "/api/v1/abuse/mail/save", "/api/v1/abuse/send"} {
		rec := httptest.NewRecorder()
		req := newLoopbackRequest(http.MethodPost, path)
		req.Body = http.NoBody
		roSrv.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("read-only POST %s = %d, want 405", path, rec.Code)
		}
	}

	// Interactive server accepts valid mutations and records ledger entries without secrets.
	srv, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		Ledger:            ledger,
		EnableInteractive: true,
		Console:           &stubConsoleController{},
		Chat:              &stubChat{},
		Abuse:             desk,
		Now:               func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}

	post := func(path string, body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:43210"
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Origin", "http://127.0.0.1:8080")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Browser smuggling "addresses" into prepare is ignored; only {from, to, event} reach AbuseDesk.
	rec := post("/api/v1/abuse/prepare", map[string]any{"event": "intrusion:abcdef012345", "addresses": []string{"203.0.113.99"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST prepare = %d: %s", rec.Code, rec.Body.String())
	}
	if desk.lastPrep.Event != "intrusion:abcdef012345" {
		t.Errorf("lastPrep = %+v", desk.lastPrep)
	}

	const pw = "very-secret-mail-pw-42"
	const pass = "vault-pass-secret-99"
	testRec := post("/api/v1/abuse/mail/test", map[string]any{
		"name": "Ada", "from": "ada@gmail.com", "method": "smtp", "password": pw, "passphrase": pass,
	})
	if testRec.Code != http.StatusOK {
		t.Fatalf("POST mail/test = %d: %s", testRec.Code, testRec.Body.String())
	}
	saveRec := post("/api/v1/abuse/mail/save", map[string]any{
		"name": "Ada", "from": "ada@gmail.com", "method": "smtp", "password": pw, "passphrase": pass,
	})
	if saveRec.Code != http.StatusOK {
		t.Fatalf("POST mail/save = %d: %s", saveRec.Code, saveRec.Body.String())
	}
	letterRec := post("/api/v1/abuse/mail/letter", map[string]any{
		"name": "Ada", "from": "ada@gmail.com", "method": "smtp", "to": "other@example.org", "password": pw, "passphrase": pass, "lang": "en",
	})
	if letterRec.Code != http.StatusOK || desk.letterN != 1 || desk.lastMail.From != "ada@gmail.com" {
		t.Fatalf("POST mail/letter = %d letterN=%d body=%s", letterRec.Code, desk.letterN, letterRec.Body)
	}
	desk.letterErr = &dashboard.CodedError{Code: dashboard.CodeBusy, Err: errors.New("letter already sent this minute")}
	busyRec := post("/api/v1/abuse/mail/letter", map[string]any{"from": "ada@gmail.com", "method": "smtp", "password": pw})
	if busyRec.Code != http.StatusConflict || !strings.Contains(busyRec.Body.String(), `"code":"busy"`) || strings.Contains(busyRec.Body.String(), pw) {
		t.Fatalf("busy mail/letter = %d body=%s", busyRec.Code, busyRec.Body)
	}
	desk.letterErr = nil

	for name, body := range map[string]string{"test": testRec.Body.String(), "save": saveRec.Body.String()} {
		if strings.Contains(body, pw) || strings.Contains(body, pass) {
			t.Fatalf("%s response leaked secret", name)
		}
	}
	rawLedger, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawLedger), pw) || strings.Contains(string(rawLedger), pass) {
		t.Fatalf("audit ledger leaked password or passphrase:\n%s", rawLedger)
	}
	if !strings.Contains(string(rawLedger), "dashboard.abuse.mail_test") || !strings.Contains(string(rawLedger), "dashboard.abuse.mail_save") ||
		!strings.Contains(string(rawLedger), "dashboard.abuse.mail_letter") {
		t.Errorf("audit ledger missing mail actions:\n%s", rawLedger)
	}
}

// Verify abuse.js exports reportEvent, shows Report buttons on Intrusions & Protection, and renders the dialog views.
func TestAbuseDialogAndReportEventScript(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+`;
let home = {
  ...homes.unread,
  interactive: true,
  engines: [],
  intrusions: [{ id: 'a1b2c3d4e5f6', count: 1, host: 'web-1', ip: '198.51.100.7', cc: 'DE', at: '2026-04-20T12:00:00Z', decoy: 'dEnv', file: '.env', steps: [false, false, false, false], incident: 'a1b2c3d4e5f6' }],
  incidents: [{ id: 'a1b2c3d4e5f6', intrusions: ['a1b2c3d4e5f6'], hosts: ['web-1'], ips: ['198.51.100.7'], why: [], from: '2026-04-20T12:00:00Z', at: '2026-04-20T12:00:00Z', probes: 0, handled: false }],
  events: [{ id: 'ev-1', at: '2026-04-20T12:00:00Z', kind: 'probe', n: 'dWeb', ip: '198.51.100.7', cc: 'DE', path: '/.env' }],
  blocking: {
    ...homes.unread.blocking,
    attacks: [{ id: 'atk_0123456789ab', host: 'web-1', deed: 'passwords', requests: 2, sources: 2, blocked: '', working: false, failure: '', unsure: false }],
  },
  abuse: {
    working: '', step: '', failed: '', logs: false, has_records: true,
    missing: [], name: 'Ada', from: 'ada@example.org', method: 'smtp', smtp: 'smtp.example.org:587',
    looked: '', prepared: [], left_out: [], unread: [], waiting: 0, reported: 0, reports: [],
    commands: { prepare: 'kyuu abuse prepare', password: 'kyuu vault set mail_password', check: 'kyuu abuse check' },
    providers: { 'gmail.com': { smtp: 'smtp.gmail.com:587', app_password_url: 'https://myaccount.google.com/apppasswords' } },
  },
};
const hash = '#intrusions';
`+openPage+showPage+`
// Report buttons appear on Intrusions (hero + event row) and Protection (attack row).
const intrHTML = await show(home, '#intrusions');
assert.ok(intrHTML.includes('data-report-event="intrusion:a1b2c3d4e5f6"'), 'missing intrusion report button');
assert.ok(intrHTML.includes('data-report-event="trap:ev-1"'), 'missing event row report button');
const protHTML = await show(home, '#protection');
assert.ok(protHTML.includes('data-report-event="attack:atk_0123456789ab"'), 'missing attack row report button');
assert.ok((await show(home, '#protection/reports')).includes('data-abuse="prepare"'), 'prepare button should show when records exist without logs');

// reportEvent is exported and opens the dialog with that event chosen.
const { reportEvent, updateAbuse } = await import('./abuse.js');
assert.equal(typeof reportEvent, 'function');
const ask = page.ask;
ask.open = false;
ask.showModal = () => { ask.open = true; };
ask.close = () => { ask.open = false; ask.onclose?.(); };
reportEvent('attack:atk_0123456789ab');
assert.ok(ask.open, 'dialog did not open');
assert.ok(ask.innerHTML.includes('value="attack:atk_0123456789ab" selected'), 'event not pre-selected: ' + ask.innerHTML);

// Live step updates draw the real steps in order.
home.abuse.working = 'prepare';
home.abuse.step = 'lookup';
reportEvent('attack:atk_0123456789ab');
assert.ok(ask.innerHTML.includes('Finding the network'), 'working step missing');

// Completion transitions to the review screen with letters and Send N button.
home.abuse.working = '';
home.abuse.step = '';
home.abuse.prepared = [7];
home.abuse.reports = [{ id: 7, status: 'ready', network: 'EXAMPLE-1', to: ['abuse@example.org'], address: '198.51.100.7', addresses: 1, sources: ['198.51.100.7'], attacks: ['secrets'], lines: 3, last: '2026-04-20T12:00:00Z', sent: '' }];
updateAbuse(t, home);
assert.ok(ask.innerHTML.includes('EXAMPLE-1') && ask.innerHTML.includes('Send 1'), 'review screen missing letter or send button: ' + ask.innerHTML);
assert.equal(sent.length, 0, 'nothing should be sent before pressing send');

// Pressing "Send 1" in the review screen sends directly without a second confirmation question.
const listeners = {};
const box = {
  open: false,
  innerHTML: '',
  addEventListener(k, fn) { (listeners[k] ??= []).push(fn); },
  showModal() { this.open = true; },
  close() { this.open = false; this.onclose?.(); },
};
const { bindAbuse } = await import('./abuse.js');
const posted = [];
const abuseOps = {
  send: async (p, b) => { posted.push([p, b]); return home; },
  reload: async () => home,
  words: (c) => 'reason:' + c,
};
bindAbuse(box, abuseOps);
reportEvent(t, home, box, 'attack:atk_0123456789ab');
home.abuse.working = 'prepare';
home.abuse.step = 'write';
reportEvent(t, home, box, 'attack:atk_0123456789ab');
home.abuse.working = '';
updateAbuse(t, home);
const sendBtn = { dataset: { act: 'send-now' }, closest: (s) => (s === 'button' ? sendBtn : null) };
for (const fn of listeners.click || []) await fn({ target: sendBtn });
assert.deepEqual(posted, [['abuse/send', { ids: [7] }]]);

// Test letter button appears after a passed mail check and reports where it went.
reportEvent(t, home, box, 'attack:atk_0123456789ab');
globalThis.answers = { '/api/v1/abuse/mail/test': { ready: true, smtp: 'smtp.example.org:587' } };
const clickAct = async (act) => {
  const btn = { dataset: { act }, closest: (s) => (s === 'button' ? btn : null) };
  for (const fn of listeners.click || []) await fn({ target: btn });
};
await clickAct('to-mail');
assert.ok(!box.innerHTML.includes('data-act="letter"'), 'letter button before mail check passed');
await clickAct('test-mail');
assert.ok(box.innerHTML.includes('Send one to yourself') && box.innerHTML.includes('data-act="letter"'), 'letter button missing after check: ' + box.innerHTML);
let releaseLetter;
abuseOps.send = (p, b) => {
  posted.push([p, b]);
  return new Promise((yes) => { releaseLetter = () => yes({ sent: true }); });
};
const letterBtn = { dataset: { act: 'letter' }, closest: (s) => (s === 'button' ? letterBtn : null) };
const letterRun = (async () => { for (const fn of listeners.click || []) await fn({ target: letterBtn }); })();
assert.ok(box.innerHTML.includes('disabled') && box.innerHTML.includes('Sending'), 'letter button not disabled while sending');
releaseLetter();
await letterRun;
assert.equal(posted.at(-1)[0], 'abuse/mail/letter');
assert.equal(posted.at(-1)[1].lang, 'en');
assert.ok(box.innerHTML.includes('Sent. Look in ada@example.org'), 'sent line missing: ' + box.innerHTML);
`)
}
