package dashboard_test

import (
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
	"github.com/Link2theWorld/kyuu/internal/store"
)

type stubCloudflareDesk struct {
	setup       dashboard.CloudflareSetup
	checkFn     func(dashboard.CloudflareCheckRequest) (dashboard.CloudflareCheckResult, error)
	saveErr     error
	remErr      error
	saved       *dashboard.CloudflareSaveRequest
	removed     bool
	tryRes      dashboard.CloudflareTryResult
	tryErr      error
	tryN        int
	tryApprover string
}

func (s *stubCloudflareDesk) CloudflareSetup() dashboard.CloudflareSetup { return s.setup }
func (s *stubCloudflareDesk) CheckCloudflare(_ context.Context, req dashboard.CloudflareCheckRequest) (dashboard.CloudflareCheckResult, error) {
	if s.checkFn != nil {
		return s.checkFn(req)
	}
	return dashboard.CloudflareCheckResult{
		Zones:   []dashboard.CloudflareZoneChoice{{ID: "z1", Name: "example.org", Plan: "Free"}},
		Missing: []string{"access"},
	}, nil
}
func (s *stubCloudflareDesk) SaveCloudflare(_ context.Context, req dashboard.CloudflareSaveRequest) error {
	s.saved = &req
	return s.saveErr
}
func (s *stubCloudflareDesk) RemoveCloudflare(_ context.Context, _ dashboard.CloudflareRemoveRequest) error {
	s.removed = true
	return s.remErr
}
func (s *stubCloudflareDesk) TryCloudflare(ctx context.Context) (dashboard.CloudflareTryResult, error) {
	s.tryN++
	s.tryApprover = dashboard.CloudflareApprover(ctx)
	return s.tryRes, s.tryErr
}

func TestCloudflareRoutesEnforceGuardAndKeepSecretsOutOfLedgerAndHome(t *testing.T) {
	const (
		readTok = "cf-read-secret-9999999999"
		wafTok  = "cf-waf-secret-8888888888"
		pass    = "vault-pass-secret-777777"
		ip      = "203.0.113.77"
	)
	st := openEmptyStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if err := st.RecordCloudflareEdgeBatch(context.Background(),
		store.CloudflareZoneStatus{ZoneID: "z1", ZoneName: "example.org", Plan: "Free"},
		[]store.CloudflareEdgeEvent{{
			RayID: "ray1", ClientIP: ip, Country: "DE", At: now.Add(-15 * time.Minute),
			Action: "block", Bucket: "blocked", Source: "waf", Path: "/wp-login.php", RuleID: "r1",
		}}, true, now); err != nil {
		t.Fatal(err)
	}

	ledgerPath := filepath.Join(t.TempDir(), "audit_ledger.jsonl")
	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	desk := &stubCloudflareDesk{setup: dashboard.CloudflareSetup{Passphrase: "new"}}
	srv, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		Ledger:            ledger,
		AppConfig:         &core.Config{Cloudflare: core.CloudflareConfig{Enabled: true, ZoneIDs: []string{"z1"}}},
		Now:               func() time.Time { return now },
		EnableInteractive: true,
		Console:           &stubConsoleController{},
		Chat:              &stubChat{},
		Cloudflare:        desk,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Non-loopback or missing origin is rejected.
	badReq := postConsole("/api/v1/cloudflare", `{"token":"`+readTok+`"}`)
	badReq.RemoteAddr = "203.0.113.5:12345"
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized && badRec.Code != http.StatusForbidden {
		t.Fatalf("remote POST /api/v1/cloudflare = %d", badRec.Code)
	}

	// Check token returns zones and missing permissions, never echoes token.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/cloudflare", `{"token":"`+readTok+`"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/cloudflare = %d: %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), readTok) {
		t.Fatalf("check response leaked token: %s", rec.Body)
	}

	// Save writes audit ledger without tokens and returns HomeResponse without client IP or tokens.
	saveBody := `{"read_token":"` + readTok + `","zone_ids":["z1"],"waf_token":"` + wafTok + `","waf_zone_id":"z1","passphrase":"` + pass + `"}`
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/cloudflare/save", saveBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/cloudflare/save = %d: %s", rec.Code, rec.Body)
	}
	for _, secret := range []string{readTok, wafTok, pass, ip} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("save home response leaked %q", secret)
		}
	}
	var home dashboard.HomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
		t.Fatal(err)
	}
	if len(home.Cloudflare) != 1 || home.Cloudflare[0].Stopped24h != 1 || !home.Cloudflare[0].Capped24h || len(home.Cloudflare[0].Countries) != 1 {
		t.Fatalf("home.Cloudflare = %+v", home.Cloudflare)
	}
	if home.CFSetup == nil || home.CFSetup.ReadURL != dashboard.CloudflareReadTokenURL() || home.CFSetup.WAFURL != dashboard.CloudflareWAFTokenURL() {
		t.Fatalf("home.CFSetup URLs = %+v", home.CFSetup)
	}
	const wantReadURL = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22analytics%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22access%22%2C%22type%22%3A%22read%22%7D%5D&accountId=*&zoneId=all&name=KYUU%20read"
	if dashboard.CloudflareReadTokenURL() != wantReadURL {
		t.Fatalf("CloudflareReadTokenURL() = %q, want %q", dashboard.CloudflareReadTokenURL(), wantReadURL)
	}

	// Remove is recorded in ledger and succeeds when desk allows.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/cloudflare/remove", `{}`))
	if rec.Code != http.StatusOK || !desk.removed {
		t.Fatalf("POST /api/v1/cloudflare/remove = %d, removed=%v: %s", rec.Code, desk.removed, rec.Body)
	}

	// Try a block: same guards, page identity for approval, ledger first, no address from the body, sample refused.
	remoteTry := postConsole("/api/v1/cloudflare/try", `{}`)
	remoteTry.RemoteAddr = "203.0.113.5:12345"
	remoteTryRec := httptest.NewRecorder()
	srv.ServeHTTP(remoteTryRec, remoteTry)
	if remoteTryRec.Code >= 200 && remoteTryRec.Code < 300 || desk.tryN != 0 {
		t.Fatalf("remote /try = %d, tryN=%d", remoteTryRec.Code, desk.tryN)
	}

	sampleSrv, err := dashboard.NewServer(dashboard.Config{
		Store: st, Ledger: ledger, Sample: true, EnableInteractive: true,
		Console: &stubConsoleController{}, Chat: &stubChat{}, Cloudflare: desk, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	sampleRec := httptest.NewRecorder()
	sampleSrv.ServeHTTP(sampleRec, postConsole("/api/v1/cloudflare/try", `{}`))
	if sampleRec.Code >= 200 && sampleRec.Code < 300 || desk.tryN != 0 {
		t.Fatalf("sample /try = %d, tryN=%d", sampleRec.Code, desk.tryN)
	}

	desk.tryRes = dashboard.CloudflareTryResult{Made: true, Found: true, Removed: true}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/cloudflare/try", `{"ip":"198.51.100.66"}`))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"removed":true`) || desk.tryN != 1 || desk.tryApprover != "web:loopback" {
		t.Fatalf("POST /try = %d tryN=%d approver=%q body=%s", rec.Code, desk.tryN, desk.tryApprover, rec.Body)
	}
	desk.tryRes = dashboard.CloudflareTryResult{Made: false, Found: false, Removed: true}
	desk.tryErr = &dashboard.CodedError{Code: dashboard.CodeCFUnreachable, Err: errors.New("cf down")}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/cloudflare/try", `{}`))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"cf_unreachable"`) || !strings.Contains(rec.Body.String(), `"made":false`) {
		t.Fatalf("POST /try failure = %d body=%s", rec.Code, rec.Body)
	}
	desk.tryErr = nil

	ledgerRaw, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{readTok, wafTok, pass} {
		if strings.Contains(string(ledgerRaw), secret) {
			t.Fatalf("audit ledger leaked %q", secret)
		}
	}
	if !strings.Contains(string(ledgerRaw), "dashboard.cloudflare.save") || !strings.Contains(string(ledgerRaw), "dashboard.cloudflare.remove") {
		t.Fatalf("ledger missing cloudflare actions:\n%s", ledgerRaw)
	}
}

func TestAssetsPageShowsCloudflareZonesAndAddMenu(t *testing.T) {
	runScript(t, "const homes = "+missedHomes(t)+`;
let home = {
  ...homes.unread,
  setup: { passphrase: '', pending: null, connected: [] },
  cf_setup: { passphrase: '', connected: true, zones: [{ id: 'z1', name: 'example.org', plan: 'Free' }], waf_enabled: true, waf_zone_id: 'z1' },
  cloudflare: [
    {
      id: 'z1', name: 'example.org', plan: 'Free', waf: true,
      stopped_24h: 0, stopped_7d: 0, blocked: 0, challenged: 0, logged: 0,
      hours: Array(24).fill(0), days: Array(7).fill(0), countries: [],
      read_at: new Date().toISOString(),
    },
    {
      id: 'z2', name: 'shop.example.org', plan: 'Pro',
      stopped_24h: 10000, capped_24h: true, stopped_7d: 12000, capped_7d: true,
      blocked: 9000, challenged: 3000, logged: 40,
      hours: Array(24).fill(10), days: [0, 0, 0, 0, 0, 0, 10000],
      countries: [{ cc: 'DE', n: 500 }],
      day: { blocked: 7000, challenged: 2990, logged: 5, countries: [] },
      since: new Date(Date.now() - 36e5 * 2).toISOString(),
      why: 'permission',
    },
  ],
  sites: [{ id: 'example.org', below: ['www.example.org'] }, { id: 'shop.example.org', name: 'My shop', below: [] }],
};
const hash = '#assets';
`+openPage+showPage+`
let text = await show(home, '#assets');
assert.ok(text.includes('href="#assets/.sites"') && !text.includes('My shop'), 'servers and sites are not apart');
text = await show(home, '#assets/.sites');
assert.ok(text.includes('href="#assets/.sites/example.org"') && text.includes('href="#assets/.sites/shop.example.org"'), 'a site is missing');
assert.ok(text.includes('My shop') && !text.includes('www.example.org'), 'the names of the sites are wrong');
assert.ok(page.top.innerHTML.includes('data-menu="add"'), 'Add menu missing');
text = await show(home, '#assets/.sites/example.org');
assert.ok(text.includes('www.example.org'), 'a name below a site is missing');
text = await show(home, '#assets/example.org');
assert.ok(text.includes('Free'), 'plan missing');
assert.ok(text.includes('>0</b>'), 'zero state must display 0, not empty');
text = await show(home, '#assets/shop.example.org/cloudflare');
assert.ok(text.includes('Could not read: No permission'), 'error reason missing');
// All four numbers are of the time that the person chose, and the time before the first record is not a zero.
const facts = (...numbers) => ['Blocked or challenged', 'Blocked', 'Challenged', 'Logged only'].forEach((name, i) => assert.ok(text.includes('>' + numbers[i] + '</b><span>' + name + '<'), name + ' is not ' + numbers[i]));
facts('At least 10,000', '7,000', '2,990', '5');
await press({ span: 'days' });
text = page.page.innerHTML;
facts('At least 12,000', '9,000', '3,000', '40');
assert.equal(text.split('Not recorded yet').length - 1, 6, 'days before the first record');

// Top bar Add menu offers both Server and Cloudflare.
await show(home, '#assets');
await press({ menu: 'add' });
assert.ok(page.top.innerHTML.includes('data-server=""'), 'Add menu missing Server');
assert.ok(page.top.innerHTML.includes('data-cloudflare=""'), 'Add menu missing Cloudflare');

// Try-a-block button in the connected dialog: disabled while running, check/cross lines stopping at the failure.
const { createCloudflare } = await import('./cloudflare.js');
const cfBox = {
  open: false, innerHTML: '',
  addEventListener(kind, fn) { this[kind] = fn; },
  showModal() { this.open = true; },
  close() { this.open = false; this.onclose?.(); },
  querySelector() { return null; },
};
const cfDlg = createCloudflare(cfBox, { check: async () => ({}), send: async () => ({}), words: (c) => 'why:' + c });
const setup = { passphrase: '', connected: true, zones: [{ id: 'z1', name: 'example.org' }], waf_enabled: true, waf_zone_id: 'z1' };
cfDlg.open(makeT('en'), { cf_setup: setup });
assert.ok(cfBox.innerHTML.includes('Try a block'), 'try button missing when blocking on');
let releaseTry;
globalThis.fetch = () => new Promise((yes) => { releaseTry = (body) => yes({ ok: true, json: async () => body }); });
const tryBtn = { dataset: { act: 'tryBlock' }, closest: (s) => (s === 'button' ? tryBtn : null) };
const running = cfBox.click({ target: tryBtn });
assert.ok(cfBox.innerHTML.includes('disabled') && cfBox.innerHTML.includes('Trying a block'), 'button not disabled while trying: ' + cfBox.innerHTML);
releaseTry({ made: true, found: true, removed: true });
await running;
for (const s of ['Rule added', 'Working on your site', 'Removed again']) assert.ok(cfBox.innerHTML.includes(s), 'missing ' + s);

globalThis.fetch = async () => ({ ok: false, json: async () => ({ made: true, found: false, removed: false, code: 'cf_unreachable' }) });
await cfBox.click({ target: tryBtn });
assert.ok(cfBox.innerHTML.includes('Not removed yet') && !cfBox.innerHTML.includes('Removed again'), 'does not say that the rule is still there: ' + cfBox.innerHTML);
assert.ok(cfBox.innerHTML.includes('why:cf_unreachable'), 'coded reason missing');

globalThis.fetch = async () => ({ ok: false, json: async () => ({ made: false, found: false, removed: false }) });
await cfBox.click({ target: tryBtn });
assert.ok(!cfBox.innerHTML.includes('Working on your site'), 'second line after failed first: ' + cfBox.innerHTML);

cfDlg.open(makeT('zh'), { cf_setup: { ...setup, waf_enabled: false } });
assert.ok(!cfBox.innerHTML.includes('data-act="tryBlock"'), 'try button shown without blocking');
`)
}
