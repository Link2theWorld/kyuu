package dashboard_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

type stubTrust struct{ keys []string }

func (s *stubTrust) TrustedKeys() []string { return s.keys }
func (s *stubTrust) TrustKey(fingerprint string) error {
	s.keys = append(s.keys, fingerprint)
	return nil
}

const (
	laptop = "SHA256:AAAAlaptopAAAAlaptopAAAAlaptopAAAAlaptopAAA"
	old    = "SHA256:BBBBoldBBBBoldBBBBoldBBBBoldBBBBoldBBBBoldB"
	office = "SHA256:CCCCofficeCCCCofficeCCCCofficeCCCCofficeCCC"
)

// keysServer is a console over the audit of two servers. The key laptop opens both, and the key old only web-1.
// trusted are the keys that this audit knew.
func keysServer(t *testing.T, trusted ...string) (*dashboard.Server, *stubTrust, *security.Ledger) {
	t.Helper()
	var facts []core.Fact
	for _, host := range []string{"web-1", "web-2"} {
		add := func(kind, key string, data map[string]any) {
			facts = append(facts, core.NewFact("ssh", host, kind, key, data))
		}
		add("host.meta", host, map[string]any{"os_id": "debian", "os_version": "12"})
		add("host.services", host, map[string]any{"init": "systemd", "tools": []string{"sudo"}})
		add("host.sshd", host, map[string]any{"ports": []int{22}, "password_auth": false, "match_blocks": 0, "match_open": 0, "pubkey_auth": true})
		add("host.user", "deploy", map[string]any{"username": "deploy", "uid": 1000, "home": "/home/deploy", "shell": "/bin/bash", "interactive_shell": true, "groups": []string{"deploy"}, "sudo_all": true, "nopasswd": true, "sudoers_file": "/etc/sudoers.d/90-cloud-init-users", "has_password": false})
		keys := map[string][2]string{laptop: {"AAAAlaptop", "anna@laptop"}}
		if host == "web-1" {
			keys[old], keys[office] = [2]string{"AAAAold", "old@example.com"}, [2]string{"AAAAoffice", "office"}
		}
		for fingerprint, k := range keys {
			add("host.authorized_key", "deploy:"+fingerprint, map[string]any{"username": "deploy", "path": "/home/deploy/.ssh/authorized_keys", "fingerprint": fingerprint, "public_key": "ssh-ed25519 " + k[0] + " " + k[1], "comment": k[1]})
		}
	}
	st, ctx := openEmptyStore(t), context.Background()
	if _, err := st.UpsertFacts(ctx, facts); err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	cfg.Trust.TrustedSSHKeyFingerprints = trusted
	var findings []core.Finding
	for _, r := range identity.DefaultRules() {
		found, err := r.Evaluate(ctx, core.NewEvalContext(facts, &cfg, fixedNow))
		if err != nil {
			t.Fatal(err)
		}
		findings = append(findings, found...)
	}
	findings = remediation.AttachRemediations(nil, findings, facts)
	if _, err := st.UpsertRunFindings(ctx, findings, store.Run{Kind: store.RunMission, Time: fixedNow}); err != nil {
		t.Fatal(err)
	}
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	desk := &stubTrust{keys: slices.Clone(trusted)}
	srv, err := dashboard.NewServer(dashboard.Config{Store: st, Ledger: ledger, Now: func() time.Time { return fixedNow }, EnableInteractive: true, Console: &stubConsoleController{}, Chat: &stubChat{}, Trust: desk})
	if err != nil {
		t.Fatal(err)
	}
	return srv, desk, ledger
}

func serveHome(t *testing.T, srv *dashboard.Server, req *http.Request) (dashboard.HomeResponse, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var home dashboard.HomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%s %s = %d: %s", req.Method, req.URL.Path, rec.Code, rec.Body)
	}
	return home, rec.Body.String()
}

// Only the person at the console says that a key is theirs, and only of a key that is there.
func TestTrustRouteHasTheGuardsOfTheOthers(t *testing.T) {
	srv, desk, ledger := keysServer(t)
	const path = "/api/v1/trust"
	for name, tc := range map[string]struct {
		body   string
		change func(*http.Request)
		want   int
	}{
		"another site":     {laptop, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, http.StatusForbidden},
		"a form":           {laptop, func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, http.StatusForbidden},
		"GET":              {laptop, func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		"a key of nowhere": {"SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD", nil, http.StatusBadRequest},
		"no key":           {"", nil, http.StatusBadRequest},
	} {
		req := postConsole(path, `{"fingerprint":"`+tc.body+`"}`)
		if tc.change != nil {
			tc.change(req)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s = %d, want %d: %s", name, rec.Code, tc.want, rec.Body)
		}
	}
	readOnly, err := dashboard.NewServer(dashboard.Config{Store: openEmptyStore(t), Trust: desk})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	readOnly.ServeHTTP(rec, postConsole(path, `{"fingerprint":"`+laptop+`"}`))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("a console that only shows = %d", rec.Code)
	}
	if entries, err := ledger.List(); err != nil || len(entries) != 0 || len(desk.keys) != 0 {
		t.Fatalf("refused requests left %d ledger entries and the keys %v (%v)", len(entries), desk.keys, err)
	}

	home, _ := serveHome(t, srv, postConsole(path, `{"fingerprint":"`+laptop+`"}`))
	if !slices.Equal(desk.keys, []string{laptop}) || len(home.Alerts) != 1 || home.Alerts[0].Host != "web-1" || len(home.Alerts[0].Keys) != 2 {
		t.Errorf("after the answer: keys %v, alerts %+v", desk.keys, home.Alerts)
	}
	if entries, err := ledger.List(); err != nil || len(entries) != 1 || entries[0].Action != "dashboard.trust.key" || entries[0].Actor != "web:loopback" {
		t.Errorf("ledger = %+v (%v)", entries, err)
	}
}

// The steps of an alert were written before the person claimed a key. They must not take it away.
func TestStepsSpareAKeyThatWasJustClaimed(t *testing.T) {
	srv, _, _ := keysServer(t, laptop)
	steps := func(home dashboard.HomeResponse) string {
		if len(home.Alerts) != 1 {
			t.Fatalf("alerts = %+v", home.Alerts)
		}
		return strings.Join(home.Alerts[0].Commands, "\n")
	}
	home, _ := serveHome(t, srv, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if all := steps(home); !strings.Contains(all, "AAAAold") || !strings.Contains(all, "AAAAoffice") {
		t.Fatalf("the steps for two unknown keys:\n%s", all)
	}
	home, _ = serveHome(t, srv, postConsole("/api/v1/trust", `{"fingerprint":"`+office+`"}`))
	if left := steps(home); !strings.Contains(left, "AAAAold") || strings.Contains(left, "AAAAoffice") {
		t.Errorf("the steps after one of them was claimed:\n%s", left)
	}
}

func TestPageAsksOnceWhoseTheKeysAre(t *testing.T) {
	srv, _, _ := keysServer(t)
	_, home := serveHome(t, srv, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	runScript(t, "let home = "+home+"; const hash = '#alerts';"+openPage+`
const count = (text, part) => text.split(part).length - 1;
const shown = () => page.page.innerHTML;
const [a, b] = home.alerts;
assert.equal(home.alerts.length, 2);
assert.equal(count(shown(), 'href="#alerts/'), 1, 'one question for both servers');
assert.match(shown(), /web-1, web-2/);
assert.match(page.side.innerHTML, /<span class="count">1</);
location.hash = '#alerts/' + b.id;
turn();
assert.equal(count(shown(), 'data-mine='), 3, 'each key once');
assert.match(shown(), /anna@laptop[^]*web-1 · deploy[^]*web-2 · deploy/);
assert.doesNotMatch(shown(), /AAAAold/);
await press({ foreign: '`+old+`' });
assert.match(shown(), /AAAAold/);
assert.doesNotMatch(shown(), /\/AAAAlaptop\/s/, 'only the steps for the key that was asked about');
assert.equal(sent.length, 0, 'KYUU deletes no key');
// The answer closes nothing while web-1 still has keys to ask about.
home = { ...home, alerts: [{ ...a, keys: a.keys.slice(1) }] };
globalThis.answers = { '/api/v1/trust': home };
await press({ mine: '`+laptop+`' });
assert.deepEqual(sent, [['/api/v1/trust', { fingerprint: '`+laptop+`' }]]);
assert.equal(count(shown(), 'data-mine='), 2);
location.hash = '#assets';
turn();
assert.doesNotMatch(shown(), /class="pill later"/, 'the question is no weakness of a server');
`)
}

// The same advice for several servers is one row, and each server keeps its steps and its number.
func TestPageJoinsTheSameAlertOfSeveralServers(t *testing.T) {
	srv, _, _ := keysServer(t, "SHA256:nobody")
	_, home := serveHome(t, srv, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	runScript(t, "const home = "+home+"; const hash = '#alerts';"+openPage+`
const count = (text, part) => text.split(part).length - 1;
const shown = () => page.page.innerHTML;
assert.equal(home.alerts.length, 2);
home.alerts.push({ ...home.alerts[0], id: 'c0000000', raw: 'Another one on the same server' });
await refresh();
assert.equal(count(shown(), 'href="#alerts/'), 2, 'the second problem of one server has its own row');
assert.ok(shown().split('data-urgency="' + home.alerts[0].u + '"')[1].includes('<b class="num">2</b>'), 'the number of rows');
location.hash = '#alerts/' + home.alerts[1].id;
turn();
for (const a of home.alerts.slice(0, 2)) {
  assert.ok(shown().includes('data-hand="' + a.id + '"'), a.host + ' cannot be handed over');
  assert.ok(shown().includes('data-copy="' + a.id + ' cmd"') === a.cmd.length > 0, a.host + ' lost its steps');
}
assert.ok(!shown().includes('data-hand="c0000000"'));
`)
}
