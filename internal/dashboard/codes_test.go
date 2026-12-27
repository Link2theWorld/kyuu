package dashboard_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// The page must have a way to change each setting that the server takes.
func TestPageChangesEverySetting(t *testing.T) {
	src, err := os.ReadFile("chat.go")
	if err != nil {
		t.Fatal(err)
	}
	names := regexp.MustCompile(`(?m)^\tcase "(\w+)":\n\t\tapply = `).FindAllStringSubmatch(string(src), -1)
	if len(names) < 2 {
		t.Fatalf("found only %d settings", len(names))
	}
	js := dashboard.EmbeddedScripts()["app.js"]
	for _, m := range names {
		if !strings.Contains(js, "'settings/"+m[1]+"'") {
			t.Errorf("app.js never changes the setting %q", m[1])
		}
	}
}

// Every code the server can send must have copy. TestConsoleCopyIsCompleteInFourLanguages checks the copy itself.
func TestEveryCodeHasCopy(t *testing.T) {
	src, err := os.ReadFile("codes.go")
	if err != nil {
		t.Fatal(err)
	}
	js := dashboard.EmbeddedScripts()["i18n.js"]
	_, table, ok := strings.Cut(js, "export const REASONS = {")
	if !ok {
		t.Fatal("i18n.js has no REASONS")
	}
	copyOf := make(map[string]string)
	for _, m := range regexp.MustCompile(`(\w+): '(\w+)'`).FindAllStringSubmatch(table, -1) {
		copyOf[m[1]] = m[2]
	}
	codes := regexp.MustCompile(`(?m)^\tCode\w+\s+= "(\w+)"`).FindAllStringSubmatch(string(src), -1)
	if len(codes) < 15 {
		t.Fatalf("found only %d codes", len(codes))
	}
	want := map[string]bool{"offline": true} // set by the page itself
	for _, m := range codes {
		want[m[1]] = true
	}
	for code := range want {
		if key := copyOf[code]; key == "" || !strings.Contains(js, "\n  "+key+": [") {
			t.Errorf("code %q has no copy (key %q)", code, key)
		}
	}
	for code := range copyOf {
		if !want[code] {
			t.Errorf("i18n.js explains %q, which the server never sends", code)
		}
	}
}

func TestWAFActionsAreTitledByWhatTheyMatch(t *testing.T) {
	const internal = "kyuu auto-defense: ai_pentest_agent (abnd_4be5d98688007b5c)"
	rules := map[string]string{
		`{"predicate":{"source_cidrs":["198.51.100.44/32"]}}`:                                                    "198.51.100.44",
		`{"predicate":{"source_ips":["198.51.100.44"],"source_cidrs":["2001:db8::1/128","203.0.113.0/24"]}}`:     "198.51.100.44 +2",
		`{"predicate":{"source_ips":["198.51.100.44"],"path_prefixes":["/admin"],"exclude_paths":["/healthz"]}}`: "198.51.100.44 · /admin",
		`{"predicate":{"behavior":{"paths":["/.env","/wp-login.php"],"user_agent_tokens":["sqlmap"]}}}`:          "/.env +1 · sqlmap",
		`{"predicate":{"hostnames":["shop.example"],"behavior":{"path_families":["/scan-"],"asns":[64500]}}}`:    "/scan- · AS64500",
		`{"predicate":{"header_matches":{"x-scan":"1","x-a":"2"}}}`:                                              "x-a +1",
		`{"predicate":{"behavior":null}}`: "",
		`not json`:                        "",
	}
	var records []core.EnforcementRecord
	var want []string
	for candidate, subject := range rules {
		records = append(records, core.EnforcementRecord{Kind: "waf_rule", TargetID: "host-02", Subject: internal, Candidate: candidate, Status: core.EnforcementPending})
		want = append(want, subject)
	}
	srv, _ := newConsoleServer(t, &stubChat{}, &stubConsoleController{}, records...)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	var home dashboard.HomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
		t.Fatal(err)
	}
	if len(home.Actions) != len(want) {
		t.Fatalf("%d actions, want %d", len(home.Actions), len(want))
	}
	for i, a := range home.Actions { // newest first, in the order they were given
		if a.Subject != want[i] {
			t.Errorf("%s is titled %q, want %q", records[i].Candidate, a.Subject, want[i])
		}
	}
}

func TestFailuresCarryACode(t *testing.T) {
	srv, _ := newChatServer(t, &stubChat{})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/chats", `{"text":"busy"}`))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"busy"`) {
		t.Errorf("busy chat = %d %s", rec.Code, rec.Body.String())
	}

	locked, err := dashboard.NewServer(dashboard.Config{Store: openEmptyStore(t), AuthToken: "synthetic-console-token"})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	locked.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"code":"sign_in"`) {
		t.Errorf("without a token = %d %s", rec.Code, rec.Body.String())
	}
}

// Step 2 of the response is "block the address": on the host whose decoy was used, or at the edge.
func TestAnActiveBlockTicksTheBlockStep(t *testing.T) {
	for _, tc := range []struct {
		target, subject string
		status          core.EnforcementStatus
		want            bool
	}{
		{"host-02", "198.51.100.77", core.EnforcementActive, true},
		{"", "198.51.100.77", core.EnforcementActive, true},
		{"host-01", "198.51.100.77", core.EnforcementActive, false},
		{"host-02", "198.51.100.44", core.EnforcementActive, false},
		{"host-02", "198.51.100.77", core.EnforcementRolledBack, false},
		{"host-02", "198.51.100.77", core.EnforcementExpired, false},
	} {
		srv, _ := newConsoleServer(t, &stubChat{}, &stubConsoleController{}, core.EnforcementRecord{
			Kind: "block_source", TargetID: tc.target, Subject: tc.subject, Status: tc.status,
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
		var home dashboard.HomeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
			t.Fatal(err)
		}
		if steps := home.Intrusions[0].Steps; steps[0] || steps[1] != tc.want || steps[2] || steps[3] {
			t.Errorf("%s of %s on %q: steps = %v, want step 2 = %v", tc.status, tc.subject, tc.target, steps, tc.want)
		}
	}
}
