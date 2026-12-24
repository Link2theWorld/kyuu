package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/security"
)

// Only an answer that rules the write out may be reported as a plain failure. After an answer that cannot be used, the
// rules of the zone decide.
func TestWAFWriteOutcome(t *testing.T) {
	const emptyRuleset = `{"success":true,"result":{"id":"rs_1","rules":[]}}`
	tests := []struct {
		name                  string
		handle                http.HandlerFunc
		closed                bool
		unconfirmed, answered bool
	}{
		{"rejected", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, false, false, false},
		{"no connection", nil, true, false, false},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }, false, true, false},
		{"connection dropped", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false, true, false},
		{"unreadable answer", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, false, false, false},
		{"success false", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"success":false}`)) }, false, false, false},
		{"success without the rule", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(emptyRuleset)) }, false, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			vault, err := security.OpenVault(filepath.Join(dir, "vault.enc"), "test-passphrase")
			if err != nil {
				t.Fatal(err)
			}
			if err := vault.Set("cf_waf_token", "synthetic-token"); err != nil {
				t.Fatal(err)
			}
			ledger, err := security.OpenLedger(filepath.Join(dir, "ledger.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					_, _ = w.Write([]byte(emptyRuleset))
					return
				}
				tc.handle(w, r)
			}))
			defer srv.Close()
			if tc.closed {
				srv.Close()
			}
			gate, err := NewWAFApprovalGate(WAFApprovalConfig{
				Enabled: true, BaseURL: srv.URL, ZoneID: "zone-test", WAFTokenVaultRef: "cf_waf_token",
				AllowedApprovers: []string{"operator"}, DefaultTTL: time.Hour, HTTPClient: srv.Client(),
			}, vault, ledger)
			if err != nil {
				t.Fatal(err)
			}
			_, err = gate.UpsertCustomRule(context.Background(), WAFRuleSpec{
				Action: WAFActionBlock, TTL: time.Hour, Predicate: WAFRulePredicate{SourceIPs: []string{"198.51.100.7"}},
			}, WAFRuleGuard{}, HumanApproval{RequestID: "enf_1", ApproverID: "operator", ApprovedAt: time.Now()})
			if err == nil {
				t.Fatal("the write succeeded")
			}
			var we *WAFWriteError
			if got := errors.As(err, &we); got != tc.unconfirmed || (got && we.Answered != tc.answered) {
				t.Fatalf("unconfirmed %v, want %v: %v", got, tc.unconfirmed, err)
			}
		})
	}
}
