package cloudflare

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A block has to end at its time while KYUU is off, and a zone that does not take the clause still gets the block.
func TestARuleEndsByItself(t *testing.T) {
	const desc = "KYUU auto-defense req=wafreq_1 expires=2027-01-01T00:00:00Z origin=kyuu"
	for _, knows := range []bool{true, false} {
		var wrote string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rules := []map[string]any{}
			if r.Method == http.MethodPost {
				var rule cfCustomRulePayload
				_ = json.NewDecoder(r.Body).Decode(&rule)
				if !knows && strings.Contains(rule.Expression, "timestamp") {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10020,"message":"unknown field"}]}`))
					return
				}
				wrote = rule.Expression
			}
			if wrote != "" {
				rules = append(rules, map[string]any{"id": "r1", "action": "block", "expression": wrote, "description": desc, "enabled": true})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rs1", "rules": rules}})
		}))
		g := &WAFApprovalGate{cfg: WAFApprovalConfig{BaseURL: srv.URL, HTTPClient: srv.Client()}}
		_, id, err := g.addRule(context.Background(), "token", "zone", WAFPhaseCustom, cfCustomRulePayload{Action: "block", Expression: "ip.src eq 192.0.2.1", Description: desc, Enabled: true})
		if err != nil || id != "r1" {
			t.Fatalf("knows=%v: %q, %v", knows, id, err)
		}
		if want := "(ip.src eq 192.0.2.1) and http.request.timestamp.sec lt 1798761600"; knows && wrote != want {
			t.Errorf("wrote %q, want %q", wrote, want)
		}
		rs, _, err := g.fetchRulesetByPhase(context.Background(), "token", "zone", WAFPhaseCustom)
		if err != nil || rs.Rules[0].Expression != "ip.src eq 192.0.2.1" {
			t.Errorf("knows=%v: the rule reads back as %+v, %v", knows, rs.Rules, err)
		}
		srv.Close()
	}
}
