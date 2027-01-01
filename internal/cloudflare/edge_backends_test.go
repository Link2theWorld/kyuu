package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/security"
)

func edgeBackendGate(t *testing.T, srv *httptest.Server) (*WAFApprovalGate, WAFApprovalConfig) {
	t.Helper()
	vault, err := security.OpenVault(filepath.Join(t.TempDir(), "vault"), "test vault passphrase")
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"waf": "waf-fixture", "lists": "lists-fixture", "settings": "settings-fixture", "read": "read-fixture"} {
		if err := vault.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := WAFApprovalConfig{
		Enabled: true, BaseURL: srv.URL, HTTPClient: srv.Client(), ZoneID: "zone",
		WAFTokenVaultRef: "waf", ReadOnlyTokenVaultRef: "read", AllowedApprovers: []string{"oncall"},
		IPList:      IPListConfig{Enabled: true, AccountID: "acct", ID: "list", Name: "kyuu_blocked", TokenVaultRef: "lists"},
		UnderAttack: UnderAttackConfig{Enabled: true, TokenVaultRef: "settings"},
	}
	gate, err := NewWAFApprovalGate(cfg, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	return gate, cfg
}

func applyEdgeFixture(t *testing.T, gate *WAFApprovalGate, action WAFAction, ip string, now time.Time) (WAFAppliedRule, error) {
	t.Helper()
	req, err := gate.CreateRequest(WAFMitigationRequest{SourceIP: ip, Action: action, RequestedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return gate.ApproveAndExecute(context.Background(), req, HumanApproval{RequestID: req.RequestID, ApproverID: "oncall", ApprovedAt: now})
}

func TestIPListAddRemoveExpiryAndCapacity(t *testing.T) {
	var mu sync.Mutex
	var item, late edgeListItem
	var deletes int
	var failConfirmation bool
	const listPath = "/accounts/acct/rules/lists/list"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer lists-fixture" {
			t.Error("list backend used wrong token")
		}
		send := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": v}) }
		switch r.Method + " " + r.URL.Path {
		case "GET " + listPath:
			send(map[string]string{"name": "kyuu_blocked", "kind": "ip"})
		case "GET /zones/zone/rulesets/phases/http_request_firewall_custom/entrypoint":
			fmt.Fprint(w, `{"success":true,"result":{"rules":[{"action":"block","enabled":true,"expression":"ip.src in $kyuu_blocked"}]}}`)
		case "GET " + listPath + "/items":
			if r.URL.Query().Get("search") == "203.0.113.1" && r.URL.Query().Get("cursor") == "" {
				items := make([]edgeListItem, 100)
				for i := range items {
					items[i].IP = fmt.Sprintf("203.0.113.%d", i+100)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "result": items, "result_info": map[string]any{
						"cursors": map[string]string{"after": "next+page"},
					},
				})
				return
			}
			if r.URL.Query().Get("search") == "203.0.113.1" && r.URL.Query().Get("cursor") != "next+page" {
				t.Error("list lookup lost its pagination cursor")
			}
			var items []edgeListItem
			if item.IP != "" && r.URL.Query().Get("search") == item.IP {
				items = append(items, item)
			}
			send(items)
		case "POST " + listPath + "/items":
			var items []edgeListItem
			if err := json.NewDecoder(r.Body).Decode(&items); err != nil || len(items) != 1 || items[0].Comment == "" {
				t.Error("expected single item with ownership marker")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if items[0].IP == "203.0.113.10" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"success":false,"errors":[{"message":"account maximum number of list items reached"}]}`)
				return
			}
			if items[0].IP == "203.0.113.12" { // the answer is lost, and the list does not have the address yet
				late = items[0]
				late.ID = "item-id"
				panic(http.ErrAbortHandler)
			}
			item = items[0]
			item.ID = "item-id"
			failConfirmation = item.IP == "203.0.113.11"
			send(listOperation{ID: "op"})
		case "DELETE " + listPath + "/items":
			var body struct{ Items []struct{ ID string } }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Items) != 1 || body.Items[0].ID != "item-id" {
				t.Error("expected only the owned item ID")
			}
			deletes++
			item = edgeListItem{}
			send(listOperation{ID: "op"})
		case "GET /accounts/acct/rules/lists/bulk_operations/op":
			if failConfirmation {
				failConfirmation = false
				http.Error(w, "operation status timed out", http.StatusGatewayTimeout)
				return
			}
			send(map[string]string{"status": "completed"})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	gate, cfg := edgeBackendGate(t, srv)
	now := time.Now().UTC()
	rule, err := applyEdgeFixture(t, gate, WAFActionBlock, "203.0.113.1", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := gate.Rollback(context.Background(), rule, "oncall"); err != nil {
		t.Fatal(err)
	}
	next, err := applyEdgeFixture(t, gate, WAFActionBlock, "203.0.113.9", now)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := edgeBackendGate(t, srv)
	if _, err := applyEdgeFixture(t, other, WAFActionBlock, "203.0.113.9", now); !errors.Is(err, ErrSourceListed) {
		t.Fatalf("an address that is in the list: %v", err)
	}
	cfg.Enabled, cfg.IPList.Enabled = false, false // what is there ends without the switches as well
	restarted, err := NewWAFApprovalGate(cfg, gate.vault, gate.ledger)
	if err != nil {
		t.Fatal(err)
	}
	restarted.TrackAppliedRules([]WAFAppliedRule{next})
	if ids, err := restarted.RevokeExpired(context.Background(), now); err != nil || len(ids) != 0 {
		t.Fatalf("early expiry: %v, %v", ids, err)
	}
	if ids, err := restarted.RevokeExpired(context.Background(), now.Add(time.Hour)); err != nil || len(ids) != 1 || ids[0] != next.RuleID {
		t.Fatalf("expiry: %v, %v", ids, err)
	}
	if _, err := applyEdgeFixture(t, gate, WAFActionBlock, "203.0.113.10", now); !errors.Is(err, ErrIPListFull) {
		t.Fatalf("full list error = %v", err)
	}
	gate.cfg.SavePending = func(rule WAFAppliedRule) error {
		restarted.TrackAppliedRules([]WAFAppliedRule{rule})
		return nil
	}
	gate.cfg.UpdatePending = func(rule WAFAppliedRule) error {
		if !rule.ExpiresAt.After(now) {
			restarted.TrackAppliedRules([]WAFAppliedRule{rule})
		}
		return nil
	}
	if _, err := applyEdgeFixture(t, gate, WAFActionBlock, "203.0.113.11", now); err == nil {
		t.Fatal("expected uncertain list operation to fail approval")
	}
	if ids, err := restarted.RevokeExpired(context.Background(), now.Add(time.Minute)); err != nil || len(ids) != 1 {
		t.Fatalf("cleanup after uncertain list operation: %v, %v", ids, err)
	}
	gate, _ = edgeBackendGate(t, srv)
	for _, at := range []time.Time{now.Add(-11 * time.Minute), now} {
		if _, err := applyEdgeFixture(t, gate, WAFActionBlock, "203.0.113.12", at); err == nil {
			t.Fatal("expected a lost answer to fail approval")
		}
		tracked := gate.AppliedRules()
		if err := gate.Revoke(context.Background(), tracked[len(tracked)-1], "oncall"); (err == nil) != at.Before(now) {
			t.Errorf("revoked %v after the request: %v", now.Sub(at), err)
		}
	}
	mu.Lock()
	item = late
	mu.Unlock()
	if ids, err := gate.RevokeExpired(context.Background(), now); err != nil || len(ids) != 1 {
		t.Errorf("cleanup after a lost answer: %v, %v", ids, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if item.IP != "" || deletes != 4 {
		t.Fatalf("unexpected final state: %#v, deletes=%d", item, deletes)
	}
}

func TestUnderAttackRestoresPriorLevel(t *testing.T) {
	var mu sync.Mutex
	level, lose := "high", false
	currentLevel := func() string {
		mu.Lock()
		defer mu.Unlock()
		return level
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/zones/zone/settings/security_level" || r.Header.Get("Authorization") != "Bearer settings-fixture" {
			t.Error("unexpected settings API path or token")
		}
		if r.Method == http.MethodPatch {
			var setting struct{ Value string }
			if err := json.NewDecoder(r.Body).Decode(&setting); err != nil {
				t.Error(err)
			}
			if lose {
				lose = false
				panic(http.ErrAbortHandler)
			}
			level = setting.Value
		} else if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"value": level}})
	}))
	defer srv.Close()
	gate, cfg := edgeBackendGate(t, srv)
	now := time.Now().UTC()
	rule, err := applyEdgeFixture(t, gate, WAFActionUnderAttack, "", now)
	if err != nil || currentLevel() != "under_attack" || rule.PreviousSecurityLevel != "high" {
		t.Fatalf("apply Under Attack: %v, level=%s, rule=%+v", err, currentLevel(), rule)
	}
	if err := gate.Rollback(context.Background(), rule, "not-oncall"); !errors.Is(err, ErrUnauthorizedApprover) || currentLevel() != "under_attack" {
		t.Fatalf("unauthorized rollback: %v; level=%s", err, currentLevel())
	}
	if err := gate.Rollback(context.Background(), rule, "oncall"); err != nil || currentLevel() != "high" {
		t.Fatalf("rollback: %v; level=%s", err, currentLevel())
	}
	rule, err = applyEdgeFixture(t, gate, WAFActionUnderAttack, "", now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enabled, cfg.UnderAttack.Enabled = false, false
	restarted, err := NewWAFApprovalGate(cfg, gate.vault, gate.ledger)
	if err != nil {
		t.Fatal(err)
	}
	restarted.TrackAppliedRules([]WAFAppliedRule{rule})
	if ids, err := restarted.RevokeExpired(context.Background(), rule.ExpiresAt); err != nil || len(ids) != 1 || currentLevel() != "high" {
		t.Fatalf("expiry: %v, %v; level=%s", ids, err, currentLevel())
	}

	// The answer is lost, and the mode starts later.
	mu.Lock()
	lose = true
	mu.Unlock()
	gate, _ = edgeBackendGate(t, srv)
	if _, err := applyEdgeFixture(t, gate, WAFActionUnderAttack, "", now); err == nil {
		t.Fatal("expected a lost answer to fail approval")
	}
	if ids, err := gate.RevokeExpired(context.Background(), now); err != nil || len(ids) != 0 {
		t.Errorf("before the mode starts: %v, %v", ids, err)
	}
	mu.Lock()
	level = "under_attack"
	mu.Unlock()
	if ids, err := gate.RevokeExpired(context.Background(), now); err != nil || len(ids) != 1 || currentLevel() != "high" {
		t.Errorf("after the mode started: %v, %v; level=%s", ids, err, currentLevel())
	}
}
