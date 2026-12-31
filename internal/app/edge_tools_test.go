package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

func findTool(t *testing.T, tools []toolbridge.Tool, name string) toolbridge.Tool {
	t.Helper()
	for _, tl := range tools {
		if tl.Name == name {
			return tl
		}
	}
	t.Fatalf("tool %q not found", name)
	return toolbridge.Tool{}
}

func TestEdgeToolsRedactionGuardEnforcerAndUnderAttack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	st, err := store.Open(filepath.Join(dir, "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger, err := security.OpenLedger(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	vault, err := security.OpenVault(filepath.Join(dir, "vault.enc"), "test-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_read", "tok-read-111"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_waf", "tok-waf-222"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_ua", "tok-ua-333"); err != nil {
		t.Fatal(err)
	}

	// Seed attack aggregates and zone security/DNS facts.
	if err := st.RecordCloudflareEdgeBatch(ctx,
		store.CloudflareZoneStatus{ZoneID: "z1", ZoneName: "example.org", Plan: "Free"},
		[]store.CloudflareEdgeEvent{
			{RayID: "r1", ClientIP: "203.0.113.42", Country: "DE", At: now.Add(-10 * time.Minute), Action: "block", Bucket: "blocked", Source: "firewallManaged", Path: "/wp-login.php", RuleID: "rule-1"},
			{RayID: "r2", ClientIP: "203.0.113.42", Country: "DE", At: now.Add(-5 * time.Minute), Action: "managed_challenge", Bucket: "challenged", Source: "firewallCustom", Path: "/admin", RuleID: "rule-2"},
		}, false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFacts(ctx, []core.Fact{
		core.NewFact(cloudflare.CollectorID, "cloudflare", cloudflare.FactCloudflareZoneSecurity, "z1", map[string]any{
			"zone_id": "z1", "zone_name": "example.org", "zone_plan": "Free",
			"ssl_mode": "flexible", "always_use_https": false, "security_level": "essentially_off",
			"waf_enabled": false, "managed_ruleset_enabled": false,
		}),
		core.NewFact(cloudflare.CollectorID, "cloudflare", cloudflare.FactCloudflareZoneSecurity, "z2", map[string]any{
			"zone_id": "z2", "zone_name": "example.net", "ssl_mode": "strict", "security_level": "medium",
		}),
		core.NewFact(cloudflare.CollectorID, "cloudflare", cloudflare.FactCloudflareDNSRecord, "z1:A:origin.example.org:rec1", map[string]any{
			"zone_id": "z1", "zone_name": "example.org", "name": "origin.example.org",
			"record_type": "A", "target": "203.0.113.10", "proxied": false, "origin_ip_exposed": true,
		}),
	}); err != nil {
		t.Fatal(err)
	}

	// Mock Cloudflare WAF + Security Level API.
	type mockRule struct {
		ID          string `json:"id"`
		Action      string `json:"action"`
		Expression  string `json:"expression"`
		Description string `json:"description"`
	}
	var (
		mu             sync.Mutex
		securityLevel  = "medium"
		appliedActions []string
		rules          []mockRule
		deletedRules   int
	)
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs1", "phase": "http_request_firewall_custom", "rules": rules},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/rulesets/rs1/rules":
			var body mockRule
			_ = json.NewDecoder(r.Body).Decode(&body)
			appliedActions = append(appliedActions, body.Action)
			body.ID = fmt.Sprintf("rule-%d", len(appliedActions))
			rules = append(rules, body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs1", "phase": "http_request_firewall_custom", "rules": rules},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/z1/rulesets/rs1/rules/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/z1/rulesets/rs1/rules/")
			kept := rules[:0]
			for _, rule := range rules {
				if rule.ID == id {
					deletedRules++
					continue
				}
				kept = append(kept, rule)
			}
			rules = kept
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs1", "phase": "http_request_firewall_custom", "rules": rules},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/settings/security_level":
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"id":"security_level","value":%q}}`, securityLevel)
		case r.Method == http.MethodPatch && r.URL.Path == "/zones/z1/settings/security_level":
			var body struct{ Value string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			securityLevel = body.Value
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"id":"security_level","value":%q}}`, securityLevel)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfSrv.Close()

	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.LedgerPath = filepath.Join(dir, "ledger.jsonl")
	cfg.Enforcement.Mode = core.EnforcementModeAuto
	cfg.Cloudflare = core.CloudflareConfig{
		Enabled:               true,
		APIBaseURL:            cfSrv.URL,
		ReadOnlyTokenVaultRef: "cf_read",
		ZoneIDs:               []string{"z1"},
		WAF: core.CloudflareWAF{
			Enabled:          true,
			ZoneID:           "z1",
			WAFTokenVaultRef: "cf_waf",
			AllowedApprovers: []string{"web:loopback"},
			UnderAttack:      core.CloudflareUnderAttack{Enabled: false, TokenVaultRef: "cf_ua"},
		},
	}

	g := GlobalOptions{HTTPClient: cfSrv.Client(), Now: func() time.Time { return now }}
	rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Vault: vault, Ledger: ledger})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if _, err := rt.enforcer.AddOwner(ctx, "203.0.113.55", "web:loopback"); err != nil {
		t.Fatal(err)
	}

	redactor := llm.NewRedactor()
	gateDisabled, err := newWAFGate(g, &cfg, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	toolsWithoutUA := edgeTools(&cfg, st, rt.enforcer, gateDisabled, redactor, edgeToolsOptions{Actor: chatGuardActor, Approver: "web:loopback", Now: g.nowUTC})
	if len(toolsWithoutUA) != 3 {
		t.Fatalf("expected 3 tools without under_attack, got %d", len(toolsWithoutUA))
	}

	// Enable under_attack and build all 4 tools.
	cfg.Cloudflare.WAF.UnderAttack.Enabled = true
	gate, err := newWAFGate(g, &cfg, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	tools := edgeTools(&cfg, st, rt.enforcer, gate, redactor, edgeToolsOptions{Actor: chatGuardActor, Approver: "web:loopback", Now: g.nowUTC})
	if len(tools) != 4 {
		t.Fatalf("expected 4 tools with under_attack, got %d", len(tools))
	}

	// 1. cloudflare_attacks (look): redacts IPs and returns counts by action + top paths.
	attacksTool := findTool(t, tools, "cloudflare_attacks")
	if attacksTool.Act != core.ActLook {
		t.Fatalf("cloudflare_attacks Act = %q", attacksTool.Act)
	}
	attacksOut, err := attacksTool.Run(ctx, map[string]any{"zone": "z1", "period": "24h"})
	if err != nil {
		t.Fatalf("cloudflare_attacks: %v", err)
	}
	attacksJSON, _ := json.Marshal(attacksOut)
	if strings.Contains(string(attacksJSON), "203.0.113.42") || strings.Contains(string(attacksJSON), "example.org") {
		t.Fatalf("cloudflare_attacks leaked raw IP or domain: %s", attacksJSON)
	}
	restoredAttacks := redactor.Restore(string(attacksJSON))
	if !strings.Contains(string(attacksJSON), `"managed_challenge":1`) || !strings.Contains(restoredAttacks, `"/wp-login.php"`) || !strings.Contains(restoredAttacks, `"203.0.113.42"`) {
		t.Fatalf("cloudflare_attacks missing expected aggregates: %s", attacksJSON)
	}

	// 2. cloudflare_settings (look): reports weak zone settings and exposed origin DNS without raw IP.
	settingsTool := findTool(t, tools, "cloudflare_settings")
	if settingsTool.Act != core.ActLook {
		t.Fatalf("cloudflare_settings Act = %q", settingsTool.Act)
	}
	settingsOut, err := settingsTool.Run(ctx, map[string]any{"zone": "z1"})
	if err != nil {
		t.Fatalf("cloudflare_settings: %v", err)
	}
	settingsJSON, _ := json.Marshal(settingsOut)
	if strings.Contains(string(settingsJSON), "203.0.113.10") || strings.Contains(string(settingsJSON), "example.org") {
		t.Fatalf("cloudflare_settings leaked raw IP or domain: %s", settingsJSON)
	}
	for _, want := range []string{"ssl_mode is flexible", "always_use_https is off", "waf is disabled", "unproxied DNS"} {
		if !strings.Contains(string(settingsJSON), want) {
			t.Errorf("cloudflare_settings missing %q: %s", want, settingsJSON)
		}
	}

	// What the token could not read is unknown, not off.
	unread, err := settingsTool.Run(ctx, map[string]any{"zone": "z2"})
	unreadJSON, _ := json.Marshal(unread)
	if err != nil || !strings.Contains(string(unreadJSON), `"weaknesses":["always_use_https is unknown","waf is unknown"]`) || strings.Contains(string(unreadJSON), "waf_enabled") {
		t.Errorf("cloudflare_settings of z2: %s, %v", unreadJSON, err)
	}

	// 3. cloudflare_block (change): goes through Enforcer.ProcessDirect.
	blockTool := findTool(t, tools, "cloudflare_block")
	if blockTool.Act != core.ActChange {
		t.Fatalf("cloudflare_block Act = %q", blockTool.Act)
	}
	// Protected loopback address is refused by the guard.
	refusedOut, err := blockTool.Run(ctx, map[string]any{"address": "127.0.0.1", "action": "block", "lifetime": "1h"})
	if err != nil {
		t.Fatalf("protected IP block returned error instead of refused outcome: %v", err)
	}
	refusedJSON, _ := json.Marshal(refusedOut)
	if !strings.Contains(string(refusedJSON), `"status":"refused"`) {
		t.Fatalf("expected refused status for 127.0.0.1: %s", refusedJSON)
	}
	// Owner address queues for approval rather than blocking automatically.
	ownerOut, err := blockTool.Run(ctx, map[string]any{"address": "203.0.113.55", "action": "block", "lifetime": "1h"})
	if err != nil {
		t.Fatalf("owner block err = %v", err)
	}
	ownerJSON, _ := json.Marshal(ownerOut)
	if !strings.Contains(string(ownerJSON), `"status":"pending"`) {
		t.Fatalf("expected pending status for owner address: %s", ownerJSON)
	}
	// Valid public IP (even via placeholder) executes with managed_challenge and can be undone.
	placeholder := redactor.RedactIP("203.0.113.42")
	execOut, err := blockTool.Run(ctx, map[string]any{"address": placeholder, "action": "managed_challenge", "lifetime": "2h"})
	if err != nil {
		t.Fatalf("cloudflare_block valid IP: %v", err)
	}
	execMap := execOut.(map[string]any)
	if execMap["status"] != string(core.EnforcementActive) || execMap["action"] != "managed_challenge" {
		t.Fatalf("unexpected block result: %+v", execMap)
	}
	mu.Lock()
	gotActions := append([]string(nil), appliedActions...)
	mu.Unlock()
	if len(gotActions) != 1 || gotActions[0] != "managed_challenge" {
		t.Fatalf("cloudflare API actions = %v, want [managed_challenge]", gotActions)
	}
	// Rollback undoes the applied edge rule through Enforcer.
	if _, err := rt.enforcer.Rollback(ctx, execMap["id"].(string), "web:loopback", "test undo"); err != nil {
		t.Fatalf("rollback cloudflare_block: %v", err)
	}
	mu.Lock()
	gotDeleted := deletedRules
	mu.Unlock()
	if gotDeleted != 1 {
		t.Fatalf("deletedRules after rollback = %d, want 1", gotDeleted)
	}

	// Block action also flows through Enforcer to Cloudflare.
	blockOut, err := blockTool.Run(ctx, map[string]any{"address": "203.0.113.43", "action": "block", "lifetime": "1h"})
	if err != nil {
		t.Fatalf("cloudflare_block action=block: %v", err)
	}
	blockMap := blockOut.(map[string]any)
	if blockMap["status"] != string(core.EnforcementActive) || blockMap["action"] != "block" {
		t.Fatalf("unexpected block result: %+v", blockMap)
	}
	mu.Lock()
	gotActions = append([]string(nil), appliedActions...)
	mu.Unlock()
	if len(gotActions) != 2 || gotActions[1] != "block" {
		t.Fatalf("cloudflare API actions = %v, want [managed_challenge block]", gotActions)
	}

	// 4. cloudflare_under_attack (change): refuses unauthorized actor, succeeds for allowed approver, and restores at expiry.
	unauthTools := edgeTools(&cfg, st, rt.enforcer, gate, redactor, edgeToolsOptions{Actor: chatGuardActor, Approver: "nobody", Now: g.nowUTC})
	if _, err := findTool(t, unauthTools, "cloudflare_under_attack").Run(ctx, map[string]any{"lifetime": "30m"}); err == nil {
		t.Fatalf("expected unauthorized actor to be refused by WAF gate")
	}
	uaTool := findTool(t, tools, "cloudflare_under_attack")
	if uaTool.Act != core.ActChange {
		t.Fatalf("cloudflare_under_attack Act = %q", uaTool.Act)
	}
	// The question to the person names the zone in kyuu.yaml, whatever the model writes.
	if about := uaTool.About(ctx, map[string]any{"lifetime": "2h", "zone": "other.example"}); about != "example.org · 2 h" {
		t.Errorf("the question is about %q", about)
	}
	uaOut, err := uaTool.Run(ctx, map[string]any{"lifetime": "30m", "reason": "L7 flood"})
	if err != nil {
		t.Fatalf("cloudflare_under_attack: %v", err)
	}
	uaMap := uaOut.(map[string]any)
	if uaMap["action"] != "under_attack" || uaMap["previous_security_level"] != "medium" {
		t.Fatalf("under_attack result = %+v", uaMap)
	}
	mu.Lock()
	lvl := securityLevel
	mu.Unlock()
	if lvl != "under_attack" {
		t.Fatalf("security_level = %q, want under_attack", lvl)
	}
	if _, err := revokeExpiredWAFRules(ctx, &cfg, gate, now.Add(time.Hour)); err != nil {
		t.Fatalf("revokeExpiredWAFRules: %v", err)
	}
	mu.Lock()
	lvl = securityLevel
	mu.Unlock()
	if lvl != "medium" {
		t.Fatalf("security_level after expiry = %q, want medium", lvl)
	}
}
