package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

type trialCF struct {
	mu            sync.Mutex
	rules         []map[string]any
	items         []map[string]any
	seq           int
	itemSeq       int
	wrote         bool
	lookupFailed  bool
	failOneLookup bool
	failDelete    bool
	cancelOnWrite context.CancelFunc
	sawExpr       string
	sawAction     string
	sawExpires    time.Time
}

func (f *trialCF) send(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *trialCF) snapshotRuleset() map[string]any {
	rules := make([]map[string]any, len(f.rules))
	copy(rules, f.rules)
	return map[string]any{"id": "rs1", "phase": "http_request_firewall_custom", "rules": rules}
}

func (f *trialCF) serve(w http.ResponseWriter, r *http.Request) {
	const entry = "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint"
	const listRoot = "/accounts/acct1/rules/lists/list1"
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(r.URL.Path, "/accounts/acct1/") {
		if auth != "Bearer list-tok" {
			w.WriteHeader(http.StatusForbidden)
			f.send(w, map[string]any{"success": false})
			return
		}
	} else if auth != "Bearer waf-tok" && auth != "Bearer list-tok" {
		w.WriteHeader(http.StatusForbidden)
		f.send(w, map[string]any{"success": false})
		return
	}

	f.mu.Lock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == entry:
		if f.wrote && f.failOneLookup && !f.lookupFailed {
			f.lookupFailed = true
			f.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			f.send(w, map[string]any{"success": false})
			return
		}
		out := f.snapshotRuleset()
		f.mu.Unlock()
		f.send(w, map[string]any{"success": true, "result": out})
	case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/rulesets/rs1/rules":
		var body struct {
			Action      string `json:"action"`
			Expression  string `json:"expression"`
			Description string `json:"description"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			f.send(w, map[string]any{"success": false})
			return
		}
		f.seq++
		rule := map[string]any{
			"id": fmt.Sprintf("rule-%d", f.seq), "action": body.Action, "expression": body.Expression,
			"description": body.Description, "enabled": true,
		}
		f.rules = append(f.rules, rule)
		f.wrote = true
		f.sawExpr, f.sawAction = body.Expression, body.Action
		for _, field := range strings.Fields(body.Description) {
			if v, ok := strings.CutPrefix(field, "expires="); ok {
				f.sawExpires, _ = time.Parse(time.RFC3339, v)
			}
		}
		cancelFn := f.cancelOnWrite
		out := f.snapshotRuleset()
		f.mu.Unlock()
		if cancelFn != nil {
			cancelFn()
		}
		f.send(w, map[string]any{"success": true, "result": out})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/z1/rulesets/rs1/rules/"):
		if f.failDelete {
			f.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			f.send(w, map[string]any{"success": false})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/zones/z1/rulesets/rs1/rules/")
		f.rules = slices.DeleteFunc(f.rules, func(m map[string]any) bool { return m["id"] == id })
		f.mu.Unlock()
		f.send(w, map[string]any{"success": true, "result": map[string]any{}})
	case r.Method == http.MethodGet && r.URL.Path == listRoot:
		f.mu.Unlock()
		f.send(w, map[string]any{"success": true, "result": map[string]any{"name": "kyuu_block", "kind": "ip"}})
	case r.Method == http.MethodGet && r.URL.Path == listRoot+"/items":
		search := r.URL.Query().Get("search")
		found := []map[string]any{}
		for _, it := range f.items {
			if it["ip"] == search {
				found = append(found, it)
			}
		}
		f.mu.Unlock()
		f.send(w, map[string]any{"success": true, "result": found})
	case r.Method == http.MethodPost && r.URL.Path == listRoot+"/items":
		var body []struct {
			IP      string `json:"ip"`
			Comment string `json:"comment"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, b := range body {
			f.itemSeq++
			f.items = append(f.items, map[string]any{"id": fmt.Sprintf("it-%d", f.itemSeq), "ip": b.IP, "comment": b.Comment})
		}
		f.mu.Unlock()
		f.send(w, map[string]any{"success": true, "result": map[string]any{"operation_id": "op1"}})
	case r.Method == http.MethodDelete && r.URL.Path == listRoot+"/items":
		var body struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ids := map[string]bool{}
		for _, it := range body.Items {
			ids[it.ID] = true
		}
		f.items = slices.DeleteFunc(f.items, func(m map[string]any) bool { return ids[m["id"].(string)] })
		f.mu.Unlock()
		f.send(w, map[string]any{"success": true, "result": map[string]any{"operation_id": "op1"}})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/accounts/acct1/rules/lists/bulk_operations/"):
		f.mu.Unlock()
		f.send(w, map[string]any{"success": true, "result": map[string]any{"status": "completed"}})
	default:
		f.mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		f.send(w, map[string]any{"success": false})
	}
}

func TestTryCloudflareLeavesNothingBehind(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ipList      bool
		lookupFails bool
		cancelWrite bool
		removeFails bool
	}{
		{name: "works"},
		{name: "lookup fails", lookupFails: true},
		{name: "request cancelled after rule was made", cancelWrite: true},
		{name: "ip list mode", ipList: true},
		{name: "failed removal leaves record for the sweep", removeFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &trialCF{}
			if tc.ipList {
				f.rules = []map[string]any{{
					"id": "user-block", "action": "block", "expression": "ip.src in $kyuu_block",
					"description": "owner list rule", "enabled": true,
				}}
			}
			srv := httptest.NewServer(http.HandlerFunc(f.serve))
			defer srv.Close()

			dir := t.TempDir()
			cfg := core.DefaultConfig()
			cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
			cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
			cfg.Storage.LedgerPath = filepath.Join(dir, "ledger.jsonl")
			cfg.Cloudflare.Enabled = true
			cfg.Cloudflare.APIBaseURL = srv.URL
			cfg.Cloudflare.ReadOnlyTokenVaultRef = "cf_read"
			cfg.Cloudflare.WAF.Enabled = true
			cfg.Cloudflare.WAF.ZoneID = "z1"
			cfg.Cloudflare.WAF.WAFTokenVaultRef = "cf_waf"
			cfg.Cloudflare.WAF.AllowedApprovers = []string{"web:loopback", "web:bearer"}
			if tc.ipList {
				cfg.Cloudflare.WAF.IPList = core.CloudflareIPList{
					Enabled: true, AccountID: "acct1", ListID: "list1", ListName: "kyuu_block", TokenVaultRef: "cf_list",
				}
			}
			cfgPath := filepath.Join(dir, "kyuu.yaml")
			if err := core.SaveConfig(cfgPath, &cfg); err != nil {
				t.Fatal(err)
			}
			const pass = "trial-vault-passphrase"
			vault, err := security.OpenVault(cfg.Storage.VaultPath, pass)
			if err != nil {
				t.Fatal(err)
			}
			for ref, tok := range map[string]string{"cf_read": "read-tok", "cf_waf": "waf-tok", "cf_list": "list-tok"} {
				if err := vault.Set(ref, tok); err != nil {
					t.Fatal(err)
				}
			}
			st, err := store.Open(cfg.Storage.DBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()

			g := GlobalOptions{ConfigPath: cfgPath, Passphrase: pass, HTTPClient: srv.Client(), NonInteractive: true, Stdout: io.Discard, Stderr: io.Discard}
			key := &vaultKey{g: g, passphrase: pass}
			desk := &cloudflareDesk{setupDesk: &setupDesk{key: key, g: g, cfg: &cfg, st: st}}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.lookupFails {
				f.failOneLookup = true
			}
			if tc.cancelWrite {
				f.cancelOnWrite = cancel
			}
			if tc.removeFails {
				f.failDelete = true
			}
			start := time.Now().UTC()
			res, err := desk.TryCloudflare(dashboard.WithCloudflareApprover(ctx, "web:bearer"))
			if tc.removeFails {
				if res != (dashboard.CloudflareTryResult{Made: true, Found: true, Removed: false}) || err != nil {
					t.Fatalf("failed removal result = %+v, err = %v", res, err)
				}
				if open, oErr := hasOpenCloudflareRules(context.Background(), st, &cfg); oErr != nil || !open {
					t.Fatalf("record dropped while rule may still exist: open=%v err=%v", open, oErr)
				}
				f.mu.Lock()
				f.failDelete = false
				f.mu.Unlock()
				sweepGate, gErr := newWAFGate(g, &cfg, vault, security.OpenLedgerForRemoval(cfg.Storage.LedgerPath))
				if gErr != nil {
					t.Fatal(gErr)
				}
				if _, sErr := revokeExpiredWAFRules(context.Background(), &cfg, sweepGate, time.Now().UTC().Add(cloudflareTryTTL+time.Minute)); sErr != nil {
					t.Fatalf("sweep after failed trial removal: %v", sErr)
				}
			}

			f.mu.Lock()
			rulesLeft := slices.Clone(f.rules)
			itemsLeft := slices.Clone(f.items)
			sawExpr, sawAction, sawExpires := f.sawExpr, f.sawAction, f.sawExpires
			f.mu.Unlock()

			if tc.cancelWrite {
				// Cancellation must not leave a rule on Cloudflare or an open record on disk.
				if len(rulesLeft) != 0 || !res.Removed {
					t.Fatalf("cancelled trial left rules=%v res=%+v err=%v", rulesLeft, res, err)
				}
			}

			switch {
			case tc.lookupFails:
				if !res.Made || res.Found || !res.Removed {
					t.Fatalf("lookup failure result = %+v, want made, not found, removed", res)
				}
				var coded *dashboard.CodedError
				if !errors.As(err, &coded) || coded.Code != dashboard.CodeCFUnreachable {
					t.Fatalf("lookup failure error = %v, want code %s", err, dashboard.CodeCFUnreachable)
				}
			case tc.cancelWrite:
				if !res.Removed {
					t.Fatalf("cancelled trial removed=%v", res.Removed)
				}
			case tc.removeFails:
				// Checked above, then handed to the regular sweep.
			default:
				if err != nil || !res.Made || !res.Found || !res.Removed {
					t.Fatalf("trial result = %+v, err = %v", res, err)
				}
			}

			if tc.ipList {
				if len(rulesLeft) != 1 || rulesLeft[0]["id"] != "user-block" || len(itemsLeft) != 0 {
					t.Fatalf("ip list trial left or touched rules: rules=%v items=%v", rulesLeft, itemsLeft)
				}
				if sawAction != "" { // no custom trial rule written in list mode
					t.Fatalf("list mode wrote custom rule %+v", f.sawAction)
				}
			} else {
				if len(rulesLeft) != 0 {
					t.Fatalf("rules left on Cloudflare: %v", rulesLeft)
				}
				if !strings.HasPrefix(sawExpr, "((ip.src eq 192.0.2.1)) and ") || sawAction != "block" {
					t.Fatalf("trial rule expr=%q action=%q, want fixed block of 192.0.2.1", sawExpr, sawAction)
				}
				if sawExpires.After(start.Add(cloudflareTryTTL+5*time.Second)) || sawExpires.Before(start.Add(time.Minute)) {
					t.Fatalf("trial expiry %v for a start at %v", sawExpires, start)
				}
			}

			if open, oErr := hasOpenCloudflareRules(context.Background(), st, &cfg); oErr != nil || open {
				t.Fatalf("hasOpenCloudflareRules = %v, %v; want false", open, oErr)
			}
			if saved, _ := loadWAFRuleRecords(&cfg); len(saved) != 0 {
				t.Fatalf("waf rule records left: %+v", saved)
			}
			if pending, _ := loadPendingWAFRules(&cfg); len(pending) != 0 {
				t.Fatalf("pending records left: %+v", pending)
			}

			ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := ledger.List()
			if err != nil {
				t.Fatal(err)
			}
			var sawApprover bool
			for _, e := range entries {
				if e.Action == "cloudflare.waf.approval" && e.Actor == "web:bearer" {
					sawApprover = true
				}
			}
			if !sawApprover {
				t.Fatalf("ledger has no gate approval entry for page identity web:bearer")
			}
		})
	}
}
