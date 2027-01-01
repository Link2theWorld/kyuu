package containment

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

type stubLocalWAFRunner struct {
	mu     sync.Mutex
	calls  [][]string
	err    error
	during func()
}

func (s *stubLocalWAFRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	s.mu.Lock()
	s.calls = append(s.calls, append([]string{binary}, args...))
	s.mu.Unlock()
	if s.during != nil {
		s.during()
	}
	return []byte("ok"), s.err
}

func TestHotDeployControllerEndToEndWAFAndFirewall(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	vault, err := security.OpenVault(filepath.Join(dir, "vault.enc"), "test-pass",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := vault.Set("cf_waf_tok", "cf-waf-secret-token"); err != nil {
		t.Fatal(err)
	}
	ledger, err := security.OpenLedger(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	// Fake Cloudflare API.
	var cfMu sync.Mutex
	cfRules := []map[string]any{
		{
			"id":          "op_rule_1",
			"action":      "managed_challenge",
			"expression":  `(http.request.uri.path eq "/old")`,
			"description": "KYUU earlier rule req=enf_0 expires=2026-12-20T14:00:00Z origin=kyuu",
			"enabled":     true,
		},
		{"id": "site_rule_1", "action": "log", "expression": `(http.request.uri.path eq "/new")`, "description": "kept by the site team", "enabled": true},
	}
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfMu.Lock()
		defer cfMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "http_request_firewall_custom"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_1", "phase": cloudflare.WAFPhaseCustom, "rules": cfRules},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "http_ratelimit"):
			http.NotFound(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/rulesets/rs_1/rules":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "cf_created_1"
			cfRules = append(cfRules, body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_1", "rules": cfRules},
			})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/rules/"):
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = id
			for i := range cfRules {
				if cfRules[i]["id"] == id {
					cfRules[i] = body
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rs_1", "rules": cfRules}})
		case r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cfSrv.Close()

	cfGate, err := cloudflare.NewWAFApprovalGate(cloudflare.WAFApprovalConfig{
		Enabled:          true,
		BaseURL:          cfSrv.URL,
		ZoneID:           "z1",
		WAFTokenVaultRef: "cf_waf_tok",
		AllowedApprovers: []string{cloudflare.AutoDefenseApproverID},
		HTTPClient:       cfSrv.Client(),
	}, vault, ledger)
	if err != nil {
		t.Fatalf("NewWAFApprovalGate: %v", err)
	}

	localWAF, err := cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: filepath.Join(dir, "kyuu-waf.d"),
		BinaryPath: "/usr/sbin/nginx",
		Runner:     &stubLocalWAFRunner{},
		Ledger:     ledger,
		Clock:      clock,
	})
	if err != nil {
		t.Fatalf("NewLocalWAFDriver: %v", err)
	}

	st := newMemEnforcementStore()
	hosts := newSimWorld(now, "edge-01")
	guard := DefaultPolicy()
	guard.ProtectedCIDRs = append(guard.ProtectedCIDRs, netip.MustParsePrefix("198.51.100.0/24"))

	enforcer, err := NewEnforcer(EnforcerConfig{
		Mode: ModeAuto,
		Classifier: ClassifierConfig{
			Guard:    guard,
			SSHPorts: map[string]int{"edge-01": 22},
		},
		AllowCIDRs: []string{"198.51.100.0/24"},
		Store:      st,
		Ledger:     ledger,
		Host:       hosts,
		OffTargets: []string{"edge-01"},
		Clock:      clock,
	})
	if err != nil {
		t.Fatalf("NewEnforcer: %v", err)
	}

	// 1. Verify policy gate refusal when AllowWAFModify=false / AllowFirewallHotDeploy=false.
	lockedCtrl, err := NewHotDeployController(HotDeployConfig{
		Mode:                   ModeAuto,
		AllowWAFModify:         false,
		AllowFirewallHotDeploy: false,
		Enforcer:               enforcer,
		CloudflareGate:         cfGate,
		LocalWAF:               localWAF,
		WAFGuard:               BuildWAFGuardFromPolicy(guard, nil, nil),
		Store:                  st,
		Ledger:                 ledger,
		Clock:                  clock,
	})
	if err != nil {
		t.Fatalf("NewHotDeployController locked: %v", err)
	}
	refWAF, err := lockedCtrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "cloudflare",
			Action:    cloudflare.WAFActionManagedChallenge,
			Predicate: cloudflare.WAFRulePredicate{UserAgentContains: []string{"artex-enrich"}},
			TTL:       6 * time.Hour,
		},
	})
	if err != nil || refWAF.Status != "refused" || refWAF.RefusalReason != "waf_modify_disabled" {
		t.Fatalf("expected waf_modify_disabled refusal, got %+v err=%v", refWAF, err)
	}
	refFW, err := lockedCtrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
		TargetID: "edge-01", Kind: ActionBlockSource, Source: "203.0.113.88", Confirmed: true,
	})
	if err != nil || refFW.Status != "refused" || refFW.RefusalReason != "firewall_hot_deploy_disabled" {
		t.Fatalf("expected firewall_hot_deploy_disabled refusal, got %+v err=%v", refFW, err)
	}

	// 2. Full authorized auto-defense controller.
	ctrl, err := NewHotDeployController(HotDeployConfig{
		Mode:                   ModeAuto,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		Enforcer:               enforcer,
		CloudflareGate:         cfGate,
		LocalWAF:               localWAF,
		WAFGuard:               BuildWAFGuardFromPolicy(guard, nil, nil),
		Store:                  st,
		Ledger:                 ledger,
		Clock:                  clock,
	})
	if err != nil {
		t.Fatalf("NewHotDeployController: %v", err)
	}

	// Automatic mode does not change a rule of the user.
	taken, err := ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend: "cloudflare", RuleID: "site_rule_1", Action: cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.88"}, PathPrefixes: []string{"/graphql"}}, TTL: time.Hour,
		},
		Confirmed: true,
	})
	if err == nil || taken.Status != "failed" || cfRules[1]["action"] != "log" {
		t.Fatalf("changed the user's rule: %+v err=%v rule=%v", taken, err, cfRules[1])
	}

	// Patch existing Cloudflare WAF rule -> then roll back restores prior expression!
	patched, err := ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "cloudflare",
			RuleID:    "op_rule_1",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{PathPrefixes: []string{"/graphql"}, UserAgentContains: []string{"artex"}},
			TTL:       12 * time.Hour,
			Reason:    "ARTEX GraphQL exploitation attempt",
			AnomalyID: "anom_01",
			Actor:     "cli:operator",
		},
	})
	if err != nil || patched.Status != "applied" || !patched.Updated || patched.LedgerHash == "" {
		t.Fatalf("DeployWAFRule patch: %+v err=%v", patched, err)
	}

	// Deploy local Nginx WAF rule via alias "nginx".
	nginxRes, err := ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "nginx",
			TargetID:  "edge-01",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.88"}},
			TTL:       2 * time.Hour,
			Reason:    "block origin-bypass scanner",
		},
		Confirmed: true,
	})
	if err != nil || nginxRes.Status != "applied" || nginxRes.Backend != cloudflare.WAFBackendLocalNginx || !nginxRes.Reloaded {
		t.Fatalf("DeployWAFRule nginx: %+v err=%v", nginxRes, err)
	}

	// Hot-deploy atomic nftables rate_limit_port rule.
	fwRes, err := ctrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
		TargetID:   "edge-01",
		Kind:       ActionRateLimitPort,
		Port:       11434,
		Proto:      "tcp",
		RatePerSec: 10,
		Burst:      20,
		Severity:   core.RiskHigh,
		Confirmed:  true,
		TTL:        4 * time.Hour,
		Reason:     "throttle suspected ARTEX Ollama probing",
	})
	if err != nil || fwRes.Status != "applied" || !fwRes.Atomic || fwRes.Backend != "nftables" {
		t.Fatalf("HotDeployFirewallRule rate_limit_port: %+v err=%v", fwRes, err)
	}

	// Anti-lockout guard MUST refuse SSH port 22 even when AllowFirewallHotDeploy=true.
	sshRef, err := ctrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
		TargetID: "edge-01", Kind: ActionRateLimitPort, Port: 22, Proto: "tcp", RatePerSec: 5, Burst: 10, Confirmed: true,
	})
	if err != nil || sshRef.Status != "refused" || !strings.Contains(sshRef.RefusalReason, "ssh_port") {
		t.Fatalf("expected ssh_port refusal, got %+v err=%v", sshRef, err)
	}

	// InspectDefenseState reflects all three layers.
	snap, err := ctrl.InspectDefenseState(ctx, "edge-01", "z1")
	if err != nil {
		t.Fatalf("InspectDefenseState: %v", err)
	}
	if len(snap.CloudflareRules) != 2 || len(snap.LocalWAFRules) != 1 || len(snap.FirewallRules) != 1 {
		t.Fatalf("unexpected InspectDefenseState counts: cf=%d local=%d fw=%d",
			len(snap.CloudflareRules), len(snap.LocalWAFRules), len(snap.FirewallRules))
	}

	// ListActiveActions returns 3 active actions (CF WAF + local WAF + firewall).
	activeRecs, err := ctrl.ListActiveActions(ctx, "active", 20)
	if err != nil || len(activeRecs) != 3 {
		t.Fatalf("ListActiveActions: len=%d err=%v", len(activeRecs), err)
	}

	// Rollback patched Cloudflare WAF rule -> restores original expression!
	rbWAF, err := ctrl.RollbackAction(ctx, patched.ActionID, "operator", "false positive")
	if err != nil || rbWAF.Status != "rolled_back" || !rbWAF.RestoredPrevious {
		t.Fatalf("RollbackAction WAF: %+v err=%v", rbWAF, err)
	}
	cfMu.Lock()
	restoredExpr, _ := cfRules[0]["expression"].(string)
	cfMu.Unlock()
	if !strings.HasPrefix(restoredExpr, `((http.request.uri.path eq "/old")) and http.request.timestamp.sec lt `) {
		t.Fatalf("expected restored CF expression, got %v", restoredExpr)
	}

	// Rollback firewall action.
	rbFW, err := ctrl.RollbackAction(ctx, fwRes.ActionID, "operator", "incident closed")
	if err != nil || rbFW.Status != "rolled_back" || rbFW.Layer != "firewall" {
		t.Fatalf("RollbackAction firewall: %+v err=%v", rbFW, err)
	}

	// Advance clock past 2h TTL -> ExpireWAF revokes local Nginx WAF rule.
	now = now.Add(3 * time.Hour)
	if expRep := ctrl.ExpireWAF(ctx, now); len(expRep.Errors) != 0 || len(expRep.ExpiredLocalWAF) != 1 {
		t.Fatalf("ExpireWAF: %+v", expRep)
	}

	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger integrity check failed: %v", err)
	}
}

type failingPutStore struct {
	EnforcementStore
	putErr error
}

func (f *failingPutStore) PutEnforcementRecord(ctx context.Context, rec core.EnforcementRecord) error {
	if f.putErr != nil {
		return f.putErr
	}
	return f.EnforcementStore.PutEnforcementRecord(ctx, rec)
}

func TestHotDeployControllerVerifierRegressions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	vault, err := security.OpenVault(filepath.Join(dir, "vault.enc"), "test-pass",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	_ = vault.Set("cf_waf_tok", "cf-waf-secret-token")
	ledger, err := security.OpenLedger(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	var cfMu sync.Mutex
	var cfCalls []string
	custom := []map[string]any{}
	rlRules := []map[string]any{
		{
			"id":          "rl_existing_1",
			"action":      "managed_challenge",
			"expression":  `(starts_with(http.request.uri.path, "/v1/chat"))`,
			"description": "KYUU original ratelimit req=enf_0 expires=2026-12-20T14:00:00Z origin=kyuu",
			"enabled":     true,
			"ratelimit": map[string]any{
				"characteristics":     []string{"ip.src"},
				"period":              60,
				"requests_per_period": 100,
				"mitigation_timeout":  600,
			},
		},
	}
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfMu.Lock()
		defer cfMu.Unlock()
		cfCalls = append(cfCalls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "http_ratelimit"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_rl", "phase": cloudflare.WAFPhaseRateLimit, "rules": rlRules},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "http_request_firewall_custom"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_c", "phase": cloudflare.WAFPhaseCustom, "rules": custom},
			})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/rules/rl_existing_1"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "rl_existing_1"
			rlRules[0] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rs_rl", "rules": rlRules}})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/rulesets/rs_c/rules":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "cf_exp_1"
			custom = append(custom, body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_c", "rules": custom},
			})
		case r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cfSrv.Close()

	cfGate, err := cloudflare.NewWAFApprovalGate(cloudflare.WAFApprovalConfig{
		Enabled:          true,
		BaseURL:          cfSrv.URL,
		ZoneID:           "z1",
		WAFTokenVaultRef: "cf_waf_tok",
		AllowedApprovers: []string{cloudflare.AutoDefenseApproverID},
		HTTPClient:       cfSrv.Client(),
	}, vault, ledger)
	if err != nil {
		t.Fatalf("NewWAFApprovalGate: %v", err)
	}

	wafRunner := &stubLocalWAFRunner{}
	localWAF, err := cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: filepath.Join(dir, "waf.d"),
		BinaryPath: "/usr/sbin/nginx",
		Runner:     wafRunner,
		Ledger:     ledger,
		Clock:      clock,
	})
	if err != nil {
		t.Fatalf("NewLocalWAFDriver: %v", err)
	}

	st := newMemEnforcementStore()
	hosts := newSimWorld(now, "edge-01")
	guard := DefaultPolicy()
	guard.ProtectedCIDRs = append(guard.ProtectedCIDRs, netip.MustParsePrefix("198.51.100.0/24"))

	enforcer, err := NewEnforcer(EnforcerConfig{
		Mode:       ModeAuto,
		Classifier: ClassifierConfig{Guard: guard, SSHPorts: map[string]int{"edge-01": 22}},
		AllowCIDRs: []string{"198.51.100.0/24"},
		Store:      st,
		Ledger:     ledger,
		Host:       hosts,
		OffTargets: []string{"edge-01"},
		Clock:      clock,
	})
	if err != nil {
		t.Fatalf("NewEnforcer: %v", err)
	}

	// 1. ModeOverride escalation and unknown mode strings MUST be refused (never fail-open).
	obsCtrl, err := NewHotDeployController(HotDeployConfig{
		Mode:                   ModeObserve,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		Enforcer:               enforcer,
		CloudflareGate:         cfGate,
		LocalWAF:               localWAF,
		WAFGuard:               BuildWAFGuardFromPolicy(guard, nil, nil),
		Store:                  st,
		Ledger:                 ledger,
		Clock:                  clock,
	})
	if err != nil {
		t.Fatalf("NewHotDeployController observe: %v", err)
	}
	for _, badMode := range []Mode{ModeAuto, ModeApproveOnly, ModeDryRun, Mode("live_bypass")} {
		res, err := obsCtrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
			ModeOverride: badMode,
			Spec: cloudflare.WAFRuleSpec{
				Backend:   "nginx",
				Action:    cloudflare.WAFActionBlock,
				Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.10"}},
				TTL:       time.Hour,
			},
		})
		if err == nil || res.Status != "refused" {
			t.Fatalf("WAF mode_override %q on observe controller should refuse, got %+v err=%v", badMode, res, err)
		}
		fres, ferr := obsCtrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
			ModeOverride: badMode,
			TargetID:     "edge-01",
			Kind:         ActionBlockSource,
			Source:       "203.0.113.10",
			Confirmed:    true,
		})
		if ferr == nil || fres.Status != "refused" {
			t.Fatalf("FW mode_override %q on observe controller should refuse, got %+v err=%v", badMode, fres, ferr)
		}
	}

	// 2. ModeObserve on HotDeployFirewallRule MUST draft only even when Enforcer is in ModeAuto!
	changesBefore := len(hosts.reqs)
	obsFW, err := obsCtrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
		TargetID:  "edge-01",
		Kind:      ActionBlockSource,
		Source:    "203.0.113.90",
		Confirmed: true,
		TTL:       time.Hour,
	})
	if err != nil || obsFW.Status != "drafted" {
		t.Fatalf("observe firewall rule should draft only, got %+v err=%v", obsFW, err)
	}
	if len(hosts.reqs) != changesBefore {
		t.Fatalf("observe firewall rule reached the server: %v", hosts.reqs[changesBefore:])
	}

	// 3. Auto controller with AllowPrivateSources=false (default) MUST reject private CIDRs even on local_nginx.
	autoCtrl, err := NewHotDeployController(HotDeployConfig{
		Mode:                   ModeAuto,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		Enforcer:               enforcer,
		CloudflareGate:         cfGate,
		LocalWAF:               localWAF,
		WAFGuard:               BuildWAFGuardFromPolicy(guard, nil, nil),
		Store:                  st,
		Ledger:                 ledger,
		Clock:                  clock,
	})
	if err != nil {
		t.Fatalf("NewHotDeployController auto: %v", err)
	}
	privRes, err := autoCtrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "local_nginx",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{SourceCIDRs: []string{"10.0.0.0/8"}},
			TTL:       time.Hour,
		},
	})
	if !errors.Is(err, cloudflare.ErrWAFAntiLockoutBlocked) || privRes.Status != "refused" {
		t.Fatalf("expected private CIDR blocked on local_nginx by default, got %+v err=%v", privRes, err)
	}

	// Narrowing ModeAuto -> ModeObserve via ModeOverride MUST also draft only (no live firewall commands).
	changesBefore = len(hosts.reqs)
	narrowFW, err := autoCtrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
		ModeOverride: ModeObserve,
		TargetID:     "edge-01",
		Kind:         ActionBlockSource,
		Source:       "203.0.113.91",
		Confirmed:    true,
		TTL:          time.Hour,
	})
	if err != nil || narrowFW.Status != "drafted" || len(hosts.reqs) != changesBefore {
		t.Fatalf("narrowed observe firewall rule reached the server: res=%+v err=%v requests=%v", narrowFW, err, hosts.reqs[changesBefore:])
	}

	// 4. Patch Cloudflare http_ratelimit rule -> RollbackAction MUST restore PreviousRateLimit!
	rlPatched, err := autoCtrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "cloudflare",
			RuleID:    "rl_existing_1",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{PathPrefixes: []string{"/v1/chat"}, UserAgentContains: []string{"artex"}},
			RateLimit: &cloudflare.WAFRateLimitSpec{RequestsPerPeriod: 5, PeriodSeconds: 60, MitigationTimeoutSeconds: 300},
			TTL:       2 * time.Hour,
			Actor:     "cli:operator",
		},
	})
	if err != nil || rlPatched.Status != "applied" || !rlPatched.Updated {
		t.Fatalf("DeployWAFRule ratelimit patch: %+v err=%v", rlPatched, err)
	}
	rbRL, err := autoCtrl.RollbackAction(ctx, rlPatched.ActionID, "operator", "restore original ratelimit")
	if err != nil || !rbRL.RestoredPrevious {
		t.Fatalf("RollbackAction ratelimit: %+v err=%v", rbRL, err)
	}
	cfMu.Lock()
	restoredRL, _ := rlRules[0]["ratelimit"].(map[string]any)
	cfMu.Unlock()
	if restoredRL == nil || restoredRL["requests_per_period"] != float64(100) {
		t.Fatalf("PreviousRateLimit was not restored on rollback: %+v", restoredRL)
	}

	// 5. ExpireWAF MUST NOT double-revoke Cloudflare/LocalWAF or write spurious hotdeploy.rollback!
	cfNew, err := autoCtrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "cloudflare",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.55"}},
			TTL:       time.Hour,
		},
		Confirmed: true,
	})
	if err != nil || cfNew.Status != "applied" {
		t.Fatalf("DeployWAFRule cfNew: %+v err=%v", cfNew, err)
	}
	localNew, err := autoCtrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "nginx",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.56"}},
			TTL:       time.Hour,
		},
		Confirmed: true,
	})
	if err != nil || localNew.Status != "applied" {
		t.Fatalf("DeployWAFRule localNew: %+v err=%v", localNew, err)
	}

	// Enforcer.Approve / Rollback / Off must handle ActionWAFRule records cleanly (no DecodeCandidate errors).
	if _, err := enforcer.Rollback(ctx, localNew.ActionID, "op", ""); !errors.Is(err, ErrEnforcementInvalid) {
		t.Fatalf("expected ErrEnforcementInvalid rolling back waf_rule via Enforcer, got %v", err)
	}

	cfMu.Lock()
	cfCallsBeforeExpire := len(cfCalls)
	cfMu.Unlock()
	ledgerBefore, _ := ledger.List()
	rollbackEntriesBefore := 0
	for _, e := range ledgerBefore {
		if e.Action == LedgerHotDeployRollback {
			rollbackEntriesBefore++
		}
	}

	now = now.Add(2 * time.Hour)
	expRep := autoCtrl.ExpireWAF(ctx, now)
	if len(expRep.Errors) != 0 {
		t.Fatalf("ExpireWAF: %+v", expRep)
	}
	if len(expRep.ExpiredCloudflareWAF) != 1 || len(expRep.ExpiredLocalWAF) != 1 {
		t.Fatalf("expected 1 expired CF and 1 expired local WAF, got %+v", expRep)
	}
	cfMu.Lock()
	deletesAfter := 0
	for _, c := range cfCalls[cfCallsBeforeExpire:] {
		if strings.HasPrefix(c, "DELETE ") {
			deletesAfter++
		}
	}
	cfMu.Unlock()
	if deletesAfter != 1 {
		t.Fatalf("expected exactly 1 Cloudflare DELETE during ExpireWAF (no double-revoke), got %d", deletesAfter)
	}
	ledgerAfter, _ := ledger.List()
	rollbackEntriesAfter := 0
	for _, e := range ledgerAfter {
		if e.Action == LedgerHotDeployRollback {
			rollbackEntriesAfter++
		}
	}
	if rollbackEntriesAfter != rollbackEntriesBefore {
		t.Fatalf("ExpireWAF wrote spurious %s ledger entry", LedgerHotDeployRollback)
	}

	// An Enforcer without a WAF controller cannot remove a WAF rule, and Off says so.
	left, err := autoCtrl.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "nginx",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.57"}},
			TTL:       2 * time.Hour,
		},
		Confirmed: true,
	})
	if err != nil {
		t.Fatalf("DeployWAFRule before Off: %v", err)
	}
	offRep, err := enforcer.Off(ctx, "operator")
	if err != nil || len(offRep.Errors) != 1 || !strings.Contains(offRep.Errors[0], left.ActionID) || !strings.Contains(offRep.Errors[0], "no WAF controller") {
		t.Fatalf("Enforcer.Off with a WAF rule in effect: rep=%+v err=%v", offRep, err)
	}
	if err := enforcer.On(ctx, "operator"); err != nil {
		t.Fatal(err)
	}

	// 6. A request that cannot be stored is a failure.
	failSt := &failingPutStore{EnforcementStore: st, putErr: errors.New("sqlite disk full")}
	enforcer.cfg.Store = failSt
	approveCtrl, err := NewHotDeployController(HotDeployConfig{
		Mode:                   ModeApproveOnly,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		Enforcer:               enforcer,
		WAFGuard:               BuildWAFGuardFromPolicy(guard, nil, nil),
		Store:                  failSt,
		Ledger:                 ledger,
		Clock:                  clock,
	})
	if err != nil {
		t.Fatalf("NewHotDeployController approve_only: %v", err)
	}
	qRes, qErr := approveCtrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
		TargetID:  "edge-01",
		Kind:      ActionBlockSource,
		Source:    "203.0.113.99",
		Confirmed: true,
		TTL:       time.Hour,
	})
	if qErr == nil || qRes.Status != "failed" || qRes.Subject != "203.0.113.99" {
		t.Fatalf("a request that is nowhere: %+v err=%v", qRes, qErr)
	}
	enforcer.cfg.Store = st
	if err := enforcer.SetMode(ctx, ModeObserve, "operator"); err != nil {
		t.Fatal(err)
	}

	// 7. Enforcer preserves host.backend across rollback and renew!
	recCh := &backendRecordingChannel{name: "mixed"}
	mixedEnf, err := NewEnforcer(EnforcerConfig{
		Mode:       ModeAuto,
		Classifier: ClassifierConfig{Guard: guard, SSHPorts: map[string]int{"h1": 22}},
		AllowCIDRs: []string{"198.51.100.0/24"},
		Store:      newMemEnforcementStore(),
		Ledger:     ledger,
		Host:       recCh,
		Clock:      clock,
	})
	if err != nil {
		t.Fatalf("NewEnforcer mixed: %v", err)
	}
	cand := Candidate{
		Kind:      ActionBlockSource,
		Key:       candidateKey(ActionBlockSource, "h1", "203.0.113.200"),
		TargetID:  "h1",
		Severity:  core.RiskHigh,
		Confirmed: true,
		Block:     &SourceBlockSpec{TargetID: "h1", Source: "203.0.113.200"},
	}
	out, err := mixedEnf.ProcessDirectWithMode(ctx, cand, 2*time.Hour, "auto", "nftables", ModeAuto)
	if err != nil || out.Event != EventExecuted {
		t.Fatalf("ProcessDirectWithMode nftables: %+v err=%v", out, err)
	}
	if _, err := mixedEnf.Rollback(ctx, out.Record.ID, "operator", ""); err != nil {
		t.Fatalf("Rollback nftables: %v", err)
	}
	if len(recCh.reqs) < 2 || recCh.reqs[1].Op != EnforceRollback || recCh.reqs[1].Backend != "nftables" {
		t.Fatalf("undoLeg dropped host.backend on rollback: %+v", recCh.reqs)
	}

	// 8. Enforcer.Classify & HotDeployFirewallRule reject IPv4-embedded/mapped IPv6 umbrella prefixes on SSH/remote hosts too.
	for _, badV6 := range []string{"::fffe:0:0/95", "64:ff9b::/96", "64:ff9b:1::/48", "::/96", "64:ff9b::cb00:7105"} {
		d := mixedEnf.Classify(Candidate{
			Kind:      ActionBlockSource,
			Key:       candidateKey(ActionBlockSource, "h1", badV6),
			TargetID:  "h1",
			Severity:  core.RiskHigh,
			Confirmed: true,
			Block:     &SourceBlockSpec{TargetID: "h1", Source: badV6},
		})
		if d.Verdict != VerdictDeny || d.Reason != "protected_address" {
			t.Fatalf("Classify(%s): got %+v, want VerdictDeny/protected_address", badV6, d)
		}
		fres, ferr := autoCtrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
			TargetID:  "edge-01",
			Kind:      ActionBlockSource,
			Source:    badV6,
			Confirmed: true,
			TTL:       time.Hour,
		})
		if ferr == nil && fres.Status != "refused" {
			t.Fatalf("HotDeployFirewallRule(%s) should be refused, got %+v", badV6, fres)
		}
	}
	// ::ffff:0:0/96 unmaps to 0.0.0.0/0 and must also be refused by HotDeployFirewallRule.
	if fres, ferr := autoCtrl.HotDeployFirewallRule(ctx, FirewallHotDeployRequest{
		TargetID: "edge-01", Kind: ActionBlockSource, Source: "::ffff:0:0/96", Confirmed: true, TTL: time.Hour,
	}); ferr == nil && fres.Status != "refused" {
		t.Fatalf("HotDeployFirewallRule(::ffff:0:0/96) should be refused, got %+v", fres)
	}

	// 9. Off (step 5) also stops new WAF rules. After On, the Anti-ARTEX WAF preset helpers deploy cleanly.
	offRes, err := autoCtrl.DeployAntiARTEXProxyBypassWAF(ctx, cloudflare.AntiARTEXWAFOptions{Backend: "nginx", TargetID: "edge-01", Action: cloudflare.WAFActionBlock}, ModeAuto)
	if err != nil || offRes.Status != "drafted" || offRes.Reloaded {
		t.Fatalf("WAF rule after Off: %+v err=%v", offRes, err)
	}
	if err := enforcer.On(ctx, "operator"); err != nil {
		t.Fatal(err)
	}
	pbRes, err := autoCtrl.DeployAntiARTEXProxyBypassWAF(ctx, cloudflare.AntiARTEXWAFOptions{
		Actor:     "cli:operator",
		Backend:   "nginx",
		Action:    cloudflare.WAFActionBlock,
		TargetID:  "edge-01",
		Hostnames: []string{"api.example.test"},
		TTL:       2 * time.Hour,
	}, ModeAuto)
	if err != nil || pbRes.Status != "applied" || !strings.Contains(pbRes.Expression, "x-original-url") {
		t.Fatalf("DeployAntiARTEXProxyBypassWAF: %+v err=%v", pbRes, err)
	}
	ocrRes, err := autoCtrl.DeployAntiOCRCaptchaWAF(ctx, cloudflare.AntiOCRWAFOptions{
		Actor:        "cli:operator",
		Backend:      "nginx",
		SourceIPs:    []string{"203.0.113.60"},
		TargetID:     "edge-01",
		Hostnames:    []string{"api.example.test"},
		UseRateLimit: true,
		TTL:          2 * time.Hour,
	}, ModeAuto)
	if err != nil || ocrRes.Status != "applied" || !strings.Contains(ocrRes.Expression, "/captcha") {
		t.Fatalf("DeployAntiOCRCaptchaWAF: %+v err=%v", ocrRes, err)
	}
	reconRes, err := autoCtrl.DeployAntiARTEXReconTrapWAF(ctx, cloudflare.AntiARTEXWAFOptions{
		Backend:   "nginx",
		Action:    cloudflare.WAFActionBlock,
		TargetID:  "edge-01",
		Hostnames: []string{"api.example.test"},
		TTL:       2 * time.Hour,
	}, ModeDryRun)
	if err != nil || reconRes.Status != "simulated" || !strings.Contains(reconRes.Expression, "/openapi.json") {
		t.Fatalf("DeployAntiARTEXReconTrapWAF dry_run: %+v err=%v", reconRes, err)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger verify after Anti-ARTEX presets: %v", err)
	}
}

type backendRecordingChannel struct {
	name string
	reqs []EnforceRequest
}

func (b *backendRecordingChannel) Name() string          { return b.name }
func (b *backendRecordingChannel) Available(string) bool { return true }
func (b *backendRecordingChannel) Enforce(_ context.Context, _ string, req EnforceRequest) (EnforceReceipt, error) {
	b.reqs = append(b.reqs, req)
	return EnforceReceipt{Op: string(req.Op), Status: "ok", ID: req.ID, Backend: firstNonEmpty(req.Backend, "iptables"), Rules: 4, Families: "4,6"}, nil
}
