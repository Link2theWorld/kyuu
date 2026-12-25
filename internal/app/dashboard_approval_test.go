package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

type pendingView struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Subject    string `json:"subject"`
	CanApprove bool   `json:"can_approve"`
	CanDeny    bool   `json:"can_deny"`
	Blocked    string `json:"approve_blocked"`
}

// The console says beforehand whether a pending action can be carried out, and what is missing when it cannot.
// Rejecting works in every case.
func TestConsoleKnowsWhatAnApprovalNeeds(t *testing.T) {
	cloudflareOn := func(c *core.Config) {
		c.Enforcement.Mode = core.EnforcementModeAuto
		c.Cloudflare.WAF.Enabled = true
	}
	for _, tc := range []struct {
		name       string
		edit       func(*core.Config)
		override   string
		block, waf string // what is missing; "" when the action can be approved
	}{
		{name: "no enforcement in kyuu.yaml", block: "runtime", waf: "runtime"},
		{name: "no channel", edit: func(c *core.Config) { c.Enforcement.Mode = core.EnforcementModeAuto }, block: "host", waf: "edge"},
		{name: "write account", edit: func(c *core.Config) {
			c.Enforcement.Mode = core.EnforcementModeApproveOnly
			c.Targets[0].EnforceKeyVaultRef = "host_01_enforce_key"
		}, waf: "edge"},
		{name: "windows", edit: func(c *core.Config) {
			c.Enforcement.Mode = core.EnforcementModeAuto
			c.Targets[0].Platform = core.PlatformWindows
		}, block: "no_channel", waf: "edge"},
		{name: "website rules not allowed", edit: cloudflareOn, block: "host", waf: "waf_modify"},
		{name: "console not an approver", edit: func(c *core.Config) {
			cloudflareOn(c)
			c.AutoDefense.AllowWAFModify = true
			c.Cloudflare.WAF.AllowedApprovers = []string{"operator", "web:session"}
		}, block: "host", waf: "approver"},
		{name: "cloudflare", edit: func(c *core.Config) {
			cloudflareOn(c)
			c.AutoDefense.AllowWAFModify = true
			c.Cloudflare.WAF.AllowedApprovers = []string{"web:loopback"}
		}, block: "host"},
		{name: "watch only", edit: func(c *core.Config) {
			c.Enforcement.Mode = core.EnforcementModeAuto
			c.Targets[0].EnforceKeyVaultRef = "host_01_enforce_key"
		}, override: core.EnforcementModeObserve, block: "paused", waf: "edge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			lab := newWakeLab(t, core.AutoDefenseModeApproveOnly, nil)
			lab.wake(t, anomaly.CategoryAIPentestAgent, core.RiskHigh)

			// The setting is made after the wake, so every case starts from the same two pending actions.
			cfg := *lab.cfg
			cfg.Targets = append([]core.TargetConfig(nil), lab.cfg.Targets...)
			if tc.edit != nil {
				tc.edit(&cfg)
			}
			g := GlobalOptions{Now: lab.clock}
			rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Ledger: lab.ledger, NoNotify: true, ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rt.Close() })
			console := dashboardConsoleConfig{Global: g, Config: &cfg, Store: lab.st, Ledger: lab.ledger, Enforcer: rt.enforcer, AutoDefSvc: lab.svc, Interactive: true}
			if tc.edit != nil {
				console.EnforceRT = rt
			}
			if tc.override != "" {
				if err := lab.st.SetEnforcementState(ctx, "mode_override", tc.override); err != nil {
					t.Fatal(err)
				}
			}
			ctrl := newDashboardConsoleController(console)
			t.Cleanup(ctrl.Close)
			srv, err := dashboard.NewServer(dashboard.Config{Store: lab.st, Ledger: lab.ledger, AppConfig: &cfg, Now: lab.clock, EnableInteractive: true, Console: ctrl})
			if err != nil {
				t.Fatal(err)
			}
			call := func(method, path string, out any) int {
				t.Helper()
				r := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, strings.NewReader(`{}`))
				r.RemoteAddr = "127.0.0.1:50000"
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", "http://127.0.0.1:8787")
				w := httptest.NewRecorder()
				srv.ServeHTTP(w, r)
				if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
					t.Fatalf("%s %s: %v %s", method, path, err, w.Body.String())
				}
				return w.Code
			}

			var home struct {
				Identity string        `json:"identity"`
				Actions  []pendingView `json:"actions"`
			}
			if code := call(http.MethodGet, "/api/v1/home", &home); code != http.StatusOK || len(home.Actions) != 2 {
				t.Fatalf("GET /api/v1/home = %d with %+v", code, home.Actions)
			}
			if home.Identity != "web:loopback" {
				t.Errorf("identity = %q", home.Identity)
			}
			for _, a := range home.Actions {
				want := map[string]string{"block_source": tc.block, "waf_rule": tc.waf}[a.Kind]
				if a.Blocked != want || a.CanApprove != (want == "") || !a.CanDeny {
					t.Errorf("%s: can_approve=%t can_deny=%t approve_blocked=%q, want %q", a.Kind, a.CanApprove, a.CanDeny, a.Blocked, want)
				}
				if a.Subject != "198.51.100.44" {
					t.Errorf("%s is titled %q", a.Kind, a.Subject)
				}
				if want == "runtime" || want == "host" || want == "paused" {
					var failure struct{ Error, Code string }
					if code := call(http.MethodPost, "/api/v1/enforcement/"+a.ID+"/approve", &failure); code != http.StatusBadRequest || failure.Code != want || failure.Error == "" {
						t.Errorf("approve %s = %d %+v, want code %q", a.Kind, code, failure, want)
					}
				}
				var denied struct{ Status string }
				if code := call(http.MethodPost, "/api/v1/enforcement/"+a.ID+"/deny", &denied); code != http.StatusOK || denied.Status != string(core.EnforcementRejected) {
					t.Errorf("deny %s = %d %q", a.Kind, code, denied.Status)
				}
				rec, err := lab.st.GetEnforcementRecord(ctx, a.ID)
				if err != nil || rec.Status != core.EnforcementRejected || rec.Actor != "web:loopback" {
					t.Errorf("stored %s: %s by %s, %v", a.Kind, rec.Status, rec.Actor, err)
				}
				var again struct{ Code string }
				if code := call(http.MethodPost, "/api/v1/enforcement/"+a.ID+"/deny", &again); code != http.StatusBadRequest || again.Code != "handled" {
					t.Errorf("second deny of %s = %d %q", a.Kind, code, again.Code)
				}
			}
			raw, err := os.ReadFile(lab.cfg.Storage.LedgerPath)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(raw), `"enforcement.rejected"`); n != 2 {
				t.Errorf("the ledger holds %d rejections, want 2", n)
			}
		})
	}
}
