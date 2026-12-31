package containment

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Who attacks the website sees the decoy site. Everybody whom that does not stop is blocked, and the owner is asked about.
func TestAttackerSeesTheDecoySite(t *testing.T) {
	ctx := context.Background()
	const src = "203.0.113.7"
	for name, tc := range map[string]struct {
		deed     core.Deed
		mode     Mode
		edit     func(h *enforceHarness, c *HotDeployConfig, l *cloudflare.LocalWAFConfig)
		decoy    bool
		blocked  bool
		approved bool // a person says yes
	}{
		"attack code":           {deed: core.DeedExploit, mode: ModeAuto, decoy: true},
		"guesses passwords":     {deed: core.DeedPasswords, mode: ModeAuto, blocked: true},
		"signed in":             {deed: core.DeedGotIn, mode: ModeAuto, blocked: true},
		"has the passwords":     {deed: core.DeedSecretsTaken, mode: ModeAuto, blocked: true},
		"nobody set up a decoy": {deed: core.DeedExploit, mode: ModeAuto, blocked: true, edit: func(_ *enforceHarness, _ *HotDeployConfig, l *cloudflare.LocalWAFConfig) { l.Decoy = "" }},
		"another server": {deed: core.DeedExploit, mode: ModeAuto, blocked: true, edit: func(_ *enforceHarness, c *HotDeployConfig, _ *cloudflare.LocalWAFConfig) {
			c.DecoyTargets = []string{"web-2"}
		}},
		"nginx refuses the rule": {deed: core.DeedExploit, mode: ModeAuto, blocked: true, edit: func(_ *enforceHarness, _ *HotDeployConfig, l *cloudflare.LocalWAFConfig) {
			l.Runner = &stubLocalWAFRunner{err: errors.New("nginx: configuration file test failed")}
		}},
		"the owner":  {deed: core.DeedExploit, mode: ModeAuto, edit: func(h *enforceHarness, _ *HotDeployConfig, _ *cloudflare.LocalWAFConfig) { h.used(src) }},
		"asks first": {deed: core.DeedExploit, mode: ModeApproveOnly},
		"blocks first": {deed: core.DeedExploit, mode: ModeApproveOnly, blocked: true, edit: func(h *enforceHarness, _ *HotDeployConfig, _ *cloudflare.LocalWAFConfig) {
			h.e.cfg.Hold = 15 * time.Minute
		}},
		"blocks first, then yes": {deed: core.DeedExploit, mode: ModeApproveOnly, approved: true, decoy: true, edit: func(h *enforceHarness, _ *HotDeployConfig, _ *cloudflare.LocalWAFConfig) {
			h.e.cfg.Hold = 15 * time.Minute
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newEnforceHarness(t, tc.mode, core.EnforcementRules{}), t.TempDir()
			local := cloudflare.LocalWAFConfig{
				Enabled: true, Engine: "nginx", SnippetDir: dir, Runner: &stubLocalWAFRunner{}, Ledger: h.ledger, Clock: h.clock, Decoy: core.DefaultDecoyAddress,
			}
			cfg := HotDeployConfig{
				Mode: tc.mode, AllowWAFModify: true, AllowFirewallHotDeploy: true, Enforcer: h.e, DecoyTargets: []string{"web-1"},
				WAFGuard: BuildWAFGuardFromPolicy(DefaultPolicy(), nil, nil), Store: h.store, Ledger: h.ledger, Actor: "kyuu:auto-defense",
				DefaultTTL: time.Hour, ApprovalTTL: 24 * time.Hour, Clock: h.clock,
				RecheckWAF: func(_ context.Context, _ core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (cloudflare.WAFRuleSpec, error) {
					return spec, nil
				},
			}
			if tc.edit != nil {
				tc.edit(h, &cfg, &local)
			}
			var err error
			if cfg.LocalWAF, err = cloudflare.NewLocalWAFDriver(local); err != nil {
				t.Fatal(err)
			}
			ctrl, err := NewHotDeployController(cfg)
			if err != nil {
				t.Fatal(err)
			}
			h.e.cfg.WAFRules = &ownWAFRules{ctrl}
			// The response writes a rule for the website and one for the firewall about the same attacker.
			_, _ = ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Confirmed: true, Deed: tc.deed, Spec: cloudflare.WAFRuleSpec{
				Backend: "auto", TargetID: "web-1", Action: cloudflare.WAFActionBlock, TTL: time.Hour,
				Predicate: cloudflare.WAFRulePredicate{SourceCIDRs: []string{src + "/32"}, PathPrefixes: []string{"/cgi-bin/"}},
			}})
			req := blockRequest(src, core.RiskCritical, "")
			req.Confirmed, req.Deed = true, tc.deed
			res, err := ctrl.HotDeployFirewallRule(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if tc.approved {
				if _, err := h.e.Approve(ctx, res.ActionID, "cli:alice", "cli"); err != nil {
					t.Fatal(err)
				}
			}
			decoys := 0
			files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
			for _, f := range files {
				raw, _ := os.ReadFile(f)
				decoys += strings.Count(string(raw), "proxy_pass http://"+core.DefaultDecoyAddress)
			}
			if (decoys == 1) != tc.decoy || decoys > 1 || h.blocks("web-1", src) != tc.blocked {
				t.Fatalf("%d rules lead to the decoy, blocked %v: %+v", decoys, h.blocks("web-1", src), res)
			}
		})
	}
}
