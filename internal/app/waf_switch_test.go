package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// cloudflare.waf.enabled lets KYUU write rules. What it wrote before still has to end when somebody switches that off.
func TestRulesAtCloudflareEndAfterTheSwitch(t *testing.T) {
	const attacker = "198.51.100.77"
	ctx := context.Background()
	written := map[string]func(*testing.T, *approvalLab) string{
		"rule that a person approved": func(t *testing.T, lab *approvalLab) string {
			id := lab.queue(attacker).ID
			if _, err := lab.approve(id, "cli:operator"); err != nil {
				t.Fatal(err)
			}
			return id
		},
		"blocked address": func(t *testing.T, lab *approvalLab) string {
			return lab.blockAtTheEdge(attacker).ActionID
		},
	}
	ended := map[string]struct {
		how  func(*testing.T, *approvalLab, string)
		want core.EnforcementStatus
	}{
		"a person undoes it": {func(t *testing.T, lab *approvalLab, id string) {
			if _, err := lab.rollback(id); err != nil {
				t.Error(err)
			}
		}, core.EnforcementRolledBack},
		"its time is over": {func(t *testing.T, lab *approvalLab, id string) {
			lab.now = *lab.record(id).ExpiresAt
			if rep := lab.sweep(); len(rep.Errors) > 0 {
				t.Error(rep.Errors)
			}
		}, core.EnforcementExpired},
		"emergency stop": {func(t *testing.T, lab *approvalLab, _ string) {
			rep, err := RunEnforceOff(ctx, lab.options(), EnforceOptions{Actor: "cli:operator"})
			if err != nil || len(rep.Errors) > 0 {
				t.Error(rep, err)
			}
		}, core.EnforcementRolledBack},
	}
	for what, write := range written {
		for how, end := range ended {
			t.Run(what+", "+how, func(t *testing.T) {
				lab := newApprovalLab(t, "ip", nil)
				id := write(t, lab)
				lab.check(id, core.EnforcementActive, 1)
				lab.switchOff()
				end.how(t, lab, id)
				lab.check(id, end.want, 0)
			})
		}
	}

	t.Run("new ones", func(t *testing.T) {
		lab := newApprovalLab(t, "ip", nil)
		id := lab.queue(attacker).ID
		lab.switchOff()
		if _, err := lab.approve(id, "cli:operator"); !errors.Is(err, cloudflare.ErrWAFActionDisabled) {
			t.Errorf("approved: %v", err)
		}
		if res := lab.blockAtTheEdge("198.51.100.78"); res.Status == "applied" {
			t.Errorf("blocked: %+v", res)
		}
		if _, err := RunApprove(ctx, lab.options(), ApproveOptions{IP: "198.51.100.79", Approver: "operator"}); !errors.Is(err, cloudflare.ErrWAFActionDisabled) {
			t.Errorf("kyuu approve: %v", err)
		}
		lab.check(id, core.EnforcementPending, 0)
	})
}

// The rules of kyuu approve are in a list of their own, which kyuu serve goes through.
func TestApprovedAddressEndsAfterTheSwitch(t *testing.T) {
	lab := newApprovalLab(t, "ip", nil)
	if _, err := RunApprove(context.Background(), lab.options(), ApproveOptions{IP: "198.51.100.77", Approver: "operator", TTL: "1h"}); err != nil {
		t.Fatal(err)
	}
	lab.switchOff()
	ledger, err := security.OpenLedger(lab.cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := newWAFGate(lab.options(), lab.cfg, lab.vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		after time.Duration
		left  int
	}{{59 * time.Minute, 1}, {time.Minute, 0}} {
		lab.now = lab.now.Add(step.after)
		if _, err := revokeExpiredWAFRules(context.Background(), lab.cfg, gate, lab.now); err != nil {
			t.Fatal(err)
		}
		if rules, writes := lab.cf.snapshot(); len(rules) != step.left {
			t.Errorf("%d rules, want %d; %v", len(rules), step.left, writes)
		}
	}
}

// The answer to the block gets lost although the address is in the IP List. With the undo lost as well, the next KYUU
// that runs has to find the entry.
func TestEntryOfAnIPListEndsWithoutAnAnswer(t *testing.T) {
	const attacker = "198.51.100.77"
	for name, undoLost := range map[string]bool{"undone at once": false, "undone by another process": true} {
		t.Run(name, func(t *testing.T) {
			lab := newApprovalLab(t, "ip", func(c *core.Config) {
				c.Cloudflare.WAF.IPList = core.CloudflareIPList{Enabled: true, AccountID: "acct", ListID: "list", ListName: "kyuu_blocked", TokenVaultRef: "cf_lists_token"}
			})
			if err := lab.vault.Set("cf_lists_token", "another-synthetic-token"); err != nil {
				t.Fatal(err)
			}
			listed := func() (n int) { lab.cf.set(func(f *fakeCloudflare) { n = len(f.listed) }); return n }
			lab.cf.set(func(f *fakeCloudflare) {
				f.rules[cloudflare.WAFPhaseCustom] = []map[string]any{{"id": "theirs", "action": "block", "enabled": true, "expression": "ip.src in $kyuu_blocked"}}
				f.before = func(method string) {
					lab.cf.set(func(f *fakeCloudflare) {
						f.lose = map[string]string{http.MethodPost: "after", http.MethodDelete: map[bool]string{true: "before"}[undoLost]}[method]
					})
				}
			})
			id := lab.blockAtTheEdge(attacker).ActionID
			if rec := lab.record(id); rec.Open() != undoLost || listed() != map[bool]int{true: 1}[undoLost] {
				t.Fatalf("%d entries in the list, and the record says %+v", listed(), rec)
			}
			lab.cf.set(func(f *fakeCloudflare) { f.before, f.lose = nil, "" })
			lab.sweep()
			if rec := lab.record(id); rec.Status != core.EnforcementFailed || listed() != 0 {
				t.Fatalf("a minute later: %d entries in the list, and the record says %+v", listed(), rec)
			}
		})
	}
}

func TestUnderAttackEndsAfterTheSwitch(t *testing.T) {
	lab := newApprovalLab(t, "ip", func(c *core.Config) {
		c.Cloudflare.WAF.UnderAttack.Enabled, c.Cloudflare.WAF.UnderAttack.TokenVaultRef = true, "cf_settings_token"
	})
	if err := lab.vault.Set("cf_settings_token", "another-synthetic-token"); err != nil {
		t.Fatal(err)
	}
	lab.cf.set(func(f *fakeCloudflare) { f.level = "medium" })
	res, err := RunApprove(context.Background(), lab.options(), ApproveOptions{Action: "under_attack", Approver: "operator", TTL: "1h"})
	if err != nil || lab.cf.level != "under_attack" {
		t.Fatal(lab.cf.level, err)
	}
	lab.switchOff()
	if _, err := RunApprove(context.Background(), lab.options(), ApproveOptions{Rollback: res.Request.RequestID, Approver: "operator"}); err != nil || lab.cf.level != "medium" {
		t.Fatal(lab.cf.level, err)
	}
}

// The files in the directory of nginx are rules as well.
func TestLocalRuleEndsAfterTheSwitch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kyuu-waf.d")
	lab := newApprovalLab(t, "ip", func(c *core.Config) {
		c.Enforcement.LocalWAF = core.LocalWAFConfig{Enabled: true, Engine: "nginx", SnippetDir: dir, BinaryPath: "/usr/sbin/nginx"}
	})
	hd := HotDeployOptions{LocalWAFRunner: testAppLocalWAFRunner{}, Host: &recordingHostChannel{}}
	upsert := WAFUpsertOptions{
		Backend: "local_nginx", Action: "block", SourceIPs: []string{"198.51.100.77"}, TTL: "2h", Mode: "auto", AllowWAFModify: true, HotDeployOptions: hd,
	}
	res, err := RunWAFUpsert(context.Background(), lab.options(), upsert)
	if err != nil || res.Status != "applied" {
		t.Fatalf("%+v %v", res, err)
	}
	lab.saveConfig(func(c *core.Config) { c.Enforcement.LocalWAF.Enabled = false })
	if res, err := RunWAFUpsert(context.Background(), lab.options(), upsert); !errors.Is(err, cloudflare.ErrLocalWAFDisabled) {
		t.Errorf("%+v %v", res, err)
	}
	if _, err := RunWAFRollback(context.Background(), lab.options(), res.ActionID, WAFRollbackOptions{HotDeployOptions: hd}); err != nil {
		t.Error(err)
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) > 0 || lab.record(res.ActionID).Status != core.EnforcementRolledBack {
		t.Errorf("%v %v %+v", left, err, lab.record(res.ActionID))
	}
}

func (l *approvalLab) switchOff() {
	l.t.Helper()
	off := func(c *core.Config) { c.Cloudflare.WAF.Enabled, c.Cloudflare.WAF.UnderAttack.Enabled = false, false }
	l.saveConfig(off)
	off(l.cfg)
}

func (l *approvalLab) blockAtTheEdge(ip string) *containment.FirewallHotDeployResult {
	l.t.Helper()
	res, _ := RunEnforceApply(context.Background(), l.options(), EnforceApplyOptions{
		Kind: "block_source", Source: ip, Edge: true, TTL: "2h", Confirmed: true, AllowFirewallHotDeploy: true, Actor: "operator",
		Mode: "auto", HotDeployOptions: HotDeployOptions{Host: &recordingHostChannel{}},
	})
	if res == nil {
		l.t.Fatal("no answer")
	}
	return res
}
