package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/mcp"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tui"
)

// approvalLab queues one rule in approve_only mode and approves it through the same functions as the CLI.
type approvalLab struct {
	*behaviorLab
	st   *store.Store
	kind string
}

var approvalKinds = []string{"ip", "behavior"}

func newApprovalLab(t *testing.T, kind string, edit func(*core.Config)) *approvalLab {
	t.Helper()
	lab := newBehaviorLab(t, func(c *core.Config) {
		c.Enforcement.Mode = "auto"
		c.AutoDefense.AllowWAFModify = true
		c.Cloudflare.WAF.BehaviorRules.Enabled = kind == "behavior"
		if edit != nil {
			edit(c)
		}
	})
	st, err := store.Open(lab.cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &approvalLab{behaviorLab: lab, st: st, kind: kind}
}

// queue runs one wake and returns the pending action of the kind under test.
func (l *approvalLab) queue(ip string) core.EnforcementRecord {
	l.t.Helper()
	res, _ := l.wake("approve_only", behaviorProbe(ip), nil)
	id := ""
	if l.kind == "behavior" {
		id = onlyRule(l.t, res).ActionID
	} else {
		for _, a := range res.Report.WAFActions {
			if strings.Contains(a.Expression, "ip.src eq "+ip) {
				id = a.ActionID
			}
		}
	}
	rec := l.record(id)
	if rec.Status != core.EnforcementPending || rec.Receipts["waf.expression"] == "" {
		l.t.Fatalf("no pending %s rule: %+v", l.kind, rec)
	}
	return rec
}

func (l *approvalLab) record(id string) core.EnforcementRecord {
	l.t.Helper()
	rec, err := l.st.GetEnforcementRecord(context.Background(), id)
	if err != nil {
		l.t.Fatalf("record %q: %v", id, err)
	}
	return rec
}

func (l *approvalLab) approve(id, actor string) (core.EnforcementRecord, error) {
	rec, err := RunEnforceApprove(context.Background(), l.options(), id, EnforceOptions{Actor: actor})
	if rec == nil {
		return core.EnforcementRecord{}, err
	}
	return *rec, err
}

func (l *approvalLab) rollback(id string) (core.EnforcementRecord, error) {
	rec, err := RunEnforceRollback(context.Background(), l.options(), id, EnforceOptions{Actor: "cli:operator"})
	if rec == nil {
		return core.EnforcementRecord{}, err
	}
	return *rec, err
}

// sweep is the periodic expiry of `kyuu serve`.
func (l *approvalLab) sweep() containment.EnforcementReport {
	l.t.Helper()
	rt, err := newEnforcementRuntime(l.options(), l.cfg, enforcementOptions{Vault: l.vault, NoNotify: true})
	if err != nil {
		l.t.Fatal(err)
	}
	defer func() { _ = rt.Close() }()
	rep, err := rt.enforcer.ExpireDue(context.Background())
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

func (l *approvalLab) saveConfig(edit func(*core.Config)) {
	l.t.Helper()
	cfg := *l.cfg
	edit(&cfg)
	if err := core.SaveConfig(l.path, &cfg); err != nil {
		l.t.Fatal(err)
	}
}

// check compares the record, the zone and the persisted rule list.
func (l *approvalLab) check(id string, status core.EnforcementStatus, liveRules int) core.EnforcementRecord {
	l.t.Helper()
	rec := l.record(id)
	rules, writes := l.cf.snapshot()
	if rec.Status != status || len(rules) != liveRules {
		l.t.Fatalf("record is %s (%s), want %s; %d live rules, want %d; writes %v", rec.Status, rec.Error, status, len(rules), liveRules, writes)
	}
	saved, err := loadWAFRuleRecords(l.cfg)
	if err != nil {
		l.t.Fatal(err)
	}
	if status == core.EnforcementActive {
		// A refresh appends a second entry for the same rule. The last one counts.
		if n := len(saved); n == 0 || saved[n-1].RequestID != id || saved[n-1].RuleID != firstNonEmpty(rec.Receipts["waf.rule_id"], rec.Receipts["edge.rule_id"]) || rules[0]["id"] != saved[n-1].RuleID {
			l.t.Fatalf("active record without its rule: saved %+v live %+v", saved, rules)
		}
	}
	if liveRules == 0 && len(saved) != 0 {
		l.t.Fatalf("rule list still holds %+v", saved)
	}
	return rec
}

func (l *approvalLab) posts() int {
	_, writes := l.cf.snapshot()
	n := 0
	for _, w := range writes {
		if strings.HasPrefix(w, http.MethodPost+" ") {
			n++
		}
	}
	return n
}

func (l *approvalLab) ledgerActions(id string) []string {
	l.t.Helper()
	ledger, err := security.OpenLedger(l.cfg.Storage.LedgerPath)
	if err != nil {
		l.t.Fatal(err)
	}
	entries, err := ledger.List()
	if err != nil {
		l.t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.Details["id"] == id || e.Details["action_id"] == id || e.Details["request_id"] == id {
			out = append(out, e.Action)
		}
	}
	return out
}

func eachApprovalKind(t *testing.T, fn func(t *testing.T, kind string)) {
	t.Helper()
	for _, kind := range approvalKinds {
		t.Run(kind, func(t *testing.T) { fn(t, kind) })
	}
}

func TestWAFRuleApproveThenRollback(t *testing.T) {
	eachApprovalKind(t, func(t *testing.T, kind string) {
		lab := newApprovalLab(t, kind, nil)
		queued := lab.queue("198.51.100.77")
		lab.check(queued.ID, core.EnforcementPending, 0)

		lab.now = lab.now.Add(6 * time.Hour)
		if _, err := lab.approve(queued.ID, "cli:operator"); err != nil {
			t.Fatalf("approve: %v", err)
		}
		rec := lab.check(queued.ID, core.EnforcementActive, 1)
		live, _ := lab.cf.snapshot()
		if !endsByItself(live[0], queued) || live[0]["action"] != queued.Receipts["waf.action"] {
			t.Fatalf("live rule %v differs from the queued one %v", live[0], queued.Receipts)
		}
		ttl, err := time.ParseDuration(queued.Receipts["waf.ttl"])
		if err != nil {
			t.Fatal(err)
		}
		if rec.ExpiresAt == nil || !rec.ExpiresAt.Equal(lab.now.Add(ttl)) {
			t.Fatalf("expiry %v does not count from the approval at %s with TTL %s", rec.ExpiresAt, lab.now, ttl)
		}
		if rec.Receipts["approval.approver"] != "operator" || rec.Receipts["approval.channel"] != "cli" || rec.Actor != "cli:operator" {
			t.Fatalf("approver not recorded: %+v", rec)
		}
		if rec.Receipts["waf.request"] != "" || rec.Receipts["waf.write"] != "" {
			t.Fatalf("working receipts left behind: %v", rec.Receipts)
		}
		if kind == "behavior" && rec.Receipts["behavior.signals"] == "" {
			t.Fatal("behavior evidence was lost")
		}
		got := strings.Join(lab.ledgerActions(queued.ID), " ")
		for _, want := range []string{"hotdeploy.waf_queued", "enforcement.approved", "cloudflare.waf.approval", "cloudflare.waf.execution", "hotdeploy.waf_applied"} {
			if !strings.Contains(got, want) {
				t.Errorf("ledger lacks %s: %s", want, got)
			}
		}

		// A second approval changes nothing.
		if _, err := lab.approve(queued.ID, "cli:operator"); !errors.Is(err, containment.ErrEnforcementNotPending) {
			t.Fatalf("second approve: %v", err)
		}
		if lab.posts() != 1 {
			t.Fatalf("%d rule writes", lab.posts())
		}
		lab.check(queued.ID, core.EnforcementActive, 1)

		if _, err := lab.rollback(queued.ID); err != nil {
			t.Fatalf("rollback: %v", err)
		}
		lab.check(queued.ID, core.EnforcementRolledBack, 0)
		if _, err := lab.rollback(queued.ID); !errors.Is(err, containment.ErrEnforcementNotActive) {
			t.Fatalf("second rollback: %v", err)
		}
	})
}

func TestWAFRuleDenyAndApprovalExpiry(t *testing.T) {
	eachApprovalKind(t, func(t *testing.T, kind string) {
		lab := newApprovalLab(t, kind, nil)
		denied := lab.queue("198.51.100.77")
		if _, err := RunEnforceDeny(context.Background(), lab.options(), denied.ID, EnforceOptions{Actor: "cli:operator"}); err != nil {
			t.Fatalf("deny: %v", err)
		}
		if _, err := lab.approve(denied.ID, "cli:operator"); !errors.Is(err, containment.ErrEnforcementNotPending) {
			t.Fatalf("approve after deny: %v", err)
		}
		lab.check(denied.ID, core.EnforcementRejected, 0)

		// Two queued actions pass their approval window: one is approved too late, one is swept.
		lab = newApprovalLab(t, kind, nil)
		late := lab.queue("198.51.100.77")
		lab.now = lab.now.Add(25 * time.Hour)
		if _, err := lab.approve(late.ID, "cli:operator"); !errors.Is(err, containment.ErrEnforcementApprovalExpired) {
			t.Fatalf("late approve: %v", err)
		}
		lab.check(late.ID, core.EnforcementApprovalExpired, 0)

		lab = newApprovalLab(t, kind, nil)
		swept := lab.queue("198.51.100.77")
		lab.now = lab.now.Add(25 * time.Hour)
		lab.sweep()
		lab.check(swept.ID, core.EnforcementApprovalExpired, 0)
		if _, err := lab.approve(swept.ID, "cli:operator"); !errors.Is(err, containment.ErrEnforcementNotPending) {
			t.Fatalf("approve after the sweep: %v", err)
		}
		if lab.posts() != 0 {
			t.Fatal("an expired action wrote a rule")
		}
	})
}

func TestApprovedWAFRuleExpires(t *testing.T) {
	eachApprovalKind(t, func(t *testing.T, kind string) {
		lab := newApprovalLab(t, kind, nil)
		queued := lab.queue("198.51.100.77")
		if _, err := lab.approve(queued.ID, "cli:operator"); err != nil {
			t.Fatal(err)
		}
		lab.now = lab.record(queued.ID).ExpiresAt.Add(-time.Second)
		lab.sweep()
		lab.check(queued.ID, core.EnforcementActive, 1)
		lab.now = lab.now.Add(time.Second)
		lab.sweep()
		lab.check(queued.ID, core.EnforcementExpired, 0)
	})
}

// The sweep of the persisted rule list can run alone. It has to close the action as well.
func TestRevokedWAFRuleClosesItsRecord(t *testing.T) {
	lab := newApprovalLab(t, "ip", nil)
	queued := lab.queue("198.51.100.77")
	if _, err := lab.approve(queued.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	lab.now = lab.now.Add(200 * time.Hour)
	ledger, err := security.OpenLedger(lab.cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := newWAFGate(lab.options(), lab.cfg, lab.vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := revokeExpiredWAFRules(context.Background(), lab.cfg, gate, lab.now); err != nil {
		t.Fatal(err)
	}
	lab.check(queued.ID, core.EnforcementExpired, 0)
}

// A damaged list of rules keeps neither the next record nor the expiry from working.
func TestDamagedWAFRuleList(t *testing.T) {
	lab := newApprovalLab(t, "ip", nil)
	queued := lab.queue("198.51.100.77")
	if _, err := lab.approve(queued.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	path := wafRulesPath(lab.cfg)
	damage := func() {
		t.Helper()
		if err := os.WriteFile(path, []byte(`[{"request_id":"enf_`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	damage()
	if err := appendWAFRuleRecord(lab.cfg, cloudflare.WAFAppliedRule{RuleID: "cf_rule_2"}); err != nil {
		t.Fatal(err)
	}
	if saved, err := loadWAFRuleRecords(lab.cfg); err != nil || len(saved) != 1 {
		t.Fatalf("saved %+v, %v", saved, err)
	}

	damage()
	ledger, err := security.OpenLedger(lab.cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := newWAFGate(lab.options(), lab.cfg, lab.vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	lab.now = lab.now.Add(200 * time.Hour)
	if _, err := revokeExpiredWAFRules(context.Background(), lab.cfg, gate, lab.now); !errors.Is(err, errWAFRecordsDamaged) {
		t.Fatalf("the damage is not reported: %v", err)
	}
	if kept, err := os.ReadFile(path + ".damaged"); err != nil || len(kept) == 0 {
		t.Fatalf("the damaged list is gone: %v", err)
	}
	if removed, err := gate.RemoveForgotten(context.Background(), lab.now); err != nil || len(removed) != 1 {
		t.Fatalf("the rule outlives its expiry: %v, %v", removed, err)
	}
	if rules, _ := lab.cf.snapshot(); len(rules) != 0 {
		t.Fatalf("left in the zone: %v", rules)
	}
}

func TestWAFRuleListKeepsConcurrentRecords(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(t.TempDir(), "kyuu.db")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 5 {
				id := fmt.Sprintf("cf_rule_%d_%d", i, j)
				if err := appendWAFRuleRecord(&cfg, cloudflare.WAFAppliedRule{RuleID: id}); err != nil {
					t.Error(err)
				}
				if j%2 == 0 {
					if err := removeWAFRuleRecords(&cfg, id); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	wg.Wait()
	if saved, err := loadWAFRuleRecords(&cfg); err != nil || len(saved) != 8*2 {
		t.Fatalf("%d records (%v), want 16", len(saved), err)
	}
}

func TestConcurrentWAFRuleApprovals(t *testing.T) {
	eachApprovalKind(t, func(t *testing.T, kind string) {
		lab := newApprovalLab(t, kind, nil)
		queued := lab.queue("198.51.100.77")
		// Each approval has its own runtime, as separate processes have. The delay keeps the first write open.
		lab.cf.set(func(f *fakeCloudflare) {
			f.before = func(method string) {
				if method == http.MethodPost {
					time.Sleep(150 * time.Millisecond)
				}
			}
		})
		var wg sync.WaitGroup
		errs := make([]error, 6)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = lab.approve(queued.ID, "cli:operator")
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, containment.ErrWAFApprovalInProgress) && !errors.Is(err, containment.ErrEnforcementNotPending):
				t.Errorf("unexpected error: %v", err)
			}
		}
		if ok != 1 || lab.posts() != 1 {
			t.Fatalf("%d approvals succeeded with %d writes", ok, lab.posts())
		}
		lab.check(queued.ID, core.EnforcementActive, 1)
	})
}

func TestWAFRuleApprovalAPIFailures(t *testing.T) {
	eachApprovalKind(t, func(t *testing.T, kind string) {
		t.Run("rejected", func(t *testing.T) {
			lab := newApprovalLab(t, kind, nil)
			queued := lab.queue("198.51.100.77")
			lab.cf.set(func(f *fakeCloudflare) { f.reject = http.StatusForbidden })
			if _, err := lab.approve(queued.ID, "cli:operator"); err == nil {
				t.Fatal("approve reported success")
			}
			lab.check(queued.ID, core.EnforcementFailed, 0)
			lab.cf.set(func(f *fakeCloudflare) { f.reject = 0 })
			if _, err := lab.approve(queued.ID, "cli:operator"); !errors.Is(err, containment.ErrEnforcementNotPending) {
				t.Fatalf("approve after a failure: %v", err)
			}
		})
		t.Run("no connection", func(t *testing.T) {
			lab := newApprovalLab(t, kind, nil)
			queued := lab.queue("198.51.100.77")
			closed := httptest.NewServer(http.NotFoundHandler())
			closed.Close()
			lab.saveConfig(func(c *core.Config) { c.Cloudflare.APIBaseURL = closed.URL })
			if _, err := lab.approve(queued.ID, "cli:operator"); err == nil {
				t.Fatal("approve reported success")
			}
			lab.check(queued.ID, core.EnforcementFailed, 0)
		})
		t.Run("answer lost, rule created", func(t *testing.T) {
			lab := newApprovalLab(t, kind, nil)
			queued := lab.queue("198.51.100.77")
			lab.cf.set(func(f *fakeCloudflare) { f.lose = "after" })
			if _, err := lab.approve(queued.ID, "cli:operator"); err != nil {
				t.Fatalf("approve: %v", err)
			}
			lab.check(queued.ID, core.EnforcementActive, 1)
			lab.cf.set(func(f *fakeCloudflare) { f.lose = "" })
			if _, err := lab.rollback(queued.ID); err != nil {
				t.Fatal(err)
			}
			lab.check(queued.ID, core.EnforcementRolledBack, 0)
		})
		for _, tc := range []struct {
			name string
			fail func(*fakeCloudflare)
		}{
			{"write lost", func(f *fakeCloudflare) { f.lose = "before" }},
			{"HTTP 503", func(f *fakeCloudflare) { f.reject = http.StatusServiceUnavailable }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				lab := newApprovalLab(t, kind, nil)
				queued := lab.queue("198.51.100.77")
				lab.cf.set(tc.fail)
				if _, err := lab.approve(queued.ID, "cli:operator"); !errors.Is(err, containment.ErrWAFRuleUnconfirmed) {
					t.Fatalf("approve: %v", err)
				}
				lab.check(queued.ID, core.EnforcementApplying, 0)
				if _, err := lab.approve(queued.ID, "cli:operator"); !errors.Is(err, containment.ErrWAFApprovalInProgress) {
					t.Fatalf("second approve: %v", err)
				}
				if _, err := lab.rollback(queued.ID); !errors.Is(err, containment.ErrWAFApprovalInProgress) {
					t.Fatalf("rollback: %v", err)
				}
				if _, err := RunEnforceDeny(context.Background(), lab.options(), queued.ID, EnforceOptions{Actor: "cli:operator"}); !errors.Is(err, containment.ErrWAFApprovalInProgress) {
					t.Fatalf("deny: %v", err)
				}
				lab.cf.set(func(f *fakeCloudflare) { f.lose, f.reject = "", 0 })
				lab.now = lab.now.Add(3 * time.Minute)
				lab.sweep()
				lab.check(queued.ID, core.EnforcementFailed, 0)
			})
		}
		t.Run("write arrives after the lookup", func(t *testing.T) {
			lab := newApprovalLab(t, kind, nil)
			queued := lab.queue("198.51.100.77")
			lab.cf.set(func(f *fakeCloudflare) { f.lose = "before" })
			_, _ = lab.approve(queued.ID, "cli:operator")
			applying := lab.check(queued.ID, core.EnforcementApplying, 0)
			lab.cf.set(func(f *fakeCloudflare) {
				f.lose = ""
				f.rules[cloudflare.WAFPhaseCustom] = append(f.rules[cloudflare.WAFPhaseCustom], map[string]any{
					"id": "cf_rule_late", "action": applying.Receipts["waf.action"], "expression": applying.Receipts["waf.expression"], "enabled": true,
					"description": "KYUU auto-defense req=" + applying.ID + " expires=" + applying.ExpiresAt.Format(time.RFC3339),
				})
			})
			lab.now = lab.now.Add(3 * time.Minute)
			// The second approval finds the rule and does not write another one.
			if _, err := lab.approve(queued.ID, "cli:operator"); err != nil {
				t.Fatal(err)
			}
			if rec := lab.check(queued.ID, core.EnforcementActive, 1); rec.Receipts["waf.rule_id"] != "cf_rule_late" {
				t.Fatalf("unexpected rule %v", rec.Receipts)
			}
			if _, err := lab.rollback(queued.ID); err != nil {
				t.Fatal(err)
			}
			lab.check(queued.ID, core.EnforcementRolledBack, 0)
		})
	})
}

func TestWAFRuleApprovalUsesTheCurrentConfig(t *testing.T) {
	both := approvalKinds
	tests := []struct {
		name  string
		kinds []string
		edit  func(*core.Config)
		want  error
		text  string
		after core.EnforcementStatus
	}{
		{"allow_waf_modify off", both, func(c *core.Config) { c.AutoDefense.AllowWAFModify = false }, containment.ErrWAFModifyDisabled, "auto_defense.allow_waf_modify", core.EnforcementPending},
		{"waf disabled", both, func(c *core.Config) { c.Cloudflare.WAF.Enabled = false }, cloudflare.ErrWAFActionDisabled, "", core.EnforcementPending},
		{"enforcement mode observe", both, func(c *core.Config) { c.Enforcement.Mode = "observe" }, containment.ErrEnforcementPaused, "", core.EnforcementPending},
		{"source trusted by enforcement", []string{"ip"}, func(c *core.Config) {
			c.Enforcement.AllowCIDRs = []string{"203.0.113.0/28", "198.51.100.64/26"}
		}, containment.ErrWAFRuleRefused, "198.51.100.77", core.EnforcementRefused},
		{"source ignored by auto-defense", []string{"ip"}, func(c *core.Config) { c.AutoDefense.IgnoreCIDRs = []string{"198.51.100.64/26"} }, containment.ErrWAFRuleRefused, "198.51.100.64/26", core.EnforcementRefused},
		// A behavior rule names the zone whose traffic it was built from. The IP rule follows cloudflare.waf.zone_id.
		{"other zone", []string{"behavior"}, func(c *core.Config) { c.Cloudflare.WAF.ZoneID = "zone-other" }, containment.ErrWAFRuleRefused, "zone-other", core.EnforcementRefused},
		{"other default zone", []string{"ip"}, func(c *core.Config) { c.Cloudflare.WAF.ZoneID = "zone-other" }, containment.ErrWAFRuleRequeued, "zone_id", core.EnforcementRefused},
		{"deny rule", both, func(c *core.Config) { c.Enforcement.Rules.Deny = []string{"waf_rule"} }, containment.ErrWAFRuleRefused, "enforcement.rules.deny", core.EnforcementRefused},
		{"shorter max_ttl", both, func(c *core.Config) {
			c.AutoDefense.DefaultTTL, c.AutoDefense.MaxTTL = "1h", "2h"
			c.Cloudflare.WAF.BehaviorRules.TTL = ""
		}, containment.ErrWAFRuleRequeued, "ttl", core.EnforcementRefused},
		{"new trusted network", []string{"behavior"}, func(c *core.Config) {
			c.Enforcement.AllowCIDRs = []string{"203.0.113.0/28", "198.51.100.64/26"}
		}, containment.ErrWAFRuleRequeued, "expression", core.EnforcementRefused},
		{"removed trusted network", []string{"behavior"}, func(c *core.Config) { c.Enforcement.AllowCIDRs = nil }, containment.ErrWAFRuleRequeued, "expression", core.EnforcementRefused},
		{"new protected path", []string{"behavior"}, func(c *core.Config) { c.Serve.CanaryCallbackURL = "https://www.example.test/hooks/other" }, containment.ErrWAFRuleRequeued, "expression", core.EnforcementRefused},
		{"behavior rules disabled", []string{"behavior"}, func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.Enabled = false }, nil, "behavior_rules.enabled", core.EnforcementPending},
		{"match_on without the kind", []string{"behavior"}, func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.MatchOn = []string{core.BehaviorMatchJA4} }, containment.ErrWAFRuleRefused, "match_on", core.EnforcementRefused},
	}
	for _, tc := range tests {
		for _, kind := range tc.kinds {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				lab := newApprovalLab(t, kind, nil)
				queued := lab.queue("198.51.100.77")
				lab.saveConfig(tc.edit)
				_, err := lab.approve(queued.ID, "cli:operator")
				if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
					t.Fatalf("approve: %v", err)
				}
				rec := lab.check(queued.ID, tc.after, 0)
				if lab.posts() != 0 {
					t.Fatal("a rule was written")
				}
				switch {
				case errors.Is(tc.want, containment.ErrWAFRuleRequeued):
					next := lab.record(rec.Receipts["waf.replaced_by"])
					if next.Status != core.EnforcementPending || next.Receipts["waf.replaces"] != rec.ID || !strings.Contains(err.Error(), next.ID) {
						t.Fatalf("no replacement: %+v, error %v", next, err)
					}
					if tc.text == "expression" && next.Receipts["waf.expression"] == queued.Receipts["waf.expression"] {
						t.Fatal("the replacement has the old expression")
					}
					// The replacement was compiled under this configuration, so its approval applies it as shown.
					if _, err := lab.approve(next.ID, "cli:operator"); err != nil {
						t.Fatalf("approve the replacement: %v", err)
					}
					lab.check(next.ID, core.EnforcementActive, 1)
					if live, _ := lab.cf.snapshot(); !endsByItself(live[0], next) {
						t.Fatalf("live rule %v differs from the replacement", live[0])
					}
				case tc.after == core.EnforcementPending:
					// The action is still usable once the setting is back.
					lab.saveConfig(func(*core.Config) {})
					if _, err := lab.approve(queued.ID, "cli:operator"); err != nil {
						t.Fatalf("approve after the setting was restored: %v", err)
					}
					lab.check(queued.ID, core.EnforcementActive, 1)
				}
			})
		}
	}
}

// `kyuu serve` holds the configuration from its start. An approval there has to see the file as it is now.
func TestWAFRuleApprovalInLongRunningProcess(t *testing.T) {
	lab := newApprovalLab(t, "ip", nil)
	queued := lab.queue("198.51.100.77")
	rt, err := newEnforcementRuntime(lab.options(), lab.cfg, enforcementOptions{Vault: lab.vault, NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close() }()
	good, err := os.ReadFile(lab.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lab.path, []byte("enforcement: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.enforcer.Approve(context.Background(), queued.ID, "cli:operator", "web"); err == nil {
		t.Fatal("approved with an unreadable configuration")
	}
	lab.check(queued.ID, core.EnforcementPending, 0)
	if err := os.WriteFile(lab.path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	lab.saveConfig(func(c *core.Config) { c.Enforcement.AllowCIDRs = []string{"198.51.100.0/24"} })
	if _, err := rt.enforcer.Approve(context.Background(), queued.ID, "cli:operator", "web"); !errors.Is(err, containment.ErrWAFRuleRefused) {
		t.Fatalf("approve: %v", err)
	}
	lab.check(queued.ID, core.EnforcementRefused, 0)
}

// Approving a refresh extends the live rule. Its first record closes, so the first expiry does not delete it.
func TestApprovedBehaviorRefresh(t *testing.T) {
	lab := newApprovalLab(t, "behavior", nil)
	first := lab.queue("198.51.100.77")
	if _, err := lab.approve(first.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	start := lab.now
	lab.now = start.Add(6 * time.Hour)
	second := lab.queue("198.51.100.78")
	lab.now = start.Add(7 * time.Hour)
	if _, err := lab.approve(second.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	rec := lab.check(second.ID, core.EnforcementActive, 1)
	if lab.posts() != 1 || !rec.ExpiresAt.Equal(start.Add(17*time.Hour)) || rec.Receipts["waf.rule_id"] != lab.record(first.ID).Receipts["waf.rule_id"] {
		t.Fatalf("the refresh did not extend the rule: %+v", rec)
	}
	if old := lab.record(first.ID); old.Status != core.EnforcementExpired || old.Receipts["behavior.refreshed_by"] != second.ID {
		t.Fatalf("previous record %+v", old)
	}
	lab.now = start.Add(11 * time.Hour)
	lab.sweep()
	lab.check(second.ID, core.EnforcementActive, 1)
	lab.now = start.Add(17 * time.Hour)
	lab.sweep()
	lab.check(second.ID, core.EnforcementExpired, 0)

	// The rule expires while its refresh waits: the approval creates a new rule.
	lab = newApprovalLab(t, "behavior", nil)
	first = lab.queue("198.51.100.77")
	if _, err := lab.approve(first.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	lab.now = lab.now.Add(6 * time.Hour)
	second = lab.queue("198.51.100.78")
	lab.now = lab.now.Add(5 * time.Hour)
	lab.sweep()
	lab.check(first.ID, core.EnforcementExpired, 0)
	if _, err := lab.approve(second.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	lab.check(second.ID, core.EnforcementActive, 1)
}

type noticeRecorder struct{ notices []core.EnforcementNotice }

func (*noticeRecorder) ID() string { return "recorder" }
func (r *noticeRecorder) Notify(_ context.Context, ev core.NotificationEvent) error {
	if ev.Enforcement != nil {
		r.notices = append(r.notices, *ev.Enforcement)
	}
	return nil
}

func TestRequeuedWAFRuleSendsNotice(t *testing.T) {
	lab := newApprovalLab(t, "behavior", nil)
	queued := lab.queue("198.51.100.77")
	lab.saveConfig(func(c *core.Config) { c.Enforcement.AllowCIDRs = nil })
	sink := &noticeRecorder{}
	rt, err := newEnforcementRuntime(lab.options(), lab.cfg, enforcementOptions{Vault: lab.vault, Notifiers: []core.Notifier{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.Close() }()
	rec, err := rt.enforcer.Approve(context.Background(), queued.ID, "slack:operator", "slack")
	if !errors.Is(err, containment.ErrWAFRuleRequeued) {
		t.Fatalf("approve: %v", err)
	}
	if len(sink.notices) != 1 || sink.notices[0].Event != "pending" || sink.notices[0].ActionID != rec.Receipts["waf.replaced_by"] || !strings.Contains(sink.notices[0].Summary, queued.ID) {
		t.Fatalf("unexpected notices %+v", sink.notices)
	}
	if _, err := rt.enforcer.Approve(context.Background(), sink.notices[0].ActionID, "slack:operator", "slack"); err != nil {
		t.Fatal(err)
	}
	if len(sink.notices) != 2 || sink.notices[1].Event != "executed" {
		t.Fatalf("unexpected notices %+v", sink.notices)
	}
}

func TestBehaviorRuleMaxActiveAtApproval(t *testing.T) {
	lab := newApprovalLab(t, "behavior", func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.MaxActive = 2 })
	first := lab.queue("198.51.100.77")
	res, _ := lab.wake("approve_only", []anomaly.WebhookAnomalyPayload{probePayload("198.51.100.78", "/missing-77ab21", "Go-http-client/1.1", "nonexistent_path_probe")}, nil)
	second := onlyRule(t, res)
	lab.saveConfig(func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.MaxActive = 1 })
	if _, err := lab.approve(first.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := lab.approve(second.ActionID, "cli:operator"); err == nil || !strings.Contains(err.Error(), "max_active") {
		t.Fatalf("approve above max_active: %v", err)
	}
	lab.check(second.ActionID, core.EnforcementPending, 1)
	if _, err := lab.rollback(first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := lab.approve(second.ActionID, "cli:operator"); err != nil {
		t.Fatalf("approve below max_active: %v", err)
	}
	lab.check(second.ActionID, core.EnforcementActive, 1)
}

// A record that an earlier version queued does not state the rule that was shown.
func TestWAFRuleQueuedByEarlierVersionIsQueuedAgain(t *testing.T) {
	eachApprovalKind(t, func(t *testing.T, kind string) {
		lab := newApprovalLab(t, kind, nil)
		queued := lab.queue("198.51.100.77")
		for k := range queued.Receipts {
			if strings.HasPrefix(k, "waf.") {
				delete(queued.Receipts, k)
			}
		}
		if err := lab.st.PutEnforcementRecord(context.Background(), queued); err != nil {
			t.Fatal(err)
		}
		if _, err := lab.approve(queued.ID, "cli:operator"); !errors.Is(err, containment.ErrWAFRuleRequeued) {
			t.Fatalf("approve: %v", err)
		}
		next := lab.check(queued.ID, core.EnforcementRefused, 0).Receipts["waf.replaced_by"]
		if _, err := lab.approve(next, "cli:operator"); err != nil {
			t.Fatal(err)
		}
		lab.check(next, core.EnforcementActive, 1)
	})
}

func TestWAFRuleApproverIdentity(t *testing.T) {
	lab := newApprovalLab(t, "ip", func(c *core.Config) {
		c.Cloudflare.WAF.AllowedApprovers = []string{"operator", "slack:U0123456789", "kyuu:auto-defense"}
	})
	queued := lab.queue("198.51.100.77")
	for _, actor := range []string{"cli:mallory", "kyuu:auto-defense", "kyuu:enforcement", "web:operator", "web:session", "cli:U0123456789", "cli:slack:U0123456789", "operator:cli", "unknown"} {
		if _, err := lab.approve(queued.ID, actor); !errors.Is(err, containment.ErrWAFApproverNotAllowed) {
			t.Errorf("%s: %v", actor, err)
		}
	}
	rec := lab.check(queued.ID, core.EnforcementPending, 0)
	if !strings.Contains(strings.Join(lab.ledgerActions(queued.ID), " "), "cloudflare.waf.approval_rejected") {
		t.Error("a refused approver is not in the ledger")
	}
	if _, err := lab.approve(rec.ID, "slack:U0123456789"); err != nil {
		t.Fatalf("listed approver: %v", err)
	}
	lab.check(queued.ID, core.EnforcementActive, 1)
}

func TestWAFRuleApprovalEntryPoints(t *testing.T) {
	ctx := context.Background()
	open := func(t *testing.T, lab *approvalLab) *enforcementRuntime {
		t.Helper()
		rt, err := newEnforcementRuntime(lab.options(), lab.cfg, enforcementOptions{Vault: lab.vault, NoNotify: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rt.Close() })
		return rt
	}
	approvers := func(c *core.Config) {
		c.Cloudflare.WAF.AllowedApprovers = []string{"operator", "slack:U0123456789", "web:session"}
	}
	eachApprovalKind(t, func(t *testing.T, kind string) {
		t.Run("tui", func(t *testing.T) {
			t.Setenv("SUDO_USER", "operator")
			lab := newApprovalLab(t, kind, approvers)
			queued := lab.queue("198.51.100.77")
			ex := &appTUIExecutor{g: lab.options()}
			if _, err := ex.ExecuteAction(ctx, tui.ActionRequest{Kind: tui.ActionApprove, RecordID: queued.ID}); err != nil {
				t.Fatal(err)
			}
			lab.check(queued.ID, core.EnforcementActive, 1)
			if _, err := ex.ExecuteAction(ctx, tui.ActionRequest{Kind: tui.ActionRollback, RecordID: queued.ID}); err != nil {
				t.Fatal(err)
			}
			lab.check(queued.ID, core.EnforcementRolledBack, 0)
		})
		t.Run("web", func(t *testing.T) {
			lab := newApprovalLab(t, kind, approvers)
			queued := lab.queue("198.51.100.77")
			console := newDashboardConsoleController(dashboardConsoleConfig{Config: lab.cfg, Store: lab.st, EnforceRT: open(t, lab)})
			if _, err := console.ApproveEnforcement(ctx, queued.ID, "web:bearer"); !errors.Is(err, containment.ErrWAFApproverNotAllowed) {
				t.Fatalf("unlisted web identity: %v", err)
			}
			if _, err := console.ApproveEnforcement(ctx, queued.ID, "web:session"); err != nil {
				t.Fatal(err)
			}
			lab.check(queued.ID, core.EnforcementActive, 1)
			if _, err := console.RollbackEnforcement(ctx, queued.ID, "web:session", ""); err != nil {
				t.Fatal(err)
			}
			lab.check(queued.ID, core.EnforcementRolledBack, 0)
		})
		t.Run("slack", func(t *testing.T) {
			lab := newApprovalLab(t, kind, approvers)
			queued := lab.queue("198.51.100.77")
			rt := &chatopsRuntime{slack: &chatops.SlackApp{}}
			attachEnforcementCallbacks(rt, lab.options(), lab.cfg, lab.vault, nil, open(t, lab))
			res, err := rt.slack.Callbacks.ApproveEnforcement(ctx, chatops.EnforcementDecisionRequest{Platform: "slack", ActionID: queued.ID, ApproverID: "U0123456789"})
			if err != nil || res.Status != string(core.EnforcementActive) {
				t.Fatalf("approve: %+v %v", res, err)
			}
			lab.check(queued.ID, core.EnforcementActive, 1)
		})
	})
	for _, tool := range mcp.ToolDefinitions() {
		if n := strings.ToLower(tool.Name); strings.Contains(n, "approve") || strings.Contains(n, "rollback") || strings.Contains(n, "deny") {
			t.Errorf("MCP exposes %s", tool.Name)
		}
	}
	// The controller that the agent tools hold cannot approve, whatever identity is passed.
	lab := newApprovalLab(t, "ip", nil)
	queued := lab.queue("198.51.100.77")
	ctrl, _ := lab.controller()
	if _, err := ctrl.ApproveWAFRule(ctx, queued.ID, "cli:operator", "cli"); err == nil {
		t.Fatal("the agent controller approved a rule")
	}
	lab.check(queued.ID, core.EnforcementPending, 0)
}

func TestEnforceOffRemovesWAFRules(t *testing.T) {
	lab := newApprovalLab(t, "behavior", func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.MaxActive = 5 })
	active := lab.queue("198.51.100.77")
	if _, err := lab.approve(active.ID, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	res, _ := lab.wake("approve_only", []anomaly.WebhookAnomalyPayload{probePayload("198.51.100.78", "/missing-77ab21", "Go-http-client/1.1", "nonexistent_path_probe")}, nil)
	pending := onlyRule(t, res)
	rep, err := RunEnforceOff(context.Background(), lab.options(), EnforceOptions{Actor: "cli:operator"})
	if err != nil || len(rep.Errors) != 0 {
		t.Fatalf("off: %+v %v", rep, err)
	}
	lab.check(active.ID, core.EnforcementRolledBack, 0)
	lab.check(pending.ActionID, core.EnforcementRejected, 0)
}

func TestEnforceListShowsQueuedRule(t *testing.T) {
	lab := newApprovalLab(t, "behavior", nil)
	queued := lab.queue("198.51.100.77")
	g := lab.options()
	out := &bytes.Buffer{}
	g.Stdout = out
	if _, err := RunEnforceList(context.Background(), g, EnforceOptions{Pending: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), queued.Receipts["waf.expression"]) || !strings.Contains(out.String(), "managed_challenge on zone-test for 10h0m0s") {
		t.Fatalf("the list does not show the rule:\n%s", out)
	}
}

// The runtime mode set by the console or `kyuu enforce off` also limits WAF rules of auto_defense.mode auto.
func TestRuntimeModeLimitsWAFRules(t *testing.T) {
	for _, tc := range []struct {
		mode containment.Mode
		want core.EnforcementStatus
	}{
		{containment.ModeApproveOnly, core.EnforcementPending},
		{containment.ModeObserve, core.EnforcementDrafted},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			lab := newApprovalLab(t, "behavior", nil)
			if err := lab.st.SetEnforcementState(context.Background(), containment.EnforcementStateModeOverride, string(tc.mode)); err != nil {
				t.Fatal(err)
			}
			res, _ := lab.wake("auto", behaviorProbe("198.51.100.31"), nil)
			if len(res.Report.WAFActions) == 0 {
				t.Fatal("no WAF action")
			}
			ids := []string{onlyRule(t, res).ActionID}
			for _, a := range res.Report.WAFActions {
				ids = append(ids, a.ActionID)
			}
			for _, id := range ids {
				if rec := lab.record(id); rec.Status != tc.want {
					t.Errorf("%s: status %s, want %s", rec.Summary, rec.Status, tc.want)
				}
			}
			if n := lab.posts(); n != 0 {
				t.Errorf("%d rule(s) written", n)
			}
		})
	}
}

func TestWAFRuleApprovalInApproveOnlyMode(t *testing.T) {
	eachApprovalKind(t, func(t *testing.T, kind string) {
		lab := newApprovalLab(t, kind, func(c *core.Config) { c.Enforcement.Mode = "approve_only" })
		id := lab.queue("198.51.100.33").ID
		if _, err := lab.approve(id, "cli:operator"); err != nil {
			t.Fatalf("approve_only in kyuu.yaml: %v", err)
		}

		lab = newApprovalLab(t, kind, nil)
		id = lab.queue("198.51.100.34").ID
		if err := lab.st.SetEnforcementState(context.Background(), containment.EnforcementStateModeOverride, string(containment.ModeApproveOnly)); err != nil {
			t.Fatal(err)
		}
		if _, err := lab.approve(id, "cli:operator"); err != nil {
			t.Fatalf("approve_only from the console: %v", err)
		}
		lab.check(id, core.EnforcementActive, 1)
	})
}

// endsByItself reports whether a live rule is the one of rec, up to its expiry.
func endsByItself(live map[string]any, rec core.EnforcementRecord) bool {
	expr, _ := live["expression"].(string)
	return strings.HasPrefix(expr, "("+rec.Receipts["waf.expression"]+") and http.request.timestamp.sec lt ")
}
