package containment

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// SwapEnforcementRecord gives the in-memory store the compare-and-swap of internal/store.
func (s *memEnforcementStore) SwapEnforcementRecord(_ context.Context, rec, prev core.EnforcementRecord) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failPut {
		return false, errors.New("injected enforcement store failure")
	}
	cur, ok := s.recs[prev.ID]
	if !ok || cur.Status != prev.Status || !cur.UpdatedAt.Equal(prev.UpdatedAt) {
		return false, nil
	}
	s.recs[rec.ID] = rec
	return true, nil
}

// hookedStore fails or observes single writes.
type hookedStore struct {
	*memEnforcementStore
	onPut, onSwap func(rec core.EnforcementRecord) error
}

func (s *hookedStore) PutEnforcementRecord(ctx context.Context, rec core.EnforcementRecord) error {
	if s.onPut != nil {
		if err := s.onPut(rec); err != nil {
			return err
		}
	}
	return s.memEnforcementStore.PutEnforcementRecord(ctx, rec)
}

func (s *hookedStore) SwapEnforcementRecord(ctx context.Context, rec, prev core.EnforcementRecord) (bool, error) {
	if s.onSwap != nil {
		if err := s.onSwap(rec); err != nil {
			return false, err
		}
	}
	return s.memEnforcementStore.SwapEnforcementRecord(ctx, rec, prev)
}

// wafZone is a loopback stand-in for one Cloudflare zone.
type wafZone struct {
	mu         sync.Mutex
	rules      []map[string]any
	denyDelete bool
	omitID     bool
	// lose drops the connection on a new rule, which goes to late instead of the zone.
	lose bool
	late map[string]any
}

func (z *wafZone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	z.mu.Lock()
	defer z.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	last := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	switch r.Method {
	case http.MethodPost, http.MethodPatch:
		raw, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		if r.Method == http.MethodPatch {
			body["id"] = last
			for i := range z.rules {
				if z.rules[i]["id"] == last {
					z.rules[i] = body
				}
			}
			break
		}
		body["id"] = "rule_1"
		if z.lose {
			z.late = body
			panic(http.ErrAbortHandler)
		}
		z.rules = append(z.rules, body)
		if z.omitID {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rs_1"}})
			return
		}
	case http.MethodDelete:
		if z.denyDelete {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var kept []map[string]any
		for _, rule := range z.rules {
			if rule["id"] != last {
				kept = append(kept, rule)
			}
		}
		z.rules = kept
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rs_1", "rules": z.rules}})
}

func (z *wafZone) live() []map[string]any {
	z.mu.Lock()
	defer z.mu.Unlock()
	return append([]map[string]any(nil), z.rules...)
}

type approveHarness struct {
	t     *testing.T
	zone  *wafZone
	store *hookedStore
	ctrl  *HotDeployController
	now   time.Time
}

func newApproveHarness(t *testing.T, edit func(*HotDeployConfig)) *approveHarness {
	t.Helper()
	dir := t.TempDir()
	h := &approveHarness{t: t, zone: &wafZone{}, store: &hookedStore{memEnforcementStore: newMemEnforcementStore()}, now: time.Date(2026, 4, 20, 16, 0, 0, 0, time.UTC)}
	srv := httptest.NewServer(h.zone)
	t.Cleanup(srv.Close)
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
	gate, err := cloudflare.NewWAFApprovalGate(cloudflare.WAFApprovalConfig{
		Enabled: true, ZoneID: "zone-test", WAFTokenVaultRef: "cf_waf_token", AllowedApprovers: []string{"operator"},
		DefaultTTL: time.Hour, BaseURL: srv.URL, HTTPClient: srv.Client(),
	}, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	cfg := HotDeployConfig{
		Mode: ModeApproveOnly, AllowWAFModify: true, CloudflareGate: gate, WAFGuard: BuildWAFGuardFromPolicy(DefaultPolicy(), nil, nil),
		Store: h.store, Ledger: ledger, Clock: func() time.Time { return h.now }, WAFApprovers: []string{"operator"},
		RecheckWAF: func(_ context.Context, _ core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (cloudflare.WAFRuleSpec, error) {
			return spec, nil
		},
	}
	if edit != nil {
		edit(&cfg)
	}
	if h.ctrl, err = NewHotDeployController(cfg); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *approveHarness) queue(edit func(*cloudflare.WAFRuleSpec)) string {
	h.t.Helper()
	spec := cloudflare.WAFRuleSpec{
		Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionBlock, TTL: 2 * time.Hour,
		Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"198.51.100.77"}},
	}
	if edit != nil {
		edit(&spec)
	}
	res, err := h.ctrl.DeployWAFRule(context.Background(), WAFRuleDeployRequest{Spec: spec})
	if err != nil || res.Status != "queued_approval" {
		h.t.Fatalf("queue: %+v %v", res, err)
	}
	return res.ActionID
}

func (h *approveHarness) status(id string) core.EnforcementStatus {
	h.t.Helper()
	rec, err := h.store.GetEnforcementRecord(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	return rec.Status
}

func TestApproveWAFRuleRemovesARuleItCannotRecord(t *testing.T) {
	h := newApproveHarness(t, nil)
	id := h.queue(nil)
	h.store.onSwap = func(rec core.EnforcementRecord) error {
		if rec.Status == core.EnforcementActive {
			return errors.New("disk full")
		}
		return nil
	}
	_, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli")
	if err == nil || !strings.Contains(err.Error(), "the rule was removed") {
		t.Fatalf("approve: %v", err)
	}
	if n := len(h.zone.live()); n != 0 || h.status(id) != core.EnforcementFailed {
		t.Fatalf("%d live rules, record %s", n, h.status(id))
	}
}

// With the record store and the delete call both failing, the action stays in applying and the sweep closes the gap.
func TestApproveWAFRuleKeepsAnUnremovableRuleOnRecord(t *testing.T) {
	h := newApproveHarness(t, nil)
	id := h.queue(nil)
	h.zone.denyDelete = true
	h.store.onSwap = func(rec core.EnforcementRecord) error {
		if rec.Status == core.EnforcementActive {
			return errors.New("disk full")
		}
		return nil
	}
	if _, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli"); err == nil || !strings.Contains(err.Error(), "still in place") {
		t.Fatalf("approve: %v", err)
	}
	if len(h.zone.live()) != 1 || h.status(id) != core.EnforcementApplying {
		t.Fatalf("%d live rules, record %s", len(h.zone.live()), h.status(id))
	}
	h.store.onSwap, h.zone.denyDelete = nil, false
	h.now = h.now.Add(wafSettleAfter)
	if _, err := h.ctrl.ExpireWAFRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h.status(id) != core.EnforcementActive {
		t.Fatalf("record %s", h.status(id))
	}
	if _, err := h.ctrl.RollbackAction(context.Background(), id, "cli:operator", ""); err != nil {
		t.Fatal(err)
	}
	if len(h.zone.live()) != 0 || h.status(id) != core.EnforcementRolledBack {
		t.Fatalf("%d live rules, record %s", len(h.zone.live()), h.status(id))
	}
}

// A sweep that recorded the rule first must not lead to its removal.
func TestApproveWAFRuleAcceptsASweepThatWasFaster(t *testing.T) {
	h := newApproveHarness(t, nil)
	id := h.queue(nil)
	h.store.onSwap = func(rec core.EnforcementRecord) error {
		if rec.Status == core.EnforcementActive {
			h.store.onSwap = nil
			return h.store.PutEnforcementRecord(context.Background(), rec)
		}
		return nil
	}
	res, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli")
	if err != nil || res.Record.Status != core.EnforcementActive || len(h.zone.live()) != 1 {
		t.Fatalf("approve: %+v %v", res.Record, err)
	}
}

// An approval that stopped before the write returns to pending and keeps its deadline.
func TestInterruptedApprovalReturnsToPending(t *testing.T) {
	h := newApproveHarness(t, nil)
	id := h.queue(nil)
	rec, _ := h.store.GetEnforcementRecord(context.Background(), id)
	deadline := *rec.ExpiresAt
	rec.Status, rec.UpdatedAt = core.EnforcementApplying, h.now
	if err := h.store.PutEnforcementRecord(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(wafSettleAfter)
	if _, err := h.ctrl.ExpireWAFRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec, _ = h.store.GetEnforcementRecord(context.Background(), id)
	if rec.Status != core.EnforcementPending || !rec.ExpiresAt.Equal(deadline) {
		t.Fatalf("unexpected record %+v", rec)
	}
	if _, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli"); err != nil {
		t.Fatal(err)
	}
}

func TestApproveWAFRuleWithoutRuleIDInTheAnswer(t *testing.T) {
	h := newApproveHarness(t, nil)
	h.zone.omitID = true
	id := h.queue(nil)
	res, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli")
	if err != nil || res.Record.Receipts["waf.rule_id"] != "rule_1" {
		t.Fatalf("approve: %+v %v", res.Record, err)
	}
	if _, err := h.ctrl.RollbackAction(context.Background(), id, "cli:operator", ""); err != nil || len(h.zone.live()) != 0 {
		t.Fatalf("rollback: %v, %d live rules", err, len(h.zone.live()))
	}
}

// The automatic mode wrote a rule and the answer was lost. The rule can still arrive, so the action stays on record
// until the rules of the zone tell what became of it.
func TestAutomaticRuleWithoutAnswerStaysOnRecord(t *testing.T) {
	for _, arrives := range []bool{true, false} {
		h := newApproveHarness(t, func(c *HotDeployConfig) { c.Mode, c.WAFApproverID = ModeAuto, "operator" })
		h.zone.lose = true
		res, err := h.ctrl.DeployWAFRule(context.Background(), WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
			Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionBlock, TTL: 2 * time.Hour,
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"198.51.100.77"}},
		}})
		if !errors.Is(err, ErrWAFRuleUnconfirmed) || res.Status != "failed" {
			t.Fatalf("deploy: %+v %v", res, err)
		}
		if got := h.status(res.ActionID); got != core.EnforcementApplying {
			t.Fatalf("the action is %s", got)
		}
		want := core.EnforcementFailed
		if arrives {
			h.zone.rules, want = append(h.zone.rules, h.zone.late), core.EnforcementActive
		}
		h.now = h.now.Add(wafSettleAfter)
		if _, err := h.ctrl.ExpireWAFRules(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := h.status(res.ActionID); got != want {
			t.Fatalf("arrives %t: the action is %s", arrives, got)
		}
		if !arrives {
			continue
		}
		if _, err := h.ctrl.RollbackAction(context.Background(), res.ActionID, "cli:operator", ""); err != nil || len(h.zone.live()) != 0 {
			t.Fatalf("rollback: %v, %d live rules", err, len(h.zone.live()))
		}
	}
}

// The same as in TestStopBetweenDecisionAndRecord, for a rule at Cloudflare.
func TestStopBetweenDecisionAndRule(t *testing.T) {
	ctx := context.Background()
	h := newApproveHarness(t, func(c *HotDeployConfig) { c.Mode, c.WAFApproverID = ModeAuto, "operator" })
	h.store.onPut = func(core.EnforcementRecord) error {
		return h.store.SetEnforcementState(ctx, EnforcementStateModeOverride, string(ModeObserve))
	}
	res, err := h.ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
		Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionBlock, TTL: 2 * time.Hour,
		Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"198.51.100.77"}},
	}})
	if !errors.Is(err, ErrEnforcementPaused) || len(h.zone.live()) != 0 || h.status(res.ActionID) != core.EnforcementFailed {
		t.Fatalf("%+v %v, %d live rules, the action is %s", res, err, len(h.zone.live()), h.status(res.ActionID))
	}
}

func TestApprovedUpdateRestoresThePreviousRule(t *testing.T) {
	const earlier = "KYUU earlier rule req=enf_0 expires=2026-12-30T14:00:00Z origin=kyuu"
	h := newApproveHarness(t, nil)
	h.zone.rules = []map[string]any{{"id": "own_rule", "action": "log", "expression": `http.host eq "www.example.test"`, "description": earlier, "enabled": true}}
	id := h.queue(func(s *cloudflare.WAFRuleSpec) { s.RuleID = "own_rule" })
	if _, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli"); err != nil {
		t.Fatal(err)
	}
	if live := h.zone.live(); len(live) != 1 || live[0]["action"] != "block" {
		t.Fatalf("unexpected rules %v", live)
	}
	if _, err := h.ctrl.RollbackAction(context.Background(), id, "cli:operator", ""); err != nil {
		t.Fatal(err)
	}
	if live := h.zone.live(); len(live) != 1 || live[0]["action"] != "log" || live[0]["description"] != earlier {
		t.Fatalf("the previous rule was not restored: %v", live)
	}

	gone := h.queue(func(s *cloudflare.WAFRuleSpec) { s.RuleID = "own_rule" })
	h.zone.rules = nil
	if _, err := h.ctrl.ApproveWAFRule(context.Background(), gone, "cli:operator", "cli"); !errors.Is(err, ErrWAFRuleRefused) {
		t.Fatalf("update of a deleted rule: %v", err)
	}
	if h.status(gone) != core.EnforcementRefused || len(h.zone.live()) != 0 {
		t.Fatalf("record %s, live %v", h.status(gone), h.zone.live())
	}
}

func TestApproveLocalWAFRule(t *testing.T) {
	dir := t.TempDir()
	h := newApproveHarness(t, func(c *HotDeployConfig) {
		local, err := cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
			Enabled: true, Engine: "nginx", SnippetDir: dir, Runner: &stubLocalWAFRunner{}, Ledger: c.Ledger.(*security.Ledger), Clock: c.Clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		c.LocalWAF, c.WAFApprovers = local, nil
	})
	id := h.queue(func(s *cloudflare.WAFRuleSpec) { s.Backend = cloudflare.WAFBackendLocalNginx })
	if _, err := h.ctrl.ApproveWAFRule(context.Background(), id, "kyuu:auto-defense", "cli"); !errors.Is(err, ErrWAFApproverNotAllowed) {
		t.Fatalf("KYUU approved its own rule: %v", err)
	}
	if _, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli"); err != nil {
		t.Fatal(err)
	}
	snippets, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
	if h.status(id) != core.EnforcementActive || len(snippets) != 1 {
		t.Fatalf("record %s, snippets %v", h.status(id), snippets)
	}
	if _, err := h.ctrl.RollbackAction(context.Background(), id, "cli:operator", ""); err != nil {
		t.Fatal(err)
	}
	snippets, _ = filepath.Glob(filepath.Join(dir, "*.conf"))
	if h.status(id) != core.EnforcementRolledBack || len(snippets) != 0 {
		t.Fatalf("record %s, snippets %v", h.status(id), snippets)
	}
}

// KYUU can die between the snippet that it writes and its own record of it. After the restart it knows the rule.
func TestAutomaticLocalRuleIsOnRecordBeforeItIsWritten(t *testing.T) {
	dir, runner := t.TempDir(), &stubLocalWAFRunner{}
	h := newApproveHarness(t, func(c *HotDeployConfig) {
		local, err := cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
			Enabled: true, Engine: "nginx", SnippetDir: dir, Runner: runner, Ledger: c.Ledger.(*security.Ledger), Clock: c.Clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		c.Mode, c.LocalWAF = ModeAuto, local
	})
	var stored []core.EnforcementRecord
	runner.during = func() { stored = openRecords(t, h.store) }
	res, err := h.ctrl.DeployWAFRule(context.Background(), WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
		Backend: cloudflare.WAFBackendLocalNginx, Action: cloudflare.WAFActionBlock, TTL: 2 * time.Hour,
		Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"198.51.100.77"}},
	}})
	if err != nil || res.Status != "applied" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(stored) != 1 || stored[0].ID != res.ActionID || stored[0].Status != core.EnforcementApplying {
		t.Fatalf("while nginx loads the rule, KYUU has on record %+v", stored)
	}

	runner.during = nil
	h.store.recs = map[string]core.EnforcementRecord{res.ActionID: stored[0]}
	h.now = h.now.Add(wafSettleAfter)
	if _, err := h.ctrl.ExpireWAFRules(context.Background()); err != nil || h.status(res.ActionID) != core.EnforcementActive {
		t.Fatalf("%v, the action is %s", err, h.status(res.ActionID))
	}
	if _, err := h.ctrl.RollbackAction(context.Background(), res.ActionID, "cli:operator", ""); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.conf")); len(left) != 0 || h.status(res.ActionID) != core.EnforcementRolledBack {
		t.Fatalf("%v, the action is %s", left, h.status(res.ActionID))
	}
}

func TestMatchWAFApprover(t *testing.T) {
	allowed := []string{"alice", "slack:U0123456789", "web:session", "kyuu:auto-defense", ""}
	for actor, want := range map[string]string{
		"cli:alice": "alice", "tui:alice": "alice", "slack:alice": "alice", "alice": "alice",
		"slack:U0123456789": "slack:U0123456789", "web:session": "web:session",
		"web:alice": "", "cli:U0123456789": "", "cli:slack:U0123456789": "", "kyuu:auto-defense": "", "KYUU:auto-defense": "",
		"cli:": "", "": "", "cli": "", "cli:Alice": "", "mcp:alice": "",
	} {
		got, ok := MatchWAFApprover(allowed, actor)
		if got != want || ok != (want != "") {
			t.Errorf("%q: got %q %v, want %q", actor, got, ok, want)
		}
	}
}
