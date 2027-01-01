package containment

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// memEnforcementStore is an in-memory EnforcementStore with the ordering of internal/store.
type memEnforcementStore struct {
	mu      sync.Mutex
	recs    map[string]core.EnforcementRecord
	order   []string
	state   map[string]string
	owners  map[string]core.Owner
	failPut bool
}

func newMemEnforcementStore() *memEnforcementStore {
	return &memEnforcementStore{recs: map[string]core.EnforcementRecord{}, state: map[string]string{}, owners: map[string]core.Owner{}}
}

func (s *memEnforcementStore) PutEnforcementRecord(_ context.Context, rec core.EnforcementRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failPut {
		return errors.New("injected enforcement store failure")
	}
	if _, ok := s.recs[rec.ID]; !ok {
		s.order = append(s.order, rec.ID)
	}
	s.recs[rec.ID] = rec
	return nil
}

func (s *memEnforcementStore) GetEnforcementRecord(_ context.Context, id string) (core.EnforcementRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.recs[id]; ok {
		return r, nil
	}
	var hits []core.EnforcementRecord
	for k, r := range s.recs {
		if len(id) >= 8 && strings.HasPrefix(k, id) {
			hits = append(hits, r)
		}
	}
	if len(hits) != 1 {
		return core.EnforcementRecord{}, fmt.Errorf("not found or ambiguous: %s", id)
	}
	return hits[0], nil
}

func (s *memEnforcementStore) ListEnforcementRecords(_ context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.EnforcementRecord
	for i := len(s.order) - 1; i >= 0; i-- {
		r := s.recs[s.order[i]]
		if f.Key != "" && r.Key != f.Key || f.ID != "" && r.ID != f.ID || f.Subject != "" && r.Subject != f.Subject || f.Kind != "" && r.Kind != f.Kind {
			continue
		}
		if len(f.Statuses) > 0 {
			match := false
			for _, st := range f.Statuses {
				match = match || r.Status == st
			}
			if !match {
				continue
			}
		}
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b core.EnforcementRecord) int { return b.CreatedAt.Compare(a.CreatedAt) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (s *memEnforcementStore) EnforcementState(_ context.Context, key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state[key], nil
}

func (s *memEnforcementStore) EnforcementStates(_ context.Context, prefix string) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := maps.Clone(s.state)
	maps.DeleteFunc(out, func(key, _ string) bool { return !strings.HasPrefix(key, prefix) })
	return out, nil
}

func (s *memEnforcementStore) SetEnforcementState(_ context.Context, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if value == "" {
		delete(s.state, key)
	} else {
		s.state[key] = value
	}
	return nil
}

func (s *memEnforcementStore) Owners(context.Context) ([]core.Owner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.SortedFunc(maps.Values(s.owners), func(a, b core.Owner) int {
		return cmp.Or(b.LastSeen.Compare(a.LastSeen), strings.Compare(a.Address, b.Address))
	}), nil
}

func (s *memEnforcementStore) SeeOwner(_ context.Context, o core.Owner) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if known, ok := s.owners[o.Address]; ok {
		visitors, still := known.How == core.SeenVisitors, o.How == core.SeenVisitors
		if visitors == still && !o.LastSeen.After(known.LastSeen) || still && !visitors {
			return nil
		}
		o.FirstSeen, o.Removed = known.FirstSeen, known.Removed && visitors == still
		if known.How == core.OwnerByHand {
			o.How = known.How
		}
	}
	s.owners[o.Address] = o
	return nil
}

func (s *memEnforcementStore) PutOwner(_ context.Context, o core.Owner) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if known, ok := s.owners[o.Address]; ok {
		o.FirstSeen = known.FirstSeen
	}
	s.owners[o.Address] = o
	return nil
}

func (s *memEnforcementStore) ForgetOwners(_ context.Context, before time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.owners, func(_ string, o core.Owner) bool {
		return o.LastSeen.Before(before) && (o.How != core.OwnerByHand || o.Removed)
	})
	return nil
}

type fakeEdge struct {
	off     bool  // no new rules
	gone    error // no access to the zone any more
	fail    bool
	applied []string
	revoked []string
}

func (e *fakeEdge) Name() string { return "fake_edge" }

func (e *fakeEdge) Enabled() bool { return !e.off }

func (e *fakeEdge) MitigateIP(_ context.Context, spec BlockIPSpec) (DriverReceipt, error) {
	if e.fail {
		return DriverReceipt{}, errors.New("edge unavailable")
	}
	if spec.TTL <= 0 || spec.CloudflareAction != "block" {
		return DriverReceipt{}, fmt.Errorf("unexpected edge spec %+v", spec)
	}
	e.applied = append(e.applied, spec.IP)
	return DriverReceipt{Driver: "fake_edge", Metadata: map[string]string{"status": "applied", "rule_id": "cf_rule_1", "ruleset_id": "rs_1"}}, nil
}

func (e *fakeEdge) RevokeIP(_ context.Context, spec BlockIPSpec, r DriverReceipt) error {
	if e.gone != nil {
		return e.gone
	}
	e.revoked = append(e.revoked, spec.IP+" "+r.Metadata["rule_id"])
	return nil
}

type fakeAIApps struct {
	calls []string
}

func (a *fakeAIApps) Name() string { return "fake_ai" }

func (a *fakeAIApps) DisableChatUIItem(_ context.Context, s ChatUIItemSpec) (DriverReceipt, error) {
	a.calls = append(a.calls, "disable "+s.App+" "+s.ItemType+":"+s.ItemID)
	return DriverReceipt{Driver: "fake_ai", Target: s.App, Metadata: map[string]string{"was_active": "true"}}, nil
}

func (a *fakeAIApps) RestoreChatUIItem(_ context.Context, s ChatUIItemSpec, r DriverReceipt) error {
	a.calls = append(a.calls, "restore "+s.App+" "+s.ItemType+":"+s.ItemID+" was_active="+r.Metadata["was_active"])
	return nil
}

func (a *fakeAIApps) BlockGatewayKey(_ context.Context, s GatewayKeySpec) (DriverReceipt, error) {
	a.calls = append(a.calls, "block "+s.App+" "+s.TokenHash)
	return DriverReceipt{Driver: "fake_ai", Target: s.App}, nil
}

func (a *fakeAIApps) UnblockGatewayKey(_ context.Context, s GatewayKeySpec, _ DriverReceipt) error {
	a.calls = append(a.calls, "unblock "+s.App+" "+s.TokenHash)
	return nil
}

type enforceHarness struct {
	*simWorld
	t       *testing.T
	e       *Enforcer
	store   *memEnforcementStore
	edge    *fakeEdge
	ai      *fakeAIApps
	ledger  *security.Ledger
	drafts  string
	ids     atomic.Int32
	notices []core.EnforcementNotice
	own     []core.Owner // the addresses of the servers
}

func newEnforceHarness(t *testing.T, mode Mode, rules core.EnforcementRules, servers ...string) *enforceHarness {
	t.Helper()
	if servers == nil {
		servers = []string{"web-1"}
	}
	h := &enforceHarness{
		simWorld: newSimWorld(time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC), servers...),
		t:        t,
		store:    newMemEnforcementStore(),
		edge:     &fakeEdge{},
		ai:       &fakeAIApps{},
		drafts:   t.TempDir(),
	}
	h.ledger, _ = openTestLedger(t)
	h.e = h.enforcer(mode, rules)
	return h
}

// enforcer builds an Enforcer over the harness store, channels and clock, e.g. to change mode or rules.
func (h *enforceHarness) enforcer(mode Mode, rules core.EnforcementRules) *Enforcer {
	h.t.Helper()
	e, err := NewEnforcer(EnforcerConfig{
		Mode:        mode,
		Classifier:  testClassifierConfig(h.t, rules),
		AllowCIDRs:  []string{"198.51.100.0/24"},
		DefaultTTL:  24 * time.Hour,
		MaxTTL:      168 * time.Hour,
		ApprovalTTL: 24 * time.Hour,
		Store:       h.store,
		Ledger:      h.ledger,
		Host:        h.simWorld,
		Sites:       h.visit,
		Servers:     func(context.Context) ([]core.Owner, error) { return h.own, nil },
		Edge:        h.edge,
		AIApps:      h.ai,
		OffTargets:  append(slices.Collect(maps.Keys(h.servers)), "lab"),
		DraftDir:    h.drafts,
		Clock:       h.clock,
		NewID:       func() string { return fmt.Sprintf("enf_%03x000000000", h.ids.Add(1)) },
		Notify:      func(_ context.Context, n core.EnforcementNotice) { h.notices = append(h.notices, n) },
	})
	if err != nil {
		h.t.Fatalf("NewEnforcer: %v", err)
	}
	e.pause = 0
	return e
}

func (h *enforceHarness) process(cands ...Candidate) EnforcementReport {
	h.t.Helper()
	rep, err := h.e.Process(context.Background(), cands)
	if err != nil {
		h.t.Fatalf("Process: %v", err)
	}
	return rep
}

func (h *enforceHarness) get(id string) core.EnforcementRecord {
	h.t.Helper()
	r, err := h.store.GetEnforcementRecord(context.Background(), id)
	if err != nil {
		h.t.Fatalf("get %s: %v", id, err)
	}
	return r
}

func (h *enforceHarness) ledgerActions() []string {
	h.t.Helper()
	entries, err := h.ledger.List()
	if err != nil {
		h.t.Fatalf("ledger: %v", err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Action)
	}
	return out
}

func outcomeEvents(rep EnforcementReport) map[string]string {
	out := make(map[string]string)
	for _, o := range rep.Outcomes {
		out[o.Record.Key] = o.Event
	}
	return out
}

func TestEnforcerAutoModeExecutesQueuesRefusesAndDrafts(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{Deny: []string{"block_oob_egress(webhook.site)"}})
	rep := h.process(
		portCand("web-1", "ollama", 11434, core.RiskHigh, true),
		portCand("web-1", "open-webui", 3000, core.RiskCritical, false),
		portCand("web-1", "ollama", 2222, core.RiskCritical, true),
		oobCand("web-1", "webhook.site", []string{"webhook.site"}, nil, core.RiskHigh, false),
		portCand("lab", "ollama", 11434, core.RiskHigh, true),
		blockCand("web-1", "203.0.113.7", true, true),
	)
	if len(rep.Errors) != 0 {
		t.Fatalf("errors: %v", rep.Errors)
	}
	want := map[string]string{
		"restrict_service_port|web-1|11434":   EventExecuted,
		"restrict_service_port|web-1|3000":    EventQueued,
		"restrict_service_port|web-1|2222":    EventRefused,
		"block_oob_egress|web-1|webhook.site": EventRefused,
		"restrict_service_port|lab|11434":     EventDrafted,
		"block_source|web-1|203.0.113.7":      EventExecuted,
	}
	got := outcomeEvents(rep)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: event %q, want %q", k, got[k], v)
		}
	}

	var ollama, webui, lab, block core.EnforcementRecord
	for _, o := range rep.Outcomes {
		switch o.Record.Key {
		case "restrict_service_port|web-1|11434":
			ollama = o.Record
		case "restrict_service_port|web-1|3000":
			webui = o.Record
		case "restrict_service_port|lab|11434":
			lab = o.Record
		case "block_source|web-1|203.0.113.7":
			block = o.Record
		}
	}
	if ollama.Status != core.EnforcementActive || ollama.ExpiresAt == nil || !ollama.ExpiresAt.Equal(h.now.Add(24*time.Hour)) ||
		ollama.Receipts["host.rules"] == "" || ollama.Receipts["host.channel"] != "simulated" || ollama.Reason != "no_auth" {
		t.Fatalf("ollama record: %+v", ollama)
	}
	if req := h.servers["web-1"].last[EnforceApply]; req.Kind != ActionBlockSource && req.Kind != ActionRestrictServicePort {
		t.Fatalf("unexpected last apply %+v", req)
	}
	if webui.Status != core.EnforcementPending || !webui.ExpiresAt.Equal(h.now.Add(24*time.Hour)) || webui.DraftDir == "" {
		t.Fatalf("pending record: %+v", webui)
	}
	if lab.Status != core.EnforcementDrafted || lab.Error != "no execution channel" || lab.DraftDir == "" {
		t.Fatalf("drafted record: %+v", lab)
	}
	contain, err := os.ReadFile(filepath.Join(lab.DraftDir, "contain.sh"))
	if err != nil || !strings.Contains(string(contain), "--dport 11434") || !strings.Contains(string(contain), "kyuu-"+lab.ID) {
		t.Fatalf("contain.sh: %v\n%s", err, contain)
	}
	if fi, err := os.Stat(filepath.Join(lab.DraftDir, "rollback.sh")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("rollback.sh: %v %v", err, fi)
	}
	if block.Status != core.EnforcementActive || block.Receipts["edge.rule_id"] != "cf_rule_1" || len(block.Channels) != 2 ||
		len(h.edge.applied) != 1 || h.edge.applied[0] != "203.0.113.7" {
		t.Fatalf("block_source must use host and edge: %+v edge=%+v", block, h.edge)
	}
	for _, r := range h.reqs {
		if strings.Contains(r, "lab ") {
			t.Fatalf("target without the write channel was contacted: %v", h.reqs)
		}
	}

	var events []string
	for _, n := range h.notices {
		events = append(events, n.Event+" "+n.Subject)
	}
	sort.Strings(events)
	wantEvents := []string{"executed 203.0.113.7", "executed ollama:11434", "pending open-webui:3000"}
	if strings.Join(events, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("notices %v, want %v", events, wantEvents)
	}

	actions := strings.Join(h.ledgerActions(), ",")
	for _, a := range []string{LedgerEnforcementDispatched, LedgerEnforcementExecuted, LedgerEnforcementQueued, LedgerEnforcementRefused, LedgerEnforcementDrafted} {
		if !strings.Contains(actions, a) {
			t.Errorf("ledger misses %s: %s", a, actions)
		}
	}
	if strings.Index(actions, LedgerEnforcementDispatched) > strings.Index(actions, LedgerEnforcementExecuted) {
		t.Errorf("dispatch must be recorded before execution: %s", actions)
	}

	// Same findings again: nothing new happens.
	before := len(h.reqs)
	if rep := h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true), portCand("web-1", "open-webui", 3000, core.RiskCritical, false),
		portCand("web-1", "ollama", 2222, core.RiskCritical, true), portCand("lab", "ollama", 11434, core.RiskHigh, true)); len(rep.Outcomes) != 0 {
		t.Fatalf("repeat produced outcomes: %+v", rep.Outcomes)
	}
	if len(h.reqs) != before {
		t.Fatal("repeat contacted the host")
	}
}

func TestEnforcerApproveRejectAndRollback(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rep := h.process(
		portCand("web-1", "open-webui", 3000, core.RiskCritical, false),
		portCand("web-1", "litellm", 4000, core.RiskCritical, false),
		blockCand("web-1", "203.0.113.0/26", true, false),
	)
	var webui, litellm, network string
	for _, o := range rep.Outcomes {
		switch o.Record.Subject {
		case "open-webui:3000":
			webui = o.Record.ID
		case "litellm:4000":
			litellm = o.Record.ID
		case "203.0.113.0/26":
			network = o.Record.ID
		}
		if o.Event != EventQueued {
			t.Fatalf("%s: %s", o.Record.Key, o.Event)
		}
	}

	rec, err := h.e.Approve(ctx, webui[:10], "cli:alice", "cli")
	if err != nil || rec.Status != core.EnforcementActive || rec.Actor != "cli:alice" {
		t.Fatalf("approve: %+v %v", rec, err)
	}
	if _, err := h.e.Approve(ctx, webui, "cli:alice", "cli"); !errors.Is(err, ErrEnforcementNotPending) {
		t.Fatalf("second approve: %v", err)
	}

	// A deny rule added after queueing wins at approval time.
	h.e = h.enforcer(ModeAuto, core.EnforcementRules{Deny: []string{"block_source(203.0.113.0/24)"}})
	if rec, err := h.e.Approve(ctx, network, "cli:alice", "cli"); !errors.Is(err, ErrEnforcementRefused) || rec.Status != core.EnforcementRefused {
		t.Fatalf("approve against a deny rule: %+v %v", rec, err)
	}

	rec, err = h.e.Reject(ctx, litellm, "slack:U1", "slack")
	if err != nil || rec.Status != core.EnforcementRejected || !rec.ExpiresAt.Equal(h.now.Add(168*time.Hour)) {
		t.Fatalf("reject: %+v %v", rec, err)
	}
	h.now = h.now.Add(48 * time.Hour)
	if rep := h.process(portCand("web-1", "litellm", 4000, core.RiskCritical, false)); len(rep.Outcomes) != 0 {
		t.Fatalf("rejected action proposed again before max_ttl: %+v", rep.Outcomes)
	}

	rec, err = h.e.Rollback(ctx, webui, "cli:alice", "")
	if err != nil || rec.Status != core.EnforcementRolledBack {
		t.Fatalf("rollback: %+v %v", rec, err)
	}
	if last := h.reqs[len(h.reqs)-1]; last != "web-1 rollback "+webui {
		t.Fatalf("rollback request: %v", h.reqs)
	}
	if _, err := h.e.Rollback(ctx, webui, "cli:alice", ""); !errors.Is(err, ErrEnforcementNotActive) {
		t.Fatalf("second rollback: %v", err)
	}
	if rep := h.process(portCand("web-1", "open-webui", 3000, core.RiskCritical, false)); len(rep.Outcomes) != 0 {
		t.Fatalf("rolled back action re-proposed during its quiet period: %+v", rep.Outcomes)
	}

	actions := strings.Join(h.ledgerActions(), ",")
	for _, a := range []string{LedgerEnforcementApproved, LedgerEnforcementRejected, LedgerEnforcementRolledBack} {
		if !strings.Contains(actions, a) {
			t.Errorf("ledger misses %s", a)
		}
	}
}

func TestEnforcerApprovalWindowAndMode(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rep := h.process(portCand("web-1", "open-webui", 3000, core.RiskCritical, false))
	id := rep.Outcomes[0].Record.ID

	h.e = h.enforcer(ModeDryRun, core.EnforcementRules{})
	if _, err := h.e.Approve(ctx, id, "cli:alice", "cli"); !errors.Is(err, ErrEnforcementPaused) {
		t.Fatalf("approve outside auto mode: %v", err)
	}
	h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
	h.now = h.now.Add(25 * time.Hour)
	if rec, err := h.e.Approve(ctx, id, "cli:alice", "cli"); !errors.Is(err, ErrEnforcementApprovalExpired) || rec.Status != core.EnforcementApprovalExpired {
		t.Fatalf("late approval: %+v %v", rec, err)
	}
	// The finding is still there: a new approval request is queued.
	if rep := h.process(portCand("web-1", "open-webui", 3000, core.RiskCritical, false)); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued {
		t.Fatalf("re-queue: %+v", rep.Outcomes)
	}
}

func TestEnforcerRenewsWhileFindingPersistsAndExpiresAfter(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	port := portCand("web-1", "ollama", 11434, core.RiskHigh, true)
	block := blockCand("web-1", "203.0.113.7", true, false)
	rep := h.process(port, block)
	portID, blockID := rep.Outcomes[0].Record.ID, rep.Outcomes[1].Record.ID

	h.now = h.now.Add(6 * time.Hour)
	if rep := h.process(port); len(rep.Outcomes) != 0 {
		t.Fatalf("renewed too early: %+v", rep.Outcomes)
	}
	h.now = h.now.Add(7 * time.Hour)
	rep = h.process(port, block)
	if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventRenewed || rep.Outcomes[0].Record.ID != portID {
		t.Fatalf("renew: %+v", rep.Outcomes)
	}
	if got := h.servers["web-1"].last[EnforceRenew]; got.ID != portID || !got.Expires.Equal(h.now.Add(24*time.Hour)) {
		t.Fatalf("renew request: %+v", got)
	}
	if rec := h.get(portID); !rec.ExpiresAt.Equal(h.now.Add(24*time.Hour)) || rec.RenewedAt == nil {
		t.Fatalf("renewed record: %+v", rec)
	}

	// The finding disappears: no renewal; block_source is never renewed. Both expire and are removed.
	h.now = h.now.Add(25 * time.Hour)
	exp, err := h.e.ExpireDue(ctx)
	if err != nil || len(exp.Outcomes) != 2 {
		t.Fatalf("ExpireDue: %+v %v", exp, err)
	}
	for _, id := range []string{portID, blockID} {
		if rec := h.get(id); rec.Status != core.EnforcementExpired {
			t.Fatalf("%s: %+v", id, rec)
		}
	}
	var rollbacks int
	for _, r := range h.reqs {
		if strings.Contains(r, " rollback ") {
			rollbacks++
		}
	}
	if rollbacks != 2 {
		t.Fatalf("expiry must remove the rules: %v", h.reqs)
	}
	if !strings.Contains(strings.Join(h.ledgerActions(), ","), LedgerEnforcementExpired) || !strings.Contains(strings.Join(h.ledgerActions(), ","), LedgerEnforcementRenewed) {
		t.Fatal("ledger misses renewed or expired")
	}
	// A new detection after expiry starts a new action.
	if rep := h.process(port); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventExecuted || rep.Outcomes[0].Record.ID == portID {
		t.Fatalf("new action after expiry: %+v", rep.Outcomes)
	}
}

func TestEnforcerExpiryPersistenceFailureIsNotReportedAsExpired(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rep := h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true))
	id := rep.Outcomes[0].Record.ID

	h.now = h.now.Add(25 * time.Hour)
	h.store.failPut = true
	exp, err := h.e.ExpireDue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(exp.Errors) == 0 {
		t.Fatal("expiry persistence failure must be reported")
	}
	if len(exp.Outcomes) != 0 {
		t.Fatalf("a record whose expired state was not persisted must not be reported as expired: %+v", exp.Outcomes)
	}
	if rec := h.get(id); rec.Status != core.EnforcementActive {
		t.Fatalf("store must keep the pre-expiry state when persistence fails: %+v", rec)
	}
}

func TestEnforcerFailedLegUndoesCompletedLegs(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.edge.fail = true
	rep, err := h.e.Process(context.Background(), []Candidate{blockCand("web-1", "203.0.113.7", true, true)})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventFailed || len(rep.Errors) != 1 {
		t.Fatalf("outcome: %+v", rep)
	}
	rec := rep.Outcomes[0].Record
	if rec.Status != core.EnforcementFailed || !strings.Contains(rec.Error, "edge") || !rec.ExpiresAt.Equal(h.now.Add(time.Hour)) {
		t.Fatalf("failed record: %+v", rec)
	}
	if strings.Join(h.reqs, ",") != "web-1 logins,web-1 apply "+rec.ID+",web-1 rollback "+rec.ID {
		t.Fatalf("host leg must be undone: %v", h.reqs)
	}
	if !strings.Contains(strings.Join(h.ledgerActions(), ","), LedgerEnforcementFailed) {
		t.Fatal("ledger misses failed")
	}
	// Retried after the back-off.
	h.edge.fail = false
	if rep := h.process(blockCand("web-1", "203.0.113.7", true, true)); len(rep.Outcomes) != 0 {
		t.Fatal("retried during back-off")
	}
	h.now = h.now.Add(2 * time.Hour)
	if rep := h.process(blockCand("web-1", "203.0.113.7", true, true)); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventExecuted {
		t.Fatalf("retry: %+v", rep.Outcomes)
	}

	// A refusal from kyuu-enforce fails the action without touching the edge.
	web := h.servers["web-1"]
	web.during = map[EnforceOp]func(){EnforceLogins: func() { web.refuse = 1 }}
	rep = h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true))
	if rep.Outcomes[0].Event != EventFailed || !strings.Contains(rep.Outcomes[0].Record.Error, "host") {
		t.Fatalf("host refusal: %+v", rep.Outcomes)
	}
}

func TestEnforcerEmergencyStopAndModes(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rep := h.process(
		portCand("web-1", "ollama", 11434, core.RiskHigh, true),
		blockCand("web-1", "203.0.113.7", true, true),
		portCand("web-1", "open-webui", 3000, core.RiskCritical, false),
	)
	if rep.Count(EventExecuted) != 2 || rep.Count(EventQueued) != 1 {
		t.Fatalf("setup: %+v", rep.Outcomes)
	}

	off, err := h.e.Off(ctx, "cli:alice")
	if err != nil || len(off.RolledBack) != 2 || len(off.Cancelled) != 1 || strings.Join(off.Cleared, ",") != "web-1" || len(off.Errors) != 0 {
		t.Fatalf("off: %+v %v", off, err)
	}
	if mode, _ := h.e.EffectiveMode(ctx); mode != ModeObserve {
		t.Fatalf("mode after off: %s", mode)
	}
	if len(h.edge.revoked) != 1 {
		t.Fatalf("edge rule not revoked: %+v", h.edge)
	}
	if last := h.reqs[len(h.reqs)-2:]; last[0] != "web-1 off" || last[1] != "web-1 list" {
		t.Fatalf("off must clear the server and read it again: %v", h.reqs)
	}
	st, err := h.e.Status(ctx)
	if err != nil || !st.Stopped || st.Active != 0 || st.Pending != 0 || st.EffectiveMode != ModeObserve || st.ConfiguredMode != ModeAuto {
		t.Fatalf("status after off: %+v %v", st, err)
	}

	// While stopped, everything is drafted and nothing reaches a channel.
	calls := len(h.reqs)
	rep = h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true), blockCand("web-1", "203.0.113.9", true, true))
	if rep.Count(EventDrafted) != 2 || len(h.reqs) != calls || len(h.edge.applied) != 1 {
		t.Fatalf("observe after off: %+v host=%v", rep.Outcomes, h.reqs)
	}
	if _, err := h.e.Approve(ctx, rep.Outcomes[0].Record.ID, "cli:alice", "cli"); !errors.Is(err, ErrEnforcementNotPending) {
		t.Fatalf("drafts cannot be approved: %v", err)
	}

	if err := h.e.On(ctx, "cli:alice"); err != nil {
		t.Fatal(err)
	}
	if mode, _ := h.e.EffectiveMode(ctx); mode != ModeAuto {
		t.Fatalf("mode after on: %s", mode)
	}
	rep = h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true))
	if rep.Count(EventExecuted) != 1 {
		t.Fatalf("auto after on: %+v", rep.Outcomes)
	}
	if !strings.Contains(strings.Join(h.ledgerActions(), ","), LedgerEnforcementModeChanged) {
		t.Fatal("ledger misses mode_changed")
	}

	// Configured observe and dry_run never execute.
	for _, m := range []Mode{ModeObserve, ModeDryRun} {
		hm := newEnforceHarness(t, m, core.EnforcementRules{})
		rep := hm.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true), portCand("web-1", "ollama", 22, core.RiskHigh, true))
		want := EventDrafted
		if m == ModeDryRun {
			want = EventSimulated
		}
		if rep.Count(want) != 1 || rep.Count(EventRefused) != 1 || len(hm.reqs) != 0 || len(hm.notices) != 0 {
			t.Fatalf("%s: %+v host=%v", m, rep.Outcomes, hm.reqs)
		}
	}
}

func TestEnforcerAIApplicationActions(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rep := h.process(
		chatCand("web-1", "webui", "tool", "harvest_env", core.RiskCritical),
		keyCand("web-1", "litellm", "0123456789abcdef", core.RiskHigh),
		chatCand("web-2", "", "function", "pipe_exec", core.RiskCritical),
	)
	ev := outcomeEvents(rep)
	if ev["disable_chat_ui_item|web-1|tool:harvest_env"] != EventExecuted || ev["block_gateway_key|web-1|0123456789abcdef"] != EventQueued ||
		ev["disable_chat_ui_item|web-2|function:pipe_exec"] != EventDrafted {
		t.Fatalf("events: %v", ev)
	}
	var chatID, keyID string
	for _, o := range rep.Outcomes {
		switch o.Record.Kind {
		case string(ActionDisableChatUIItem):
			if o.Record.TargetID == "web-1" {
				chatID = o.Record.ID
				if o.Record.ExpiresAt != nil || o.Record.Receipts["ai_app.was_active"] != "true" {
					t.Fatalf("AI app actions are held until rollback: %+v", o.Record)
				}
			}
		case string(ActionBlockGatewayKey):
			keyID = o.Record.ID
		}
	}
	if _, err := h.e.Approve(ctx, keyID, "cli:alice", "cli"); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(30 * 24 * time.Hour)
	if exp, _ := h.e.ExpireDue(ctx); len(exp.Outcomes) != 0 {
		t.Fatalf("AI app actions must not expire on a timer: %+v", exp.Outcomes)
	}
	if _, err := h.e.Rollback(ctx, chatID, "cli:alice", ""); err != nil {
		t.Fatal(err)
	}
	want := "disable webui tool:harvest_env,block litellm 0123456789abcdef,restore webui tool:harvest_env was_active=true"
	if got := strings.Join(h.ai.calls, ","); got != want {
		t.Fatalf("AI driver calls\n got %s\nwant %s", got, want)
	}
	if slices.ContainsFunc(h.reqs, func(r string) bool { return r != "web-1 logins" }) {
		t.Fatalf("AI app actions must not touch the host firewall: %v", h.reqs)
	}
}

func TestEnforcerApproveOnlyAndSetMode(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	if err := h.e.SetMode(ctx, ModeApproveOnly, "dashboard"); err != nil {
		t.Fatal(err)
	}
	rep := h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true))
	if rep.Count(EventQueued) != 1 || len(h.reqs) != 0 {
		t.Fatalf("approve_only must queue: %+v host=%v", rep.Outcomes, h.reqs)
	}
	if _, err := h.e.Approve(ctx, rep.Outcomes[0].Record.ID, "dashboard", "dashboard"); err != nil || len(h.reqs) == 0 {
		t.Fatalf("approve: %v host=%v", err, h.reqs)
	}
	calls := len(h.reqs)
	if err := h.e.SetMode(ctx, ModeObserve, "dashboard"); err != nil {
		t.Fatal(err)
	}
	if st, err := h.e.Status(ctx); err != nil || st.Active != 1 || len(h.reqs) != calls {
		t.Fatalf("a mode change must keep active blocks: %+v %v", st, err)
	}
	if err := h.e.SetMode(ctx, ModeAuto, "dashboard"); err != nil {
		t.Fatal(err)
	}
	if mode, _ := h.e.EffectiveMode(ctx); mode != ModeAuto {
		t.Fatalf("mode: %s", mode)
	}

	// kyuu.yaml sets the loosest mode allowed, including for an override stored earlier.
	strict := h.enforcer(ModeApproveOnly, core.EnforcementRules{})
	for _, m := range []Mode{ModeAuto, "nonsense"} {
		if err := strict.SetMode(ctx, m, "dashboard"); !errors.Is(err, ErrEnforcementInvalid) {
			t.Fatalf("%s must be refused: %v", m, err)
		}
	}
	if err := h.store.SetEnforcementState(ctx, EnforcementStateModeOverride, string(ModeAuto)); err != nil {
		t.Fatal(err)
	}
	if mode, _ := strict.EffectiveMode(ctx); mode != ModeApproveOnly {
		t.Fatalf("stored override loosened the mode: %s", mode)
	}
	// Where kyuu.yaml names no mode, a person chooses any of them. Until then KYUU asks.
	strict.cfg.Limit = ModeAuto
	if err := strict.On(ctx, "dashboard"); err != nil {
		t.Fatal(err)
	}
	if mode, _ := strict.EffectiveMode(ctx); mode != ModeApproveOnly {
		t.Fatalf("mode before a choice: %s", mode)
	}
	if err := strict.SetMode(ctx, ModeAuto, "dashboard"); err != nil {
		t.Fatal(err)
	}
	if mode, _ := strict.EffectiveMode(ctx); mode != ModeAuto {
		t.Fatalf("mode after the choice: %s", mode)
	}
}

func TestApprovalKeepsTheRequestedLifetime(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	for _, tc := range []struct{ ttl, want time.Duration }{{20 * time.Minute, 20 * time.Minute}, {0, 24 * time.Hour}} {
		cand := blockCand("web-1", "203.0.113.7", false, false)
		out, err := h.e.ProcessDirect(context.Background(), cand, tc.ttl, "tester", "", false)
		if err != nil || out.Event != EventQueued {
			t.Fatalf("ProcessDirect = %s, %v", out.Event, err)
		}
		h.now = h.now.Add(time.Hour)
		rec, err := h.e.Approve(context.Background(), out.Record.ID, "tester", "cli")
		if err != nil {
			t.Fatal(err)
		}
		if got := rec.ExpiresAt.Sub(h.now); got != tc.want {
			t.Errorf("asked for %s: lifetime after approval = %s, want %s", tc.ttl, got, tc.want)
		}
	}
}
