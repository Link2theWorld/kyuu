package anomaly

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func TestWakeControllerDisabledAllowlistAndThresholds(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	// 1. Disabled by default suppresses everything.
	disabledCtrl, err := NewWakeController(WakeControllerConfig{
		Policy: DefaultWakePolicy(),
		Ledger: ledger,
	})
	if err != nil {
		t.Fatalf("NewWakeController: %v", err)
	}
	dec := disabledCtrl.Submit(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskCritical,
		Confidence: 95,
		SourceIP:   "203.0.113.10",
	})
	if dec.Status != DecisionSuppressedDisabled || dec.WakeScheduled {
		t.Fatalf("expected suppressed_disabled, got %+v", dec)
	}

	// 2. Enabled with IgnoreCIDRs and severity/confidence gates.
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeDryRun
	policy.MinSeverity = core.RiskHigh
	policy.MinConfidence = 75
	policy.CoalesceWindow = 0
	policy.IgnoreCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}

	var called atomic.Int32
	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Ledger: ledger,
		Handler: func(ctx context.Context, bundle AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			called.Add(1)
			return WakeExecutionResult{MissionID: "m-1", FinalMode: "intrusion_hunt"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWakeController: %v", err)
	}
	defer func() { _ = ctrl.Stop(context.Background()) }()

	// Allowlisted IP suppressed.
	rec, err := ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskCritical,
		Confidence: 99,
		SourceIP:   "198.51.100.5",
	})
	if err != nil || rec.Status != DecisionSuppressedAllowlist {
		t.Fatalf("expected suppressed_allowlist, got status=%s err=%v", rec.Status, err)
	}

	// Allowlisted CIDR suppressed (both narrower anomaly inside IgnoreCIDRs AND wider anomaly overlapping narrow IgnoreCIDRs).
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskCritical,
		Confidence: 99,
		SourceCIDR: "198.51.100.128/25",
	})
	if err != nil || rec.Status != DecisionSuppressedAllowlist {
		t.Fatalf("expected CIDR suppressed_allowlist, got status=%s err=%v", rec.Status, err)
	}

	// Wider anomaly CIDR (198.51.0.0/16) overlapping narrow IgnoreCIDRs (198.51.100.0/24) must also be suppressed.
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryDistributedReplay,
		Severity:   core.RiskCritical,
		Confidence: 99,
		SourceCIDR: "198.51.0.0/16",
	})
	if err != nil || rec.Status != DecisionSuppressedAllowlist {
		t.Fatalf("expected wider overlapping CIDR suppressed_allowlist, got status=%s err=%v", rec.Status, err)
	}

	// Below severity suppressed.
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryAutomatedScanner,
		Severity:   core.RiskMedium,
		Confidence: 90,
		SourceIP:   "203.0.113.11",
	})
	if err != nil || rec.Status != DecisionSuppressedThreshold {
		t.Fatalf("expected suppressed_threshold for MEDIUM, got status=%s err=%v", rec.Status, err)
	}

	// Below confidence suppressed.
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskHigh,
		Confidence: 60,
		SourceIP:   "203.0.113.12",
	})
	if err != nil || rec.Status != DecisionSuppressedThreshold {
		t.Fatalf("expected suppressed_threshold for confidence=60, got status=%s err=%v", rec.Status, err)
	}

	if called.Load() != 0 {
		t.Fatalf("expected handler not called for suppressed events, got %d", called.Load())
	}

	// Verify ledger integrity.
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger Verify failed: %v", err)
	}
}

func TestWakeControllerCoalescingAndImmediateIntrusionBypass(t *testing.T) {
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeAuto
	policy.CoalesceWindow = 60 * time.Millisecond
	policy.Cooldown = 10 * time.Minute
	policy.MaxWakesPerHour = 10

	var (
		mu      sync.Mutex
		bundles []AnomalyEvidenceBundle
		wg      sync.WaitGroup
	)
	wg.Add(2) // 1 coalesced ARTEX bundle + 1 immediate INTRUSION bundle

	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Handler: func(ctx context.Context, bundle AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			mu.Lock()
			bundles = append(bundles, bundle)
			mu.Unlock()
			wg.Done()
			return WakeExecutionResult{MissionID: "m-" + bundle.BundleID, WAFActionsCount: 1}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWakeController: %v", err)
	}
	defer func() { _ = ctrl.Stop(context.Background()) }()

	// Submit 3 burst ARTEX events from the same source IP -> should coalesce into 1 wake.
	for i := 0; i < 3; i++ {
		dec := ctrl.Submit(context.Background(), AnomalyEvent{
			Category:   CategoryArtexAgent,
			Severity:   core.RiskHigh,
			Confidence: 85,
			SourceIP:   "203.0.113.50",
			TargetID:   "web-01",
			Path:       "/graphql",
		})
		if i == 0 && dec.Status != DecisionScheduled {
			t.Fatalf("expected first event DecisionScheduled, got %+v", dec)
		}
		if i > 0 && dec.Status != DecisionCoalesced {
			t.Fatalf("expected burst event %d DecisionCoalesced, got %+v", i, dec)
		}
	}

	// Submit an INTRUSION event from another IP -> should bypass coalesce window immediately.
	intrusionDec := ctrl.Submit(context.Background(), AnomalyEvent{
		Category:   CategoryCanaryIntrusion,
		Severity:   core.RiskIntrusion,
		Confidence: 98,
		SourceIP:   "203.0.113.99",
		TargetID:   "api-01",
		Path:       "/internal/canary",
	})
	if intrusionDec.Status != DecisionScheduled || !intrusionDec.WakeScheduled {
		t.Fatalf("expected INTRUSION immediate DecisionScheduled, got %+v", intrusionDec)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for coalesced + intrusion wakes")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bundles) != 2 {
		t.Fatalf("expected 2 wake bundles, got %d", len(bundles))
	}
	var sawCoalesced, sawIntrusion bool
	for _, b := range bundles {
		if b.Category == CategoryArtexAgent && b.SampleCount == 3 {
			sawCoalesced = true
		}
		if b.Category == CategoryCanaryIntrusion && b.Severity == core.RiskIntrusion {
			sawIntrusion = true
		}
	}
	if !sawCoalesced || !sawIntrusion {
		t.Fatalf("missing expected bundles: coalesced=%v intrusion=%v bundles=%+v", sawCoalesced, sawIntrusion, bundles)
	}
}

func TestWakeControllerCooldownRateLimitAndQueueFull(t *testing.T) {
	now := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeAuto
	policy.Cooldown = 10 * time.Minute
	policy.CoalesceWindow = 0
	policy.MaxWakesPerHour = 2

	var runs atomic.Int32
	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Ledger: ledger,
		Clock:  clock,
		Handler: func(ctx context.Context, bundle AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			runs.Add(1)
			return WakeExecutionResult{MissionID: "m-ok", WAFActionsCount: 1, FWActionsCount: 1}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWakeController: %v", err)
	}
	defer func() { _ = ctrl.Stop(context.Background()) }()

	// First wake for IP A succeeds.
	rec, err := ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskHigh,
		Confidence: 90,
		SourceIP:   "203.0.113.1",
	})
	if err != nil || rec.Status != DecisionExecuted {
		t.Fatalf("first wake failed: status=%s err=%v", rec.Status, err)
	}

	// Second wake for same IP A within cooldown -> suppressed_cooldown.
	advance(2 * time.Minute)
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryExploitAttempt,
		Severity:   core.RiskHigh,
		Confidence: 95,
		SourceIP:   "203.0.113.1",
	})
	if err != nil || rec.Status != DecisionSuppressedCooldown {
		t.Fatalf("expected suppressed_cooldown for same IP, got %s err=%v", rec.Status, err)
	}

	// Wake for IP B succeeds (2nd wake in the hour).
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskHigh,
		Confidence: 90,
		SourceIP:   "203.0.113.2",
	})
	if err != nil || rec.Status != DecisionExecuted {
		t.Fatalf("IP B wake failed: status=%s err=%v", rec.Status, err)
	}

	// Wake for IP C hits hourly limit (2/2) -> suppressed_rate_limit.
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskHigh,
		Confidence: 90,
		SourceIP:   "203.0.113.3",
	})
	if err != nil || rec.Status != DecisionSuppressedRateLimit {
		t.Fatalf("expected suppressed_rate_limit, got %s err=%v", rec.Status, err)
	}

	// Advance past 1 hour -> cooldown & hourly window both expire -> IP A allowed again!
	advance(61 * time.Minute)
	rec, err = ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
		Category:   CategoryArtexAgent,
		Severity:   core.RiskHigh,
		Confidence: 90,
		SourceIP:   "203.0.113.1",
	})
	if err != nil || rec.Status != DecisionExecuted {
		t.Fatalf("expected IP A allowed after 1h window expiry, got %s err=%v", rec.Status, err)
	}
	if runs.Load() != 3 {
		t.Fatalf("expected 3 total executions, got %d", runs.Load())
	}

	stats := ctrl.Stats()
	if stats.WakesCompleted != 3 || stats.SuppressedCooldown != 1 || stats.SuppressedRateLimit != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(ctrl.RecentRecords(10)) != 5 {
		t.Fatalf("expected 5 recent records, got %d", len(ctrl.RecentRecords(10)))
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger chain verification failed: %v", err)
	}
}

// The first wake for a source may only slow it down. The next one stops it, so it does not wait for the cooldown.
func TestWorseEventPassesTheCooldown(t *testing.T) {
	now := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.CoalesceWindow = 0
	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Clock:  func() time.Time { return now },
		Handler: func(context.Context, AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			return WakeExecutionResult{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Stop(context.Background()) }()
	for i, step := range []struct {
		severity core.RiskLevel
		want     WakeDecisionStatus
	}{
		{core.RiskHigh, DecisionExecuted},
		{core.RiskHigh, DecisionSuppressedCooldown},
		{core.RiskCritical, DecisionExecuted},
		{core.RiskCritical, DecisionSuppressedCooldown},
		{core.RiskHigh, DecisionSuppressedCooldown},
		{core.RiskIntrusion, DecisionExecuted},
	} {
		now = now.Add(10 * time.Second)
		rec, err := ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
			Category: CategoryAuthBruteForce, Severity: step.severity, Confidence: 90, SourceIP: "203.0.113.1",
		})
		if err != nil || rec.Status != step.want {
			t.Fatalf("step %d, %s: %s (%v), want %s", i, step.severity, rec.Status, err, step.want)
		}
	}
}

// Every address of a /64 is the same source: a client with IPv6 changes it as it likes.
func TestAddressesOfOneClient(t *testing.T) {
	now := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.CoalesceWindow = 0
	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Clock:  func() time.Time { return now },
		Handler: func(context.Context, AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			return WakeExecutionResult{FWActionsCount: 1}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Stop(context.Background()) }()
	event := func(source string, category ThreatCategory) AnomalyEvent {
		return AnomalyEvent{Category: category, Severity: core.RiskHigh, Confidence: 90, SourceIP: source}
	}
	for i, step := range []struct {
		event AnomalyEvent
		want  WakeDecisionStatus
	}{
		{event("2001:db8:1:2::1", CategoryAIPentestAgent), DecisionExecuted},
		{event("2001:db8:1:2::2", CategoryAIPentestAgent), DecisionSuppressedCooldown},
		{event("2001:db8:1:2::3", CategoryAutomatedScanner), DecisionSuppressedCooldown},
		{event("2001:db8:1:3::1", CategoryAIPentestAgent), DecisionExecuted},
		{event("203.0.113.1", CategoryAIPentestAgent), DecisionExecuted},
		{event("203.0.113.2", CategoryAIPentestAgent), DecisionExecuted},
	} {
		now = now.Add(10 * time.Second)
		rec, err := ctrl.SubmitAndWait(context.Background(), step.event)
		if err != nil || rec.Status != step.want {
			t.Errorf("step %d, %s: %s (%v), want %s", i, step.event.SourceIP, rec.Status, err, step.want)
		}
	}
	both := []AnomalyEvent{event("2001:db8:1:2::1", CategoryAIPentestAgent), event("2001:db8:1:2::2", CategoryAIPentestAgent)}
	if CoalesceKey(both[0]) != CoalesceKey(both[1]) {
		t.Errorf("two events: %q and %q", CoalesceKey(both[0]), CoalesceKey(both[1]))
	}
	if sig := BuildEvidenceBundle(both, now).Signature; sig != CoalesceKey(both[0]) {
		t.Errorf("the bundle of both: %q, want %q", sig, CoalesceKey(both[0]))
	}
}

// A wake that found nothing to do holds back more of the same, and not another kind of attack from the source.
func TestCooldownAfterNothingWasDone(t *testing.T) {
	now := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.CoalesceWindow = 0
	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Clock:  func() time.Time { return now },
		Handler: func(_ context.Context, b AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			if b.Category == CategoryAIPentestAgent {
				return WakeExecutionResult{FWActionsCount: 1}, nil
			}
			return WakeExecutionResult{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Stop(context.Background()) }()
	for i, step := range []struct {
		category ThreatCategory
		path     string
		want     WakeDecisionStatus
	}{
		{CategoryAuthBruteForce, "/a", DecisionExecuted}, // nothing was done
		{CategoryAuthBruteForce, "/b", DecisionSuppressedCooldown},
		{CategoryAIPentestAgent, "/c", DecisionExecuted}, // blocked
		{CategoryAutomatedScanner, "/d", DecisionSuppressedCooldown},
		{CategoryAuthBruteForce, "/e", DecisionSuppressedCooldown},
	} {
		now = now.Add(10 * time.Second)
		rec, err := ctrl.SubmitAndWait(context.Background(), AnomalyEvent{
			Category: step.category, Path: step.path, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.1",
		})
		if err != nil || rec.Status != step.want {
			t.Fatalf("step %d, %s: %s (%v), want %s", i, step.category, rec.Status, err, step.want)
		}
	}
}

func TestWakeControllerQueueOverflowDoesNotBurnQuota(t *testing.T) {
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeAuto
	policy.CoalesceWindow = 0
	policy.Cooldown = 0
	policy.MaxWakesPerHour = 10
	policy.MaxConcurrent = 1
	policy.QueueSize = 1

	blockCh := make(chan struct{})
	startedCh := make(chan struct{}, 1)

	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Handler: func(ctx context.Context, bundle AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			select {
			case startedCh <- struct{}{}:
			default:
			}
			<-blockCh
			return WakeExecutionResult{MissionID: "m-blocked"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWakeController: %v", err)
	}
	defer func() {
		close(blockCh)
		_ = ctrl.Stop(context.Background())
	}()

	// Event 1 picked up by the single worker and blocks on blockCh.
	dec1 := ctrl.Submit(context.Background(), AnomalyEvent{Category: CategoryArtexAgent, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.10"})
	if dec1.Status != DecisionScheduled {
		t.Fatalf("expected event 1 scheduled, got %+v", dec1)
	}
	<-startedCh

	// Event 2 fills the 1-slot buffer.
	dec2 := ctrl.Submit(context.Background(), AnomalyEvent{Category: CategoryArtexAgent, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.11"})
	if dec2.Status != DecisionScheduled {
		t.Fatalf("expected event 2 queued, got %+v", dec2)
	}

	// Event 3 overflows queue and must NOT increment WakesTriggered.
	dec3 := ctrl.Submit(context.Background(), AnomalyEvent{Category: CategoryArtexAgent, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.12"})
	if dec3.Status != DecisionSuppressedQueueFull {
		t.Fatalf("expected event 3 suppressed_queue_full, got %+v", dec3)
	}
	stats := ctrl.Stats()
	if stats.WakesTriggered != 2 || stats.SuppressedQueueFull != 1 {
		t.Fatalf("expected WakesTriggered=2 SuppressedQueueFull=1, got %+v", stats)
	}
}

func TestWakeControllerPendingCoalesceCapAndConcurrentShutdownSafety(t *testing.T) {
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeAuto
	policy.CoalesceWindow = 5 * time.Second
	policy.MaxPendingGroups = 2
	policy.MaxCooldownEntries = 2

	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy: policy,
		Handler: func(ctx context.Context, bundle AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			return WakeExecutionResult{MissionID: "m-cap"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWakeController: %v", err)
	}

	d1 := ctrl.Submit(context.Background(), AnomalyEvent{Category: CategoryArtexAgent, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.101"})
	d2 := ctrl.Submit(context.Background(), AnomalyEvent{Category: CategoryArtexAgent, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.102"})
	d3 := ctrl.Submit(context.Background(), AnomalyEvent{Category: CategoryArtexAgent, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.103"})
	if d1.Status != DecisionScheduled || d2.Status != DecisionScheduled {
		t.Fatalf("expected first 2 distinct IPs scheduled, got %s %s", d1.Status, d2.Status)
	}
	if d3.Status != DecisionSuppressedQueueFull {
		t.Fatalf("expected 3rd distinct IP suppressed by MaxPendingGroups=2, got %+v", d3)
	}

	// Concurrent Submit + Stop under -race must not panic or leave pending timers.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = ctrl.Submit(context.Background(), AnomalyEvent{
				Category:   CategoryArtexAgent,
				Severity:   core.RiskHigh,
				Confidence: 90,
				SourceIP:   "203.0.113.200",
			})
		}
	}()
	go func() {
		defer wg.Done()
		_ = ctrl.Stop(context.Background())
	}()
	wg.Wait()

	// After Stop, Submit must return suppressed_disabled and leave PendingCoalesced == 0.
	after := ctrl.Submit(context.Background(), AnomalyEvent{Category: CategoryArtexAgent, Severity: core.RiskHigh, Confidence: 90, SourceIP: "203.0.113.201"})
	if after.Status != DecisionSuppressedDisabled {
		t.Fatalf("expected suppressed_disabled after Stop, got %+v", after)
	}
	if ctrl.Stats().PendingCoalesced != 0 {
		t.Fatalf("expected 0 pending coalesce timers after Stop, got %d", ctrl.Stats().PendingCoalesced)
	}
}

// testController returns a controller whose clock the test moves, and which blocks every source that it wakes for.
func testController(t *testing.T, now *time.Time, adjust func(*WakeControllerConfig)) *WakeController {
	t.Helper()
	cfg := WakeControllerConfig{
		Policy: DefaultWakePolicy(),
		Clock:  func() time.Time { return *now },
		Handler: func(context.Context, AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			return WakeExecutionResult{FWActionsCount: 1}, nil
		},
	}
	cfg.Policy.Enabled = true
	cfg.Policy.CoalesceWindow = 0
	adjust(&cfg)
	ctrl, err := NewWakeController(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Stop(context.Background()) })
	return ctrl
}

func attackEvent(source string, category ThreatCategory, signals ...string) AnomalyEvent {
	return AnomalyEvent{Category: category, Severity: core.RiskHigh, Confidence: 90, SourceIP: source, TargetID: "web-01", Signals: signals}
}

// A flood has thousands of sources that do the same. It counts once, and the attack behind it still wakes KYUU.
func TestAttacksCountOnce(t *testing.T) {
	now := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	followUps := make(map[string]bool)
	ctrl := testController(t, &now, func(cfg *WakeControllerConfig) {
		cfg.Policy.MaxWakesPerHour = 3
		handle := cfg.Handler
		cfg.Handler = func(ctx context.Context, b AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			followUps[b.SourceIPs[0]] = b.FollowUp
			return handle(ctx, b)
		}
	})
	flood := func(i int) AnomalyEvent {
		signals := []string{"high_rate_recon_burst", "low_and_slow_enum"}
		return attackEvent(fmt.Sprintf("10.0.0.%d", i), CategoryAIPentestAgent, signals[:1+i%2]...)
	}
	type step struct {
		event AnomalyEvent
		want  WakeDecisionStatus
	}
	var steps []step
	for i := range 20 {
		steps = append(steps, step{flood(i), DecisionExecuted})
		if i >= 3 {
			steps[i].want = DecisionSuppressedRateLimit
		}
	}
	other := attackEvent("10.0.0.0", CategoryExploitAttempt, "exploit_payload_detected")
	other.Severity = core.RiskCritical
	steps = append(steps,
		step{other, DecisionExecuted}, // a source of the flood that does something else, too
		step{attackEvent("203.0.113.1", CategoryAIPentestAgent, "exploit_payload_detected", "high_rate_recon_burst"), DecisionExecuted},
		step{attackEvent("203.0.113.2", CategoryAutomatedScanner, "low_and_slow_enum"), DecisionExecuted},
		step{attackEvent("203.0.113.3", CategoryAuthBruteForce, "auth_bruteforce_burst"), DecisionSuppressedRateLimit}, // the fourth attack
		step{attackEvent("203.0.113.4", CategoryAuthBruteForce, "auth_success_after_failures"), DecisionExecuted},      // it worked
	)
	// Many sources touch a decoy: ten times as many are dealt with, and a model looks at the first ones only.
	for i := range 32 {
		st := step{attackEvent(fmt.Sprintf("10.0.1.%d", i), CategoryCanaryIntrusion, "decoy_credential_used"), DecisionExecuted}
		st.event.Severity = core.RiskIntrusion
		if i >= 30 {
			st.want = DecisionSuppressedRateLimit
		}
		steps = append(steps, st)
	}
	// A person has no limit.
	for i := range 5 {
		st := step{attackEvent(fmt.Sprintf("10.0.2.%d", i), CategoryAIPentestAgent, "operator_console_triage"), DecisionExecuted}
		st.event.Source = SourceManual
		steps = append(steps, st)
	}
	for i, st := range steps {
		now = now.Add(time.Second)
		rec, err := ctrl.SubmitAndWait(context.Background(), st.event)
		if err != nil || rec.Status != st.want {
			t.Errorf("step %d, %s from %s: %s (%v), want %s", i, st.event.Category, st.event.SourceIP, rec.Status, err, st.want)
		}
	}
	for source, want := range map[string]bool{
		"10.0.0.0": false, "10.0.0.2": true, "203.0.113.1": false, "10.0.1.2": false, "10.0.1.3": true, "10.0.2.4": false,
	} {
		if got, woke := followUps[source]; !woke || got != want {
			t.Errorf("%s: follow-up %v", source, got)
		}
	}
	now = now.Add(time.Hour)
	if rec, _ := ctrl.SubmitAndWait(context.Background(), flood(19)); rec.Status != DecisionExecuted {
		t.Errorf("an hour later: %s", rec.Status)
	}
}

// The sources of a flood do not take the places of everybody who waits to be put together with later events.
func TestAFloodLeavesRoomToWait(t *testing.T) {
	now := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	ctrl := testController(t, &now, func(cfg *WakeControllerConfig) { cfg.Policy.CoalesceWindow = time.Hour })
	for i := range 1000 {
		ctrl.Submit(context.Background(), attackEvent(fmt.Sprintf("10.0.%d.%d", i/250, i%250), CategoryAIPentestAgent, "high_rate_recon_burst"))
	}
	if d := ctrl.Submit(context.Background(), attackEvent("203.0.113.1", CategoryAIPentestAgent, "exploit_payload_detected")); d.Status != DecisionScheduled {
		t.Errorf("another attack: %+v", d)
	}
}

// Somebody who did not answer yet is not asked the same every five minutes.
func TestTheSameWaitsLongerEachTime(t *testing.T) {
	start := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	now := start
	ctrl := testController(t, &now, func(cfg *WakeControllerConfig) { cfg.Policy.Cooldown = 5 * time.Minute })
	network := AnomalyEvent{Category: CategoryDistributedReplay, Severity: core.RiskHigh, Confidence: 90, SourceCIDR: "2001:db8:40::/44", TargetID: "web-01"}
	var woke []int
	for minute := range 6 * 60 {
		now = start.Add(time.Duration(minute) * time.Minute)
		if rec, err := ctrl.SubmitAndWait(context.Background(), network); err != nil {
			t.Fatal(err)
		} else if rec.Status == DecisionExecuted {
			woke = append(woke, minute)
		}
	}
	if want := []int{0, 5, 15, 35, 75, 135, 195, 255, 315}; !slices.Equal(woke, want) {
		t.Errorf("woke in minutes %v, want %v", woke, want)
	}
	now = now.Add(3 * time.Hour)
	for _, after := range []time.Duration{0, 5 * time.Minute} { // from the start again
		now = now.Add(after)
		if rec, _ := ctrl.SubmitAndWait(context.Background(), network); rec.Status != DecisionExecuted {
			t.Errorf("%s after a break: %s", after, rec.Status)
		}
	}
	network.SourceCIDR = "2001:db8:80::/44"
	if rec, _ := ctrl.SubmitAndWait(context.Background(), network); rec.Status != DecisionExecuted {
		t.Errorf("another network: %s", rec.Status)
	}
}

// The ledger is for what KYUU did. What it left alone is summed up there.
func TestLedgerSumsUpWhatWasLeftAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := security.OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	ctrl := testController(t, &now, func(cfg *WakeControllerConfig) { cfg.Ledger = ledger })
	quiet := attackEvent("203.0.113.1", CategoryAutomatedScanner, "high_rate_recon_burst")
	quiet.Severity = core.RiskMedium
	for range 300 {
		now = now.Add(time.Second)
		ctrl.Submit(context.Background(), quiet)
	}
	now = now.Add(time.Hour)
	ctrl.Submit(context.Background(), quiet)
	if err := ctrl.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var counts []string
	for line := range strings.Lines(string(raw)) {
		var e security.LedgerEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		counts = append(counts, e.Details["status"]+" "+e.Details["count"])
	}
	if want := []string{"suppressed_threshold 1", "suppressed_threshold 300"}; !slices.Equal(counts, want) {
		t.Errorf("ledger: %q, want %q", counts, want)
	}
}
