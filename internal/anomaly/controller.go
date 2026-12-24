package anomaly

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	maxRecentWakeRecords     = 200
	defaultWakeQueueSize     = 32
	defaultMaxPendingGroups  = 128
	defaultMaxCooldownEntry  = 4096
)

// WakeHandler is invoked by WakeController when an AnomalyEvidenceBundle passes all gates
// (threshold, allowlist, coalescing, per-source/signature cooldown, and hourly rate limit).
type WakeHandler func(ctx context.Context, bundle AnomalyEvidenceBundle) (WakeExecutionResult, error)

// WakeControllerConfig configures the autonomous Kyuu wakeup gate and bounded worker pool.
type WakeControllerConfig struct {
	Policy     WakePolicy
	Handler    WakeHandler
	Correlator *MultiStageCorrelator
	Ledger     *security.Ledger
	Clock      func() time.Time
	OnComplete func(WakeRecord)
}

type pendingCoalesceGroup struct {
	key    string
	events []AnomalyEvent
	timer  *time.Timer
}

type queuedWake struct {
	wakeID string
	bundle AnomalyEvidenceBundle
	doneCh chan WakeRecord // non-nil only for synchronous SubmitAndWait
}

// WakeController gates incoming AnomalyEvents through severity/confidence thresholds,
// allowlist exclusions, burst coalescing, per-source/per-signature cooldown deduplication,
// hourly circuit-breaker rate limiting, and a bounded async worker pool.
type WakeController struct {
	cfg     WakeControllerConfig
	policy  WakePolicy
	handler WakeHandler
	ledger  *security.Ledger
	clock   func() time.Time

	mu          sync.Mutex
	started     bool
	stopped     bool
	runCtx      context.Context
	cancel      context.CancelFunc
	queue       chan queuedWake
	wg          sync.WaitGroup
	activeCount int

	pending    map[string]*pendingCoalesceGroup
	cooldowns  map[string]cooldown  // by source IP or bundle signature
	wakeTimes  []time.Time          // sliding 1-hour timestamps for global rate limiting
	recent     []WakeRecord
	stats      ControllerStats
}

// NewWakeController constructs a WakeController from cfg.
func NewWakeController(cfg WakeControllerConfig) (*WakeController, error) {
	p := cfg.Policy
	if p.Mode == "" {
		p.Mode = core.AutoDefenseModeObserve
	}
	if !p.MinSeverity.Valid() {
		p.MinSeverity = core.DefaultAutoDefenseMinSeverity
	}
	if p.MinConfidence <= 0 {
		p.MinConfidence = core.DefaultAutoDefenseMinConfidence
	}
	if p.MaxWakesPerHour <= 0 {
		p.MaxWakesPerHour = core.DefaultAutoDefenseMaxWakesPerHr
	}
	if p.MaxConcurrent <= 0 {
		p.MaxConcurrent = core.DefaultAutoDefenseMaxConcurrent
	}
	if p.QueueSize <= 0 {
		p.QueueSize = defaultWakeQueueSize
	}
	if p.MaxPendingGroups <= 0 {
		p.MaxPendingGroups = defaultMaxPendingGroups
	}
	if p.MaxCooldownEntries <= 0 {
		p.MaxCooldownEntries = defaultMaxCooldownEntry
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &WakeController{
		cfg:       cfg,
		policy:    p,
		handler:   cfg.Handler,
		ledger:    cfg.Ledger,
		clock:     clk,
		queue:     make(chan queuedWake, p.QueueSize),
		pending:   make(map[string]*pendingCoalesceGroup),
		cooldowns: make(map[string]cooldown),
		stats: ControllerStats{
			Enabled:             p.Enabled,
			Mode:                p.Mode,
			AllowWAFModify:      p.AllowWAFModify,
			AllowFirewallDeploy: p.AllowFirewallHotDeploy,
		},
	}, nil
}

// Start launches the bounded worker goroutines. Safe to call once; subsequent calls are no-ops.
func (c *WakeController) Start(ctx context.Context) {
	c.mu.Lock()
	if c.started || c.stopped {
		c.mu.Unlock()
		return
	}
	c.started = true
	c.runCtx, c.cancel = context.WithCancel(ctx)
	for i := 0; i < c.policy.MaxConcurrent; i++ {
		c.wg.Add(1)
		go c.worker(c.runCtx)
	}
	c.mu.Unlock()
}

// Stop flushes pending coalesce timers, cancels background workers, and waits up to ctx for clean shutdown.
func (c *WakeController) Stop(ctx context.Context) error {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return nil
	}
	c.stopped = true
	for k, grp := range c.pending {
		if grp.timer != nil {
			grp.timer.Stop()
		}
		delete(c.pending, k)
	}
	cancel := c.cancel
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Policy returns the active WakePolicy snapshot.
func (c *WakeController) Policy() WakePolicy {
	return c.policy
}

// Submit evaluates a single AnomalyEvent asynchronously (starting workers lazily if not started).
// High-priority INTRUSION events bypass the coalesce delay immediately; other events coalesce within
// Policy.CoalesceWindow before passing through cooldown, rate-limit, and worker dispatch.
func (c *WakeController) Submit(ctx context.Context, ev AnomalyEvent) WakeDecision {
	now := c.nowUTC()
	if ev.ObservedAt.IsZero() {
		ev.ObservedAt = now
	}
	if c.cfg.Correlator != nil {
		ev = c.cfg.Correlator.Correlate(ev)
	}
	if ev.ID == "" {
		ev.ID = "anom_" + core.ComputeFingerprint("anomaly.submit", string(ev.Category), fmt.Sprintf("%s:%s:%d", ev.SourceIP, ev.Path, now.UnixNano()))[:16]
	}

	c.mu.Lock()
	c.stats.EventsReceived++
	if !c.policy.Enabled {
		c.mu.Unlock()
		return WakeDecision{
			AnomalyID: ev.ID,
			Status:    DecisionSuppressedDisabled,
			Reason:    "auto_defense is disabled",
		}
	}
	if c.stopped {
		c.mu.Unlock()
		return WakeDecision{
			AnomalyID: ev.ID,
			Status:    DecisionSuppressedDisabled,
			Reason:    "wake controller stopped",
		}
	}
	c.mu.Unlock()

	if reason, suppressed := c.checkPreGates(ev); suppressed != "" {
		c.recordSuppression(ev, suppressed, reason)
		return WakeDecision{
			AnomalyID: ev.ID,
			Status:    suppressed,
			Reason:    reason,
		}
	}

	// Ensure background workers are running.
	c.Start(context.WithoutCancel(ctx))

	// Bypass coalesce delay when CoalesceWindow <= 0 or event is a confirmed INTRUSION.
	if c.policy.CoalesceWindow <= 0 || ev.Severity == core.RiskIntrusion {
		bundle := BuildEvidenceBundle([]AnomalyEvent{ev}, now)
		return c.dispatchBundle(bundle, nil)
	}

	key := CoalesceKey(ev)
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return WakeDecision{
			AnomalyID: ev.ID,
			Status:    DecisionSuppressedDisabled,
			Reason:    "wake controller stopped",
		}
	}
	c.pruneCooldownsLocked(now)
	if grp, exists := c.pending[key]; exists {
		grp.events = append(grp.events, ev)
		c.stats.CoalescedEvents++
		c.mu.Unlock()
		return WakeDecision{
			AnomalyID:     ev.ID,
			Signature:     key,
			Status:        DecisionCoalesced,
			WakeScheduled: true,
			Reason:        "coalesced into active burst window",
		}
	}

	// Check cooldown eagerly before opening a new coalesce bucket so repeated noise doesn't spin timers.
	if reason := c.checkCooldownLocked(ev.SourceIP, key, ev.Category, ev.Severity, ev.Signals, now); reason != "" {
		c.stats.SuppressedCooldown++
		c.mu.Unlock()
		c.appendLedger("auto_defense.wake_suppressed", ev.SourceIP, map[string]string{
			"anomaly_id": ev.ID,
			"signature":  key,
			"status":     string(DecisionSuppressedCooldown),
			"reason":     reason,
		})
		return WakeDecision{
			AnomalyID: ev.ID,
			Signature: key,
			Status:    DecisionSuppressedCooldown,
			Reason:    reason,
		}
	}

	// Bound active coalesce buckets & timers against distinct-IP flood DoS.
	if len(c.pending) >= c.policy.MaxPendingGroups {
		c.stats.SuppressedQueueFull++
		c.mu.Unlock()
		c.appendLedger("auto_defense.wake_suppressed", firstNonEmpty(ev.SourceIP, key), map[string]string{
			"anomaly_id": ev.ID,
			"signature":  key,
			"status":     string(DecisionSuppressedQueueFull),
			"reason":     "pending coalesce capacity reached",
		})
		return WakeDecision{
			AnomalyID: ev.ID,
			Signature: key,
			Status:    DecisionSuppressedQueueFull,
			Reason:    "pending coalesce capacity reached",
		}
	}

	grp := &pendingCoalesceGroup{
		key:    key,
		events: []AnomalyEvent{ev},
	}
	grp.timer = time.AfterFunc(c.policy.CoalesceWindow, func() {
		c.flushCoalesceKey(key)
	})
	c.pending[key] = grp
	c.mu.Unlock()

	return WakeDecision{
		AnomalyID:     ev.ID,
		Signature:     key,
		Status:        DecisionScheduled,
		WakeScheduled: true,
		Reason:        fmt.Sprintf("coalescing burst for %s before waking kyuu", c.policy.CoalesceWindow),
	}
}

// SubmitAndWait synchronously evaluates, bundles, gates, and executes WakeHandler for events.
// Ideal for `kyuu wake` one-shot invocations and deterministic unit tests.
func (c *WakeController) SubmitAndWait(ctx context.Context, events ...AnomalyEvent) (WakeRecord, error) {
	if len(events) == 0 {
		return WakeRecord{}, errors.New("anomaly: at least one event is required")
	}
	now := c.nowUTC()
	var eligible []AnomalyEvent
	var lastDecision WakeDecision

	for _, ev := range events {
		if ev.ObservedAt.IsZero() {
			ev.ObservedAt = now
		}
		if c.cfg.Correlator != nil {
			ev = c.cfg.Correlator.Correlate(ev)
		}
		if ev.ID == "" {
			ev.ID = "anom_" + core.ComputeFingerprint("anomaly.sync", string(ev.Category), fmt.Sprintf("%s:%s:%d", ev.SourceIP, ev.Path, now.UnixNano()))[:16]
		}
		c.mu.Lock()
		c.stats.EventsReceived++
		enabled := c.policy.Enabled
		stopped := c.stopped
		c.mu.Unlock()
		if !enabled || stopped {
			reason := "auto_defense is disabled"
			if stopped {
				reason = "wake controller stopped"
			}
			lastDecision = WakeDecision{AnomalyID: ev.ID, Status: DecisionSuppressedDisabled, Reason: reason}
			continue
		}
		if reason, suppressed := c.checkPreGates(ev); suppressed != "" {
			c.recordSuppression(ev, suppressed, reason)
			lastDecision = WakeDecision{AnomalyID: ev.ID, Status: suppressed, Reason: reason}
			continue
		}
		eligible = append(eligible, ev)
	}

	if len(eligible) == 0 {
		bundle := BuildEvidenceBundle(events, now)
		rec := WakeRecord{
			WakeID:      "wake_suppressed_" + bundle.BundleID,
			Bundle:      bundle,
			Status:      lastDecision.Status,
			Reason:      lastDecision.Reason,
			TriggeredAt: now,
		}
		c.appendRecent(rec)
		return rec, nil
	}

	bundle := BuildEvidenceBundle(eligible, now)
	wakeID, suppressed, reason := c.admitBundle(bundle, now)
	if suppressed != "" {
		rec := WakeRecord{
			WakeID:      "wake_suppressed_" + bundle.BundleID,
			Bundle:      bundle,
			Status:      suppressed,
			Reason:      reason,
			TriggeredAt: now,
		}
		c.appendRecent(rec)
		return rec, nil
	}

	rec := c.executeWake(ctx, wakeID, bundle)
	if rec.Error != "" {
		return rec, errors.New(rec.Error)
	}
	return rec, nil
}

// Stats returns a thread-safe snapshot of WakeController counters.
func (c *WakeController) Stats() ControllerStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.ActiveMissions = c.activeCount
	s.PendingCoalesced = len(c.pending)
	if s.LastWakeAt != nil {
		t := *s.LastWakeAt
		s.LastWakeAt = &t
	}
	return s
}

// RecentRecords returns up to limit recent WakeRecords newest-first.
func (c *WakeController) RecentRecords(limit int) []WakeRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.recent)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]WakeRecord, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, c.recent[i])
	}
	return out
}

func (c *WakeController) nowUTC() time.Time {
	return c.clock().UTC()
}

func (c *WakeController) checkPreGates(ev AnomalyEvent) (string, WakeDecisionStatus) {
	// 1. IgnoreCIDRs allowlist protection (operator IPs/ranges must never trigger autonomous blocking).
	if ev.SourceIP != "" {
		if addr, err := netip.ParseAddr(ev.SourceIP); err == nil {
			addr = addr.Unmap()
			for _, pfx := range c.policy.IgnoreCIDRs {
				if pfx.Contains(addr) {
					return fmt.Sprintf("source %s matches auto_defense.ignore_cidrs %s", ev.SourceIP, pfx.String()), DecisionSuppressedAllowlist
				}
			}
		}
	}
	if ev.SourceCIDR != "" {
		if cidr, err := core.ParseAddrOrPrefix(ev.SourceCIDR); err == nil {
			for _, pfx := range c.policy.IgnoreCIDRs {
				if pfx.Overlaps(cidr) {
					return fmt.Sprintf("source %s overlaps auto_defense.ignore_cidrs %s", ev.SourceCIDR, pfx.String()), DecisionSuppressedAllowlist
				}
			}
		}
	}

	// 2. Minimum severity & confidence gate.
	if ev.Severity.Weight() < c.policy.MinSeverity.Weight() {
		return fmt.Sprintf("severity %s below min_severity %s", ev.Severity, c.policy.MinSeverity), DecisionSuppressedThreshold
	}
	if ev.Confidence < c.policy.MinConfidence {
		return fmt.Sprintf("confidence %d below min_confidence %d", ev.Confidence, c.policy.MinConfidence), DecisionSuppressedThreshold
	}
	return "", ""
}

func (c *WakeController) recordSuppression(ev AnomalyEvent, status WakeDecisionStatus, reason string) {
	c.mu.Lock()
	switch status {
	case DecisionSuppressedThreshold:
		c.stats.SuppressedThreshold++
	case DecisionSuppressedAllowlist:
		c.stats.SuppressedAllowlist++
	case DecisionSuppressedCooldown:
		c.stats.SuppressedCooldown++
	case DecisionSuppressedRateLimit:
		c.stats.SuppressedRateLimit++
	case DecisionSuppressedQueueFull:
		c.stats.SuppressedQueueFull++
	}
	c.mu.Unlock()

	c.appendLedger("auto_defense.wake_suppressed", firstNonEmpty(ev.SourceIP, ev.TargetID, "anomaly"), map[string]string{
		"anomaly_id": ev.ID,
		"category":   string(ev.Category),
		"severity":   string(ev.Severity),
		"confidence": strconv.Itoa(ev.Confidence),
		"status":     string(status),
		"reason":     reason,
	})
}

func (c *WakeController) flushCoalesceKey(key string) {
	c.mu.Lock()
	if c.stopped {
		delete(c.pending, key)
		c.mu.Unlock()
		return
	}
	grp, ok := c.pending[key]
	if !ok {
		c.mu.Unlock()
		return
	}
	delete(c.pending, key)
	events := grp.events
	c.mu.Unlock()

	if len(events) == 0 {
		return
	}
	bundle := BuildEvidenceBundle(events, c.nowUTC())
	_ = c.dispatchBundle(bundle, nil)
}

func (c *WakeController) dispatchBundle(bundle AnomalyEvidenceBundle, doneCh chan WakeRecord) WakeDecision {
	now := c.nowUTC()
	wakeID, suppressed, reason := c.admitAndQueueBundle(bundle, now, true, doneCh)
	if suppressed != "" {
		rec := WakeRecord{
			WakeID:      "wake_suppressed_" + bundle.BundleID,
			Bundle:      bundle,
			Status:      suppressed,
			Reason:      reason,
			TriggeredAt: now,
		}
		c.appendRecent(rec)
		return WakeDecision{
			AnomalyID: firstEventID(bundle),
			BundleID:  bundle.BundleID,
			Signature: bundle.Signature,
			Status:    suppressed,
			Reason:    reason,
		}
	}

	return WakeDecision{
		AnomalyID:     firstEventID(bundle),
		BundleID:      bundle.BundleID,
		Signature:     bundle.Signature,
		Status:        DecisionScheduled,
		WakeScheduled: true,
		Reason:        fmt.Sprintf("kyuu wakeup %s queued", wakeID),
	}
}

func (c *WakeController) admitBundle(bundle AnomalyEvidenceBundle, now time.Time) (string, WakeDecisionStatus, string) {
	return c.admitAndQueueBundle(bundle, now, false, nil)
}

func (c *WakeController) admitAndQueueBundle(bundle AnomalyEvidenceBundle, now time.Time, enqueue bool, doneCh chan WakeRecord) (string, WakeDecisionStatus, string) {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return "", DecisionSuppressedDisabled, "wake controller stopped"
	}

	// Prune expired cooldowns & hourly rate-limit timestamps.
	c.pruneCooldownsLocked(now)
	cutoff := now.Add(-time.Hour)
	keep := 0
	for keep < len(c.wakeTimes) && c.wakeTimes[keep].Before(cutoff) {
		keep++
	}
	if keep > 0 {
		c.wakeTimes = append([]time.Time(nil), c.wakeTimes[keep:]...)
	}

	// Per-source / per-signature cooldown check.
	primaryIP := ""
	if len(bundle.SourceIPs) == 1 {
		primaryIP = bundle.SourceIPs[0]
	}
	if reason := c.checkCooldownLocked(primaryIP, bundle.Signature, bundle.Category, bundle.Severity, bundle.Signals, now); reason != "" {
		c.stats.SuppressedCooldown++
		c.mu.Unlock()
		c.appendLedger("auto_defense.wake_suppressed", firstBundleSubject(bundle), map[string]string{
			"bundle_id": bundle.BundleID,
			"signature": bundle.Signature,
			"status":    string(DecisionSuppressedCooldown),
			"reason":    reason,
		})
		return "", DecisionSuppressedCooldown, reason
	}

	// Global hourly wakeup circuit-breaker.
	if len(c.wakeTimes) >= c.policy.MaxWakesPerHour {
		c.stats.SuppressedRateLimit++
		reason := fmt.Sprintf("hourly wake limit reached (%d/%d)", len(c.wakeTimes), c.policy.MaxWakesPerHour)
		c.mu.Unlock()
		c.appendLedger("auto_defense.wake_suppressed", firstBundleSubject(bundle), map[string]string{
			"bundle_id": bundle.BundleID,
			"signature": bundle.Signature,
			"status":    string(DecisionSuppressedRateLimit),
			"reason":    reason,
		})
		return "", DecisionSuppressedRateLimit, reason
	}

	wakeID := "wake_" + core.ComputeFingerprint("auto_defense.wake", bundle.BundleID, now.Format(time.RFC3339Nano))[:16]

	if enqueue {
		item := queuedWake{wakeID: wakeID, bundle: bundle, doneCh: doneCh}
		select {
		case c.queue <- item:
		default:
			c.stats.SuppressedQueueFull++
			c.mu.Unlock()
			c.appendLedger("auto_defense.wake_suppressed", firstBundleSubject(bundle), map[string]string{
				"bundle_id": bundle.BundleID,
				"signature": bundle.Signature,
				"status":    string(DecisionSuppressedQueueFull),
				"reason":    "bounded wake queue is full",
			})
			return "", DecisionSuppressedQueueFull, "bounded wake queue is full"
		}
	}

	// Admit wakeup: record cooldown & hourly timestamp atomically only after queue acceptance.
	if c.policy.Cooldown > 0 {
		cd := cooldown{until: now.Add(c.policy.Cooldown), severity: bundle.Severity.Weight()}
		if bundle.Signature != "" {
			c.recordCooldownLocked("sig:"+bundle.Signature, cd, now)
		}
		if primaryIP != "" {
			c.recordCooldownLocked("ip:"+primaryIP, cd, now)
			if outcomeSignal(bundle.Signals) {
				c.recordCooldownLocked("outcome:"+primaryIP, cd, now)
			}
		}
	}
	c.wakeTimes = append(c.wakeTimes, now)
	c.stats.WakesTriggered++
	tsCopy := now
	c.stats.LastWakeAt = &tsCopy
	mode := c.policy.Mode
	c.mu.Unlock()

	c.appendLedger("auto_defense.wake_triggered", firstBundleSubject(bundle), map[string]string{
		"wake_id":      wakeID,
		"bundle_id":    bundle.BundleID,
		"category":     string(bundle.Category),
		"severity":     string(bundle.Severity),
		"confidence":   strconv.Itoa(bundle.Confidence),
		"sample_count": strconv.Itoa(bundle.SampleCount),
		"mode":         mode,
	})
	return wakeID, "", ""
}

func (c *WakeController) pruneCooldownsLocked(now time.Time) {
	for k, cd := range c.cooldowns {
		if !now.Before(cd.until) {
			delete(c.cooldowns, k)
		}
	}
}

// cooldown holds back further wakes for one source or signature, unless they are worse than the one that began it.
type cooldown struct {
	until    time.Time
	severity int
}

func (cd cooldown) holds(severity int, now time.Time) bool {
	return now.Before(cd.until) && severity <= cd.severity
}

func (c *WakeController) recordCooldownLocked(key string, cd cooldown, now time.Time) {
	if _, exists := c.cooldowns[key]; !exists && len(c.cooldowns) >= c.policy.MaxCooldownEntries {
		c.pruneCooldownsLocked(now)
		// If still at capacity after pruning expired entries, evict earliest-expiring entry.
		for len(c.cooldowns) >= c.policy.MaxCooldownEntries {
			var oldestKey string
			var oldestExp time.Time
			for k, e := range c.cooldowns {
				if oldestKey == "" || e.until.Before(oldestExp) {
					oldestKey = k
					oldestExp = e.until
				}
			}
			if oldestKey == "" {
				break
			}
			delete(c.cooldowns, oldestKey)
		}
	}
	c.cooldowns[key] = cd
}

// outcomeSignal reports signals that say an attack succeeded or that a decoy was used. The wake for the attempts
// has usually started the cooldown by then, so one such wake per source passes it.
func outcomeSignal(signals []string) bool {
	for _, s := range signals {
		switch s {
		case "ssh_auth_success_after_failures", "auth_success_after_failures", "ssh_login_after_web_probe",
			"decoy_console_login", "decoy_console_data_read", "decoy_inference_used":
			return true
		}
	}
	return false
}

func (c *WakeController) checkCooldownLocked(sourceIP, signature string, category ThreatCategory, severity core.RiskLevel, signals []string, now time.Time) string {
	if c.policy.Cooldown <= 0 {
		return ""
	}
	if sourceIP != "" && outcomeSignal(signals) {
		if !now.Before(c.cooldowns["outcome:"+sourceIP].until) {
			return ""
		}
	}
	if cd := c.cooldowns["sig:"+signature]; signature != "" && cd.holds(severity.Weight(), now) {
		return fmt.Sprintf("signature cooldown active until %s", cd.until.UTC().Format(time.RFC3339))
	}
	for _, key := range []string{"ip:" + sourceIP, "ip:" + sourceIP + " " + string(category)} {
		if cd := c.cooldowns[key]; sourceIP != "" && cd.holds(severity.Weight(), now) {
			return fmt.Sprintf("source %s cooldown active until %s", sourceIP, cd.until.UTC().Format(time.RFC3339))
		}
	}
	return ""
}

func (c *WakeController) worker(ctx context.Context) {
	defer c.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-c.queue:
			rec := c.executeWake(ctx, item.wakeID, item.bundle)
			if item.doneCh != nil {
				item.doneCh <- rec
			}
		}
	}
}

func (c *WakeController) executeWake(ctx context.Context, wakeID string, bundle AnomalyEvidenceBundle) WakeRecord {
	started := c.nowUTC()
	c.mu.Lock()
	c.activeCount++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.activeCount--
		c.mu.Unlock()
	}()

	rec := WakeRecord{
		WakeID:      wakeID,
		Bundle:      bundle,
		Status:      DecisionExecuted,
		TriggeredAt: started,
	}

	if c.handler == nil {
		rec.Status = DecisionFailed
		rec.Error = "anomaly: no wake handler configured"
	} else {
		res, err := c.handler(ctx, bundle)
		completed := c.nowUTC()
		rec.CompletedAt = &completed
		rec.Result = &res
		if err != nil {
			rec.Status = DecisionFailed
			rec.Error = core.SanitizeUntrustedText(err.Error(), 240)
		}
	}

	c.mu.Lock()
	if rec.Status == DecisionFailed {
		c.stats.WakesFailed++
	} else {
		c.stats.WakesCompleted++
		if rec.Result.WAFActionsCount+rec.Result.FWActionsCount == 0 && len(bundle.SourceIPs) == 1 {
			// Nothing was done about this source yet, so its cooldown only covers more of the same.
			ip := "ip:" + bundle.SourceIPs[0]
			if cd, held := c.cooldowns[ip]; held {
				delete(c.cooldowns, ip)
				c.recordCooldownLocked(ip+" "+string(bundle.Category), cd, started)
			}
		}
	}
	c.mu.Unlock()

	details := map[string]string{
		"wake_id":   wakeID,
		"bundle_id": bundle.BundleID,
		"status":    string(rec.Status),
	}
	if rec.Result != nil {
		details["mission_id"] = rec.Result.MissionID
		details["final_mode"] = rec.Result.FinalMode
		details["waf_actions"] = strconv.Itoa(rec.Result.WAFActionsCount)
		details["firewall_actions"] = strconv.Itoa(rec.Result.FWActionsCount)
	}
	if rec.Error != "" {
		details["error"] = rec.Error
	}
	c.appendLedger("auto_defense.wake_completed", firstBundleSubject(bundle), details)

	c.appendRecent(rec)
	if c.cfg.OnComplete != nil {
		c.cfg.OnComplete(rec)
	}
	return rec
}

func (c *WakeController) appendRecent(rec WakeRecord) {
	c.mu.Lock()
	c.recent = append(c.recent, rec)
	if len(c.recent) > maxRecentWakeRecords {
		c.recent = c.recent[len(c.recent)-maxRecentWakeRecords:]
	}
	c.mu.Unlock()
}

func (c *WakeController) appendLedger(action, target string, details map[string]string) {
	if c.ledger == nil {
		return
	}
	_, _ = c.ledger.Append(action, "kyuu-auto-defense", core.SanitizeUntrustedText(firstNonEmpty(target, "anomaly"), 128), details)
}

func firstEventID(b AnomalyEvidenceBundle) string {
	if len(b.Events) > 0 {
		return b.Events[0].ID
	}
	return b.BundleID
}

func firstBundleSubject(b AnomalyEvidenceBundle) string {
	if len(b.SourceIPs) > 0 {
		return b.SourceIPs[0]
	}
	if len(b.SourceCIDRs) > 0 {
		return b.SourceCIDRs[0]
	}
	return firstNonEmpty(b.TargetID, b.Hostname, string(b.Category))
}
