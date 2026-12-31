package anomaly

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// maxCooldown is the longest pause between two wakes for the same thing.
	maxCooldown = time.Hour
	// leftAloneInterval is how often the ledger gets the number of events that did not wake KYUU.
	leftAloneInterval = time.Hour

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
	// OnLimit gets the events that KYUU would have been woken for, had there not been so many like them.
	OnLimit func(AnomalyEvent)
}

type pendingCoalesceGroup struct {
	key    string
	attack string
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
// an hourly limit of attacks and of sources for each attack, and a bounded async worker pool.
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
	attacks    map[string]*attack   // of the last hour, by attackKey
	leftAlone  map[WakeDecisionStatus]leftAlone
	recent     []WakeRecord
	stats      ControllerStats
}

// attack is what the sources of a flood, a botnet or a rotating client have in common. It counts once against
// MaxWakesPerHour, which limits the wakes for its sources, too.
type attack struct {
	wakes   []time.Time // within the last hour
	clients map[string]bool
	counts  bool
}

// attackKey names the attack that an event is part of: the same behaviour against the same target.
func attackKey(target string, category ThreatCategory, signals []string) string {
	kind := ""
	if i := slices.IndexFunc(prioritySignals, func(s string) bool { return slices.Contains(signals, s) }); i >= 0 {
		kind = prioritySignals[i]
	}
	return strings.ToLower(target) + "|" + string(category) + "|" + kind
}

// leftAlone counts the events that did not wake KYUU since the ledger was told of them last.
type leftAlone struct {
	count int
	told  time.Time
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
		attacks:   make(map[string]*attack),
		leftAlone: make(map[WakeDecisionStatus]leftAlone),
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
	rest := c.leftAlone
	c.leftAlone = make(map[WakeDecisionStatus]leftAlone)
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for status, n := range rest {
		if n.count > 0 {
			c.tellLeftAlone("anomaly", status, "", n.count)
		}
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
		c.suppress(firstNonEmpty(ev.SourceIP, ev.TargetID), suppressed, reason)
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

	// Check the cooldown and the limits before opening a new coalesce bucket so repeated noise doesn't spin timers.
	client, attack := core.ClientKey(ev.SourceIP), attackKey(ev.TargetID, ev.Category, ev.Signals)
	waiting := 0
	for _, grp := range c.pending {
		if grp.attack == attack {
			waiting++
		}
	}
	suppressed, reason := DecisionSuppressedCooldown, c.checkCooldownLocked(client, key, ev.Category, weigh(ev.Severity, ev.asks()), ev.Signals, now)
	if reason == "" {
		c.pruneAttacksLocked(now)
		suppressed, reason = DecisionSuppressedRateLimit, c.checkLimitLocked(attack, client, waiting, urgencyOf(ev.Severity, ev.Signals, ev))
	}
	if reason == "" && len(c.pending) >= c.policy.MaxPendingGroups {
		suppressed, reason = DecisionSuppressedQueueFull, "pending coalesce capacity reached"
	}
	if reason != "" {
		c.mu.Unlock()
		c.suppress(firstNonEmpty(ev.SourceIP, key), suppressed, reason)
		c.overLimit(suppressed, ev)
		return WakeDecision{
			AnomalyID: ev.ID,
			Signature: key,
			Status:    suppressed,
			Reason:    reason,
		}
	}

	grp := &pendingCoalesceGroup{
		key:    key,
		attack: attack,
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
			c.suppress(firstNonEmpty(ev.SourceIP, ev.TargetID), suppressed, reason)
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
	wakeID, suppressed, reason := c.admitBundle(&bundle, now)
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
					return fmt.Sprintf("source %s is in %s of ignore_cidrs or allow_cidrs", ev.SourceIP, pfx.String()), DecisionSuppressedAllowlist
				}
			}
		}
	}
	if ev.SourceCIDR != "" {
		if cidr, err := core.ParseAddrOrPrefix(ev.SourceCIDR); err == nil {
			for _, pfx := range c.policy.IgnoreCIDRs {
				if pfx.Overlaps(cidr) {
					return fmt.Sprintf("source %s overlaps %s of ignore_cidrs or allow_cidrs", ev.SourceCIDR, pfx.String()), DecisionSuppressedAllowlist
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

// suppress counts an event or a bundle that does not wake KYUU. The ledger gets the first one of a kind at once, and the
// number of those that followed every hour.
func (c *WakeController) suppress(subject string, status WakeDecisionStatus, reason string) {
	now := c.nowUTC()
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
	n := c.leftAlone[status]
	n.count++
	tell := n.told.IsZero() || now.Sub(n.told) >= leftAloneInterval
	if tell {
		c.leftAlone[status] = leftAlone{told: now}
	} else {
		c.leftAlone[status] = n
	}
	c.mu.Unlock()
	if tell {
		c.tellLeftAlone(subject, status, reason, n.count)
	}
}

func (c *WakeController) overLimit(status WakeDecisionStatus, events ...AnomalyEvent) {
	if c.cfg.OnLimit == nil || status != DecisionSuppressedRateLimit && status != DecisionSuppressedQueueFull {
		return
	}
	for _, ev := range events {
		c.cfg.OnLimit(ev)
	}
}

func (c *WakeController) tellLeftAlone(subject string, status WakeDecisionStatus, reason string, count int) {
	details := map[string]string{"status": string(status), "count": strconv.Itoa(count)}
	if reason != "" {
		details["reason"] = reason
	}
	c.appendLedger("auto_defense.wake_suppressed", subject, details)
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
	wakeID, suppressed, reason := c.admitAndQueueBundle(&bundle, now, true, doneCh)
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

func (c *WakeController) admitBundle(bundle *AnomalyEvidenceBundle, now time.Time) (string, WakeDecisionStatus, string) {
	return c.admitAndQueueBundle(bundle, now, false, nil)
}

func (c *WakeController) admitAndQueueBundle(bundle *AnomalyEvidenceBundle, now time.Time, enqueue bool, doneCh chan WakeRecord) (string, WakeDecisionStatus, string) {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return "", DecisionSuppressedDisabled, "wake controller stopped"
	}
	c.pruneCooldownsLocked(now)
	c.pruneAttacksLocked(now)

	client := soleClient(bundle.SourceIPs)
	key := attackKey(bundle.TargetID, bundle.Category, bundle.Signals)
	urgent := urgencyOf(bundle.Severity, bundle.Signals, bundle.Events...)
	weight := weigh(bundle.Severity, bundle.AskFirst)
	suppressed, reason := DecisionSuppressedCooldown, c.checkCooldownLocked(client, bundle.Signature, bundle.Category, weight, bundle.Signals, now)
	if reason == "" {
		suppressed, reason = DecisionSuppressedRateLimit, c.checkLimitLocked(key, client, 0, urgent)
	}
	if reason != "" {
		c.mu.Unlock()
		c.suppress(firstBundleSubject(*bundle), suppressed, reason)
		c.overLimit(suppressed, bundle.Events...)
		return "", suppressed, reason
	}
	if a := c.attacks[key]; a != nil {
		bundle.FollowUp = urgent == routine || urgent == worked && len(a.wakes) >= c.policy.MaxWakesPerHour
	}

	wakeID := "wake_" + core.ComputeFingerprint("auto_defense.wake", bundle.BundleID, now.Format(time.RFC3339Nano))[:16]

	if enqueue {
		item := queuedWake{wakeID: wakeID, bundle: *bundle, doneCh: doneCh}
		select {
		case c.queue <- item:
		default:
			c.mu.Unlock()
			const reason = "bounded wake queue is full"
			c.suppress(firstBundleSubject(*bundle), DecisionSuppressedQueueFull, reason)
			c.overLimit(DecisionSuppressedQueueFull, bundle.Events...)
			return "", DecisionSuppressedQueueFull, reason
		}
	}

	// Admit wakeup: record the cooldown and the attack only after queue acceptance.
	if c.policy.Cooldown > 0 {
		if bundle.Signature != "" {
			c.beginCooldownLocked("sig:"+bundle.Signature, weight, now)
		}
		if client != "" {
			c.beginCooldownLocked("ip:"+client, weight, now)
			if outcomeSignal(bundle.Signals) {
				c.beginCooldownLocked("outcome:"+client, weight, now)
			}
		}
	}
	if urgent != asked {
		a := c.attacks[key]
		if a == nil {
			a = &attack{clients: make(map[string]bool), counts: urgent == routine && c.attackOfLocked(client) == nil}
			c.attacks[key] = a
		}
		a.wakes = append(a.wakes, now)
		if client != "" {
			a.clients[client] = true
		}
	}
	c.stats.WakesTriggered++
	tsCopy := now
	c.stats.LastWakeAt = &tsCopy
	mode := c.policy.Mode
	c.mu.Unlock()

	c.appendLedger("auto_defense.wake_triggered", firstBundleSubject(*bundle), map[string]string{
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

func (c *WakeController) pruneAttacksLocked(now time.Time) {
	for key, a := range c.attacks {
		a.wakes = slices.DeleteFunc(a.wakes, func(at time.Time) bool { return now.Sub(at) >= time.Hour })
		if len(a.wakes) == 0 {
			delete(c.attacks, key)
		}
	}
}

// attackOfLocked returns an attack that client woke KYUU for within the hour.
func (c *WakeController) attackOfLocked(client string) *attack {
	for _, a := range c.attacks {
		if client != "" && a.clients[client] {
			return a
		}
	}
	return nil
}

// urgency says how far the hourly limit holds a wake back.
type urgency int

const (
	routine urgency = iota
	worked          // an attack that worked does not wait for other attacks, and ten times as many of its sources wake KYUU
	asked           // what a person asks for has no limit
)

func urgencyOf(severity core.RiskLevel, signals []string, events ...AnomalyEvent) urgency {
	switch {
	case slices.ContainsFunc(events, func(ev AnomalyEvent) bool { return ev.Source == SourceManual }):
		return asked
	case severity == core.RiskIntrusion || outcomeSignal(signals):
		return worked
	}
	return routine
}

// checkLimitLocked says why there is no room for another wake of the attack key within the hour. waiting is how many
// more of its sources are about to wake KYUU. A source that does something else as well is no other attack.
func (c *WakeController) checkLimitLocked(key, client string, waiting int, urgent urgency) string {
	if urgent == asked {
		return ""
	}
	limit := c.policy.MaxWakesPerHour
	sources := limit
	if urgent == worked {
		sources *= 10
	}
	a := c.attacks[key]
	if a != nil {
		waiting += len(a.wakes)
	}
	if waiting >= sources {
		return fmt.Sprintf("hourly wake limit reached for the sources of this attack (%d/%d)", waiting, sources)
	}
	if a != nil || urgent == worked || c.attackOfLocked(client) != nil {
		return ""
	}
	counted := 0
	for _, a := range c.attacks {
		if a.counts {
			counted++
		}
	}
	if counted >= limit {
		return fmt.Sprintf("hourly wake limit reached (%d/%d attacks)", counted, limit)
	}
	return ""
}

func (c *WakeController) pruneCooldownsLocked(now time.Time) {
	for k, cd := range c.cooldowns {
		if now.Sub(cd.until) >= maxCooldown {
			delete(c.cooldowns, k)
		}
	}
}

// cooldown holds back further wakes for one source or signature, unless they are worse than the one that began it.
// Each wake that follows within maxCooldown of its end doubles it.
type cooldown struct {
	until  time.Time
	length time.Duration
	weight int
}

// weigh orders wakes by how much they say about a source. One that only asks a person says less than one of the same
// severity that KYUU acts on.
func weigh(severity core.RiskLevel, ask core.AskReason) int {
	if ask != "" {
		return 2*severity.Weight() - 1
	}
	return 2 * severity.Weight()
}

func (cd cooldown) holds(weight int, now time.Time) bool {
	return now.Before(cd.until) && weight <= cd.weight
}

func (c *WakeController) beginCooldownLocked(key string, weight int, now time.Time) {
	length := c.policy.Cooldown
	if last, again := c.cooldowns[key]; again && weight <= last.weight {
		length = max(length, min(2*last.length, maxCooldown))
	}
	c.recordCooldownLocked(key, cooldown{now.Add(length), length, weight}, now)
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
			"decoy_console_login", "decoy_console_data_read", "decoy_inference_used", "secret_files_taken":
			return true
		}
	}
	return false
}

func (c *WakeController) checkCooldownLocked(client, signature string, category ThreatCategory, weight int, signals []string, now time.Time) string {
	if c.policy.Cooldown <= 0 {
		return ""
	}
	if client != "" && outcomeSignal(signals) {
		if !now.Before(c.cooldowns["outcome:"+client].until) {
			return ""
		}
	}
	if cd := c.cooldowns["sig:"+signature]; signature != "" && cd.holds(weight, now) {
		return fmt.Sprintf("signature cooldown active until %s", cd.until.UTC().Format(time.RFC3339))
	}
	for _, key := range []string{"ip:" + client, "ip:" + client + " " + string(category)} {
		if cd := c.cooldowns[key]; client != "" && cd.holds(weight, now) {
			return fmt.Sprintf("source %s cooldown active until %s", client, cd.until.UTC().Format(time.RFC3339))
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
		if client := soleClient(bundle.SourceIPs); client != "" && rec.Result.WAFActionsCount+rec.Result.FWActionsCount == 0 {
			// Nothing was done about this source yet, so its cooldown only covers more of the same.
			key := "ip:" + client
			if cd, held := c.cooldowns[key]; held {
				delete(c.cooldowns, key)
				c.recordCooldownLocked(key+" "+string(bundle.Category), cd, started)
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
