package anomaly

import (
	"container/list"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	defaultCorrelatorWindow     = 2 * time.Hour
	defaultCorrelatorMaxSources = 4096
)

type killChainStage string

const (
	stageSSHProbe        killChainStage = "ssh_probe"
	stageWebRecon        killChainStage = "web_recon"
	stageAPIAuthFuzz     killChainStage = "api_auth_fuzz"
	stageExploitOrCanary killChainStage = "exploit_or_canary"
)

// CorrelatorConfig configures the bounded per-source multi-stage attack-chain correlator.
type CorrelatorConfig struct {
	Window     time.Duration
	MaxSources int
}

// Signals with special treatment in the correlator.
const (
	signalSSHProbe          = "ssh_preauth_probe" // any failed sign-in; the other SSH signals name what sets it apart
	signalSSHAuthSuccess    = "ssh_auth_success_after_failures"
	signalSSHMultiAccount   = "ssh_multi_account_attempt"
	signalSSHLoginAfterWeb  = "ssh_login_after_web_probe"
	signalForgedOAuth       = "forged_oauth_callback"
	signalErrorBurst        = "high_rate_recon_burst"
	signalMultiPort         = "multi_port_stage_progression"
	signalMultiStage        = "multi_stage_ai_campaign"
	maxCorrelatedSignals    = 24
	maxTrackedSignalsSource = 32
)

// timeSpan is the first and last observation of a stage or signal. Entries expire once last leaves the window,
// so consecutive observations inside a span are never further apart than the window.
type timeSpan struct {
	first time.Time
	last  time.Time
}

func (s timeSpan) extend(ts time.Time) timeSpan {
	if s.first.IsZero() || ts.Before(s.first) {
		s.first = ts
	}
	if s.last.IsZero() || ts.After(s.last) {
		s.last = ts
	}
	return s
}

// activeBefore reports whether an observation falls within window before ts.
func (s timeSpan) activeBefore(ts time.Time, window time.Duration) bool {
	return !s.last.IsZero() && !s.first.After(ts) && !s.last.Before(ts.Add(-window))
}

type sourceChainState struct {
	client string
	stages map[killChainStage]timeSpan
	// webExploit covers stageExploitOrCanary observations other than an SSH sign-in, which stays on port 22.
	webExploit timeSpan
	// webHigh covers web-side events that were HIGH or above on their own.
	webHigh timeSpan
	// webCategory is the category of the latest web-side event, or of the latest one at HIGH or above if any.
	webCategory ThreatCategory
	// maybeOwner covers web-side events with core.AskMaybeOwner, and maybeOwnerSignals are theirs. They count as a stage
	// once the source does what the owner does not do.
	maybeOwner        timeSpan
	maybeOwnerSignals []string
	signals           map[string]timeSpan
	lastSeen          time.Time
	lruElem           *list.Element
}

func (st *sourceChainState) markStage(sg killChainStage, ts time.Time) {
	st.stages[sg] = st.stages[sg].extend(ts)
}

func (st *sourceChainState) markSignals(signals []string, ts time.Time) {
	for _, s := range signals {
		if s == "" {
			continue
		}
		if _, known := st.signals[s]; known || len(st.signals) < maxTrackedSignalsSource {
			st.signals[s] = st.signals[s].extend(ts)
		}
	}
}

// hasWebStage reports whether the source was seen on the web or API side, or in a decoy or exploit event.
func (st *sourceChainState) hasWebStage() bool {
	_, recon := st.stages[stageWebRecon]
	_, api := st.stages[stageAPIAuthFuzz]
	return recon || api || !st.webExploit.last.IsZero()
}

// ownerLike reports a source that shows nothing but a burst of errors on the web side and a few failed sign-ins on port 22.
// The owner of a site leaves both after opening a broken release and mistyping the SSH password.
func (st *sourceChainState) ownerLike() bool {
	if _, burst := st.signals[signalErrorBurst]; !burst || !st.webHigh.last.IsZero() || !st.webExploit.last.IsZero() {
		return false
	}
	for s := range st.signals {
		if s != signalErrorBurst && s != signalSSHProbe && s != "generic_http_client_ua" && !weakSignal(s) {
			return false
		}
	}
	return true
}

// MultiStageCorrelator correlates low-and-slow cross-port and multi-stage probing activity
// (e.g., SSH preauth/backoff -> web vhost/credential/method sweeps -> API schema fuzz / captcha OCR / exploit)
// per client over a bounded 2-hour LRU window.
type MultiStageCorrelator struct {
	mu         sync.Mutex
	window     time.Duration
	maxSources int
	lru        *list.List
	sources    map[string]*sourceChainState
}

// NewMultiStageCorrelator constructs a bounded MultiStageCorrelator.
func NewMultiStageCorrelator(cfg CorrelatorConfig) *MultiStageCorrelator {
	win := cfg.Window
	if win <= 0 {
		win = defaultCorrelatorWindow
	}
	maxSrc := cfg.MaxSources
	if maxSrc <= 0 {
		maxSrc = defaultCorrelatorMaxSources
	}
	return &MultiStageCorrelator{
		window:     win,
		maxSources: maxSrc,
		lru:        list.New(),
		sources:    make(map[string]*sourceChainState),
	}
}

// ObserveSSHProbe records an OpenSSH preauth/auth/banner probe from sourceIP so later web/API
// probes from the same client immediately trigger cross-port multi_port_stage_progression even if
// the SSH stage alone stayed slow and below standalone brute-force thresholds.
func (c *MultiStageCorrelator) ObserveSSHProbe(sourceIP string, ts time.Time, signals []string) {
	ip := normalizeSourceIP(sourceIP)
	if ip == "" {
		return
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getOrCreateLocked(ip, ts)
	c.pruneStateLocked(st, ts)
	st.markStage(stageSSHProbe, ts)
	st.lastSeen = ts
	st.markSignals(signals, ts)
}

// HasWebStage reports whether sourceIP has already recorded any web/API/exploit stage within the active window.
func (c *MultiStageCorrelator) HasWebStage(sourceIP string, now time.Time) bool {
	ip := normalizeSourceIP(sourceIP)
	if ip == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.sources[core.ClientKey(ip)]
	if !ok {
		return false
	}
	c.pruneStateLocked(st, now)
	return st.hasWebStage()
}

// followsWebProbe reports whether a failed SSH sign-in of sourceIP adds to web activity that the owner of the site does not
// cause.
func (c *MultiStageCorrelator) followsWebProbe(sourceIP string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.sources[core.ClientKey(normalizeSourceIP(sourceIP))]
	if !ok {
		return false
	}
	c.pruneStateLocked(st, now)
	return st.hasWebStage() && !st.ownerLike()
}

// webHistory describes web-side activity from one source before a given time.
type webHistory struct {
	level    webHistoryLevel
	first    time.Time
	category ThreatCategory
	signals  []string
	ask      core.AskReason
}

type webHistoryLevel int

const (
	webHistoryNone webHistoryLevel = iota
	// webHistoryMinor is one stage whose events all stayed below HIGH, such as a burst of 404 responses from a
	// broken release that somebody looks at before connecting over SSH to repair it.
	webHistoryMinor
	// webHistoryWeak is one stage at HIGH that the owner of the site can also produce: a scan of their own site,
	// a run of failed sign-ins on their own login page, or a look at files that the site should not give away.
	webHistoryWeak
	// webHistoryStrong is an exploit or decoy event, an API or auth signal that ordinary sign-in trouble does
	// not produce, or two different web stages.
	webHistoryStrong
)

// webHistoryBefore returns the web, API and exploit activity of sourceIP in the window that ends at ts.
func (c *MultiStageCorrelator) webHistoryBefore(sourceIP string, ts time.Time) webHistory {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.sources[core.ClientKey(normalizeSourceIP(sourceIP))]
	if !ok {
		return webHistory{}
	}
	var h webHistory
	stages := 0
	add := func(s timeSpan) bool {
		if !s.activeBefore(ts, c.window) {
			return false
		}
		if h.first.IsZero() || s.first.Before(h.first) {
			h.first = s.first
		}
		stages++
		return true
	}
	add(st.stages[stageWebRecon])
	add(st.stages[stageAPIAuthFuzz])
	strong := add(st.webExploit)
	if add(st.maybeOwner) {
		h.ask = core.AskMaybeOwner
		h.signals = append(h.signals, st.maybeOwnerSignals...)
	}
	if stages == 0 {
		return webHistory{}
	}
	for sig, span := range st.signals {
		sg, known := signalStage(sig)
		if !known || sg == stageSSHProbe || sig == signalSSHAuthSuccess || !span.activeBefore(ts, c.window) {
			continue
		}
		h.signals = append(h.signals, sig)
		if sg == stageAPIAuthFuzz && !signInTroubleSignal(sig) {
			strong = true
		}
	}
	h.signals = dedupeSortedStrings(h.signals, 8)
	h.category = st.webCategory
	switch {
	case h.ask != "":
		h.level = webHistoryWeak
	case strong || stages >= 2:
		h.level = webHistoryStrong
	case st.webHigh.activeBefore(ts, c.window):
		h.level = webHistoryWeak
	default:
		h.level = webHistoryMinor
	}
	return h
}

// Correlate records ev's stages in the per-source 2-hour chain state and enriches/escalates ev
// whenever the source IP progresses across >= 2 distinct stages (including cross-port SSH -> web/API).
func (c *MultiStageCorrelator) Correlate(ev AnomalyEvent) AnomalyEvent {
	ip := normalizeSourceIP(ev.SourceIP)
	if ip == "" || ev.AskFirst == core.AskUnsureSource || ev.AskFirst == core.AskManyPeople {
		return ev // what several people do makes no chain
	}
	now := ev.ObservedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	stages := classifyEventStages(ev)
	if len(stages) == 0 {
		return ev
	}

	c.mu.Lock()
	st := c.getOrCreateLocked(ip, now)
	c.pruneStateLocked(st, now)
	if ev.AskFirst == core.AskMaybeOwner {
		if !st.hasWebStage() || st.ownerLike() {
			st.maybeOwner, st.maybeOwnerSignals = st.maybeOwner.extend(now), ev.Signals
			if st.webHigh.last.IsZero() {
				st.webCategory = ev.Category
			}
			st.lastSeen = now
			c.mu.Unlock()
			return ev
		}
		ev.AskFirst = "" // the owner does not try out the site first
	}
	unconfirmedOAuth := onlyForgedOAuthEvidence(ev)
	for _, sg := range stages {
		switch {
		case sg == stageAPIAuthFuzz && unconfirmedOAuth:
			// The signal is kept for enrichment, but the stage needs a second API or auth signal: a person whose
			// sign-in is broken also returns to the callback with a bad code or state, and together with one
			// mistyped SSH password that would read as a cross-port chain.
			continue
		case sg == stageSSHProbe || (sg == stageExploitOrCanary && onlySSHSignInEvidence(ev)):
			// Port 22 activity.
		default:
			if sg == stageExploitOrCanary {
				st.webExploit = st.webExploit.extend(now)
			}
			high := ev.Severity.Weight() >= core.RiskHigh.Weight()
			if high || st.webHigh.last.IsZero() {
				st.webCategory = ev.Category
			}
			if high {
				st.webHigh = st.webHigh.extend(now)
			}
		}
		st.markStage(sg, now)
	}
	st.lastSeen = now
	st.markSignals(ev.Signals, now)
	if !st.maybeOwner.last.IsZero() && st.hasWebStage() && !st.ownerLike() {
		st.webExploit = st.webExploit.extend(st.maybeOwner.last)
		st.markStage(stageExploitOrCanary, st.maybeOwner.last)
		st.markSignals(st.maybeOwnerSignals, st.maybeOwner.last)
		st.maybeOwner = timeSpan{}
	}

	stageCount := len(st.stages)
	_, hasSSH := st.stages[stageSSHProbe]
	_, hasAPI := st.stages[stageAPIAuthFuzz]
	_, hasExp := st.stages[stageExploitOrCanary]
	hasSSH = hasSSH || (hasExp && st.webExploit.last.IsZero())
	hasWebOrAPI := st.hasWebStage()
	ownerLike := st.ownerLike()

	accumulatedSignals := make([]string, 0, len(st.signals)+1)
	for sig := range st.signals {
		accumulatedSignals = append(accumulatedSignals, sig)
	}
	c.mu.Unlock()

	// Failures and a sign-in on port 22 alone are one plane, not a progression across stages.
	if stageCount < 2 || (hasSSH && !hasWebOrAPI) || ownerLike {
		return ev
	}

	// Cross-port or multi-stage progression detected: enrich signals, severity, confidence, and category.
	out := ev
	ownSignals := append([]string(nil), ev.Signals...)
	if hasSSH && hasWebOrAPI {
		ownSignals = append(ownSignals, signalMultiPort)
	} else {
		ownSignals = append(ownSignals, signalMultiStage)
	}
	out.Signals = mergeSignals(ownSignals, accumulatedSignals, maxCorrelatedSignals)

	switch out.Category {
	case CategoryArtexAgent, CategoryCanaryIntrusion, CategoryHostCompromise:
		// Preserve higher-specificity categories.
	default:
		out.Category = CategoryAIPentestAgent
	}

	if out.Severity.Weight() < core.RiskHigh.Weight() {
		out.Severity = core.RiskHigh
	}
	if stageCount >= 3 || (hasSSH && (hasAPI || hasExp)) {
		if out.Severity.Weight() < core.RiskCritical.Weight() {
			out.Severity = core.RiskCritical
		}
		if out.Confidence < 94 {
			out.Confidence = 94
		}
	} else if out.Confidence < 88 {
		out.Confidence = 88
	}

	mitre := append([]string(nil), out.MITRE...)
	mitre = append(mitre, "T1595", "T1190")
	if hasSSH || hasAPI {
		mitre = append(mitre, "T1110")
	}
	out.MITRE = dedupeSortedStrings(mitre, 8)
	if ev.Metadata[metaSSHAccount] == "" {
		// An accepted SSH login keeps its own summary, which names the account and the method.
		out.Summary = formatAnomalySummary(out.Category, ip, out.Path, out.Signals)
	}
	return out
}

// mergeSignals returns own plus as many of extra as fit in limit, sorted. own is kept first so that a long
// history cannot push out the signals of the event itself. Within each part prioritySignals go first.
func mergeSignals(own, extra []string, limit int) []string {
	out := boundSignals(own, limit)
	have := toStringSet(out)
	rest := make([]string, 0, len(extra))
	for _, s := range extra {
		if !have[s] {
			rest = append(rest, s)
		}
	}
	return dedupeSortedStrings(append(out, boundSignals(rest, limit-len(out))...), limit)
}

func (c *MultiStageCorrelator) getOrCreateLocked(ip string, now time.Time) *sourceChainState {
	client := core.ClientKey(ip)
	if existing, ok := c.sources[client]; ok {
		c.lru.MoveToFront(existing.lruElem)
		return existing
	}
	if len(c.sources) >= c.maxSources {
		if tail := c.lru.Back(); tail != nil {
			evicted := tail.Value.(*sourceChainState)
			c.lru.Remove(tail)
			delete(c.sources, evicted.client)
		}
	}
	st := &sourceChainState{
		client:   client,
		stages:   make(map[killChainStage]timeSpan, 4),
		signals:  make(map[string]timeSpan, 8),
		lastSeen: now,
	}
	st.lruElem = c.lru.PushFront(st)
	c.sources[client] = st
	return st
}

func (c *MultiStageCorrelator) pruneStateLocked(st *sourceChainState, now time.Time) {
	cutoff := now.Add(-c.window)
	for sg, span := range st.stages {
		if span.last.Before(cutoff) {
			delete(st.stages, sg)
		}
	}
	if st.webExploit.last.Before(cutoff) {
		st.webExploit = timeSpan{}
	}
	if st.webHigh.last.Before(cutoff) {
		st.webHigh = timeSpan{}
	}
	if st.maybeOwner.last.Before(cutoff) {
		st.maybeOwner = timeSpan{}
	}
	for sig, span := range st.signals {
		if span.last.Before(cutoff) {
			delete(st.signals, sig)
		}
	}
}

// signalStage maps a signal name to the kill-chain stage it is evidence for.
func signalStage(signal string) (killChainStage, bool) {
	switch signal {
	case signalSSHProbe, "ssh_auth_bruteforce", "ssh_adaptive_backoff", "ssh_banner_probe",
		signalSSHMultiAccount:
		return stageSSHProbe, true
	case "vhost_header_enumeration", "proxy_bypass_header_probe", "credential_bridge_path_hunt",
		"low_and_slow_enum", "http_method_matrix_probe", "sequential_discovery_chain",
		"ai_api_discovery", signalErrorBurst, "adaptive_backoff_cadence",
		"nonexistent_path_probe", "forbidden_diff_fuzz", "path_normalization_probe",
		"client_bundle_recon_chain":
		return stageWebRecon, true
	case "cross_content_type_schema_fuzz", "captcha_ocr_burst", "auth_bruteforce_burst",
		"jwt_alg_none_probe", "tool_parameter_fuzzing", "json_error_recovery_retry",
		"graphql_introspection", "decoy_cursor_traversal", "mfa_challenge_followup",
		"auth_path_variant_sweep", "account_recovery_abuse", signalForgedOAuth:
		return stageAPIAuthFuzz, true
	case "exploit_payload_detected", "internal_canary_triggered", "external_decoy_value_used",
		"active_host_compromise", "oob_exfiltration_endpoint",
		"auth_success_after_failures", signalSSHAuthSuccess, "oob_callback_in_request",
		"offensive_tool_header", "decoy_console_login", "decoy_console_data_read",
		"decoy_inference_used", "secret_files_taken", "gateway_test_burst":
		return stageExploitOrCanary, true
	}
	return "", false
}

// weakSignal reports signals that describe a client or its timing and match ordinary automation too.
func weakSignal(signal string) bool {
	return signal == "strix_fixed_ua" || signal == "machine_cadence"
}

// signInTroubleSignal reports API and auth signals that a person with a broken sign-in can produce.
func signInTroubleSignal(signal string) bool {
	switch signal {
	case "auth_bruteforce_burst", "json_error_recovery_retry", "mfa_challenge_followup",
		"account_recovery_abuse", signalForgedOAuth:
		return true
	}
	return false
}

// carriesNoStage reports events that must not enter the chain at all. The category fallback in
// classifyEventStages would otherwise give them a stage:
//   - only weak signals, with or without a generic HTTP client User-Agent;
//   - an accepted SSH login reported for its web history. The web stages are already recorded, and the login
//     itself is not a probe.
func carriesNoStage(ev AnomalyEvent) bool {
	marked := false
	for _, s := range ev.Signals {
		switch {
		case weakSignal(s) || s == signalSSHLoginAfterWeb:
			marked = true
		case s == signalMultiPort || s == signalMultiStage || s == "generic_http_client_ua":
		default:
			return false
		}
	}
	return marked
}

// onlyForgedOAuthEvidence reports whether forged_oauth_callback is the only API or auth evidence in ev.
func onlyForgedOAuthEvidence(ev AnomalyEvent) bool {
	return onlyEvidence(ev, stageAPIAuthFuzz, signalForgedOAuth)
}

// onlySSHSignInEvidence reports whether an accepted SSH login is the only exploit-stage evidence in ev.
func onlySSHSignInEvidence(ev AnomalyEvent) bool {
	return onlyEvidence(ev, stageExploitOrCanary, signalSSHAuthSuccess)
}

func onlyEvidence(ev AnomalyEvent, stage killChainStage, signal string) bool {
	found := false
	for _, s := range ev.Signals {
		if s == signal {
			found = true
		} else if sg, ok := signalStage(s); ok && sg == stage {
			return false
		}
	}
	return found
}

func classifyEventStages(ev AnomalyEvent) []killChainStage {
	if carriesNoStage(ev) {
		return nil
	}
	set := make(map[killChainStage]bool)
	if ev.Source == SourceSSHLog {
		set[stageSSHProbe] = true
	}
	for _, s := range ev.Signals {
		if sg, ok := signalStage(s); ok {
			set[sg] = true
		}
	}
	if len(set) == 0 {
		switch ev.Category {
		case CategoryAutomatedScanner:
			set[stageWebRecon] = true
		case CategoryAuthBruteForce:
			set[stageAPIAuthFuzz] = true
		case CategoryExploitAttempt, CategoryCanaryIntrusion, CategoryHostCompromise:
			set[stageExploitOrCanary] = true
		case CategoryArtexAgent, CategoryAIPentestAgent:
			set[stageWebRecon] = true
		}
	}
	out := make([]killChainStage, 0, len(set))
	for sg := range set {
		out = append(out, sg)
	}
	return out
}
