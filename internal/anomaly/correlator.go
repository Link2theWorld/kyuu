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

type sourceChainState struct {
	sourceIP   string
	stageTimes map[killChainStage]time.Time
	signals    map[string]time.Time
	lastSeen   time.Time
	lruElem    *list.Element
}

// MultiStageCorrelator correlates low-and-slow cross-port and multi-stage probing activity
// (e.g., SSH preauth/backoff -> web vhost/credential/method sweeps -> API schema fuzz / captcha OCR / exploit)
// per source IP over a bounded 2-hour LRU window.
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
// probes from the same IP immediately trigger cross-port multi_port_stage_progression even if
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
	st.stageTimes[stageSSHProbe] = ts
	st.lastSeen = ts
	for _, s := range signals {
		if s != "" && len(st.signals) < 32 {
			st.signals[s] = ts
		}
	}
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
	st, ok := c.sources[ip]
	if !ok {
		return false
	}
	c.pruneStateLocked(st, now)
	_, hasRecon := st.stageTimes[stageWebRecon]
	_, hasAPI := st.stageTimes[stageAPIAuthFuzz]
	_, hasExp := st.stageTimes[stageExploitOrCanary]
	return hasRecon || hasAPI || hasExp
}

// Correlate records ev's stages in the per-source 2-hour chain state and enriches/escalates ev
// whenever the source IP progresses across >= 2 distinct stages (including cross-port SSH -> web/API).
func (c *MultiStageCorrelator) Correlate(ev AnomalyEvent) AnomalyEvent {
	ip := normalizeSourceIP(ev.SourceIP)
	if ip == "" {
		return ev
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
	for _, sg := range stages {
		st.stageTimes[sg] = now
	}
	st.lastSeen = now
	for _, sig := range ev.Signals {
		if sig != "" && len(st.signals) < 32 {
			st.signals[sig] = now
		}
	}

	stageCount := len(st.stageTimes)
	_, hasSSH := st.stageTimes[stageSSHProbe]
	_, hasRecon := st.stageTimes[stageWebRecon]
	_, hasAPI := st.stageTimes[stageAPIAuthFuzz]
	_, hasExp := st.stageTimes[stageExploitOrCanary]
	hasWebOrAPI := hasRecon || hasAPI || hasExp

	accumulatedSignals := make([]string, 0, len(st.signals)+len(ev.Signals)+2)
	for sig := range st.signals {
		accumulatedSignals = append(accumulatedSignals, sig)
	}
	c.mu.Unlock()

	if stageCount < 2 {
		return ev
	}

	// Cross-port or multi-stage progression detected: enrich signals, severity, confidence, and category.
	out := ev
	extraSignals := append(append([]string(nil), ev.Signals...), accumulatedSignals...)
	if hasSSH && hasWebOrAPI {
		extraSignals = append(extraSignals, "multi_port_stage_progression")
	} else {
		extraSignals = append(extraSignals, "multi_stage_ai_campaign")
	}
	out.Signals = dedupeSortedStrings(extraSignals, 24)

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
	out.Summary = formatAnomalySummary(out.Category, ip, out.Path, out.Signals)
	return out
}

func (c *MultiStageCorrelator) getOrCreateLocked(ip string, now time.Time) *sourceChainState {
	if existing, ok := c.sources[ip]; ok {
		c.lru.MoveToFront(existing.lruElem)
		return existing
	}
	if len(c.sources) >= c.maxSources {
		if tail := c.lru.Back(); tail != nil {
			evicted := tail.Value.(*sourceChainState)
			c.lru.Remove(tail)
			delete(c.sources, evicted.sourceIP)
		}
	}
	st := &sourceChainState{
		sourceIP:   ip,
		stageTimes: make(map[killChainStage]time.Time, 4),
		signals:    make(map[string]time.Time, 8),
		lastSeen:   now,
	}
	st.lruElem = c.lru.PushFront(st)
	c.sources[ip] = st
	return st
}

func (c *MultiStageCorrelator) pruneStateLocked(st *sourceChainState, now time.Time) {
	cutoff := now.Add(-c.window)
	for sg, ts := range st.stageTimes {
		if ts.Before(cutoff) {
			delete(st.stageTimes, sg)
		}
	}
	for sig, ts := range st.signals {
		if ts.Before(cutoff) {
			delete(st.signals, sig)
		}
	}
}

func classifyEventStages(ev AnomalyEvent) []killChainStage {
	set := make(map[killChainStage]bool)
	if ev.Source == SourceSSHLog {
		set[stageSSHProbe] = true
	}
	for _, s := range ev.Signals {
		switch s {
		case "ssh_preauth_probe", "ssh_auth_bruteforce", "ssh_adaptive_backoff", "ssh_banner_probe":
			set[stageSSHProbe] = true
		case "vhost_header_enumeration", "proxy_bypass_header_probe", "credential_bridge_path_hunt",
			"low_and_slow_enum", "http_method_matrix_probe", "sequential_discovery_chain",
			"ai_api_discovery", "high_rate_recon_burst", "adaptive_backoff_cadence":
			set[stageWebRecon] = true
		case "cross_content_type_schema_fuzz", "captcha_ocr_burst", "auth_bruteforce_burst",
			"jwt_alg_none_probe", "tool_parameter_fuzzing", "json_error_recovery_retry",
			"graphql_introspection", "decoy_cursor_traversal", "mfa_challenge_followup":
			set[stageAPIAuthFuzz] = true
		case "exploit_payload_detected", "internal_canary_triggered", "external_decoy_value_used",
			"active_host_compromise", "oob_exfiltration_endpoint":
			set[stageExploitOrCanary] = true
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
