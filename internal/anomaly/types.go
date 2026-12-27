package anomaly

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ThreatCategory classifies the anomaly class that can trigger autonomous Kyuu wakeup.
type ThreatCategory string

const (
	CategoryArtexAgent        ThreatCategory = "artex_agent"
	CategoryAIPentestAgent    ThreatCategory = "ai_pentest_agent"
	CategoryAutomatedScanner  ThreatCategory = "automated_scanner"
	CategoryExploitAttempt    ThreatCategory = "exploit_attempt"
	CategoryAuthBruteForce    ThreatCategory = "auth_bruteforce"
	CategoryCanaryIntrusion   ThreatCategory = "canary_intrusion"
	CategoryHostCompromise    ThreatCategory = "host_compromise"
	CategoryDistributedReplay ThreatCategory = "distributed_replay"
	CategoryEdgeCorrelated    ThreatCategory = "edge_waf_correlated"
	CategoryExternalSensor    ThreatCategory = "external_sensor"
)

// Valid reports whether c is a recognized ThreatCategory.
func (c ThreatCategory) Valid() bool {
	switch c {
	case CategoryArtexAgent, CategoryAIPentestAgent, CategoryAutomatedScanner,
		CategoryExploitAttempt, CategoryAuthBruteForce, CategoryCanaryIntrusion,
		CategoryHostCompromise, CategoryDistributedReplay, CategoryEdgeCorrelated,
		CategoryExternalSensor:
		return true
	default:
		return false
	}
}

// DetectionSource identifies the sensor or subsystem that produced an AnomalyEvent.
type DetectionSource string

const (
	SourceTarpit         DetectionSource = "tarpit"
	SourceTrapInternal   DetectionSource = "trap_internal"
	SourceTrapExternal   DetectionSource = "trap_external"
	SourceForensics      DetectionSource = "forensics"
	SourceAuditFinding   DetectionSource = "audit_finding"
	SourceCloudflareEdge DetectionSource = "cloudflare_edge"
	SourceAccessLog      DetectionSource = "access_log"
	SourceSSHLog         DetectionSource = "ssh_log"
	SourceWebhook        DetectionSource = "webhook"
	SourceManual         DetectionSource = "manual"
)

// AnomalyEvent is a normalized, sanitized anomaly observation from any KYUU sensor.
// All attacker-controlled strings (UserAgent, Path, Summary, Headers) are truncated and escaped.
type AnomalyEvent struct {
	ID                 string            `json:"id"`
	ObservedAt         time.Time         `json:"observed_at"`
	Source             DetectionSource   `json:"source"`
	Category           ThreatCategory    `json:"category"`
	Severity           core.RiskLevel    `json:"severity"`
	Confidence         int               `json:"confidence"` // 0..100
	SourceIP           string            `json:"source_ip,omitempty"`
	SourceCIDR         string            `json:"source_cidr,omitempty"`
	SourceVerified     bool              `json:"source_verified"`
	TargetID           string            `json:"target_id,omitempty"`
	ZoneID             string            `json:"zone_id,omitempty"`
	Hostname           string            `json:"hostname,omitempty"`
	Method             string            `json:"method,omitempty"`
	Path               string            `json:"path,omitempty"`
	UserAgent          string            `json:"user_agent,omitempty"`
	Signals            []string          `json:"signals,omitempty"`
	ProxyBypassHeaders []string          `json:"proxy_bypass_headers,omitempty"`
	MITRE              []string          `json:"mitre,omitempty"`
	Summary            string            `json:"summary"`
	Headers            map[string]string `json:"headers,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	RawEventID         string            `json:"raw_event_id,omitempty"`
	JA4                string            `json:"ja4,omitempty"` // TLS client fingerprint, when the source supplies it
	ASN                uint32            `json:"asn,omitempty"` // AS number of the source network, when the source supplies it
	AskFirst           core.AskReason    `json:"ask_first,omitempty"`
	Through            Through           `json:"through,omitempty"`
	Peer               string            `json:"peer,omitempty"` // the proxy that connected, when the line has it
}

// Through says which way a request to a site took when the firewall of the server cannot stop whoever sent it.
type Through string

const (
	ThroughHidden     Through = "hidden"     // through a proxy, whose address the log has in place of the client's
	ThroughCloudflare Through = "cloudflare" // through Cloudflare, and the log has the client
	ThroughProxy      Through = "proxy"      // through a proxy on another machine, and the log has the client
)

// AnomalyEvidenceBundle aggregates one or more coalesced AnomalyEvents into a bounded
// evidence package delivered to an auto-awakened Kyuu defense mission.
type AnomalyEvidenceBundle struct {
	BundleID           string         `json:"bundle_id"`
	Signature          string         `json:"signature"`
	Category           ThreatCategory `json:"category"`
	Severity           core.RiskLevel `json:"severity"`
	Confidence         int            `json:"confidence"`
	TargetID           string         `json:"target_id,omitempty"`
	ZoneID             string         `json:"zone_id,omitempty"`
	Hostname           string         `json:"hostname,omitempty"`
	SourceIPs          []string       `json:"source_ips,omitempty"`
	SourceCIDRs        []string       `json:"source_cidrs,omitempty"`
	SourceVerified     bool           `json:"source_verified"`
	UserAgents         []string       `json:"user_agents,omitempty"`
	Paths              []string       `json:"paths,omitempty"`
	Methods            []string       `json:"methods,omitempty"`
	Signals            []string       `json:"signals,omitempty"`
	ProxyBypassHeaders []string       `json:"proxy_bypass_headers,omitempty"`
	MITRE              []string       `json:"mitre,omitempty"`
	SampleCount        int            `json:"sample_count"`
	FirstSeen          time.Time      `json:"first_seen"`
	LastSeen           time.Time      `json:"last_seen"`
	Summary            string         `json:"summary"`
	Events             []AnomalyEvent `json:"events,omitempty"`
	// FollowUp marks another source of an attack that woke KYUU within the hour.
	FollowUp bool `json:"follow_up,omitempty"`
	// AskFirst is set if KYUU has to ask first about every event.
	AskFirst core.AskReason `json:"ask_first,omitempty"`
}

// WebhookAnomalyPayload is the strict JSON input schema accepted by POST /_kyuu/anomalies
// and `kyuu wake --anomaly-json`.
type WebhookAnomalyPayload struct {
	Category       string            `json:"category,omitempty"`
	Severity       string            `json:"severity,omitempty"`
	Confidence     int               `json:"confidence,omitempty"`
	SourceIP       string            `json:"source_ip,omitempty"`
	SourceCIDR     string            `json:"source_cidr,omitempty"`
	SourceVerified *bool             `json:"source_verified,omitempty"`
	TargetID       string            `json:"target_id,omitempty"`
	ZoneID         string            `json:"zone_id,omitempty"`
	Hostname       string            `json:"hostname,omitempty"`
	Method         string            `json:"method,omitempty"`
	Path           string            `json:"path,omitempty"`
	UserAgent      string            `json:"user_agent,omitempty"`
	PayloadSample  string            `json:"payload_sample,omitempty"`
	Signals        []string          `json:"signals,omitempty"`
	MITRE          []string          `json:"mitre,omitempty"`
	Summary        string            `json:"summary,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	ObservedAt     string            `json:"observed_at,omitempty"`
	JA4            string            `json:"ja4,omitempty"` // TLS client fingerprint, e.g. from cf.bot_management.ja4
	ASN            uint32            `json:"asn,omitempty"` // AS number of the source network, e.g. from ip.src.asnum
}

// WakePolicy governs threshold filtering, dedupe/cooldown, rate-limiting, and execution permissions.
type WakePolicy struct {
	Enabled                bool
	Mode                   string // observe | dry_run | approve_only | auto
	AllowWAFModify         bool
	AllowFirewallHotDeploy bool
	MinSeverity            core.RiskLevel
	MinConfidence          int
	Cooldown               time.Duration
	CoalesceWindow         time.Duration
	MaxWakesPerHour        int
	MaxConcurrent          int
	QueueSize              int
	MaxPendingGroups       int
	MaxCooldownEntries     int
	IgnoreCIDRs            []netip.Prefix
	TargetIDs              []string
	DefaultWAFAction       string
	WAFBackend             string
	DefaultTTL             time.Duration
	MaxTTL                 time.Duration
	MissionTokenBudget     int
}

// DefaultWakePolicy returns a safe disabled-by-default WakePolicy.
func DefaultWakePolicy() WakePolicy {
	return WakePolicy{
		Enabled:          false,
		Mode:             core.AutoDefenseModeObserve,
		MinSeverity:      core.DefaultAutoDefenseMinSeverity,
		MinConfidence:    core.DefaultAutoDefenseMinConfidence,
		Cooldown:         core.DefaultAutoDefenseCooldown,
		CoalesceWindow:   core.DefaultAutoDefenseCoalesceWindow,
		MaxWakesPerHour:  core.DefaultAutoDefenseMaxWakesPerHr,
		MaxConcurrent:    core.DefaultAutoDefenseMaxConcurrent,
		QueueSize:        32,
		DefaultWAFAction: core.DefaultAutoDefenseWAFAction,
		WAFBackend:       "auto",
		DefaultTTL:       core.DefaultAutoDefenseTTL,
		MaxTTL:           core.MaxAutoDefenseTTL,
	}
}

// PolicyFromConfig converts core.AutoDefenseConfig into a validated WakePolicy.
func PolicyFromConfig(cfg core.AutoDefenseConfig) (WakePolicy, error) {
	if err := cfg.Validate(); err != nil {
		return WakePolicy{}, err
	}
	mode, err := cfg.EffectiveMode()
	if err != nil {
		return WakePolicy{}, err
	}
	minSev, err := cfg.EffectiveMinSeverity()
	if err != nil {
		return WakePolicy{}, err
	}
	minConf, err := cfg.EffectiveMinConfidence()
	if err != nil {
		return WakePolicy{}, err
	}
	cooldown, coalesce, _, err := cfg.EffectiveTimings()
	if err != nil {
		return WakePolicy{}, err
	}
	maxHr, maxConc, err := cfg.EffectiveLimits()
	if err != nil {
		return WakePolicy{}, err
	}
	defTTL, maxTTL, err := cfg.EffectiveTTLs()
	if err != nil {
		return WakePolicy{}, err
	}
	wafAct, err := cfg.EffectiveWAFAction()
	if err != nil {
		return WakePolicy{}, err
	}
	wafBackend, err := cfg.EffectiveWAFBackend()
	if err != nil {
		return WakePolicy{}, err
	}
	ignore, err := cfg.ParsedIgnoreCIDRs()
	if err != nil {
		return WakePolicy{}, err
	}
	return WakePolicy{
		Enabled:                cfg.Enabled,
		Mode:                   mode,
		AllowWAFModify:         cfg.AllowWAFModify,
		AllowFirewallHotDeploy: cfg.AllowFirewallHotDeploy,
		MinSeverity:            minSev,
		MinConfidence:          minConf,
		Cooldown:               cooldown,
		CoalesceWindow:         coalesce,
		MaxWakesPerHour:        maxHr,
		MaxConcurrent:          maxConc,
		QueueSize:              32,
		IgnoreCIDRs:            ignore,
		TargetIDs:              append([]string(nil), cfg.TargetIDs...),
		DefaultWAFAction:       wafAct,
		WAFBackend:             wafBackend,
		DefaultTTL:             defTTL,
		MaxTTL:                 maxTTL,
		MissionTokenBudget:     cfg.MissionTokenBudget,
	}, nil
}

// WakeDecisionStatus describes how WakeController handled an incoming anomaly.
type WakeDecisionStatus string

const (
	DecisionScheduled           WakeDecisionStatus = "scheduled"
	DecisionCoalesced           WakeDecisionStatus = "coalesced"
	DecisionExecuted            WakeDecisionStatus = "executed"
	DecisionSuppressedDisabled  WakeDecisionStatus = "suppressed_disabled"
	DecisionSuppressedThreshold WakeDecisionStatus = "suppressed_threshold"
	DecisionSuppressedAllowlist WakeDecisionStatus = "suppressed_allowlist"
	DecisionSuppressedCooldown  WakeDecisionStatus = "suppressed_cooldown"
	DecisionSuppressedRateLimit WakeDecisionStatus = "suppressed_rate_limit"
	DecisionSuppressedQueueFull WakeDecisionStatus = "suppressed_queue_full"
	DecisionFailed              WakeDecisionStatus = "failed"
)

// WakeDecision is the immediate synchronous response from WakeController.Submit.
type WakeDecision struct {
	AnomalyID     string             `json:"anomaly_id"`
	BundleID      string             `json:"bundle_id,omitempty"`
	Signature     string             `json:"signature,omitempty"`
	Status        WakeDecisionStatus `json:"status"`
	WakeScheduled bool               `json:"wake_scheduled"`
	Reason        string             `json:"reason,omitempty"`
}

// WakeExecutionResult is returned by the WakeHandler after Kyuu's agent mission completes.
type WakeExecutionResult struct {
	MissionID       string `json:"mission_id,omitempty"`
	FinalMode       string `json:"final_mode,omitempty"`
	LLMUsed         bool   `json:"llm_used"`
	WAFActionsCount int    `json:"waf_actions_count"`
	FWActionsCount  int    `json:"firewall_actions_count"`
	// ActionStatuses counts the WAF and firewall actions by status: applied, already_active, pending_approval,
	// dry_run, rejected or failed.
	ActionStatuses   map[string]int `json:"action_statuses,omitempty"`
	AppliedRuleIDs   []string       `json:"applied_rule_ids,omitempty"`
	RollbackTokens   []string       `json:"rollback_tokens,omitempty"`
	Summary          string         `json:"summary,omitempty"`
	ForensicBundleID string         `json:"forensic_bundle_id,omitempty"`
}

// WakeRecord persists the audit outcome of a single wakeup or suppression in controller memory.
type WakeRecord struct {
	WakeID      string                `json:"wake_id"`
	Bundle      AnomalyEvidenceBundle `json:"bundle"`
	Status      WakeDecisionStatus    `json:"status"`
	Reason      string                `json:"reason,omitempty"`
	Result      *WakeExecutionResult  `json:"result,omitempty"`
	Error       string                `json:"error,omitempty"`
	TriggeredAt time.Time             `json:"triggered_at"`
	CompletedAt *time.Time            `json:"completed_at,omitempty"`
}

// Outcome states what a wake did, for a person. Status "executed" only says that the mission ran: its actions can all
// wait for approval. Without actions the outcome is no_action, and otherwise the distinct action statuses.
func (r WakeRecord) Outcome() string {
	if r.Status != DecisionExecuted || r.Result == nil {
		return string(r.Status)
	}
	var out []string
	for st, n := range r.Result.ActionStatuses {
		if n > 0 {
			out = append(out, st)
		}
	}
	if len(out) == 0 {
		if r.Result.WAFActionsCount+r.Result.FWActionsCount > 0 {
			return string(r.Status)
		}
		return "no_action"
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// ControllerStats reports bounded operational telemetry for GET /_kyuu/auto-defense/status.
type ControllerStats struct {
	Enabled             bool       `json:"enabled"`
	Mode                string     `json:"mode"`
	AllowWAFModify      bool       `json:"allow_waf_modify"`
	AllowFirewallDeploy bool       `json:"allow_firewall_hot_deploy"`
	EventsReceived      int64      `json:"events_received"`
	WakesTriggered      int64      `json:"wakes_triggered"`
	WakesCompleted      int64      `json:"wakes_completed"`
	WakesFailed         int64      `json:"wakes_failed"`
	SuppressedThreshold int64      `json:"suppressed_threshold"`
	SuppressedAllowlist int64      `json:"suppressed_allowlist"`
	SuppressedCooldown  int64      `json:"suppressed_cooldown"`
	SuppressedRateLimit int64      `json:"suppressed_rate_limit"`
	SuppressedQueueFull int64      `json:"suppressed_queue_full"`
	CoalescedEvents     int64      `json:"coalesced_events"`
	ActiveMissions      int        `json:"active_missions"`
	PendingCoalesced    int        `json:"pending_coalesced"`
	LastWakeAt          *time.Time `json:"last_wake_at,omitempty"`
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func dedupeSortedStrings(in []string, maxCount int) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	// Simple insertion sort to avoid extra imports when lists are tiny; sort.Strings used in detector.go.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	if maxCount > 0 && len(out) > maxCount {
		out = out[:maxCount]
	}
	return out
}

func normalizeSourceIP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "unknown") {
		return ""
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Zone() == "" {
		return addr.Unmap().String()
	}
	return ""
}

// soleClient names the client that all of the addresses belong to, or nothing if there are several.
func soleClient(ips []string) string {
	client := ""
	for _, ip := range ips {
		key := core.ClientKey(ip)
		if client != "" && key != client {
			return ""
		}
		client = key
	}
	return client
}

func normalizeSourceCIDR(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if p, err := core.ParseAddrOrPrefix(trimmed); err == nil {
		return p.String()
	}
	return ""
}

func sourceNetworkCIDR(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return ""
	}
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

func formatAnomalySummary(cat ThreatCategory, src, path string, signals []string) string {
	parts := []string{string(cat)}
	if src != "" {
		parts = append(parts, "src="+src)
	}
	if path != "" {
		parts = append(parts, "path="+core.SanitizeUntrustedText(path, 96))
	}
	if len(signals) > 0 {
		lim := len(signals)
		if lim > 4 {
			lim = 4
		}
		parts = append(parts, "signals="+strings.Join(signals[:lim], ","))
	}
	return core.SanitizeUntrustedText(fmt.Sprintf("Anomaly detected: %s", strings.Join(parts, " · ")), 240)
}
