package core

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// AutoDefense modes controlling how Kyuu reacts when woken by an anomaly.
const (
	AutoDefenseModeObserve     = "observe"
	AutoDefenseModeDryRun      = "dry_run"
	AutoDefenseModeApproveOnly = "approve_only"
	AutoDefenseModeAuto        = "auto"
)

// AutoDefense defaults and hard safety bounds.
const (
	DefaultAutoDefenseMinSeverity    = RiskHigh
	DefaultAutoDefenseMinConfidence  = 65
	DefaultAutoDefenseCooldown       = 5 * time.Minute
	DefaultAutoDefenseCoalesceWindow = 10 * time.Second
	DefaultAutoDefenseMaxWakesPerHr  = 12
	DefaultAutoDefenseMaxConcurrent  = 2
	DefaultAutoDefenseTTL            = 24 * time.Hour
	MaxAutoDefenseTTL                = 168 * time.Hour
	DefaultAutoDefenseTarpitPoll     = 5 * time.Second
	DefaultAutoDefenseWAFAction      = "managed_challenge"
)

// AutoDefenseConfig configures anomaly-triggered autonomous Kyuu wakeup and
// policy-gated WAF modification / firewall hot-deployment.
// Defaults live in accessors so zero-valued configs round-trip without adding this section.
type AutoDefenseConfig struct {
	Enabled                bool     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Mode                   string   `json:"mode,omitempty" yaml:"mode,omitempty"` // observe | dry_run | approve_only | auto
	AllowWAFModify         bool     `json:"allow_waf_modify,omitempty" yaml:"allow_waf_modify,omitempty"`
	AllowFirewallHotDeploy bool     `json:"allow_firewall_hot_deploy,omitempty" yaml:"allow_firewall_hot_deploy,omitempty"`
	MinSeverity            string   `json:"min_severity,omitempty" yaml:"min_severity,omitempty"` // MEDIUM | HIGH | CRITICAL | INTRUSION
	MinConfidence          int      `json:"min_confidence,omitempty" yaml:"min_confidence,omitempty"`
	Cooldown               string   `json:"cooldown,omitempty" yaml:"cooldown,omitempty"`
	CoalesceWindow         string   `json:"coalesce_window,omitempty" yaml:"coalesce_window,omitempty"`
	MaxWakesPerHour        int      `json:"max_wakes_per_hour,omitempty" yaml:"max_wakes_per_hour,omitempty"`
	MaxConcurrent          int      `json:"max_concurrent,omitempty" yaml:"max_concurrent,omitempty"`
	DefaultTTL             string   `json:"default_ttl,omitempty" yaml:"default_ttl,omitempty"`
	MaxTTL                 string   `json:"max_ttl,omitempty" yaml:"max_ttl,omitempty"`
	WAFDefaultAction       string   `json:"waf_default_action,omitempty" yaml:"waf_default_action,omitempty"` // managed_challenge | js_challenge | block | rate_limit | log
	WAFBackend             string   `json:"waf_backend,omitempty" yaml:"waf_backend,omitempty"`               // auto | cloudflare | local_nginx | local_caddy
	TarpitSnapshotPath     string   `json:"tarpit_snapshot_path,omitempty" yaml:"tarpit_snapshot_path,omitempty"`
	TarpitPollInterval     string   `json:"tarpit_poll_interval,omitempty" yaml:"tarpit_poll_interval,omitempty"`
	AccessLogPaths         []string `json:"access_log_paths,omitempty" yaml:"access_log_paths,omitempty"`
	SSHLogPaths            []string `json:"ssh_log_paths,omitempty" yaml:"ssh_log_paths,omitempty"`
	LogPollInterval        string   `json:"log_poll_interval,omitempty" yaml:"log_poll_interval,omitempty"`
	WebhookEnabled         bool     `json:"webhook_enabled,omitempty" yaml:"webhook_enabled,omitempty"`
	WebhookSecretVaultRef  string   `json:"webhook_secret_vault_ref,omitempty" yaml:"webhook_secret_vault_ref,omitempty"`
	TargetIDs              []string `json:"target_ids,omitempty" yaml:"target_ids,omitempty"`
	IgnoreCIDRs            []string `json:"ignore_cidrs,omitempty" yaml:"ignore_cidrs,omitempty"`
	MissionTokenBudget     int      `json:"mission_token_budget,omitempty" yaml:"mission_token_budget,omitempty"`
}

// Configured reports whether any auto_defense option is explicitly populated.
func (a AutoDefenseConfig) Configured() bool {
	return a.Enabled || strings.TrimSpace(a.Mode) != "" || a.AllowWAFModify || a.AllowFirewallHotDeploy ||
		strings.TrimSpace(a.MinSeverity) != "" || a.MinConfidence != 0 ||
		strings.TrimSpace(a.Cooldown) != "" || strings.TrimSpace(a.CoalesceWindow) != "" ||
		a.MaxWakesPerHour != 0 || a.MaxConcurrent != 0 ||
		strings.TrimSpace(a.DefaultTTL) != "" || strings.TrimSpace(a.MaxTTL) != "" ||
		strings.TrimSpace(a.WAFDefaultAction) != "" || strings.TrimSpace(a.WAFBackend) != "" ||
		strings.TrimSpace(a.TarpitSnapshotPath) != "" || strings.TrimSpace(a.TarpitPollInterval) != "" ||
		len(a.AccessLogPaths) > 0 || len(a.SSHLogPaths) > 0 || strings.TrimSpace(a.LogPollInterval) != "" ||
		a.WebhookEnabled || strings.TrimSpace(a.WebhookSecretVaultRef) != "" ||
		len(a.TargetIDs) > 0 || len(a.IgnoreCIDRs) > 0 || a.MissionTokenBudget != 0
}

// NormalizeAutoDefenseMode maps accepted mode spellings to observe, dry_run, approve_only, or auto.
func NormalizeAutoDefenseMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "observe", "off":
		return AutoDefenseModeObserve, nil
	case "dry_run", "dry-run", "dryrun":
		return AutoDefenseModeDryRun, nil
	case "approve_only", "approve-only", "approve":
		return AutoDefenseModeApproveOnly, nil
	case "auto", "active", "enforce":
		return AutoDefenseModeAuto, nil
	default:
		return "", fmt.Errorf("core: auto_defense.mode %q must be observe, dry_run, approve_only, or auto", raw)
	}
}

// EffectiveMode returns the normalized mode, defaulting safely to observe.
func (a AutoDefenseConfig) EffectiveMode() (string, error) {
	return NormalizeAutoDefenseMode(a.Mode)
}

// EffectiveMinSeverity returns the minimum RiskLevel threshold required to wake Kyuu.
func (a AutoDefenseConfig) EffectiveMinSeverity() (RiskLevel, error) {
	raw := strings.ToUpper(strings.TrimSpace(a.MinSeverity))
	if raw == "" {
		return DefaultAutoDefenseMinSeverity, nil
	}
	lvl := RiskLevel(raw)
	switch lvl {
	case RiskLow, RiskMedium, RiskHigh, RiskCritical, RiskIntrusion:
		return lvl, nil
	default:
		return "", fmt.Errorf("core: auto_defense.min_severity %q must be LOW, MEDIUM, HIGH, CRITICAL, or INTRUSION", a.MinSeverity)
	}
}

// EffectiveMinConfidence returns the minimum anomaly confidence score (1..100).
func (a AutoDefenseConfig) EffectiveMinConfidence() (int, error) {
	if a.MinConfidence == 0 {
		return DefaultAutoDefenseMinConfidence, nil
	}
	if a.MinConfidence < 1 || a.MinConfidence > 100 {
		return 0, fmt.Errorf("core: auto_defense.min_confidence %d must be between 1 and 100", a.MinConfidence)
	}
	return a.MinConfidence, nil
}

// EffectiveWAFAction returns the normalized default WAF action for agent-authored rules.
func (a AutoDefenseConfig) EffectiveWAFAction() (string, error) {
	act := strings.ToLower(strings.TrimSpace(a.WAFDefaultAction))
	if act == "" {
		return DefaultAutoDefenseWAFAction, nil
	}
	switch act {
	case "managed_challenge", "js_challenge", "block", "rate_limit", "log":
		return act, nil
	default:
		return "", fmt.Errorf("core: auto_defense.waf_default_action %q must be managed_challenge, js_challenge, block, rate_limit, or log", a.WAFDefaultAction)
	}
}

// EffectiveWAFBackend returns the normalized WAF backend selector.
func (a AutoDefenseConfig) EffectiveWAFBackend() (string, error) {
	b := strings.ToLower(strings.TrimSpace(a.WAFBackend))
	switch b {
	case "", "auto":
		return "auto", nil
	case "cloudflare":
		return "cloudflare", nil
	case "local_nginx", "nginx":
		return "local_nginx", nil
	case "local_caddy", "caddy":
		return "local_caddy", nil
	default:
		return "", fmt.Errorf("core: auto_defense.waf_backend %q must be auto, cloudflare, local_nginx, or local_caddy", a.WAFBackend)
	}
}

// EffectiveTTLs returns default_ttl and max_ttl bounded by MaxAutoDefenseTTL (168h).
func (a AutoDefenseConfig) EffectiveTTLs() (defTTL, maxTTL time.Duration, err error) {
	maxTTL = MaxAutoDefenseTTL
	if raw := strings.TrimSpace(a.MaxTTL); raw != "" {
		d, perr := ParseEnforcementDuration(raw)
		if perr != nil || d <= 0 || d > MaxAutoDefenseTTL {
			return 0, 0, fmt.Errorf("core: auto_defense.max_ttl %q must be a positive duration of at most 168h", raw)
		}
		maxTTL = d
	}
	defTTL = DefaultAutoDefenseTTL
	if raw := strings.TrimSpace(a.DefaultTTL); raw != "" {
		d, perr := ParseEnforcementDuration(raw)
		if perr != nil || d <= 0 {
			return 0, 0, fmt.Errorf("core: auto_defense.default_ttl %q must be a positive duration", raw)
		}
		defTTL = d
	}
	if defTTL > maxTTL {
		return 0, 0, fmt.Errorf("core: auto_defense.default_ttl %s exceeds max_ttl %s", defTTL, maxTTL)
	}
	return defTTL, maxTTL, nil
}

// EffectiveTimings returns cooldown, coalesce_window, and tarpit_poll_interval with defaults applied.
func (a AutoDefenseConfig) EffectiveTimings() (cooldown, coalesce, poll time.Duration, err error) {
	cooldown = DefaultAutoDefenseCooldown
	if raw := strings.TrimSpace(a.Cooldown); raw != "" {
		d, perr := ParseEnforcementDuration(raw)
		if perr != nil || d < 0 || d > 24*time.Hour {
			return 0, 0, 0, fmt.Errorf("core: auto_defense.cooldown %q must be between 0s and 24h", raw)
		}
		cooldown = d
	}
	coalesce = DefaultAutoDefenseCoalesceWindow
	if raw := strings.TrimSpace(a.CoalesceWindow); raw != "" {
		d, perr := time.ParseDuration(raw)
		if perr != nil || d < 0 || d > 10*time.Minute {
			return 0, 0, 0, fmt.Errorf("core: auto_defense.coalesce_window %q must be between 0s and 10m", raw)
		}
		coalesce = d
	}
	poll = DefaultAutoDefenseTarpitPoll
	if raw := strings.TrimSpace(a.TarpitPollInterval); raw != "" {
		d, perr := time.ParseDuration(raw)
		if perr != nil || d < time.Second || d > time.Hour {
			return 0, 0, 0, fmt.Errorf("core: auto_defense.tarpit_poll_interval %q must be between 1s and 1h", raw)
		}
		poll = d
	}
	return cooldown, coalesce, poll, nil
}

// EffectiveLogPollInterval returns the polling interval for production access/SSH log tailing (default 5s, 1s..1h).
func (a AutoDefenseConfig) EffectiveLogPollInterval() (time.Duration, error) {
	raw := strings.TrimSpace(a.LogPollInterval)
	if raw == "" {
		return DefaultAutoDefenseTarpitPoll, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Second || d > time.Hour {
		return 0, fmt.Errorf("core: auto_defense.log_poll_interval %q must be between 1s and 1h", raw)
	}
	return d, nil
}

func validateAutoDefenseLogPath(field string, idx int, raw string) error {
	p := strings.TrimSpace(raw)
	if p == "" {
		return fmt.Errorf("core: auto_defense.%s[%d] cannot be empty", field, idx)
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "\x00\r\n\t;|&$`'\"\\") {
		return fmt.Errorf("core: auto_defense.%s[%d] %q contains forbidden path characters", field, idx, p)
	}
	return nil
}

// EffectiveLimits returns max_wakes_per_hour and max_concurrent with safe defaults.
func (a AutoDefenseConfig) EffectiveLimits() (maxPerHour, maxConcurrent int, err error) {
	maxPerHour = DefaultAutoDefenseMaxWakesPerHr
	if a.MaxWakesPerHour < 0 || a.MaxWakesPerHour > 1000 {
		return 0, 0, fmt.Errorf("core: auto_defense.max_wakes_per_hour %d must be between 0 and 1000", a.MaxWakesPerHour)
	}
	if a.MaxWakesPerHour > 0 {
		maxPerHour = a.MaxWakesPerHour
	}
	maxConcurrent = DefaultAutoDefenseMaxConcurrent
	if a.MaxConcurrent < 0 || a.MaxConcurrent > 16 {
		return 0, 0, fmt.Errorf("core: auto_defense.max_concurrent %d must be between 0 and 16", a.MaxConcurrent)
	}
	if a.MaxConcurrent > 0 {
		maxConcurrent = a.MaxConcurrent
	}
	return maxPerHour, maxConcurrent, nil
}

// ParsedIgnoreCIDRs parses auto_defense.ignore_cidrs into canonical prefixes.
func (a AutoDefenseConfig) ParsedIgnoreCIDRs() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(a.IgnoreCIDRs))
	for i, raw := range a.IgnoreCIDRs {
		p, err := ParseAddrOrPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("core: auto_defense.ignore_cidrs[%d] %q: %w", i, raw, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// TrustedCIDRs returns the own addresses of both lists, enforcement.allow_cidrs first. KYUU never blocks them.
func (c *Config) TrustedCIDRs() ([]netip.Prefix, error) {
	allow, err := c.Enforcement.ParsedAllowCIDRs()
	if err != nil {
		return nil, err
	}
	ignore, err := c.AutoDefense.ParsedIgnoreCIDRs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, p := range append(allow, ignore...) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// Validate checks all auto_defense configuration invariants.
func (a AutoDefenseConfig) Validate() error {
	if _, err := a.EffectiveMode(); err != nil {
		return err
	}
	if _, err := a.EffectiveMinSeverity(); err != nil {
		return err
	}
	if _, err := a.EffectiveMinConfidence(); err != nil {
		return err
	}
	if _, err := a.EffectiveWAFAction(); err != nil {
		return err
	}
	if _, err := a.EffectiveWAFBackend(); err != nil {
		return err
	}
	if _, _, err := a.EffectiveTTLs(); err != nil {
		return err
	}
	if _, _, _, err := a.EffectiveTimings(); err != nil {
		return err
	}
	if _, err := a.EffectiveLogPollInterval(); err != nil {
		return err
	}
	for i, p := range a.AccessLogPaths {
		if err := validateAutoDefenseLogPath("access_log_paths", i, p); err != nil {
			return err
		}
	}
	for i, p := range a.SSHLogPaths {
		if err := validateAutoDefenseLogPath("ssh_log_paths", i, p); err != nil {
			return err
		}
	}
	if _, _, err := a.EffectiveLimits(); err != nil {
		return err
	}
	if _, err := a.ParsedIgnoreCIDRs(); err != nil {
		return err
	}
	if a.MissionTokenBudget < 0 {
		return fmt.Errorf("core: auto_defense.mission_token_budget must be non-negative, got %d", a.MissionTokenBudget)
	}
	if looksLikeInlineSecret(a.WebhookSecretVaultRef) {
		return fmt.Errorf("core: auto_defense.webhook_secret_vault_ref must be a vault key name, not a plaintext secret")
	}
	return nil
}
