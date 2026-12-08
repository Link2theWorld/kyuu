package core

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultRetentionDays is the default 90-day retention period for attacker data, facts, and events (PRD 5.3).
const DefaultRetentionDays = 90

// ExternalViewMode controls optional external reachability verification (PRD Module 1 & 5.3).
type ExternalViewMode string

const (
	ExternalViewNone             ExternalViewMode = "none"
	ExternalViewShodanInternetDB ExternalViewMode = "shodan_internetdb"
	ExternalViewExternalProbe    ExternalViewMode = "external_probe"
	ExternalViewBoth             ExternalViewMode = "both"
)

// Valid reports whether m is a supported external view mode.
func (m ExternalViewMode) Valid() bool {
	switch m {
	case ExternalViewNone, ExternalViewShodanInternetDB, ExternalViewExternalProbe, ExternalViewBoth:
		return true
	default:
		return false
	}
}

// ExternalViewOption describes each external verification option and its factual tradeoffs (PRD 11.9).
type ExternalViewOption struct {
	Mode      ExternalViewMode `json:"mode" yaml:"mode"`
	Tradeoffs string           `json:"tradeoffs" yaml:"tradeoffs"`
}

// ExternalViewTradeoffs returns factual cost summaries for wizard selection per PRD 11.9.
func ExternalViewTradeoffs() []ExternalViewOption {
	return []ExternalViewOption{
		{
			Mode:      ExternalViewNone,
			Tradeoffs: "Disabled · local socket and firewall inference only",
		},
		{
			Mode:      ExternalViewShodanInternetDB,
			Tradeoffs: "Shodan InternetDB · non-commercial · weekly · sends IP",
		},
		{
			Mode:      ExternalViewExternalProbe,
			Tradeoffs: "External probe · real-time · private · requires second host",
		},
	}
}

// TargetType indicates how KYUU reads facts from a target.
type TargetType string

const (
	TargetTypeSSH     TargetType = "ssh"
	TargetTypeLocal   TargetType = "local"
	TargetTypeFixture TargetType = "fixture"
)

// TargetConfig configures a single monitored host, container proxy, or local fixture directory.
// Credentials (such as SSH private keys) are referenced via PrivateKeyVaultRef and stored only in the encrypted Vault.
type TargetConfig struct {
	ID                 string     `json:"id" yaml:"id"`
	Name               string     `json:"name,omitempty" yaml:"name,omitempty"`
	Type               TargetType `json:"type" yaml:"type"`
	Host               string     `json:"host,omitempty" yaml:"host,omitempty"`
	PublicIP           string     `json:"public_ip,omitempty" yaml:"public_ip,omitempty"`
	SSHUser            string     `json:"ssh_user,omitempty" yaml:"ssh_user,omitempty"`
	SSHPort            int        `json:"ssh_port,omitempty" yaml:"ssh_port,omitempty"`
	PrivateKeyVaultRef string     `json:"private_key_vault_ref,omitempty" yaml:"private_key_vault_ref,omitempty"`
	KnownHostsPath     string     `json:"known_hosts_path,omitempty" yaml:"known_hosts_path,omitempty"`
	DockerProxyURL     string     `json:"docker_proxy_url,omitempty" yaml:"docker_proxy_url,omitempty"`
	LocalRoot          string     `json:"local_root,omitempty" yaml:"local_root,omitempty"`
	FixturePath        string     `json:"fixture_path,omitempty" yaml:"fixture_path,omitempty"`
	RepoPaths          []string   `json:"repo_paths,omitempty" yaml:"repo_paths,omitempty"`
	ComposePaths       []string   `json:"compose_paths,omitempty" yaml:"compose_paths,omitempty"`
	ProxyConfigPaths   []string   `json:"proxy_config_paths,omitempty" yaml:"proxy_config_paths,omitempty"`
}

// TrustConfig lists registered human identities for orphan SSH public key detection (PRD Module 2).
type TrustConfig struct {
	GitHubUsers               []string `json:"github_users,omitempty" yaml:"github_users,omitempty"`
	TrustedSSHKeyFingerprints []string `json:"trusted_ssh_key_fingerprints,omitempty" yaml:"trusted_ssh_key_fingerprints,omitempty"`
	TrustedSSHPublicKeys      []string `json:"trusted_ssh_public_keys,omitempty" yaml:"trusted_ssh_public_keys,omitempty"`
}

// ExternalViewConfig configures optional external reachability verification.
// Defaults strictly to ExternalViewNone unless explicitly chosen by the user.
type ExternalViewConfig struct {
	Mode                ExternalViewMode   `json:"mode" yaml:"mode"`
	Modes               []ExternalViewMode `json:"modes,omitempty" yaml:"modes,omitempty"`
	ShodanBaseURL       string             `json:"shodan_base_url,omitempty" yaml:"shodan_base_url,omitempty"`
	ProbeEndpoint       string             `json:"probe_endpoint,omitempty" yaml:"probe_endpoint,omitempty"`
	ProbeAuthVaultRef   string             `json:"probe_auth_vault_ref,omitempty" yaml:"probe_auth_vault_ref,omitempty"`
	ProbeTimeoutSeconds int                `json:"probe_timeout_seconds,omitempty" yaml:"probe_timeout_seconds,omitempty"`
}

// ShodanEnabled reports whether Shodan InternetDB verification was explicitly selected.
func (e ExternalViewConfig) ShodanEnabled() bool {
	if e.Mode == ExternalViewShodanInternetDB || e.Mode == ExternalViewBoth {
		return true
	}
	for _, m := range e.Modes {
		if m == ExternalViewShodanInternetDB || m == ExternalViewBoth {
			return true
		}
	}
	return false
}

// ExternalProbeEnabled reports whether user-operated external TCP probing was explicitly selected.
func (e ExternalViewConfig) ExternalProbeEnabled() bool {
	if e.Mode == ExternalViewExternalProbe || e.Mode == ExternalViewBoth {
		return true
	}
	for _, m := range e.Modes {
		if m == ExternalViewExternalProbe || m == ExternalViewBoth {
			return true
		}
	}
	return false
}

// LLMConfig governs optional LLM explanation generation and token budget limits (PRD 5.1 & Module 6).
type LLMConfig struct {
	Provider           string `json:"provider" yaml:"provider"`
	BaseURL            string `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	Model              string `json:"model,omitempty" yaml:"model,omitempty"`
	APIKeyVaultRef     string `json:"api_key_vault_ref,omitempty" yaml:"api_key_vault_ref,omitempty"`
	NoLLM              bool   `json:"no_llm" yaml:"no_llm"`
	DailyTokenBudget   int    `json:"daily_token_budget" yaml:"daily_token_budget"`
	MonthlyTokenBudget int    `json:"monthly_token_budget" yaml:"monthly_token_budget"`
}

// Enabled reports whether LLM explanation calls are permitted by configuration.
func (l LLMConfig) Enabled() bool {
	return !l.NoLLM && l.Provider != "" && l.Provider != "none"
}

// NotifierChannelConfig configures one notification or ticketing destination.
// Secret webhooks, bot tokens, or API tokens are stored in Vault and referenced via SecretVaultRef.
type NotifierChannelConfig struct {
	ID             string            `json:"id" yaml:"id"`
	Type           string            `json:"type" yaml:"type"`
	Enabled        bool              `json:"enabled" yaml:"enabled"`
	MinimalDetail  *bool             `json:"minimal_detail,omitempty" yaml:"minimal_detail,omitempty"`
	Endpoint       string            `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	SecretVaultRef string            `json:"secret_vault_ref,omitempty" yaml:"secret_vault_ref,omitempty"`
	Options        map[string]string `json:"options,omitempty" yaml:"options,omitempty"`
}

// EffectiveMinimalDetail resolves per-channel minimal_detail override against global NotifiersConfig.
func (c NotifierChannelConfig) EffectiveMinimalDetail(global bool) bool {
	if c.MinimalDetail != nil {
		return *c.MinimalDetail
	}
	return global
}

// NotifiersConfig holds global notification privacy controls and configured channels (PRD 3.1 & 6.4).
type NotifiersConfig struct {
	MinimalDetail bool                    `json:"minimal_detail" yaml:"minimal_detail"`
	Channels      []NotifierChannelConfig `json:"channels,omitempty" yaml:"channels,omitempty"`
}

// ServeConfig configures the background `kyuu serve` daemon and canary callback listener.
type ServeConfig struct {
	ListenAddr         string `json:"listen_addr" yaml:"listen_addr"`
	AuditInterval      string `json:"audit_interval" yaml:"audit_interval"`
	CanaryCallbackURL  string `json:"canary_callback_url,omitempty" yaml:"canary_callback_url,omitempty"`
	CanaryHMACVaultRef string `json:"canary_hmac_vault_ref,omitempty" yaml:"canary_hmac_vault_ref,omitempty"`
}

// StorageConfig configures local SQLite, encrypted Vault, Audit Ledger, and retention policy.
type StorageConfig struct {
	DBPath        string `json:"db_path" yaml:"db_path"`
	VaultPath     string `json:"vault_path" yaml:"vault_path"`
	LedgerPath    string `json:"ledger_path" yaml:"ledger_path"`
	IntelDir      string `json:"intel_dir,omitempty" yaml:"intel_dir,omitempty"`
	RetentionDays int    `json:"retention_days" yaml:"retention_days"`
}

// Config is the root KYUU configuration model.
type Config struct {
	Targets      []TargetConfig     `json:"targets,omitempty" yaml:"targets,omitempty"`
	Trust        TrustConfig        `json:"trust" yaml:"trust"`
	ExternalView ExternalViewConfig `json:"external_view" yaml:"external_view"`
	LLM          LLMConfig          `json:"llm" yaml:"llm"`
	Notifiers    NotifiersConfig    `json:"notifiers" yaml:"notifiers"`
	Serve        ServeConfig        `json:"serve" yaml:"serve"`
	Storage      StorageConfig      `json:"storage" yaml:"storage"`
}

// DefaultConfig returns a safe baseline Config adhering to all PRD defaults:
// ExternalView = none, RetentionDays = 90, restricted SSH user "kyuu-ro".
func DefaultConfig() Config {
	return Config{
		ExternalView: ExternalViewConfig{
			Mode:                ExternalViewNone,
			ShodanBaseURL:       "https://internetdb.shodan.io",
			ProbeTimeoutSeconds: 5,
		},
		LLM: LLMConfig{
			Provider:           "none",
			NoLLM:              true,
			DailyTokenBudget:   100_000,
			MonthlyTokenBudget: 1_500_000,
		},
		Notifiers: NotifiersConfig{
			MinimalDetail: false,
		},
		Serve: ServeConfig{
			ListenAddr:    "127.0.0.1:8787",
			AuditInterval: "168h",
		},
		Storage: StorageConfig{
			DBPath:        ".kyuu/kyuu.db",
			VaultPath:     ".kyuu/vault.enc",
			LedgerPath:    ".kyuu/audit_ledger.jsonl",
			RetentionDays: DefaultRetentionDays,
		},
	}
}

// ApplyDefaults fills missing zero-value fields with safe defaults without overriding explicit choices.
func (c *Config) ApplyDefaults() {
	if c.ExternalView.Mode == "" {
		c.ExternalView.Mode = ExternalViewNone
	}
	if c.ExternalView.ShodanBaseURL == "" {
		c.ExternalView.ShodanBaseURL = "https://internetdb.shodan.io"
	}
	if c.ExternalView.ProbeTimeoutSeconds <= 0 {
		c.ExternalView.ProbeTimeoutSeconds = 5
	}
	if c.LLM.Provider == "" {
		c.LLM.Provider = "none"
	}
	if c.LLM.DailyTokenBudget < 0 {
		c.LLM.DailyTokenBudget = 0
	}
	if c.LLM.MonthlyTokenBudget < 0 {
		c.LLM.MonthlyTokenBudget = 0
	}
	if c.Serve.ListenAddr == "" {
		c.Serve.ListenAddr = "127.0.0.1:8787"
	}
	if c.Serve.AuditInterval == "" {
		c.Serve.AuditInterval = "168h"
	}
	if c.Storage.DBPath == "" {
		c.Storage.DBPath = ".kyuu/kyuu.db"
	}
	if c.Storage.VaultPath == "" {
		c.Storage.VaultPath = ".kyuu/vault.enc"
	}
	if c.Storage.LedgerPath == "" {
		c.Storage.LedgerPath = ".kyuu/audit_ledger.jsonl"
	}
	if c.Storage.RetentionDays <= 0 {
		c.Storage.RetentionDays = DefaultRetentionDays
	}
	for i := range c.Targets {
		if c.Targets[i].Type == "" {
			if c.Targets[i].FixturePath != "" {
				c.Targets[i].Type = TargetTypeFixture
			} else if c.Targets[i].LocalRoot != "" {
				c.Targets[i].Type = TargetTypeLocal
			} else {
				c.Targets[i].Type = TargetTypeSSH
			}
		}
		if c.Targets[i].Type == TargetTypeSSH {
			if c.Targets[i].SSHUser == "" {
				c.Targets[i].SSHUser = "kyuu-ro"
			}
			if c.Targets[i].SSHPort <= 0 {
				c.Targets[i].SSHPort = 22
			}
		}
	}
}

func looksLikeInlineSecret(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		return true
	}
	return containsRawSecretPattern(trimmed)
}

// Validate checks configuration invariants and guards against raw credentials placed in vault-ref fields.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("core: nil config")
	}
	mode := c.ExternalView.Mode
	if mode == "" {
		mode = ExternalViewNone
	}
	if !mode.Valid() {
		return fmt.Errorf("core: invalid external_view.mode %q", c.ExternalView.Mode)
	}
	for _, m := range c.ExternalView.Modes {
		if !m.Valid() {
			return fmt.Errorf("core: invalid external_view.modes entry %q", m)
		}
	}
	if c.Storage.RetentionDays < 0 {
		return fmt.Errorf("core: storage.retention_days must be positive, got %d", c.Storage.RetentionDays)
	}
	if looksLikeInlineSecret(c.LLM.APIKeyVaultRef) {
		return errors.New("core: llm.api_key_vault_ref must be a vault key name, not a plaintext API key")
	}
	if looksLikeInlineSecret(c.Serve.CanaryHMACVaultRef) {
		return errors.New("core: serve.canary_hmac_vault_ref must be a vault key name, not a plaintext secret")
	}
	seenTargets := make(map[string]bool, len(c.Targets))
	for _, t := range c.Targets {
		if strings.TrimSpace(t.ID) == "" {
			return errors.New("core: target.id is required")
		}
		if seenTargets[t.ID] {
			return fmt.Errorf("core: duplicate target.id %q", t.ID)
		}
		seenTargets[t.ID] = true
		if looksLikeInlineSecret(t.PrivateKeyVaultRef) {
			return fmt.Errorf("core: target %q private_key_vault_ref contains inline key material instead of vault reference", t.ID)
		}
		if strings.HasPrefix(t.DockerProxyURL, "unix://") && strings.Contains(t.DockerProxyURL, "docker.sock") {
			return fmt.Errorf("core: target %q must use read-only docker-socket-proxy HTTP endpoint, not direct docker.sock", t.ID)
		}
	}
	for _, ch := range c.Notifiers.Channels {
		if looksLikeInlineSecret(ch.SecretVaultRef) {
			return fmt.Errorf("core: notifier %q secret_vault_ref contains plaintext secret instead of vault reference", ch.ID)
		}
	}
	return nil
}

// LoadConfig reads a YAML (or JSON, since YAML 1.2 is a superset of JSON) configuration file,
// applies safe defaults, and validates all constraints.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("core: parse config: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// SaveConfig validates and writes Config as YAML with restrictive 0600 permissions.
func SaveConfig(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("core: nil config")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return err
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}
