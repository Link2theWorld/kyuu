package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultRetentionDays is the default 90-day retention period for attacker data, facts, and events.
const DefaultRetentionDays = 90

// DefaultAuditInterval is the default kyuu serve delta audit interval.
const DefaultAuditInterval = "15m"

// ExternalViewMode controls optional external reachability verification.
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

// ExternalViewOption describes each external verification option and its factual tradeoffs.
type ExternalViewOption struct {
	Mode      ExternalViewMode `json:"mode" yaml:"mode"`
	Tradeoffs string           `json:"tradeoffs" yaml:"tradeoffs"`
}

// ExternalViewTradeoffs returns factual cost summaries for wizard selection.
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
	EnforceSSHUser     string     `json:"enforce_ssh_user,omitempty" yaml:"enforce_ssh_user,omitempty"`
	EnforceKeyVaultRef string     `json:"enforce_key_vault_ref,omitempty" yaml:"enforce_key_vault_ref,omitempty"`
	Platform           string     `json:"platform,omitempty" yaml:"platform,omitempty"`
}

// AuditKeyComment ends the authorized_keys line of the key that kyuu init makes. The private key is only in the vault.
const AuditKeyComment = "kyuu-control"

// TrustConfig lists registered human identities for orphan SSH public key detection.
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

// LLMConfig governs optional LLM explanation generation and token budget limits.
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
	Only           *NotifyOnly       `json:"only,omitempty" yaml:"only,omitempty"`
}

// NotifyOnly narrows a channel to these messages. A channel without it gets every message.
type NotifyOnly struct {
	Intrusions bool `json:"intrusions" yaml:"intrusions"`
	Urgent     bool `json:"urgent" yaml:"urgent"`       // findings to act on at once
	Approvals  bool `json:"approvals" yaml:"approvals"` // actions that wait for a person
}

// EffectiveMinimalDetail resolves per-channel minimal_detail override against global NotifiersConfig.
func (c NotifierChannelConfig) EffectiveMinimalDetail(global bool) bool {
	if c.MinimalDetail != nil {
		return *c.MinimalDetail
	}
	return global
}

// MessageLanguages are the languages of what KYUU sends to people.
var MessageLanguages = []string{"en", "zh-CN", "ko", "ja"}

// MessageLanguage returns how MessageLanguages spells a tag, or "" for one that it does not list. No tag is English.
func MessageLanguage(tag string) string {
	switch tag = strings.TrimSpace(tag); {
	case tag == "":
		return "en"
	case strings.EqualFold(tag, "zh"): // as in dashboard.locale
		return "zh-CN"
	}
	for _, l := range MessageLanguages {
		if strings.EqualFold(tag, l) {
			return l
		}
	}
	return ""
}

// NotifiersConfig holds global notification privacy controls and configured channels.
type NotifiersConfig struct {
	MinimalDetail bool                    `json:"minimal_detail" yaml:"minimal_detail"`
	Language      string                  `json:"language,omitempty" yaml:"language,omitempty"` // one of MessageLanguages, English when empty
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
//
// The v0.1 sections (targets, trust, external_view, llm, notifiers, serve, storage) are unchanged.
// Every v0.2 / v0.3 section below is optional, zero-valued by default, and omitted from saved YAML
// when unset, so existing v0.1 configuration files load and round-trip byte-for-byte.
type Config struct {
	Targets      []TargetConfig     `json:"targets,omitempty" yaml:"targets,omitempty"`
	Trust        TrustConfig        `json:"trust" yaml:"trust"`
	ExternalView ExternalViewConfig `json:"external_view" yaml:"external_view"`
	LLM          LLMConfig          `json:"llm" yaml:"llm"`
	Notifiers    NotifiersConfig    `json:"notifiers" yaml:"notifiers"`
	Serve        ServeConfig        `json:"serve" yaml:"serve"`
	Storage      StorageConfig      `json:"storage" yaml:"storage"`

	// v0.2 / v0.3 optional sections.
	Egress       EgressConfig       `json:"egress,omitempty" yaml:"egress,omitempty"`
	Cloudflare   CloudflareConfig   `json:"cloudflare,omitempty" yaml:"cloudflare,omitempty"`
	Cloud        CloudConfig        `json:"cloud,omitempty" yaml:"cloud,omitempty"`
	K8s          K8sConfig          `json:"k8s,omitempty" yaml:"k8s,omitempty"`
	ZeroTrust    ZeroTrustConfig    `json:"zero_trust,omitempty" yaml:"zero_trust,omitempty"`
	Ticketing    TicketingConfig    `json:"ticketing,omitempty" yaml:"ticketing,omitempty"`
	ChatOps      ChatOpsConfig      `json:"chatops,omitempty" yaml:"chatops,omitempty"`
	Dashboard    DashboardConfig    `json:"dashboard,omitempty" yaml:"dashboard,omitempty"`
	MCP          MCPConfig          `json:"mcp,omitempty" yaml:"mcp,omitempty"`
	Tarpit       TarpitConfig       `json:"tarpit,omitempty" yaml:"tarpit,omitempty"`
	OfflineFacts OfflineFactsConfig `json:"offline_facts,omitempty" yaml:"offline_facts,omitempty"`
	Traps        TrapsConfig        `json:"traps,omitempty" yaml:"traps,omitempty"`
	AD           ADConfig           `json:"ad,omitempty" yaml:"ad,omitempty"`
	Enforcement  EnforcementConfig  `json:"enforcement,omitempty" yaml:"enforcement,omitempty"`
	AutoDefense  AutoDefenseConfig  `json:"auto_defense,omitempty" yaml:"auto_defense,omitempty"`
	Abuse        AbuseConfig        `json:"abuse,omitzero" yaml:"abuse,omitempty"`
	Upkeep       UpkeepConfig       `json:"upkeep,omitzero" yaml:"upkeep,omitempty"`
}

// UpkeepConfig is about KYUU itself. The first two ask other computers for something, every day unless the owner chose
// another pace. Nil means that nobody has chosen yet, and then KYUU does not ask.
type UpkeepConfig struct {
	CheckReleases     *bool `json:"check_releases,omitempty" yaml:"check_releases,omitempty"`         // github.com, for a newer version
	CompareAdvisories *bool `json:"compare_advisories,omitempty" yaml:"compare_advisories,omitempty"` // osv.dev, which gets the names and versions of the programs
	// How often it asks osv.dev about the programs that strangers reach, and about all programs. Empty for once a day.
	CompareExposedEvery string `json:"compare_exposed_every,omitempty" yaml:"compare_exposed_every,omitempty"`
	CompareEvery        string `json:"compare_every,omitempty" yaml:"compare_every,omitempty"`
	// ReportUnfixed also reports the worst holes that have no update yet, where others can reach them.
	ReportUnfixed   bool   `json:"report_unfixed,omitempty" yaml:"report_unfixed,omitempty"`
	PingURLVaultRef string `json:"ping_url_vault_ref,omitempty" yaml:"ping_url_vault_ref,omitempty"` // a monitoring service that tells when KYUU goes quiet
	NoMessages      bool   `json:"no_messages,omitempty" yaml:"no_messages,omitempty"`               // the owner said no to a channel, and the page does not ask again
	// Digest is the daily summary. Nil means none.
	Digest *DigestConfig `json:"digest,omitempty" yaml:"digest,omitempty"`
}

// DigestConfig is when KYUU sums up what is new, and who gets that. Without an hour there is no summary.
type DigestConfig struct {
	Morning  *int   `json:"morning,omitempty" yaml:"morning,omitempty"`   // an hour of the clock of the computer, 5 to 11
	Evening  *int   `json:"evening,omitempty" yaml:"evening,omitempty"`   // 17 to 23
	Send     bool   `json:"send,omitempty" yaml:"send,omitempty"`         // to the notification channels, and not only for the page
	AI       bool   `json:"ai,omitempty" yaml:"ai,omitempty"`             // the AI of the console writes a paragraph above the lines
	Language string `json:"language,omitempty" yaml:"language,omitempty"` // one of MessageLanguages; empty for notifiers.language
}

// Hours returns when a summary is due, and nothing while there is none.
func (d *DigestConfig) Hours() (hours []int) {
	if d == nil {
		return nil
	}
	for _, h := range []*int{d.Morning, d.Evening} {
		if h != nil {
			hours = append(hours, *h)
		}
	}
	return hours
}

func (d *DigestConfig) validate() error {
	if d == nil {
		return nil
	}
	if h := d.Morning; h != nil && (*h < 5 || *h > 11) {
		return fmt.Errorf("core: upkeep.digest.morning %d is not an hour from 5 to 11", *h)
	}
	if h := d.Evening; h != nil && (*h < 17 || *h > 23) {
		return fmt.Errorf("core: upkeep.digest.evening %d is not an hour from 17 to 23", *h)
	}
	if d.Language != "" && MessageLanguage(d.Language) == "" {
		return fmt.Errorf("core: upkeep.digest.language %q is not one of %s", d.Language, strings.Join(MessageLanguages, ", "))
	}
	return nil
}

const (
	comparePace    = 24 * time.Hour
	minComparePace = 15 * time.Minute // osv.dev is free for everybody
	maxComparePace = 7 * 24 * time.Hour
)

// ComparePace returns how often KYUU looks up the holes in the programs that strangers reach, and in all programs.
func (u UpkeepConfig) ComparePace() (exposed, all time.Duration) {
	pace := func(text string) time.Duration {
		d, err := time.ParseDuration(text)
		if err != nil {
			return comparePace
		}
		return min(max(d, minComparePace), maxComparePace)
	}
	return pace(u.CompareExposedEvery), pace(u.CompareEvery)
}

func (u UpkeepConfig) validate() error {
	for name, text := range map[string]string{"compare_exposed_every": u.CompareExposedEvery, "compare_every": u.CompareEvery} {
		if text == "" {
			continue
		}
		if d, err := time.ParseDuration(text); err != nil || d < minComparePace || d > maxComparePace {
			return fmt.Errorf("core: upkeep.%s %q is not a time from 15m to 168h", name, text)
		}
	}
	return u.Digest.validate()
}

// TrapsConfig configures optional Module 5 decoy value kinds, external decoy routes, and the protocol listener.
type TrapsConfig struct {
	ValueKinds       []string               `json:"value_kinds,omitempty" yaml:"value_kinds,omitempty"`
	ProxyRoutes      []string               `json:"proxy_routes,omitempty" yaml:"proxy_routes,omitempty"`
	PerSourceValues  bool                   `json:"per_source_values,omitempty" yaml:"per_source_values,omitempty"`
	DecoyDepth       bool                   `json:"decoy_depth,omitempty" yaml:"decoy_depth,omitempty"`
	ProtocolListener ProtocolListenerConfig `json:"protocol_listener,omitempty" yaml:"protocol_listener,omitempty"`
	InferenceDecoy   InferenceDecoyConfig   `json:"inference_decoy,omitzero" yaml:"inference_decoy,omitempty"`
}

// ProtocolListenerConfig configures the Postgres/SMTP decoy listeners (`kyuu serve`, `kyuu trap listen`) and
// the decoy values that point to them. kyuu serve starts a listener only when its address is set.
type ProtocolListenerConfig struct {
	PublicHost   string `json:"public_host,omitempty" yaml:"public_host,omitempty"`
	PostgresAddr string `json:"postgres_addr,omitempty" yaml:"postgres_addr,omitempty"`
	SMTPAddr     string `json:"smtp_addr,omitempty" yaml:"smtp_addr,omitempty"`
	PostgresPort int    `json:"postgres_port,omitempty" yaml:"postgres_port,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty" yaml:"smtp_port,omitempty"`
	MaxConns     int    `json:"max_conns,omitempty" yaml:"max_conns,omitempty"`
	DailyBytes   int64  `json:"daily_bytes,omitempty" yaml:"daily_bytes,omitempty"`
}

// EgressConfig configures Module 3 outbound policy and connection auditing (v0.2).
// Collectors run during `kyuu audit` only when Enabled is true; `kyuu egress` always runs them.
type EgressConfig struct {
	Enabled                     bool                        `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Window                      string                      `json:"window,omitempty" yaml:"window,omitempty"`
	LongConnectionThreshold     string                      `json:"long_connection_threshold,omitempty" yaml:"long_connection_threshold,omitempty"`
	SuspiciousPorts             []int                       `json:"suspicious_ports,omitempty" yaml:"suspicious_ports,omitempty"`
	InfraContainers             []string                    `json:"infra_containers,omitempty" yaml:"infra_containers,omitempty"`
	ApprovedPersistentDomains   []string                    `json:"approved_persistent_domains,omitempty" yaml:"approved_persistent_domains,omitempty"`
	ApprovedPersistentProcesses []string                    `json:"approved_persistent_processes,omitempty" yaml:"approved_persistent_processes,omitempty"`
	ApprovedBuckets             []string                    `json:"approved_buckets,omitempty" yaml:"approved_buckets,omitempty"`
	ApprovedEndpoints           []string                    `json:"approved_endpoints,omitempty" yaml:"approved_endpoints,omitempty"`
	MaliciousIPs                []string                    `json:"malicious_ips,omitempty" yaml:"malicious_ips,omitempty"`
	MaliciousDomains            []string                    `json:"malicious_domains,omitempty" yaml:"malicious_domains,omitempty"`
	DNSResolvers                []string                    `json:"dns_resolvers,omitempty" yaml:"dns_resolvers,omitempty"`
	NewlyRegisteredDomain       NewlyRegisteredDomainConfig `json:"newly_registered_domain,omitempty" yaml:"newly_registered_domain,omitempty"`
	OOBServices                 EgressOOBServicesConfig     `json:"oob_services,omitempty" yaml:"oob_services,omitempty"`
}

// EgressOOBServicesConfig adds services to and exempts domains from the embedded oob_capture_service list
// (request bins, OAST domains, quick tunnels, DNS logs). A domain matches itself and its subdomains;
// "*.example.com" matches subdomains only.
type EgressOOBServicesConfig struct {
	Extra  []EgressOOBServiceEntry `json:"extra,omitempty" yaml:"extra,omitempty"`
	Exempt []string                `json:"exempt,omitempty" yaml:"exempt,omitempty"`
}

// EgressOOBServiceEntry is one user-defined out-of-band capture service.
// Kind is request_bin, oast, quick_tunnel or dnslog.
type EgressOOBServiceEntry struct {
	Name    string   `json:"name,omitempty" yaml:"name,omitempty"`
	Kind    string   `json:"kind" yaml:"kind"`
	Domains []string `json:"domains" yaml:"domains"`
}

// NewlyRegisteredDomainConfig configures the optional RDAP domain-age detector (strictly disabled by default).
type NewlyRegisteredDomainConfig struct {
	Enabled     bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	MaxAgeDays  int    `json:"max_age_days,omitempty" yaml:"max_age_days,omitempty"`
	RDAPBaseURL string `json:"rdap_base_url,omitempty" yaml:"rdap_base_url,omitempty"`
}

// CloudflareConfig configures the read-only Cloudflare exposure collector, the opt-in human-approved
// WAF gate (separate minimal-privilege token), and the opt-in passive CrowdSec signal client.
type CloudflareConfig struct {
	Enabled               bool                     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	APIBaseURL            string                   `json:"api_base_url,omitempty" yaml:"api_base_url,omitempty"`
	ReadOnlyTokenVaultRef string                   `json:"read_only_token_vault_ref,omitempty" yaml:"read_only_token_vault_ref,omitempty"`
	ZoneIDs               []string                 `json:"zone_ids,omitempty" yaml:"zone_ids,omitempty"`
	SecurityEvents        CloudflareSecurityEvents `json:"security_events,omitempty" yaml:"security_events,omitempty"`
	WAF                   CloudflareWAF            `json:"waf,omitempty" yaml:"waf,omitempty"`
	CrowdSec              CrowdSecSettings         `json:"crowdsec,omitempty" yaml:"crowdsec,omitempty"`
}

type CloudflareSecurityEvents struct {
	Enabled            bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	TarpitSnapshotPath string `json:"tarpit_snapshot_path,omitempty" yaml:"tarpit_snapshot_path,omitempty"`
}

// CloudflareWAF configures the opt-in human-approved WAF mitigation gate (disabled by default).
type CloudflareWAF struct {
	Enabled          bool                  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ZoneID           string                `json:"zone_id,omitempty" yaml:"zone_id,omitempty"`
	WAFTokenVaultRef string                `json:"waf_token_vault_ref,omitempty" yaml:"waf_token_vault_ref,omitempty"`
	AllowedApprovers []string              `json:"allowed_approvers,omitempty" yaml:"allowed_approvers,omitempty"`
	DefaultAction    string                `json:"default_action,omitempty" yaml:"default_action,omitempty"`
	DefaultTTL       string                `json:"default_ttl,omitempty" yaml:"default_ttl,omitempty"`
	IPList           CloudflareIPList      `json:"ip_list,omitempty" yaml:"ip_list,omitempty"`
	UnderAttack      CloudflareUnderAttack `json:"under_attack,omitempty" yaml:"under_attack,omitempty"`

	BehaviorRules CloudflareBehaviorRules `json:"behavior_rules,omitzero" yaml:"behavior_rules,omitempty"`
}

type CloudflareIPList struct {
	Enabled       bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	AccountID     string `json:"account_id,omitempty" yaml:"account_id,omitempty"`
	ListID        string `json:"list_id,omitempty" yaml:"list_id,omitempty"`
	ListName      string `json:"list_name,omitempty" yaml:"list_name,omitempty"`
	TokenVaultRef string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
}

type CloudflareUnderAttack struct {
	Enabled       bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	TokenVaultRef string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
}

// CrowdSecSettings configures the opt-in passive CrowdSec LAPI signal client (disabled by default).
type CrowdSecSettings struct {
	Enabled          bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	LAPIURL          string `json:"lapi_url,omitempty" yaml:"lapi_url,omitempty"`
	MachineID        string `json:"machine_id,omitempty" yaml:"machine_id,omitempty"`
	PasswordVaultRef string `json:"password_vault_ref,omitempty" yaml:"password_vault_ref,omitempty"`
	TokenVaultRef    string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
	Scenario         string `json:"scenario,omitempty" yaml:"scenario,omitempty"`
}

// CloudConfig configures read-only multi-cloud, Git organization, and enterprise IdP collectors (v0.2 / v0.3).
type CloudConfig struct {
	Accounts []CloudAccountConfig `json:"accounts,omitempty" yaml:"accounts,omitempty"`
	Orgs     []GitOrgConfig       `json:"orgs,omitempty" yaml:"orgs,omitempty"`
	IdPs     []IdPConfig          `json:"idps,omitempty" yaml:"idps,omitempty"`
}

// CloudAccountConfig configures one read-only cloud account collector.
// Provider is one of aws, hetzner, digitalocean, vultr, or gcp.
type CloudAccountConfig struct {
	ID                   string `json:"id" yaml:"id"`
	Provider             string `json:"provider" yaml:"provider"`
	AccountID            string `json:"account_id,omitempty" yaml:"account_id,omitempty"`
	Region               string `json:"region,omitempty" yaml:"region,omitempty"`
	BaseURL              string `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	IAMBaseURL           string `json:"iam_base_url,omitempty" yaml:"iam_base_url,omitempty"`
	TokenVaultRef        string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
	AccessKeyIDVaultRef  string `json:"access_key_id_vault_ref,omitempty" yaml:"access_key_id_vault_ref,omitempty"`
	SecretKeyVaultRef    string `json:"secret_key_vault_ref,omitempty" yaml:"secret_key_vault_ref,omitempty"`
	SessionTokenVaultRef string `json:"session_token_vault_ref,omitempty" yaml:"session_token_vault_ref,omitempty"`
}

// GitOrgConfig configures one read-only GitHub Organization or GitLab Group collector.
type GitOrgConfig struct {
	Provider          string `json:"provider" yaml:"provider"`
	Name              string `json:"name" yaml:"name"`
	APIBaseURL        string `json:"api_base_url,omitempty" yaml:"api_base_url,omitempty"`
	TokenVaultRef     string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
	PullMemberSSHKeys *bool  `json:"pull_member_ssh_keys,omitempty" yaml:"pull_member_ssh_keys,omitempty"`
}

// IdPConfig configures one read-only enterprise IdP collector.
// Provider is one of google_workspace, entra_id, or okta. docs/AGENTIC_DEFENSE.md has the permissions of the token.
type IdPConfig struct {
	Provider      string `json:"provider" yaml:"provider"`
	Customer      string `json:"customer,omitempty" yaml:"customer,omitempty"`
	Domain        string `json:"domain,omitempty" yaml:"domain,omitempty"`
	TenantID      string `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	OrgName       string `json:"org_name,omitempty" yaml:"org_name,omitempty"`
	AuthScheme    string `json:"auth_scheme,omitempty" yaml:"auth_scheme,omitempty"`
	BaseURL       string `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	TokenVaultRef string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`

	// SignInLogs reads sign-in and audit logs of entra_id and okta (disabled by default; see IdPSignInLogsConfig for the cost).
	SignInLogs IdPSignInLogsConfig `json:"sign_in_logs,omitzero" yaml:"sign_in_logs,omitempty"`
	// AppInventory lists the applications of entra_id (disabled by default; see IdPAppInventoryConfig for the cost).
	AppInventory IdPAppInventoryConfig `json:"app_inventory,omitzero" yaml:"app_inventory,omitempty"`
}

// K8sConfig configures read-only K3s / Kubernetes cluster collectors (v0.3).
type K8sConfig struct {
	Clusters []K8sClusterConfig `json:"clusters,omitempty" yaml:"clusters,omitempty"`
}

// K8sClusterConfig configures one read-only K3s / Kubernetes API server connection.
type K8sClusterConfig struct {
	ID                      string `json:"id" yaml:"id"`
	ServerURL               string `json:"server_url,omitempty" yaml:"server_url,omitempty"`
	TokenVaultRef           string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
	ServiceAccountTokenPath string `json:"service_account_token_path,omitempty" yaml:"service_account_token_path,omitempty"`
	CACertPath              string `json:"ca_cert_path,omitempty" yaml:"ca_cert_path,omitempty"`
	KubeconfigPath          string `json:"kubeconfig_path,omitempty" yaml:"kubeconfig_path,omitempty"`
}

// ZeroTrustConfig configures the opt-in v0.3 Zero Trust evidence sources (ZT-04 and ZT-05).
type ZeroTrustConfig struct {
	EastWest   EastWestConfig   `json:"east_west,omitempty" yaml:"east_west,omitempty"`
	StaticAuth StaticAuthConfig `json:"static_auth,omitempty" yaml:"static_auth,omitempty"`
}

// EastWestConfig configures the ZT-04 TCP-handshake-only east-west check (disabled by default).
type EastWestConfig struct {
	Enabled        bool             `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	SourceNode     string           `json:"source_node,omitempty" yaml:"source_node,omitempty"`
	TimeoutSeconds int              `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
	Targets        []EastWestTarget `json:"targets,omitempty" yaml:"targets,omitempty"`
}

// EastWestTarget is one internal database or internal API port checked by ZT-04.
type EastWestTarget struct {
	Host    string `json:"host" yaml:"host"`
	Port    int    `json:"port" yaml:"port"`
	Service string `json:"service,omitempty" yaml:"service,omitempty"`
	Kind    string `json:"kind,omitempty" yaml:"kind,omitempty"`
}

// StaticAuthConfig configures the ZT-05 static route / token / rate-limit inspection (disabled by default).
type StaticAuthConfig struct {
	Enabled bool     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Paths   []string `json:"paths,omitempty" yaml:"paths,omitempty"`
}

// TicketingConfig configures Linear, GitLab Issues, and Jira Cloud ticket destinations.
type TicketingConfig struct {
	Linear LinearConfig `json:"linear,omitempty" yaml:"linear,omitempty"`
	GitLab GitLabConfig `json:"gitlab,omitempty" yaml:"gitlab,omitempty"`
	Jira   JiraConfig   `json:"jira,omitempty" yaml:"jira,omitempty"`
}

// LinearConfig configures the Linear GraphQL issue sync.
type LinearConfig struct {
	TeamID          string `json:"team_id,omitempty" yaml:"team_id,omitempty"`
	APIKeyVaultRef  string `json:"api_key_vault_ref,omitempty" yaml:"api_key_vault_ref,omitempty"`
	Endpoint        string `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	DoneStateID     string `json:"done_state_id,omitempty" yaml:"done_state_id,omitempty"`
	MinimumSeverity string `json:"minimum_severity,omitempty" yaml:"minimum_severity,omitempty"`
}

// GitLabConfig configures GitLab REST v4 issue creation.
type GitLabConfig struct {
	BaseURL       string `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	ProjectID     string `json:"project_id,omitempty" yaml:"project_id,omitempty"`
	TokenVaultRef string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
	Confidential  bool   `json:"confidential,omitempty" yaml:"confidential,omitempty"`
}

// JiraConfig configures Jira Cloud REST v3 issue creation.
type JiraConfig struct {
	BaseURL       string `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	ProjectKey    string `json:"project_key,omitempty" yaml:"project_key,omitempty"`
	IssueType     string `json:"issue_type,omitempty" yaml:"issue_type,omitempty"`
	Email         string `json:"email,omitempty" yaml:"email,omitempty"`
	TokenVaultRef string `json:"token_vault_ref,omitempty" yaml:"token_vault_ref,omitempty"`
}

// ChatOpsConfig configures the interactive Slack App and Discord Bot (outbound connections only).
type ChatOpsConfig struct {
	AllowedApprovers []string       `json:"allowed_approvers,omitempty" yaml:"allowed_approvers,omitempty"`
	ListenAddr       string         `json:"listen_addr,omitempty" yaml:"listen_addr,omitempty"`
	GitHubRepo       string         `json:"github_repo,omitempty" yaml:"github_repo,omitempty"`
	Slack            SlackAppConfig `json:"slack,omitempty" yaml:"slack,omitempty"`
	Discord          DiscordConfig  `json:"discord,omitempty" yaml:"discord,omitempty"`
}

// SlackAppConfig configures Slack Socket Mode and signed interaction handling.
type SlackAppConfig struct {
	Enabled               bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	APIBaseURL            string `json:"api_base_url,omitempty" yaml:"api_base_url,omitempty"`
	AppTokenVaultRef      string `json:"app_token_vault_ref,omitempty" yaml:"app_token_vault_ref,omitempty"`
	SigningSecretVaultRef string `json:"signing_secret_vault_ref,omitempty" yaml:"signing_secret_vault_ref,omitempty"`
}

// DiscordConfig configures the Discord Gateway bot and Ed25519-verified interactions.
type DiscordConfig struct {
	Enabled           bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	APIBaseURL        string `json:"api_base_url,omitempty" yaml:"api_base_url,omitempty"`
	BotTokenVaultRef  string `json:"bot_token_vault_ref,omitempty" yaml:"bot_token_vault_ref,omitempty"`
	PublicKeyHex      string `json:"public_key_hex,omitempty" yaml:"public_key_hex,omitempty"`
	PublicKeyVaultRef string `json:"public_key_vault_ref,omitempty" yaml:"public_key_vault_ref,omitempty"`
}

// DashboardConfig configures the Web Dashboard / Console served by `kyuu serve --dashboard`.
type DashboardConfig struct {
	ListenAddr        string `json:"listen_addr,omitempty" yaml:"listen_addr,omitempty"`
	AuthTokenVaultRef string `json:"auth_token_vault_ref,omitempty" yaml:"auth_token_vault_ref,omitempty"`
	Locale            string `json:"locale,omitempty" yaml:"locale,omitempty"`
	Theme             string `json:"theme,omitempty" yaml:"theme,omitempty"`
	Accent            string `json:"accent,omitempty" yaml:"accent,omitempty"`
	AccentStyle       string `json:"accent_style,omitempty" yaml:"accent_style,omitempty"`
	Interactive       bool   `json:"interactive,omitempty" yaml:"interactive,omitempty"`
}

// MCPConfig configures the read-only MCP server (`kyuu mcp`).
type MCPConfig struct {
	ListenAddr          string `json:"listen_addr,omitempty" yaml:"listen_addr,omitempty"`
	BearerTokenVaultRef string `json:"bearer_token_vault_ref,omitempty" yaml:"bearer_token_vault_ref,omitempty"`
}

// TarpitConfig configures optional defaults for the standalone isolated `kyuu tarpit` honeypot.
// Inside `deploy/tarpit/docker-compose.isolated.yml`, `kyuu tarpit` runs standalone via CLI flags and
// `KYUU_TARPIT_*` environment variables without any control-plane `kyuu.yaml` or `.kyuu/vault.enc`.
type TarpitConfig struct {
	ListenAddr       string `json:"listen_addr,omitempty" yaml:"listen_addr,omitempty"`
	DBPath           string `json:"db_path,omitempty" yaml:"db_path,omitempty"`
	DailyTokenBudget int    `json:"daily_token_budget,omitempty" yaml:"daily_token_budget,omitempty"`
	PerIPRPM         int    `json:"per_ip_rpm,omitempty" yaml:"per_ip_rpm,omitempty"`
	RetentionDays    int    `json:"retention_days,omitempty" yaml:"retention_days,omitempty"`

	FakeConsole TarpitFakeConsoleConfig `json:"fake_console,omitempty" yaml:"fake_console,omitempty"`
}

// Values of tarpit.fake_console.accept.
const (
	// TarpitAcceptDecoyCredentials accepts credentials KYUU issued in decoys, matched by SHA-256.
	TarpitAcceptDecoyCredentials = "decoy_credentials"
	// TarpitAcceptWeakLogins accepts a few user and password pairs from a built-in list of common defaults.
	TarpitAcceptWeakLogins = "weak_passwords"
)

// TarpitFakeConsoleConfig lets the tarpit sign-in succeed and shows an admin console with synthetic, traceable
// records. Off by default. Cost: an intruder may claim a break-in, and the data they show is synthetic.
type TarpitFakeConsoleConfig struct {
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// Accept lists what signs in: decoy_credentials, weak_passwords, or both. Required when Enabled.
	Accept []string `json:"accept,omitempty" yaml:"accept,omitempty"`
	// DecoyCredentialsFile holds one SHA-256 hex digest per line (`kyuu tarpit decoy-hashes`). Required for decoy_credentials.
	DecoyCredentialsFile string `json:"decoy_credentials_file,omitempty" yaml:"decoy_credentials_file,omitempty"`
}

// Accepts reports whether kind is listed in Accept.
func (c TarpitFakeConsoleConfig) Accepts(kind string) bool {
	for _, a := range c.Accept {
		if a == kind {
			return true
		}
	}
	return false
}

// Validate checks tarpit.fake_console.
func (c TarpitFakeConsoleConfig) Validate() error {
	for _, a := range c.Accept {
		if a != TarpitAcceptDecoyCredentials && a != TarpitAcceptWeakLogins {
			return fmt.Errorf("core: tarpit.fake_console.accept %q must be %s or %s", a, TarpitAcceptDecoyCredentials, TarpitAcceptWeakLogins)
		}
	}
	if !c.Enabled {
		return nil
	}
	if len(c.Accept) == 0 {
		return fmt.Errorf("core: tarpit.fake_console.accept is required when tarpit.fake_console.enabled is true: %s, %s, or both",
			TarpitAcceptDecoyCredentials, TarpitAcceptWeakLogins)
	}
	if c.Accepts(TarpitAcceptDecoyCredentials) && strings.TrimSpace(c.DecoyCredentialsFile) == "" {
		return fmt.Errorf("core: tarpit.fake_console.decoy_credentials_file is required when tarpit.fake_console.accept lists %s", TarpitAcceptDecoyCredentials)
	}
	return nil
}

// LoadTarpitFakeConsole reads only tarpit.fake_console from a YAML configuration file. The tarpit process keeps no
// other control-plane setting. The result is not validated: flags and environment variables may complete it.
func LoadTarpitFakeConsole(path string) (TarpitFakeConsoleConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return TarpitFakeConsoleConfig{}, err
	}
	var doc struct {
		Tarpit struct {
			FakeConsole TarpitFakeConsoleConfig `yaml:"fake_console"`
		} `yaml:"tarpit"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return TarpitFakeConsoleConfig{}, fmt.Errorf("core: parse config: %w", err)
	}
	return doc.Tarpit.FakeConsole, nil
}

// OfflineFactsConfig imports pre-collected JSON fact snapshots (air-gapped collection or demo fixtures).
type OfflineFactsConfig struct {
	Paths []string `json:"paths,omitempty" yaml:"paths,omitempty"`
}

// v2VaultRefFields lists every optional v0.2 / v0.3 vault reference for inline-secret validation.
func (c *Config) v2VaultRefFields() map[string]string {
	refs := map[string]string{
		"cloudflare.read_only_token_vault_ref":        c.Cloudflare.ReadOnlyTokenVaultRef,
		"cloudflare.waf.waf_token_vault_ref":          c.Cloudflare.WAF.WAFTokenVaultRef,
		"cloudflare.waf.ip_list.token_vault_ref":      c.Cloudflare.WAF.IPList.TokenVaultRef,
		"cloudflare.waf.under_attack.token_vault_ref": c.Cloudflare.WAF.UnderAttack.TokenVaultRef,
		"cloudflare.crowdsec.password_vault_ref":      c.Cloudflare.CrowdSec.PasswordVaultRef,
		"cloudflare.crowdsec.token_vault_ref":         c.Cloudflare.CrowdSec.TokenVaultRef,
		"ticketing.linear.api_key_vault_ref":          c.Ticketing.Linear.APIKeyVaultRef,
		"ticketing.gitlab.token_vault_ref":            c.Ticketing.GitLab.TokenVaultRef,
		"ticketing.jira.token_vault_ref":              c.Ticketing.Jira.TokenVaultRef,
		"chatops.slack.app_token_vault_ref":           c.ChatOps.Slack.AppTokenVaultRef,
		"chatops.slack.signing_secret_vault_ref":      c.ChatOps.Slack.SigningSecretVaultRef,
		"chatops.discord.bot_token_vault_ref":         c.ChatOps.Discord.BotTokenVaultRef,
		"chatops.discord.public_key_vault_ref":        c.ChatOps.Discord.PublicKeyVaultRef,
		"dashboard.auth_token_vault_ref":              c.Dashboard.AuthTokenVaultRef,
		"mcp.bearer_token_vault_ref":                  c.MCP.BearerTokenVaultRef,
		"auto_defense.webhook_secret_vault_ref":       c.AutoDefense.WebhookSecretVaultRef,
	}
	for i, a := range c.Cloud.Accounts {
		p := fmt.Sprintf("cloud.accounts[%d].", i)
		refs[p+"token_vault_ref"] = a.TokenVaultRef
		refs[p+"access_key_id_vault_ref"] = a.AccessKeyIDVaultRef
		refs[p+"secret_key_vault_ref"] = a.SecretKeyVaultRef
		refs[p+"session_token_vault_ref"] = a.SessionTokenVaultRef
	}
	for i, o := range c.Cloud.Orgs {
		refs[fmt.Sprintf("cloud.orgs[%d].token_vault_ref", i)] = o.TokenVaultRef
	}
	for i, idp := range c.Cloud.IdPs {
		refs[fmt.Sprintf("cloud.idps[%d].token_vault_ref", i)] = idp.TokenVaultRef
	}
	for i, k := range c.K8s.Clusters {
		refs[fmt.Sprintf("k8s.clusters[%d].token_vault_ref", i)] = k.TokenVaultRef
	}
	return refs
}

func (c *Config) validateV2Sections() error {
	refs := c.v2VaultRefFields()
	fields := make([]string, 0, len(refs))
	for field := range refs {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	for _, field := range fields {
		if looksLikeInlineSecret(refs[field]) {
			return fmt.Errorf("core: %s must be a vault key name, not a plaintext secret", field)
		}
	}
	for i, a := range c.Cloud.Accounts {
		switch strings.ToLower(strings.TrimSpace(a.Provider)) {
		case "aws", "hetzner", "digitalocean", "vultr", "gcp":
		default:
			return fmt.Errorf("core: cloud.accounts[%d].provider %q must be aws, hetzner, digitalocean, vultr, or gcp", i, a.Provider)
		}
	}
	for i, o := range c.Cloud.Orgs {
		switch strings.ToLower(strings.TrimSpace(o.Provider)) {
		case "github", "gitlab":
		default:
			return fmt.Errorf("core: cloud.orgs[%d].provider %q must be github or gitlab", i, o.Provider)
		}
	}
	for i, idp := range c.Cloud.IdPs {
		switch strings.ToLower(strings.TrimSpace(idp.Provider)) {
		case "google_workspace", "entra_id", "okta":
		default:
			return fmt.Errorf("core: cloud.idps[%d].provider %q must be google_workspace, entra_id, or okta", i, idp.Provider)
		}
		if err := idp.validateSignInLogs(); err != nil {
			return fmt.Errorf("core: cloud.idps[%d].%w", i, err)
		}
		if idp.AppInventory.Enabled && !strings.EqualFold(strings.TrimSpace(idp.Provider), "entra_id") {
			return fmt.Errorf("core: cloud.idps[%d].app_inventory.enabled is available for entra_id only", i)
		}
	}
	if act := strings.TrimSpace(c.Cloudflare.WAF.DefaultAction); act != "" && act != "managed_challenge" && act != "block" {
		return fmt.Errorf("core: cloudflare.waf.default_action %q must be managed_challenge or block", act)
	}
	if err := c.Cloudflare.WAF.BehaviorRules.Validate(c.AutoDefense); err != nil {
		return err
	}
	if err := c.Egress.OOBServices.Validate(); err != nil {
		return err
	}
	if err := c.AD.Validate(); err != nil {
		return err
	}
	return c.Traps.InferenceDecoy.Validate()
}

// DefaultConfig returns a safe baseline Config:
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
			AuditInterval: DefaultAuditInterval,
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
		c.Serve.AuditInterval = DefaultAuditInterval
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
	c.Targets = slices.Clone(c.Targets) // c can be a copy of a configuration that others read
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
		if err := t.validateEnforceIdentity(); err != nil {
			return err
		}
		if strings.HasPrefix(t.DockerProxyURL, "unix://") && strings.Contains(t.DockerProxyURL, "docker.sock") {
			return fmt.Errorf("core: target %q must use read-only docker-socket-proxy HTTP endpoint, not direct docker.sock", t.ID)
		}
	}
	if MessageLanguage(c.Notifiers.Language) == "" {
		return fmt.Errorf("core: notifiers.language %q is not one of %s", c.Notifiers.Language, strings.Join(MessageLanguages, ", "))
	}
	for _, ch := range c.Notifiers.Channels {
		if looksLikeInlineSecret(ch.SecretVaultRef) {
			return fmt.Errorf("core: notifier %q secret_vault_ref contains plaintext secret instead of vault reference", ch.ID)
		}
	}
	if err := c.validateEnforcement(seenTargets); err != nil {
		return err
	}
	if err := c.AutoDefense.Validate(); err != nil {
		return err
	}
	if err := c.Abuse.Validate(); err != nil {
		return err
	}
	if err := c.Upkeep.validate(); err != nil {
		return err
	}
	if err := c.Tarpit.FakeConsole.Validate(); err != nil {
		return err
	}
	return c.validateV2Sections()
}

// LoadConfig reads a YAML (or JSON, since YAML 1.2 is a superset of JSON) configuration file,
// applies safe defaults, and validates all constraints.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if full, absErr := filepath.Abs(path); absErr == nil {
			path = full
		}
		return nil, fmt.Errorf("core: there is no %s. kyuu init sets KYUU up, and --config names a file in another place: %w", path, fs.ErrNotExist)
	}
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
