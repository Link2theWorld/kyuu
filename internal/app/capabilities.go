package app

import (
	"fmt"
	"os"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/mcp"
)

// GlobalFlagSpec describes a global CLI flag accepted before or after any subcommand.
type GlobalFlagSpec struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description"`
}

// ExitCodeSpec documents a stable semantic CLI exit code.
type ExitCodeSpec struct {
	Code        int    `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// CommandCapability describes one CLI command for agent self-discovery.
type CommandCapability struct {
	Name                 string   `json:"name"`
	Subcommands          []string `json:"subcommands,omitempty"`
	JSONSupported        bool     `json:"json_supported"`
	StreamJSONLSupported bool     `json:"stream_jsonl_supported"`
	Mutating             bool     `json:"mutating"`
	Summary              string   `json:"summary"`
}

// MCPToolCapability summarizes one read-only MCP tool exposed by `kyuu mcp`.
type MCPToolCapability struct {
	Name        string `json:"name"`
	ReadOnly    bool   `json:"read_only"`
	Description string `json:"description"`
}

// AutoDefensePostureSummary exposes redacted auto-defense configuration posture (zero secrets or raw paths).
type AutoDefensePostureSummary struct {
	Enabled                bool   `json:"enabled"`
	Mode                   string `json:"mode"`
	AllowWAFModify         bool   `json:"allow_waf_modify"`
	AllowFirewallHotDeploy bool   `json:"allow_firewall_hot_deploy"`
	WAFBackend             string `json:"waf_backend"`
	DefaultWAFAction       string `json:"default_waf_action"`
	WebhookEnabled         bool   `json:"webhook_enabled"`
	AccessLogWatchers      int    `json:"access_log_watchers"`
	SSHLogWatchers         int    `json:"ssh_log_watchers"`
}

// EnforcementPostureSummary exposes redacted enforcement configuration posture.
type EnforcementPostureSummary struct {
	Mode                 string `json:"mode"`
	LocalWAFEnabled      bool   `json:"local_waf_enabled"`
	LocalWAFEngine       string `json:"local_waf_engine,omitempty"`
	CloudflareWAFEnabled bool   `json:"cloudflare_waf_enabled"`
	DashboardInteractive bool   `json:"dashboard_interactive"`
	TargetsCount         int    `json:"targets_count"`
}

// LLMPostureSummary exposes redacted LLM configuration status.
type LLMPostureSummary struct {
	Provider string `json:"provider"`
	Enabled  bool   `json:"enabled"`
	NoLLM    bool   `json:"no_llm"`
}

// RuntimePostureSummary reports read-only runtime capabilities derived from local kyuu.yaml (if present).
type RuntimePostureSummary struct {
	AutoDefense AutoDefensePostureSummary `json:"auto_defense"`
	Enforcement EnforcementPostureSummary `json:"enforcement"`
	LLM         LLMPostureSummary         `json:"llm"`
}

// CapabilitiesManifest is the machine-readable self-describing contract emitted by `kyuu capabilities --json`.
type CapabilitiesManifest struct {
	SchemaVersion  string                 `json:"schema_version"`
	Tool           string                 `json:"tool"`
	Version        string                 `json:"version"`
	ConfigPresent  bool                   `json:"config_present"`
	ConfigPath     string                 `json:"config_path"`
	GlobalFlags    []GlobalFlagSpec       `json:"global_flags"`
	ExitCodes      []ExitCodeSpec         `json:"exit_codes"`
	Commands       []CommandCapability    `json:"commands"`
	MCPTools       []MCPToolCapability    `json:"mcp_tools"`
	RuntimePosture *RuntimePostureSummary `json:"runtime_posture,omitempty"`
}

// BuildCapabilitiesManifest constructs a zero-vault, offline-safe agent discovery manifest.
func BuildCapabilitiesManifest(g GlobalOptions) CapabilitiesManifest {
	cfgPath := g.configFile()
	var cfg *core.Config
	configPresent := false
	if info, err := os.Stat(cfgPath); err == nil && !info.IsDir() {
		configPresent = true
		if loaded, lerr := LoadEffectiveConfig(g); lerr == nil {
			cfg = loaded
		}
	}
	if cfg == nil {
		def := core.DefaultConfig()
		def.ApplyDefaults()
		if g.NoLLM {
			def.LLM.NoLLM = true
		}
		cfg = &def
	}

	mcpTools := make([]MCPToolCapability, 0, len(mcp.ToolDefinitions()))
	for _, td := range mcp.ToolDefinitions() {
		mcpTools = append(mcpTools, MCPToolCapability{
			Name:        td.Name,
			ReadOnly:    td.Annotations.ReadOnlyHint,
			Description: td.Description,
		})
	}

	adMode := strings.TrimSpace(cfg.AutoDefense.Mode)
	if adMode == "" {
		adMode = core.AutoDefenseModeObserve
	}
	wafBackend := strings.TrimSpace(cfg.AutoDefense.WAFBackend)
	if wafBackend == "" {
		wafBackend = "auto"
	}
	wafAction := strings.TrimSpace(cfg.AutoDefense.WAFDefaultAction)
	if wafAction == "" {
		wafAction = core.DefaultAutoDefenseWAFAction
	}
	llmProv := strings.TrimSpace(cfg.LLM.Provider)
	if llmProv == "" {
		llmProv = "none"
	}

	return CapabilitiesManifest{
		SchemaVersion: "1.0",
		Tool:          "kyuu",
		Version:       g.versionString(),
		ConfigPresent: configPresent,
		ConfigPath:    cfgPath,
		GlobalFlags: []GlobalFlagSpec{
			{Name: "--config", Type: "string", Description: "Path to kyuu.yaml configuration file"},
			{Name: "--no-llm", Type: "bool", Description: "Disable all LLM calls and use deterministic reasoning"},
			{Name: "--no-color", Type: "bool", Description: "Emit plain text without ANSI sequences"},
			{Name: "--passphrase", Type: "string", Description: "Master passphrase unlocking vault (or set KYUU_PASSPHRASE)"},
			{Name: "--json", Type: "bool", Description: "Emit structured JSON on stdout and JSON error envelopes on stderr"},
			{Name: "--non-interactive", Type: "bool", Description: "Suppress all interactive TTY prompts for headless agent runs"},
			{Name: "--yes", Type: "bool", Description: "Confirm non-interactive operational prompts where permitted by policy"},
		},
		ExitCodes: []ExitCodeSpec{
			{Code: ExitOK, Name: "ok", Description: "Completed cleanly (including observe and dry_run simulations)"},
			{Code: ExitRuntimeError, Name: "runtime_error", Description: "Operational, policy refusal, verification, or CI gate failure"},
			{Code: ExitUsageError, Name: "invalid_usage", Description: "Invalid CLI flags, arguments, or unknown command"},
			{Code: ExitApprovalRequired, Name: "approval_required", Description: "Action queued pending human approval (approve_only policy)"},
			{Code: ExitFindingsDetected, Name: "blocking_findings", Description: "Active findings matched explicit --fail-on threshold on audit or defend"},
		},
		Commands: []CommandCapability{
			{Name: "capabilities", JSONSupported: true, Summary: "Emit machine-readable CLI, MCP, exit-code, and runtime posture manifest"},
			{Name: "audit", JSONSupported: true, StreamJSONLSupported: true, Summary: "Collect facts, evaluate deterministic rules, compute 6-law Zero Trust score"},
			{Name: "defend", JSONSupported: true, StreamJSONLSupported: true, Mutating: true, Summary: "Zero-config single-target multi-agent blue-team defense and DFIR"},
			{Name: "wake", JSONSupported: true, StreamJSONLSupported: true, Mutating: true, Summary: "Wake Kyuu on ARTEX/AI-agent or log anomalies for WAF and firewall defense"},
			{Name: "waf", Subcommands: []string{"inspect", "preview", "upsert", "rollback"}, JSONSupported: true, Mutating: true, Summary: "Inspect, preview, author/modify, or roll back Cloudflare and local Nginx/Caddy WAF rules"},
			{Name: "enforce", Subcommands: []string{"status", "list", "inspect", "apply", "approve", "deny", "rollback", "off", "on"}, JSONSupported: true, Mutating: true, Summary: "Inspect, hot-deploy, approve, deny, roll back, or stop host firewall and edge enforcement"},
			{Name: "tui", JSONSupported: true, Mutating: true, Summary: "Full-screen interactive Myntra-styled TUI with ARTEX-style asset topology graph"},
			{Name: "show", JSONSupported: true, Mutating: true, Summary: "List active findings or the applications of an identity service, inspect a finding, or record accept/allowlist lifecycle decisions"},
			{Name: "ask", JSONSupported: true, Summary: "Strictly read-only natural-language query across stored findings and facts"},
			{Name: "forensics", Subcommands: []string{"capture", "verify"}, JSONSupported: true, Summary: "Capture Ed25519-signed DFIR bundles or verify cryptographic integrity"},
			{Name: "abuse", Subcommands: []string{"prepare", "list", "show", "send", "done", "drop", "check"}, JSONSupported: true, Mutating: true, Summary: "Write reports about attackers to the networks that they come from, and send them once confirmed"},
			{Name: "trap", Subcommands: []string{"plan", "test", "listen", "inference"}, JSONSupported: true, Mutating: true, Summary: "Plan two-tier canary decoys, run callback self-tests, listen for protocol decoys, or answer stolen decoy AI keys"},
			{Name: "egress", JSONSupported: true, Summary: "Audit outbound firewall policy and generate reviewable allowlist scripts"},
			{Name: "approve", JSONSupported: true, Mutating: true, Summary: "Execute human-approved time-bounded Cloudflare WAF IP mitigation"},
			{Name: "ci", JSONSupported: true, Summary: "Run pre-merge repository security gate or emit CycloneDX 1.5 SBOM"},
			{Name: "init", JSONSupported: true, Mutating: true, Summary: "Initialize kyuu.yaml, encrypted vault, and read-only target scripts"},
			{Name: "move", JSONSupported: true, Mutating: true, Summary: "List the servers in ~/.ssh/config, connect them, and take over what fail2ban does there"},
			{Name: "demo", JSONSupported: true, Summary: "Run deterministic offline golden walkthrough or team showcase"},
			{Name: "serve", JSONSupported: true, Mutating: true, Summary: "Run continuous delta audit daemon, canary receiver, log tailers, and Web Console"},
			{Name: "mcp", Summary: "Run strictly read-only, placeholder-redacted MCP JSON-RPC 2.0 server"},
			{Name: "connect", JSONSupported: true, Mutating: true, Summary: "Register read-only Kyuu MCP server with Claude Code, Codex, or Antigravity"},
			{Name: "tarpit", Subcommands: []string{"trace", "decoy-hashes"}, Summary: "Run isolated passive deception honeypot container, trace a leaked record to its session, or export decoy credential digests"},
			{Name: "chatops", Summary: "Run interactive Slack Socket Mode and Discord Gateway bots"},
			{Name: "intel", Subcommands: []string{"sync", "status"}, JSONSupported: true, Summary: "Refresh OSV, CISA KEV, and FIRST EPSS feeds or inspect freshness"},
			{Name: "ad", Subcommands: []string{"check"}, JSONSupported: true, Summary: "Test read-only connectivity and bind to configured Active Directory domains"},
			{Name: "backup", Subcommands: []string{"create", "restore"}, JSONSupported: true, Mutating: true, Summary: "Write everything KYUU knows into one encrypted file, or replace its data with that of such a file"},
			{Name: "site", Subcommands: []string{"check", "brief"}, JSONSupported: true, Summary: "Read a website as a crawler does and list what keeps it out of search results and AI answers"},
			{Name: "vault", Subcommands: []string{"set", "list", "delete"}, JSONSupported: true, Mutating: true, Summary: "Store, list, or delete encrypted vault secret references"},
			{Name: "version", JSONSupported: true, Summary: "Print Kyuu version"},
		},
		MCPTools: mcpTools,
		RuntimePosture: &RuntimePostureSummary{
			AutoDefense: AutoDefensePostureSummary{
				Enabled:                cfg.AutoDefense.Enabled,
				Mode:                   adMode,
				AllowWAFModify:         cfg.AutoDefense.AllowWAFModify,
				AllowFirewallHotDeploy: cfg.AutoDefense.AllowFirewallHotDeploy,
				WAFBackend:             wafBackend,
				DefaultWAFAction:       wafAction,
				WebhookEnabled:         cfg.AutoDefense.WebhookEnabled,
				AccessLogWatchers:      len(cfg.AutoDefense.AccessLogPaths),
				SSHLogWatchers:         len(cfg.AutoDefense.SSHLogPaths),
			},
			Enforcement: EnforcementPostureSummary{
				Mode:                 cfg.EnforcementMode(),
				LocalWAFEnabled:      cfg.Enforcement.LocalWAF.Enabled,
				LocalWAFEngine:       strings.TrimSpace(cfg.Enforcement.LocalWAF.Engine),
				CloudflareWAFEnabled: cfg.Cloudflare.WAF.Enabled,
				DashboardInteractive: cfg.Dashboard.Interactive,
				TargetsCount:         len(cfg.Targets),
			},
			LLM: LLMPostureSummary{
				Provider: llmProv,
				Enabled:  cfg.LLM.Enabled(),
				NoLLM:    cfg.LLM.NoLLM,
			},
		},
	}
}

// RunCapabilities emits the agent capability manifest as JSON (when g.JSON) or restrained text summary.
func RunCapabilities(g GlobalOptions) (*CapabilitiesManifest, error) {
	m := BuildCapabilitiesManifest(g)
	if g.JSON {
		return &m, writeIndentedJSON(g.stdout(), m)
	}
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU capabilities · v%s · schema %s\n", m.Version, m.SchemaVersion)
	fmt.Fprintf(&b, "   Config        %s (present=%t)\n", m.ConfigPath, m.ConfigPresent)
	fmt.Fprintf(&b, "   Commands      %d CLI commands · %d read-only MCP tools\n", len(m.Commands), len(m.MCPTools))
	if m.RuntimePosture != nil {
		ad := m.RuntimePosture.AutoDefense
		enf := m.RuntimePosture.Enforcement
		fmt.Fprintf(&b, "   Auto-defense  enabled=%t mode=%s allow_waf=%t allow_fw=%t waf_backend=%s\n",
			ad.Enabled, ad.Mode, ad.AllowWAFModify, ad.AllowFirewallHotDeploy, ad.WAFBackend)
		fmt.Fprintf(&b, "   Enforcement   mode=%s local_waf=%t cloudflare_waf=%t targets=%d\n",
			enf.Mode, enf.LocalWAFEnabled, enf.CloudflareWAFEnabled, enf.TargetsCount)
	}
	b.WriteString("   Tip           Pass --json for full machine-readable command, flag, exit-code, and MCP schemas\n")
	_, err := fmt.Fprint(g.stdout(), b.String())
	return &m, err
}
