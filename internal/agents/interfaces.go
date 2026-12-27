package agents

import (
	"context"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

// AgentRole identifies a specialized blue-team agent participating on the shared blackboard.
type AgentRole string

const (
	RoleCommander AgentRole = "commander"
	RoleSurface   AgentRole = "surface"
	RoleIdentity  AgentRole = "identity"
	RoleDeception AgentRole = "deception"
	RoleForensics AgentRole = "forensics"
	RoleResponse  AgentRole = "response"
	// These work only with an AI and with the tools that Providers.Lent has for them.
	RoleCode   AgentRole = "code"
	RoleGuard  AgentRole = "guard"
	RoleReport AgentRole = "report"
)

// Valid reports whether r is one of the blue-team agent roles.
func (r AgentRole) Valid() bool {
	switch r {
	case RoleCommander, RoleSurface, RoleIdentity, RoleDeception, RoleForensics, RoleResponse, RoleCode, RoleGuard, RoleReport:
		return true
	default:
		return false
	}
}

// IsSpecialist reports whether r is a non-commander specialist agent eligible for DAG scheduling.
func (r AgentRole) IsSpecialist() bool {
	return r.Valid() && r != RoleCommander
}

// MissionMode controls posture depth, DFIR capture, and emergency stop-bleeding containment readiness.
// MissionMode can auto-escalate mid-run (PostureDefense -> IntrusionHunt -> EmergencyIR) when active
// compromise indicators are uncovered, and never downgrades within a mission.
type MissionMode string

const (
	ModePostureDefense MissionMode = "posture_defense"
	ModeIntrusionHunt  MissionMode = "intrusion_hunt"
	ModeEmergencyIR    MissionMode = "emergency_ir"
)

// Valid reports whether m is a recognized MissionMode.
func (m MissionMode) Valid() bool {
	switch m {
	case ModePostureDefense, ModeIntrusionHunt, ModeEmergencyIR:
		return true
	default:
		return false
	}
}

// Rank returns a monotonic escalation weight so higher-urgency modes strictly dominate lower ones.
func (m MissionMode) Rank() int {
	switch m {
	case ModeEmergencyIR:
		return 3
	case ModeIntrusionHunt:
		return 2
	case ModePostureDefense:
		return 1
	default:
		return 0
	}
}

// TargetKind classifies a resolved single-target user input without importing internal/target.
type TargetKind string

const (
	TargetKindDomain  TargetKind = "domain"
	TargetKindURL     TargetKind = "url"
	TargetKindIP      TargetKind = "ip"
	TargetKindCIDR    TargetKind = "cidr"
	TargetKindSSH     TargetKind = "ssh"
	TargetKindLocal   TargetKind = "local"
	TargetKindFixture TargetKind = "fixture"
)

// CollectionLevel enumerates progressive read-only inspection tiers available for a TargetSpec.
type CollectionLevel string

const (
	LevelL0External     CollectionLevel = "l0_external"
	LevelL1Host         CollectionLevel = "l1_host"
	LevelL1EphemeralSSH CollectionLevel = "l1_ephemeral_ssh"
	LevelL1LocalRead    CollectionLevel = "l1_local_read"
	LevelL2Topology     CollectionLevel = "l2_topology"
)

// TargetSpec holds the normalized target descriptor returned by TargetReconProvider.ResolveTarget.
type TargetSpec struct {
	Raw           string            `json:"raw"`
	TargetID      string            `json:"target_id"`
	Kind          TargetKind        `json:"kind"`
	Scheme        string            `json:"scheme,omitempty"`
	Host          string            `json:"host,omitempty"`
	Port          int               `json:"port,omitempty"`
	SSHUser       string            `json:"ssh_user,omitempty"`
	LocalPath     string            `json:"local_path,omitempty"`
	ExpandedHosts []string          `json:"expanded_hosts,omitempty"`
	Capabilities  []CollectionLevel `json:"capabilities,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	Config        *core.Config      `json:"-"`
}

// SupportsL1 reports whether the target supports L1 host/repo/fixture collection.
func (s TargetSpec) SupportsL1() bool {
	for _, capLevel := range s.Capabilities {
		if capLevel == LevelL1Host || strings.Contains(strings.ToLower(string(capLevel)), "l1") {
			return true
		}
	}
	switch s.Kind {
	case TargetKindSSH, TargetKindLocal, TargetKindFixture:
		return true
	default:
		return false
	}
}

// AssetNode represents a discovered host, proxy, upstream service, database, container, or SAN subdomain in L2 topology.
type AssetNode struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Host      string            `json:"host,omitempty"`
	Address   string            `json:"address,omitempty"`
	Port      int               `json:"port,omitempty"`
	Role      string            `json:"role,omitempty"`
	Internal  bool              `json:"internal"`
	Reachable bool              `json:"reachable"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// AssetEdge represents a directed relationship (proxy upstream, socket connection, container link, SAN) between AssetNodes.
type AssetEdge struct {
	FromID   string `json:"from_id"`
	ToID     string `json:"to_id"`
	Relation string `json:"relation"`
	Protocol string `json:"protocol,omitempty"`
	Port     int    `json:"port,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// AssetGraph holds the L2 multi-hop asset topology discovered from L0/L1 facts.
type AssetGraph struct {
	RootTargetID string      `json:"root_target_id,omitempty"`
	Nodes        []AssetNode `json:"nodes,omitempty"`
	Edges        []AssetEdge `json:"edges,omitempty"`
}

// TargetReconProvider decouples single-target resolution, L0 passive external recon,
// L1 read-only host/SSH/fixture collection, and L2 topology auto-discovery.
type TargetReconProvider interface {
	ResolveTarget(ctx context.Context, raw string) (TargetSpec, error)
	CollectL0(ctx context.Context, spec TargetSpec) ([]core.Fact, error)
	CollectL1(ctx context.Context, spec TargetSpec) ([]core.Fact, error)
	DiscoverTopology(ctx context.Context, spec TargetSpec, facts []core.Fact) (AssetGraph, error)
}

// RuleAuditRequest specifies facts and optional module filters for deterministic KYUU rule evaluation.
type RuleAuditRequest struct {
	Target           TargetSpec     `json:"target"`
	Facts            []core.Fact    `json:"facts"`
	ExistingFindings []core.Finding `json:"existing_findings,omitempty"`
	Modules          []string       `json:"modules,omitempty"`
	Now              time.Time      `json:"now"`
}

// RuleAuditResult returns deterministic findings and 6-law Zero Trust assessment scores.
type RuleAuditResult struct {
	Findings  []core.Finding      `json:"findings,omitempty"`
	ZeroTrust core.ZeroTrustScore `json:"zero_trust"`
	// FailedSources lists vulnerability feeds that the rules had to do without.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
}

// RuleAuditProvider evaluates collected facts through KYUU's deterministic N-day, identity,
// secrets, egress, cloud/k8s, and 6-law Zero Trust engines.
type RuleAuditProvider interface {
	EvaluateFacts(ctx context.Context, req RuleAuditRequest) (RuleAuditResult, error)
}

// ForensicProcessSummary describes one process record captured during read-only DFIR triage.
type ForensicProcessSummary struct {
	PID            int    `json:"pid"`
	PPID           int    `json:"ppid"`
	User           string `json:"user,omitempty"`
	Command        string `json:"command"`
	Args           string `json:"args,omitempty"`
	ExePath        string `json:"exe_path,omitempty"`
	DeletedOrMemfd bool   `json:"deleted_or_memfd,omitempty"`
	SuspiciousPath bool   `json:"suspicious_path,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
}

// ForensicSocketLink maps an active network socket to its owning PID and executable.
type ForensicSocketLink struct {
	Protocol   string `json:"protocol"`
	LocalAddr  string `json:"local_addr"`
	RemoteAddr string `json:"remote_addr"`
	State      string `json:"state,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Process    string `json:"process,omitempty"`
	ExePath    string `json:"exe_path,omitempty"`
}

// ForensicPersistenceClue captures cron, systemd, ld.so.preload, sshd, or SUID persistence artifacts.
type ForensicPersistenceClue struct {
	Kind       string `json:"kind"`
	Location   string `json:"location"`
	Summary    string `json:"summary"`
	Suspicious bool   `json:"suspicious"`
	MITRE      string `json:"mitre,omitempty"`
}

// ForensicContainerDiffClue captures modified or added files (e.g. webshells, /tmp binaries) in container upperdirs.
type ForensicContainerDiffClue struct {
	ContainerID string `json:"container_id"`
	ChangeKind  string `json:"change_kind"`
	Path        string `json:"path"`
	Suspicious  bool   `json:"suspicious"`
	MITRE       string `json:"mitre,omitempty"`
}

// ForensicAuthClue records an authentication, sudo, account creation, or critical MACB timestamp event.
type ForensicAuthClue struct {
	Timestamp time.Time `json:"timestamp"`
	Kind      string    `json:"kind"`
	User      string    `json:"user,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	Detail    string    `json:"detail"`
}

// ForensicSnapshotSummary holds sanitized structured telemetry captured from a read-only DFIR snapshot.
type ForensicSnapshotSummary struct {
	SnapshotID     string                      `json:"snapshot_id"`
	TargetID       string                      `json:"target_id"`
	Hostname       string                      `json:"hostname,omitempty"`
	BootID         string                      `json:"boot_id,omitempty"`
	CapturedAt     time.Time                   `json:"captured_at"`
	Processes      []ForensicProcessSummary    `json:"processes,omitempty"`
	Sockets        []ForensicSocketLink        `json:"sockets,omitempty"`
	Persistence    []ForensicPersistenceClue   `json:"persistence,omitempty"`
	ContainerDiffs []ForensicContainerDiffClue `json:"container_diffs,omitempty"`
	AuthEvents     []ForensicAuthClue          `json:"auth_events,omitempty"`
	Unread         []string                    `json:"unread,omitempty"`
	Facts          []core.Fact                 `json:"facts,omitempty"`
}

// TimelineEvent represents one UTC-ordered incident event tagged with MITRE ATT&CK technique IDs.
type TimelineEvent struct {
	Timestamp       time.Time      `json:"timestamp"`
	Source          string         `json:"source"`
	Category        string         `json:"category"`
	Severity        core.RiskLevel `json:"severity"`
	MITRETechniques []string       `json:"mitre_techniques,omitempty"`
	ActorOrUser     string         `json:"actor_or_user,omitempty"`
	Host            string         `json:"host,omitempty"`
	ProcessOrPID    string         `json:"process_or_pid,omitempty"`
	Summary         string         `json:"summary"`
	RelatedIDs      []string       `json:"related_ids,omitempty"`
}

// ForensicAnalysis aggregates deterministic DFIR rule findings and the correlated MITRE ATT&CK incident timeline.
type ForensicAnalysis struct {
	Findings         []core.Finding  `json:"findings,omitempty"`
	Timeline         []TimelineEvent `json:"timeline,omitempty"`
	MITRETechniques  []string        `json:"mitre_techniques,omitempty"`
	ActiveCompromise bool            `json:"active_compromise"`
	STIX21JSON       []byte          `json:"-"`
}

// SealBundleRequest supplies inputs to seal an immutable Ed25519-signed forensic evidence bag.
type SealBundleRequest struct {
	Target   TargetSpec              `json:"target"`
	Snapshot ForensicSnapshotSummary `json:"snapshot"`
	Analysis ForensicAnalysis        `json:"analysis"`
	Encrypt  bool                    `json:"encrypt"`
	Reason   string                  `json:"reason,omitempty"`
}

// ForensicBundleSummary records cryptographic chain-of-custody metadata for a sealed evidence bundle.
type ForensicBundleSummary struct {
	BundleID        string          `json:"bundle_id"`
	BundlePath      string          `json:"bundle_path"`
	MerkleRoot      string          `json:"merkle_root"`
	ManifestSHA256  string          `json:"manifest_sha256,omitempty"`
	Ed25519PubKeyFP string          `json:"ed25519_pubkey_fp,omitempty"`
	SignatureHex    string          `json:"signature_hex,omitempty"`
	Encrypted       bool            `json:"encrypted"`
	LedgerAnchored  bool            `json:"ledger_anchored"`
	SealedAt        time.Time       `json:"sealed_at"`
	Timeline        []TimelineEvent `json:"timeline,omitempty"`
	Findings        []core.Finding  `json:"findings,omitempty"`
}

// ForensicsProvider decouples read-only DFIR snapshot capture, anomaly/timeline analysis,
// and Ed25519 + Merkle-root cryptographic evidence bag sealing.
type ForensicsProvider interface {
	CaptureSnapshot(ctx context.Context, target TargetSpec) (ForensicSnapshotSummary, error)
	AnalyzeSnapshot(ctx context.Context, snap ForensicSnapshotSummary, existingFindings []core.Finding, trapEvents []core.TrapTriggerEvent) (ForensicAnalysis, error)
	SealEvidenceBundle(ctx context.Context, req SealBundleRequest) (ForensicBundleSummary, error)
}

// StackFingerprint summarizes frameworks, reverse proxies, route prefixes, compose directories,
// and datastores discovered on the target so deception lures blend naturally into the real stack.
type StackFingerprint struct {
	Frameworks     []string `json:"frameworks,omitempty"`
	ReverseProxies []string `json:"reverse_proxies,omitempty"`
	ProxyPrefixes  []string `json:"proxy_prefixes,omitempty"`
	ComposeDirs    []string `json:"compose_dirs,omitempty"`
	Databases      []string `json:"databases,omitempty"`
	CloudProviders []string `json:"cloud_providers,omitempty"`
	AppPaths       []string `json:"app_paths,omitempty"`
}

// DecoyProposal describes a stack-matched canary decoy proposed by DeceptionAgent.
type DecoyProposal struct {
	ID              string        `json:"id"`
	PluginID        string        `json:"plugin_id"`
	Tier            core.TrapTier `json:"tier"`
	TargetID        string        `json:"target_id"`
	Host            string        `json:"host,omitempty"`
	Location        string        `json:"location"`
	EnvVarName      string        `json:"env_var_name,omitempty"`
	DecoyRoute      string        `json:"decoy_route,omitempty"`
	RunbookPath     string        `json:"runbook_path,omitempty"`
	StackContext    string        `json:"stack_context,omitempty"`
	Reason          string        `json:"reason"`
	RelatedFindings []string      `json:"related_findings,omitempty"`
	CallbackHost    string        `json:"callback_host,omitempty"`
	Priority        int           `json:"priority"`
}

// TarpitLureRecommendation pairs a discovered recon/admin route pattern with a passive KYUU tarpit template.
type TarpitLureRecommendation struct {
	RoutePrefix   string `json:"route_prefix"`
	TemplateID    string `json:"template_id"`
	StackMatch    string `json:"stack_match"`
	IsolationNote string `json:"isolation_note"`
	Reason        string `json:"reason"`
}

// DeceptionPlanRequest passes stack fingerprints and contextual decoy proposals to DeceptionProvider.
type DeceptionPlanRequest struct {
	Target      TargetSpec       `json:"target"`
	Stack       StackFingerprint `json:"stack"`
	Facts       []core.Fact      `json:"facts,omitempty"`
	Findings    []core.Finding   `json:"findings,omitempty"`
	Proposals   []DecoyProposal  `json:"proposals,omitempty"`
	CallbackURL string           `json:"callback_url,omitempty"`
}

// DeceptionPlanResult holds the generated two-tier canary TrapBundle and tarpit lure recommendations.
// Proposals are the decoys the provider placed; the mission reports them instead of the request's proposals.
// PlanError is why no TrapBundle was planned; the mission goes on without one.
type DeceptionPlanResult struct {
	Candidates  []core.TrapCandidate       `json:"candidates,omitempty"`
	Proposals   []DecoyProposal            `json:"proposals,omitempty"`
	Bundle      *core.TrapBundle           `json:"bundle,omitempty"`
	TarpitLures []TarpitLureRecommendation `json:"tarpit_lures,omitempty"`
	PlanError   string                     `json:"plan_error,omitempty"`
}

// DeceptionProvider decouples two-tier canary TrapBundle generation and tarpit lure planning.
type DeceptionProvider interface {
	PlanDeception(ctx context.Context, req DeceptionPlanRequest) (DeceptionPlanResult, error)
}

// HardeningStep represents one conflict-checked deterministic remediation action in priority order.
type HardeningStep struct {
	Order     int            `json:"order"`
	FindingID string         `json:"finding_id,omitempty"`
	RuleID    string         `json:"rule_id,omitempty"`
	Title     string         `json:"title"`
	Severity  core.RiskLevel `json:"severity"`
	PublicKEV bool           `json:"public_kev,omitempty"`
	core.RemediationPlan
	ConflictChecked bool   `json:"conflict_checked"`
	ConflictNotes   string `json:"conflict_notes,omitempty"`
}

// HardeningPlan packages Top-5 + uncapped KEV+Public remediation steps after cross-checking
// that egress restrictions do not block canary callbacks or management access.
type HardeningPlan struct {
	TopPushFindings     []core.Finding  `json:"top_push_findings,omitempty"`
	Steps               []HardeningStep `json:"steps,omitempty"`
	AllowedCanaryEgress []string        `json:"allowed_canary_egress,omitempty"`
	ConflictsResolved   []string        `json:"conflicts_resolved,omitempty"`
	Narrative           string          `json:"narrative,omitempty"`
}

// ContainmentActionRecord describes one policy-gated emergency containment action (executed, drafted, or rejected by anti-lockout guard).
type ContainmentActionRecord struct {
	ActionID      string     `json:"action_id"`
	Kind          string     `json:"kind"`
	Target        string     `json:"target"`
	Status        string     `json:"status"`
	Reason        string     `json:"reason,omitempty"`
	TTL           string     `json:"ttl,omitempty"`
	RollbackToken string     `json:"rollback_token,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

// ContainmentRequest supplies deterministic compromise evidence and the pre-containment forensic freeze receipt.
type ContainmentRequest struct {
	Target                TargetSpec             `json:"target"`
	Findings              []core.Finding         `json:"findings,omitempty"`
	Alerts                []core.IntrusionAlert  `json:"alerts,omitempty"`
	ForensicBundle        *ForensicBundleSummary `json:"forensic_bundle,omitempty"`
	RequireForensicFreeze bool                   `json:"require_forensic_freeze"`
	RequestedMode         string                 `json:"requested_mode,omitempty"`
}

// ContainmentSummary records executed/drafted emergency stop-bleeding actions, forensic freeze linkage, and rollback scripts.
type ContainmentSummary struct {
	Mode               string                    `json:"mode"`
	Triggered          bool                      `json:"triggered"`
	ForensicFrozen     bool                      `json:"forensic_frozen"`
	ForensicBundleID   string                    `json:"forensic_bundle_id,omitempty"`
	ForensicMerkleRoot string                    `json:"forensic_merkle_root,omitempty"`
	ForensicBundlePath string                    `json:"forensic_bundle_path,omitempty"`
	Actions            []ContainmentActionRecord `json:"actions,omitempty"`
	ContainScriptPath  string                    `json:"contain_script_path,omitempty"`
	ContainScript      string                    `json:"contain_script,omitempty"`
	RollbackScriptPath string                    `json:"rollback_script_path,omitempty"`
	RollbackScript     string                    `json:"rollback_script,omitempty"`
	LedgerHashes       []string                  `json:"ledger_hashes,omitempty"`
	Notes              string                    `json:"notes,omitempty"`
}

// ContainmentProvider evaluates and executes policy-gated emergency stop-bleeding containment
// with anti-lockout safety guards, forensic-freeze-first enforcement, and rollback script generation.
type ContainmentProvider interface {
	EvaluateAndContain(ctx context.Context, req ContainmentRequest) (ContainmentSummary, error)
}

// AnomalySummary carries a coalesced anomaly evidence bundle into an auto-awakened Kyuu mission
// without importing internal/anomaly.
type AnomalySummary struct {
	BundleID           string         `json:"bundle_id"`
	Signature          string         `json:"signature"`
	Category           string         `json:"category"`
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
	FirstSeen          time.Time      `json:"first_seen,omitempty"`
	LastSeen           time.Time      `json:"last_seen,omitempty"`
	Summary            string         `json:"summary"`
	// Deed is what the source did.
	Deed core.Deed `json:"deed,omitempty"`
	// AskFirst leaves every action to a person.
	AskFirst core.AskReason `json:"ask_first,omitempty"`
}

// AutoDefensePolicy controls autonomous WAF rule modification and firewall hot-deployment guardrails.
type AutoDefensePolicy struct {
	Enabled                bool          `json:"enabled"`
	Mode                   string        `json:"mode,omitempty"` // observe | dry_run | approve_only | auto
	AllowWAFModify         bool          `json:"allow_waf_modify"`
	AllowFirewallHotDeploy bool          `json:"allow_firewall_hot_deploy"`
	DefaultWAFAction       string        `json:"default_waf_action,omitempty"`
	WAFBackend             string        `json:"waf_backend,omitempty"`
	DefaultTTL             time.Duration `json:"default_ttl,omitempty"`
	MaxTTL                 time.Duration `json:"max_ttl,omitempty"`
}

// EffectiveMode returns the normalized auto-defense mode (defaulting to observe).
func (p AutoDefensePolicy) EffectiveMode() string {
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case core.AutoDefenseModeObserve, core.AutoDefenseModeDryRun, core.AutoDefenseModeApproveOnly, core.AutoDefenseModeAuto:
		return strings.ToLower(strings.TrimSpace(p.Mode))
	default:
		return core.AutoDefenseModeObserve
	}
}

// ClampTTL enforces default and maximum TTL ceilings (never exceeding 168h).
func (p AutoDefensePolicy) ClampTTL(requested time.Duration) time.Duration {
	defTTL := p.DefaultTTL
	if defTTL <= 0 {
		defTTL = core.DefaultAutoDefenseTTL
	}
	maxTTL := p.MaxTTL
	if maxTTL <= 0 || maxTTL > core.MaxAutoDefenseTTL {
		maxTTL = core.MaxAutoDefenseTTL
	}
	if requested <= 0 {
		requested = defTTL
	}
	if requested > maxTTL {
		requested = maxTTL
	}
	return requested
}

// WAFRateLimitSpec defines structured rate-limiting parameters for WAF rules.
type WAFRateLimitSpec struct {
	RequestsPerPeriod int `json:"requests_per_period"`
	PeriodSeconds     int `json:"period_seconds"`
	MitigationSeconds int `json:"mitigation_seconds,omitempty"`
}

// WAFRulePredicate defines safe, structured WAF matching conditions (never raw arbitrary config strings).
type WAFRulePredicate struct {
	SourceCIDRs       []string          `json:"source_cidrs,omitempty"`
	Hostnames         []string          `json:"hostnames,omitempty"`
	PathPrefixes      []string          `json:"path_prefixes,omitempty"`
	PathContains      []string          `json:"path_contains,omitempty"`
	Methods           []string          `json:"methods,omitempty"`
	UserAgentContains []string          `json:"user_agent_contains,omitempty"`
	HeaderMatches     map[string]string `json:"header_matches,omitempty"`
	HeaderExists      []string          `json:"header_exists,omitempty"`
}

// IsEmpty reports whether the predicate has no matching criteria.
func (p WAFRulePredicate) IsEmpty() bool {
	return len(p.SourceCIDRs) == 0 && len(p.Hostnames) == 0 && len(p.PathPrefixes) == 0 &&
		len(p.PathContains) == 0 && len(p.Methods) == 0 && len(p.UserAgentContains) == 0 &&
		len(p.HeaderMatches) == 0 && len(p.HeaderExists) == 0
}

// WAFRuleSpec specifies a structured WAF rule creation or in-place modification request.
type WAFRuleSpec struct {
	Backend     string            `json:"backend,omitempty"` // cloudflare | local_nginx | local_caddy | auto
	ZoneID      string            `json:"zone_id,omitempty"`
	TargetID    string            `json:"target_id,omitempty"`
	RuleID      string            `json:"rule_id,omitempty"`
	Description string            `json:"description,omitempty"`
	Action      string            `json:"action"` // managed_challenge | js_challenge | block | rate_limit | log
	Predicate   WAFRulePredicate  `json:"predicate"`
	RateLimit   *WAFRateLimitSpec `json:"rate_limit,omitempty"`
	TTL         time.Duration     `json:"ttl,omitempty"`
	Reason      string            `json:"reason,omitempty"`
	DryRun      bool              `json:"dry_run,omitempty"`
	ApproveOnly bool              `json:"approve_only,omitempty"`
	AnomalyID   string            `json:"anomaly_id,omitempty"`
	RuleEvidence
}

// RuleEvidence is what the anomalies of the mission say about a rule. A model has no say in it.
type RuleEvidence struct {
	Confirmed bool           `json:"-"` // the anomalies show the source of the rule for sure
	Deed      core.Deed      `json:"-"` // what the sources did
	Ask       core.AskReason `json:"-"` // why a person decides
}

// WAFLiveRule summarizes a live WAF rule inspected on Cloudflare or a local reverse proxy.
type WAFLiveRule struct {
	Backend     string `json:"backend"`
	ZoneID      string `json:"zone_id,omitempty"`
	TargetID    string `json:"target_id,omitempty"`
	RuleID      string `json:"rule_id"`
	Action      string `json:"action"`
	Expression  string `json:"expression,omitempty"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	KyuuManaged bool   `json:"kyuu_managed,omitempty"`
}

// WAFRulePreview is the compiled, safety-checked preview of a structured WAF rule before deployment.
type WAFRulePreview struct {
	Backend            string   `json:"backend"`
	Action             string   `json:"action"`
	Expression         string   `json:"expression"`
	RulePreviewSummary string   `json:"rule_preview_summary,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
	SafeToApply        bool     `json:"safe_to_apply"`
}

// WAFRuleResult records the outcome of creating, modifying, or previewing a WAF rule.
type WAFRuleResult struct {
	ActionID       string     `json:"action_id"`
	Backend        string     `json:"backend"`
	ZoneID         string     `json:"zone_id,omitempty"`
	TargetID       string     `json:"target_id,omitempty"`
	RuleID         string     `json:"rule_id,omitempty"`
	Operation      string     `json:"operation,omitempty"` // create | update | preview | queued | existing
	Action         string     `json:"action"`
	Expression     string     `json:"expression,omitempty"`
	Status         string     `json:"status"` // applied | already_active | dry_run | pending_approval | rejected | rolled_back
	DryRun         bool       `json:"dry_run"`
	Reason         string     `json:"reason,omitempty"`
	TTL            string     `json:"ttl,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	RollbackToken  string     `json:"rollback_token,omitempty"`
	LedgerHash     string     `json:"ledger_hash,omitempty"`
	ReloadVerified bool       `json:"reload_verified,omitempty"`
	Warnings       []string   `json:"warnings,omitempty"`
}

// FirewallRuleSpec specifies a structured host firewall hot-deployment request.
type FirewallRuleSpec struct {
	TargetID    string         `json:"target_id,omitempty"`
	Kind        string         `json:"kind"` // block_source | restrict_service_port | rate_limit_port | block_oob_egress
	Source      string         `json:"source,omitempty"`
	Port        int            `json:"port,omitempty"`
	Proto       string         `json:"proto,omitempty"` // tcp | udp
	RatePerSec  int            `json:"rate_per_sec,omitempty"`
	Burst       int            `json:"burst,omitempty"`
	Domains     []string       `json:"domains,omitempty"`
	AllowCIDRs  []string       `json:"allow_cidrs,omitempty"`
	TTL         time.Duration  `json:"ttl,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	DryRun      bool           `json:"dry_run,omitempty"`
	ApproveOnly bool           `json:"approve_only,omitempty"`
	AnomalyID   string         `json:"anomaly_id,omitempty"`
	Severity    core.RiskLevel `json:"-"` // derived locally from matched blackboard anomaly evidence
	RuleEvidence
}

// FirewallLiveState summarizes the inspected firewall backend and currently active Kyuu-managed rules.
type FirewallLiveState struct {
	TargetID     string                 `json:"target_id,omitempty"`
	Backend      string                 `json:"backend"` // nftables | iptables | ufw | dry_run | unknown
	ActiveRules  int                    `json:"active_rules"`
	Summary      string                 `json:"summary,omitempty"`
	Actions      []DefenseActionSummary `json:"actions,omitempty"`
	Capabilities []string               `json:"capabilities,omitempty"`
}

// FirewallDeployResult records the outcome of a structured firewall hot-deployment action.
type FirewallDeployResult struct {
	ActionID       string     `json:"action_id"`
	TargetID       string     `json:"target_id,omitempty"`
	Backend        string     `json:"backend,omitempty"`
	Kind           string     `json:"kind"`
	Subject        string     `json:"subject,omitempty"`
	Status         string     `json:"status"` // applied | already_active | dry_run | pending_approval | rejected | rolled_back
	DryRun         bool       `json:"dry_run"`
	Reason         string     `json:"reason,omitempty"`
	TTL            string     `json:"ttl,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	RollbackToken  string     `json:"rollback_token,omitempty"`
	LedgerHash     string     `json:"ledger_hash,omitempty"`
	ReloadVerified bool       `json:"reload_verified,omitempty"`
	Warnings       []string   `json:"warnings,omitempty"`
}

// DefenseActionSummary summarizes one active, pending, or historical WAF/firewall action.
type DefenseActionSummary struct {
	ActionID      string     `json:"action_id"`
	Plane         string     `json:"plane"` // waf | firewall
	Backend       string     `json:"backend,omitempty"`
	Kind          string     `json:"kind"`
	Target        string     `json:"target,omitempty"`
	Subject       string     `json:"subject,omitempty"`
	Status        string     `json:"status"`
	Reason        string     `json:"reason,omitempty"`
	TTL           string     `json:"ttl,omitempty"`
	RollbackToken string     `json:"rollback_token,omitempty"`
	CreatedAt     *time.Time `json:"created_at,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

// RollbackResult records the outcome of rolling back a previously deployed WAF or firewall rule.
type RollbackResult struct {
	ActionID   string `json:"action_id"`
	Plane      string `json:"plane,omitempty"`
	Backend    string `json:"backend,omitempty"`
	Status     string `json:"status"` // rolled_back | not_found | failed
	Reason     string `json:"reason,omitempty"`
	LedgerHash string `json:"ledger_hash,omitempty"`
}

// WAFProvider decouples structured WAF rule inspection, preview, create/modify, and rollback
// across Cloudflare edge WAF and local Nginx/Caddy WAF backends.
type WAFProvider interface {
	InspectWAF(ctx context.Context, target TargetSpec, zoneID string) ([]WAFLiveRule, error)
	PreviewWAFRule(ctx context.Context, spec WAFRuleSpec) (WAFRulePreview, error)
	UpsertWAFRule(ctx context.Context, spec WAFRuleSpec) (WAFRuleResult, error)
	RollbackWAFRule(ctx context.Context, actionID, reason string) (RollbackResult, error)
	ListWAFActions(ctx context.Context, status string, limit int) ([]DefenseActionSummary, error)
}

// FirewallHotDeployProvider decouples host firewall inspection, atomic hot-deployment,
// and instant rollback with anti-lockout verification.
type FirewallHotDeployProvider interface {
	InspectFirewall(ctx context.Context, target TargetSpec) (FirewallLiveState, error)
	HotDeployFirewallRule(ctx context.Context, target TargetSpec, spec FirewallRuleSpec) (FirewallDeployResult, error)
	RollbackFirewallRule(ctx context.Context, target TargetSpec, actionID, reason string) (RollbackResult, error)
	ListFirewallActions(ctx context.Context, status string, limit int) ([]DefenseActionSummary, error)
}

// SpecialistTask represents one specialist assignment inside a DAGStage.
type SpecialistTask struct {
	Agent        AgentRole   `json:"agent"`
	Objective    string      `json:"objective"`
	Level        llm.Level   `json:"level,omitempty"` // empty for the usual one
	FocusTargets []string    `json:"focus_targets,omitempty"`
	DependsOn    []AgentRole `json:"depends_on,omitempty"`
}

// DAGStage groups independent SpecialistTasks that execute concurrently before the next stage begins.
type DAGStage struct {
	StageID  string           `json:"stage_id"`
	Parallel bool             `json:"parallel"`
	Tasks    []SpecialistTask `json:"tasks"`
}

// ExecutionDAG captures CommanderAgent's explicit multi-stage specialist execution plan (Phase 1 or dynamic Phase 2 re-plan).
type ExecutionDAG struct {
	Phase           int         `json:"phase"`
	RecommendedMode MissionMode `json:"recommended_mode"`
	Reason          string      `json:"reason"`
	Stages          []DAGStage  `json:"stages"`
	PlannedAt       time.Time   `json:"planned_at"`
}

// LookProvider asks a configured server one fresh read-only question by its exact ID.
type LookProvider interface {
	Servers() []string
	Look(ctx context.Context, server, look, arg string) (any, error)
}

// Providers aggregates the decoupled capability providers wired into Orchestrator.
type Providers struct {
	Target      TargetReconProvider
	Rules       RuleAuditProvider
	Forensics   ForensicsProvider
	Deception   DeceptionProvider
	Containment ContainmentProvider
	WAF         WAFProvider
	Firewall    FirewallHotDeployProvider
	Look        LookProvider
	// Lent returns further tools for a specialist, or nil. Permit is asked before each of them, and it may wait for a
	// person. Without Permit none is lent.
	Lent   func(AgentRole, *llm.Redactor) []toolbridge.Tool
	Permit func(ctx context.Context, act core.AgentAct, tool, server string) (bool, error)
}

// MissionRequest specifies a single-target multi-agent defense or emergency DFIR mission.
type MissionRequest struct {
	MissionID             string                  `json:"mission_id,omitempty"`
	Target                string                  `json:"target"`
	Goal                  string                  `json:"goal,omitempty"`
	InitialMode           MissionMode             `json:"initial_mode,omitempty"`
	InitialFacts          []core.Fact             `json:"initial_facts,omitempty"`
	InitialAlerts         []core.IntrusionAlert   `json:"initial_alerts,omitempty"`
	TrapEvents            []core.TrapTriggerEvent `json:"trap_events,omitempty"`
	Anomalies             []AnomalySummary        `json:"anomalies,omitempty"`
	FastTriage            bool                    `json:"fast_triage,omitempty"`
	AutoDefense           AutoDefensePolicy       `json:"auto_defense,omitempty"`
	CallbackURL           string                  `json:"callback_url,omitempty"`
	ContainmentMode       string                  `json:"containment_mode,omitempty"`
	EncryptForensicBundle bool                    `json:"encrypt_forensic_bundle,omitempty"`
	MissionTokenBudget    int                     `json:"mission_token_budget,omitempty"`
	Now                   time.Time               `json:"now,omitempty"`
	// Tasks names the specialists to run, each on its own objective. Nobody else runs. Without tasks the commander
	// plans for the whole team.
	Tasks []SpecialistTask `json:"tasks,omitempty"`
	// Language is the one that specialists report in when an LLM runs them. Empty is English for operators.
	Language string `json:"language,omitempty"`
	// Known is what the caller knows and the facts do not hold, such as the decoys in place. LLM specialists read it.
	Known string `json:"known,omitempty"`
}

// MissionReport is the comprehensive, locally restored blue-team mission output returned by Orchestrator.RunMission.
type MissionReport struct {
	MissionID         string                     `json:"mission_id"`
	Goal              string                     `json:"goal"`
	Target            TargetSpec                 `json:"target"`
	InitialMode       MissionMode                `json:"initial_mode"`
	FinalMode         MissionMode                `json:"final_mode"`
	Escalated         bool                       `json:"escalated"`
	DAGs              []ExecutionDAG             `json:"dags"`
	AssetGraph        AssetGraph                 `json:"asset_graph"`
	Stack             StackFingerprint           `json:"stack"`
	FactsCount        int                        `json:"facts_count"`
	Hypotheses        []Hypothesis               `json:"hypotheses,omitempty"`
	Findings          []core.Finding             `json:"findings,omitempty"`
	TopPushFindings   []core.Finding             `json:"top_push_findings,omitempty"`
	ZeroTrust         core.ZeroTrustScore        `json:"zero_trust"`
	Anomalies         []AnomalySummary           `json:"anomalies,omitempty"`
	WAFActions        []WAFRuleResult            `json:"waf_actions,omitempty"`
	FirewallActions   []FirewallDeployResult     `json:"firewall_actions,omitempty"`
	ForensicBundle    *ForensicBundleSummary     `json:"forensic_bundle,omitempty"`
	ForensicNarrative string                     `json:"forensic_narrative,omitempty"`
	DecoyProposals    []DecoyProposal            `json:"decoy_proposals,omitempty"`
	TrapBundle        *core.TrapBundle           `json:"trap_bundle,omitempty"`
	TrapBundleError   string                     `json:"trap_bundle_error,omitempty"`
	TarpitLures       []TarpitLureRecommendation `json:"tarpit_lures,omitempty"`
	Hardening         HardeningPlan              `json:"hardening"`
	Containment       *ContainmentSummary        `json:"containment,omitempty"`
	// SourceFailures lists what the mission could not look at. Its findings do not cover them.
	SourceFailures []core.SourceFailure `json:"source_failures,omitempty"`
	// Unread lists the parts of the hosts read that the collector had no access to.
	Unread         []core.UnreadPart     `json:"unread,omitempty"`
	AgentSummaries map[AgentRole]string  `json:"agent_summaries,omitempty"`
	TokenUsage     MissionTokenUsage     `json:"token_usage"`
	Trace          []TraceEvent          `json:"trace"`
	LedgerEntry    *security.LedgerEntry `json:"ledger_entry,omitempty"`
	LLMUsed        bool                  `json:"llm_used"`
	StartedAt      time.Time             `json:"started_at"`
	CompletedAt    time.Time             `json:"completed_at"`
}
