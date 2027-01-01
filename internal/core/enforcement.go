package core

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Enforcement modes.
const (
	// EnforcementModeAuto lets the deterministic classifier execute, queue, or refuse each action.
	EnforcementModeAuto = "auto"
	// EnforcementModeApproveOnly queues every action until a person approves it. It is the default.
	EnforcementModeApproveOnly = "approve_only"
	EnforcementModeDryRun      = "dry_run"
	EnforcementModeObserve     = "observe"
)

// Enforcement TTL defaults and ceiling.
const (
	DefaultEnforcementTTL         = 24 * time.Hour
	MaxEnforcementTTL             = 168 * time.Hour
	DefaultEnforcementApprovalTTL = 24 * time.Hour
)

// AI application types accepted in enforcement.ai_apps.
const (
	EnforcementAppOpenWebUI = "open_webui"
	EnforcementAppLiteLLM   = "litellm"
)

// EnforcementKindNames lists the action kinds accepted in enforcement.rules.
var EnforcementKindNames = []string{
	"restrict_service_port",
	"rate_limit_port",
	"block_oob_egress",
	"block_source",
	"block_sources",
	"disable_chat_ui_item",
	"block_gateway_key",
	"waf_rule",
}

// LocalWAFConfig configures optional local reverse-proxy WAF snippet hot-reload (Nginx or Caddy).
// Disabled by default; writes only to a dedicated drop-in SnippetDir and never overwrites main proxy configs.
type LocalWAFConfig struct {
	Enabled    bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Engine     string `json:"engine,omitempty" yaml:"engine,omitempty"`           // "nginx", "caddy", or "auto"
	SnippetDir string `json:"snippet_dir,omitempty" yaml:"snippet_dir,omitempty"` // dedicated KYUU-managed drop-in dir
	ConfigPath string `json:"config_path,omitempty" yaml:"config_path,omitempty"` // optional main config for syntax validation
	BinaryPath string `json:"binary_path,omitempty" yaml:"binary_path,omitempty"` // optional allowlisted absolute binary path
	// Decoy is where `kyuu tarpit` listens, such as 127.0.0.1:18080. With it, whoever attacks a website behind this proxy gets
	// the decoy site in place of a block. Cost: a visitor whom KYUU takes for an attacker sees made-up pages until the rule
	// ends, and the decoy has to run beside the website. Caddy also needs the named route kyuu_decoy.
	Decoy string `json:"decoy,omitempty" yaml:"decoy,omitempty"`
}

// DefaultDecoyAddress is where deploy/tarpit/docker-compose.isolated.yml puts the decoy site.
const DefaultDecoyAddress = "127.0.0.1:18080"

// checkDecoyAddress accepts this machine and private networks only: the requests of a client go there.
func checkDecoyAddress(raw string) error {
	at, err := netip.ParseAddrPort(raw)
	if err != nil || at.Port() == 0 || !at.Addr().IsLoopback() && !at.Addr().IsPrivate() {
		return fmt.Errorf("core: enforcement.local_waf.decoy %q must be a port of this machine or of a private network, such as %s", raw, DefaultDecoyAddress)
	}
	return nil
}

// Configured reports whether local_waf has any field set.
func (l LocalWAFConfig) Configured() bool {
	return l.Enabled || strings.TrimSpace(l.Engine) != "" || strings.TrimSpace(l.SnippetDir) != "" ||
		strings.TrimSpace(l.ConfigPath) != "" || strings.TrimSpace(l.BinaryPath) != "" || l.Decoy != ""
}

// Validate checks local reverse-proxy WAF settings.
func (l LocalWAFConfig) Validate() error {
	if !l.Configured() {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(l.Engine)) {
	case "", "auto", "nginx", "local_nginx", "caddy", "local_caddy":
	default:
		return fmt.Errorf("core: enforcement.local_waf.engine %q must be auto, nginx, or caddy", l.Engine)
	}
	if l.Enabled && strings.TrimSpace(l.SnippetDir) == "" {
		return errors.New("core: enforcement.local_waf.snippet_dir is required when local_waf is enabled")
	}
	if l.Decoy != "" {
		if err := checkDecoyAddress(l.Decoy); err != nil {
			return err
		}
	}
	for label, p := range map[string]string{
		"snippet_dir": l.SnippetDir,
		"config_path": l.ConfigPath,
		"binary_path": l.BinaryPath,
	} {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, "\r\n\t;|&$`'\"\\") {
			return fmt.Errorf("core: enforcement.local_waf.%s %q must be a clean absolute path", label, p)
		}
	}
	return nil
}

// EnforcementConfig configures direct blocking. Defaults live in the accessors so configs without this
// section keep their exact bytes when saved again.
type EnforcementConfig struct {
	Mode        string             `json:"mode,omitempty" yaml:"mode,omitempty"`
	Rules       EnforcementRules   `json:"rules,omitempty" yaml:"rules,omitempty"`
	AllowCIDRs  []string           `json:"allow_cidrs,omitempty" yaml:"allow_cidrs,omitempty"`
	DefaultTTL  string             `json:"default_ttl,omitempty" yaml:"default_ttl,omitempty"`
	MaxTTL      string             `json:"max_ttl,omitempty" yaml:"max_ttl,omitempty"`
	ApprovalTTL string             `json:"approval_ttl,omitempty" yaml:"approval_ttl,omitempty"`
	AIApps      []EnforcementAIApp `json:"ai_apps,omitempty" yaml:"ai_apps,omitempty"`
	LocalWAF    LocalWAFConfig     `json:"local_waf,omitempty" yaml:"local_waf,omitempty"`
	// Hold, such as 15m, lets KYUU block an attacker at once for this long while it asks, in the mode approve_only. Empty
	// means that it only asks. Cost: a visitor whom KYUU takes for an attacker stays outside until then.
	Hold string `json:"hold,omitempty" yaml:"hold,omitempty"`
}

// DefaultEnforcementHold is how long a hold lasts that a person switched on in the console.
const DefaultEnforcementHold = 15 * time.Minute

// EffectiveHold returns how long KYUU blocks an attacker while it asks, or zero.
func (e EnforcementConfig) EffectiveHold() (time.Duration, error) {
	raw := strings.TrimSpace(e.Hold)
	if raw == "" || raw == "off" {
		return 0, nil
	}
	d, err := ParseEnforcementDuration(raw)
	if err != nil || d < 5*time.Minute || d > time.Hour {
		return 0, fmt.Errorf("core: enforcement.hold %q must be from 5m to 1h, or off", raw)
	}
	return d.Truncate(time.Minute), nil
}

// EnforcementRules are operator overrides of the default judgement. Deny always wins, then ask, then allow.
// Syntax: kind, kind(arg) or kind(arg@target), with * and ? wildcards.
type EnforcementRules struct {
	Allow []string `json:"allow,omitempty" yaml:"allow,omitempty"`
	Ask   []string `json:"ask,omitempty" yaml:"ask,omitempty"`
	Deny  []string `json:"deny,omitempty" yaml:"deny,omitempty"`
}

// EnforcementAIApp is one Open WebUI or LiteLLM instance KYUU may act on through its admin API.
type EnforcementAIApp struct {
	ID             string `json:"id" yaml:"id"`
	Type           string `json:"type" yaml:"type"`
	TargetID       string `json:"target_id" yaml:"target_id"`
	BaseURL        string `json:"base_url" yaml:"base_url"`
	APIKeyVaultRef string `json:"api_key_vault_ref" yaml:"api_key_vault_ref"`
	CACertPath     string `json:"ca_cert_path,omitempty" yaml:"ca_cert_path,omitempty"`
}

// Configured reports whether the enforcement section carries any setting.
func (e EnforcementConfig) Configured() bool {
	return strings.TrimSpace(e.Mode) != "" || len(e.Rules.Allow)+len(e.Rules.Ask)+len(e.Rules.Deny) > 0 ||
		len(e.AllowCIDRs) > 0 || strings.TrimSpace(e.DefaultTTL) != "" || strings.TrimSpace(e.MaxTTL) != "" ||
		strings.TrimSpace(e.ApprovalTTL) != "" || len(e.AIApps) > 0 || e.LocalWAF.Configured() || strings.TrimSpace(e.Hold) != ""
}

// EffectiveMode returns the normalized mode. KYUU acts by itself only where the configuration says auto.
func (e EnforcementConfig) EffectiveMode() (string, error) {
	return NormalizeEnforcementMode(e.Mode)
}

// NormalizeEnforcementMode maps accepted spellings to auto, approve_only, dry_run, or observe.
func NormalizeEnforcementMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto":
		return EnforcementModeAuto, nil
	case "", "approve_only", "approve-only", "approve":
		return EnforcementModeApproveOnly, nil
	case "dry_run", "dry-run", "dryrun":
		return EnforcementModeDryRun, nil
	case "observe", "off":
		return EnforcementModeObserve, nil
	default:
		return "", fmt.Errorf("core: enforcement.mode %q must be auto, approve_only, dry_run, or observe", raw)
	}
}

// EffectiveTTLs returns default_ttl, max_ttl and approval_ttl with defaults applied.
func (e EnforcementConfig) EffectiveTTLs() (defTTL, maxTTL, approvalTTL time.Duration, err error) {
	maxTTL = MaxEnforcementTTL
	if raw := strings.TrimSpace(e.MaxTTL); raw != "" {
		d, perr := ParseEnforcementDuration(raw)
		if perr != nil || d <= 0 || d > MaxEnforcementTTL {
			return 0, 0, 0, fmt.Errorf("core: enforcement.max_ttl %q must be a positive duration of at most 168h", raw)
		}
		maxTTL = d
	}
	defTTL = DefaultEnforcementTTL
	if raw := strings.TrimSpace(e.DefaultTTL); raw != "" {
		d, perr := ParseEnforcementDuration(raw)
		if perr != nil || d <= 0 {
			return 0, 0, 0, fmt.Errorf("core: enforcement.default_ttl %q must be a positive duration", raw)
		}
		defTTL = d
	}
	if defTTL > maxTTL {
		return 0, 0, 0, fmt.Errorf("core: enforcement.default_ttl %s exceeds max_ttl %s", defTTL, maxTTL)
	}
	approvalTTL = DefaultEnforcementApprovalTTL
	if raw := strings.TrimSpace(e.ApprovalTTL); raw != "" {
		d, perr := ParseEnforcementDuration(raw)
		if perr != nil || d <= 0 || d > MaxEnforcementTTL {
			return 0, 0, 0, fmt.Errorf("core: enforcement.approval_ttl %q must be a positive duration of at most 168h", raw)
		}
		approvalTTL = d
	}
	return defTTL, maxTTL, approvalTTL, nil
}

// ParseEnforcementDuration accepts Go durations ("24h", "90m") and whole days ("7d").
func ParseEnforcementDuration(raw string) (time.Duration, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 0 || n > 3650 {
			return 0, fmt.Errorf("core: invalid duration %q", raw)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// ParsedAllowCIDRs returns enforcement.allow_cidrs as canonical prefixes (single addresses become /32 or /128).
func (e EnforcementConfig) ParsedAllowCIDRs() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(e.AllowCIDRs))
	for i, raw := range e.AllowCIDRs {
		p, err := ParseAddrOrPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("core: enforcement.allow_cidrs[%d] %q: %w", i, raw, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseAddrOrPrefix parses an IP address or CIDR into a masked prefix without zone.
func ParseAddrOrPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, errors.New("empty address")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr := p.Addr()
		if addr.Zone() != "" {
			return netip.Prefix{}, errors.New("zoned address")
		}
		if addr.Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, errors.New("mapped prefix shorter than /96")
			}
			p = netip.PrefixFrom(addr.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, errors.New("zoned address")
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

var enforcementRulePattern = regexp.MustCompile(`^([a-z_*?]+)(\(([^()\s]*)\))?$`)

// ValidateEnforcementRule checks rule syntax and that the kind names a known action (wildcards allowed).
func ValidateEnforcementRule(raw string) error {
	s := strings.ToLower(strings.TrimSpace(raw))
	m := enforcementRulePattern.FindStringSubmatch(s)
	if m == nil {
		return fmt.Errorf("core: enforcement rule %q must look like kind, kind(arg) or kind(arg@target)", raw)
	}
	kind := m[1]
	if !strings.ContainsAny(kind, "*?") {
		known := false
		for _, k := range EnforcementKindNames {
			if k == kind {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("core: enforcement rule %q names unknown action %q", raw, kind)
		}
	}
	if m[2] != "" && (strings.Count(m[3], "@") > 1 || m[3] == "") {
		return fmt.Errorf("core: enforcement rule %q has an empty or malformed argument", raw)
	}
	return nil
}

var enforcementAppIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Validate checks enforcement settings.
func (e EnforcementConfig) Validate() error {
	if _, err := e.EffectiveMode(); err != nil {
		return err
	}
	if _, _, _, err := e.EffectiveTTLs(); err != nil {
		return err
	}
	if _, err := e.ParsedAllowCIDRs(); err != nil {
		return err
	}
	if _, err := e.EffectiveHold(); err != nil {
		return err
	}
	for group, rules := range map[string][]string{"allow": e.Rules.Allow, "ask": e.Rules.Ask, "deny": e.Rules.Deny} {
		for i, r := range rules {
			if err := ValidateEnforcementRule(r); err != nil {
				return fmt.Errorf("core: enforcement.rules.%s[%d]: %w", group, i, err)
			}
		}
	}
	seen := make(map[string]bool, len(e.AIApps))
	for i, a := range e.AIApps {
		id := strings.TrimSpace(a.ID)
		if !enforcementAppIDPattern.MatchString(id) {
			return fmt.Errorf("core: enforcement.ai_apps[%d].id %q must be 1-64 letters, digits, '.', '_' or '-'", i, a.ID)
		}
		if seen[id] {
			return fmt.Errorf("core: duplicate enforcement.ai_apps id %q", id)
		}
		seen[id] = true
		switch strings.TrimSpace(a.Type) {
		case EnforcementAppOpenWebUI, EnforcementAppLiteLLM:
		default:
			return fmt.Errorf("core: enforcement.ai_apps[%d].type %q must be open_webui or litellm", i, a.Type)
		}
		if strings.TrimSpace(a.TargetID) == "" {
			return fmt.Errorf("core: enforcement.ai_apps[%d].target_id is required", i)
		}
		base := strings.ToLower(strings.TrimSpace(a.BaseURL))
		if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
			return fmt.Errorf("core: enforcement.ai_apps[%d].base_url must be an http(s) URL", i)
		}
		if looksLikeInlineSecret(a.APIKeyVaultRef) {
			return fmt.Errorf("core: enforcement.ai_apps[%d].api_key_vault_ref must be a vault key name, not a plaintext secret", i)
		}
	}
	if err := e.LocalWAF.Validate(); err != nil {
		return err
	}
	return nil
}

// EnforcementStatus is the lifecycle state of one enforcement action.
type EnforcementStatus string

const (
	EnforcementPending         EnforcementStatus = "pending"
	EnforcementApplying        EnforcementStatus = "applying" // sent; not confirmed yet
	EnforcementActive          EnforcementStatus = "active"
	EnforcementDrafted         EnforcementStatus = "drafted"
	EnforcementSimulated       EnforcementStatus = "simulated"
	EnforcementRefused         EnforcementStatus = "refused"
	EnforcementRejected        EnforcementStatus = "rejected"
	EnforcementApprovalExpired EnforcementStatus = "approval_expired"
	EnforcementExpired         EnforcementStatus = "expired"
	EnforcementRolledBack      EnforcementStatus = "rolled_back"
	EnforcementFailed          EnforcementStatus = "failed"
)

// EnforcementRecord is the persisted state of one enforcement action.
type EnforcementRecord struct {
	ID        string            `json:"id"`
	Key       string            `json:"key"`
	Kind      string            `json:"kind"`
	TargetID  string            `json:"target_id,omitempty"`
	Subject   string            `json:"subject"`
	Summary   string            `json:"summary"`
	Status    EnforcementStatus `json:"status"`
	Verdict   string            `json:"verdict"`
	Reason    string            `json:"reason"`
	Rule      string            `json:"rule,omitempty"`
	Severity  RiskLevel         `json:"severity,omitempty"`
	Source    string            `json:"source"`
	SourceRef string            `json:"source_ref,omitempty"`
	// Candidate holds the typed action as JSON so it can be classified again and executed after approval.
	Candidate string            `json:"candidate"`
	Channels  []string          `json:"channels,omitempty"`
	Receipts  map[string]string `json:"receipts,omitempty"`
	DraftDir  string            `json:"draft_dir,omitempty"`
	Actor     string            `json:"actor,omitempty"`
	Error     string            `json:"error,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
	// ExpiresAt is the rule expiry for active actions, the approval deadline for pending ones,
	// and the quiet period for refused, drafted, rejected and rolled back ones.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RenewedAt *time.Time `json:"renewed_at,omitempty"`
	// RuleTTL is the lifetime of the action, or the one it gets when it is approved. Zero means default_ttl.
	RuleTTL time.Duration `json:"rule_ttl,omitempty"`
	// Trial is set for an action that KYUU took by itself on the firewall of a server.
	Trial *EnforcementTrial `json:"trial,omitempty"`
	// Owner is set for a block that hits the owner.
	Owner *Owner `json:"owner,omitempty"`
	// Deed is what the source did, if the action is about a source.
	Deed Deed `json:"deed,omitempty"`
	// Undo is set while the action is being ended. Until every channel has confirmed, the action keeps its status.
	Undo *EnforcementUndo `json:"undo,omitempty"`
	// Auto is set for an action that KYUU took without a person.
	Auto bool `json:"auto,omitempty"`
	// Ended is why the action is over, as in Undo.Why.
	Ended string `json:"ended,omitempty"`
	// Hold is set for a short block that KYUU makes while it asks. It is the ID of the request.
	Hold string `json:"hold,omitempty"`
	// HeldUntil is set on that request: its source is blocked until then, or until a person answers.
	HeldUntil *time.Time `json:"held_until,omitempty"`
	// EdgeBy is the action whose block at Cloudflare keeps the source of this one out too. This one has none of its own.
	EdgeBy string `json:"edge_by,omitempty"`
	// EdgeEnds is set until Cloudflare has let go of the source. The action goes on elsewhere.
	EdgeEnds bool `json:"edge_ends,omitempty"`
	// Began is the server with the decoy, when the source tried the login in it on another one. Joint is the same for the blocks
	// of the source on both, see Question.
	Began string `json:"began,omitempty"`
	Joint string `json:"joint,omitempty"`
	// Again is set for a request about a new use of a decoy, whose source a person had let go of. There is one a day.
	Again bool `json:"again,omitempty"`
}

// Why an action that was wrong is over.
const (
	EndedMistake = "mistake" // a person said so
	EndedOwner   = "owner"   // it was against an address of the owner
	EndedWorse   = "worse"   // the server or a site stopped answering
)

// Question names what one answer decides, and one undo takes back: the action, or with Joint the blocks of its source on every
// server that the source went to. The short blocks before the answer go together too.
func (r EnforcementRecord) Question() string {
	if r.Joint == "" {
		return r.ID
	}
	if r.Hold != "" {
		return "hold " + r.Joint
	}
	return r.Joint
}

// Attack names the attack that the action is part of, or is empty.
func (r EnforcementRecord) Attack() string { return AttackID(r.AttackOn(), r.Deed) }

// AttackOn is the server of the attack. Whoever uses a decoy attacks the server with the decoy, wherever KYUU blocks them.
func (r EnforcementRecord) AttackOn() string {
	if r.Began != "" && r.Deed == DeedDecoy {
		return r.Began
	}
	return r.TargetID
}

// WaitsWithAttack reports whether the request only waits because KYUU asks about everything, or because the log does not
// say which server the attack is on. One answer does for all of those of its attack.
func (r EnforcementRecord) WaitsWithAttack() bool {
	return r.Status == EnforcementPending && r.Deed != "" && (r.Verdict == "execute" || r.UnsureServer()) && r.Owner == nil && r.Trial == nil
}

// UnsureServer reports whether the request is about the first of several servers because the log names none.
func (r EnforcementRecord) UnsureServer() bool { return r.Reason == string(AskUnsureServer) }

// Wrong reports whether the action should not have been taken.
func (r EnforcementRecord) Wrong() bool {
	return r.Ended == EndedMistake || r.Ended == EndedOwner || r.Ended == EndedWorse
}

// Open reports whether something of the action can be in effect. An action that was sent and never confirmed counts.
func (r EnforcementRecord) Open() bool {
	return r.Status == EnforcementApplying || r.Status == EnforcementActive
}

// Results of a trial.
const (
	TrialPassed = "passed"
	TrialWorse  = "worse"
)

// EnforcementTrial is the first part of the life of an action that nobody asked for. Its rules end by themselves at Until,
// unless KYUU finds before that the server answers as it did.
type EnforcementTrial struct {
	// Until is nil as long as nothing was sent.
	Until *time.Time `json:"until,omitempty"`
	// Before and After hold how the server answered: "login" with "ok", and its sites with their HTTP status. What gave no
	// answer is empty.
	Before map[string]string `json:"before,omitempty"`
	After  map[string]string `json:"after,omitempty"`
	// NotChecked names what KYUU cannot look at on this server: "login", "sites", "logins" (who is logged in there).
	NotChecked []string `json:"not_checked,omitempty"`
	// Result is empty during the trial.
	Result string `json:"result,omitempty"`
}

// OnTrial reports whether KYUU has not decided yet about an action that it took by itself.
func (r EnforcementRecord) OnTrial() bool {
	return r.Open() && r.Undo == nil && r.Trial != nil && r.Trial.Result == ""
}

// EnforcementUndo is the end of an action that some channel has not confirmed yet.
type EnforcementUndo struct {
	// Status is the status of the action once it is gone everywhere: expired, rolled_back or failed.
	Status EnforcementStatus `json:"status"`
	Actor  string            `json:"actor"`
	// Why is expiry, manual, off, removed, failed or one of the reasons above.
	Why string `json:"why"`
	// Error stays on the closed record.
	Error string `json:"error,omitempty"`
	// QuietUntil is how long the same action is not started again by itself.
	QuietUntil *time.Time `json:"quiet_until,omitempty"`
	// Gone lists the channels on which nothing is left.
	Gone []string `json:"gone,omitempty"`
}

// ServerCheck is the last comparison of the records with the rules on a server.
type ServerCheck struct {
	Server string    `json:"server"`
	Tried  time.Time `json:"tried"`
	// Error says why the rules could not be read or corrected. The numbers are those of At, the last time they were read.
	Error  string    `json:"error,omitempty"`
	At     time.Time `json:"at"`
	Ledger int       `json:"ledger"` // actions that should be in effect
	Rules  int       `json:"rules"`  // actions that are
	Differ int       `json:"differ"` // actions that are in one of both only

	// LoginsAt is when the SSH logins there were last read, LoginsError why they could not be read this time.
	LoginsAt    time.Time `json:"logins_at,omitzero"`
	LoginsError string    `json:"logins_error,omitempty"`
	// LoggedIn are the addresses with a login open at that time that is not known to have used a key.
	LoggedIn []Owner `json:"logged_in,omitempty"`

	// Fail2ban is "on" while the fail2ban of the server runs, "free" when KYUU may stop it, and "kyuu" while KYUU has. Fail2banError says why
	// KYUU could not stop or start it.
	Fail2ban      string `json:"fail2ban,omitempty"`
	Fail2banError string `json:"fail2ban_error,omitempty"`
}

// EnforcementFilter selects enforcement records.
type EnforcementFilter struct {
	Statuses []EnforcementStatus
	ID       string
	Key      string
	Subject  string
	Kind     string
	Limit    int
}

// Events of an EnforcementNotice.
const (
	NoticePending  = "pending"
	NoticeExecuted = "executed"
	NoticeUndone   = "undone" // KYUU took back what it did by itself. Reason says why.
	NoticeUnable   = "unable" // KYUU would block the source of an attack and can only look at the server
)

// NoEnforcementChannel is the Error of an action that nothing could carry out.
const NoEnforcementChannel = "no execution channel"

// EnforcementNotice is pushed through notifiers when an action waits for approval or was executed.
type EnforcementNotice struct {
	ActionID  string     `json:"action_id,omitempty"` // empty when the notice is about several actions
	Event     string     `json:"event"`
	Kind      string     `json:"kind"`
	TargetID  string     `json:"target_id,omitempty"`
	Subject   string     `json:"subject"`
	Summary   string     `json:"summary"`
	Reason    string     `json:"reason"`
	Ended     string     `json:"ended,omitempty"` // of NoticeUndone, one of the Ended values
	Severity  RiskLevel  `json:"severity,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Owner     *Owner     `json:"owner,omitempty"` // whom the action would hit
	Deed      Deed       `json:"deed,omitempty"`  // what the source did
	// Attack is set when one answer does for all sources that did the same.
	Attack string `json:"attack,omitempty"`
	// Subjects are the first of those that the notice is about, and Count is how many there are.
	Subjects []string `json:"subjects,omitempty"`
	Count    int      `json:"count,omitempty"`
	Auto     bool     `json:"auto,omitempty"` // KYUU did it without a person
	// Page is set for a rule about a page and all its visitors.
	Page  *PageRule `json:"page,omitempty"`
	Decoy bool      `json:"decoy,omitempty"` // the source sees the decoy site in place of the website
	// HeldUntil is until when KYUU blocks the source, or all of the sources, while it waits for the answer.
	HeldUntil *time.Time `json:"held_until,omitempty"`
	OnPage    bool       `json:"on_page,omitempty"` // a person can answer in the console too
	// Question is the one of the action. Servers is set when the notice is about several, and Unable names those among the
	// servers of the source on which KYUU could not block it.
	Question string   `json:"-"`
	AttackOn string   `json:"-"`
	Servers  []string `json:"servers,omitempty"`
	Unable   []string `json:"unable,omitempty"`
	AtEdge   bool     `json:"-"` // Cloudflare blocks it, and the server does not
}

// Place is where the action is.
func (n EnforcementNotice) Place() string {
	if n.AtEdge {
		return "Cloudflare"
	}
	return n.TargetID
}

// MaxNoticeSubjects is how many a notice names.
const MaxNoticeSubjects = 5

// JoinNotices makes one notice of those about actions that belong together. A block of an address says more than the
// website rule that comes with it.
func JoinNotices(ns []EnforcementNotice) EnforcementNotice {
	ns = joinServers(ns)
	out := ns[max(0, slices.IndexFunc(ns, func(n EnforcementNotice) bool { return n.Kind == "block_source" }))]
	if len(ns) == 1 {
		return out
	}
	out.ActionID, out.Question, out.Owner, out.ExpiresAt, out.Subjects, out.Servers, out.Unable = "", "", nil, nil, nil, nil, nil
	seen, unnamed := make(map[string]bool), 0
	for _, n := range ns {
		out.Decoy = out.Decoy && n.Decoy
		if n.HeldUntil == nil || out.HeldUntil == nil {
			out.HeldUntil = nil // the message is about all of them
		} else if n.HeldUntil.Before(*out.HeldUntil) {
			out.HeldUntil = n.HeldUntil
		}
		names := []string{n.Subject}
		if n.Kind == "block_sources" {
			names = n.Subjects
			unnamed += n.Count - len(names)
		}
		for _, name := range names {
			if !seen[name] {
				seen[name] = true
				if len(out.Subjects) < MaxNoticeSubjects {
					out.Subjects = append(out.Subjects, name)
				}
			}
		}
		if n.Severity.Weight() > out.Severity.Weight() {
			out.Severity = n.Severity
		}
		if n.Event == NoticePending && n.ExpiresAt != nil && (out.ExpiresAt == nil || n.ExpiresAt.Before(*out.ExpiresAt)) {
			out.ExpiresAt = n.ExpiresAt
		}
	}
	out.Count = len(seen) + unnamed
	return out
}

// joinServers makes one notice of those that are one question. Any of its actions stands for all of them.
func joinServers(ns []EnforcementNotice) []EnforcementNotice {
	var out []EnforcementNotice
	at := make(map[string]int)
	for _, n := range ns {
		i, known := at[n.Question]
		if n.Question == "" || !known {
			at[n.Question] = len(out)
			out = append(out, n)
			continue
		}
		one := &out[i]
		if len(one.Servers) == 0 {
			one.Servers = addServers(nil, one.Place())
		}
		one.Servers = addServers(one.Servers, append(slices.Clone(n.Servers), n.Place())...)
		one.Unable = addServers(one.Unable, n.Unable...)
		if n.Attack == "" && one.Attack != "" { // this one waits for a reason of its own
			one.Attack, one.Owner, one.Reason = "", n.Owner, n.Reason
		}
		if n.HeldUntil == nil || one.HeldUntil != nil && n.HeldUntil.Before(*one.HeldUntil) {
			one.HeldUntil = n.HeldUntil
		}
		if n.ExpiresAt != nil && (one.ExpiresAt == nil || n.ExpiresAt.Before(*one.ExpiresAt)) {
			one.ExpiresAt = n.ExpiresAt
		}
	}
	return out
}

func addServers(list []string, more ...string) []string {
	for _, s := range more {
		if s != "" && !slices.Contains(list, s) {
			list = append(slices.Clip(list), s)
		}
	}
	return list
}

// AnswerID is what a person names to approve or deny what the notice is about, or empty where that takes several answers.
func (n EnforcementNotice) AnswerID() string {
	if n.ActionID != "" {
		return n.ActionID
	}
	return n.Attack
}

// DefaultEnforceSSHUser is the write identity created by kyuu-target-init.sh --enforce.
const DefaultEnforceSSHUser = "kyuu-enforce"

var enforceUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// EffectiveEnforceSSHUser returns the write identity user, defaulting to kyuu-enforce.
func (t TargetConfig) EffectiveEnforceSSHUser() string {
	if u := strings.TrimSpace(t.EnforceSSHUser); u != "" {
		return u
	}
	return DefaultEnforceSSHUser
}

// EnforceChannelConfigured reports whether the target has the separate write identity configured.
func (t TargetConfig) EnforceChannelConfigured() bool {
	return t.Type == TargetTypeSSH && strings.TrimSpace(t.EnforceKeyVaultRef) != ""
}

func (t TargetConfig) validateEnforceIdentity() error {
	ref := strings.TrimSpace(t.EnforceKeyVaultRef)
	if looksLikeInlineSecret(ref) {
		return fmt.Errorf("core: target %q enforce_key_vault_ref contains inline key material instead of vault reference", t.ID)
	}
	if u := strings.TrimSpace(t.EnforceSSHUser); u != "" {
		if !enforceUserPattern.MatchString(u) {
			return fmt.Errorf("core: target %q enforce_ssh_user %q is not a valid user name", t.ID, u)
		}
		if u == "root" || u == "kyuu-ro" || u == strings.TrimSpace(t.SSHUser) {
			return fmt.Errorf("core: target %q enforce_ssh_user must differ from root and the read-only user", t.ID)
		}
	}
	if ref == "" {
		return nil
	}
	if t.Type != TargetTypeSSH {
		return fmt.Errorf("core: target %q enforce_key_vault_ref requires type ssh", t.ID)
	}
	if ref == strings.TrimSpace(t.PrivateKeyVaultRef) {
		return fmt.Errorf("core: target %q enforce_key_vault_ref must differ from the read-only private_key_vault_ref", t.ID)
	}
	return nil
}

// EnforcementEnabled reports whether direct blocking is on: the enforcement section is set, KYUU may block at
// Cloudflare, or a target has the kyuu-enforce write channel configured.
func (c *Config) EnforcementEnabled() bool {
	if c == nil {
		return false
	}
	if c.Enforcement.Configured() || c.Cloudflare.WAF.Enabled {
		return true
	}
	for _, t := range c.Targets {
		if t.EnforceChannelConfigured() {
			return true
		}
	}
	return false
}

// EnforcementMode returns the mode of direct blocking, which is observe where nothing is set up for it.
func (c *Config) EnforcementMode() string {
	if !c.EnforcementEnabled() {
		return EnforcementModeObserve
	}
	mode, err := c.Enforcement.EffectiveMode()
	if err != nil {
		return EnforcementModeObserve
	}
	return mode
}

func (c *Config) validateEnforcement(targets map[string]bool) error {
	if err := c.Enforcement.Validate(); err != nil {
		return err
	}
	for i, a := range c.Enforcement.AIApps {
		if !targets[strings.TrimSpace(a.TargetID)] {
			return fmt.Errorf("core: enforcement.ai_apps[%d].target_id %q is not a configured target", i, a.TargetID)
		}
	}
	return nil
}
