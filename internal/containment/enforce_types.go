package containment

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// ModeAuto lets the deterministic enforcement classifier execute, queue for approval, or refuse each action.
// The legacy containment Engine keeps using observe/dry_run/auto_contain.
const ModeAuto Mode = "auto"

// ParseEnforcementMode maps enforcement.mode spellings to ModeAuto, ModeApproveOnly, ModeDryRun, or ModeObserve.
func ParseEnforcementMode(raw string) (Mode, error) {
	m, err := core.NormalizeEnforcementMode(raw)
	if err != nil {
		return "", err
	}
	switch m {
	case core.EnforcementModeObserve:
		return ModeObserve, nil
	case core.EnforcementModeDryRun:
		return ModeDryRun, nil
	case core.EnforcementModeApproveOnly:
		return ModeApproveOnly, nil
	default:
		return ModeAuto, nil
	}
}

// Enforcement action kinds.
const (
	ActionRestrictServicePort ActionKind = "restrict_service_port"
	ActionRateLimitPort       ActionKind = "rate_limit_port"
	ActionBlockOOBEgress      ActionKind = "block_oob_egress"
	ActionBlockSource         ActionKind = "block_source"
	ActionDisableChatUIItem   ActionKind = "disable_chat_ui_item"
	ActionBlockGatewayKey     ActionKind = "block_gateway_key"
)

// EnforcementActionKinds returns the enforcement action kinds in a stable order.
func EnforcementActionKinds() []ActionKind {
	return []ActionKind{
		ActionRestrictServicePort,
		ActionRateLimitPort,
		ActionBlockOOBEgress,
		ActionBlockSource,
		ActionBlockSources,
		ActionDisableChatUIItem,
		ActionBlockGatewayKey,
	}
}

// IsEnforcement reports whether a is an enforcement action kind.
func (a ActionKind) IsEnforcement() bool {
	for _, k := range EnforcementActionKinds() {
		if k == a {
			return true
		}
	}
	return false
}

// Verdict is the classifier outcome for one candidate.
type Verdict string

const (
	VerdictExecute Verdict = "execute"
	VerdictAsk     Verdict = "ask"
	VerdictDeny    Verdict = "deny"
)

// Decision is the deterministic classifier result. Reason is a stable code; Detail is a short explanation.
type Decision struct {
	Verdict Verdict `json:"verdict"`
	Reason  string  `json:"reason"`
	Detail  string  `json:"detail,omitempty"`
	Rule    string  `json:"rule,omitempty"`
}

// ServicePortSpec restricts a published AI service port to loopback, private and allowlisted sources,
// on the host (INPUT) and for Docker-published ports (FORWARD, matched on the port of the host).
type ServicePortSpec struct {
	TargetID string `json:"target_id"`
	Service  string `json:"service"`
	Port     int    `json:"port"`
	Proto    string `json:"proto"`
	// AllowCIDRs keep access, besides enforcement.allow_cidrs and the owner.
	AllowCIDRs []string `json:"allow_cidrs,omitempty"`
}

// RateLimitPortSpec throttles per-source-IP request rate on a service port without hard-blocking shared NATs.
type RateLimitPortSpec struct {
	TargetID   string   `json:"target_id"`
	Service    string   `json:"service,omitempty"`
	Port       int      `json:"port"`
	Proto      string   `json:"proto"` // "tcp" or "udp"
	RatePerSec int      `json:"rate_per_sec"`
	Burst      int      `json:"burst"`
	AllowCIDRs []string `json:"allow_cidrs,omitempty"`
}

// OOBEgressSpec blocks outbound DNS, TLS and HTTP to an out-of-band capture service from host processes
// (OUTPUT) and containers (FORWARD). Domains match themselves and subdomains; Suffixes match subdomains only.
type OOBEgressSpec struct {
	TargetID string   `json:"target_id"`
	Service  string   `json:"service"`
	Domains  []string `json:"domains,omitempty"`
	Suffixes []string `json:"suffixes,omitempty"`
	Except   []string `json:"except,omitempty"`
}

// SourceBlockSpec blocks a source address or network on the target host firewall and, when Edge is set,
// at the Cloudflare edge. EdgeAction selects "managed_challenge" or "block" (defaults to "block").
type SourceBlockSpec struct {
	TargetID   string               `json:"target_id,omitempty"`
	Source     string               `json:"source"`
	Edge       bool                 `json:"edge,omitempty"`
	EdgeAction cloudflare.WAFAction `json:"edge_action,omitempty"`
}

// ChatUIItemSpec names an Open WebUI tool or function to disable.
type ChatUIItemSpec struct {
	TargetID string `json:"target_id"`
	App      string `json:"app"`
	ItemType string `json:"item_type"` // "tool" or "function"
	ItemID   string `json:"item_id"`
}

// GatewayKeySpec names a LiteLLM virtual key to block. TokenHash carries the hashed token (or its
// 16-hex fingerprint as exported by forensics), never the raw key.
type GatewayKeySpec struct {
	TargetID  string `json:"target_id"`
	App       string `json:"app"`
	TokenHash string `json:"token_hash"`
}

// AIAppDriver is implemented by the Open WebUI / LiteLLM admin API client.
type AIAppDriver interface {
	Name() string
	DisableChatUIItem(ctx context.Context, spec ChatUIItemSpec) (DriverReceipt, error)
	RestoreChatUIItem(ctx context.Context, spec ChatUIItemSpec, receipt DriverReceipt) error
	BlockGatewayKey(ctx context.Context, spec GatewayKeySpec) (DriverReceipt, error)
	UnblockGatewayKey(ctx context.Context, spec GatewayKeySpec, receipt DriverReceipt) error
}

// HostChannel sends typed requests to the kyuu-enforce write channel installed on a target.
type HostChannel interface {
	Name() string
	Available(targetID string) bool
	Enforce(ctx context.Context, targetID string, req EnforceRequest) (EnforceReceipt, error)
}

// Candidate is one proposed enforcement action derived from a finding or a decoy event.
type Candidate struct {
	Key       string         `json:"key"`
	Kind      ActionKind     `json:"kind"`
	TargetID  string         `json:"target_id,omitempty"`
	Severity  core.RiskLevel `json:"severity"`
	Source    string         `json:"source"`
	SourceRef string         `json:"source_ref,omitempty"`
	Summary   string         `json:"summary"`
	// Confirmed marks an internal decoy use (an INTRUSION) whose source address is verified.
	Confirmed bool `json:"confirmed,omitempty"`
	// AuthOff marks a service with no auth by default or with auth turned off in its configuration.
	AuthOff bool `json:"auth_off,omitempty"`
	// NonCoreHost marks a target labelled non-core, ephemeral or sandbox.
	NonCoreHost bool `json:"non_core_host,omitempty"`
	// AppStatus explains an empty App on AI application actions: "none" or "ambiguous".
	AppStatus string `json:"app_status,omitempty"`
	// Deed is what the source did. It makes the action part of an attack, see core.AttackID.
	Deed core.Deed `json:"deed,omitempty"`
	// Ask is why a person decides on the action, whatever the mode is.
	Ask core.AskReason `json:"ask,omitempty"`
	// Began is that of a core.EnforcementRecord.
	Began string `json:"began,omitempty"`
	// NoFirewall marks a server whose firewall KYUU cannot change, whatever channel there is.
	NoFirewall bool `json:"no_firewall,omitempty"`
	// Used is when KYUU learned that the source used a decoy. After a person let go of the source, a later use makes KYUU ask
	// again. It is zero for what goes on since before.
	Used time.Time `json:"used,omitzero"`
	// Past marks what the page shows since before, and not what happens now. A person decides whether it still matters.
	Past bool `json:"past,omitempty"`

	Port       *ServicePortSpec   `json:"port,omitempty"`
	RateLimit  *RateLimitPortSpec `json:"rate_limit,omitempty"`
	Egress     *OOBEgressSpec     `json:"egress,omitempty"`
	Block      *SourceBlockSpec   `json:"block,omitempty"`
	List       *ListSpec          `json:"list,omitempty"`
	ChatItem   *ChatUIItemSpec    `json:"chat_item,omitempty"`
	GatewayKey *GatewayKeySpec    `json:"gateway_key,omitempty"`
}

var (
	// ErrEnforcementInvalid reports a malformed candidate or request.
	ErrEnforcementInvalid = errors.New("containment: invalid enforcement action")

	targetIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$`)
	slugPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	appIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	itemIDPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	tokenHashPattern  = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
	domainNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// MaxEnforceDomainLength keeps every iptables string pattern under the 128-byte xt_string limit.
const MaxEnforceDomainLength = 120

// Limits on list sizes in one action.
const (
	maxEnforceDomains = 32
	maxEnforceExcepts = 32
	MaxEnforceAllows  = 128 // also of the addresses of the owner
	MaxAllowCIDRs     = 32  // of these, from the configuration and for one action each. The owner has the rest
)

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrEnforcementInvalid, fmt.Sprintf(format, args...))
}

// ValidEnforceDomain reports whether d is a lowercase multi-label DNS name short enough for iptables string matching.
func ValidEnforceDomain(d string) bool {
	return len(d) <= MaxEnforceDomainLength && domainNamePattern.MatchString(d)
}

// Validate checks the structure of the candidate and its typed spec.
func (c Candidate) Validate() error {
	if !c.Kind.IsEnforcement() {
		return invalidf("unknown action kind %q", c.Kind)
	}
	specs := 0
	for _, set := range []bool{c.Port != nil, c.RateLimit != nil, c.Egress != nil, c.Block != nil, c.List != nil, c.ChatItem != nil, c.GatewayKey != nil} {
		if set {
			specs++
		}
	}
	if specs != 1 {
		return invalidf("exactly one spec is required")
	}
	switch c.Kind {
	case ActionRestrictServicePort:
		s := c.Port
		if s == nil {
			return invalidf("restrict_service_port needs a port spec")
		}
		if !targetIDPattern.MatchString(s.TargetID) || s.TargetID != c.TargetID {
			return invalidf("invalid target %q", s.TargetID)
		}
		if !slugPattern.MatchString(s.Service) {
			return invalidf("invalid service %q", s.Service)
		}
		if s.Port < 1 || s.Port > 65535 {
			return invalidf("invalid port %d", s.Port)
		}
		if s.Proto != "tcp" {
			return invalidf("unsupported protocol %q", s.Proto)
		}
		return validAllowCIDRs(s.AllowCIDRs)
	case ActionRateLimitPort:
		s := c.RateLimit
		if s == nil {
			return invalidf("rate_limit_port needs a rate_limit spec")
		}
		if !targetIDPattern.MatchString(s.TargetID) || s.TargetID != c.TargetID {
			return invalidf("invalid target %q", s.TargetID)
		}
		if s.Service != "" && !slugPattern.MatchString(s.Service) {
			return invalidf("invalid service %q", s.Service)
		}
		if s.Port < 1 || s.Port > 65535 {
			return invalidf("invalid port %d", s.Port)
		}
		if s.Proto != "tcp" && s.Proto != "udp" {
			return invalidf("unsupported protocol %q", s.Proto)
		}
		if s.RatePerSec < 1 || s.RatePerSec > 100000 {
			return invalidf("rate_per_sec must be 1..100000")
		}
		if s.Burst < 1 || s.Burst > 100000 {
			return invalidf("burst must be 1..100000")
		}
		return validAllowCIDRs(s.AllowCIDRs)
	case ActionBlockOOBEgress:
		s := c.Egress
		if s == nil {
			return invalidf("block_oob_egress needs an egress spec")
		}
		if !targetIDPattern.MatchString(s.TargetID) || s.TargetID != c.TargetID {
			return invalidf("invalid target %q", s.TargetID)
		}
		n := len(s.Domains) + len(s.Suffixes)
		if n == 0 || n > maxEnforceDomains {
			return invalidf("block_oob_egress needs 1 to %d domains", maxEnforceDomains)
		}
		if len(s.Except) > maxEnforceExcepts {
			return invalidf("too many exceptions")
		}
		for _, d := range append(append(append([]string(nil), s.Domains...), s.Suffixes...), s.Except...) {
			if !ValidEnforceDomain(d) {
				return invalidf("invalid domain %q", d)
			}
		}
	case ActionBlockSource:
		s := c.Block
		if s == nil {
			return invalidf("block_source needs a block spec")
		}
		p, err := core.ParseAddrOrPrefix(s.Source)
		if err != nil || canonicalPrefixString(p) != s.Source {
			return invalidf("invalid source %q", s.Source)
		}
		if s.TargetID != c.TargetID || (s.TargetID != "" && !targetIDPattern.MatchString(s.TargetID)) {
			return invalidf("invalid target %q", s.TargetID)
		}
		if s.TargetID == "" && !s.Edge {
			return invalidf("block_source needs a target or the edge")
		}
		if s.EdgeAction != "" && (!s.Edge || (s.EdgeAction != cloudflare.WAFActionManagedChallenge && s.EdgeAction != cloudflare.WAFActionBlock)) {
			return invalidf("invalid edge action %q", s.EdgeAction)
		}
	case ActionBlockSources:
		if c.List == nil || len(c.List.Sources) > MaxEnforceSources {
			return invalidf("block_sources needs a list of at most %d sources", MaxEnforceSources)
		}
		if c.List.TargetID != c.TargetID || !targetIDPattern.MatchString(c.TargetID) {
			return invalidf("invalid target %q", c.TargetID)
		}
		for source := range c.List.Sources {
			if s, ok := listed(source); !ok || s != source {
				return invalidf("invalid source %q", source)
			}
		}
	case ActionDisableChatUIItem:
		s := c.ChatItem
		if s == nil {
			return invalidf("disable_chat_ui_item needs an item spec")
		}
		if !targetIDPattern.MatchString(s.TargetID) || s.TargetID != c.TargetID {
			return invalidf("invalid target %q", s.TargetID)
		}
		if s.App != "" && !appIDPattern.MatchString(s.App) {
			return invalidf("invalid app %q", s.App)
		}
		if s.ItemType != "tool" && s.ItemType != "function" {
			return invalidf("item type %q must be tool or function", s.ItemType)
		}
		if !itemIDPattern.MatchString(s.ItemID) {
			return invalidf("invalid item id")
		}
	case ActionBlockGatewayKey:
		s := c.GatewayKey
		if s == nil {
			return invalidf("block_gateway_key needs a key spec")
		}
		if !targetIDPattern.MatchString(s.TargetID) || s.TargetID != c.TargetID {
			return invalidf("invalid target %q", s.TargetID)
		}
		if s.App != "" && !appIDPattern.MatchString(s.App) {
			return invalidf("invalid app %q", s.App)
		}
		if !tokenHashPattern.MatchString(s.TokenHash) {
			return invalidf("token hash must be 16-64 lowercase hex characters")
		}
	}
	return nil
}

// canonicalPrefixString renders single-address prefixes as the bare address.
func canonicalPrefixString(p netip.Prefix) string {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

// CanonicalSource parses an IP or CIDR into the canonical form used in block_source specs.
func CanonicalSource(raw string) (string, error) {
	p, err := core.ParseAddrOrPrefix(raw)
	if err != nil {
		return "", invalidf("invalid source %q", raw)
	}
	return canonicalPrefixString(p), nil
}

// SourcePrefix returns the block_source address or network.
func (c Candidate) SourcePrefix() (netip.Prefix, bool) {
	if c.Block == nil {
		return netip.Prefix{}, false
	}
	p, err := core.ParseAddrOrPrefix(c.Block.Source)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p, true
}

func validAllowCIDRs(list []string) error {
	if len(list) > MaxAllowCIDRs {
		return invalidf("at most %d allow_cidrs", MaxAllowCIDRs)
	}
	for _, a := range list {
		if _, err := core.ParseAddrOrPrefix(a); err != nil {
			return invalidf("invalid allow_cidr %q", a)
		}
	}
	return nil
}

// Renewable reports whether the action is renewed while its finding persists.
func (c Candidate) Renewable() bool {
	return c.Kind == ActionRestrictServicePort || c.Kind == ActionBlockOOBEgress
}

// Expiring reports whether the action carries an expiry. AI application actions are held until rollback,
// because restoring a flagged tool or key on a timer would re-arm it.
func (c Candidate) Expiring() bool {
	return c.Kind == ActionRestrictServicePort || c.Kind == ActionRateLimitPort || c.Kind == ActionBlockOOBEgress || c.Kind == ActionBlockSource || c.Kind == ActionBlockSources
}

// Reversible reports whether every leg of the action has a rollback path.
func (c Candidate) Reversible() bool {
	switch c.Kind {
	case ActionRestrictServicePort, ActionRateLimitPort, ActionBlockOOBEgress, ActionBlockSource, ActionBlockSources:
		return true
	case ActionDisableChatUIItem:
		return c.ChatItem != nil && (c.ChatItem.ItemType == "tool" || c.ChatItem.ItemType == "function")
	case ActionBlockGatewayKey:
		return c.GatewayKey != nil && tokenHashPattern.MatchString(c.GatewayKey.TokenHash)
	default:
		return false
	}
}

// Subject is a short display label for the acted-on object.
func (c Candidate) Subject() string {
	switch {
	case c.Port != nil:
		return fmt.Sprintf("%s:%d", c.Port.Service, c.Port.Port)
	case c.RateLimit != nil:
		if c.RateLimit.Service != "" {
			return fmt.Sprintf("%s:%d(%d/s)", c.RateLimit.Service, c.RateLimit.Port, c.RateLimit.RatePerSec)
		}
		return fmt.Sprintf("%s/%d(%d/s)", c.RateLimit.Proto, c.RateLimit.Port, c.RateLimit.RatePerSec)
	case c.Egress != nil:
		return c.Egress.Service
	case c.Block != nil:
		return c.Block.Source
	case c.List != nil:
		return c.List.subject()
	case c.ChatItem != nil:
		return c.ChatItem.ItemType + ":" + c.ChatItem.ItemID
	case c.GatewayKey != nil:
		return "token_" + c.GatewayKey.TokenHash
	default:
		return ""
	}
}

// Subjects lists the lowercase strings matched by kind(arg) rules.
func (c Candidate) Subjects() []string {
	var out []string
	switch {
	case c.Port != nil:
		out = append(out, c.Port.Service, strconv.Itoa(c.Port.Port), fmt.Sprintf("%s:%d", c.Port.Service, c.Port.Port))
	case c.RateLimit != nil:
		out = append(out, strconv.Itoa(c.RateLimit.Port), fmt.Sprintf("%s/%d", c.RateLimit.Proto, c.RateLimit.Port))
		if c.RateLimit.Service != "" {
			out = append(out, c.RateLimit.Service, fmt.Sprintf("%s:%d", c.RateLimit.Service, c.RateLimit.Port))
		}
	case c.Egress != nil:
		out = append(out, c.Egress.Service)
		out = append(out, c.Egress.Domains...)
		for _, s := range c.Egress.Suffixes {
			out = append(out, s, "*."+s)
		}
	case c.Block != nil:
		out = append(out, c.Block.Source)
	case c.ChatItem != nil:
		out = append(out, c.ChatItem.ItemType+":"+c.ChatItem.ItemID, c.ChatItem.ItemID, c.ChatItem.ItemType)
		if c.ChatItem.App != "" {
			out = append(out, c.ChatItem.App)
		}
	case c.GatewayKey != nil:
		out = append(out, c.GatewayKey.TokenHash, "token_"+c.GatewayKey.TokenHash)
		if c.GatewayKey.App != "" {
			out = append(out, c.GatewayKey.App)
		}
	}
	for i := range out {
		out[i] = strings.ToLower(out[i])
	}
	return out
}

// candidateKey builds the deduplication key of a candidate.
func candidateKey(kind ActionKind, target string, parts ...string) string {
	return strings.Join(append([]string{string(kind), target}, parts...), "|")
}

func sortedUnique(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
