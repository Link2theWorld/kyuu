package containment

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
)

// EnforcementRule is one compiled operator rule: kind, kind(arg) or kind(arg@target).
type EnforcementRule struct {
	Raw    string
	Kind   string
	Arg    string
	Target string
	HasArg bool
	prefix netip.Prefix
}

// EnforcementRuleSet holds the compiled allow, ask and deny rules.
type EnforcementRuleSet struct {
	Allow []EnforcementRule
	Ask   []EnforcementRule
	Deny  []EnforcementRule
}

// CompileEnforcementRules parses enforcement.rules.
func CompileEnforcementRules(r core.EnforcementRules) (EnforcementRuleSet, error) {
	var rs EnforcementRuleSet
	var err error
	if rs.Allow, err = compileRuleList(r.Allow); err != nil {
		return rs, err
	}
	if rs.Ask, err = compileRuleList(r.Ask); err != nil {
		return rs, err
	}
	if rs.Deny, err = compileRuleList(r.Deny); err != nil {
		return rs, err
	}
	return rs, nil
}

func compileRuleList(raw []string) ([]EnforcementRule, error) {
	out := make([]EnforcementRule, 0, len(raw))
	for _, r := range raw {
		rule, err := ParseEnforcementRule(r)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, nil
}

// ParseEnforcementRule compiles one rule string.
func ParseEnforcementRule(raw string) (EnforcementRule, error) {
	if err := core.ValidateEnforcementRule(raw); err != nil {
		return EnforcementRule{}, err
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	rule := EnforcementRule{Raw: strings.TrimSpace(raw), Kind: s}
	if open := strings.IndexByte(s, '('); open >= 0 {
		rule.Kind = s[:open]
		rule.HasArg = true
		inner := strings.TrimSuffix(s[open+1:], ")")
		if at := strings.LastIndexByte(inner, '@'); at >= 0 {
			rule.Target = inner[at+1:]
			inner = inner[:at]
		}
		rule.Arg = inner
		if strings.Contains(inner, "/") && !strings.ContainsAny(inner, "*?") {
			if p, err := core.ParseAddrOrPrefix(inner); err == nil {
				rule.prefix = p
			}
		}
	}
	return rule, nil
}

// Matches reports whether the rule applies to c.
func (r EnforcementRule) Matches(c Candidate) bool {
	if !matchWildcard(r.Kind, string(c.Kind)) {
		return false
	}
	if r.Target != "" && !matchWildcard(r.Target, strings.ToLower(c.TargetID)) {
		return false
	}
	if !r.HasArg || r.Arg == "*" {
		return true
	}
	if r.prefix.IsValid() {
		if p, ok := c.SourcePrefix(); ok {
			return p.Bits() >= r.prefix.Bits() && r.prefix.Contains(p.Addr())
		}
	}
	for _, s := range c.Subjects() {
		if matchWildcard(r.Arg, s) {
			return true
		}
	}
	return false
}

func firstMatch(rules []EnforcementRule, c Candidate) (string, bool) {
	for _, r := range rules {
		if r.Matches(c) {
			return r.Raw, true
		}
	}
	return "", false
}

// SharedRangeFunc reports whether p overlaps a shared or crawler network, with a short label.
type SharedRangeFunc func(p netip.Prefix) (label string, ok bool)

// ClassifierConfig carries everything the classifier reads. It holds no clocks, randomness or LLM calls.
type ClassifierConfig struct {
	Rules EnforcementRuleSet
	// Guard supplies anti-lockout protections: mandatory CIDRs, ProtectedCIDRs (operator management and
	// allow_cidrs ranges) and HostIPs (the KYUU host).
	Guard Policy
	// TargetAddrs lists the addresses of every configured target; none of them may be blocked.
	TargetAddrs []netip.Addr
	// SSHPorts maps target IDs to the SSH port KYUU connects to.
	SSHPorts map[string]int
	// Shared reports additional shared networks such as tarpit crawler ranges.
	Shared SharedRangeFunc
}

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	privatePrefixs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
	// Prefixes of IPv6 that stand for all of IPv4.
	ipv4InIPv6 = []netip.Prefix{
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("::/96"),
	}
	protectedRootDomains = []string{"cloudflare.com", "cfargotunnel.com"}
	cloudflareEdge       = egress.CloudflareEdgePrefixes()
	noAuthByDefault      = map[string]bool{"ollama": true, "mcp-inspector": true}
)

// BuiltinSharedRange labels carrier-grade NAT, private and Cloudflare edge networks, where one address
// stands for many users or for a proxy in front of them.
func BuiltinSharedRange(p netip.Prefix) (string, bool) {
	if p.Overlaps(cgnatPrefix) {
		return "cgnat", true
	}
	for _, cf := range cloudflareEdge {
		if p.Overlaps(cf) {
			return "cloudflare", true
		}
	}
	for _, pp := range privatePrefixs {
		if p.Overlaps(pp) {
			return "private", true
		}
	}
	return "", false
}

// ServiceHasNoAuthByDefault reports whether the AI service ships without authentication.
func ServiceHasNoAuthByDefault(slug string) bool {
	return noAuthByDefault[strings.ToLower(strings.TrimSpace(slug))]
}

func decide(v Verdict, reason, detail string) Decision {
	return Decision{Verdict: v, Reason: reason, Detail: detail}
}

func ask(why core.AskReason, detail string) Decision { return decide(VerdictAsk, string(why), detail) }

// Classify returns Execute, Ask or Deny for one candidate. Order: invalid or deny rule, anti-lockout guard
// (no rule overrides it), the doubts of the candidate, ask rule, allow rule, then the default judgement of the action kind.
func Classify(c Candidate, cfg ClassifierConfig) Decision {
	if err := c.Validate(); err != nil {
		return decide(VerdictDeny, "invalid", err.Error())
	}
	if rule, ok := firstMatch(cfg.Rules.Deny, c); ok {
		d := decide(VerdictDeny, "rule_deny", "operator deny rule")
		d.Rule = rule
		return d
	}
	if reason, detail := guardCheck(c, cfg); reason != "" {
		return decide(VerdictDeny, reason, detail)
	}
	if c.Ask != "" {
		return ask(c.Ask, c.Ask.String())
	}
	if rule, ok := firstMatch(cfg.Rules.Ask, c); ok {
		d := ask(core.AskByRule, "operator ask rule")
		d.Rule = rule
		return d
	}
	if rule, ok := firstMatch(cfg.Rules.Allow, c); ok {
		if p, isSource := c.SourcePrefix(); isSource && !strings.Contains(rule, "(") {
			// A rule for every source is not meant for the proxy that all visitors come through.
			if label, shared := cfg.sharedRange(p); shared {
				return ask(core.AskSharedRange, label)
			}
		}
		d := decide(VerdictExecute, "rule_allow", "operator allow rule")
		d.Rule = rule
		return d
	}
	return defaultJudgement(c, cfg)
}

func (cfg ClassifierConfig) sharedRange(p netip.Prefix) (string, bool) {
	if label, ok := BuiltinSharedRange(p); ok {
		return label + " network", true
	}
	if cfg.Shared != nil {
		return cfg.Shared(p)
	}
	return "", false
}

func guardCheck(c Candidate, cfg ClassifierConfig) (string, string) {
	switch c.Kind {
	case ActionRestrictServicePort:
		port := c.Port.Port
		sshPort := 22
		if p, ok := cfg.SSHPorts[c.TargetID]; ok && p > 0 {
			sshPort = p
		}
		if port == 22 || port == sshPort {
			return "ssh_port", fmt.Sprintf("port %d carries SSH", port)
		}
	case ActionRateLimitPort:
		port := c.RateLimit.Port
		sshPort := 22
		if p, ok := cfg.SSHPorts[c.TargetID]; ok && p > 0 {
			sshPort = p
		}
		if port == 22 || port == sshPort {
			return "ssh_port", fmt.Sprintf("port %d carries SSH", port)
		}
	case ActionBlockOOBEgress:
		for _, d := range append(append([]string(nil), c.Egress.Domains...), c.Egress.Suffixes...) {
			for _, root := range protectedRootDomains {
				if d == root || strings.HasSuffix(root, "."+d) || strings.HasSuffix(d, "."+root) {
					return "protected_domain", fmt.Sprintf("%s covers %s", d, root)
				}
			}
		}
	case ActionBlockSource:
		p, _ := c.SourcePrefix()
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
			return "too_broad", "network wider than /8 (IPv4) or /32 (IPv6)"
		}
		if p.Addr().Is6() {
			for _, emb := range ipv4InIPv6 {
				if p.Overlaps(emb) {
					return "protected_address", "IPv6 source overlaps IPv4-embedded/mapped prefix"
				}
			}
		}
		if p.Bits() == p.Addr().BitLen() {
			if err := cfg.Guard.CheckIPAllowed(p.Addr()); err != nil {
				return "protected_address", "address is protected"
			}
		} else {
			for _, pp := range append(MandatoryProtectedCIDRs(), cfg.Guard.ProtectedCIDRs...) {
				if pp.IsValid() && p.Overlaps(normalizePrefix(pp)) {
					return "protected_address", "network overlaps a protected range"
				}
			}
			for _, h := range cfg.Guard.HostIPs {
				if h.IsValid() && p.Contains(h.Unmap()) {
					return "protected_address", "network contains the KYUU host"
				}
			}
		}
		for _, a := range cfg.TargetAddrs {
			if a.IsValid() && p.Contains(a.Unmap()) {
				return "protected_address", "source is a monitored target"
			}
		}
	}
	return "", ""
}

func severityAtLeast(s, floor core.RiskLevel) bool {
	return s.Weight() >= floor.Weight()
}

func defaultJudgement(c Candidate, cfg ClassifierConfig) Decision {
	switch c.Kind {
	case ActionRestrictServicePort:
		if !severityAtLeast(c.Severity, core.RiskHigh) {
			return ask(core.AskBelowHigh, "exposure finding below HIGH")
		}
		if c.AuthOff {
			return decide(VerdictExecute, "no_auth", "service has no auth by default or auth is off")
		}
		return ask(core.AskAuthUnknown, "service may enforce its own login")
	case ActionRateLimitPort:
		if c.Confirmed || severityAtLeast(c.Severity, core.RiskHigh) {
			return decide(VerdictExecute, "anomaly_rate_limit", "rate-limit port in response to high-severity anomaly")
		}
		return ask(core.AskBelowHigh, "rate-limit trigger below HIGH")
	case ActionBlockOOBEgress:
		if c.NonCoreHost {
			return ask(core.AskNonCoreHost, "host is marked non-core")
		}
		if !severityAtLeast(c.Severity, core.RiskHigh) {
			return ask(core.AskBelowHigh, "finding below HIGH")
		}
		return decide(VerdictExecute, "oob_core_host", "core host reached an out-of-band capture service")
	case ActionBlockSources:
		return decide(VerdictExecute, "attack_goes_on", "more sources of an attack that KYUU blocks") // see vet
	case ActionBlockSource:
		if !c.Confirmed {
			return ask(core.AskUnconfirmed, "source address not verified")
		}
		p, _ := c.SourcePrefix()
		if !core.OneClient(p) {
			return ask(core.AskNetworkRange, "network-level block")
		}
		if label, ok := cfg.sharedRange(p); ok {
			return ask(core.AskSharedRange, label)
		}
		if c.Source != SourceTrapIntrusion {
			return decide(VerdictExecute, "attack_seen", "a log shows an attack from this client")
		}
		return decide(VerdictExecute, "decoy_used", "one client used an internal decoy")
	case ActionDisableChatUIItem, ActionBlockGatewayKey:
		if !severityAtLeast(c.Severity, core.RiskCritical) {
			return ask(core.AskBelowCritical, "indicators below CRITICAL")
		}
		if !c.Reversible() {
			return ask(core.AskIrreversible, "no rollback path")
		}
		return decide(VerdictExecute, "critical_reversible", "CRITICAL indicators, reversible action")
	}
	return ask(core.AskUnknownKind, "")
}
