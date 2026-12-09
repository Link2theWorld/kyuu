package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Canonical Module 3 identifiers, fact kinds, rule IDs, and remediation template IDs.
const (
	ModuleName                 = "module-3-egress"
	CollectorPolicyID          = "egress.policy"
	CollectorConnectionsID     = "egress.connections"
	FactEgressPolicy           = "egress.policy"
	FactEgressConnection       = "egress.connection"
	FactEgressDNS              = "egress.dns"
	FactCloudSecurityGroup     = "cloud.security_group"
	RuleAllowAllOutboundID     = "egress.allow_all_outbound"
	TemplateRestrictOutboundID = "EGRESS-01/restrict-outbound-allowlist"
)

// EgressRuleEntry represents a normalized outbound firewall or security group rule.
type EgressRuleEntry struct {
	Chain       string `json:"chain,omitempty"`
	Action      string `json:"action"` // ACCEPT, DROP, REJECT
	Proto       string `json:"proto"`  // all, tcp, udp, icmp, etc.
	Destination string `json:"destination"`
	Port        string `json:"port,omitempty"`
	OutIface    string `json:"out_iface,omitempty"`
	StateOnly   bool   `json:"state_only,omitempty"`
	Raw         string `json:"raw,omitempty"`
}

// IsBlanketAllow reports whether r permits all protocols and ports to 0.0.0.0/0 or ::/0.
func (r EgressRuleEntry) IsBlanketAllow() bool {
	if !strings.EqualFold(r.Action, "ACCEPT") && !strings.EqualFold(r.Action, "ALLOW") {
		return false
	}
	return r.isUnrestrictedMatch()
}

// IsBlanketDeny reports whether r drops or rejects all protocols and ports to 0.0.0.0/0 or ::/0.
func (r EgressRuleEntry) IsBlanketDeny() bool {
	act := strings.ToUpper(strings.TrimSpace(r.Action))
	if act != "DROP" && act != "REJECT" && act != "DENY" {
		return false
	}
	return r.isUnrestrictedMatch()
}

func (r EgressRuleEntry) isUnrestrictedMatch() bool {
	if r.StateOnly {
		return false
	}
	iface := strings.ToLower(strings.TrimSpace(r.OutIface))
	if iface != "" && iface != "*" && iface != "any" {
		return false
	}
	if !isWildcardProto(r.Proto) {
		return false
	}
	if !isWildcardPort(r.Port) {
		return false
	}
	return isWildcardCIDR(r.Destination)
}

func isWildcardCIDR(dst string) bool {
	d := strings.ToLower(strings.TrimSpace(dst))
	switch d {
	case "", "0.0.0.0/0", "::/0", "0/0", "anywhere", "anywhere (v6)", "any", "*":
		return true
	default:
		return false
	}
}

func canonicalWildcardCIDR(dst string) string {
	d := strings.ToLower(strings.TrimSpace(dst))
	if d == "::/0" || d == "anywhere (v6)" {
		return "::/0"
	}
	return "0.0.0.0/0"
}

func isWildcardProto(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	switch p {
	case "", "all", "any", "-1", "0", "*":
		return true
	default:
		return false
	}
}

func isWildcardPort(port string) bool {
	p := strings.ToLower(strings.TrimSpace(port))
	switch p {
	case "", "all", "any", "*", "0", "0:65535", "0-65535", "1:65535", "1-65535":
		return true
	default:
		return false
	}
}

// FirewallOutboundPolicy captures parsed outbound posture from iptables, nftables, or ufw.
type FirewallOutboundPolicy struct {
	Backend              string            `json:"backend"`
	Active               bool              `json:"active"`
	DefaultPolicy        string            `json:"default_policy"` // ACCEPT, DROP, REJECT, INACTIVE
	UnrestrictedOutbound bool              `json:"unrestricted_outbound"`
	UnrestrictedCIDRs    []string          `json:"unrestricted_cidrs,omitempty"`
	Rules                []EgressRuleEntry `json:"rules,omitempty"`
}

// DockerContainerEndpoint maps an attached container on a Docker network.
type DockerContainerEndpoint struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	IPv4Address string `json:"ipv4_address,omitempty"`
	IPv6Address string `json:"ipv6_address,omitempty"`
}

// DockerNetworkPolicy captures parsed outbound posture from `docker network inspect` JSON.
type DockerNetworkPolicy struct {
	ID                   string                    `json:"id"`
	Name                 string                    `json:"name"`
	Driver               string                    `json:"driver"`
	Internal             bool                      `json:"internal"`
	EnableIPv6           bool                      `json:"enable_ipv6"`
	IPMasquerade         bool                      `json:"ip_masquerade"`
	Subnets              []string                  `json:"subnets,omitempty"`
	UnrestrictedOutbound bool                      `json:"unrestricted_outbound"`
	Containers           []DockerContainerEndpoint `json:"containers,omitempty"`
}

// PolicySnapshot holds raw read-only command outputs or files for a monitored host.
type PolicySnapshot struct {
	IsCoreHost        *bool
	IPTables          string
	NFTables          string
	UFW               string
	DockerNetworkJSON []byte
}

// PolicySnapshotProvider fetches read-only firewall and Docker network snapshots for a target.
type PolicySnapshotProvider interface {
	ReadPolicySnapshot(ctx context.Context, target core.TargetConfig) (PolicySnapshot, error)
}

// PolicyCollector collects read-only outbound firewall and Docker network posture into `egress.policy` facts.
type PolicyCollector struct {
	Provider PolicySnapshotProvider
	Now      func() time.Time
}

// NewPolicyCollector creates a read-only outbound policy collector.
func NewPolicyCollector(provider PolicySnapshotProvider) *PolicyCollector {
	return &PolicyCollector{Provider: provider}
}

func (c *PolicyCollector) ID() string { return CollectorPolicyID }

// Collect reads outbound policy files from fixture/local directories or the configured read-only provider.
func (c *PolicyCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var snap PolicySnapshot
	var err error
	if c.Provider != nil {
		snap, err = c.Provider.ReadPolicySnapshot(ctx, target)
		if err != nil {
			return nil, err
		}
	} else {
		baseDir := strings.TrimSpace(target.FixturePath)
		if baseDir == "" {
			baseDir = strings.TrimSpace(target.LocalRoot)
		}
		if baseDir == "" {
			return nil, nil
		}
		snap, err = readSnapshotFromDir(baseDir)
		if err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}
	return BuildPolicyFacts(c.ID(), target.ID, snap, now)
}

func readSnapshotFromDir(dir string) (PolicySnapshot, error) {
	var snap PolicySnapshot
	readOpt := func(names ...string) string {
		for _, name := range names {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err == nil {
				return string(raw)
			}
		}
		return ""
	}
	snap.IPTables = readOpt("iptables.txt", "iptables-save.txt", "egress_iptables.txt")
	snap.NFTables = readOpt("nftables.txt", "nft.txt", "egress_nftables.txt")
	snap.UFW = readOpt("ufw.txt", "ufw_status.txt", "egress_ufw.txt")
	if raw := readOpt("docker_networks.json", "egress_docker_networks.json"); raw != "" {
		snap.DockerNetworkJSON = []byte(raw)
	}
	return snap, nil
}

// BuildPolicyFacts parses raw iptables, nftables, ufw, and Docker network inspect outputs into `egress.policy` facts.
func BuildPolicyFacts(collectorID, targetID string, snap PolicySnapshot, collectedAt time.Time) ([]core.Fact, error) {
	if collectorID == "" {
		collectorID = CollectorPolicyID
	}
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	} else {
		collectedAt = collectedAt.UTC()
	}
	isCore := true
	if snap.IsCoreHost != nil {
		isCore = *snap.IsCoreHost
	}

	var facts []core.Fact
	emitFW := func(pol FirewallOutboundPolicy) {
		cidrs := pol.UnrestrictedCIDRs
		if cidrs == nil {
			cidrs = []string{}
		}
		ruleSummaries := make([]string, 0, len(pol.Rules))
		for _, r := range pol.Rules {
			dst := r.Destination
			if dst == "" {
				dst = "0.0.0.0/0"
			}
			proto := r.Proto
			if proto == "" {
				proto = "all"
			}
			port := r.Port
			if port == "" {
				port = "any"
			}
			ruleSummaries = append(ruleSummaries, fmt.Sprintf("%s %s %s:%s", r.Action, proto, dst, port))
		}
		data := map[string]any{
			"source":                pol.Backend,
			"active":                pol.Active,
			"default_policy":        pol.DefaultPolicy,
			"unrestricted_outbound": pol.UnrestrictedOutbound,
			"unrestricted_cidrs":    cidrs,
			"rule_count":            len(pol.Rules),
			"rules":                 ruleSummaries,
			"is_core_host":          isCore,
		}
		f := core.NewFact(collectorID, targetID, FactEgressPolicy, pol.Backend, data)
		f.CollectedAt = collectedAt
		facts = append(facts, f)
	}

	if strings.TrimSpace(snap.IPTables) != "" {
		emitFW(ParseIPTables(snap.IPTables))
	}
	if strings.TrimSpace(snap.NFTables) != "" {
		emitFW(ParseNFTables(snap.NFTables))
	}
	if strings.TrimSpace(snap.UFW) != "" {
		emitFW(ParseUFW(snap.UFW))
	}
	if len(bytes.TrimSpace(snap.DockerNetworkJSON)) > 0 {
		nets, err := ParseDockerNetworks(snap.DockerNetworkJSON)
		if err != nil {
			return nil, err
		}
		for _, n := range nets {
			cidrs := []string{}
			if n.UnrestrictedOutbound {
				cidrs = append(cidrs, "0.0.0.0/0")
				if n.EnableIPv6 {
					cidrs = append(cidrs, "::/0")
				}
			}
			containers := make([]string, 0, len(n.Containers))
			for _, c := range n.Containers {
				if c.Name != "" {
					containers = append(containers, c.Name)
				}
			}
			sort.Strings(containers)
			subnets := n.Subnets
			if subnets == nil {
				subnets = []string{}
			}
			data := map[string]any{
				"source":                "docker_network",
				"active":                true,
				"network_id":            n.ID,
				"network_name":          n.Name,
				"driver":                n.Driver,
				"internal":              n.Internal,
				"ip_masquerade":         n.IPMasquerade,
				"subnets":               subnets,
				"containers":            containers,
				"unrestricted_outbound": n.UnrestrictedOutbound,
				"unrestricted_cidrs":    cidrs,
				"is_core_host":          isCore,
			}
			f := core.NewFact(collectorID, targetID, FactEgressPolicy, "docker_network:"+n.Name, data)
			f.CollectedAt = collectedAt
			facts = append(facts, f)
		}
	}
	return facts, nil
}

// ParseIPTables parses read-only `iptables -S`, `ip6tables -S`, or `iptables -L -n [-v]` output.
func ParseIPTables(raw string) FirewallOutboundPolicy {
	pol := FirewallOutboundPolicy{
		Backend: "iptables",
	}
	lines := strings.Split(raw, "\n")
	currentChain := ""
	hasOutputChain := false
	isIPv6 := strings.Contains(raw, "::/0")

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "*") || line == "COMMIT" || strings.HasPrefix(line, ":") {
			if strings.HasPrefix(line, ":OUTPUT ") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && (fields[1] == "ACCEPT" || fields[1] == "DROP" || fields[1] == "REJECT") {
					hasOutputChain = true
					pol.Active = true
					pol.DefaultPolicy = fields[1]
				}
			}
			continue
		}

		// `iptables -S` default policy: -P OUTPUT ACCEPT
		if strings.HasPrefix(line, "-P ") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[1] == "OUTPUT" {
				hasOutputChain = true
				pol.Active = true
				pol.DefaultPolicy = strings.ToUpper(fields[2])
			}
			continue
		}

		// `iptables -S` rule: -A OUTPUT ...
		if strings.HasPrefix(line, "-A ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "OUTPUT" {
				hasOutputChain = true
				pol.Active = true
				if r, ok := parseIPTablesSaveRule(fields[2:], line, isIPv6); ok {
					pol.Rules = append(pol.Rules, r)
				}
			}
			continue
		}

		// `iptables -L -n` header: Chain OUTPUT (policy ACCEPT ...)
		if strings.HasPrefix(line, "Chain ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				currentChain = fields[1]
				if currentChain == "OUTPUT" {
					hasOutputChain = true
					pol.Active = true
					if idx := strings.Index(strings.ToLower(line), "policy "); idx >= 0 {
						rest := strings.Fields(line[idx+len("policy "):])
						if len(rest) > 0 {
							pol.DefaultPolicy = strings.TrimRight(strings.ToUpper(rest[0]), ")")
						}
					}
				}
			}
			continue
		}

		if currentChain != "OUTPUT" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "target") || strings.HasPrefix(lower, "pkts") {
			continue
		}
		if r, ok := parseIPTablesListRule(line); ok {
			pol.Rules = append(pol.Rules, r)
		}
	}

	if !hasOutputChain {
		pol.DefaultPolicy = "INACTIVE"
		return pol
	}
	if pol.DefaultPolicy == "" {
		pol.DefaultPolicy = "ACCEPT"
	}

	defaultCIDR := "0.0.0.0/0"
	if isIPv6 && !strings.Contains(raw, "0.0.0.0/0") && strings.Contains(raw, "ip6") {
		defaultCIDR = "::/0"
	}
	pol.UnrestrictedOutbound, pol.UnrestrictedCIDRs = evaluateSequentialRules(pol.DefaultPolicy, pol.Rules, defaultCIDR)
	return pol
}

func parseIPTablesSaveRule(tokens []string, rawLine string, defaultV6 bool) (EgressRuleEntry, bool) {
	entry := EgressRuleEntry{
		Chain: "OUTPUT",
		Proto: "all",
		Raw:   rawLine,
	}
	if defaultV6 {
		entry.Destination = "::/0"
	} else {
		entry.Destination = "0.0.0.0/0"
	}

	negatedDst := false
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "!" && i+1 < len(tokens) {
			next := tokens[i+1]
			if next == "-d" || next == "--dst" || next == "--destination" {
				negatedDst = true
			}
			continue
		}
		switch tok {
		case "-j", "--jump":
			if i+1 < len(tokens) {
				entry.Action = strings.ToUpper(tokens[i+1])
				i++
			}
		case "-p", "--protocol":
			if i+1 < len(tokens) {
				entry.Proto = strings.ToLower(tokens[i+1])
				i++
			}
		case "-d", "--dst", "--destination":
			if i+1 < len(tokens) {
				dst := tokens[i+1]
				if negatedDst {
					dst = "!" + dst
				}
				entry.Destination = dst
				i++
			}
		case "-o", "--out-interface":
			if i+1 < len(tokens) {
				entry.OutIface = tokens[i+1]
				i++
			}
		case "--dport", "--destination-port", "--dports":
			if i+1 < len(tokens) {
				entry.Port = tokens[i+1]
				i++
			}
		case "--ctstate", "--state":
			if i+1 < len(tokens) {
				st := strings.ToUpper(tokens[i+1])
				if !strings.Contains(st, "NEW") {
					entry.StateOnly = true
				}
				i++
			}
		}
	}
	if entry.Action == "" {
		return EgressRuleEntry{}, false
	}
	return entry, true
}

func parseIPTablesListRule(line string) (EgressRuleEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return EgressRuleEntry{}, false
	}
	offset := 0
	// Verbose `-v` output starts with packet & byte counters.
	if isDigitsOrMetric(fields[0]) && isDigitsOrMetric(fields[1]) && len(fields) >= 9 {
		offset = 2
	}
	action := strings.ToUpper(fields[offset])
	if action != "ACCEPT" && action != "DROP" && action != "REJECT" {
		return EgressRuleEntry{}, false
	}
	proto := strings.ToLower(fields[offset+1])
	outIface := ""
	dst := ""
	extraStart := 0
	if offset == 2 {
		// pkts bytes target prot opt in out source destination [extras...]
		outIface = fields[offset+4]
		dst = fields[offset+6]
		extraStart = offset + 7
	} else {
		// target prot opt source destination [extras...]
		dst = fields[offset+4]
		extraStart = offset + 5
	}
	entry := EgressRuleEntry{
		Chain:       "OUTPUT",
		Action:      action,
		Proto:       proto,
		Destination: dst,
		OutIface:    outIface,
		Raw:         line,
	}
	if extraStart < len(fields) {
		extra := strings.Join(fields[extraStart:], " ")
		lowerExtra := strings.ToLower(extra)
		for _, tok := range fields[extraStart:] {
			tl := strings.ToLower(tok)
			if strings.HasPrefix(tl, "dpt:") {
				entry.Port = strings.TrimPrefix(tl, "dpt:")
			} else if strings.HasPrefix(tl, "dpts:") {
				entry.Port = strings.TrimPrefix(tl, "dpts:")
			}
		}
		if (strings.Contains(lowerExtra, "state ") || strings.Contains(lowerExtra, "ctstate ")) && !strings.Contains(lowerExtra, "new") {
			entry.StateOnly = true
		}
	}
	return entry, true
}

func isDigitsOrMetric(s string) bool {
	if s == "" {
		return false
	}
	last := s[len(s)-1]
	body := s
	if last == 'K' || last == 'M' || last == 'G' {
		body = s[:len(s)-1]
	}
	if body == "" {
		return false
	}
	for _, r := range body {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ParseNFTables parses read-only `nft list ruleset` output and evaluates all `hook output` chains.
func ParseNFTables(raw string) FirewallOutboundPolicy {
	pol := FirewallOutboundPolicy{
		Backend: "nftables",
	}

	type nftOutputChain struct {
		family        string
		policy        string
		rules         []EgressRuleEntry
		unrestricted  bool
		wildcardCIDRs []string
	}

	var chains []nftOutputChain
	currentFamily := "inet"
	inChain := false
	isOutputHook := false
	chainPolicy := "ACCEPT"
	var chainRules []EgressRuleEntry
	braceDepth := 0
	chainDepth := 0

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "table ") {
			parts := strings.Fields(lower)
			if len(parts) >= 3 {
				currentFamily = parts[1]
			}
		}

		if strings.HasPrefix(lower, "chain ") && !inChain {
			inChain = true
			isOutputHook = false
			chainPolicy = "ACCEPT"
			chainRules = nil
			chainDepth = braceDepth + strings.Count(line, "{") - strings.Count(line, "}")
			braceDepth = chainDepth
			continue
		}

		openCount := strings.Count(line, "{")
		closeCount := strings.Count(line, "}")

		if inChain {
			if strings.Contains(lower, "hook output") {
				isOutputHook = true
				if strings.Contains(lower, "policy drop") {
					chainPolicy = "DROP"
				} else if strings.Contains(lower, "policy reject") {
					chainPolicy = "REJECT"
				} else {
					chainPolicy = "ACCEPT"
				}
			} else if r, ok := parseNFTRuleLine(line, currentFamily); ok {
				chainRules = append(chainRules, r)
			}
		}

		braceDepth += openCount - closeCount
		if inChain && braceDepth < chainDepth {
			if isOutputHook {
				defCIDR := "0.0.0.0/0"
				if currentFamily == "ip6" {
					defCIDR = "::/0"
				}
				unrest, cidrs := evaluateSequentialRules(chainPolicy, chainRules, defCIDR)
				if unrest && currentFamily == "inet" && !containsStr(cidrs, "::/0") {
					cidrs = append(cidrs, "::/0")
				}
				chains = append(chains, nftOutputChain{
					family:        currentFamily,
					policy:        chainPolicy,
					rules:         chainRules,
					unrestricted:  unrest,
					wildcardCIDRs: cidrs,
				})
			}
			inChain = false
			isOutputHook = false
		}
	}

	if len(chains) == 0 {
		pol.DefaultPolicy = "INACTIVE"
		return pol
	}

	pol.Active = true
	pol.DefaultPolicy = chains[0].policy
	v4Allowed := true
	v6Allowed := true
	sawV4Chain := false
	sawV6Chain := false

	for _, ch := range chains {
		pol.Rules = append(pol.Rules, ch.rules...)
		if ch.policy == "DROP" || ch.policy == "REJECT" {
			pol.DefaultPolicy = ch.policy
		}
		switch ch.family {
		case "inet":
			sawV4Chain = true
			sawV6Chain = true
			if !ch.unrestricted {
				v4Allowed = false
				v6Allowed = false
			}
		case "ip":
			sawV4Chain = true
			if !ch.unrestricted {
				v4Allowed = false
			}
		case "ip6":
			sawV6Chain = true
			if !ch.unrestricted {
				v6Allowed = false
			}
		default:
			sawV4Chain = true
			if !ch.unrestricted {
				v4Allowed = false
			}
		}
	}

	var cidrs []string
	if sawV4Chain && v4Allowed {
		cidrs = append(cidrs, "0.0.0.0/0")
	}
	if sawV6Chain && v6Allowed {
		cidrs = append(cidrs, "::/0")
	}
	pol.UnrestrictedOutbound = len(cidrs) > 0
	pol.UnrestrictedCIDRs = cidrs
	return pol
}

func parseNFTRuleLine(line, family string) (EgressRuleEntry, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	if strings.HasPrefix(lower, "type ") || lower == "}" || lower == "{" {
		return EgressRuleEntry{}, false
	}

	action := ""
	tokens := strings.Fields(lower)
	for i := len(tokens) - 1; i >= 0; i-- {
		tok := strings.Trim(tokens[i], ";")
		switch tok {
		case "accept":
			action = "ACCEPT"
		case "drop":
			action = "DROP"
		case "reject":
			action = "REJECT"
		}
		if action != "" {
			break
		}
	}
	if action == "" {
		return EgressRuleEntry{}, false
	}

	entry := EgressRuleEntry{
		Chain:  "output",
		Action: action,
		Proto:  "all",
		Raw:    line,
	}
	if family == "ip6" {
		entry.Destination = "::/0"
	} else {
		entry.Destination = "0.0.0.0/0"
	}

	if strings.Contains(lower, "ct state") && (strings.Contains(lower, "established") || strings.Contains(lower, "related")) && !strings.Contains(lower, "new") {
		entry.StateOnly = true
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok {
		case "oif", "oifname":
			if i+1 < len(tokens) {
				entry.OutIface = strings.Trim(tokens[i+1], `";`)
				i++
			}
		case "daddr":
			if i+1 < len(tokens) {
				if tokens[i+1] == "!=" && i+2 < len(tokens) {
					entry.Destination = "!" + strings.Trim(tokens[i+2], ";")
					i += 2
				} else {
					entry.Destination = extractNFTValueOrSet(tokens, i+1)
				}
			}
		case "tcp", "udp", "icmp", "icmpv6":
			if entry.Proto == "all" {
				entry.Proto = tok
			}
			if i+1 < len(tokens) && tokens[i+1] == "dport" && i+2 < len(tokens) {
				entry.Port = extractNFTValueOrSet(tokens, i+2)
			}
		case "l4proto":
			if i+1 < len(tokens) {
				entry.Proto = strings.Trim(tokens[i+1], ";")
				i++
			}
		case "dport":
			if i+1 < len(tokens) {
				entry.Port = extractNFTValueOrSet(tokens, i+1)
			}
		}
	}
	return entry, true
}

func extractNFTValueOrSet(tokens []string, start int) string {
	if start >= len(tokens) {
		return ""
	}
	if strings.HasPrefix(tokens[start], "{") {
		var parts []string
		for j := start; j < len(tokens); j++ {
			parts = append(parts, tokens[j])
			if strings.Contains(tokens[j], "}") {
				break
			}
		}
		return strings.Trim(strings.Join(parts, " "), ";")
	}
	return strings.Trim(tokens[start], ";")
}

// ParseUFW parses read-only `ufw status` or `ufw status verbose` output.
func ParseUFW(raw string) FirewallOutboundPolicy {
	pol := FirewallOutboundPolicy{
		Backend:       "ufw",
		DefaultPolicy: "INACTIVE",
	}
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "status:") {
			val := strings.TrimSpace(strings.TrimPrefix(lower, "status:"))
			if strings.HasPrefix(val, "active") {
				pol.Active = true
				if pol.DefaultPolicy == "INACTIVE" {
					// UFW default when active without explicit Default line is allow (outgoing).
					pol.DefaultPolicy = "ACCEPT"
				}
			} else {
				pol.Active = false
				pol.DefaultPolicy = "INACTIVE"
				return pol
			}
			continue
		}
		if strings.HasPrefix(lower, "default:") {
			// Example: Default: deny (incoming), allow (outgoing), disabled (routed)
			for _, clause := range strings.Split(lower, ",") {
				if strings.Contains(clause, "(outgoing)") {
					switch {
					case strings.Contains(clause, "deny"):
						pol.DefaultPolicy = "DROP"
					case strings.Contains(clause, "reject"):
						pol.DefaultPolicy = "REJECT"
					case strings.Contains(clause, "allow"):
						pol.DefaultPolicy = "ACCEPT"
					}
				}
			}
			continue
		}
		if r, ok := parseUFWOutboundRule(line); ok {
			pol.Rules = append(pol.Rules, r)
		}
	}

	if !pol.Active {
		return pol
	}
	unrest, cidrs := evaluateSequentialRules(pol.DefaultPolicy, pol.Rules, "0.0.0.0/0")
	if unrest && pol.DefaultPolicy == "ACCEPT" && !containsStr(cidrs, "::/0") {
		cidrs = append(cidrs, "::/0")
	}
	pol.UnrestrictedOutbound = unrest
	pol.UnrestrictedCIDRs = cidrs
	return pol
}

func parseUFWOutboundRule(line string) (EgressRuleEntry, bool) {
	upper := strings.ToUpper(line)
	type actionToken struct {
		marker string
		action string
	}
	markers := []actionToken{
		{marker: "ALLOW OUT", action: "ACCEPT"},
		{marker: "DENY OUT", action: "DROP"},
		{marker: "REJECT OUT", action: "REJECT"},
	}
	var matched actionToken
	idx := -1
	for _, m := range markers {
		if pos := strings.Index(upper, m.marker); pos >= 0 {
			matched = m
			idx = pos
			break
		}
	}
	if idx < 0 {
		return EgressRuleEntry{}, false
	}

	// In `ufw status`, left of `<ACTION> OUT` is the `To` column (destination IP / port / interface),
	// and right of `<ACTION> OUT` is the `From` column.
	toPart := strings.TrimSpace(line[:idx])
	fromPart := strings.TrimSpace(line[idx+len(matched.marker):])
	if cIdx := strings.Index(fromPart, "#"); cIdx >= 0 {
		fromPart = strings.TrimSpace(fromPart[:cIdx])
	}

	entry := EgressRuleEntry{
		Chain:  "ufw-out",
		Action: matched.action,
		Proto:  "all",
		Raw:    line,
	}

	// Extract optional `on <iface>` from either To or From column.
	parseIface := func(s string) (string, string) {
		lower := strings.ToLower(s)
		if onIdx := strings.Index(lower, " on "); onIdx >= 0 {
			rest := strings.Fields(s[onIdx+4:])
			iface := ""
			if len(rest) > 0 {
				iface = rest[0]
			}
			return strings.TrimSpace(s[:onIdx]), iface
		}
		if strings.HasPrefix(lower, "on ") {
			rest := strings.Fields(s[3:])
			if len(rest) > 0 {
				return strings.TrimSpace(s[3+len(rest[0]):]), rest[0]
			}
		}
		return s, ""
	}

	cleanTo, toIface := parseIface(toPart)
	_, fromIface := parseIface(fromPart)
	if toIface != "" {
		entry.OutIface = toIface
	} else if fromIface != "" {
		entry.OutIface = fromIface
	}

	isV6 := false
	if strings.Contains(strings.ToLower(cleanTo), "(v6)") {
		isV6 = true
		cleanTo = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(cleanTo, "(v6)", ""), "(V6)", ""))
	}

	parseUFWDestination(cleanTo, isV6, &entry)
	return entry, true
}

func parseUFWDestination(cleanTo string, isV6 bool, entry *EgressRuleEntry) {
	if cleanTo == "" || strings.EqualFold(cleanTo, "Anywhere") {
		if isV6 {
			entry.Destination = "::/0"
		} else {
			entry.Destination = "0.0.0.0/0"
		}
		return
	}

	tokens := strings.Fields(cleanTo)
	for _, tok := range tokens {
		if strings.EqualFold(tok, "Anywhere") {
			if entry.Destination == "" {
				if isV6 {
					entry.Destination = "::/0"
				} else {
					entry.Destination = "0.0.0.0/0"
				}
			}
			continue
		}
		// Check for `<port>/<proto>` such as `443/tcp` or `53/udp`.
		if slashIdx := strings.Index(tok, "/"); slashIdx > 0 {
			left := tok[:slashIdx]
			right := strings.ToLower(tok[slashIdx+1:])
			if right == "tcp" || right == "udp" || right == "icmp" {
				entry.Port = left
				entry.Proto = right
				continue
			}
		}
		// Pure numeric port or port range (e.g. `53` or `8000:8080`).
		if isPortSpec(tok) {
			entry.Port = tok
			continue
		}
		entry.Destination = tok
	}

	if entry.Destination == "" {
		if isV6 {
			entry.Destination = "::/0"
		} else {
			entry.Destination = "0.0.0.0/0"
		}
	}
}

func isPortSpec(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != ':' && r != ',' {
			return false
		}
	}
	return !strings.Contains(s, "::")
}

func evaluateSequentialRules(defaultPolicy string, rules []EgressRuleEntry, defaultCIDR string) (bool, []string) {
	var cidrs []string
	v4Decided := false
	v6Decided := false

	for _, r := range rules {
		if r.IsBlanketAllow() {
			c := canonicalWildcardCIDR(r.Destination)
			if c == "::/0" && !v6Decided {
				cidrs = appendUnique(cidrs, "::/0")
				v6Decided = true
			} else if c == "0.0.0.0/0" && !v4Decided {
				cidrs = appendUnique(cidrs, "0.0.0.0/0")
				v4Decided = true
			}
		} else if r.IsBlanketDeny() {
			c := canonicalWildcardCIDR(r.Destination)
			if c == "::/0" && !v6Decided {
				v6Decided = true
			} else if c == "0.0.0.0/0" && !v4Decided {
				v4Decided = true
			}
		}
	}

	if strings.EqualFold(defaultPolicy, "ACCEPT") {
		if defaultCIDR == "::/0" {
			if !v6Decided {
				cidrs = appendUnique(cidrs, "::/0")
			}
		} else {
			if !v4Decided {
				cidrs = appendUnique(cidrs, "0.0.0.0/0")
			}
		}
	}
	return len(cidrs) > 0, cidrs
}

type rawDockerNetwork struct {
	ID         string            `json:"Id"`
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Internal   bool              `json:"Internal"`
	EnableIPv6 bool              `json:"EnableIPv6"`
	Options    map[string]string `json:"Options"`
	IPAM       struct {
		Config []struct {
			Subnet string `json:"Subnet"`
		} `json:"Config"`
	} `json:"IPAM"`
	Containers map[string]struct {
		Name        string `json:"Name"`
		IPv4Address string `json:"IPv4Address"`
		IPv6Address string `json:"IPv6Address"`
	} `json:"Containers"`
}

// ParseDockerNetworks parses read-only `docker network inspect` JSON (either an array or single object).
func ParseDockerNetworks(rawJSON []byte) ([]DockerNetworkPolicy, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var rawNets []rawDockerNetwork
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawNets); err != nil {
			return nil, fmt.Errorf("egress: parse docker network inspect array: %w", err)
		}
	} else {
		var single rawDockerNetwork
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, fmt.Errorf("egress: parse docker network inspect object: %w", err)
		}
		rawNets = []rawDockerNetwork{single}
	}

	out := make([]DockerNetworkPolicy, 0, len(rawNets))
	for _, n := range rawNets {
		masq := true
		if val, ok := n.Options["com.docker.network.bridge.enable_ip_masquerade"]; ok && strings.EqualFold(strings.TrimSpace(val), "false") {
			masq = false
		}
		var subnets []string
		for _, cfg := range n.IPAM.Config {
			if s := strings.TrimSpace(cfg.Subnet); s != "" {
				subnets = append(subnets, s)
			}
		}

		var endpoints []DockerContainerEndpoint
		for cid, c := range n.Containers {
			endpoints = append(endpoints, DockerContainerEndpoint{
				ID:          cid,
				Name:        strings.TrimPrefix(strings.TrimSpace(c.Name), "/"),
				IPv4Address: stripCIDRSuffix(c.IPv4Address),
				IPv6Address: stripCIDRSuffix(c.IPv6Address),
			})
		}
		sort.Slice(endpoints, func(i, j int) bool {
			return endpoints[i].Name < endpoints[j].Name
		})

		driver := strings.ToLower(strings.TrimSpace(n.Driver))
		unrestricted := !n.Internal && driver != "none" && (driver != "bridge" || masq)

		out = append(out, DockerNetworkPolicy{
			ID:                   n.ID,
			Name:                 n.Name,
			Driver:               driver,
			Internal:             n.Internal,
			EnableIPv6:           n.EnableIPv6,
			IPMasquerade:         masq,
			Subnets:              subnets,
			UnrestrictedOutbound: unrestricted,
			Containers:           endpoints,
		})
	}
	return out, nil
}

// ExtractContainerIPMap builds a lookup map from container IP to container name from DockerNetworkPolicy slices.
func ExtractContainerIPMap(nets []DockerNetworkPolicy) map[string]string {
	m := make(map[string]string)
	for _, n := range nets {
		for _, c := range n.Containers {
			if c.Name == "" {
				continue
			}
			if c.IPv4Address != "" {
				m[c.IPv4Address] = c.Name
			}
			if c.IPv6Address != "" {
				m[c.IPv6Address] = c.Name
			}
		}
	}
	return m
}

func stripCIDRSuffix(addr string) string {
	s := strings.TrimSpace(addr)
	if idx := strings.Index(s, "/"); idx >= 0 {
		return s[:idx]
	}
	return s
}

// InspectCloudSecurityGroupEgress checks a v0.3 `cloud.security_group` fact for unrestricted 0.0.0.0/0 or ::/0 egress.
func InspectCloudSecurityGroupEgress(fact core.Fact) (unrestricted bool, cidrs []string, groupName string) {
	d := fact.Data
	groupName = strings.TrimSpace(strVal(d["group_name"]))
	if groupName == "" {
		groupName = strings.TrimSpace(strVal(d["name"]))
	}
	if groupName == "" {
		groupName = strings.TrimSpace(strVal(d["group_id"]))
	}
	if groupName == "" {
		groupName = fact.Key
	}

	if flag, ok := boolVal(d["allow_all_outbound"]); ok && flag {
		cidrs = appendWildcardCIDRsFromAny(cidrs, d["unrestricted_cidrs"])
		if len(cidrs) == 0 {
			cidrs = []string{"0.0.0.0/0"}
		}
		return true, cidrs, groupName
	}
	if flag, ok := boolVal(d["unrestricted_outbound"]); ok && flag {
		cidrs = appendWildcardCIDRsFromAny(cidrs, d["unrestricted_cidrs"])
		if len(cidrs) == 0 {
			cidrs = []string{"0.0.0.0/0"}
		}
		return true, cidrs, groupName
	}
	if flag, ok := boolVal(d["unrestricted_egress"]); ok && flag {
		cidrs = appendWildcardCIDRsFromAny(cidrs, d["unrestricted_cidrs"])
		if len(cidrs) == 0 {
			cidrs = []string{"0.0.0.0/0"}
		}
		return true, cidrs, groupName
	}

	// Single-rule cloud.security_group fact with direction == egress / outbound
	dir := strings.ToLower(strings.TrimSpace(strVal(d["direction"])))
	if dir == "egress" || dir == "outbound" || dir == "out" {
		if matched, ruleCIDRs := inspectCloudRuleMap(d); matched {
			cidrs = appendUniqueSlice(cidrs, ruleCIDRs)
		}
	}

	// Nested egress rule arrays (`egress_rules`, `outbound_rules`, `egress`, `rules`)
	for _, listKey := range []string{"egress_rules", "outbound_rules", "egress", "rules"} {
		for _, rm := range sliceOfMaps(d[listKey]) {
			rDir := strings.ToLower(strings.TrimSpace(strVal(rm["direction"])))
			if listKey == "rules" && rDir != "egress" && rDir != "outbound" && rDir != "out" {
				continue
			}
			if matched, ruleCIDRs := inspectCloudRuleMap(rm); matched {
				cidrs = appendUniqueSlice(cidrs, ruleCIDRs)
			}
		}
	}

	return len(cidrs) > 0, cidrs, groupName
}

func inspectCloudRuleMap(m map[string]any) (bool, []string) {
	act := strings.ToUpper(strings.TrimSpace(strVal(m["action"])))
	if act != "" && act != "ALLOW" && act != "ACCEPT" && act != "PERMIT" {
		return false, nil
	}
	proto := strVal(m["protocol"])
	if proto == "" {
		proto = strVal(m["ip_protocol"])
	}
	if proto == "" {
		proto = strVal(m["proto"])
	}

	portSpec := strVal(m["port"])
	if portSpec == "" {
		portSpec = strVal(m["port_range"])
	}
	if portSpec == "" {
		fromP, hasFrom := intValOk(m["from_port"])
		toP, hasTo := intValOk(m["to_port"])
		if hasFrom && hasTo {
			if (fromP <= 0 && toP <= 0) || (fromP <= 1 && toP >= 65535) {
				portSpec = "all"
			} else {
				portSpec = fmt.Sprintf("%d-%d", fromP, toP)
			}
		}
	}

	// In AWS/GCP/Hetzner/DO, protocol "-1" or "all" implies all ports regardless of port numbers.
	if !isWildcardProto(proto) {
		return false, nil
	}
	if !isWildcardPort(portSpec) {
		return false, nil
	}

	var cidrs []string
	for _, key := range []string{"cidr", "destination", "cidr_ip", "cidr_ipv6"} {
		if v := strings.TrimSpace(strVal(m[key])); v != "" && isWildcardCIDR(v) {
			cidrs = appendUnique(cidrs, canonicalWildcardCIDR(v))
		}
	}
	for _, listKey := range []string{"cidrs", "cidr_blocks", "ipv6_cidr_blocks", "destinations"} {
		cidrs = appendWildcardCIDRsFromAny(cidrs, m[listKey])
	}
	return len(cidrs) > 0, cidrs
}

func appendWildcardCIDRsFromAny(dst []string, raw any) []string {
	for _, s := range strSlice(raw) {
		if isWildcardCIDR(s) {
			dst = appendUnique(dst, canonicalWildcardCIDR(s))
		}
	}
	return dst
}

// AllowAllOutboundRule (`egress.allow_all_outbound`) flags core business hosts or security groups
// permitting unrestricted outbound traffic (0.0.0.0/0 or ::/0 Any).
type AllowAllOutboundRule struct{}

// NewAllowAllOutboundRule creates the `egress.allow_all_outbound` Rule plugin.
func NewAllowAllOutboundRule() *AllowAllOutboundRule {
	return &AllowAllOutboundRule{}
}

func (r *AllowAllOutboundRule) ID() string     { return RuleAllowAllOutboundID }
func (r *AllowAllOutboundRule) Module() string { return ModuleName }

func (r *AllowAllOutboundRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	policyFacts := eval.FactsOfKind(FactEgressPolicy)
	sgFacts := eval.FactsOfKind(FactCloudSecurityGroup)
	if len(policyFacts) == 0 && len(sgFacts) == 0 {
		return nil, nil
	}

	nonCoreTargets := make(map[string]bool)
	for _, mf := range eval.FactsOfKind(collectors.FactHostMeta) {
		if isCore, ok := boolVal(mf.Data["is_core_host"]); ok && !isCore {
			nonCoreTargets[mf.TargetID] = true
		}
		role := strings.ToLower(strings.TrimSpace(strVal(mf.Data["role"])))
		if role == "ephemeral" || role == "sandbox" || role == "non_core" {
			nonCoreTargets[mf.TargetID] = true
		}
	}

	type targetPosture struct {
		targetID            string
		hasHostFW           bool
		hostFWRestricted    bool
		unrestrictedSources []string
		unrestrictedCIDRs   []string
		dockerNetworks      []string
		securityGroups      []string
		explicitNonCore     bool
	}

	postures := make(map[string]*targetPosture)
	getPosture := func(tid string) *targetPosture {
		p, ok := postures[tid]
		if !ok {
			p = &targetPosture{targetID: tid, explicitNonCore: nonCoreTargets[tid]}
			postures[tid] = p
		}
		return p
	}

	for _, pf := range policyFacts {
		p := getPosture(pf.TargetID)
		if isCore, ok := boolVal(pf.Data["is_core_host"]); ok && !isCore {
			p.explicitNonCore = true
		}
		source := strings.TrimSpace(strVal(pf.Data["source"]))
		active, hasActive := boolVal(pf.Data["active"])
		if !hasActive {
			active = true
		}
		unrest, _ := boolVal(pf.Data["unrestricted_outbound"])
		cidrs := strSlice(pf.Data["unrestricted_cidrs"])
		if unrest && len(cidrs) == 0 {
			cidrs = []string{"0.0.0.0/0"}
		}

		if source == "docker_network" {
			if unrest {
				netName := strings.TrimSpace(strVal(pf.Data["network_name"]))
				if netName == "" {
					netName = pf.Key
				}
				p.dockerNetworks = appendUnique(p.dockerNetworks, netName)
				p.unrestrictedCIDRs = appendUniqueSlice(p.unrestrictedCIDRs, cidrs)
			}
			continue
		}

		if !active {
			continue
		}
		p.hasHostFW = true
		if unrest {
			p.unrestrictedSources = appendUnique(p.unrestrictedSources, source)
			p.unrestrictedCIDRs = appendUniqueSlice(p.unrestrictedCIDRs, cidrs)
		} else {
			p.hostFWRestricted = true
		}
	}

	for _, sf := range sgFacts {
		if isCore, ok := boolVal(sf.Data["is_core_host"]); ok && !isCore {
			continue
		}
		unrest, cidrs, groupName := InspectCloudSecurityGroupEgress(sf)
		tid := strings.TrimSpace(strVal(sf.Data["attached_host"]))
		if tid == "" {
			tid = strings.TrimSpace(sf.TargetID)
		}
		if tid == "" {
			tid = groupName
		}
		p := getPosture(tid)
		if unrest {
			p.securityGroups = appendUnique(p.securityGroups, groupName)
			p.unrestrictedSources = appendUnique(p.unrestrictedSources, "cloud_security_group:"+groupName)
			p.unrestrictedCIDRs = appendUniqueSlice(p.unrestrictedCIDRs, cidrs)
		} else {
			// A restrictive cloud security group blocks internet egress at the VPC/cloud perimeter.
			p.hostFWRestricted = true
		}
	}

	targetKeys := make([]string, 0, len(postures))
	for k := range postures {
		targetKeys = append(targetKeys, k)
	}
	sort.Strings(targetKeys)

	var findings []core.Finding
	for _, tid := range targetKeys {
		p := postures[tid]
		if p.explicitNonCore || p.hostFWRestricted {
			continue
		}
		if len(p.unrestrictedSources) == 0 && len(p.dockerNetworks) == 0 {
			continue
		}

		sources := append([]string(nil), p.unrestrictedSources...)
		for _, dn := range p.dockerNetworks {
			sources = appendUnique(sources, "docker_network:"+dn)
		}
		sort.Strings(sources)

		cidrs := p.unrestrictedCIDRs
		if len(cidrs) == 0 {
			cidrs = []string{"0.0.0.0/0"}
		}
		sort.Strings(cidrs)

		primaryCIDR := cidrs[0]
		title := fmt.Sprintf("Unrestricted outbound traffic to %s", primaryCIDR)
		if len(cidrs) > 1 {
			title = fmt.Sprintf("Unrestricted outbound traffic to %s and %s", cidrs[0], cidrs[1])
		}
		if len(title) > 72 {
			title = title[:72]
		}

		assetType := "host"
		if !p.hasHostFW && len(p.dockerNetworks) == 0 && len(p.securityGroups) > 0 {
			assetType = "security_group"
		}

		ev := map[string]any{
			"host":               tid,
			"unrestricted_cidrs": cidrs,
			"policy_sources":     sources,
		}
		if len(p.dockerNetworks) > 0 {
			ev["docker_networks"] = p.dockerNetworks
		}
		if len(p.securityGroups) > 0 {
			ev["security_groups"] = p.securityGroups
		}

		f := core.Finding{
			RuleID:   RuleAllowAllOutboundID,
			Module:   ModuleName,
			Title:    title,
			Severity: core.RiskHigh,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:  assetType,
				ID:    fmt.Sprintf("%s:egress:policy", tid),
				Name:  tid,
				Host:  tid,
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachInternalOnly,
				Sources: []string{"egress_policy"},
				Detail:  fmt.Sprintf("outbound %s open", strings.Join(cidrs, ", ")),
			},
			AttackPath: []string{
				fmt.Sprintf("Host %s permits outbound traffic to %s on all ports", tid, strings.Join(cidrs, ", ")),
				"Compromised workload can initiate reverse shell, mining session, or bulk data transfer",
			},
			Remediation: core.RemediationPlan{
				TemplateID: TemplateRestrictOutboundID,
				Params: map[string]string{
					"target": tid,
				},
				Commands: []string{
					fmt.Sprintf("kyuu egress allowlist --target %s", sanitizeCLIArg(tid)),
				},
				Notes: "Review generated ufw or nftables outbound allowlist and paired rollback script before applying.",
			},
			Explanation: fmt.Sprintf("Outbound policy on %s allows unrestricted connections to %s across %s.", tid, strings.Join(cidrs, ", "), strings.Join(sources, ", ")),
			Status:      core.StatusNew,
			FirstSeenAt: eval.Now,
			LastSeenAt:  eval.Now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(strings.Join(cidrs, ","))
		findings = append(findings, f)
	}

	return core.RankFindings(findings), nil
}

func sanitizeCLIArg(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}

func appendUnique(slice []string, item string) []string {
	if item == "" {
		return slice
	}
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}

func appendUniqueSlice(dst, src []string) []string {
	for _, s := range src {
		dst = appendUnique(dst, s)
	}
	return dst
}

func containsStr(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func strVal(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case fmt.Stringer:
		return tv.String()
	default:
		return ""
	}
}

func boolVal(v any) (bool, bool) {
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		if strings.EqualFold(tv, "true") {
			return true, true
		}
		if strings.EqualFold(tv, "false") {
			return false, true
		}
	}
	return false, false
}

func intValOk(v any) (int, bool) {
	switch tv := v.(type) {
	case int:
		return tv, true
	case int64:
		return int(tv), true
	case float64:
		return int(tv), true
	case json.Number:
		n, err := tv.Int64()
		if err == nil {
			return int(n), true
		}
	}
	return 0, false
}

func intVal(v any) int {
	n, _ := intValOk(v)
	return n
}

func strSlice(v any) []string {
	switch tv := v.(type) {
	case []string:
		return append([]string(nil), tv...)
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s := strings.TrimSpace(strVal(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func sliceOfMaps(v any) []map[string]any {
	switch tv := v.(type) {
	case []map[string]any:
		return tv
	case []any:
		out := make([]map[string]any, 0, len(tv))
		for _, item := range tv {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func ensureNonNilRegistry(reg *core.Registry) error {
	if reg == nil {
		return errors.New("egress: nil registry")
	}
	return nil
}
