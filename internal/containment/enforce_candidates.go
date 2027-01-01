package containment

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Rule IDs of the findings that produce enforcement candidates.
const (
	SourceRuleZT02Panel       = "zt02.public_management_panel"
	SourceRuleZT02AIConfig    = "zt02.ai_service_config"
	SourceRuleEgressOOB       = "egress.oob_service_endpoint"
	SourceRuleChatUICode      = "forensics.chat_ui_malicious_code"
	SourceRuleChatUIPipe      = "forensics.chat_ui_pipe_command_exec"
	SourceRuleGatewayMinted   = "forensics.llm_gateway_minted_key"
	SourceTrapIntrusion       = "trap.intrusion"
	SourceEdgeEvent           = "cloudflare.security_event"
	maxGatewayKeysPerFinding  = 50
	forensicAssetTargetMarker = ":ai:"
)

// OOBServiceInfo describes one service of the shared out-of-band capture list.
type OOBServiceInfo struct {
	Name string
	// Domains holds list patterns: "example.com" (itself and subdomains) or "*.example.com" (subdomains only).
	Domains []string
}

// OOBDirectory resolves hosts and service names against the shared list (egress.OOBMatcher in production).
type OOBDirectory interface {
	LookupHost(host string) (OOBServiceInfo, bool)
	Service(name string) (OOBServiceInfo, bool)
}

// CandidateContext carries configuration used to turn findings and decoy events into candidates.
type CandidateContext struct {
	OOB               OOBDirectory
	OOBExempt         []string
	ApprovedEndpoints []string
	AIApps            []core.EnforcementAIApp
	EdgeEnabled       bool
	// NoHostFirewall lists targets whose firewall the host channel cannot change (Windows hosts). Port and
	// egress actions skip them; a decoy use there is blocked at the edge only.
	NoHostFirewall map[string]bool
}

// CandidatesFromFindings derives enforcement candidates from active findings. Untrusted evidence is only
// read into validated typed fields; anything that does not validate is skipped.
func CandidatesFromFindings(findings []core.Finding, cc CandidateContext) []Candidate {
	active := make([]core.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status != "" && !f.Status.IsActive() {
			continue
		}
		active = append(active, f)
	}

	authOff := make(map[string]bool)
	for _, f := range active {
		if f.RuleID != SourceRuleZT02AIConfig {
			continue
		}
		slug := strings.ToLower(evStr(f.Evidence, "service"))
		for _, issue := range evStrings(f.Evidence, "issues") {
			if issue == "login_off" || issue == "no_key" || issue == "proxy_auth_off" {
				authOff[f.Asset.Host+"|"+slug] = true
			}
		}
	}

	var out []Candidate
	index := make(map[string]int)
	add := func(c Candidate) {
		if c.Validate() != nil {
			return
		}
		if (c.Kind == ActionRestrictServicePort || c.Kind == ActionBlockOOBEgress) && cc.NoHostFirewall[c.TargetID] {
			return
		}
		if i, ok := index[c.Key]; ok {
			prev := &out[i]
			if c.Severity.Weight() > prev.Severity.Weight() {
				prev.Severity = c.Severity
			}
			prev.NonCoreHost = prev.NonCoreHost || c.NonCoreHost
			prev.AuthOff = prev.AuthOff || c.AuthOff
			prev.Confirmed = prev.Confirmed || c.Confirmed
			return
		}
		index[c.Key] = len(out)
		out = append(out, c)
	}

	for _, f := range active {
		switch {
		case f.RuleID == SourceRuleZT02Panel:
			if c, ok := portCandidate(f, authOff); ok {
				add(c)
			}
		case f.RuleID == SourceRuleEgressOOB:
			if c, ok := oobCandidateFromEgress(f, cc); ok {
				add(c)
			}
		case strings.HasPrefix(f.RuleID, "forensics."):
			if host := evStr(f.Evidence, "ioc_host"); host != "" {
				if c, ok := oobCandidateFromIOC(f, host, cc); ok {
					add(c)
				}
			}
			switch f.RuleID {
			case SourceRuleChatUICode, SourceRuleChatUIPipe:
				if c, ok := chatItemCandidate(f, cc); ok {
					add(c)
				}
			case SourceRuleGatewayMinted:
				for _, c := range gatewayKeyCandidates(f, cc) {
					add(c)
				}
			}
		}
	}
	return out
}

func portCandidate(f core.Finding, authOff map[string]bool) (Candidate, bool) {
	if f.Asset.Type != "socket" {
		return Candidate{}, false
	}
	slug := strings.ToLower(evStr(f.Evidence, "service"))
	if _, ok := core.AIServiceBySlug(slug); !ok {
		return Candidate{}, false
	}
	port, ok := evInt(f.Evidence, "port")
	if !ok {
		return Candidate{}, false
	}
	proto := strings.ToLower(evStr(f.Evidence, "proto"))
	if proto != "" && proto != "tcp" && proto != "tcp6" {
		return Candidate{}, false
	}
	target := strings.TrimSpace(f.Asset.Host)
	off := ServiceHasNoAuthByDefault(slug) || authOff[target+"|"+slug]
	if b, ok := f.Evidence["auth_enabled"].(bool); ok && !b {
		off = true
	}
	return Candidate{
		Key:       candidateKey(ActionRestrictServicePort, target, strconv.Itoa(port)),
		Kind:      ActionRestrictServicePort,
		TargetID:  target,
		Severity:  f.Severity,
		Source:    f.RuleID,
		SourceRef: f.Fingerprint,
		Summary:   core.SanitizeUntrustedText(f.Title, 120),
		AuthOff:   off,
		Port:      &ServicePortSpec{TargetID: target, Service: slug, Port: port, Proto: "tcp"},
	}, true
}

func oobCandidateFromEgress(f core.Finding, cc CandidateContext) (Candidate, bool) {
	target := strings.TrimSpace(f.Asset.Host)
	service := evStr(f.Evidence, "service")
	patterns := evStrings(f.Evidence, "matched_domains")
	if cc.OOB != nil {
		if info, ok := cc.OOB.Service(service); ok {
			patterns = info.Domains
		}
	}
	c, ok := oobCandidate(target, service, patterns, cc)
	if !ok {
		return Candidate{}, false
	}
	c.Severity = f.Severity
	c.Source = f.RuleID
	c.SourceRef = f.Fingerprint
	c.Summary = core.SanitizeUntrustedText(f.Title, 120)
	if b, ok := f.Evidence["non_core_host"].(bool); ok && b {
		c.NonCoreHost = true
	}
	return c, true
}

func oobCandidateFromIOC(f core.Finding, host string, cc CandidateContext) (Candidate, bool) {
	if cc.OOB == nil {
		return Candidate{}, false
	}
	info, ok := cc.OOB.LookupHost(host)
	if !ok {
		return Candidate{}, false
	}
	target := forensicTargetID(f)
	c, ok := oobCandidate(target, info.Name, info.Domains, cc)
	if !ok {
		return Candidate{}, false
	}
	c.Severity = f.Severity
	c.Source = f.RuleID
	c.SourceRef = f.Fingerprint
	c.Summary = core.SanitizeUntrustedText(f.Title, 120)
	return c, true
}

func oobCandidate(target, service string, patterns []string, cc CandidateContext) (Candidate, bool) {
	target = strings.TrimSpace(target)
	slug := oobServiceSlug(service)
	if target == "" || slug == "" {
		return Candidate{}, false
	}
	exempt := make(map[string]bool)
	var exemptHosts []string
	for _, raw := range cc.OOBExempt {
		d := normalizeDomainPattern(raw)
		if d == "" {
			continue
		}
		exempt[d] = true
		exemptHosts = append(exemptHosts, d)
	}
	var domains, suffixes []string
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		wild := strings.HasPrefix(p, "*.")
		d := normalizeDomainPattern(p)
		if d == "" || exempt[d] || !ValidEnforceDomain(d) {
			continue
		}
		if wild {
			suffixes = append(suffixes, d)
		} else {
			domains = append(domains, d)
		}
	}
	domains, suffixes = sortedUnique(domains), sortedUnique(suffixes)
	if len(domains)+len(suffixes) == 0 {
		return Candidate{}, false
	}
	if len(domains)+len(suffixes) > maxEnforceDomains {
		if len(domains) > maxEnforceDomains {
			domains = domains[:maxEnforceDomains]
		}
		suffixes = suffixes[:maxEnforceDomains-len(domains)]
	}
	var except []string
	for _, raw := range append(exemptHosts, cc.ApprovedEndpoints...) {
		h := endpointHost(raw)
		if h == "" || !ValidEnforceDomain(h) {
			continue
		}
		for _, d := range append(append([]string(nil), domains...), suffixes...) {
			if h == d || strings.HasSuffix(h, "."+d) {
				except = append(except, h)
				break
			}
		}
	}
	except = sortedUnique(except)
	if len(except) > maxEnforceExcepts {
		except = except[:maxEnforceExcepts]
	}
	return Candidate{
		Key:      candidateKey(ActionBlockOOBEgress, target, slug),
		Kind:     ActionBlockOOBEgress,
		TargetID: target,
		Egress:   &OOBEgressSpec{TargetID: target, Service: slug, Domains: domains, Suffixes: suffixes, Except: except},
	}, true
}

func chatItemCandidate(f core.Finding, cc CandidateContext) (Candidate, bool) {
	if evStr(f.Evidence, "service") != "chat_ui" {
		return Candidate{}, false
	}
	if active, ok := f.Evidence["active"].(bool); ok && !active {
		return Candidate{}, false
	}
	var itemType string
	switch strings.ToLower(evStr(f.Evidence, "item_type")) {
	case "tool":
		itemType = "tool"
	case "function", "pipe", "filter", "action":
		itemType = "function"
	default:
		return Candidate{}, false
	}
	itemID := evStr(f.Evidence, "item_id")
	if !itemIDPattern.MatchString(itemID) {
		return Candidate{}, false
	}
	target := forensicTargetID(f)
	app, status := resolveAIApp(cc.AIApps, target, core.EnforcementAppOpenWebUI)
	return Candidate{
		Key:       candidateKey(ActionDisableChatUIItem, target, itemType+":"+itemID),
		Kind:      ActionDisableChatUIItem,
		TargetID:  target,
		Severity:  f.Severity,
		Source:    f.RuleID,
		SourceRef: f.Fingerprint,
		Summary:   core.SanitizeUntrustedText(f.Title, 120),
		AppStatus: status,
		ChatItem:  &ChatUIItemSpec{TargetID: target, App: app, ItemType: itemType, ItemID: itemID},
	}, true
}

func gatewayKeyCandidates(f core.Finding, cc CandidateContext) []Candidate {
	if evStr(f.Evidence, "service") != "llm_gateway" {
		return nil
	}
	target := forensicTargetID(f)
	app, status := resolveAIApp(cc.AIApps, target, core.EnforcementAppLiteLLM)
	var out []Candidate
	for _, id := range evStrings(f.Evidence, "virtual_key_ids") {
		hash := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(id), "token_"))
		if !tokenHashPattern.MatchString(hash) {
			continue
		}
		out = append(out, Candidate{
			Key:        candidateKey(ActionBlockGatewayKey, target, hash),
			Kind:       ActionBlockGatewayKey,
			TargetID:   target,
			Severity:   f.Severity,
			Source:     f.RuleID,
			SourceRef:  f.Fingerprint,
			Summary:    core.SanitizeUntrustedText(f.Title, 120),
			AppStatus:  status,
			GatewayKey: &GatewayKeySpec{TargetID: target, App: app, TokenHash: hash},
		})
		if len(out) >= maxGatewayKeysPerFinding {
			break
		}
	}
	return out
}

// CandidateFromIntrusion derives a block_source candidate from an internal decoy use. The candidate is
// confirmed only when the event's source address is verified. Self-tests, scanner noise and external
// decoy recon never produce a candidate.
func CandidateFromIntrusion(alert core.IntrusionAlert, cc CandidateContext) (Candidate, bool) {
	if ok, _ := evaluateIntrusionEligibility(alert); !ok {
		return Candidate{}, false
	}
	if (alert.Event.Kind != "" && alert.Event.Kind != core.TrapEventIntrusion) || alert.Event.Tier == core.TrapTierExternal {
		return Candidate{}, false
	}
	if alert.Event.Headers[core.LoginFromServerHeader] != "" { // the address of another server of the owner
		return Candidate{}, false
	}
	src, err := CanonicalSource(alert.Event.SourceIP)
	if err != nil || strings.Contains(src, "/") {
		return Candidate{}, false
	}
	target := strings.TrimSpace(alert.Trap.TargetID)
	if target != "" && (!targetIDPattern.MatchString(target) || cc.NoHostFirewall[target]) {
		target = ""
	}
	addr := netip.MustParseAddr(src)
	edge := cc.EdgeEnabled && IsPublicUnicast(addr)
	if target == "" && !edge {
		return Candidate{}, false
	}
	c := Candidate{
		Key:       candidateKey(ActionBlockSource, target, src),
		Kind:      ActionBlockSource,
		TargetID:  target,
		Severity:  core.RiskIntrusion,
		Source:    SourceTrapIntrusion,
		SourceRef: alert.ID,
		Summary:   "Internal decoy used",
		Confirmed: alert.Event.SourceVerified,
		Deed:      core.DeedDecoy,
		Used:      noticed(alert.Event),
		Block:     &SourceBlockSpec{TargetID: target, Source: src, Edge: edge},
	}
	if c.Validate() != nil {
		return Candidate{}, false
	}
	return c, true
}

// noticed returns when KYUU learned of the use of a decoy. A server tells about a login minutes to days later.
func noticed(ev core.TrapTriggerEvent) time.Time {
	if at, err := time.Parse(time.RFC3339Nano, ev.Headers[core.LoginNoticedHeader]); err == nil {
		return at.UTC()
	}
	return ev.TriggeredAt.UTC()
}

// OneUse is how soon after a request for a decoy another one from the same source counts as the same use. A program that goes
// on asking is no news to whoever let go of its address meanwhile.
const OneUse = 2 * time.Minute

// CandidatesFromUses converts all uses of decoys, which come newest first. The newest one of a source speaks for each server,
// unless an earlier one ties it to another server.
func CandidatesFromUses(alerts []core.IntrusionAlert, cc CandidateContext) []Candidate {
	goesOn := make([]bool, len(alerts))
	last := make(map[string]time.Time)
	for i, alert := range slices.Backward(alerts) {
		ev := alert.Event
		id := ev.TrapID + " " + ev.SourceIP
		before, known := last[id]
		goesOn[i], last[id] = known && ev.Headers[core.LoginNoticedHeader] == "" && ev.TriggeredAt.Sub(before) <= OneUse, ev.TriggeredAt
	}
	var out []Candidate
	at := make(map[string]int)
	for n, alert := range alerts {
		for _, c := range CandidatesFromIntrusion(alert, cc) {
			if goesOn[n] {
				c.Used = time.Time{}
			}
			i, known := at[c.Key]
			if !known {
				at[c.Key] = len(out)
				out = append(out, c)
				continue
			}
			used, sure := out[i].Used, out[i].Confirmed || c.Confirmed // one use from the address itself is enough
			if c.Used.After(used) {
				used = c.Used
			}
			if out[i].Began == "" && c.Began != "" {
				out[i] = c
			}
			out[i].Used, out[i].Confirmed = used, sure
		}
	}
	return out
}

// CandidatesFromIntrusion derives the blocks that the use of an internal decoy calls for. A fake login concerns two servers:
// the thief was on the one with the decoy, and tried to get in to the other. At Cloudflare one block does for both. One for
// a server where KYUU cannot block is part of it too, and says so.
func CandidatesFromIntrusion(alert core.IntrusionAlert, cc CandidateContext) []Candidate {
	lay, tried := strings.TrimSpace(alert.Trap.TargetID), alert.Event.Headers[core.LoginSeenOnHeader]
	if lay == "" || tried == "" || tried == lay {
		if c, ok := CandidateFromIntrusion(alert, cc); ok {
			return []Candidate{c}
		}
		return nil
	}
	var out []Candidate
	for _, server := range []string{lay, tried} {
		alert.Trap.TargetID = server
		c, ok := CandidateFromIntrusion(alert, cc)
		if ok {
			c.Began = lay
			out = append(out, c)
		}
		if cc.EdgeEnabled = false; ok && c.TargetID == server {
			continue
		}
		if c, ok = CandidateFromIntrusion(alert, CandidateContext{}); ok && c.TargetID == server {
			c.Began, c.NoFirewall = lay, true
			out = append(out, c)
		}
	}
	return out
}

// BlocksAtEdge reports whether the use of a decoy is reason enough to block its public source at Cloudflare.
func BlocksAtEdge(ev core.TrapTriggerEvent) bool {
	c, ok := CandidateFromIntrusion(core.IntrusionAlert{Severity: core.RiskIntrusion, Event: ev}, CandidateContext{EdgeEnabled: true})
	return ok && c.Confirmed && ev.Tier == core.TrapTierInternal
}

// CandidateFromEdge derives the block of an address at Cloudflare from an attack that Cloudflare saw there: it names the
// address itself, and no server.
func CandidateFromEdge(source, ref string) (Candidate, bool) {
	src, err := CanonicalSource(source)
	if err != nil || strings.Contains(src, "/") || !IsPublicUnicast(netip.MustParseAddr(src)) {
		return Candidate{}, false
	}
	c := Candidate{
		Key:       candidateKey(ActionBlockSource, "", src),
		Kind:      ActionBlockSource,
		Severity:  core.RiskHigh,
		Source:    SourceEdgeEvent,
		SourceRef: ref,
		Summary:   "Decoy touched through Cloudflare",
		Confirmed: true,
		Deed:      core.DeedProbes,
		Block:     &SourceBlockSpec{Source: src, Edge: true},
	}
	return c, c.Validate() == nil
}

// IsPublicUnicast reports whether a is one address on the internet, and none that KYUU never blocks.
func IsPublicUnicast(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || cgnatPrefix.Contains(a) {
		return false
	}
	for _, p := range MandatoryProtectedCIDRs() {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func resolveAIApp(apps []core.EnforcementAIApp, target, appType string) (string, string) {
	var ids []string
	for _, a := range apps {
		if strings.TrimSpace(a.TargetID) == target && strings.TrimSpace(a.Type) == appType {
			ids = append(ids, strings.TrimSpace(a.ID))
		}
	}
	switch len(ids) {
	case 1:
		return ids[0], ""
	case 0:
		return "", "none"
	default:
		return "", "ambiguous"
	}
}

func forensicTargetID(f core.Finding) string {
	if i := strings.Index(f.Asset.ID, forensicAssetTargetMarker); i > 0 {
		return f.Asset.ID[:i]
	}
	return strings.TrimSpace(f.Asset.Host)
}

func normalizeDomainPattern(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	return strings.Trim(d, ".")
}

func endpointHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return ""
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return normalizeDomainPattern(h)
}

func oobServiceSlug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-.")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func evStr(ev map[string]any, key string) string {
	if ev == nil {
		return ""
	}
	switch v := ev[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case fmt.Stringer:
		return strings.TrimSpace(v.String())
	default:
		return ""
	}
}

func evInt(ev map[string]any, key string) (int, bool) {
	if ev == nil {
		return 0, false
	}
	switch v := ev[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		if v == float64(int(v)) {
			return int(v), true
		}
	case json.Number:
		n, err := v.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil
	}
	return 0, false
}

func evStrings(ev map[string]any, key string) []string {
	if ev == nil {
		return nil
	}
	var out []string
	switch v := ev[key].(type) {
	case []string:
		out = append(out, v...)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, v)
	}
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
	}
	sort.Strings(out)
	return out
}
