package cloudflare

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// maxBehaviorEvents bounds the evidence read from one bundle. An anomaly bundle keeps at most 32 events.
	maxBehaviorEvents = 64
	// maxBehaviorEventIDs bounds the event IDs listed with a rule.
	maxBehaviorEventIDs = 8
)

// BehaviorEvent is one observed request. Every field except Signals comes from untrusted input.
type BehaviorEvent struct {
	ID          string
	ObservedAt  time.Time
	SourceIP    string
	SourceCIDR  string
	Hostname    string
	Path        string
	UserAgent   string
	HeaderNames []string
	Signals     []string
	JA4         string
	ASN         uint32
}

// BehaviorRuleOptions selects which rules BuildBehaviorRules may propose.
type BehaviorRuleOptions struct {
	MatchOn []string // core.BehaviorMatch* values; empty proposes nothing
	Action  WAFAction
	TTL     time.Duration
	ZoneID  string
	// TrustedCIDRs are excluded inside every expression, because the rule is not tied to an address.
	TrustedCIDRs []netip.Prefix
	// ProtectedPaths are KYUU callback and health routes in addition to the built-in ones.
	ProtectedPaths []string
}

// BehaviorRule is one proposed rule and the evidence behind it.
type BehaviorRule struct {
	Kind      string      `json:"kind"`     // path_and_client | ja4 | asn
	Template  string      `json:"template"` // signal that selected the conditions
	Spec      WAFRuleSpec `json:"spec"`
	Signals   []string    `json:"signals"`
	Events    int         `json:"events"`
	EventIDs  []string    `json:"event_ids,omitempty"`
	Sources   int         `json:"sources"`
	FirstSeen time.Time   `json:"first_seen"`
	LastSeen  time.Time   `json:"last_seen"`
	Notes     []string    `json:"notes,omitempty"`
}

// behaviorTemplate states which conditions a signal supplies. Every signal supplies the path and client of its
// event for a rule with an offensive-tool client.
type behaviorTemplate struct {
	signal string
	// probePath: the path itself is what the tool was looking for, so it can be matched together with an HTTP
	// library, a JA4 value or an ASN. For other signals the path can be an ordinary page of the site.
	probePath bool
	family    bool     // the path carries a random suffix; match its invented prefix
	markers   bool     // match the path-normalization sequence instead of the full path
	headers   []string // fixed header names that the signal stands for
	bypass    bool     // use the proxy-bypass header names listed in the event
}

// behaviorTemplates is ordered: the first entry whose signal occurs in the evidence names the rule.
//
// Signals that are missing here never lead to a rule. strix_fixed_ua and machine_cadence are weak on their own.
// decoy_console_login, decoy_console_data_read and decoy_inference_used describe decoy routes, where a rule would
// only stop the recording. ssh_auth_success_after_failures and ssh_multi_account_attempt are not HTTP requests.
// secret_files_taken stays with a source for two hours, so the request in the event can be for any page.
var behaviorTemplates = []behaviorTemplate{
	{signal: "offensive_tool_header", headers: []string{"x-artx-key", "x-cairn-worker", "x-implant-token"}},
	{signal: "artex_autonomous_probe"},
	{signal: "artex_framework_ua"},
	{signal: "known_scanner_signature"},
	{signal: "path_normalization_probe", probePath: true, markers: true},
	{signal: "nonexistent_path_probe", probePath: true, family: true},
	{signal: "proxy_bypass_header_probe", bypass: true},
	{signal: "credential_bridge_path_hunt", probePath: true},
	{signal: "forbidden_diff_fuzz", probePath: true},
	{signal: "auth_path_variant_sweep"},
	{signal: "account_recovery_abuse"},
	{signal: "forged_oauth_callback"},
	{signal: "oob_callback_in_request"},
	{signal: "client_bundle_recon_chain"},
	{signal: "auth_success_after_failures"},
	{signal: "exploit_payload_detected"},
	{signal: "jwt_alg_none_probe"},
	{signal: "tool_parameter_fuzzing"},
	{signal: "http_method_matrix_probe"},
	{signal: "vhost_header_enumeration"},
	{signal: "cross_content_type_schema_fuzz"},
	{signal: "captcha_ocr_burst"},
	{signal: "auth_bruteforce_burst"},
	{signal: "sequential_discovery_chain"},
	{signal: "low_and_slow_enum"},
	{signal: "distributed_replay"},
}

// behaviorHostSignals mean that the Host header was chosen by the client, so it does not name a real site.
var behaviorHostSignals = map[string]bool{"vhost_header_enumeration": true, "proxy_bypass_header_probe": true}

// behaviorRequest is one event reduced to values that are safe to place in an expression.
type behaviorRequest struct {
	ev       BehaviorEvent
	host     string
	path     string // exact path, "" when unusable
	family   string
	marker   string
	class    behaviorPathClass
	probe    bool
	headers  []string
	strongUA []string
	weakUA   []string
}

func (r behaviorRequest) hasPath() bool   { return r.path != "" || r.family != "" || r.marker != "" }
func (r behaviorRequest) hasStrong() bool { return len(r.headers)+len(r.strongUA) > 0 }

// specificProbe reports whether the path separates the request from ordinary visitors without a client condition.
func (r behaviorRequest) specificProbe() bool {
	return r.probe && (r.family != "" || r.marker != "" || (r.path != "" && r.class == behaviorPathSpecific))
}

// BuildBehaviorRules derives at most one rule per match_on value from the evidence. The second result lists why a
// value produced no rule. It never returns a rule that ValidateWAFRuleSpec would reject for its conditions.
func BuildBehaviorRules(events []BehaviorEvent, opts BehaviorRuleOptions) ([]BehaviorRule, []string) {
	if len(opts.MatchOn) == 0 {
		return nil, nil
	}
	var skipped []string
	if len(events) > maxBehaviorEvents {
		events = events[len(events)-maxBehaviorEvents:]
	}
	protected := append(append([]string(nil), defaultProtectedWAFPaths...), opts.ProtectedPaths...)

	var reqs []behaviorRequest
	noTemplate, trusted, decoy := 0, 0, 0
	for _, ev := range events {
		switch {
		case behaviorSourceTrusted(ev, opts.TrustedCIDRs):
			trusted++
		case behaviorDecoyEvent(ev.Signals):
			decoy++
		default:
			if r, ok := reduceBehaviorEvent(ev, protected); ok {
				reqs = append(reqs, r)
			} else {
				noTemplate++
			}
		}
	}
	if trusted > 0 {
		skipped = append(skipped, fmt.Sprintf("%d event(s) from trusted addresses not used", trusted))
	}
	if decoy > 0 {
		skipped = append(skipped, fmt.Sprintf("%d event(s) on decoy routes not used", decoy))
	}
	if noTemplate > 0 {
		skipped = append(skipped, fmt.Sprintf("%d event(s) without a signal that supports a behavior rule", noTemplate))
	}
	if len(reqs) == 0 {
		return nil, skipped
	}

	var rules []BehaviorRule
	for _, kind := range opts.MatchOn {
		rule, reason := buildBehaviorRule(kind, reqs, opts)
		if reason != "" {
			skipped = append(skipped, kind+": "+reason)
			continue
		}
		rules = append(rules, rule)
	}
	return rules, skipped
}

func buildBehaviorRule(kind string, reqs []behaviorRequest, opts BehaviorRuleOptions) (BehaviorRule, string) {
	filter := func(keep func(behaviorRequest) bool) []behaviorRequest {
		var out []behaviorRequest
		for _, r := range reqs {
			if keep(r) {
				out = append(out, r)
			}
		}
		return out
	}

	b := &WAFBehaviorPredicate{}
	var used []behaviorRequest
	var notes []string
	usePath, useClient := false, false
	switch kind {
	case core.BehaviorMatchPathAndClient:
		usePath, useClient = true, true
		used = filter(func(r behaviorRequest) bool { return r.hasPath() && r.hasStrong() })
		if len(used) > 0 {
			// Generic and offensive clients stay in separate rules: joined, a sign-in path seen with an offensive
			// tool would also match an HTTP library that was only seen on another path.
			for i := range used {
				used[i].weakUA = nil
			}
		} else if used = filter(func(r behaviorRequest) bool { return len(r.weakUA) > 0 && r.specificProbe() }); len(used) == 0 {
			return BehaviorRule{}, "no request combines a usable path with an offensive-tool header, tool product or HTTP library product"
		}
	case core.BehaviorMatchJA4, core.BehaviorMatchASN:
		has := func(r behaviorRequest) bool { return ValidJA4(r.ev.JA4) }
		if kind == core.BehaviorMatchASN {
			has = func(r behaviorRequest) bool { return ValidASN(r.ev.ASN) }
		}
		if len(filter(has)) == 0 {
			return BehaviorRule{}, "the evidence holds no " + strings.ToUpper(kind) + " value"
		}
		// The path is preferred as the second condition, because an agent changes its client string more easily.
		if used = filter(func(r behaviorRequest) bool { return has(r) && r.specificProbe() }); len(used) > 0 {
			usePath = true
		} else if used = filter(func(r behaviorRequest) bool { return has(r) && r.hasStrong() }); len(used) > 0 {
			useClient = true
			for i := range used {
				used[i].weakUA = nil
			}
		} else {
			return BehaviorRule{}, "no second condition: the paths are common or sign-in paths and no offensive-tool client was seen"
		}
		for _, r := range used {
			if kind == core.BehaviorMatchJA4 {
				b.JA4 = appendCFUnique(b.JA4, r.ev.JA4)
			} else if len(b.ASNs) == 0 || !containsASN(b.ASNs, r.ev.ASN) {
				b.ASNs = append(b.ASNs, r.ev.ASN)
			}
		}
	default:
		return BehaviorRule{}, "unknown match_on value"
	}

	for _, r := range used {
		if usePath {
			switch {
			case r.marker != "":
				b.RawPathMarkers = appendCFUnique(b.RawPathMarkers, r.marker)
			case r.family != "":
				b.PathFamilies = appendCFUnique(b.PathFamilies, r.family)
			case r.path != "":
				b.Paths = appendCFUnique(b.Paths, r.path)
			}
		}
		if useClient {
			for _, v := range r.headers {
				b.HeaderNames = appendCFUnique(b.HeaderNames, v)
			}
			for _, v := range append(append([]string(nil), r.strongUA...), r.weakUA...) {
				b.UserAgentTokens = appendCFUnique(b.UserAgentTokens, v)
			}
		}
	}
	for _, l := range []struct {
		name string
		list *[]string
		max  int
	}{
		{"path", &b.Paths, maxBehaviorPaths}, {"path family", &b.PathFamilies, maxBehaviorFamilies},
		{"path marker", &b.RawPathMarkers, maxBehaviorMarkers}, {"header", &b.HeaderNames, maxBehaviorHeaders},
		{"client product", &b.UserAgentTokens, maxBehaviorUATokens}, {"JA4", &b.JA4, maxBehaviorJA4},
	} {
		sort.Strings(*l.list)
		if n := len(*l.list) - l.max; n > 0 {
			*l.list = (*l.list)[:l.max]
			notes = append(notes, fmt.Sprintf("%d %s value(s) left out; a rule holds at most %d", n, l.name, l.max))
		}
	}
	sort.Slice(b.ASNs, func(i, j int) bool { return b.ASNs[i] < b.ASNs[j] })
	if n := len(b.ASNs) - maxBehaviorASNs; n > 0 {
		b.ASNs = b.ASNs[:maxBehaviorASNs]
		notes = append(notes, fmt.Sprintf("%d ASN value(s) left out; a rule holds at most %d", n, maxBehaviorASNs))
	}

	trusted := behaviorTrustedList(opts.TrustedCIDRs)
	action, note := behaviorAction(kind, opts.Action, trusted)
	if note != "" {
		notes = append(notes, note)
	}

	rule := BehaviorRule{Kind: kind, Notes: notes}
	rule.collectEvidence(used)
	rule.Spec = WAFRuleSpec{
		Backend: WAFBackendCloudflare,
		ZoneID:  opts.ZoneID,
		Name:    core.SanitizeUntrustedText("behavior "+kind+" "+rule.Template, 64),
		Action:  action,
		TTL:     opts.TTL,
		Reason:  fmt.Sprintf("behavior rule %s from %d event(s): %s", kind, rule.Events, strings.Join(rule.Signals, ", ")),
		Predicate: WAFRulePredicate{
			Hostnames:    behaviorHosts(used),
			ExcludeCIDRs: trusted,
			Behavior:     b,
		},
	}
	return rule, ""
}

// behaviorAction returns the configured action, lowered where a block is not permitted, and a note that says why.
func behaviorAction(kind string, action WAFAction, trusted []string) (WAFAction, string) {
	switch {
	case action == "":
		return WAFActionManagedChallenge, ""
	case action != WAFActionBlock:
		return action, ""
	case kind != core.BehaviorMatchPathAndClient:
		// Every client with the same TLS stack shares a JA4 value, and an ASN covers every customer of a network,
		// so a wrong match has to leave the visitor a way through.
		return WAFActionManagedChallenge, "action lowered from block to managed_challenge: " + kind + " rules are at most a challenge"
	case len(trusted) == 0:
		return WAFActionManagedChallenge, "action lowered from block to managed_challenge: enforcement.allow_cidrs and auto_defense.ignore_cidrs hold no public address to exclude"
	default:
		return action, ""
	}
}

// BehaviorKind returns the match_on value that produces rules like b.
func BehaviorKind(b *WAFBehaviorPredicate) string {
	switch {
	case b == nil:
		return ""
	case len(b.JA4) > 0:
		return core.BehaviorMatchJA4
	case len(b.ASNs) > 0:
		return core.BehaviorMatchASN
	default:
		return core.BehaviorMatchPathAndClient
	}
}

// RecheckBehaviorSpec applies the current options to a queued behavior rule. The trusted list is replaced, because
// the queued one can miss an address or still exempt a removed one. Action and TTL are lowered to the configured
// ones and never raised.
func RecheckBehaviorSpec(spec WAFRuleSpec, opts BehaviorRuleOptions) (WAFRuleSpec, error) {
	kind := BehaviorKind(spec.Predicate.Behavior)
	if !containsCF(opts.MatchOn, kind) {
		return spec, fmt.Errorf("%w: cloudflare.waf.behavior_rules.match_on does not list %q", ErrInvalidWAFRuleSpec, kind)
	}
	spec.Predicate.ExcludeCIDRs = behaviorTrustedList(opts.TrustedCIDRs)
	if spec.Action == WAFActionBlock {
		spec.Action, _ = behaviorAction(kind, opts.Action, spec.Predicate.ExcludeCIDRs)
	}
	if opts.TTL > 0 && (spec.TTL <= 0 || spec.TTL > opts.TTL) {
		spec.TTL = opts.TTL
	}
	return spec, nil
}

func (r *BehaviorRule) collectEvidence(used []behaviorRequest) {
	present := map[string]bool{}
	sources := map[string]bool{}
	for _, u := range used {
		for _, s := range u.ev.Signals {
			present[s] = true
		}
		if src := firstCFString(u.ev.SourceIP, u.ev.SourceCIDR); src != "" {
			sources[src] = true
		}
		if u.ev.ID != "" && len(r.EventIDs) < maxBehaviorEventIDs {
			r.EventIDs = append(r.EventIDs, core.SanitizeUntrustedText(u.ev.ID, 64))
		}
		at := u.ev.ObservedAt.UTC()
		if r.FirstSeen.IsZero() || at.Before(r.FirstSeen) {
			r.FirstSeen = at
		}
		if at.After(r.LastSeen) {
			r.LastSeen = at
		}
	}
	for _, t := range behaviorTemplates {
		if present[t.signal] {
			r.Signals = append(r.Signals, t.signal)
		}
	}
	r.Template = r.Signals[0]
	r.Events, r.Sources = len(used), len(sources)
}

func reduceBehaviorEvent(ev BehaviorEvent, protected []string) (behaviorRequest, bool) {
	present := make(map[string]bool, len(ev.Signals))
	for _, s := range ev.Signals {
		present[s] = true
	}
	r := behaviorRequest{ev: ev, host: behaviorHost(ev.Hostname)}
	matched, family, markers := false, false, false
	for _, t := range behaviorTemplates {
		if !present[t.signal] {
			continue
		}
		matched = true
		r.probe = r.probe || t.probePath
		family = family || t.family
		markers = markers || t.markers
		for _, h := range t.headers {
			r.headers = appendCFUnique(r.headers, h)
		}
		if t.bypass {
			for _, h := range ev.HeaderNames {
				if h = strings.ToLower(strings.TrimSpace(h)); h == "x-original-url" || h == "x-rewrite-url" {
					r.headers = appendCFUnique(r.headers, h)
				}
			}
		}
	}
	if !matched {
		return behaviorRequest{}, false
	}
	for s := range behaviorHostSignals {
		if present[s] {
			r.host = ""
		}
	}

	raw := strings.ToLower(strings.TrimSpace(ev.Path))
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if markers {
		for _, m := range behaviorRawPathMarkers {
			if strings.Contains(raw, m) {
				r.marker = m
				break
			}
		}
	}
	r.class = classifyBehaviorPath(raw)
	if r.class != behaviorPathRejected && r.class != behaviorPathRoot && !behaviorPathProtected(raw, protected) {
		r.path = raw
		if family {
			r.family = behaviorPathFamily(raw)
		}
	}
	r.strongUA, r.weakUA = behaviorUATokens(ev.UserAgent)
	return r, true
}

// behaviorUATokens extracts the products of a User-Agent that name offensive tooling or an HTTP library.
func behaviorUATokens(ua string) (strong, weak []string) {
	if len(ua) > 512 {
		ua = ua[:512]
	}
	fields := strings.FieldsFunc(strings.ToLower(ua), func(r rune) bool { return strings.ContainsRune(" \t;(),[]{}\"'+", r) })
	if len(fields) > 32 {
		fields = fields[:32]
	}
	for _, f := range fields {
		if i := strings.IndexByte(f, '/'); i >= 0 {
			f = f[:i+1]
		}
		s, g := behaviorUATokenStrength(f)
		switch {
		case s:
			strong = appendCFUnique(strong, f)
		case g:
			weak = appendCFUnique(weak, f)
		}
	}
	return strong, weak
}

func behaviorSourceTrusted(ev BehaviorEvent, trusted []netip.Prefix) bool {
	for _, raw := range []string{ev.SourceIP, ev.SourceCIDR} {
		if raw == "" {
			continue
		}
		p, err := core.ParseAddrOrPrefix(raw)
		if err != nil {
			continue
		}
		for _, t := range trusted {
			if normalizeWAFPrefix(t).Overlaps(p) {
				return true
			}
		}
	}
	return false
}

func behaviorDecoyEvent(signals []string) bool {
	for _, s := range signals {
		switch s {
		case "decoy_console_login", "decoy_console_data_read", "decoy_inference_used":
			return true
		}
	}
	return false
}

func behaviorPathProtected(p string, protected []string) bool {
	for _, prot := range protected {
		if pathsConflict(p, prot) {
			return true
		}
	}
	return false
}

// behaviorHosts returns the sites named by the evidence, or nil when one request has no reliable host.
func behaviorHosts(used []behaviorRequest) []string {
	var hosts []string
	for _, r := range used {
		if r.host == "" {
			return nil
		}
		hosts = appendCFUnique(hosts, r.host)
	}
	if len(hosts) > maxBehaviorHosts {
		return nil
	}
	sort.Strings(hosts)
	return hosts
}

// behaviorTrustedList formats trusted prefixes for ip.src. Prefixes inside private or loopback ranges never reach
// Cloudflare as a client address and are left out. A wider prefix that only overlaps such a range is kept.
func behaviorTrustedList(trusted []netip.Prefix) []string {
	var out []string
	for _, t := range trusted {
		if !t.IsValid() {
			continue
		}
		t = normalizeWAFPrefix(t)
		inside := false
		for _, group := range [][]netip.Prefix{wafMandatoryProtectedCIDRs, wafPrivateAndCGNATCIDRs} {
			for _, p := range group {
				inside = inside || (p.Contains(t.Addr()) && p.Bits() <= t.Bits())
			}
		}
		if !inside {
			out = appendCFUnique(out, formatPrefixCompact(t))
		}
	}
	sort.Strings(out)
	return out
}

func containsASN(list []uint32, want uint32) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// CoversBehavior reports whether active already matches every request that proposed matches, so that a second rule
// would only use up another custom rule of the zone. Exclusion lists are not compared.
func CoversBehavior(active, proposed WAFRuleSpec) bool {
	a, p := active.Predicate.Behavior, proposed.Predicate.Behavior
	if a == nil || p == nil || (active.ZoneID != "" && proposed.ZoneID != "" && active.ZoneID != proposed.ZoneID) {
		return false
	}
	if len(active.Predicate.Hostnames) > 0 && (len(proposed.Predicate.Hostnames) == 0 || !subsetCF(proposed.Predicate.Hostnames, active.Predicate.Hostnames)) {
		return false
	}
	// A condition that is absent from the active rule matches everything, so it covers any proposed condition.
	if a.hasPath() && (!p.hasPath() || !subsetCF(p.Paths, a.Paths) || !subsetCF(p.PathFamilies, a.PathFamilies) || !subsetCF(p.RawPathMarkers, a.RawPathMarkers)) {
		return false
	}
	if a.hasClient() && (!p.hasClient() || !subsetCF(p.HeaderNames, a.HeaderNames) || !subsetCF(p.UserAgentTokens, a.UserAgentTokens)) {
		return false
	}
	if len(a.JA4) > 0 && (len(p.JA4) == 0 || !subsetCF(p.JA4, a.JA4)) {
		return false
	}
	if len(a.ASNs) > 0 {
		if len(p.ASNs) == 0 {
			return false
		}
		for _, n := range p.ASNs {
			if !containsASN(a.ASNs, n) {
				return false
			}
		}
	}
	return true
}

func subsetCF(sub, super []string) bool {
	for _, v := range sub {
		if !containsCF(super, v) {
			return false
		}
	}
	return true
}
