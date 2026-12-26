package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// An attack from thousands of networks cannot be stopped by address. A crowd rule is about the page that they all ask for:
// Cloudflare checks everybody who asks for it, and the nginx or Caddy beside KYUU lets only so many requests pass. It
// turns away visitors too, so a person approves each one, and it ends soon.

const (
	// MaxCrowdTTL is how long a crowd rule lasts at most, and DefaultCrowdTTL how long the one that KYUU asks for does.
	MaxCrowdTTL     = 4 * time.Hour
	DefaultCrowdTTL = time.Hour

	// The limit is crowdRoom times what the page gets in the busiest minute of ordinary times.
	crowdRoom     = 2
	crowdMinLimit = 2
	maxCrowdShare = 256

	crowdRulePrefix = "lwaf_page_"
)

// ErrLocalWAFOwnLimit means that a site of the owner already limits requests, and that nginx would ignore one of the two.
var ErrLocalWAFOwnLimit = errors.New("cloudflare: nginx has a limit_req already, which this rule does not go with")

// WAFCrowdPredicate is one page that many networks attack together, for one method.
type WAFCrowdPredicate struct {
	Path string `json:"path"`
	// Usual and Seen are the requests for the page in the busiest minute before the attack and in it, 0 if not known.
	Usual int `json:"usual,omitempty"`
	Seen  int `json:"seen,omitempty"`
	// Limit is how many requests a minute pass, of all visitors together. Cloudflare has none.
	Limit int `json:"limit,omitempty"`
	// OneIn is that one of so many requests passes while the attack goes on as it was seen. Validation works it out.
	OneIn int `json:"one_in,omitempty"`
}

// CrowdLimit returns the limit for a page, or 0 when it would not hold up the attack.
func CrowdLimit(usual, seen int) int {
	if limit := max(crowdMinLimit, crowdRoom*usual); seen >= 2*limit {
		return limit
	}
	return 0
}

// passes returns that one of so many requests passes. On Caddy it is a power of two.
func (c WAFCrowdPredicate) passes(backend string) int {
	n := (c.Seen + c.Limit - 1) / c.Limit
	if backend != WAFBackendLocalCaddy {
		return n
	}
	share := 2
	for share < n && share < maxCrowdShare {
		share *= 2
	}
	return share
}

func validateCrowdPredicate(spec WAFRuleSpec, protectedPaths []string) (*WAFCrowdPredicate, error) {
	p, c := spec.Predicate, *spec.Predicate.Crowd
	if len(p.SourceIPs)+len(p.SourceCIDRs)+len(p.PathPrefixes)+len(p.PathContains)+len(p.UserAgentContains)+len(p.HeaderMatches)+len(p.HeaderExists) > 0 ||
		p.Behavior != nil || spec.RateLimit != nil {
		return nil, fmt.Errorf("%w: a rule about a crowd cannot be combined with other match conditions", ErrInvalidWAFRuleSpec)
	}
	if len(p.Methods) != 1 {
		return nil, fmt.Errorf("%w: a rule about a crowd names one method", ErrInvalidWAFRuleSpec)
	}
	c.Path = strings.TrimRight(strings.TrimSpace(c.Path), "/")
	if isRootOnlyPath(c.Path) {
		return nil, fmt.Errorf("%w: a rule about a crowd names one page, not the whole site", ErrWAFAntiLockoutBlocked)
	}
	if !safePathRe.MatchString(c.Path) || strings.Contains(c.Path, "//") {
		return nil, fmt.Errorf("%w: invalid path %q", ErrInvalidWAFRuleSpec, c.Path)
	}
	for _, prot := range protectedPaths {
		if pathsConflict(c.Path, prot) {
			return nil, fmt.Errorf("%w: path %q overlaps protected path %q", ErrWAFAntiLockoutBlocked, c.Path, prot)
		}
	}
	if spec.TTL > MaxCrowdTTL {
		return nil, fmt.Errorf("%w: ttl %s of a rule about a crowd exceeds %s", ErrInvalidWAFRuleSpec, spec.TTL, MaxCrowdTTL)
	}
	switch {
	case spec.Backend == WAFBackendCloudflare:
		if c.Limit, c.OneIn = 0, 0; spec.Action != WAFActionManagedChallenge {
			return nil, fmt.Errorf("%w: at Cloudflare a rule about a crowd is a managed_challenge", ErrInvalidWAFRuleSpec)
		}
	case spec.Action != WAFActionRateLimit:
		return nil, fmt.Errorf("%w: a local rule about a crowd is a rate_limit", ErrInvalidWAFRuleSpec)
	case c.Limit < 1 || c.Limit > 100000 || c.Seen <= c.Limit:
		return nil, fmt.Errorf("%w: the limit of a rule about a crowd has to be below what the page gets now", ErrInvalidWAFRuleSpec)
	default:
		c.OneIn = c.passes(spec.Backend)
	}
	return &c, nil
}

// compileCrowdClauses matches the page with and without a slash at its end, in any case, as most sites answer it.
func compileCrowdClauses(c *WAFCrowdPredicate) string {
	path := strings.ToLower(c.Path)
	return fmt.Sprintf(`lower(http.request.uri.path) in {%s %s}`, cfQuote(path), cfQuote(path+"/"))
}

// compileNginxCrowdRule renders a file for the http block. Its variables are empty for whoever the limit is not about, and
// nginx does not count a request with an empty key.
func compileNginxCrowdRule(ruleID string, spec WAFRuleSpec, expiresAt time.Time) string {
	name, p := localWAFName(ruleID), spec.Predicate
	host := `\S+`
	if len(p.Hostnames) > 0 {
		hosts := make([]string, len(p.Hostnames))
		for i, h := range p.Hostnames {
			hosts[i] = regexp.QuoteMeta(h)
		}
		host = "(" + strings.Join(hosts, "|") + ")"
	}
	// $request_uri is what the visitor sent, $uri what nginx made of it. Escapes hide the page in the one, and a rewrite in
	// the other.
	path := regexp.QuoteMeta(p.Crowd.Path) + "/?"

	var b strings.Builder
	writeLocalWAFHeader(&b, ruleID, spec, expiresAt)
	fmt.Fprintf(&b, "map $msec $%s_on {\n    default 1;\n    \"~%s\" \"\";\n}\n", name, nginxSince(expiresAt))
	fmt.Fprintf(&b, "map $remote_addr $%s_who {\n    default $%s_on;\n", name, name)
	for _, c := range p.ExcludeCIDRs {
		if rx, err := cidrToNginxRegex(c); err == nil {
			fmt.Fprintf(&b, "    \"~^(%s)$\" \"\";\n", rx)
		}
	}
	b.WriteString("}\n")
	fmt.Fprintf(&b, "map \"$request_method $host $request_uri $uri\" $%s {\n    default \"\";\n    \"~*^%s %s (%s(\\?\\S*)? .*|\\S+ %s)$\" $%s_who;\n}\n",
		name, p.Methods[0], host, path, path, name)
	fmt.Fprintf(&b, "limit_req_zone $%s zone=%s:32k rate=%dr/m;\n", name, name, p.Crowd.Limit)
	fmt.Fprintf(&b, "limit_req zone=%s burst=%d nodelay;\n", name, p.Crowd.Limit)
	return b.String()
}

// caddyShare is an expression that holds for all requests but one in so many. Caddy counts no visitors, so it draws lots:
// the ID that it gives a request is random.
func caddyShare(oneIn int) string {
	bits := 0
	for n := oneIn; n > 1; n /= 2 {
		bits++
	}
	pattern := strings.Repeat("0", bits/4)
	if rest := bits % 4; rest > 0 {
		pattern += "[0-" + strconv.FormatInt(int64(16>>rest-1), 16) + "]"
	}
	return fmt.Sprintf("!{http.request.uuid}.matches('^%s')", strings.NewReplacer("[0-1]", "[01]").Replace(pattern))
}

func writeLocalWAFHeader(b *strings.Builder, ruleID string, spec WAFRuleSpec, expiresAt time.Time) {
	fmt.Fprintf(b, "# kyuu-waf-rule-id: %s\n", sanitizeCleanLabel(ruleID, "rule"))
	fmt.Fprintf(b, "# kyuu-waf-action: %s\n", string(spec.Action))
	fmt.Fprintf(b, "# kyuu-waf-expires: %s\n", expiresAt.UTC().Format(time.RFC3339))
	if spec.Reason != "" {
		fmt.Fprintf(b, "# kyuu-waf-reason: %s\n", strings.ReplaceAll(spec.Reason, "\n", " "))
	}
}

// LocalCrowdRuleID makes the ID of a crowd rule out of that of another local rule. nginx reads its file in another place.
func LocalCrowdRuleID(id string) string { return crowdRulePrefix + strings.TrimPrefix(id, "lwaf_") }

func isLocalCrowdRule(id string) bool { return strings.HasPrefix(id, crowdRulePrefix) }

// ownLimit reports a limit_req of the owner in the configuration that nginx printed. nginx takes the one of the innermost
// block only.
func (d *LocalWAFDriver) ownLimit(config string) bool {
	ours := false
	for line := range strings.Lines(config) {
		if file, ok := strings.CutPrefix(line, "# configuration file "); ok {
			ours = strings.HasPrefix(file, d.cfg.SnippetDir+"/")
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		for part := range strings.FieldsFuncSeq(line, func(r rune) bool { return strings.ContainsRune("{};", r) }) {
			if words := strings.Fields(part); !ours && len(words) > 0 && words[0] == "limit_req" {
				return true
			}
		}
	}
	return false
}

func (d *LocalWAFDriver) limitInclude() string {
	return "include " + d.cfg.SnippetDir + "/*.limit; in the http block"
}

// CheckCrowdRule reports what keeps the local proxy from holding a crowd rule, before anything is written.
func (d *LocalWAFDriver) CheckCrowdRule(ctx context.Context) error {
	if d.backend == WAFBackendLocalCaddy {
		version, err := d.run(ctx, "version")
		if err != nil {
			return err
		}
		if m := caddyVersionRe.FindStringSubmatch(version); m != nil {
			major, _ := strconv.Atoi(m[1])
			minor, _ := strconv.Atoi(m[2])
			if major < 2 || major == 2 && minor < 6 {
				return fmt.Errorf("%w: a limit for a page needs Caddy 2.6 or later", ErrInvalidWAFRuleSpec)
			}
		}
		return nil
	}
	config, err := d.run(ctx, "-T")
	if err != nil {
		return err
	}
	switch {
	case !strings.Contains(config, "{"): // a stand-in for the proxy prints none
	case d.ownLimit(config):
		return ErrLocalWAFOwnLimit
	case !strings.Contains(config, d.cfg.SnippetDir+"/*.limit"):
		return fmt.Errorf("%w; put %s", ErrLocalWAFNotRead, d.limitInclude())
	}
	return nil
}

var caddyVersionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)`)
