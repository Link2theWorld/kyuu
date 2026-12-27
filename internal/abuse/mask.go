package abuse

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
)

const (
	ownName = "<my-server>"
	removed = "<removed>"

	maxTargetText = 300
	maxAgentText  = 120
)

var (
	// reSecretParam finds the value of a parameter whose name says that it is a secret.
	reSecretParam = regexp.MustCompile(`(?i)([?&;][^=&;\s]*(?:token|key|passw|pwd|secret|sig|auth|sess|jwt|code|otp|credential)[^=&;\s]*=)[^&;\s]+`)
	// reSecret finds values that look like the secrets of known services, and web tokens.
	reSecret = regexp.MustCompile(`\b(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|github_pat|glpat|xox[a-z])[-_][A-Za-z0-9_-]{16,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\beyJ[\w-]{10,}\.[\w-]{10,}(?:\.[\w-]*)?`)
	// reUserInfo finds the name and password in front of a host.
	reUserInfo = regexp.MustCompile(`(://)[^/\s@]+@`)
	reAddress  = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:(?:\d{1,3}\.){3}\d{1,3})?`)
	// reDecoySegment matches path segments that would tell an attacker a page was a decoy.
	reDecoySegment = regexp.MustCompile(`(?i)^(?:kyuu[-_]?)?(?:canary|decoy|honeypot|trap|tarpit)s?$`)
)

// mask takes out of a log line what neither the network nor the attacker should learn from a report, which some networks
// pass on: the addresses and names of the servers, decoy tokens, and secrets.
type mask struct {
	names  *regexp.Regexp
	tokens *regexp.Regexp
	own    []netip.Prefix
}

func newMask(names []string, own []netip.Prefix, tokens []string) mask {
	return mask{names: anyOf(names), tokens: anyToken(tokens), own: own}
}

// anyToken matches decoy tokens anywhere in a line. It is nil without one.
func anyToken(tokens []string) *regexp.Regexp {
	var parts []string
	seen := make(map[string]bool)
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if len(tok) < 4 || seen[tok] {
			continue
		}
		seen[tok] = true
		parts = append(parts, regexp.QuoteMeta(tok))
	}
	if len(parts) == 0 {
		return nil
	}
	slices.SortFunc(parts, func(a, b string) int { return len(b) - len(a) })
	return regexp.MustCompile(strings.Join(parts, "|"))
}

// MaskDecoyPath replaces any path segment that holds a decoy token or names a decoy/canary endpoint.
// Paths like "/.env" that hold neither stay intact.
func MaskDecoyPath(raw string, tokens []string) string {
	path, query, hasQuery := strings.Cut(strings.TrimSpace(raw), "?")
	if path == "" {
		return ""
	}
	tokRe := anyToken(tokens)
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if reDecoySegment.MatchString(seg) {
			// A path under /canary/... or /decoy/... reveals internal structure after that segment too.
			segs = append(segs[:i], removed)
			hasQuery = false
			break
		}
		if tokRe != nil && tokRe.MatchString(seg) {
			segs[i] = tokRe.ReplaceAllString(seg, removed)
		}
	}
	out := strings.Join(segs, "/")
	if hasQuery {
		if tokRe != nil {
			query = tokRe.ReplaceAllString(query, removed)
		}
		out += "?" + query
	}
	return out
}

// anyOf matches the names of servers as whole words. It is nil without one.
func anyOf(names []string) *regexp.Regexp {
	var parts []string
	for _, n := range names {
		if n = strings.Trim(strings.ToLower(strings.TrimSpace(n)), "."); len(n) > 2 {
			parts = append(parts, regexp.QuoteMeta(n))
		}
	}
	if len(parts) == 0 {
		return nil
	}
	slices.SortFunc(parts, func(a, b string) int { return len(b) - len(a) })
	return regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)*(?:` + strings.Join(parts, "|") + `)\b`)
}

// text masks what a client sent to host.
func (m mask) text(s, host string, limit int) string {
	if len(s) > 4*limit {
		s = s[:4*limit]
	}
	if m.tokens != nil {
		s = m.tokens.ReplaceAllString(s, removed)
	}
	s = reUserInfo.ReplaceAllString(s, "${1}"+removed+"@")
	s = reSecretParam.ReplaceAllString(s, "${1}"+removed)
	s = reSecret.ReplaceAllString(s, removed)
	names := []*regexp.Regexp{m.names}
	if strings.Contains(strings.Trim(host, "."), ".") {
		names = append(names, anyOf([]string{host})) // the site that it asked for
	}
	for _, re := range names {
		if re != nil {
			s = re.ReplaceAllString(s, ownName)
		}
	}
	s = reAddress.ReplaceAllStringFunc(s, func(found string) string {
		addr, err := netip.ParseAddr(found)
		if err != nil || public(addr.Unmap()) && !slices.ContainsFunc(m.own, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) }) {
			return found
		}
		return ownName
	})
	s = strconv.QuoteToASCII(s)
	if s = s[1 : len(s)-1]; len(s) > limit {
		s = s[:limit] + "..."
	}
	return s
}

// line writes a line of a log for a letter: when, who and what. It leaves out what else a log has.
func (m mask) line(l anomaly.LogLine) string {
	at := l.At.UTC().Format(time.DateTime)
	if !l.SSH {
		if l.Method == "" {
			return fmt.Sprintf(`%s  %s  %s`, at, l.IP, m.text(l.Target, l.Host, maxTargetText))
		}
		if l.Status > 0 {
			return fmt.Sprintf(`%s  %s  "%s %s"  %d  "%s"`, at, l.IP, m.text(l.Method, "", 16), m.text(l.Target, l.Host, maxTargetText), l.Status, m.text(l.UserAgent, l.Host, maxAgentText))
		}
		return fmt.Sprintf(`%s  %s  "%s %s"  "%s"`, at, l.IP, m.text(l.Method, "", 16), m.text(l.Target, l.Host, maxTargetText), m.text(l.UserAgent, l.Host, maxAgentText))
	}
	// Nothing says which of the accounts exist: a line about one that does not looks the same.
	what := "closed the connection before it logged in"
	if l.Login != "" {
		what = "failed login with " + l.Login
	}
	if l.Account != "" {
		what += ` as "` + m.text(l.Account, "", 64) + `"`
	}
	if l.Times > 1 {
		what += fmt.Sprintf(" (%d times)", l.Times)
	}
	from := l.IP
	if l.Port > 0 {
		from += " port " + strconv.Itoa(l.Port)
	}
	return fmt.Sprintf("%s  %s  SSH: %s", at, from, what)
}
