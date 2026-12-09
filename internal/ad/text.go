package ad

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Length limits (in runes) for directory-supplied text kept in facts and findings.
const (
	maxNameLen   = 64
	maxUPNLen    = 256
	maxHostLen   = 128
	maxOSLen     = 64
	maxTitleName = 40
)

// cleanText makes directory-supplied text safe to store and display. Invalid UTF-8 bytes become
// '?', control characters and backticks become \xNN, invisible format and bidi characters become
// \uNNNN, and the result is cut to max runes with "..." appended when it was longer.
func cleanText(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || s == "" {
		return ""
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		var piece string
		switch {
		case r == utf8.RuneError && size <= 1:
			piece = "?"
		case r < 0x20 || r == 0x7f || r == '`' || (r >= 0x80 && r < 0xa0):
			piece = fmt.Sprintf(`\x%02x`, r)
		case r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r):
			piece = fmt.Sprintf(`\u%04x`, r)
		default:
			piece = string(r)
		}
		w := utf8.RuneCountInString(piece)
		if n+w > max {
			b.WriteString("...")
			return b.String()
		}
		b.WriteString(piece)
		n += w
	}
	return b.String()
}

// splitDN splits a distinguished name into RDNs, honoring backslash escapes.
func splitDN(dn string) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for _, r := range dn {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			cur.WriteRune(r)
			escaped = true
		case r == ',':
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		parts = append(parts, s)
	}
	return parts
}

// rdnValue returns the attribute type (lower case) and value of one RDN.
func rdnValue(rdn string) (string, string) {
	i := strings.IndexByte(rdn, '=')
	if i <= 0 {
		return "", ""
	}
	return strings.ToLower(strings.TrimSpace(rdn[:i])), strings.TrimSpace(rdn[i+1:])
}

var (
	dnsLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	dnsNamePattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// domainDN keeps only the DC= components of dn ("OU=x,DC=example,DC=com" -> "DC=example,DC=com").
func domainDN(dn string) string {
	var keep []string
	for _, rdn := range splitDN(dn) {
		if t, v := rdnValue(rdn); t == "dc" && v != "" {
			keep = append(keep, "DC="+v)
		}
	}
	return strings.Join(keep, ",")
}

// domainDNSName converts the DC= components of dn into a DNS name ("example.com").
// It returns "" when a component is not a plain DNS label.
func domainDNSName(dn string) string {
	var labels []string
	for _, rdn := range splitDN(dn) {
		t, v := rdnValue(rdn)
		if t != "dc" {
			continue
		}
		v = strings.ToLower(v)
		if !dnsLabelPattern.MatchString(v) {
			return ""
		}
		labels = append(labels, v)
	}
	return strings.Join(labels, ".")
}

// foreignSID returns the SID named by a ForeignSecurityPrincipals entry DN.
func foreignSID(dn string) (string, bool) {
	parts := splitDN(dn)
	if len(parts) < 2 {
		return "", false
	}
	t, v := rdnValue(parts[0])
	if t != "cn" || !validSID(v) {
		return "", false
	}
	if pt, pv := rdnValue(parts[1]); pt != "cn" || !strings.EqualFold(pv, "ForeignSecurityPrincipals") {
		return "", false
	}
	return v, true
}

var safeNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$`)

// psQuote single-quotes s for PowerShell. Callers pass only values that already passed
// validSID or safeNamePattern; quoting is defense in depth.
func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// psIdentity returns a quoted -Identity argument for sid, or "" when sid is not a valid SID.
func psIdentity(sid string) string {
	if !validSID(sid) {
		return ""
	}
	return psQuote(sid)
}

// commentName returns name for use after "#" in a command, or "" when it is not a plain account name.
func commentName(name string) string {
	if safeNamePattern.MatchString(name) {
		return name
	}
	return ""
}

func titleName(name string) string { return cleanText(name, maxTitleName) }
