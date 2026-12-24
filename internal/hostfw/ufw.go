package hostfw

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// UFW is the state "ufw status" reports.
type UFW struct {
	Active         bool
	DefaultAllowIn bool
	Rules          []UFWRule
}

// UFWRule is one line of "ufw status".
type UFWRule struct {
	App       string // application profile, such as OpenSSH or Nginx Full
	Ports     string // "22", "80,443", "6000:6007", or "" for every port
	Proto     string // tcp, udp, or "" for both
	ToAddr    string // destination address, "" for any
	Interface string
	Action    string // allow, deny, reject, limit
	Direction string // in, out, fwd
	From      string // source address, "" for anywhere
	FromPorts string
	V6        bool
	Comment   string
}

var reUFWAction = regexp.MustCompile(`(?:^|\s)(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?(?:\s|$)`)

// parseUFW parses the output of ufw status, ufw status verbose or ufw status numbered. It returns nil
// when the text holds no ufw status.
func parseUFW(lines []string) *UFW {
	var out *UFW
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		switch {
		case line == "":
		case strings.HasPrefix(lower, "status:"):
			out = &UFW{Active: strings.TrimSpace(strings.TrimPrefix(lower, "status:")) == "active"}
		case strings.HasPrefix(lower, "backend="):
			// The header of recorded hosts: backend=ufw status=active default_incoming=deny.
			out = &UFW{Active: strings.Contains(lower, "status=active"), DefaultAllowIn: strings.Contains(lower, "default_incoming=allow")}
		case out == nil:
		case strings.HasPrefix(lower, "default:"):
			out.DefaultAllowIn = strings.Contains(lower, "allow (incoming)")
		case strings.HasPrefix(lower, "logging:"), strings.HasPrefix(lower, "new profiles:"),
			strings.HasPrefix(line, "To "), strings.HasPrefix(line, "--"):
		default:
			if r, ok := parseUFWRule(line); ok {
				out.Rules = append(out.Rules, r)
			}
		}
	}
	return out
}

func parseUFWRule(line string) (UFWRule, bool) {
	if strings.HasPrefix(line, "[") {
		if end := strings.Index(line, "]"); end > 0 {
			line = strings.TrimSpace(line[end+1:])
		}
	}
	loc := reUFWAction.FindStringSubmatchIndex(line)
	if loc == nil || loc[0] <= 0 {
		return UFWRule{}, false
	}
	r := UFWRule{Action: strings.ToLower(line[loc[2]:loc[3]]), Direction: "in"}
	if loc[4] >= 0 {
		r.Direction = strings.ToLower(line[loc[4]:loc[5]])
	}
	to, from := strings.TrimSpace(line[:loc[0]]), strings.TrimSpace(line[loc[1]:])
	if head, comment, ok := strings.Cut(from, "#"); ok {
		from, r.Comment = strings.TrimSpace(head), strings.TrimSpace(comment)
	}
	from = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(from, "(log)"), "(log-all)"))

	if head, iface, ok := strings.Cut(to, " on "); ok {
		to, r.Interface = strings.TrimSpace(head), strings.TrimSpace(iface)
	}
	if strings.Contains(to, "(v6)") || strings.Contains(from, "(v6)") {
		r.V6 = true
		to = strings.TrimSpace(strings.ReplaceAll(to, "(v6)", ""))
		from = strings.TrimSpace(strings.ReplaceAll(from, "(v6)", ""))
	}
	if open := strings.Index(to, "("); open >= 0 {
		r.App = strings.Trim(strings.TrimSpace(to[open:]), "() ")
		to = strings.TrimSpace(to[:open])
	}
	r.ToAddr, r.Ports, r.Proto, r.App = splitUFWEndpoint(to, r.App)
	fromProto := ""
	r.From, r.FromPorts, fromProto, _ = splitUFWEndpoint(from, "")
	if r.Proto == "" {
		r.Proto = fromProto
	}
	return r, true
}

// splitUFWEndpoint splits one column of ufw status, such as "192.0.2.4 22/tcp", "80,443/tcp",
// "Anywhere" or an application profile printed without its ports.
func splitUFWEndpoint(s, app string) (addr, ports, proto, profile string) {
	profile = app
	for _, f := range strings.Fields(s) {
		if strings.EqualFold(f, "Anywhere") {
			continue
		}
		body, p, hasProto := strings.Cut(f, "/")
		if ufwPorts(body) {
			ports = body
			if hasProto {
				proto = strings.ToLower(p)
			}
			continue
		}
		if _, err := netip.ParsePrefix(f); err == nil {
			addr = f
			continue
		}
		if _, err := netip.ParseAddr(f); err == nil {
			addr = f
			continue
		}
		if strings.EqualFold(body, "Anywhere") && hasProto {
			proto = strings.ToLower(p)
			continue
		}
		// An application profile, as plain "ufw status" prints it.
		if profile == "" {
			profile = strings.TrimSpace(s)
		}
		if known, ok := ufwProfiles[strings.ToLower(profile)]; ok {
			body, p, _ := strings.Cut(known, "/")
			return addr, body, p, profile
		}
		return addr, "?", "", profile
	}
	return addr, ports, proto, profile
}

func ufwPorts(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != ',' && r != ':' {
			return false
		}
	}
	_, err := netip.ParseAddr(s)
	return err != nil
}

// Ports of the application profiles that ufw and common packages install.
var ufwProfiles = map[string]string{
	"openssh": "22/tcp", "ssh": "22/tcp",
	"www": "80/tcp", "www full": "80,443/tcp", "www secure": "443/tcp", "www cache": "8080/tcp",
	"nginx http": "80/tcp", "nginx https": "443/tcp", "nginx full": "80,443/tcp", "nginx quic": "443/udp",
	"apache": "80/tcp", "apache full": "80,443/tcp", "apache secure": "443/tcp",
	"smtp": "25/tcp", "mail submission": "587/tcp", "postfix": "25/tcp", "postfix smtps": "465/tcp", "postfix submission": "587/tcp",
	"imap": "143/tcp", "imaps": "993/tcp", "pop3": "110/tcp", "pop3s": "995/tcp",
	"dovecot imap": "143/tcp", "dovecot secure imap": "993/tcp", "dovecot pop3": "110/tcp", "dovecot secure pop3": "995/tcp",
	"dns": "53", "bind9": "53", "telnet": "23/tcp", "vnc": "5900/tcp", "cups": "631", "ldap": "389/tcp", "ldaps": "636/tcp",
	"cifs": "137,138,139,445", "samba": "137,138,139,445", "nfs": "2049", "socks": "1080", "transparent proxy": "3128/tcp",
	"plexmediaserver-all": "32400/tcp", "syncthing": "22000",
}

// covers reports whether the rule applies to an inbound connection to port.
func (r UFWRule) covers(proto string, port int) bool {
	if r.Direction != "in" || (r.Proto != "" && !strings.EqualFold(r.Proto, proto)) {
		return false
	}
	if r.Ports == "" {
		return true
	}
	for _, p := range strings.Split(r.Ports, ",") {
		if lo, hi, ok := parsePortRange(p); ok && lo <= port && port <= hi {
			return true
		}
	}
	return false
}

// verdict applies ufw's own semantics: the first rule that matches wins, then the default policy.
func (u *UFW) verdict(proto string, port int) Verdict {
	if !u.Active {
		return Verdict{Open: true, Certain: true, Rule: "ufw inactive"}
	}
	v := Verdict{Certain: true}
	for _, r := range u.Rules {
		if r.Ports == "?" {
			v.Certain = false
			continue
		}
		if !r.covers(proto, port) {
			continue
		}
		accepts := r.Action == "allow" || r.Action == "limit"
		if r.From != "" && matchAnySource(r.From) == no {
			if accepts {
				v.LimitedTo = append(v.LimitedTo, r.From)
			}
			continue
		}
		if r.Interface != "" && internalInterface(r.Interface) {
			if accepts && r.Interface != "lo" {
				v.LimitedTo = append(v.LimitedTo, "on "+r.Interface)
			}
			continue
		}
		v.Open, v.Rule = accepts, "ufw "+r.Spec()
		return v
	}
	v.Open = u.DefaultAllowIn
	v.Rule = "ufw default deny (incoming)"
	if v.Open {
		v.Rule = "ufw default allow (incoming)"
	}
	return v
}

// RulesFor returns the inbound rules that apply to port, IPv4 entries only: ufw keeps the IPv6 twin
// of a rule in step with it.
func (u *UFW) RulesFor(proto string, port int) []UFWRule {
	var out []UFWRule
	if u == nil {
		return nil
	}
	for _, r := range u.Rules {
		if !r.V6 && r.covers(proto, port) {
			out = append(out, r)
		}
	}
	return out
}

// Spec renders the rule as arguments of the ufw command, so that "ufw <spec>" adds it and
// "ufw delete <spec>" removes it.
func (r UFWRule) Spec() string {
	var b strings.Builder
	b.WriteString(r.Action)
	simple := r.From == "" && r.ToAddr == "" && r.Interface == "" && r.FromPorts == ""
	if simple {
		switch {
		case r.App != "":
			b.WriteString(" " + quoteProfile(r.App))
		case r.Ports != "":
			b.WriteString(" " + r.Ports)
			if r.Proto != "" {
				b.WriteString("/" + r.Proto)
			}
		default:
			b.WriteString(" from any")
		}
		return b.String()
	}
	if r.Interface != "" {
		b.WriteString(" in on " + r.Interface)
	}
	from, to := r.From, r.ToAddr
	if from == "" {
		from = "any"
	}
	if to == "" {
		to = "any"
	}
	if r.From != "" || r.FromPorts != "" || r.Interface == "" {
		b.WriteString(" from " + from)
		if r.FromPorts != "" {
			b.WriteString(" port " + r.FromPorts)
		}
	}
	b.WriteString(" to " + to)
	switch {
	case r.App != "":
		b.WriteString(" app " + quoteProfile(r.App))
	case r.Ports != "":
		b.WriteString(" port " + r.Ports)
		if r.Proto != "" {
			b.WriteString(" proto " + r.Proto)
		}
	case r.Proto != "":
		b.WriteString(" proto " + r.Proto)
	}
	return b.String()
}

func quoteProfile(name string) string {
	if strings.ContainsAny(name, " ") {
		return "'" + strings.ReplaceAll(name, "'", "") + "'"
	}
	return name
}

// SinglePort reports whether the rule covers port and nothing else.
func (r UFWRule) SinglePort(port int) bool {
	return r.Ports == strconv.Itoa(port)
}
