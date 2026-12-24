package hostfw

import (
	"net/netip"
	"strconv"
	"strings"
)

// tri is a match result. maybe covers expressions the evaluator does not model and rate limits,
// which hold for some connections only.
type tri uint8

const (
	no tri = iota
	maybe
	yes
)

func (t tri) not() tri {
	switch t {
	case yes:
		return no
	case no:
		return yes
	default:
		return maybe
	}
}

func boolTri(b bool) tri {
	if b {
		return yes
	}
	return no
}

// packet is the first packet of a new connection from an arbitrary internet address.
type packet struct {
	fam      family
	proto    string
	dport    int
	origPort int    // destination port before NAT
	iif      string // interface it arrives on, "" when not known
	bound    netip.Addr
	from     netip.Prefix // network of the client, or the zero value for the internet

	daddr     netip.Addr // destination after NAT; the zero value is an address of the host
	oif       string     // interface it leaves on when forwarded, "" when not known
	dnat      bool
	forwarded bool
	markSet   bool
}

// selector names the packet property a match compares.
type selector uint8

const (
	selUnknown selector = iota
	selNever            // properties a new TCP or UDP connection does not have, such as an ICMP type
	selIif
	selOif
	selSaddr
	selDaddr
	selSaddr6
	selDaddr6
	selDport
	selSport
	selAnyPort // transport header port without a named protocol
	selProto
	selFamily
	selCTState
	selCTStatus
	selCTDirection
	selCTOrigDport
	selCTOrigDaddr
	selMark
	selDaddrType
	selSaddrType
	selTCPFlags
	selReversePath
)

// match compares one selector, or a concatenation of selectors, with a set of values.
type match struct {
	sels  []selector
	proto string // protocol implied by the selector, as in "tcp dport"
	neg   bool
	elems []element
	set   string // named set
}

type element struct {
	parts   []string
	verdict verdict
	target  string
}

type verdictMap struct {
	match
}

type set struct {
	elems   []element
	dynamic bool
}

// matches reports whether every match of r holds. When only the source or the inbound interface
// keeps the rule from matching, limited describes them.
func (e *evaluator) matches(t *table, r *rule) (result tri, limited string) {
	result = yes
	var restricted []string
	for i := range r.matches {
		m := &r.matches[i]
		got := e.match(t, m)
		if got == no {
			if desc := m.sourceRestriction(t); desc != "" {
				restricted = append(restricted, desc)
				continue
			}
			return no, ""
		}
		if got < result {
			result = got
		}
	}
	if len(restricted) > 0 {
		return no, strings.Join(restricted, " ")
	}
	return result, ""
}

// sourceRestriction describes a match on the source address or the inbound interface.
func (m *match) sourceRestriction(t *table) string {
	if len(m.sels) != 1 || m.neg {
		return ""
	}
	var prefix string
	switch m.sels[0] {
	case selSaddr, selSaddr6:
	case selIif:
		prefix = "on "
	default:
		return ""
	}
	elems := m.elems
	if m.set != "" {
		if s, ok := t.sets[m.set]; ok {
			elems = s.elems
		}
	}
	if len(elems) == 0 {
		return ""
	}
	if len(elems) > 4 {
		return prefix + "set of " + strconv.Itoa(len(elems))
	}
	vals := make([]string, 0, len(elems))
	for _, el := range elems {
		vals = append(vals, strings.Trim(strings.Join(el.parts, "."), `"`))
	}
	out := strings.Join(vals, ",")
	if m.sels[0] == selIif && out == "lo" {
		return ""
	}
	return prefix + out
}

func (e *evaluator) match(t *table, m *match) tri {
	if m.proto != "" && m.proto != e.p.proto {
		return no
	}
	if len(m.sels) == 1 && m.sels[0] == selUnknown {
		return maybe
	}
	elems := m.elems
	if m.set != "" {
		s, ok := t.sets[m.set]
		if !ok {
			// An ipset or a set that was not listed: a source set never holds every address.
			if m.sels[0] == selSaddr || m.sels[0] == selSaddr6 {
				return boolTri(m.neg)
			}
			return maybe
		}
		elems = s.elems
	}
	best := no
	for i := range elems {
		if got := e.element(m.sels, elems[i].parts); got > best {
			best = got
			if best == yes {
				break
			}
		}
	}
	if m.neg {
		return best.not()
	}
	return best
}

func (e *evaluator) element(sels []selector, parts []string) tri {
	if len(parts) != len(sels) {
		return maybe
	}
	result := yes
	for i, sel := range sels {
		got := e.value(sel, strings.Trim(parts[i], `"`))
		if got < result {
			result = got
		}
		if result == no {
			break
		}
	}
	return result
}

func (e *evaluator) applyMap(t *table, r *rule) outcome {
	elems := r.vmap.elems
	if r.vmap.set != "" {
		if s, ok := t.sets[r.vmap.set]; ok {
			elems = s.elems
		} else {
			return outAccept | outDrop | outNext
		}
	}
	if r.vmap.proto != "" && r.vmap.proto != e.p.proto {
		return outNext
	}
	var out outcome
	for _, el := range elems {
		got := e.element(r.vmap.sels, el.parts)
		if got == no {
			continue
		}
		o := e.verdict(t, el.verdict, el.target, r.text)
		out |= o
		if got == yes {
			return out
		}
	}
	return out | outNext
}

// value compares one packet property with one value.
func (e *evaluator) value(sel selector, v string) tri {
	p := e.p
	switch sel {
	case selNever:
		return no
	case selIif:
		return matchInterface(v, p.iif, false)
	case selOif:
		if !p.forwarded {
			return no
		}
		return matchInterface(v, p.oif, true)
	case selSaddr:
		return matchFamily(p, famIPv4, p.matchSource(v))
	case selSaddr6:
		return matchFamily(p, famIPv6, p.matchSource(v))
	case selDaddr:
		return matchFamily(p, famIPv4, e.matchDestination(v))
	case selDaddr6:
		return matchFamily(p, famIPv6, e.matchDestination(v))
	case selDport, selAnyPort:
		return matchPort(v, p.dport)
	case selSport:
		// The client picks an ephemeral source port.
		if lo, hi, ok := parsePortRange(v); ok {
			if lo <= 1024 && hi >= 65535 {
				return yes
			}
			if hi < 1024 {
				return no
			}
		}
		return maybe
	case selProto:
		return matchProto(v, p.proto)
	case selFamily:
		switch strings.ToLower(v) {
		case "ipv4", "ip", "2", "0x0800":
			return boolTri(p.fam == famIPv4)
		case "ipv6", "ip6", "10", "0x86dd":
			return boolTri(p.fam == famIPv6)
		}
		return no
	case selCTState:
		return boolTri(strings.EqualFold(v, "new"))
	case selCTStatus:
		switch strings.ToLower(v) {
		case "dnat":
			return boolTri(p.dnat)
		case "snat", "expected", "confirmed", "seen-reply", "assured", "none":
			return no
		}
		return maybe
	case selCTDirection:
		return boolTri(strings.EqualFold(v, "original") || v == "0")
	case selCTOrigDport:
		return matchPort(v, p.origPort)
	case selCTOrigDaddr:
		return e.matchHostAddress(v)
	case selMark:
		if p.markSet {
			return maybe
		}
		n, err := strconv.ParseUint(v, 0, 32)
		if err != nil {
			return maybe
		}
		return boolTri(n == 0)
	case selDaddrType:
		if strings.EqualFold(v, "local") {
			return boolTri(!p.forwarded)
		}
		if strings.EqualFold(v, "unicast") {
			return boolTri(p.forwarded)
		}
		return no
	case selSaddrType:
		return boolTri(strings.EqualFold(v, "unicast"))
	case selTCPFlags:
		return boolTri(strings.EqualFold(v, "syn"))
	case selReversePath:
		// A route back to the source exists.
		return no
	}
	return maybe
}

func matchFamily(p *packet, fam family, t tri) tri {
	if p.fam != fam {
		return no
	}
	return t
}

func matchProto(v, proto string) tri {
	switch strings.ToLower(v) {
	case "6":
		v = "tcp"
	case "17":
		v = "udp"
	case "all", "0":
		return yes
	}
	return boolTri(strings.EqualFold(v, proto))
}

// matchInterface compares an interface name or pattern with name. An unknown interface is matched by
// what the pattern looks like: container bridges and tunnels do not face the internet.
func matchInterface(pattern, name string, out bool) tri {
	pattern = strings.Trim(pattern, `"`)
	if name != "" {
		return boolTri(matchPattern(pattern, name))
	}
	if out {
		if containerInterface(pattern) {
			return maybe
		}
		return no
	}
	return boolTri(!internalInterface(pattern))
}

func matchPattern(pattern, name string) bool {
	if n := len(pattern); n > 0 && (pattern[n-1] == '*' || pattern[n-1] == '+') {
		return strings.HasPrefix(name, pattern[:n-1])
	}
	return pattern == name
}

var containerPrefixes = []string{"docker", "br-", "podman", "cni", "veth", "lxc", "lxdbr", "incusbr", "virbr", "vnet", "cali", "flannel", "kube"}

func containerInterface(name string) bool {
	for _, p := range containerPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// internalInterface reports whether name is a loopback, container or tunnel interface.
func internalInterface(name string) bool {
	if name == "lo" || containerInterface(name) {
		return true
	}
	for _, p := range []string{"tailscale", "wg", "tun", "tap", "zt", "nebula", "utun", "dummy", "ifb", "sit", "gre", "ip6tnl"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// matchSource compares a source address match with the client.
func (p *packet) matchSource(v string) tri {
	lo, hi, ok := parseAddrRange(v)
	if !p.from.IsValid() || !ok {
		return matchAnySource(v)
	}
	first, last := p.from.Masked().Addr(), lastAddr(p.from)
	switch {
	case within(first, lo, hi) && within(last, lo, hi):
		return yes
	case first.Is4() != lo.Is4() || last.Compare(lo) < 0 || hi.Compare(first) < 0:
		return no
	}
	return maybe
}

// matchAnySource compares a source address match with an arbitrary internet address. Only a prefix
// that holds the whole address space, or half of it, matches; a shorter list never does.
func matchAnySource(v string) tri {
	if strings.EqualFold(v, "any") {
		return yes
	}
	_, bits, ok := strings.Cut(v, "/")
	if !ok {
		return no
	}
	n, err := strconv.Atoi(bits)
	return boolTri(err == nil && n <= 1)
}

// matchDestination compares a destination address match with the packet.
func (e *evaluator) matchDestination(v string) tri {
	if e.p.daddr.IsValid() {
		return matchAddress(v, e.p.daddr)
	}
	return e.matchHostAddress(v)
}

// matchHostAddress compares v with the address of the host the client connects to.
func (e *evaluator) matchHostAddress(v string) tri {
	lo, hi, ok := parseAddrRange(v)
	if !ok {
		return maybe
	}
	if b := e.p.bound; b.IsValid() && !b.IsUnspecified() {
		return boolTri(within(b, lo, hi))
	}
	if lo.IsLoopback() || lo.IsMulticast() || (lo == hi && lo.IsLinkLocalUnicast()) || lo == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return no
	}
	if lo.IsUnspecified() && lo != hi {
		return yes
	}
	known := false
	for _, i := range e.rs.interfaces {
		if internalInterface(i.Name) || (e.p.iif != "" && i.Name != e.p.iif) {
			continue
		}
		for _, pfx := range i.Prefixes {
			if pfx.Addr().Is4() != lo.Is4() || pfx.Addr().IsLinkLocalUnicast() {
				continue
			}
			known = true
			if within(pfx.Addr(), lo, hi) {
				return yes
			}
		}
	}
	if known {
		return no
	}
	return maybe
}

func matchAddress(v string, addr netip.Addr) tri {
	lo, hi, ok := parseAddrRange(v)
	if !ok {
		return maybe
	}
	return boolTri(within(addr, lo, hi))
}

func within(addr, lo, hi netip.Addr) bool {
	return addr.Is4() == lo.Is4() && lo.Compare(addr) <= 0 && addr.Compare(hi) <= 0
}

// parseAddrRange parses an address, a prefix or a range into its bounds.
func parseAddrRange(v string) (lo, hi netip.Addr, ok bool) {
	if a, b, isRange := strings.Cut(v, "-"); isRange {
		la, errA := netip.ParseAddr(a)
		lb, errB := netip.ParseAddr(b)
		return la, lb, errA == nil && errB == nil && la.Is4() == lb.Is4()
	}
	if pfx, err := netip.ParsePrefix(v); err == nil {
		return pfx.Masked().Addr(), lastAddr(pfx), true
	}
	a, err := netip.ParseAddr(v)
	return a, a, err == nil
}

func lastAddr(pfx netip.Prefix) netip.Addr {
	b := pfx.Masked().Addr().AsSlice()
	for bit := pfx.Bits(); bit < len(b)*8; bit++ {
		b[bit/8] |= 1 << (7 - bit%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func publicAddress(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLinkLocalUnicast() {
		return false
	}
	return !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func matchPort(v string, port int) tri {
	lo, hi, ok := parsePortRange(v)
	if !ok {
		return maybe
	}
	return boolTri(lo <= port && port <= hi)
}

// parsePortRange parses 22, 6000-6007, 6000:6007 and the service names older nft versions print.
func parsePortRange(v string) (lo, hi int, ok bool) {
	for _, sep := range []string{"-", ":"} {
		if a, b, isRange := strings.Cut(v, sep); isRange {
			pa, okA := parsePort(a)
			pb, okB := parsePort(b)
			if a == "" {
				pa, okA = 0, true
			}
			if b == "" {
				pb, okB = 65535, true
			}
			if okA && okB {
				return pa, pb, true
			}
		}
	}
	p, ok := parsePort(v)
	return p, p, ok
}

var servicePorts = map[string]int{
	"ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "http": 80, "pop3": 110, "ntp": 123, "imap": 143, "imap2": 143,
	"snmp": 161, "ldap": 389, "https": 443, "submission": 587, "ldaps": 636, "imaps": 993, "pop3s": 995,
	"mysql": 3306, "ms-wbt-server": 3389, "postgresql": 5432, "http-alt": 8080, "ipsec-nat-t": 4500, "isakmp": 500,
	"bootps": 67, "bootpc": 68, "tftp": 69, "rsync": 873, "openvpn": 1194, "mdns": 5353, "amqp": 5672, "x11": 6000,
}

func parsePort(v string) (int, bool) {
	if p, ok := servicePorts[v]; ok {
		return p, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		return 0, false
	}
	return n, true
}
