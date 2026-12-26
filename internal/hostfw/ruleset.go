// Package hostfw decides whether the packet filter of a Linux host lets a new connection from an
// arbitrary internet address reach a port. It evaluates the rules the kernel applies (nft list
// ruleset, iptables -S), so the answer does not depend on the front end that wrote them, and it
// follows destination NAT to the forward chains, where container runtimes publish ports past the
// input rules of ufw and firewalld.
package hostfw

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Families of a packet and of a table.
type family uint8

const (
	famIPv4 family = 1 << iota
	famIPv6
	famInet = famIPv4 | famIPv6
)

type verdict uint8

const (
	verdictNone verdict = iota
	verdictAccept
	verdictDrop
	verdictJump
	verdictGoto
	verdictReturn
	verdictDNAT
	verdictRedirect
)

// rule is one parsed rule: a conjunction of matches followed by a verdict.
type rule struct {
	matches []match
	verdict verdict
	target  string // chain of jump and goto, destination of DNAT and redirect
	vmap    *verdictMap
	// partial marks a rule whose verdict may not apply although every match does, because it holds an
	// expression the evaluator does not model.
	partial bool
	// setsMark marks a rule that assigns the packet mark, which later rules may test.
	setsMark bool
	text     string
}

type chain struct {
	name     string
	hook     string // input, forward, prerouting, or "" for a regular chain
	kind     string // filter or nat
	priority int
	drop     bool // policy drop
	rules    []rule
}

type table struct {
	family family
	legacy bool // listed by iptables-legacy, which nft does not show
	name   string
	chains map[string]*chain
	order  []string
	sets   map[string]*set
}

func newTable(fam family, name string) *table {
	return &table{family: fam, name: name, chains: map[string]*chain{}, sets: map[string]*set{}}
}

func (t *table) chain(name string) *chain {
	c, ok := t.chains[name]
	if !ok {
		c = &chain{name: name}
		t.chains[name] = c
		t.order = append(t.order, name)
	}
	return c
}

// Interface is one network interface of the host with its addresses.
type Interface struct {
	Name     string
	Prefixes []netip.Prefix
}

// Ruleset is the packet filter of one host.
type Ruleset struct {
	// UFW and Firewalld hold the front end that manages the rules, when its status was read.
	UFW       *UFW
	Firewalld *Firewalld
	// Unread lists the commands whose output could not be read, with the reason.
	Unread []string

	tables     []*table
	kernelRead bool
	interfaces []Interface
	uplinks    []string // interfaces of the default routes
}

// Known reports whether the state of the packet filter was read.
func (r *Ruleset) Known() bool {
	return r != nil && (r.kernelRead || r.UFW != nil || (r.Firewalld != nil && len(r.Firewalld.Zones) > 0))
}

// KernelRead reports whether the rules the kernel applies were read, not only a front end's status.
func (r *Ruleset) KernelRead() bool { return r != nil && r.kernelRead }

// Manager names the front end that owns the inbound rules: ufw, firewalld, nftables, iptables, or
// "" when nothing filters inbound connections.
func (r *Ruleset) Manager() string {
	if r == nil {
		return ""
	}
	if r.UFW != nil && r.UFW.Active {
		return "ufw"
	}
	if r.hasTable("firewalld") || (r.Firewalld != nil && r.Firewalld.Running) {
		return "firewalld"
	}
	for _, t := range r.tables {
		if !t.filtersInput() {
			continue
		}
		if t.name == "filter" && t.family != famInet {
			return "iptables"
		}
		return "nftables"
	}
	return ""
}

func (r *Ruleset) hasTable(name string) bool {
	for _, t := range r.tables {
		if t.name == name {
			return true
		}
	}
	return false
}

// Tables returns the names of the tables that begin with prefix.
func (r *Ruleset) Tables(prefix string) []string {
	if r == nil {
		return nil
	}
	var names []string
	for _, t := range r.tables {
		if strings.HasPrefix(t.name, prefix) && !slices.Contains(names, t.name) {
			names = append(names, t.name)
		}
	}
	return names
}

// filtersInput reports whether the table holds an input chain that can refuse a connection.
func (t *table) filtersInput() bool {
	for _, c := range t.chains {
		if c.hook == "input" && (c.drop || len(c.rules) > 0) {
			return true
		}
	}
	return false
}

// SetInterfaces records the interfaces of the host and the ones its default routes use. Rules that
// name an interface or an address of the host are decided with them.
func (r *Ruleset) SetInterfaces(ifaces []Interface, uplinks []string) {
	r.interfaces = ifaces
	r.uplinks = uplinks
}

// Verdict is the answer for one port.
type Verdict struct {
	// Open is true when a new connection from an arbitrary internet address may be accepted.
	Open bool
	// Certain is false when the rules were not read or an expression that is not modeled decides.
	Certain bool
	// Rule is the rule that accepts or refuses the connection, or the chain policy.
	Rule string
	// DNAT is the address the connection is forwarded to, as with a published container port.
	DNAT string
	// LimitedTo lists the sources and interfaces other rules accept the port from.
	LimitedTo []string
}

// Port asks for the verdict on a port of the given protocol. addr is the address the socket is
// bound to; the zero value or an unspecified address stands for every address of the host.
func (r *Ruleset) Port(proto string, port int, addr netip.Addr) Verdict {
	if r == nil || !r.Known() {
		return Verdict{Open: true}
	}
	proto = strings.ToLower(strings.TrimSpace(proto))
	proto = strings.TrimSuffix(proto, "6")
	if proto == "" {
		proto = "tcp"
	}
	if !r.kernelRead || r.frontEndRulesMissing() {
		return r.frontEndVerdict(proto, port)
	}

	fams := []family{famIPv4}
	switch {
	case addr.IsValid() && addr.Is4():
	case addr.IsValid() && !addr.IsUnspecified():
		fams = []family{famIPv6}
	case r.hasGlobalIPv6():
		// A socket on :: or * also answers on the public IPv6 address.
		fams = append(fams, famIPv6)
	}

	var closed *Verdict
	for _, fam := range fams {
		for _, iif := range r.externalInterfaces() {
			v := r.evaluate(&packet{fam: fam, proto: proto, dport: port, origPort: port, iif: iif, bound: addr})
			if v.Open {
				return v
			}
			if closed == nil {
				closed = &v
			}
		}
	}
	return *closed
}

// PublishedPort is Port for a port that a container engine publishes. The engine forwards its connections before ufw or
// firewalld see them, so without the rules of the kernel their status says nothing about it.
func (r *Ruleset) PublishedPort(proto string, port int, addr netip.Addr) Verdict {
	if r.Known() && (!r.kernelRead || r.frontEndRulesMissing()) {
		return Verdict{Open: true, Rule: "published by a container"}
	}
	return r.Port(proto, port, addr)
}

// PortFromNetwork asks whether the machines in a private network of the host can open a connection to a port. addr is
// the address of the host in that network, to which the socket is bound.
func (r *Ruleset) PortFromNetwork(proto string, port int, addr netip.Addr) Verdict {
	if !r.KernelRead() || r.frontEndRulesMissing() {
		return Verdict{Open: true}
	}
	for _, i := range r.interfaces {
		for _, p := range i.Prefixes {
			if p.Addr() != addr {
				continue
			}
			fam := famIPv4
			if addr.Is6() {
				fam = famIPv6
			}
			return r.evaluate(&packet{fam: fam, proto: proto, dport: port, origPort: port, iif: i.Name, bound: addr, from: p.Masked()})
		}
	}
	return Verdict{Open: true}
}

// frontEndRulesMissing reports whether ufw is active but the rules it loads are not among the rules
// read, as when nft lists the tables of a host that uses iptables-legacy.
func (r *Ruleset) frontEndRulesMissing() bool {
	if r.UFW == nil || !r.UFW.Active {
		return false
	}
	for _, t := range r.tables {
		if _, ok := t.chains["ufw-user-input"]; ok {
			return false
		}
	}
	return true
}

// externalInterfaces lists the interfaces that face the internet, or "" when they are not known.
func (r *Ruleset) externalInterfaces() []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, u := range r.uplinks {
		add(u)
	}
	for _, i := range r.interfaces {
		if internalInterface(i.Name) {
			continue
		}
		for _, p := range i.Prefixes {
			if publicAddress(p.Addr()) {
				add(i.Name)
			}
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

func (r *Ruleset) hasGlobalIPv6() bool {
	for _, i := range r.interfaces {
		if internalInterface(i.Name) {
			continue
		}
		for _, p := range i.Prefixes {
			if p.Addr().Is6() && !p.Addr().Is4In6() && publicAddress(p.Addr()) {
				return true
			}
		}
	}
	return false
}

// interfaceTo returns the interface whose network holds addr.
func (r *Ruleset) interfaceTo(addr netip.Addr) string {
	for _, i := range r.interfaces {
		for _, p := range i.Prefixes {
			if p.Masked().Contains(addr) {
				return i.Name
			}
		}
	}
	return ""
}

type baseChain struct {
	t *table
	c *chain
}

func (r *Ruleset) baseChains(hook string, fam family) []baseChain {
	var out []baseChain
	for _, t := range r.tables {
		if t.family&fam == 0 {
			continue
		}
		for _, name := range t.order {
			if c := t.chains[name]; c.hook == hook {
				out = append(out, baseChain{t, c})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].c.priority < out[j].c.priority })
	return out
}

func (r *Ruleset) evaluate(p *packet) Verdict {
	e := &evaluator{rs: r, p: p}

	possible := outAccept
	run := func(hook string) bool {
		for _, b := range r.baseChains(hook, p.fam) {
			if b.c.kind == "nat" && p.dnat {
				continue
			}
			o := e.base(b)
			if o&outDrop != 0 {
				possible |= outDrop
			}
			if o&outAccept == 0 {
				possible = outDrop
				return false
			}
		}
		return true
	}

	if run("prerouting") {
		if p.forwarded {
			run("forward")
		} else {
			run("input")
		}
	}

	v := Verdict{
		Open:      possible&outAccept != 0,
		Certain:   possible == outAccept || possible == outDrop,
		DNAT:      e.dnatTo,
		LimitedTo: e.limited,
	}
	if v.Open {
		v.Rule = e.acceptedBy
	} else {
		v.Rule = e.droppedBy
	}
	return v
}

// outcome is the set of ways a chain or rule can end.
type outcome uint8

const (
	outAccept outcome = 1 << iota
	outDrop
	outNext   // evaluation continues with the next rule
	outReturn // evaluation leaves the chain
)

const maxChainDepth = 32

type evaluator struct {
	rs         *Ruleset
	p          *packet
	acceptedBy string
	droppedBy  string
	dnatTo     string
	limited    []string
	depth      int
	steps      int
}

// maxSteps bounds the work on a hostile or cyclic ruleset.
const maxSteps = 200000

func (e *evaluator) base(b baseChain) outcome {
	o := e.chain(b.t, b.c)
	if o&(outNext|outReturn) != 0 {
		if b.c.drop {
			o |= outDrop
			e.note(&e.droppedBy, "policy drop ("+b.c.name+")")
		} else {
			o |= outAccept
		}
	}
	return o & (outAccept | outDrop)
}

func (e *evaluator) chain(t *table, c *chain) outcome {
	if e.depth >= maxChainDepth {
		return outNext
	}
	e.depth++
	defer func() { e.depth-- }()

	var out outcome
	for i := range c.rules {
		if e.steps++; e.steps > maxSteps {
			return out | outNext
		}
		r := &c.rules[i]
		hit, limited := e.matches(t, r)
		if hit == no {
			if limited != "" && r.verdict == verdictAccept && len(e.limited) < 32 {
				e.addLimited(limited)
			}
			continue
		}
		if r.setsMark {
			e.p.markSet = true
		}
		o := e.apply(t, r)
		out |= o &^ outNext
		if hit == yes && !r.partial && o&outNext == 0 {
			return out
		}
	}
	return out | outNext
}

func (e *evaluator) addLimited(s string) {
	for _, have := range e.limited {
		if have == s {
			return
		}
	}
	e.limited = append(e.limited, s)
}

func (e *evaluator) note(dst *string, text string) {
	if *dst == "" {
		*dst = text
	}
}

func (e *evaluator) apply(t *table, r *rule) outcome {
	if r.vmap != nil {
		return e.applyMap(t, r)
	}
	return e.verdict(t, r.verdict, r.target, r.text)
}

func (e *evaluator) verdict(t *table, v verdict, target, text string) outcome {
	switch v {
	case verdictAccept:
		e.note(&e.acceptedBy, text)
		return outAccept
	case verdictDrop:
		e.note(&e.droppedBy, text)
		return outDrop
	case verdictReturn:
		return outReturn
	case verdictJump, verdictGoto:
		c, ok := t.chains[target]
		if !ok {
			return outNext
		}
		o := e.chain(t, c)
		if o&(outNext|outReturn) != 0 {
			o &^= outNext | outReturn
			if v == verdictJump {
				o |= outNext
			} else {
				o |= outReturn
			}
		}
		return o
	case verdictDNAT:
		e.rewrite(target)
		return outAccept
	case verdictRedirect:
		e.p.dnat = true
		if port, ok := parsePort(strings.TrimPrefix(target, ":")); ok {
			e.p.dport = port
		}
		return outAccept
	default:
		return outNext
	}
}

// rewrite applies destination NAT to target, an address with an optional port.
func (e *evaluator) rewrite(target string) {
	e.p.dnat = true
	addrText, portText := splitAddrPort(target)
	if port, ok := parsePort(portText); ok {
		e.p.dport = port
	}
	addr, err := netip.ParseAddr(addrText)
	if err != nil {
		return
	}
	e.p.daddr = addr
	if addr.IsLoopback() || e.rs.ownsAddress(addr) {
		return
	}
	e.p.forwarded = true
	e.p.oif = e.rs.interfaceTo(addr)
	e.dnatTo = target
}

func (r *Ruleset) ownsAddress(addr netip.Addr) bool {
	for _, i := range r.interfaces {
		for _, p := range i.Prefixes {
			if p.Addr() == addr {
				return true
			}
		}
	}
	return false
}

func splitAddrPort(s string) (addr, port string) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String(), strings.TrimPrefix(s[strings.LastIndex(s, ":"):], ":")
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 0 {
			return s[1:end], strings.TrimPrefix(s[end+1:], ":")
		}
	}
	// An IPv4 address with a port range, such as 172.17.0.2:8000-8010.
	if strings.Count(s, ":") == 1 {
		a, p, _ := strings.Cut(s, ":")
		return a, p
	}
	return s, ""
}
