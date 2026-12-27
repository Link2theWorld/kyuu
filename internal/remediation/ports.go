package remediation

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// hostPort is a port of a host.
type hostPort struct {
	proto string
	port  int
}

func (p hostPort) String() string { return fmt.Sprintf("%d/%s", p.port, p.proto) }

// closing makes the packet filter of a host refuse ports to the internet.
type closing struct {
	variant string // ufw, firewalld, nft
	change  []step
	undo    []step
}

// keepOpen names who goes on using the ports that are closed.
type keepOpen struct {
	interfaces []string
	sources    []HostNetwork
	// sessions keeps the connections that are open now.
	sessions bool
	// hostOnly leaves the ports to the host and its containers.
	hostOnly bool
}

// renderClosePort closes the ports of a service to everybody the finding says can reach them: to the internet, or to the
// private networks as well. The host and its containers go on using them.
func renderClosePort(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	ports := portsOfFinding(f, params)
	if len(ports) == 0 {
		return core.RemediationPlan{}
	}
	if h.Windows {
		return h.closeOnWindows(f, ports)
	}
	var numbers []string
	var tcp []int
	for _, p := range ports {
		at := strconv.Itoa(p.port)
		if p.proto == "tcp" && slices.Contains(h.sshPorts(), p.port) {
			return core.RemediationPlan{Before: []core.PlanNote{note("ssh_port", "port", at)}}
		}
		if !slices.Contains(numbers, at) {
			numbers = append(numbers, at)
		}
		if p.proto == "tcp" {
			tcp = append(tcp, p.port)
		}
	}
	at := strings.Join(numbers, ", ")
	plan := core.RemediationPlan{Params: map[string]string{"port": numbers[0], "proto": ports[0].proto}}
	keep := h.insiders(ports...)
	switch {
	case f.Reachability.Level == core.ReachInternalOnly:
		keep = keepOpen{hostOnly: true}
	case f.RuleID == "network.nonstandard_origin_api_exposed":
		for _, p := range core.CloudflareNetworks {
			keep.sources = append(keep.sources, HostNetwork{Prefix: p})
		}
		plan.After = append(plan.After, note("cloudflare_only", "port", at))
	}
	// The page of a panel, a notebook or a desktop can be the only way its owner gets into the server.
	svc, _ := core.ServiceNamed(stringFromEvidence(f.Evidence, "service"))
	if svc.Shell && !h.answersSSH() {
		plan.Before, plan.After = []core.PlanNote{note("need_ssh", "port", at)}, nil
		return plan
	}
	c := h.closePorts(ports, keep)
	if (c.variant == "nft" || svc.Shell) && h.Init != "systemd" {
		plan.Before, plan.After = []core.PlanNote{note("need_systemd")}, nil
		return plan
	}
	plan.Variant = c.variant
	if cut := h.cutOff(ports, keep); len(cut) > 0 {
		plan.Before = append(plan.Before, note("clients_cut_off", "clients", strings.Join(cut, ", "), "port", at))
	}
	switch unseen := h.withoutClients(ports); {
	case slices.ContainsFunc(ports, func(p hostPort) bool { return p.port == 53 || p.port == 853 }):
		plan.Before = append(plan.Before, note("dns_cut_off"))
	case len(unseen) == 0:
	case keep.hostOnly:
		plan.Before = append(plan.Before, note("host_only", "name", sanitizeParam(f.Asset.Name)))
	default:
		plan.Before = append(plan.Before, note("users_cut_off", "port", strings.Join(unseen, ", ")))
	}
	options, here := forward(tcp, h.answersAt)
	if svc.Shell {
		plan.Before = append(plan.Before, note("only_over_ssh", "command", h.sshCommand(options...)), note("local_address", "address", here))
		h.applyGuarded(&plan, "close-"+numbers[0], c.change, c.undo)
		return plan
	}
	if len(tcp) > 0 {
		plan.After = append(plan.After, note("over_ssh", "port", at, "address", here, "command", h.sshCommand(options...)))
	}
	h.apply(&plan, c.change, c.undo)
	return plan
}

// portsOfFinding returns the ports a finding is about, the one that names it first.
func portsOfFinding(f core.Finding, params map[string]string) []hostPort {
	var ports []hostPort
	for _, p := range sliceFromEvidence(f.Evidence, "ports") {
		number, proto, _ := strings.Cut(p, "/")
		if n := parseSafePort(number, 0); n != 0 && (proto == "tcp" || proto == "udp") {
			ports = append(ports, hostPort{proto, n})
		}
	}
	if n := parseSafePort(params["port"], 0); n != 0 && len(ports) == 0 {
		proto := "tcp"
		if stringFromEvidence(f.Evidence, "proto") == "udp" {
			proto = "udp"
		}
		ports = []hostPort{{proto, n}}
	}
	return ports
}

// answersSSH reports whether other machines can start a login over SSH.
func (h *Host) answersSSH() bool {
	return slices.ContainsFunc(h.sshPorts(), func(port int) bool {
		return slices.ContainsFunc(h.Listening("tcp", port), func(s HostSocket) bool {
			bind, err := netip.ParseAddr(strings.Trim(s.Bind, "[]"))
			return err != nil || !bind.IsLoopback()
		})
	})
}

// insiders are the tunnels and private networks of the host, and the private machines beyond them that use the ports now.
func (h *Host) insiders(ports ...hostPort) keepOpen {
	var k keepOpen
	keep := func(n HostNetwork) {
		if !slices.ContainsFunc(k.sources, func(s HostNetwork) bool { return s.Prefix == n.Prefix }) {
			k.sources = append(k.sources, n)
		}
	}
	for _, t := range h.Tunnels {
		if !t.Active || t.Interface == "" {
			continue
		}
		if h.Firewall.Manager != "firewalld" {
			k.interfaces = append(k.interfaces, t.Interface)
			continue
		}
		// firewalld has the tunnel in the zone of the uplink, so its addresses tell them apart.
		for _, p := range t.networks() {
			keep(HostNetwork{Interface: t.Interface, Prefix: p})
		}
	}
	for _, n := range h.Networks {
		keep(n)
	}
	for _, c := range h.clientsOf(ports) {
		if c.Peer.IsPrivate() && !h.isInside(c.Peer) {
			keep(HostNetwork{Interface: h.interfaceOf(c.Via), Prefix: netip.PrefixFrom(c.Peer, c.Peer.BitLen())})
		}
	}
	return k
}

// clientsOf returns the machines that use some ports now.
func (h *Host) clientsOf(ports []hostPort) []HostClient {
	var out []HostClient
	for _, p := range ports {
		for _, s := range h.Listening(p.proto, p.port) {
			out = append(out, s.Clients...)
		}
	}
	return out
}

// withoutClients returns the ports for which the audit could not see who uses them.
func (h *Host) withoutClients(ports []hostPort) []string {
	var out []string
	for _, p := range ports {
		sockets, at := h.Listening(p.proto, p.port), strconv.Itoa(p.port)
		seen := len(sockets) > 0 && !slices.ContainsFunc(sockets, func(s HostSocket) bool { return !s.ClientsRead })
		if !seen && !slices.Contains(out, at) {
			out = append(out, at)
		}
	}
	return out
}

// interfaceOf returns the interface that has a private address of the host, or "".
func (h *Host) interfaceOf(a netip.Addr) string {
	for _, n := range h.Networks {
		if n.Prefix.Contains(a) {
			return n.Interface
		}
	}
	return ""
}

// isInside reports whether an address belongs to a tunnel or a private network of the host.
func (h *Host) isInside(a netip.Addr) bool {
	return slices.ContainsFunc(h.Networks, func(n HostNetwork) bool { return n.Prefix.Contains(a) }) ||
		slices.ContainsFunc(h.Tunnels, func(t HostTunnel) bool {
			return slices.ContainsFunc(t.networks(), func(p netip.Prefix) bool { return p.Contains(a) })
		})
}

// answersAt returns the address at which the host itself reaches a port.
func (h *Host) answersAt(port int) string {
	at := "127.0.0.1"
	for _, s := range h.Listening("tcp", port) {
		if bind, err := netip.ParseAddr(strings.Trim(s.Bind, "[]")); err == nil && !bind.IsUnspecified() {
			at = bind.String()
			if bind.Is6() {
				at = "[" + at + "]"
			}
		}
	}
	return at
}

// forward returns the options of ssh that bring ports of the host to the computer they are typed on, and the addresses
// they have there. Only an administrator can use the ports below 1024 of his own computer, so these get others.
func forward(ports []int, answersAt func(port int) string) (options []string, addresses string) {
	taken := slices.Clone(ports)
	var at []string
	for _, p := range ports {
		here := p
		if p < 1024 {
			for here += 8000; slices.Contains(taken, here); {
				here += 10000
			}
			taken = append(taken, here)
		}
		options = append(options, fmt.Sprintf("-L %d:%s:%d", here, answersAt(p), p))
		at = append(at, fmt.Sprintf("127.0.0.1:%d", here))
	}
	return options, strings.Join(at, ", ")
}

// cutOff returns the addresses that use the ports now and that keep does not name.
func (h *Host) cutOff(ports []hostPort, keep keepOpen) []string {
	stays := func(a netip.Addr) bool {
		switch {
		case a.IsLoopback():
			return true
		case keep.hostOnly:
			return slices.ContainsFunc(h.Networks, func(n HostNetwork) bool { return n.ofContainers() && n.Prefix.Contains(a) })
		}
		return a.IsPrivate() || h.isInside(a) || slices.ContainsFunc(keep.sources, func(n HostNetwork) bool { return n.Prefix.Contains(a) })
	}
	var out []string
	for _, c := range h.clientsOf(ports) {
		if a := c.Peer.String(); !stays(c.Peer) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// containerInterfaces are the names of the bridges that container engines give their networks.
var containerInterfaces = []string{"docker", "br-", "podman", "cni"}

func (n HostNetwork) ofContainers() bool {
	return slices.ContainsFunc(containerInterfaces, func(p string) bool { return strings.HasPrefix(n.Interface, p) })
}

// Has reports whether an address belongs to the host itself or to one of its containers.
func (h *Host) Has(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.String() == h.Address ||
		slices.ContainsFunc(h.Networks, func(n HostNetwork) bool { return n.ofContainers() && n.Prefix.Contains(addr) })
}

// maxRules is how many networks a front end gets a rule for. A longer list goes into a table of its own.
const maxRules = 8

// closePorts closes ports to the internet. Where the front end of the packet filter opens each of them with rules for that
// port alone, they make way for rules that name who goes on using it. Everywhere else a table of its own closes
// the ports: a published container port is forwarded before the rules of ufw and firewalld see it, and a rule or a
// policy that lets more ports through has to stay.
func (h *Host) closePorts(ports []hostPort, keep keepOpen) closing {
	front := closing{variant: h.Firewall.Manager}
	for _, p := range ports {
		rules := h.rulesForPort(p.proto, p.port)
		if len(rules) == 0 || len(keep.sources) > maxRules || keep.hostOnly {
			return h.closeWithUnit(ports, keep)
		}
		c := closeWithUFW
		if h.Firewall.Manager == "firewalld" {
			c = closeWithFirewalld
		}
		change, undo := c(p.proto, p.port, rules, keep)
		// One rule of ufw can open the port over TCP and UDP.
		change = slices.DeleteFunc(change, func(s step) bool { return slices.Contains(front.change, s) })
		front.undo = slices.DeleteFunc(front.undo, func(s step) bool { return slices.Contains(undo, s) })
		front.change, front.undo = append(front.change, change...), append(undo, front.undo...)
	}
	return front
}

var (
	// reUFWOnePort matches the ufw rules that open one port to every address.
	reUFWOnePort = regexp.MustCompile(`^(?:allow|limit)(?: in on (\S+) to any port)? (\d+)(?:/(?:tcp|udp)| proto (?:tcp|udp))?$`)
	// reUFWOneSource matches the ufw rules that do not let the whole internet in.
	reUFWOneSource = regexp.MustCompile(`^(?:allow|limit) .*from [0-9a-f]`)
)

// rulesForPort returns the rules of ufw or firewalld that open the port to the internet when they open nothing else,
// and nil when something else lets the port through as well.
func (h *Host) rulesForPort(proto string, port int) []string {
	if h.Firewall.Manager != "ufw" && h.Firewall.Manager != "firewalld" || h.Firewall.DefaultAllow {
		return nil
	}
	var rules []string
	for _, s := range h.Listening(proto, port) {
		if s.Published {
			return nil
		}
		for _, spec := range s.FirewallSpecs {
			front, rule, _ := strings.Cut(spec, " ")
			switch {
			case front != h.Firewall.Manager:
				return nil
			case front == "ufw":
				m := reUFWOnePort.FindStringSubmatch(rule)
				if m == nil && reUFWOneSource.MatchString(rule) {
					continue
				}
				if openSSH := port == 22 && (rule == "allow OpenSSH" || rule == "limit OpenSSH"); !openSSH && (m == nil || m[2] != strconv.Itoa(port)) {
					return nil
				}
			default:
				// A zone and an entry: public service ssh, public port 6379/tcp.
				if f := strings.Fields(rule); len(f) != 3 || f[1] != "service" && (f[1] != "port" || f[2] != fmt.Sprintf("%d/%s", port, proto)) {
					return nil
				}
			}
			if !slices.Contains(rules, rule) {
				rules = append(rules, rule)
			}
		}
	}
	return rules
}

func closeWithUFW(proto string, port int, rules []string, keep keepOpen) (change, undo []step) {
	// A rule for one interface let nobody in on the others.
	var limited []string
	for _, r := range rules {
		m := reUFWOnePort.FindStringSubmatch(r)
		if m == nil || m[1] == "" {
			limited = nil
			break
		}
		limited = append(limited, m[1])
	}
	allow := func(iface, who string) {
		if limited != nil && !slices.Contains(limited, iface) {
			return
		}
		rule := fmt.Sprintf("allow %s to any port %d proto %s", who, port, proto)
		change = append(change, run("ufw %s", rule))
		undo = append(undo, run("ufw delete %s", rule))
	}
	for _, i := range keep.interfaces {
		allow(i, "in on "+i)
	}
	for _, n := range keep.sources {
		allow(n.Interface, "from "+n.Prefix.String())
	}
	for _, r := range rules {
		change = append(change, run("ufw delete %s", r))
		undo = append([]step{run("ufw %s", r)}, undo...)
	}
	return change, undo
}

func closeWithFirewalld(proto string, port int, rules []string, keep keepOpen) (change, undo []step) {
	// Runtime and permanent rules change side by side: a reload drops the rules that exist only at runtime.
	both := func(zone, arg string) []step {
		return []step{run("firewall-cmd --quiet --zone=%s %s", zone, arg), run("firewall-cmd --quiet --permanent --zone=%s %s", zone, arg)}
	}
	var zones []string
	for _, r := range rules {
		if f := strings.Fields(r); !slices.Contains(zones, f[0]) {
			zones = append(zones, f[0])
		}
	}
	for _, zone := range zones {
		for _, n := range keep.sources {
			fam := "ipv4"
			if n.Prefix.Addr().Is6() {
				fam = "ipv6"
			}
			rule := fmt.Sprintf(`-rich-rule=rule family="%s" source address="%s" port port="%d" protocol="%s" accept'`, fam, n.Prefix, port, proto)
			change = append(change, both(zone, "'--add"+rule)...)
			undo = append(undo, both(zone, "'--remove"+rule)...)
		}
	}
	for _, r := range rules {
		f := strings.Fields(r)
		change = append(change, both(f[0], fmt.Sprintf("--remove-%s=%s", f[1], f[2]))...)
		undo = append(both(f[0], fmt.Sprintf("--add-%s=%s", f[1], f[2])), undo...)
	}
	return change, undo
}

// closeWithUnit drops connections before destination NAT, where a published container port still has its own number.
// The table only takes away: what ufw or firewalld refuses stays refused.
func (h *Host) closeWithUnit(ports []hostPort, keep keepOpen) closing {
	unit := fmt.Sprintf("kyuu-close-%d-%s", ports[0].port, ports[0].proto)
	// Replies to connections that start here can arrive on the same port number.
	rules := []string{"ct direction reply accept", "iifname lo accept"}
	if keep.sessions {
		rules = append(rules, "ct state established,related accept")
	}
	for _, i := range keep.interfaces {
		rules = append(rules, "iifname "+i+" accept")
	}
	if keep.hostOnly {
		for _, i := range containerInterfaces {
			rules = append(rules, "iifname "+i+"* accept")
		}
	} else {
		v4 := []string{"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"}
		v6 := []string{"fc00::/7", "fe80::/10"}
		for _, src := range keep.sources {
			if a := src.Prefix.Addr(); a.IsPrivate() || tailscaleNet.Contains(a) {
				continue // in the lists already
			} else if a.Is4() {
				v4 = append(v4, src.Prefix.String())
			} else {
				v6 = append(v6, src.Prefix.String())
			}
		}
		rules = append(rules, "ip saddr { "+strings.Join(v4, ", ")+" } accept", "ip6 saddr { "+strings.Join(v6, ", ")+" } accept")
	}
	var names []string
	for _, proto := range []string{"tcp", "udp"} {
		var closed []string
		for _, p := range ports {
			if p.proto == proto {
				closed, names = append(closed, strconv.Itoa(p.port)), append(names, p.String())
			}
		}
		if len(closed) == 0 {
			continue
		}
		match := closed[0]
		if len(closed) > 1 {
			match = "{ " + strings.Join(closed, ", ") + " }"
		}
		// What the host passes on to other machines stays, such as its virtual machines and those behind its VPN.
		rules = append(rules, proto+" dport "+match+" fib daddr type { local, anycast, broadcast, multicast } drop")
	}
	return h.tableUnit(unit, "close port "+strings.Join(names, ", "), "chain prerouting { type filter hook prerouting priority -150; "+strings.Join(rules, "; ")+"; }")
}

// tableUnit loads a table of its own into the packet filter. A systemd unit does so at every start, and stopping the unit
// removes the table. It follows nftables.service, whose settings begin by removing every table there is.
func (h *Host) tableUnit(unit, does string, chains ...string) closing {
	table := strings.ReplaceAll(unit, "-", "_")
	file := "/etc/systemd/system/" + unit + ".service"
	c := closing{variant: "nft"}
	c.change = append(h.installMissing("nft", "nftables"),
		writeFile(file, fmt.Sprintf(`[Unit]
Description=KYUU: %s
DefaultDependencies=no
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
After=local-fs.target nftables.service
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment="RULES=table inet %[2]s; delete table inet %[2]s; table inet %[2]s { %[3]s; }"
ExecStart=/usr/sbin/nft ${RULES}
ExecReload=/usr/sbin/nft ${RULES}
ExecStop=/usr/sbin/nft delete table inet %[2]s

[Install]
WantedBy=multi-user.target
`, does, table, strings.Join(chains, "; "))),
		// enable --now reports success on Ubuntu 24.04 when the unit does not start.
		run("systemctl enable --quiet %s", unit),
		run("systemctl restart %s", unit))
	c.undo = []step{
		run("systemctl disable --quiet --now %s", unit),
		run("rm -f %s", file),
		run("systemctl daemon-reload"),
	}
	return c
}
