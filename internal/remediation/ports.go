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

// closing makes the packet filter of a host refuse a port to the internet.
type closing struct {
	variant string // ufw, firewalld, nft
	change  []step
	undo    []step
}

// keepOpen names who goes on using a port that is closed.
type keepOpen struct {
	interfaces []string
	sources    []HostNetwork
	// sessions keeps the connections that are open now.
	sessions bool
	// hostOnly leaves the port to the host and its containers.
	hostOnly bool
}

// renderClosePort closes a port to everybody the finding says can reach it: to the internet, or to the private
// networks as well. The host and its containers go on using it.
func renderClosePort(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	if f.Asset.Type == "proxy_route" {
		site, file := stringFromEvidence(f.Evidence, "host"), stringFromEvidence(f.Evidence, "config_path")
		return core.RemediationPlan{Before: []core.PlanNote{note("behind_proxy", "name", sanitizeParam(site), "file", sanitizeParam(file))}}
	}
	proto := "tcp"
	if stringFromEvidence(f.Evidence, "proto") == "udp" {
		proto = "udp"
	}
	port := parseSafePort(params["port"], 0)
	if port == 0 {
		return core.RemediationPlan{}
	}
	at := strconv.Itoa(port)
	plan := core.RemediationPlan{Params: map[string]string{"port": at, "proto": proto}}
	if proto == "tcp" && slices.Contains(h.sshPorts(), port) {
		plan.Before = []core.PlanNote{note("ssh_port", "port", at)}
		return plan
	}
	keep := h.insiders(proto, port)
	switch {
	case f.Reachability.Level == core.ReachInternalOnly:
		keep = keepOpen{hostOnly: true}
	case f.RuleID == "network.nonstandard_origin_api_exposed":
		for _, p := range core.CloudflareNetworks {
			keep.sources = append(keep.sources, HostNetwork{Prefix: p})
		}
		plan.After = append(plan.After, note("cloudflare_only", "port", at))
	}
	c := h.closePort(proto, port, keep)
	if c.variant == "nft" && h.Init != "systemd" {
		plan.Before, plan.After = []core.PlanNote{note("need_systemd")}, nil
		return plan
	}
	plan.Variant = c.variant
	if cut := h.cutOff(proto, port, keep); len(cut) > 0 {
		plan.Before = append(plan.Before, note("clients_cut_off", "clients", strings.Join(cut, ", "), "port", at))
	}
	if proto == "tcp" {
		plan.After = append(plan.After, note("over_ssh", "port", at, "command", h.sshCommand(h.forward(port))))
	}
	h.apply(&plan, c.change, c.undo)
	return plan
}

// insiders are the tunnels and private networks of the host, and the private machines beyond them that use the port now.
func (h *Host) insiders(proto string, port int) keepOpen {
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
	for _, s := range h.Listening(proto, port) {
		for _, c := range s.Clients {
			if c.Peer.IsPrivate() && !h.isInside(c.Peer) {
				keep(HostNetwork{Interface: h.interfaceOf(c.Via), Prefix: netip.PrefixFrom(c.Peer, c.Peer.BitLen())})
			}
		}
	}
	return k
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

// forward is the option of ssh that brings a port of the host to the computer it is typed on.
func (h *Host) forward(port int) string {
	to := "127.0.0.1"
	for _, s := range h.Listening("tcp", port) {
		if bind, err := netip.ParseAddr(strings.Trim(s.Bind, "[]")); err == nil && !bind.IsUnspecified() {
			to = bind.String()
			if bind.Is6() {
				to = "[" + to + "]"
			}
		}
	}
	return fmt.Sprintf("-L %d:%s:%d", port, to, port)
}

// cutOff returns the addresses that use the port now and that keep does not name.
func (h *Host) cutOff(proto string, port int, keep keepOpen) []string {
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
	for _, s := range h.Listening(proto, port) {
		for _, c := range s.Clients {
			if a := c.Peer.String(); !stays(c.Peer) && !slices.Contains(out, a) {
				out = append(out, a)
			}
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

// maxRules is how many networks a front end gets a rule for. A longer list goes into a table of its own.
const maxRules = 8

// closePort closes a port to the internet. Where the front end of the packet filter opens it with rules for this
// port alone, they make way for rules that name who goes on using it. Everywhere else a table of its own closes
// the port: a published container port is forwarded before the rules of ufw and firewalld see it, and a rule or a
// policy that lets more ports through has to stay.
func (h *Host) closePort(proto string, port int, keep keepOpen) closing {
	if len(keep.sources) <= maxRules && !keep.hostOnly {
		if rules := h.rulesForPort(proto, port); len(rules) > 0 && h.Firewall.Manager == "ufw" {
			return closeWithUFW(proto, port, rules, keep)
		} else if len(rules) > 0 {
			return closeWithFirewalld(proto, port, rules, keep)
		}
	}
	return h.closeWithUnit(proto, port, keep)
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

func closeWithUFW(proto string, port int, rules []string, keep keepOpen) closing {
	c := closing{variant: "ufw"}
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
		c.change = append(c.change, run("ufw %s", rule))
		c.undo = append(c.undo, run("ufw delete %s", rule))
	}
	for _, i := range keep.interfaces {
		allow(i, "in on "+i)
	}
	for _, n := range keep.sources {
		allow(n.Interface, "from "+n.Prefix.String())
	}
	for _, r := range rules {
		c.change = append(c.change, run("ufw delete %s", r))
		c.undo = append([]step{run("ufw %s", r)}, c.undo...)
	}
	return c
}

func closeWithFirewalld(proto string, port int, rules []string, keep keepOpen) closing {
	c := closing{variant: "firewalld"}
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
			c.change = append(c.change, both(zone, "'--add"+rule)...)
			c.undo = append(c.undo, both(zone, "'--remove"+rule)...)
		}
	}
	for _, r := range rules {
		f := strings.Fields(r)
		c.change = append(c.change, both(f[0], fmt.Sprintf("--remove-%s=%s", f[1], f[2]))...)
		c.undo = append(both(f[0], fmt.Sprintf("--add-%s=%s", f[1], f[2])), c.undo...)
	}
	return c
}

// closeWithUnit drops connections before destination NAT, where a published container port still has its own number.
// A systemd unit loads the rules at every start, and stopping the unit opens the port again. It follows nftables.service,
// whose settings begin by removing every table there is. The table only takes away: what ufw or firewalld refuses stays
// refused.
func (h *Host) closeWithUnit(proto string, port int, keep keepOpen) closing {
	unit := fmt.Sprintf("kyuu-close-%d-%s", port, proto)
	table := strings.ReplaceAll(unit, "-", "_")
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
	rules = append(rules, fmt.Sprintf("%s dport %d drop", proto, port))
	file := "/etc/systemd/system/" + unit + ".service"
	c := closing{variant: "nft"}
	c.change = append(h.installMissing("nft", "nftables"),
		writeFile(file, fmt.Sprintf(`[Unit]
Description=KYUU: close port %d/%s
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
Environment="RULES=table inet %[3]s; delete table inet %[3]s; table inet %[3]s { chain prerouting { type filter hook prerouting priority -150; %[4]s; }; }"
ExecStart=/usr/sbin/nft ${RULES}
ExecReload=/usr/sbin/nft ${RULES}
ExecStop=/usr/sbin/nft delete table inet %[3]s

[Install]
WantedBy=multi-user.target
`, port, proto, table, strings.Join(rules, "; "))),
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
