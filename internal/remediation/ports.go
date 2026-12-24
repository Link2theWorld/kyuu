package remediation

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// closing makes the packet filter of a host refuse a port to the internet.
type closing struct {
	variant string // ufw, firewalld, nft
	change  []step
	undo    []step
}

// keepOpen names who goes on using a port that is closed to the internet.
type keepOpen struct {
	interfaces []string
	sources    []netip.Prefix
	// sessions keeps the connections that are open now.
	sessions bool
}

// closePort closes a port with the front end that manages the rules of the host, or with a table of its own
// when there is none or a container publishes the port: published ports are forwarded before the rules of ufw
// and firewalld see them.
func (h *Host) closePort(proto string, port int, keep keepOpen) closing {
	published := false
	var specs []string
	for _, s := range h.Listening(proto, port) {
		published = published || s.Published
		for _, spec := range s.FirewallSpecs {
			if !slices.Contains(specs, spec) {
				specs = append(specs, spec)
			}
		}
	}
	switch {
	case !published && h.Firewall.Manager == "ufw":
		return closeWithUFW(proto, port, specs, h.Firewall.DefaultAllow, keep)
	case !published && h.Firewall.Manager == "firewalld":
		return closeWithFirewalld(proto, port, specs, keep)
	}
	return h.closeWithUnit(proto, port, keep)
}

// reUFWOnePort matches the ufw rules that open one port to every address.
var reUFWOnePort = regexp.MustCompile(`^(?:allow|limit)(?: in on \S+ to any port)? (\d+)(?:/(?:tcp|udp)| proto (?:tcp|udp))?$`)

func closeWithUFW(proto string, port int, specs []string, defaultAllow bool, keep keepOpen) closing {
	c := closing{variant: "ufw"}
	to := fmt.Sprintf("to any port %d proto %s", port, proto)
	keepRules := func(verb string) {
		for _, i := range keep.interfaces {
			c.change = append(c.change, run("ufw %s in on %s %s", verb, i, to))
			c.undo = append(c.undo, run("ufw delete allow in on %s %s", i, to))
		}
		for _, src := range keep.sources {
			c.change = append(c.change, run("ufw %s from %s %s", verb, src, to))
			c.undo = append(c.undo, run("ufw delete allow from %s %s", src, to))
		}
	}
	var own []string // rules that open this port and nothing else
	others := defaultAllow
	for _, spec := range specs {
		spec, isUFW := strings.CutPrefix(spec, "ufw ")
		if !isUFW || !strings.HasPrefix(spec, "allow") && !strings.HasPrefix(spec, "limit") {
			continue
		}
		m := reUFWOnePort.FindStringSubmatch(spec)
		switch {
		case m != nil && m[1] == strconv.Itoa(port), port == 22 && (spec == "allow OpenSSH" || spec == "limit OpenSSH"):
			own = append(own, spec)
		case strings.Contains(spec, " from ") && !strings.Contains(spec, " from any"):
			// One source only: the internet does not get in here.
		default:
			others = true
		}
	}
	if len(own) > 0 && !others {
		keepRules("allow")
		for _, spec := range own {
			c.change = append(c.change, run("ufw delete %s", spec))
			c.undo = append([]step{run("ufw %s", spec)}, c.undo...)
		}
		return c
	}
	// The default policy or a rule for more ports lets the port through. A rule in front of them refuses it.
	c.change = append(c.change, run("ufw prepend deny in %s", to))
	keepRules("prepend allow")
	c.undo = append([]step{run("ufw delete deny in %s", to)}, c.undo...)
	return c
}

func closeWithFirewalld(proto string, port int, specs []string, keep keepOpen) closing {
	c := closing{variant: "firewalld"}
	// Runtime and permanent rules change side by side: a reload drops the rules that exist only at runtime.
	both := func(zone, arg string) []step {
		return []step{run("firewall-cmd --quiet --zone=%s %s", zone, arg), run("firewall-cmd --quiet --permanent --zone=%s %s", zone, arg)}
	}
	zone := "public"
	var own []string // entries that open this port and nothing else
	others := false
	for _, spec := range specs {
		f := strings.SplitN(spec, " ", 4)
		if len(f) != 4 || f[0] != "firewalld" {
			continue
		}
		zone = f[1]
		if f[2] == "service" || f[2] == "port" && f[3] == fmt.Sprintf("%d/%s", port, proto) {
			own = append(own, f[2]+"="+f[3])
		} else {
			others = true
		}
	}
	match := fmt.Sprintf(`port port="%d" protocol="%s"`, port, proto)
	keepRules := func(priority string) {
		for _, src := range keep.sources {
			fam := "ipv4"
			if src.Addr().Is6() {
				fam = "ipv6"
			}
			rule := fmt.Sprintf(`'rule %sfamily="%s" source address="%s" %s accept'`, priority, fam, src, match)
			c.change = append(c.change, both(zone, "--add-rich-rule="+rule)...)
			c.undo = append(c.undo, both(zone, "--remove-rich-rule="+rule)...)
		}
	}
	if len(own) > 0 && !others {
		keepRules("")
		for _, e := range own {
			c.change = append(c.change, both(zone, "--remove-"+e)...)
			c.undo = append(both(zone, "--add-"+e), c.undo...)
		}
		return c
	}
	keepRules(`priority="-110" `)
	rule := fmt.Sprintf(`'rule priority="-100" %s reject'`, match)
	c.change = append(c.change, both(zone, "--add-rich-rule="+rule)...)
	c.undo = append(both(zone, "--remove-rich-rule="+rule), c.undo...)
	return c
}

// closeWithUnit drops connections from public addresses before destination NAT, where a published container
// port still has its own number. A systemd unit loads the rule at every start, and stopping the unit opens the
// port again. Loopback, containers and private networks go on using the port.
func (h *Host) closeWithUnit(proto string, port int, keep keepOpen) closing {
	unit := fmt.Sprintf("kyuu-close-%d-%s", port, proto)
	table := strings.ReplaceAll(unit, "-", "_")
	rules := []string{"iifname lo accept"}
	if keep.sessions {
		rules = append(rules, "ct state established,related accept")
	}
	for _, i := range keep.interfaces {
		rules = append(rules, "iifname "+i+" accept")
	}
	for _, src := range keep.sources {
		fam := "ip"
		if src.Addr().Is6() {
			fam = "ip6"
		}
		rules = append(rules, fmt.Sprintf("%s saddr %s accept", fam, src))
	}
	rules = append(rules,
		"ip saddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } accept",
		"ip6 saddr { fc00::/7, fe80::/10 } accept",
		fmt.Sprintf("%s dport %d drop", proto, port))
	file := "/etc/systemd/system/" + unit + ".service"
	c := closing{variant: "nft"}
	c.change = append(h.installMissing("nft", "nftables"),
		writeFile(file, fmt.Sprintf(`[Unit]
Description=Close port %d/%s to the internet
DefaultDependencies=no
After=local-fs.target
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft "table inet %s { chain prerouting { type filter hook prerouting priority -150; %s; } }"
ExecStop=/usr/sbin/nft delete table inet %s

[Install]
WantedBy=multi-user.target
`, port, proto, table, strings.Join(rules, "; "), table)),
		run("systemctl enable --quiet --now %s", unit))
	c.undo = []step{
		run("systemctl disable --quiet --now %s", unit),
		run("rm -f %s", file),
		run("systemctl daemon-reload"),
	}
	return c
}
