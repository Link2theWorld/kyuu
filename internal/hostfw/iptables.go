package hostfw

import (
	"strings"
)

// parseIPTables parses the output of iptables -S or ip6tables -S for one table into t.
func parseIPTables(t *table, lines []string) {
	for _, line := range lines {
		args := splitShell(line)
		if len(args) < 2 {
			continue
		}
		switch args[0] {
		case "-P":
			if len(args) >= 3 {
				c := t.chain(args[1])
				hookBuiltinChain(t, c)
				c.drop = args[2] == "DROP"
			}
		case "-N":
			t.chain(args[1])
		case "-A":
			c := t.chain(args[1])
			hookBuiltinChain(t, c)
			if r, ok := parseIPTablesRule(args[2:]); ok {
				r.text = strings.TrimSpace(line)
				c.rules = append(c.rules, r)
			}
		}
	}
}

// hookBuiltinChain attaches a built-in chain to the hook the kernel runs it from.
func hookBuiltinChain(t *table, c *chain) {
	hooks := map[string]string{"INPUT": "input", "FORWARD": "forward", "PREROUTING": "prerouting"}
	hook, ok := hooks[c.name]
	if !ok || c.hook != "" {
		return
	}
	c.hook, c.kind = hook, "filter"
	switch t.name {
	case "nat":
		c.kind, c.priority = "nat", priorityNames["dstnat"]
	case "raw":
		c.priority = priorityNames["raw"]
	case "mangle":
		c.priority = priorityNames["mangle"]
	case "security":
		c.priority = priorityNames["security"]
	}
}

// iptables matches whose arguments do not depend on the connection the evaluator models.
var ignoredMatches = map[string]bool{
	"tcp": true, "udp": true, "comment": true, "multiport": true, "conntrack": true, "state": true, "addrtype": true,
	"mark": true, "iprange": true, "set": true, "icmp": true, "icmp6": true, "icmpv6": true, "physdev": false,
}

func parseIPTablesRule(args []string) (rule, bool) {
	var r rule
	add := func(sel selector, neg bool, values string) {
		m := match{sels: []selector{sel}, neg: neg}
		for _, v := range strings.Split(values, ",") {
			m.elems = append(m.elems, element{parts: []string{v}})
		}
		r.matches = append(r.matches, m)
	}
	neg := false
	for i := 0; i < len(args); i++ {
		opt := args[i]
		value := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		inverted := neg
		neg = false
		switch opt {
		case "!":
			neg = true
		case "-s", "--source":
			v := value()
			add(sourceSelector(v), inverted, v)
		case "-d", "--destination":
			v := value()
			sel := selDaddr
			if strings.Contains(v, ":") {
				sel = selDaddr6
			}
			add(sel, inverted, v)
		case "-i", "--in-interface":
			add(selIif, inverted, value())
		case "-o", "--out-interface":
			add(selOif, inverted, value())
		case "-p", "--protocol":
			add(selProto, inverted, value())
		case "--dport", "--dports", "--destination-port", "--destination-ports":
			add(selDport, inverted, value())
		case "--ports":
			add(selDport, inverted, value())
		case "--sport", "--sports", "--source-port", "--source-ports":
			add(selSport, inverted, value())
		case "--ctstate", "--state":
			add(selCTState, inverted, value())
		case "--ctstatus":
			add(selCTStatus, inverted, value())
		case "--ctdir":
			add(selCTDirection, inverted, value())
		case "--ctorigdstport":
			add(selCTOrigDport, inverted, value())
		case "--ctorigdst":
			add(selCTOrigDaddr, inverted, value())
		case "--dst-type":
			add(selDaddrType, inverted, value())
		case "--src-type":
			add(selSaddrType, inverted, value())
		case "--limit-iface-in", "--limit-iface-out":
		case "--mark":
			v, mask, masked := strings.Cut(value(), "/")
			if masked && mask != "0xffffffff" && v != "0x0" {
				v = "0xffffffff"
			}
			add(selMark, inverted, v)
		case "--syn":
			m := synMatch(nil, []string{"syn"}, false)
			m.neg = inverted
			r.matches = append(r.matches, m)
		case "--tcp-flags":
			mask, want := value(), value()
			if want == "NONE" {
				want = ""
			}
			m := synMatch(strings.Split(mask, ","), strings.FieldsFunc(want, func(c rune) bool { return c == ',' }), true)
			m.neg = inverted
			r.matches = append(r.matches, m)
		case "--src-range":
			add(sourceSelector(args[min(i+1, len(args)-1)]), inverted, value())
		case "--dst-range":
			add(selDaddr, inverted, value())
		case "--match-set":
			name, dir := value(), value()
			if strings.HasPrefix(dir, "src") {
				r.matches = append(r.matches, match{sels: []selector{selSaddr}, neg: inverted, set: "ipset:" + name})
			} else {
				r.matches = append(r.matches, unmodeled)
			}
		case "--icmp-type", "--icmpv6-type":
			value()
			r.matches = append(r.matches, never)
		case "--comment":
			value()
		case "-m", "--match":
			if name := value(); !ignoredMatches[name] {
				r.matches = append(r.matches, unmodeled)
			}
		case "-j", "--jump":
			return finishIPTablesRule(r, value(), args[i+1:])
		case "-g", "--goto":
			r.verdict, r.target = verdictGoto, value()
			return r, true
		}
	}
	return r, false
}

func sourceSelector(v string) selector {
	if strings.Contains(v, ":") {
		return selSaddr6
	}
	return selSaddr
}

func finishIPTablesRule(r rule, target string, opts []string) (rule, bool) {
	option := func(name string) string {
		for i := 0; i+1 < len(opts); i++ {
			if opts[i] == name {
				return opts[i+1]
			}
		}
		return ""
	}
	switch target {
	case "ACCEPT", "MASQUERADE", "SNAT":
		r.verdict = verdictAccept
	case "DROP", "REJECT", "TARPIT":
		r.verdict = verdictDrop
	case "RETURN":
		r.verdict = verdictReturn
	case "DNAT", "NETMAP":
		r.verdict, r.target = verdictDNAT, option("--to-destination")
	case "REDIRECT":
		r.verdict, r.target = verdictRedirect, option("--to-ports")
	case "NFQUEUE", "QUEUE", "TPROXY":
		r.verdict, r.partial = verdictAccept, true
	case "MARK", "CONNMARK":
		r.setsMark = true
	case "LOG", "NFLOG", "ULOG", "NOTRACK", "CT", "TCPMSS", "SET", "AUDIT", "CHECKSUM", "DSCP", "TOS", "TTL",
		"CLASSIFY", "TRACE", "HL", "CLUSTERIP", "RATEEST", "SECMARK", "CONNSECMARK", "TCPOPTSTRIP", "TEE":
		return r, false
	default:
		r.verdict, r.target = verdictJump, target
	}
	return r, true
}

// splitShell splits a line of iptables -S, which quotes arguments with double quotes.
func splitShell(line string) []string {
	var out []string
	var cur strings.Builder
	quoted, have := false, false
	for i := 0; i < len(line); i++ {
		switch ch := line[i]; {
		case ch == '\\' && quoted && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
		case ch == '"':
			quoted = !quoted
			have = true
		case (ch == ' ' || ch == '\t' || ch == '\r') && !quoted:
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(ch)
			have = true
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out
}
