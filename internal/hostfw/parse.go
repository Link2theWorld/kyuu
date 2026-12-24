package hostfw

import (
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Commands whose output Parse accepts under a "[command]" header line.
const (
	CmdUFWStatus     = "ufw status verbose"
	CmdFirewalld     = "firewall-cmd --list-all-zones"
	CmdNFT           = "nft list ruleset"
	CmdIPTables      = "iptables -S"
	CmdInterfaces    = "ip -o addr show"
	CmdDefaultRoutes = "ip route show default"

	// blockNone is the header a collector prints on a host without a packet filter.
	blockNone = "none"
)

// iptablesList matches the command that lists one table of iptables.
var iptablesList = regexp.MustCompile(`^(iptables|ip6tables)(-legacy|-nft)?(?: -t (\w+))? -S$`)

// Parse reads the firewall section of a collector: the output of one or more of the commands above,
// each under a "[command]" header. Collectors that print no headers are understood too, because the
// formats can be told apart. A line "unread|command|reason" reports a command that failed.
func Parse(text string) *Ruleset {
	r := &Ruleset{}
	blocks := splitBlocks(text)

	r.UFW = parseUFW(blocks[CmdUFWStatus])
	r.Firewalld = parseFirewalld(blocks[CmdFirewalld])
	if nft, ok := blocks[CmdNFT]; ok {
		tables := parseNFT(strings.Join(nft, "\n"))
		r.tables = append(r.tables, tables...)
		r.kernelRead = true
	}
	if _, ok := blocks[blockNone]; ok {
		r.kernelRead = true
	}
	for _, cmd := range slices.Sorted(maps.Keys(blocks)) {
		m := iptablesList.FindStringSubmatch(cmd)
		if m == nil || !hasIPTablesOutput(blocks[cmd]) {
			continue
		}
		fam, name := famIPv4, m[3]
		if m[1] == "ip6tables" {
			fam = famIPv6
		}
		if name == "" {
			name = "filter"
		}
		t := newTable(fam, name)
		t.legacy = m[2] == "-legacy"
		parseIPTables(t, blocks[cmd])
		r.replaceTable(t)
		r.kernelRead = true
	}
	for _, line := range blocks["unread"] {
		r.Unread = append(r.Unread, line)
	}
	if ifaces, ok := blocks[CmdInterfaces]; ok {
		r.interfaces = ParseInterfaces(ifaces)
	}
	if routes, ok := blocks[CmdDefaultRoutes]; ok {
		r.uplinks = ParseDefaultRoutes(routes)
	}
	return r
}

// replaceTable puts t in place of the table of the same name and family. iptables -S prints matches
// that nft shows as "xt match" only.
func (r *Ruleset) replaceTable(t *table) {
	for i, have := range r.tables {
		if have.name == t.name && have.family == t.family && have.legacy == t.legacy {
			r.tables[i] = t
			return
		}
	}
	r.tables = append(r.tables, t)
}

func hasIPTablesOutput(lines []string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, "-P ") || strings.HasPrefix(l, "-A ") {
			return true
		}
	}
	return false
}

// splitBlocks groups the lines of the section by the command that printed them.
func splitBlocks(text string) map[string][]string {
	blocks := map[string][]string{}
	current, headers := "", false
	depth := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "unread|"); ok {
			blocks["unread"] = append(blocks["unread"], strings.ReplaceAll(rest, "|", ": "))
			continue
		}
		if depth == 0 && strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			current, headers = strings.Trim(trimmed, "[]"), true
			blocks[current] = append(blocks[current], "")
			continue
		}
		if !headers {
			switch {
			case strings.HasPrefix(trimmed, "Status:"), strings.HasPrefix(trimmed, "backend="):
				current = CmdUFWStatus
			case depth == 0 && strings.HasPrefix(trimmed, "table ") && strings.Contains(trimmed, "{"):
				current = CmdNFT
			case strings.HasPrefix(trimmed, "-P ") || strings.HasPrefix(trimmed, "-A ") || strings.HasPrefix(trimmed, "-N "):
				current = CmdIPTables
			}
			if current == CmdNFT {
				depth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
			}
		}
		if current != "" {
			blocks[current] = append(blocks[current], line)
		}
	}
	return blocks
}

func (r *Ruleset) frontEndVerdict(proto string, port int) Verdict {
	if r.UFW != nil && (r.UFW.Active || r.Firewalld == nil) {
		return r.UFW.verdict(proto, port)
	}
	z := r.Firewalld.PublicZone(r.uplinks...)
	if z == nil {
		return Verdict{Open: true}
	}
	rule, open := z.opens(proto, port)
	return Verdict{Open: open, Certain: true, Rule: rule}
}

// ParseInterfaces parses the output of ip -o addr show.
func ParseInterfaces(lines []string) []Interface {
	var out []Interface
	index := map[string]int{}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		name := strings.TrimSuffix(f[1], ":")
		if head, _, ok := strings.Cut(name, "@"); ok {
			name = head
		}
		i, ok := index[name]
		if !ok {
			i = len(out)
			index[name] = i
			out = append(out, Interface{Name: name})
		}
		for j := 2; j+1 < len(f); j++ {
			if f[j] != "inet" && f[j] != "inet6" {
				continue
			}
			if pfx, err := netip.ParsePrefix(f[j+1]); err == nil {
				out[i].Prefixes = append(out[i].Prefixes, pfx)
			} else if a, err := netip.ParseAddr(f[j+1]); err == nil {
				out[i].Prefixes = append(out[i].Prefixes, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return out
}

// ParseDefaultRoutes returns the interfaces of the routes ip route show default prints.
func ParseDefaultRoutes(lines []string) []string {
	var out []string
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "dev" && !internalInterface(f[i+1]) {
				out = append(out, f[i+1])
			}
		}
	}
	return out
}
