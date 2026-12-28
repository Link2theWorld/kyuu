// Package incident puts intrusions that probably have the same people behind them into one incident. What connects
// them is evidence, not proof, so each incident says what it rests on and a person can take an intrusion out.
package incident

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Reasons for a connection. The first three are enough alone. Of the others it takes two.
const (
	WhyAddress = "address" // one address on several servers
	WhyDecoy   = "decoy"   // several addresses used the same secret
	WhyHanded  = "handed"  // one network read a secret, and others used it
	WhyNetwork = "network" // neighbouring addresses
	WhyTool    = "tool"    // the same uncommon program
	WhyTime    = "time"    // within an hour of each other
)

const (
	strongWindow = 30 * 24 * time.Hour
	weakWindow   = 24 * time.Hour
	closeWindow  = time.Hour
)

// Attack is all that one address did with the decoys of one server.
type Attack struct {
	ID          string
	Host        string
	IP          string
	Verified    bool // the address is not just a claim of the request
	Decoys      []string
	Tools       []string // user agents
	ReadBy      []string // networks that read the secrets it used
	First, Last time.Time
	Apart       bool // a person said that it does not belong to the others
}

// Incident is one or more attacks. The ID is that of its first attack, so it stays when more of them follow.
type Incident struct {
	ID      string
	Attacks []string // newest first
	Why     []string
}

// Group returns the incidents, newest first. Every attack is in exactly one.
func Group(attacks []Attack) []Incident {
	order := slices.Clone(attacks)
	slices.SortFunc(order, func(a, b Attack) int {
		return cmp.Or(a.First.Compare(b.First), strings.Compare(a.ID, b.ID))
	})
	root := make([]int, len(order))
	for i := range root {
		root[i] = i
	}
	find := func(i int) int {
		for root[i] != i {
			i = root[i]
		}
		return i
	}
	why := make(map[int][]string)
	for i := range order {
		for j := range i {
			reasons := connection(order[j], order[i])
			if len(reasons) == 0 {
				continue
			}
			first, second := min(find(i), find(j)), max(find(i), find(j))
			for _, r := range append(why[second], reasons...) {
				if !slices.Contains(why[first], r) {
					why[first] = append(why[first], r)
				}
			}
			root[second] = first
		}
	}

	members := make(map[int][]Attack)
	for i, a := range order {
		members[find(i)] = append(members[find(i)], a)
	}
	type dated struct {
		Incident
		last time.Time
	}
	all := make([]dated, 0, len(members))
	for first, list := range members {
		slices.SortStableFunc(list, func(a, b Attack) int { return b.Last.Compare(a.Last) })
		in := dated{Incident: Incident{ID: order[first].ID, Why: why[first]}, last: list[0].Last}
		slices.SortFunc(in.Why, func(a, b string) int { return cmp.Compare(slices.Index(byWeight, a), slices.Index(byWeight, b)) })
		for _, a := range list {
			in.Attacks = append(in.Attacks, a.ID)
		}
		all = append(all, in)
	}
	slices.SortFunc(all, func(a, b dated) int { return cmp.Or(b.last.Compare(a.last), strings.Compare(a.ID, b.ID)) })
	out := make([]Incident, len(all))
	for i, in := range all {
		out[i] = in.Incident
	}
	return out
}

var byWeight = []string{WhyHanded, WhyDecoy, WhyAddress, WhyNetwork, WhyTool, WhyTime}

// connection says why two attacks belong together. Nothing means that they do not.
func connection(a, b Attack) []string {
	if a.Apart || b.Apart {
		return nil
	}
	var strong, weak []string
	between := gap(a, b)
	if between <= strongWindow {
		if a.IP == b.IP && ofOne(a.IP) {
			// Anybody can write an address into a request that nobody checks.
			if a.Verified && b.Verified {
				strong = append(strong, WhyAddress)
			} else {
				weak = append(weak, WhyAddress)
			}
		}
		if a.IP != b.IP && shared(a.Decoys, b.Decoys) {
			strong = append(strong, WhyDecoy)
		}
		if readBy(a, b) || readBy(b, a) || a.IP != b.IP && shared(a.ReadBy, b.ReadBy) {
			strong = append(strong, WhyHanded)
		}
	}
	if between <= weakWindow {
		if a.IP != b.IP && ofOne(a.IP) && neighbours(a.IP, b.IP) {
			weak = append(weak, WhyNetwork)
		}
		if slices.ContainsFunc(a.Tools, func(t string) bool { return uncommon(t) && slices.Contains(b.Tools, t) }) {
			weak = append(weak, WhyTool)
		}
		if between <= closeWindow {
			weak = append(weak, WhyTime)
		}
	}
	if len(strong) == 0 && len(weak) < 2 {
		return nil
	}
	return append(strong, weak...)
}

// gap is the time between two attacks, zero when they overlap.
func gap(a, b Attack) time.Duration {
	return max(0, a.First.Sub(b.Last), b.First.Sub(a.Last))
}

func shared(a, b []string) bool {
	return slices.ContainsFunc(a, func(s string) bool { return s != "" && slices.Contains(b, s) })
}

func readBy(reader, user Attack) bool {
	ip, err := netip.ParseAddr(reader.IP)
	return err == nil && reader.IP != user.IP && slices.ContainsFunc(user.ReadBy, func(network string) bool {
		p, err := netip.ParsePrefix(network)
		return err == nil && p.Contains(ip.Unmap())
	})
}

// ofOne reports whether an address is that of a sender. Everybody who comes through a proxy on the same computer, or through
// Cloudflare, has the same few.
func ofOne(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && !addr.Unmap().IsLoopback() && !core.OfCloudflare(addr)
}

// neighbours reports whether two addresses are in one /24, or in one /48 of IPv6.
func neighbours(a, b string) bool {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX != nil || errY != nil {
		return false
	}
	x, y = x.Unmap(), y.Unmap()
	bits := 48
	if x.Is4() {
		bits = 24
	}
	p, err := x.Prefix(bits)
	return err == nil && x.Is4() == y.Is4() && p.Contains(y)
}

// uncommon leaves out what browsers and the usual tools send, which half of the internet has in common.
func uncommon(agent string) bool {
	agent = strings.ToLower(strings.TrimSpace(agent))
	if agent == "" || agent == "-" {
		return false
	}
	return !slices.ContainsFunc([]string{"mozilla/", "curl/", "wget/", "python-requests/", "python-urllib/", "go-http-client/", "okhttp/", "axios/", "node", "java/", "libwww-perl/", "aws-cli/", "boto3/", "aiohttp"},
		func(prefix string) bool { return strings.HasPrefix(agent, prefix) })
}
