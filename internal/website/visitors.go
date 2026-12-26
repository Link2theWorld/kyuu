package website

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Proxy is who passes visitors on to a web server that writes his address into its log in place of theirs.
type Proxy struct {
	Kind     string   `json:"kind"`           // ProxyCloudflare, ProxyLocal or ProxyNetwork
	From     []string `json:"from,omitempty"` // his addresses, none for Cloudflare
	Log      string   `json:"log"`
	Requests int      `json:"requests"` // how many of the last ones came from him
	Browsers int      `json:"browsers"` // how many different browsers sent them
}

const (
	ProxyCloudflare = "cloudflare"
	ProxyLocal      = "local"   // a program on the same machine
	ProxyNetwork    = "network" // another machine of the private network
)

// A log tells who passes the visitors on once it has this many requests, nearly all of them from there, by so many
// browsers. One person has a few, a program that watches the site has none, and an office has an address of the internet.
const (
	enoughRequests = 100
	nearlyAll      = 95 // in 100
	enoughBrowsers = 10
	// mostProxies is how many machines of the private network can share the work. Where each colleague comes with an address
	// of his own, nobody passes them on.
	mostProxies = 4
)

// accessLog counts the last requests in an access log by their senders.
type accessLog struct {
	path               string
	requests, browsers int
	from               []sender
}

type sender struct {
	addr               netip.Addr // a visitor from the internet is counted in his network
	requests, browsers int
	// with and without count the requests of which the log says whether they had the header X-Forwarded-For.
	with, without int
}

// sourceLines reads the lines of the "web_servers" section about access logs.
func (f *Front) sourceLines(w []string) {
	var n [4]int
	for i := range n {
		if len(w) > i+2 {
			n[i], _ = strconv.Atoi(w[i+2])
		}
	}
	if w[0] == "log" {
		f.logs = append(f.logs, accessLog{path: w[1], requests: n[0], browsers: n[1]})
	} else if addr, err := netip.ParseAddr(w[1]); err == nil && len(f.logs) > 0 {
		l := &f.logs[len(f.logs)-1]
		l.from = append(l.from, sender{addr, n[0], n[1], n[2], n[3]})
	}
}

// logsPeer reports whether the log formats of this Apache show the address of whoever connects, also after mod_remoteip
// replaced it: stock if they are those that Apache comes with, and own if not.
func (f *Front) logsPeer() string {
	var version [3]int
	if f.Kind != "apache" {
		return ""
	}
	if n, _ := fmt.Sscanf(f.version, "Apache/%d.%d.%d", &version[0], &version[1], &version[2]); n < 3 || slices.Compare(version[:], apacheLogsVisitors[:]) >= 0 {
		return ""
	}
	found := ""
	var walk func(block []*directive)
	walk = func(block []*directive) {
		for _, d := range block {
			if format := d.arg(1); d.name() == "logformat" && format != "_" && found != "own" {
				found = format
			}
			walk(d.block)
		}
	}
	walk(f.top)
	return found
}

// apacheLogsVisitors is the first Apache that is known to write the address from mod_remoteip for %h.
var apacheLogsVisitors = [3]int{2, 4, 52}

// hiding returns who is in an access log in place of the visitors, or nil when they are in it themselves, or when it is not
// certain. Once the server takes the address of the visitor from him, older lines of the log say nothing any more.
func (f *Front) hiding(believes []string) *Proxy {
	for _, l := range f.logs {
		if p := l.hiding(f.gateway, f.Container != ""); p != nil && !p.believed(believes) {
			return p
		}
	}
	return nil
}

func (l accessLog) hiding(gateway netip.Addr, container bool) *Proxy {
	if l.requests < enoughRequests || l.browsers < enoughBrowsers {
		return nil
	}
	by := map[string]*Proxy{}
	for _, s := range l.from {
		kind := ""
		switch {
		case core.OfCloudflare(s.addr):
			kind = ProxyCloudflare
		case s.addr.IsLoopback(), container && s.addr == gateway:
			kind = ProxyLocal
		// A router translates the addresses of whole networks, and adds no header. So does a gateway to a VPN.
		case s.addr.IsPrivate() && s.addr != gateway && s.browsers >= enoughBrowsers && (s.with > 0 || s.without == 0):
			kind = ProxyNetwork
		default:
			continue
		}
		if by[kind] == nil {
			by[kind] = &Proxy{Kind: kind, Log: l.path, Browsers: l.browsers}
		}
		if by[kind].Requests += s.requests; kind != ProxyCloudflare {
			by[kind].From = append(by[kind].From, s.addr.String())
		}
	}
	for _, p := range by {
		if p.Requests*100 >= l.requests*nearlyAll && (p.Kind != ProxyNetwork || len(p.From) <= mostProxies) {
			slices.Sort(p.From)
			return p
		}
	}
	return nil
}

// believed reports whether a web server takes the address of a visitor from this proxy.
func (p *Proxy) believed(networks []string) bool {
	from := p.From
	if p.Kind == ProxyCloudflare {
		from = []string{core.CloudflareNetworks[0].Addr().String()}
	}
	return !slices.ContainsFunc(from, func(a string) bool {
		addr, _ := netip.ParseAddr(a)
		return !slices.ContainsFunc(networks, func(n string) bool {
			in, err := netip.ParsePrefix(n)
			return err == nil && in.Contains(addr)
		})
	})
}
