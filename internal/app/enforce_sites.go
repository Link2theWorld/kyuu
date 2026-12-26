package app

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	siteTimeout = 5 * time.Second
	// maxSites is how many sites of a server are requested around an automatic action.
	maxSites = 12
)

// siteCheck requests the sites of a server before and after an automatic action.
type siteCheck struct {
	store   *store.Store
	targets []core.TargetConfig
	client  *http.Client // nil for one of its own
	// answered hears which address answered for a site. It may be nil.
	answered func(server, site string, at netip.Addr)
}

// sites lists the sites that the last audit saw on a server, by the URL that a visitor uses.
func (c siteCheck) sites(ctx context.Context, server string) []string {
	var sites []string
	add := func(url string) {
		if !slices.Contains(sites, url) && len(sites) < maxSites {
			sites = append(sites, url)
		}
	}
	of := func(kind string, use func(core.Fact)) {
		facts, err := c.store.ListFacts(ctx, "", kind)
		if err != nil {
			return
		}
		for _, f := range facts {
			if f.TargetID == server || configuredTargetFor(c.targets, "", f.TargetID) == server {
				use(f)
			}
		}
	}
	of(collectors.FactHostTunnel, func(f core.Fact) {
		if name := siteName(factString(f, "hostname")); name != "" {
			add("https://" + name + "/")
		}
	})
	of(collectors.FactHostProxyRoute, func(f core.Fact) {
		listen := strings.Fields(factString(f, "listen"))
		scheme, port := "http", ""
		if len(listen) > 0 {
			port = listen[0][strings.LastIndex(listen[0], ":")+1:]
			if slices.Contains(listen, "ssl") || port == "8443" {
				scheme = "https"
			}
		}
		for _, name := range strings.Fields(factString(f, "host")) {
			switch name = siteName(name); {
			case name == "":
			case port == "" || port == "80" || port == "443" || strings.Trim(port, "0123456789") != "":
				add("https://" + name + "/")
				add("http://" + name + "/")
			default:
				add(scheme + "://" + name + ":" + port + "/")
			}
		}
	})
	return sites
}

func factString(f core.Fact, key string) string {
	s, _ := f.Data[key].(string)
	return s
}

// siteName returns the name of a site that a visitor can request, or nothing for a pattern and a name of this network only.
func siteName(raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	name = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://"), "/")
	if host, port, ok := strings.Cut(name, ":"); ok && strings.Trim(port, "0123456789") == "" {
		name = host
	}
	if addr, err := netip.ParseAddr(name); err == nil {
		if addr.Is4() && addr.IsGlobalUnicast() {
			return name
		}
		return ""
	}
	if !strings.Contains(strings.Trim(name, "."), ".") || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		return ""
	}
	return name
}

// request requests the sites of a server and returns their HTTP status, 0 for no answer.
func (c siteCheck) request(ctx context.Context, server string) map[string]int {
	return c.visit(ctx, server, "")
}

// visit is request with a query. Every request opens a new connection, because a firewall lets open ones pass.
func (c siteCheck) visit(ctx context.Context, server, query string) map[string]int {
	client := &http.Client{}
	if c.client != nil {
		*client = *c.client
	} else {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DisableKeepAlives = true
		// A site with a certificate that has expired answers. Nothing is sent and nothing but the status is used.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
		client.Transport = transport
	}
	client.Timeout = siteTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	sites := c.sites(ctx, server)
	status := make([]int, len(sites))
	var wg sync.WaitGroup
	for i, site := range sites {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, site, nil)
			if err != nil {
				return
			}
			req.URL.RawQuery = query
			req.Header.Set("User-Agent", "KYUU-BlueTeam-Defender/1.0 (site check)")
			if c.answered != nil {
				req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
					if at, err := netip.ParseAddrPort(info.Conn.RemoteAddr().String()); err == nil {
						c.answered(server, site, at.Addr())
					}
				}}))
			}
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
				status[i] = resp.StatusCode
			}
		})
	}
	wg.Wait()
	out := make(map[string]int, len(sites))
	for i, site := range sites {
		out[site] = status[i]
	}
	return out
}
