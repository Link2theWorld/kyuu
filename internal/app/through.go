package app

import (
	"cmp"
	"context"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// wayIn returns which way a request reached a site when the firewall of the server cannot stop whoever sent it. site is its
// name, or "" when the log does not say. told and peer are what the line itself shows.
func (s *AutoDefenseService) wayIn(ctx context.Context, server, site string, told anomaly.Through, peer string) anomaly.Through {
	return s.wayAmong(sync.OnceValue(func() map[string]*remediation.Host { return s.hostsRead(ctx) }), server, site, told, peer)
}

// hostsRead returns the servers as the last audit saw them.
func (s *AutoDefenseService) hostsRead(ctx context.Context) map[string]*remediation.Host {
	if s.st == nil {
		return nil
	}
	facts, err := s.st.ListFacts(ctx, "", "")
	if err != nil {
		return nil
	}
	return remediation.Hosts(facts)
}

func (s *AutoDefenseService) wayAmong(hosts func() map[string]*remediation.Host, server, site string, told anomaly.Through, peer string) anomaly.Through {
	if told == anomaly.ThroughHidden || told == anomaly.ThroughCloudflare {
		return told
	}
	if s.behindCloudflare(server, site) {
		return anomaly.ThroughCloudflare
	}
	for id, h := range hosts() {
		if id != server && configuredTargetFor(s.cfg.Targets, "", id) != server {
			continue
		}
		if addr, err := netip.ParseAddr(peer); told != "" && err == nil && h.Has(addr) {
			return "" // the firewall sees whoever connects to that proxy
		}
		if h.BehindProxy() {
			return anomaly.ThroughProxy
		}
	}
	return told
}

// wayOf is wayIn for the events of a bundle. Those that no website saw came another way.
func (s *AutoDefenseService) wayOf(ctx context.Context, server string, events []anomaly.AnomalyEvent) anomaly.Through {
	var way anomaly.Through
	hosts := sync.OnceValue(func() map[string]*remediation.Host { return s.hostsRead(ctx) }) // reads the whole store
	for i, ev := range events {
		now := anomaly.ThroughCloudflare
		switch ev.Source {
		case anomaly.SourceCloudflareEdge:
		case anomaly.SourceAccessLog:
			now = s.wayAmong(hosts, server, cmp.Or(ev.Hostname, ev.Metadata[anomaly.MetaLogHost]), ev.Through, ev.Peer)
		default:
			return ""
		}
		if now == "" || i > 0 && now != way {
			return ""
		}
		way = now
	}
	return way
}

// leaveProxiesOut takes the events out of a bundle that have the address of a proxy, when it has others too: no rule may name
// that address.
func (s *AutoDefenseService) leaveProxiesOut(bundle anomaly.AnomalyEvidenceBundle, server string) anomaly.AnomalyEvidenceBundle {
	rest := slices.DeleteFunc(slices.Clone(bundle.Events), func(ev anomaly.AnomalyEvent) bool { return ev.Through == anomaly.ThroughHidden })
	if len(rest) == 0 || len(rest) == len(bundle.Events) {
		return bundle
	}
	s.tellBehindProxy(bundle, server, anomaly.ThroughHidden)
	out := anomaly.BuildEvidenceBundle(rest, s.g.nowUTC())
	out.BundleID, out.FollowUp = bundle.BundleID, bundle.FollowUp
	return out
}

// noteCloudflare keeps whether Cloudflare answered for a site when KYUU visited it.
func (s *AutoDefenseService) noteCloudflare(server, site string, at netip.Addr) {
	u, err := url.Parse(site)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.edge == nil {
		s.edge = make(map[string]map[string]bool)
	}
	if s.edge[server] == nil {
		s.edge[server] = make(map[string]bool)
	}
	s.edge[server][u.Hostname()] = core.OfCloudflare(at)
}

// behindCloudflare reports whether Cloudflare answered for a site, or for every site of the server when the log does not say
// which one it was.
func (s *AutoDefenseService) behindCloudflare(server, site string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if behind, visited := s.edge[server][strings.ToLower(siteName(site))]; visited {
		return behind
	}
	if site != "" || len(s.edge[server]) == 0 {
		return false
	}
	for _, behind := range s.edge[server] {
		if !behind {
			return false
		}
	}
	return true
}
