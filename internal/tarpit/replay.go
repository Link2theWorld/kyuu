package tarpit

import (
	"container/list"
	"net/netip"
	"strings"
	"time"
)

// replayAggregator counts, per deep path or decoy token, the distinct source networks that hit it within
// a short window. A network is an IPv4 /24 or an IPv6 /48, so address rotation inside one allocation
// counts once and only spread-out sources (for example a residential proxy pool) reach the threshold.
// Only sources with few requests in their own window contribute; busy sources are visible per source.
// Keys are kept in an LRU and each key keeps a capped number of networks.
type replayAggregator struct {
	window            time.Duration
	maxSourceRequests int
	maxKeys           int
	maxNetworks       int
	lru               *list.List
	keys              map[string]*replayEntry
}

type replayEntry struct {
	key      string
	hits     []replayHit // one per network
	accepted []replayHit // networks whose sign-in on the same route worked
	elem     *list.Element
}

type replayHit struct {
	network netip.Prefix
	last    time.Time
}

func newReplayAggregator(cfg DetectorConfig) *replayAggregator {
	return &replayAggregator{
		window:            cfg.ReplayWindow,
		maxSourceRequests: cfg.ReplayMaxSourceRequests,
		maxKeys:           cfg.MaxReplayKeys,
		maxNetworks:       cfg.MaxReplayNetworksPerKey,
		lru:               list.New(),
		keys:              make(map[string]*replayEntry),
	}
}

// observe records one request on key from sourceIP and returns the number of distinct networks seen
// on key within the window. sourceRequests is the request count of the source in its own window.
func (a *replayAggregator) observe(key, sourceIP string, now time.Time, sourceRequests int) int {
	if key == "" {
		return 0
	}
	network, netOK := sourceNetwork(sourceIP)
	contributes := netOK && sourceRequests <= a.maxSourceRequests

	entry, ok := a.keys[key]
	if !ok {
		if !contributes {
			return 0
		}
		entry = a.createLocked(key)
	} else {
		a.lru.MoveToFront(entry.elem)
	}

	entry.hits = pruneHits(entry.hits, now.Add(-a.window))
	entry.accepted = pruneHits(entry.accepted, now.Add(-a.window))
	if contributes {
		entry.hits = recordHit(entry.hits, network, now, a.maxNetworks)
	}
	if len(entry.hits) == 0 {
		a.lru.Remove(entry.elem)
		delete(a.keys, key)
		return 0
	}
	if len(entry.hits) <= 2*len(entry.accepted) {
		return 0 // a busy sign-in page, where some people mistype
	}
	return len(entry.hits)
}

// accepted records that a sign-in from sourceIP worked on a route where others failed.
func (a *replayAggregator) accepted(key, sourceIP string, now time.Time) {
	entry, ok := a.keys[key]
	network, netOK := sourceNetwork(sourceIP)
	if !ok || !netOK {
		return
	}
	entry.accepted = recordHit(pruneHits(entry.accepted, now.Add(-a.window)), network, now, a.maxNetworks)
}

// network returns the block that nearly all of the networks are in that asked for key, if there is one.
func (a *replayAggregator) network(key string) netip.Prefix {
	entry, ok := a.keys[key]
	if !ok {
		return netip.Prefix{}
	}
	in := make(map[netip.Prefix]int)
	for _, hit := range entry.hits {
		block := networkBlock(hit.network)
		if in[block]++; 10*in[block] >= 9*len(entry.hits) {
			return block
		}
	}
	return netip.Prefix{}
}

func (a *replayAggregator) createLocked(key string) *replayEntry {
	if len(a.keys) >= a.maxKeys {
		if tail := a.lru.Back(); tail != nil {
			evicted := tail.Value.(*replayEntry)
			a.lru.Remove(tail)
			delete(a.keys, evicted.key)
		}
	}
	entry := &replayEntry{key: key}
	entry.elem = a.lru.PushFront(entry)
	a.keys[key] = entry
	return entry
}

func pruneHits(hits []replayHit, cutoff time.Time) []replayHit {
	kept := hits[:0]
	for _, h := range hits {
		if !h.last.Before(cutoff) {
			kept = append(kept, h)
		}
	}
	return kept
}

func recordHit(hits []replayHit, network netip.Prefix, now time.Time, maxNetworks int) []replayHit {
	for i := range hits {
		if hits[i].network == network {
			if now.After(hits[i].last) {
				hits[i].last = now
			}
			return hits
		}
	}
	if len(hits) >= maxNetworks {
		oldest := 0
		for i := range hits {
			if hits[i].last.Before(hits[oldest].last) {
				oldest = i
			}
		}
		hits = append(hits[:oldest], hits[oldest+1:]...)
	}
	return append(hits, replayHit{network: network, last: now})
}

// sourceNetwork maps an address to its IPv4 /24 or IPv6 /48 network.
func sourceNetwork(sourceIP string) (netip.Prefix, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(sourceIP))
	if err != nil {
		return netip.Prefix{}, false
	}
	return clientNetwork(addr), true
}

func clientNetwork(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked()
}

// replayKey returns the aggregation key for a request: a digest of the decoy token when one was presented,
// otherwise the normalized route when it is a deep path (two or more segments, dynamic IDs collapsed).
// Shallow paths such as /.env or /robots.txt are hit by unrelated background scanners and are not keyed.
func replayKey(normalizedRoute, decoyToken string) string {
	if tok := strings.TrimSpace(decoyToken); tok != "" {
		return "token:" + shortDigestHex(truncateUTF8(tok, 128))
	}
	segments := strings.Split(normalizedRoute, "/")
	kept := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		if looksLikeDynamicIDSegment(seg) {
			seg = ":id"
		}
		kept = append(kept, seg)
	}
	if len(kept) < 2 {
		return ""
	}
	return "path:/" + strings.Join(kept, "/")
}
