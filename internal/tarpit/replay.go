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
	key  string
	hits []replayHit // one per network
	elem *list.Element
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

	entry.prune(now.Add(-a.window))
	if contributes {
		entry.record(network, now, a.maxNetworks)
	}
	if len(entry.hits) == 0 {
		a.lru.Remove(entry.elem)
		delete(a.keys, key)
		return 0
	}
	return len(entry.hits)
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

func (e *replayEntry) prune(cutoff time.Time) {
	kept := e.hits[:0]
	for _, h := range e.hits {
		if !h.last.Before(cutoff) {
			kept = append(kept, h)
		}
	}
	e.hits = kept
}

func (e *replayEntry) record(network netip.Prefix, now time.Time, maxNetworks int) {
	for i := range e.hits {
		if e.hits[i].network == network {
			if now.After(e.hits[i].last) {
				e.hits[i].last = now
			}
			return
		}
	}
	if len(e.hits) >= maxNetworks {
		oldest := 0
		for i := range e.hits {
			if e.hits[i].last.Before(e.hits[oldest].last) {
				oldest = i
			}
		}
		e.hits = append(e.hits[:oldest], e.hits[oldest+1:]...)
	}
	e.hits = append(e.hits, replayHit{network: network, last: now})
}

// sourceNetwork maps an address to its IPv4 /24 or IPv6 /48 network.
func sourceNetwork(sourceIP string) (netip.Prefix, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(sourceIP))
	if err != nil {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap().WithZone("")
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, false
	}
	return prefix, true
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
