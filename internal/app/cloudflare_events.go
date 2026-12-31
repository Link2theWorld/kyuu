package app

import (
	"container/heap"
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

const (
	cloudflareCorrelationWindow = 5 * time.Minute
	cloudflareCorrelationKind   = "cloudflare.security_event_correlation"
	cloudflareCorrelationAttack = "attack" // set if the match alone is reason enough to block the source
	cloudflareCorrelationBudget = 10000
	cloudflareMatchesPerSource  = 8
)

type timedEdgeFact struct {
	fact          core.Fact
	at            time.Time
	zone          string
	zonePosition  int
	canaryMatches int
	hasMatch      bool
}

type edgeCorrelation struct {
	event    *timedEdgeFact
	id, kind string
	source   netip.Addr
	at       time.Time
	attack   bool // see containment.BlocksAtEdge
	rank     int
}

// The worst candidate is first, so better matches can replace it at the cap.
type edgeCorrelationHeap []edgeCorrelation

func (h edgeCorrelationHeap) Len() int           { return len(h) }
func (h edgeCorrelationHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h edgeCorrelationHeap) Less(i, j int) bool { return h[j].precedes(h[i]) }
func (h *edgeCorrelationHeap) Push(v any)        { *h = append(*h, v.(edgeCorrelation)) }
func (h *edgeCorrelationHeap) Pop() any {
	last := len(*h) - 1
	v := (*h)[last]
	(*h)[last] = edgeCorrelation{}
	*h = (*h)[:last]
	return v
}

func (c edgeCorrelation) precedes(other edgeCorrelation) bool {
	if c.rank != other.rank {
		return c.rank < other.rank
	}
	if c.event.zonePosition != other.event.zonePosition {
		return c.event.zonePosition < other.event.zonePosition
	}
	return c.event.zone < other.event.zone
}

type edgeMatches struct {
	events []timedEdgeFact
	counts []int
	next   []int
}

// available skips events that have already received their quota.
func (m *edgeMatches) available(i int) int {
	for m.next[i] != i {
		m.next[i] = m.next[m.next[i]]
		i = m.next[i]
	}
	return i
}

func (m *edgeMatches) reset() {
	clear(m.counts)
	for i := range m.next {
		m.next[i] = i
	}
}

func correlateCloudflareEvents(ctx context.Context, st *store.Store, cfg core.CloudflareSecurityEvents, round *auditRound, facts []core.Fact) ([]core.Fact, error) {
	byIP := make(map[netip.Addr]*edgeMatches)
	var earliest, latest time.Time
	for _, f := range facts {
		if f.Kind != cloudflare.FactSecurityEvent || f.Collector != cloudflare.SecurityEventsCollectorID {
			continue
		}
		at := edgeFactTime(f)
		ip, err := netip.ParseAddr(edgeFactString(f, "source_ip"))
		if at.IsZero() || err != nil || ip.Zone() != "" {
			continue
		}
		ip = ip.Unmap()
		m := byIP[ip]
		if m == nil {
			m = &edgeMatches{}
			byIP[ip] = m
		}
		m.events = append(m.events, timedEdgeFact{fact: f, at: at, zone: edgeFactString(f, "zone_id")})
		if earliest.IsZero() || at.Before(earliest) {
			earliest = at
		}
		if at.After(latest) {
			latest = at
		}
	}
	if len(byIP) == 0 {
		return nil, nil
	}
	for _, m := range byIP {
		sort.SliceStable(m.events, func(i, j int) bool {
			return m.events[i].at.Before(m.events[j].at)
		})
		m.counts = make([]int, len(m.events))
		m.next = make([]int, len(m.events)+1)
		m.reset()
	}
	var matches edgeCorrelationHeap
	matchedByZone := make(map[string]int)
	visitor := func(kind string) func(string, string, time.Time, bool) {
		isCanary := kind == "canary"
		return func(id, source string, at time.Time, attack bool) {
			ip, err := netip.ParseAddr(source)
			if err != nil || ip.Zone() != "" || id == "" {
				return
			}
			ip = ip.Unmap()
			m := byIP[ip]
			if m == nil {
				return
			}
			start, end := at.Add(-cloudflareCorrelationWindow), at.Add(cloudflareCorrelationWindow)
			first := sort.Search(len(m.events), func(i int) bool { return !m.events[i].at.Before(start) })
			for i := m.available(first); i < len(m.events) && !m.events[i].at.After(end); i = m.available(i + 1) {
				event := &m.events[i]
				if !event.hasMatch {
					event.zonePosition = matchedByZone[event.zone]
					matchedByZone[event.zone]++
					event.hasMatch = true
				}
				rank := m.counts[i]
				// Interleave evidence sources for this event, then prefer to
				// cover more events and zones before adding extra evidence.
				if isCanary {
					event.canaryMatches++
					rank *= 2
				} else {
					rank += min(rank+1, event.canaryMatches)
				}
				candidate := edgeCorrelation{event: event, id: id, kind: kind, source: ip, at: at, attack: attack, rank: rank}
				if len(matches) < cloudflareCorrelationBudget {
					heap.Push(&matches, candidate)
				} else if candidate.precedes(matches[0]) {
					matches[0] = candidate
					heap.Fix(&matches, 0)
				}
				m.counts[i]++
				if m.counts[i] == cloudflareMatchesPerSource {
					m.next[i] = m.available(i + 1)
				}
			}
		}
	}
	since, until := earliest.Add(-cloudflareCorrelationWindow), latest.Add(cloudflareCorrelationWindow)
	canary, touched := visitor("canary"), visitor("tarpit")
	if err := st.VisitTrapEventSources(ctx, since, until, func(ev core.TrapTriggerEvent) {
		canary(ev.ID, ev.SourceIP, ev.TriggeredAt, containment.BlocksAtEdge(ev))
	}); err != nil {
		return nil, err
	}
	if path := strings.TrimSpace(cfg.TarpitSnapshotPath); path != "" {
		for _, m := range byIP {
			m.reset()
		}
		if err := tarpit.VisitTelemetrySnapshot(ctx, path, since, until, func(id, source string, at time.Time) {
			touched(id, source, at, false)
		}); err != nil {
			if err := round.fail(ctx, sourceRef{
				kind: core.SourceKindCloudflare, id: "tarpit-snapshot", collector: "tarpit.telemetry",
			}, err); err != nil {
				return nil, err
			}
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].precedes(matches[j]) })
	out := make([]core.Fact, 0, len(matches))
	for _, match := range matches {
		event := match.event
		f := event.fact
		fact := core.NewFact(cloudflare.SecurityEventsCollectorID, f.TargetID, cloudflareCorrelationKind,
			f.ID+":"+match.kind+":"+match.id, map[string]any{
				"edge_event_id": f.ID, "zone_id": event.zone,
				"source_ip": match.source.String(), "event_at": event.at.UTC().Format(time.RFC3339Nano),
				"matched_event_id": match.id, "matched_kind": match.kind, "matched_at": match.at.UTC().Format(time.RFC3339Nano),
			})
		if match.attack {
			fact.Data[cloudflareCorrelationAttack] = true
		}
		fact.CollectedAt = f.CollectedAt
		out = append(out, fact)
	}
	return out, nil
}

func edgeFactString(f core.Fact, key string) string {
	value, _ := f.Data[key].(string)
	return value
}

func edgeFactTime(f core.Fact) time.Time {
	at, _ := time.Parse(time.RFC3339Nano, edgeFactString(f, "event_at"))
	return at
}
