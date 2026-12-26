package app

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	gatherAttackers = 10 * time.Second // that go onto a list together
	blockFloodFor   = time.Hour
)

// attackerLists gathers the sources of attacks that come from too many of them for a look at each, and puts them onto one
// list for every attack.
type attackerLists struct {
	block  func(context.Context, containment.Attackers) (containment.AttackersBlocked, error)
	failed func(error)

	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup

	mu      sync.Mutex
	waiting map[string]*gathered // by attack, and why a person decides
}

type gathered struct {
	containment.Attackers
	sources map[netip.Prefix]bool
	busy    bool // a round for them is under way
}

func newAttackerLists(block func(context.Context, containment.Attackers) (containment.AttackersBlocked, error), failed func(error)) *attackerLists {
	l := &attackerLists{block: block, failed: failed, waiting: make(map[string]*gathered)}
	l.ctx, l.stop = context.WithCancel(context.Background())
	return l
}

// add takes one source. It does not wait for the server.
func (l *attackerLists) add(source string, a containment.Attackers) {
	addr, err := netip.ParseAddr(source)
	if err != nil {
		p, perr := core.ParseAddrOrPrefix(source)
		if perr != nil || !core.OneClient(p) {
			return
		}
		addr = p.Addr()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() != nil {
		return
	}
	id := core.AttackID(a.Server, a.Deed) + string(a.Ask)
	g := l.waiting[id]
	if g == nil {
		g = &gathered{Attackers: a, sources: make(map[netip.Prefix]bool)}
		l.waiting[id] = g
	}
	if len(g.sources) < containment.MaxEnforceSources {
		g.sources[core.ClientNetwork(addr)] = true
	}
	if !g.busy {
		g.busy = true
		l.wg.Go(func() { l.work(g) })
	}
}

// work puts what was gathered onto the list until nothing is left.
func (l *attackerLists) work(g *gathered) {
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(gatherAttackers):
		}
		l.mu.Lock()
		a, now := g.Attackers, g.sources
		if g.sources = make(map[netip.Prefix]bool); len(now) == 0 {
			g.busy = false
			l.mu.Unlock()
			return
		}
		l.mu.Unlock()
		a.Sources = slices.Collect(maps.Keys(now))
		out, err := l.block(l.ctx, a)
		if err != nil && l.ctx.Err() == nil {
			l.failed(err)
		}
		if out.Later {
			l.mu.Lock()
			maps.Copy(g.sources, now)
			l.mu.Unlock()
		}
	}
}

// close ends the work under way. What it began on a server ends by itself.
func (l *attackerLists) close() {
	l.mu.Lock()
	l.stop()
	l.mu.Unlock()
	l.wg.Wait()
}

// noteOverLimit takes an event for which KYUU was not woken, because too many like it came before.
func (s *AutoDefenseService) noteOverLimit(ev anomaly.AnomalyEvent) {
	deed := anomaly.DeedOf(ev.Category, ev.Signals)
	if deed == "" || !ev.SourceVerified || ev.SourceIP == "" || ev.AskFirst != "" || ev.Source == anomaly.SourceTrapExternal ||
		ev.Severity.Weight() < core.RiskHigh.Weight() {
		return
	}
	server, sure := s.wakeTarget(context.Background(), anomaly.AnomalyEvidenceBundle{Events: []anomaly.AnomalyEvent{ev}})
	if s.wayOf(context.Background(), server, []anomaly.AnomalyEvent{ev}) != "" {
		return
	}
	s.lists.add(ev.SourceIP, containment.Attackers{Server: server, Deed: deed, Severity: ev.Severity, Summary: ev.Summary, SourceRef: ev.ID, TTL: s.policy.DefaultTTL, Ask: askWhere(sure)})
}

// noteFlooder takes a client that is part of a flood.
func (s *AutoDefenseService) noteFlooder(ctx context.Context, f anomaly.Flooder) {
	server, sure := s.wakeTarget(ctx, anomaly.AnomalyEvidenceBundle{Events: []anomaly.AnomalyEvent{{
		TargetID: f.TargetID, Hostname: f.Hostname, Metadata: map[string]string{anomaly.MetaLogHost: f.LogHost},
	}}})
	if s.wayIn(ctx, server, cmp.Or(f.Hostname, f.LogHost), f.Through, f.Peer) != "" {
		return
	}
	s.lists.add(f.Client, containment.Attackers{Server: server, Deed: core.DeedFlood, Severity: core.RiskHigh, Summary: "Part of a flood of requests", TTL: blockFloodFor, Ask: askWhere(sure)})
}

// askWhere returns why a person decides when KYUU is not sure which server an attack is on.
func askWhere(sure bool) core.AskReason {
	if sure {
		return ""
	}
	return core.AskUnsureServer
}

// blockedBefore returns the sources whose blocks ran out in the last weeks, by core.ClientKey. Only the watcher of the logs
// asks for them.
func (s *AutoDefenseService) blockedBefore(ctx context.Context) (map[string]bool, error) {
	now := s.g.nowUTC()
	if s.blocked != nil && now.Sub(s.blockedAt) < time.Minute {
		return s.blocked, nil
	}
	recs, err := s.st.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementExpired, core.EnforcementRolledBack, core.EnforcementFailed}})
	if err != nil {
		return nil, err
	}
	blocked := make(map[string]bool)
	for source := range core.BlockedBefore(recs, now.Add(-core.RememberBlocks)) {
		if p, err := core.ParseAddrOrPrefix(source); err == nil {
			blocked[core.ClientKey(p.Addr().String())] = true
		}
	}
	s.blocked, s.blockedAt = blocked, now
	return blocked, nil
}
