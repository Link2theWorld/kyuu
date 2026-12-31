package traps

import (
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	keptPerSource  = 30   // touches of one source on record in a minute
	keptPerMinute  = 1000 // touches of public decoys on record in a minute
	alertAgain     = time.Hour
	alertsPerDecoy = 20 // in alertAgain, for a value that many sources have
)

// repeats keeps a source that touches the decoys over and over from filling the disk and the phone of the user.
type repeats struct {
	mu      sync.Mutex
	minute  int64
	sources map[string]int  // touches in the minute
	public  map[string]bool // source, decoy, and request in the minute
	alerts  map[string]map[string]time.Time
}

// keep reports whether ev counts. The same request of a source to a public decoy counts once in a minute.
func (p *repeats) keep(ev core.TrapTriggerEvent) bool {
	if ev.SelfTest {
		return true
	}
	source := core.ClientKey(ev.SourceIP)
	p.mu.Lock()
	defer p.mu.Unlock()
	if minute := ev.TriggeredAt.Unix() / 60; minute != p.minute || p.sources == nil {
		p.minute, p.sources, p.public = minute, make(map[string]int), make(map[string]bool)
	}
	if ev.Tier == core.TrapTierExternal {
		touch := strings.Join([]string{source, ev.TrapID, string(ev.Kind), ev.RoutePath, ev.RequestSummary, ev.CredentialUsed}, "\x00")
		if p.public[touch] || len(p.public) >= keptPerMinute {
			return false
		}
		if p.sources[source] < keptPerSource {
			p.public[touch] = true
		}
	}
	p.sources[source]++
	return p.sources[source] <= keptPerSource
}

// alert reports whether the use of a private decoy is news: the first of a source in an hour.
func (p *repeats) alert(ev core.TrapTriggerEvent) bool {
	source := core.ClientKey(ev.SourceIP)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.alerts == nil {
		p.alerts = make(map[string]map[string]time.Time)
	}
	decoy := ev.TrapID + "\x00" + ev.TokenID
	sent := p.alerts[decoy]
	for s, at := range sent {
		if d := ev.TriggeredAt.Sub(at); d >= alertAgain || d <= -alertAgain {
			delete(sent, s)
		}
	}
	if _, ok := sent[source]; ok || len(sent) >= alertsPerDecoy {
		return false
	}
	if sent == nil {
		sent = make(map[string]time.Time)
		p.alerts[decoy] = sent
	}
	sent[source] = ev.TriggeredAt
	return true
}
