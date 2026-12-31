package traps

import (
	"fmt"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestOneSourceCannotFillTheDiskOrThePhone(t *testing.T) {
	var p repeats
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	touch := func(tier core.TrapTier, source, path string, at time.Time) core.TrapTriggerEvent {
		return core.TrapTriggerEvent{TrapID: "t", Tier: tier, SourceIP: source, RoutePath: path, TriggeredAt: at}
	}
	kept := func(n int, ev func(i int) core.TrapTriggerEvent) (kept int) {
		for i := range n {
			if p.keep(ev(i)) {
				kept++
			}
		}
		return kept
	}
	if n := kept(500, func(int) core.TrapTriggerEvent { return touch(core.TrapTierExternal, "192.0.2.1", "/.env", now) }); n != 1 {
		t.Errorf("the same request counts %d times in a minute", n)
	}
	if n := kept(500, func(i int) core.TrapTriggerEvent {
		return touch(core.TrapTierExternal, "2001:db8::"+fmt.Sprint(i%9+1), fmt.Sprint("/", i), now)
	}); n != keptPerSource {
		t.Errorf("one network counts %d times in a minute", n)
	}
	if n := kept(3*keptPerMinute, func(i int) core.TrapTriggerEvent {
		return touch(core.TrapTierExternal, fmt.Sprintf("10.%d.%d.1", i/250, i%250), "/.env", now)
	}); n > keptPerMinute {
		t.Errorf("a crowd counts %d times in a minute", n)
	}
	if !p.keep(touch(core.TrapTierInternal, "203.0.113.5", "", now)) {
		t.Error("the crowd hid the use of a private decoy")
	}
	if !p.keep(touch(core.TrapTierExternal, "192.0.2.1", "/.env", now.Add(time.Minute))) {
		t.Error("a visit in the next minute does not count")
	}

	use := func(source string, at time.Time) bool { return p.alert(touch(core.TrapTierInternal, source, "", at)) }
	if !use("203.0.113.5", now) || use("203.0.113.5", now.Add(time.Minute)) || !use("203.0.113.6", now.Add(time.Minute)) || !use("203.0.113.5", now.Add(time.Hour)) {
		t.Error("a source has to alert once in an hour, and each source for itself")
	}
}
