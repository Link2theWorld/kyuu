package traps

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

type phone struct {
	mu     sync.Mutex
	broken bool
	got    []string // addresses
}

func (p *phone) ID() string { return "phone" }
func (p *phone) Notify(_ context.Context, ev core.NotificationEvent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.broken {
		return errors.New("no answer")
	}
	p.got = append(p.got, ev.Intrusion.Event.SourceIP)
	return nil
}
func (p *phone) set(broken bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.broken = broken
}
func (p *phone) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	got := p.got
	p.got = nil
	return got
}

// An intrusion reaches each channel once, whatever fails meanwhile, also when KYUU ends before one works again.
func TestAnAlertGetsThroughOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kyuu.db")
	synctest.Test(t, func(t *testing.T) {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		one, two := &phone{}, &phone{}
		start := func() *Receiver {
			rec, err := NewReceiver(ReceiverConfig{Store: st, Notifiers: []core.Notifier{one, two}})
			if err != nil {
				t.Fatal(err)
			}
			return rec
		}
		trap := core.IssuedTrap{ID: "env", TokenID: "tok", Tier: core.TrapTierInternal, Host: "web-1", Active: true}
		use := func(rec *Receiver, ip string) {
			now := time.Now()
			rec.routeEvent(t.Context(), &trap, &core.TrapTriggerEvent{ID: newEventID("tok", ip, now), SourceIP: ip, TriggeredAt: now}, now, eventContext{})
		}
		expect := func(when string, p *phone, want ...string) {
			t.Helper()
			synctest.Wait()
			if got := p.take(); !slices.Equal(got, want) {
				t.Errorf("%s: %q, want %q", when, got, want)
			}
		}
		rec := start()

		two.set(true)
		use(rec, "203.0.113.1")
		expect("the one that works", one, "203.0.113.1")
		time.Sleep(time.Minute)
		two.set(false)
		time.Sleep(30 * time.Minute)
		rec.SendUnsent(t.Context())
		expect("the one that works, later", one)
		expect("the one that works again", two, "203.0.113.1")

		one.set(true)
		two.set(true)
		use(rec, "203.0.113.2")
		time.Sleep(15 * time.Minute)
		one.set(false)
		two.set(false)
		use(rec, "203.0.113.2")
		expect("the next use after nobody heard of the first", one, "203.0.113.2")
		expect("the next use after nobody heard of the first", two, "203.0.113.2")

		one.set(true)
		two.set(true)
		use(rec, "203.0.113.3")
		synctest.Wait()
		began := time.Now()
		rec.Close()
		if d := time.Since(began); d > time.Second {
			t.Errorf("the end waits %s for another try", d)
		}
		use(rec, "203.0.113.4") // a session that was open
		one.set(false)
		rec = start()
		rec.SendUnsent(t.Context())
		synctest.Wait()
		got := one.take()
		slices.Sort(got)
		if !slices.Equal(got, []string{"203.0.113.3", "203.0.113.4"}) {
			t.Errorf("after the start: %q", got)
		}
		time.Sleep(time.Hour)
		rec.SendUnsent(t.Context())
		expect("an hour later", one)
	})
}
