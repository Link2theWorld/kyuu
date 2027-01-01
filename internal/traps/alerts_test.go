package traps

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

type phone struct {
	mu     sync.Mutex
	broken bool
	silent atomic.Bool
	tried  int
	late   int
	got    []string // addresses
}

func (p *phone) ID() string { return "phone" }
func (p *phone) Notify(ctx context.Context, ev core.NotificationEvent) error {
	if p.silent.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tried++
	if ev.Late {
		p.late++
	}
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

		one.silent.Store(true)
		use(rec, "203.0.113.5")
		synctest.Wait()
		began = time.Now()
		rec.Close()
		if d := time.Since(began); d > 4*time.Second {
			t.Errorf("the end waits %s for a channel that does not answer", d)
		}
		one.silent.Store(false)
		rec = start()
		rec.SendUnsent(t.Context())
		expect("the channel did not answer until KYUU ended", one, "203.0.113.5")
	})
}

// A channel can take each message and answer with an error. It gets few of them, and an outage of a night costs no more than
// half as long again. What the owner has dealt with meanwhile is no news.
func TestAnAlertIsNotSentForEver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kyuu.db")
	synctest.Test(t, func(t *testing.T) {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		p, handled := &phone{broken: true}, false
		rec, err := NewReceiver(ReceiverConfig{Store: st, Notifiers: []core.Notifier{p}, Handled: func(core.IntrusionAlert) bool { return handled }})
		if err != nil {
			t.Fatal(err)
		}
		trap := core.IssuedTrap{ID: "env", TokenID: "tok", Tier: core.TrapTierInternal, Host: "web-1", Active: true}
		use := func(ip string) {
			now := time.Now()
			rec.routeEvent(t.Context(), &trap, &core.TrapTriggerEvent{ID: newEventID("tok", ip, now), SourceIP: ip, TriggeredAt: now}, now, eventContext{})
		}
		pass := func(d time.Duration) {
			for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Minute) {
				rec.SendUnsent(t.Context())
			}
			synctest.Wait()
		}
		use("203.0.113.1")
		pass(8 * 24 * time.Hour)
		if p.tried < 15 || p.tried > 25 || p.late == 0 || p.late == p.tried {
			t.Errorf("%d messages about one intrusion in a week, %d of them with the time", p.tried, p.late)
		}

		use("203.0.113.2")
		pass(8 * time.Hour)
		p.set(false)
		pass(4 * time.Hour)
		if got := p.take(); !slices.Equal(got, []string{"203.0.113.2"}) {
			t.Errorf("after a night without a channel: %q", got)
		}

		p.set(true)
		use("203.0.113.4")
		pass(8 * time.Hour)
		p.set(false)
		st.AlertsGetThrough(true) // the owner has set a channel that works
		pass(25 * time.Minute)
		if got := p.take(); !slices.Equal(got, []string{"203.0.113.4"}) {
			t.Errorf("soon after a new channel: %q", got)
		}

		p.set(true)
		use("203.0.113.3")
		pass(time.Hour)
		p.set(false)
		handled = true
		pass(24 * time.Hour)
		if got := p.take(); len(got) > 0 {
			t.Errorf("the owner has dealt with it: %q", got)
		}
	})
}
