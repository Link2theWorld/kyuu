package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// An attack from many addresses is one message and one answer. The answer also holds for the addresses that come later,
// until somebody takes it back, and never for another kind of attack.
func TestOneAnswerForAnAttack(t *testing.T) {
	ctx, now := context.Background(), time.Date(2026, 4, 20, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	sink := &noticeRecorder{}
	board := newBlockBoard(clock, []core.Notifier{sink}, false, func(err error) { t.Error(err) })
	host := &recordingHostChannel{available: map[string]bool{"web-1": true}}
	rt, console, srv := newConsoleWith(t, []string{"web-1"}, core.EnforcementConfig{Mode: core.EnforcementModeApproveOnly},
		GlobalOptions{Now: clock}, enforcementOptions{Host: host, Notify: board.add})
	board.list, board.answer = rt.enforcer.List, rt.enforcer.Answer

	last := 0
	attack := func(deed core.Deed) core.EnforcementStatus {
		t.Helper()
		last++
		src := fmt.Sprintf("198.51.100.%d", last)
		out, err := rt.enforcer.ProcessDirect(ctx, containment.Candidate{
			Key: "block_source:web-1:" + src, Kind: containment.ActionBlockSource, TargetID: "web-1", Severity: core.RiskHigh, Source: "auto_defense",
			Summary: "Seen in the log", Confirmed: true, Deed: deed, Block: &containment.SourceBlockSpec{TargetID: "web-1", Source: src},
		}, time.Hour, "kyuu:auto-defense", "", false)
		if err != nil {
			t.Fatalf("%s: %+v, %v", src, out, err)
		}
		return out.Record.Status
	}
	told := func(want string) {
		t.Helper()
		board.round(ctx, false)
		var got []string
		for _, n := range sink.notices {
			got = append(got, fmt.Sprintf("%s %d", n.Event, max(n.Count, 1)))
		}
		if sink.notices = nil; strings.Join(got, ", ") != want {
			t.Fatalf("messages %q, want %q", got, want)
		}
	}
	click := func(verb string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/enforcement/"+core.AttackID("web-1", core.DeedPasswords)+"/"+verb, strings.NewReader("{}"))
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Kyuu-Action", "1")
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", verb, rr.Code, rr.Body)
		}
		console.Close() // waits for the rules
	}
	shows := func(requests, allowed int) {
		t.Helper()
		home, err := srv.Home(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, a := range home.Blocking.Attacks {
			if a.Deed == string(core.DeedPasswords) {
				got = a.Requests
			}
		}
		if got != requests || len(home.Blocking.Allowed) != allowed {
			t.Fatalf("%+v, want %d requests, %d allowed", home.Blocking, requests, allowed)
		}
	}
	is := func(got, want core.EnforcementStatus) {
		t.Helper()
		if got != want {
			t.Fatalf("%s, want %s", got, want)
		}
	}

	for range 3 {
		is(attack(core.DeedPasswords), core.EnforcementPending)
	}
	told("pending 3")
	is(attack(core.DeedPasswords), core.EnforcementPending)
	told("")
	now = now.Add(11 * time.Minute)
	told("pending 4")
	shows(4, 0)

	click("approve")
	told("executed 4")
	shows(0, 1)
	is(attack(core.DeedPasswords), core.EnforcementActive)
	is(attack(core.DeedProbes), core.EnforcementPending)
	if got := len(host.rules["web-1"]); got != 5 {
		t.Fatalf("%d rules on the server, want 5", got)
	}
	told("pending 1") // the new block belongs to the answer

	click("deny")
	shows(0, 0)
	is(attack(core.DeedPasswords), core.EnforcementPending)
	told("")
	if got := len(host.rules["web-1"]); got != 5 {
		t.Fatalf("%d rules on the server, want 5", got)
	}
}

// A message that did not arrive is sent again, to the channel that lacks it, and says what is true by then.
func TestBlockMessageIsSentAgain(t *testing.T) {
	ctx, now := context.Background(), time.Date(2026, 4, 20, 9, 0, 0, 0, time.UTC)
	fine, broken := &noticeRecorder{}, &flakyNotifier{fails: 1}
	failures := 0
	board := newBlockBoard(func() time.Time { return now }, []core.Notifier{fine, broken}, false, func(error) { failures++ })
	waiting := []core.EnforcementRecord{{ID: "enf_0123456789ab", Kind: "block_source", TargetID: "web-1", Subject: "198.51.100.7", Status: core.EnforcementPending}}
	board.list = func(context.Context, core.EnforcementFilter) ([]core.EnforcementRecord, error) { return waiting, nil }
	board.answer = func(context.Context, string) (*core.AttackAnswer, error) { return nil, nil }
	board.add(ctx, core.EnforcementNotice{Event: core.NoticePending, ActionID: "enf_0123456789ab", Kind: "block_source", TargetID: "web-1", Subject: "198.51.100.7"})
	board.round(ctx, false)
	board.round(ctx, false)
	if len(fine.notices) != 1 || len(broken.notices) != 0 || failures != 1 {
		t.Fatalf("%d and %d messages, %d failures", len(fine.notices), len(broken.notices), failures)
	}
	now = now.Add(time.Minute)
	board.round(ctx, false)
	if len(fine.notices) != 1 || len(broken.notices) != 1 {
		t.Fatalf("%d and %d messages", len(fine.notices), len(broken.notices))
	}
	waiting, broken.fails = nil, 1 // somebody answered
	board.add(ctx, core.EnforcementNotice{Event: core.NoticePending, ActionID: "enf_0123456789ab", Kind: "block_source", TargetID: "web-1", Subject: "198.51.100.7"})
	now = now.Add(time.Hour)
	board.round(ctx, false)
	if len(fine.notices) != 1 {
		t.Fatalf("a message about a request that is answered: %+v", fine.notices)
	}
	waiting = []core.EnforcementRecord{{ID: "enf_ba9876543210", Kind: "block_source", TargetID: "web-1", Subject: "198.51.100.8", Status: core.EnforcementRolledBack}}
	board.add(ctx, core.EnforcementNotice{Event: core.NoticeExecuted, Auto: true, ActionID: "enf_ba9876543210", Kind: "block_source", TargetID: "web-1", Subject: "198.51.100.8"})
	board.round(ctx, false)
	if len(fine.notices) != 1 {
		t.Fatalf("a message says that an address is blocked which was let go: %+v", fine.notices)
	}
}

// A question that no channel took before KYUU ended is asked at the next start, once, and not when somebody answered it.
func TestUntoldQuestionIsAskedAtTheNextStart(t *testing.T) {
	ctx, now := context.Background(), time.Date(2026, 4, 20, 9, 0, 0, 0, time.UTC)
	kept := keptState{}
	waiting := []core.EnforcementRecord{{ID: "enf_0123456789ab", Kind: "block_source", TargetID: "web-1", Subject: "198.51.100.7", Status: core.EnforcementPending}}
	start := func(channels ...core.Notifier) *blockBoard {
		b := newBlockBoard(func() time.Time { return now }, channels, false, nil)
		b.store = kept
		b.list = func(context.Context, core.EnforcementFilter) ([]core.EnforcementRecord, error) { return waiting, nil }
		b.answer = func(context.Context, string) (*core.AttackAnswer, error) { return nil, nil }
		return b
	}
	ask := func(b *blockBoard) {
		b.add(ctx, core.EnforcementNotice{Event: core.NoticePending, ActionID: "enf_0123456789ab", Kind: "block_source", TargetID: "web-1", Subject: "198.51.100.7"})
		b.round(ctx, false)
		b.round(ctx, true)
	}
	next := func(want int) {
		t.Helper()
		sink := &noticeRecorder{}
		b := start(sink)
		b.round(ctx, false)
		b.round(ctx, true)
		if len(sink.notices) != want || len(kept) != 0 {
			t.Fatalf("%d messages, want %d, kept %v", len(sink.notices), want, kept)
		}
	}
	ask(start(&flakyNotifier{fails: 9}))
	next(1)
	next(0)
	ask(start(&flakyNotifier{fails: 9}, &noticeRecorder{})) // one channel took it
	next(0)
	ask(start(&flakyNotifier{fails: 9}))
	waiting = nil // somebody answered on the page
	next(0)
}

type keptState map[string]string

func (k keptState) EnforcementState(_ context.Context, key string) (string, error) {
	return k[key], nil
}
func (k keptState) SetEnforcementState(_ context.Context, key, value string) error {
	if k[key] = value; value == "" {
		delete(k, key)
	}
	return nil
}

type flakyNotifier struct {
	noticeRecorder
	fails int
}

func (f *flakyNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	if f.fails > 0 {
		f.fails--
		return errors.New("connection refused")
	}
	return f.noticeRecorder.Notify(ctx, ev)
}
