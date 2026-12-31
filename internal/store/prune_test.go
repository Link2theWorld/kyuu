package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func openEmpty(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// A short retention does not make a stranger of an attacker who comes back, and no block that is in effect is forgotten.
func TestPruneKeepsWhatCountsAgainstASource(t *testing.T) {
	st, now := openEmpty(t), time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for i, days := range []int{45, 26, 20, 3} {
		at := now.Add(-time.Duration(days) * 24 * time.Hour)
		end := at.Add(24 * time.Hour)
		if err := st.PutEnforcementRecord(t.Context(), core.EnforcementRecord{
			ID: fmt.Sprintf("act-%d", i), Key: "block_source||203.0.113.9", Kind: "block_source", Subject: "203.0.113.9",
			Status: core.EnforcementExpired, CreatedAt: at, UpdatedAt: end, ExpiresAt: &end,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.PruneRetention(t.Context(), 14, now); err != nil {
		t.Fatal(err)
	}
	left, err := st.ListEnforcementRecords(t.Context(), core.EnforcementFilter{})
	if err != nil || len(left) != 3 {
		t.Errorf("%d of the 3 blocks of the last 30 days are left, err=%v", len(left), err)
	}
}

// With a clock that is months ahead, no history is deleted: not after an audit has stored the wrong time either.
func TestHistoryOutlivesAWrongClock(t *testing.T) {
	st, now := openEmpty(t), time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	read := func(at time.Time) {
		t.Helper()
		if _, err := st.UpsertFacts(t.Context(), []core.Fact{{Collector: "ssh", TargetID: "web-1", Kind: "host.meta", Key: "meta", CollectedAt: at, Data: map[string]any{"at": at.String()}}}); err != nil {
			t.Fatal(err)
		}
	}
	read(now)
	for _, step := range []struct {
		name  string
		at    time.Time
		ahead bool
	}{
		{"a day later", now.Add(24 * time.Hour), false},
		{"200 days ahead", now.Add(200 * 24 * time.Hour), true},
		{"a day after that", now.Add(201 * 24 * time.Hour), true},
		{"the clock is right again", now.Add(2 * 24 * time.Hour), false},
		{"ahead once more", now.Add(500 * 24 * time.Hour), true},
		{"it goes on for a week, so KYUU was off", now.Add(507 * 24 * time.Hour), false},
	} {
		got, err := st.ClockAhead(t.Context(), 90, step.at)
		if err != nil || got != step.ahead {
			t.Errorf("%s: ahead = %v, err=%v", step.name, got, err)
		}
		read(step.at)
	}

	// Something was stored with the wrong time before anybody asked.
	st = openEmpty(t)
	read(now)
	ahead := now.Add(200 * 24 * time.Hour)
	if err := st.ClockJumped(t.Context(), 90, now, ahead); err != nil {
		t.Fatal(err)
	}
	read(ahead)
	if got, err := st.ClockAhead(t.Context(), 90, ahead); err != nil || !got {
		t.Errorf("after an audit with the wrong time: ahead = %v, err=%v", got, err)
	}
}

// Versions before 0.15 kept every event of Cloudflare.
func TestOldEdgeEventsGo(t *testing.T) {
	st, now := openEmpty(t), time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	facts := []core.Fact{{Collector: "ssh", TargetID: "web-1", Kind: "host.meta", Key: "meta", CollectedAt: now}}
	for i := range edgeEventsBatch + 7 {
		facts = append(facts, core.Fact{Collector: "cloudflare", TargetID: "cloudflare:z", Kind: "cloudflare.security_event", Key: fmt.Sprint(i), CollectedAt: now})
	}
	if _, err := st.UpsertFacts(t.Context(), facts); err != nil {
		t.Fatal(err)
	}
	if err := st.DropEdgeEvents(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left, err := st.ListFacts(t.Context(), "", ""); err != nil || len(left) != 1 || left[0].Kind != "host.meta" {
		t.Errorf("%d facts are left, err=%v", len(left), err)
	}
}
