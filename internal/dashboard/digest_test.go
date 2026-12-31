package dashboard_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

func digestOf(t *testing.T, cfg dashboard.Config, since time.Time, open []string) (dashboard.DigestFacts, []string) {
	t.Helper()
	srv, err := dashboard.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f, now, err := srv.Digest(context.Background(), since, fixedNow, open)
	if err != nil {
		t.Fatal(err)
	}
	return f, now
}

// A summary says that there is nothing new only when KYUU read everything.
func TestDigestOfWhatWasNotReadIsNotGoodNews(t *testing.T) {
	says := func(f dashboard.DigestFacts) (n int) {
		for _, l := range wording.Langs {
			none := l.Say("dlNone", wording.Vars{"n": "1"})
			_, none, _ = strings.Cut(none, "1")
			for _, names := range []bool{true, false} {
				text := strings.Join(append(f.Lines(l, time.UTC, names), f.Title(l)), "\n")
				if strings.Contains(text, l.Say("dgNone", nil)) || strings.Contains(text, none) {
					n++
				}
			}
		}
		return n
	}
	with := func(meta map[string]any) dashboard.Config {
		st := openEmptyStore(t)
		if _, err := st.UpsertFacts(context.Background(), hostFacts("web-1", meta)); err != nil {
			t.Fatal(err)
		}
		return consoleConfig(st, "web-1")
	}
	read := with(nil)
	stopped := with(nil)
	stopAudit(t, stopped.Store)
	for name, c := range map[string]struct {
		cfg  dashboard.Config
		good bool
	}{
		"read":              {read, true},
		"servers missed":    {missedConfig(t), false},
		"a part missed":     {with(map[string]any{core.HostMetaUnread: []string{"firewall: needs root (nft list ruleset)"}}), false},
		"the audit stopped": {stopped, false},
		"no audit yet":      {consoleConfig(openEmptyStore(t), "web-1"), false},
	} {
		f, _ := digestOf(t, c.cfg, fixedNow.Add(-24*time.Hour), nil)
		if n := says(f); c.good != (n == 2*len(wording.Langs)) || !c.good && n != 0 || c.good != (f.Tone() == "good") {
			t.Errorf("%s: %d of %d texts say that nothing is new, tone %q: %q", name, n, 2*len(wording.Langs), f.Tone(), f.Lines(wording.English, time.UTC, true))
		}
	}
	f, _ := digestOf(t, read, fixedNow.Add(-24*time.Hour), nil)
	if f.Off = 8 * time.Hour; f.Tone() == "good" {
		t.Error("a night in which KYUU was off gets the sign of a good one")
	}
	if title := f.Title(wording.Chinese); title != "小结：KYUU 停了 8 小时" {
		t.Errorf("after a night in which KYUU was off: %s", title)
	}
}

// KYUU reads of a login after it happened. The next summary counts it, also when the last one was made in between and
// somebody has dealt with it since, and no summary counts it twice.
func TestDigestCountsAFakeLoginOnce(t *testing.T) {
	st, chat := openEmptyStore(t), &stubChat{}
	since := fixedNow.Add(-12 * time.Hour)
	if err := st.SaveTrap(context.Background(), core.IssuedTrap{ID: "decoy", TokenID: "token", PluginID: traps.PluginIDLogin, Tier: core.TrapTierInternal, TargetID: "tokyo", Host: "tokyo", CreatedAt: since}); err != nil {
		t.Fatal(err)
	}
	use := func(id, ip string, at, noticed time.Time) {
		t.Helper()
		if err := st.RecordTrapEvent(context.Background(), core.TrapTriggerEvent{ID: id, TrapID: "decoy", TokenID: "token", Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, Host: "tokyo", SourceIP: ip, TriggeredAt: at,
			Headers: map[string]string{core.LoginSeenOnHeader: "paris", core.LoginNoticedHeader: noticed.Format(time.RFC3339Nano)}}); err != nil {
			t.Fatal(err)
		}
		chat.steps[dashboard.IntrusionID("tokyo", ip)] = dashboard.IntrusionProgress{Done: [4]bool{true, true, true, true}, UpdatedAt: noticed.Add(time.Minute)}
	}
	chat.steps = make(map[string]dashboard.IntrusionProgress)
	use("before", "203.0.113.8", since.Add(-time.Hour), since.Add(-59*time.Minute))
	use("late", "203.0.113.9", since.Add(-time.Minute), since.Add(time.Minute))
	f, _ := digestOf(t, dashboard.Config{Store: st, Chat: chat, Now: func() time.Time { return fixedNow }}, since, []string{})
	if f.DecoysUsed != 1 || f.Decoys != 0 || f.Unhandled() != 0 || len(f.Intrusions) != 1 || !slices.Equal(f.Intrusions[0].Servers, []string{"tokyo"}) {
		t.Errorf("%+v", f)
	}
}

// An intrusion comes first and stays until somebody deals with it. A block that waited in the last summary began since.
func TestDigestTellsOfIntrusionsAndBlocks(t *testing.T) {
	st, crit, _ := seedTestStore(t)
	for _, r := range []core.EnforcementRecord{
		{ID: "enf-1", Key: "block_source:198.51.100.77", Subject: "198.51.100.77", Status: core.EnforcementActive, CreatedAt: fixedNow.Add(-30 * time.Hour)},
		{ID: "enf-2", Key: "block_source:203.0.113.44", Subject: "203.0.113.44", Status: core.EnforcementPending, CreatedAt: fixedNow.Add(-time.Minute)},
	} {
		r.Kind, r.TargetID, r.Source, r.Candidate, r.UpdatedAt = "block_source", "host-02", "intrusion", `{"kind":"block_source"}`, r.CreatedAt
		if err := st.PutEnforcementRecord(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	cfg := dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }}
	f, now := digestOf(t, cfg, fixedNow.Add(-time.Second), []string{"enf-1"})
	if f.Unhandled() != 1 || f.Tone() != "intr" || f.Blocked != 1 || f.Waiting != 1 || f.NewNow != 1 || !slices.Contains(now, "enf-2") || !slices.Contains(now, crit.ShortID()) {
		t.Errorf("%+v, open now %v", f, now)
	}
	if f, _ := digestOf(t, cfg, fixedNow.Add(-time.Second), append(now, "enf-1")); f.Unhandled() != 1 || f.NewAlerts() != 0 || f.Open == 0 {
		t.Errorf("the next one: %+v", f)
	}
	for _, line := range append(f.Lines(wording.English, time.UTC, false), f.Title(wording.English)) {
		if strings.Contains(line, "host-0") || strings.Contains(line, "Redis") {
			t.Errorf("a message without details has %q", line)
		}
	}
}
