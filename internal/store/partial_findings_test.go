package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestUpsertPartialScanFindingsKeepsHeldBackFindings(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "partial.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk := func(rule, host string) core.Finding {
		f := core.Finding{
			RuleID:   rule,
			Module:   "test",
			Title:    rule + " · " + host,
			Severity: core.RiskHigh,
			Asset:    core.Asset{ID: host + ":" + rule, Host: host, Scope: core.AssetScopeHost},
		}
		f.EnsureFingerprint("")
		return f
	}
	up, down, downNotified := mk("R-A", "host-01"), mk("R-B", "host-02"), mk("R-C", "host-02")

	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if _, err := st.UpsertScanFindings(ctx, []core.Finding{up, down, downNotified}, t0); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkFindingNotified(ctx, downNotified.Fingerprint); err != nil {
		t.Fatal(err)
	}
	status := func(f core.Finding) core.FindingStatus {
		t.Helper()
		got, err := st.GetFinding(ctx, f.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		return got.Status
	}

	// host-02 was not collected: its findings keep their status; host-01's unseen finding is fixed.
	keep := func(f core.Finding) bool { return f.Asset.Host == "host-02" }
	if _, err := st.UpsertPartialScanFindings(ctx, nil, t0.Add(time.Hour), keep); err != nil {
		t.Fatal(err)
	}
	if got := status(up); got != core.StatusFixed {
		t.Errorf("collected host finding: %s, want fixed", got)
	}
	if got := status(down); got != core.StatusNew {
		t.Errorf("held back finding: %s, want new", got)
	}
	if got := status(downNotified); got != core.StatusNotified {
		t.Errorf("held back notified finding: %s, want notified", got)
	}

	// A nil keep behaves like UpsertScanFindings.
	if _, err := st.UpsertPartialScanFindings(ctx, nil, t0.Add(2*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if status(down) != core.StatusFixed || status(downNotified) != core.StatusFixed {
		t.Errorf("full scan kept unseen findings: %s, %s", status(down), status(downNotified))
	}
}

func TestRunsOnlyDecideWhatTheyLookFor(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "runs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mk := func(rule string) core.Finding {
		f := core.Finding{RuleID: rule, Module: "test", Title: rule, Severity: core.RiskHigh, Asset: core.Asset{ID: "web-1:" + rule, Host: "web-1", Scope: core.AssetScopeHost}}
		f.EnsureFingerprint("")
		return f
	}
	port, program, old := mk("port"), mk("program"), mk("old")
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	run := func(kind string, seen ...core.Finding) {
		t.Helper()
		now = now.Add(time.Hour)
		if _, err := st.UpsertRunFindings(ctx, seen, Run{Kind: kind, Time: now}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, active ...core.Finding) {
		t.Helper()
		got, err := st.ListFindings(ctx, FindingFilter{ActiveOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		var have, expect []string
		for _, f := range got {
			have = append(have, f.RuleID)
		}
		for _, f := range active {
			expect = append(expect, f.RuleID)
		}
		slices.Sort(have)
		slices.Sort(expect)
		if !slices.Equal(have, expect) {
			t.Errorf("%s: active %v, want %v", when, have, expect)
		}
	}

	// The findings of older versions have no record of the run. They count as those of an audit.
	run("", old)
	run(RunMission, port, program)
	want("a mission leaves what audits found", old, port, program)
	run(RunAudit, port)
	want("an audit leaves what missions found", port, program)
	if audited, err := st.ListFindings(ctx, FindingFilter{ActiveOnly: true, SeenByRun: RunAudit}); err != nil || len(audited) != 1 || audited[0].RuleID != "port" {
		t.Errorf("seen by an audit: %v, %v", audited, err)
	}
	run(RunAudit)
	want("an audit closes what an audit found", program)
	run(RunMission)
	want("a mission closes what a mission found")

	// What another kind of run could see as well is decided by either.
	now = now.Add(time.Hour)
	also := Run{Kind: RunMission, Time: now, Also: func(core.Finding) []string { return []string{RunAudit} }}
	if _, err := st.UpsertRunFindings(ctx, []core.Finding{port}, also); err != nil {
		t.Fatal(err)
	}
	if audited, err := st.ListFindings(ctx, FindingFilter{ActiveOnly: true, SeenByRun: RunAudit}); err != nil || len(audited) != 0 {
		t.Errorf("an audit did not see %v, %v", audited, err)
	}
	run(RunAudit)
	want("an audit closes what it could have found")
}

func TestTrackUnread(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "unread.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	parts := func(names ...string) (out []core.UnreadPart) {
		for _, n := range names {
			out = append(out, core.UnreadPart{TargetID: "web-1", Part: n})
		}
		return out
	}
	for i, tc := range []struct {
		kind   string
		unread []core.UnreadPart
		want   []Gap
	}{
		{RunAudit, parts("shadow"), []Gap{{Part: "shadow"}}},
		{RunAudit, parts("shadow", "sudoers"), []Gap{{Part: "shadow"}, {"sudoers", t0.Add(1 * time.Hour)}}},
		{RunAudit, parts("sudoers"), []Gap{{"sudoers", t0.Add(1 * time.Hour)}}},
		{RunMission, parts("sudoers"), []Gap{{Part: "sudoers"}}},
		{RunAudit, nil, nil},
		{RunAudit, parts("sudoers"), []Gap{{"sudoers", t0.Add(5 * time.Hour)}}},
	} {
		got, err := st.TrackUnread(ctx, tc.kind, []string{"web-1"}, tc.unread, t0.Add(time.Duration(i)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got["web-1"], tc.want) {
			t.Errorf("run %d: %v, want %v", i, got["web-1"], tc.want)
		}
	}
	if got, err := st.TrackUnread(ctx, RunAudit, []string{"db-1"}, nil, t0.Add(9*time.Hour)); err != nil || len(got) != 0 {
		t.Errorf("another server: %v, %v", got, err)
	}
	if got, err := st.TrackUnread(ctx, RunAudit, []string{"web-1"}, parts("sudoers"), t0.Add(10*time.Hour)); err != nil || got["web-1"][0].Since != t0.Add(5*time.Hour) {
		t.Errorf("after a round without web-1: %v, %v", got, err)
	}
}

func TestUncoveredTargets(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "uncovered.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
	var all []core.Finding
	for _, host := range []string{"web-1", "gone-1"} {
		f := core.Finding{RuleID: "port", Module: "test", Title: host, Severity: core.RiskHigh, Asset: core.Asset{ID: host, Host: host, Scope: core.AssetScopeHost}}
		f.EnsureFingerprint("")
		all = append(all, f)
	}
	if _, err := st.UpsertRunFindings(ctx, all, Run{Kind: RunAudit, Time: t0}); err != nil {
		t.Fatal(err)
	}
	hosts := func() (out []string) {
		t.Helper()
		found, err := st.ListFindings(ctx, FindingFilter{ActiveOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			out = append(out, f.Asset.Host)
		}
		slices.Sort(out)
		return out
	}
	uncovered := func(ids ...string) {
		t.Helper()
		if err := st.SetUncovered(ctx, ids); err != nil {
			t.Fatal(err)
		}
	}

	uncovered("gone-1")
	if got := hosts(); !slices.Equal(got, []string{"web-1"}) {
		t.Errorf("listed %v", got)
	}
	if err := st.SetTargetFailure(ctx, "gone-1", nil, true); err != nil {
		t.Fatal(err)
	}
	if got := hosts(); !slices.Equal(got, []string{"gone-1", "web-1"}) {
		t.Errorf("after a mission on gone-1: listed %v", got)
	}

	uncovered("gone-1")
	for _, tc := range []struct {
		days int
		left bool
	}{{89, true}, {91, false}} {
		if _, err := st.PruneRetention(ctx, 90, t0.Add(time.Duration(tc.days)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.GetFinding(ctx, all[1].Fingerprint); (err == nil) != tc.left {
			t.Errorf("after %d days: %v", tc.days, err)
		}
	}
	if _, err := st.GetFinding(ctx, all[0].Fingerprint); err != nil {
		t.Errorf("web-1: %v", err)
	}
}
