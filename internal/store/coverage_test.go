package store

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestCoverageFollowsTheLastAuditRound(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	coverage := func() core.Coverage {
		t.Helper()
		cov, err := st.Coverage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return cov
	}
	due := func() bool {
		t.Helper()
		ok, err := st.FailedSourcesToNotify(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	replace := func(read []string, failed ...core.SourceFailure) {
		t.Helper()
		if err := st.ReplaceFailedSources(ctx, failed, read); err != nil {
			t.Fatal(err)
		}
	}

	if cov := coverage(); !reflect.DeepEqual(cov, core.Coverage{}) || due() {
		t.Fatalf("empty store: %+v", cov)
	}

	web := core.SourceFailure{Kind: core.SourceKindTarget, ID: "web-2", Collector: "ssh", Error: "connection refused"}
	corp := core.SourceFailure{Kind: core.SourceKindAD, ID: "corp", Collector: "ad", Error: "connection refused"}
	replace(nil, web)
	if cov := coverage(); !cov.Audited || !reflect.DeepEqual(cov.FailedSources, []core.SourceFailure{web}) || !due() {
		t.Fatalf("first failure: %+v", cov)
	}
	if err := st.MarkFailedSourcesNotified(ctx); err != nil {
		t.Fatal(err)
	}

	// The same source with another error is not news, a second source is.
	web.Error = "permission denied"
	replace(nil, web)
	if cov := coverage(); !reflect.DeepEqual(cov.FailedSources, []core.SourceFailure{web}) || due() {
		t.Fatalf("repeated failure: %+v", cov)
	}
	replace(nil, corp, web)
	if cov := coverage(); !reflect.DeepEqual(cov.FailedSources, []core.SourceFailure{corp, web}) || !due() {
		t.Fatalf("second source: %+v", cov)
	}

	meta := core.NewFact("ssh", "web-2", "host.meta", "meta", map[string]any{core.HostMetaUnread: []string{"firewall: needs root"}})
	if _, err := st.UpsertFacts(ctx, []core.Fact{meta}); err != nil {
		t.Fatal(err)
	}
	replace([]string{"web-2"})
	want := core.Coverage{Audited: true, Unread: []core.UnreadPart{{TargetID: "web-2", Part: "firewall: needs root"}}}
	if cov := coverage(); !reflect.DeepEqual(cov, want) || due() {
		t.Fatalf("recovered: %+v", cov)
	}
	replace(nil, web)
	if !due() {
		t.Fatal("a source that failed again after it recovered is not reported")
	}

	db := core.NewFact("ssh", "db-1", "host.meta", "meta", map[string]any{"hostname": "db-1"})
	if _, err := st.UpsertFacts(ctx, []core.Fact{db}); err != nil {
		t.Fatal(err)
	}
	for _, round := range []struct{ read, stale []string }{
		{[]string{"db-1"}, []string{"web-2"}},
		{nil, []string{"db-1", "web-2"}},
		{[]string{"db-1", "web-2"}, nil},
	} {
		replace(round.read)
		if got := coverage().Stale; !reflect.DeepEqual(got, round.stale) {
			t.Errorf("a round that read %v leaves %v stale, want %v", round.read, got, round.stale)
		}
	}
}
