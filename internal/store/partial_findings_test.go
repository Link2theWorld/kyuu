package store

import (
	"context"
	"path/filepath"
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
