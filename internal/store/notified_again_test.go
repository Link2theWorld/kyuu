package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The holes of a kernel stay one finding until its update. When a worse one appears in it, the owner hears of it. When the
// audit only reads more or less than before, they do not.
func TestAWorseHoleIsNewsAgain(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	audit := func(severity core.RiskLevel, cve string, kev bool) core.Finding {
		t.Helper()
		at = at.Add(time.Hour)
		found, err := st.UpsertScanFindings(ctx, []core.Finding{{
			ID: "kernel", Fingerprint: "kernel", RuleID: "nday.vuln_package", Module: "module-1-nday", Title: "linux", Severity: severity,
			Asset: core.Asset{Type: "package", ID: "web:pkg:linux", Host: "web", Scope: core.AssetScopeHost}, Vuln: &core.VulnIntel{ID: "DSA-1", CVE: cve, KEV: kev},
		}}, at)
		if err != nil || len(found) != 1 {
			t.Fatalf("%v, %d findings", err, len(found))
		}
		return found[0]
	}
	for i, step := range []struct {
		severity core.RiskLevel
		cve      string
		kev      bool
		want     core.FindingStatus
	}{
		{core.RiskLow, "CVE-2026-1", false, core.StatusNew},
		{core.RiskLow, "CVE-2026-1", false, core.StatusNotified},
		{core.RiskLow, "CVE-2026-2", false, core.StatusNotified},
		{core.RiskHigh, "CVE-2026-3", false, core.StatusNew},
		{core.RiskMedium, "CVE-2026-3", false, core.StatusNotified},
		{core.RiskHigh, "CVE-2026-3", false, core.StatusNotified},
		{core.RiskHigh, "CVE-2026-3", true, core.StatusNew},
	} {
		f := audit(step.severity, step.cve, step.kev)
		if f.Status != step.want {
			t.Errorf("audit %d: %s, want %s", i+1, f.Status, step.want)
		}
		if err := st.MarkFindingNotified(ctx, f.Fingerprint); err != nil {
			t.Fatal(err)
		}
	}
}

// Until there is an update, the owner can only wait for it, so they hear of it when it comes. A hole that KYUU no longer
// looks for is gone from the list, and not fixed.
func TestAnUpdateForAnOpenHoleIsNews(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	audit := func(dropped bool, findings ...core.Finding) []core.Finding {
		t.Helper()
		at = at.Add(time.Hour)
		found, err := st.UpsertRunFindings(ctx, findings, Run{Kind: RunAudit, Version: "1", Time: at, Dropped: func(core.Finding) bool { return dropped }})
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	kernel := func(open ...string) core.Finding {
		return core.Finding{
			ID: "kernel", Fingerprint: "kernel", RuleID: "nday.vuln_package", Module: "module-1-nday", Title: "linux", Severity: core.RiskHigh,
			Asset: core.Asset{Type: "package", ID: "web:pkg:linux", Host: "web", Scope: core.AssetScopeHost}, Vuln: &core.VulnIntel{ID: "DEBIAN-CVE-2026-1", CVE: "CVE-2026-1"},
			Evidence: map[string]any{"holes": []string{"CVE-2026-1"}, "open_holes": open},
		}
	}
	for i, step := range []struct {
		finding core.Finding
		want    core.FindingStatus
	}{{kernel("CVE-2026-1"), core.StatusNew}, {kernel("CVE-2026-1"), core.StatusNotified}, {kernel(), core.StatusNew}, {kernel(), core.StatusNotified}} {
		if found := audit(false, step.finding); found[0].Status != step.want {
			t.Errorf("audit %d: %s, want %s", i+1, found[0].Status, step.want)
		}
		if err := st.MarkFindingNotified(ctx, "kernel"); err != nil {
			t.Fatal(err)
		}
	}
	audit(true)
	if f, err := st.GetFinding(ctx, "kernel"); err == nil {
		t.Errorf("still there as %s", f.Status)
	}
}
