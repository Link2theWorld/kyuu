package app

import (
	"context"
	"io"
	"testing"
)

func TestRunDefendKeepsFindingsOutsideMission(t *testing.T) {
	host01 := demoFixtureTarget(t, "host-01")
	cfgPath, cfg := newPartialAuditConfig(t, host01, demoFixtureTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)

	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if len(findingsByHost(rep.Findings)["host-02"]) == 0 {
		t.Fatal("audit found nothing on host-02")
	}

	res, err := RunDefend(context.Background(), g, DefendOptions{
		Target:      host01.FixturePath,
		Mode:        "posture",
		AutoContain: "observe",
		Quiet:       true,
	})
	if err != nil {
		t.Fatalf("defend: %v", err)
	}
	if len(res.Report.Findings) == 0 {
		t.Fatal("mission produced no findings")
	}

	stored := storedFindings(t, cfg.Storage.DBPath)
	for _, f := range rep.Findings {
		got := stored[f.Fingerprint]
		if !got.Status.IsActive() {
			t.Errorf("audit finding %s %s on %s: status %s after defend", f.RuleID, f.ShortID(), f.Asset.Host, got.Status)
		}
	}
	for _, f := range res.Report.Findings {
		f.EnsureFingerprint("")
		if got, ok := stored[f.Fingerprint]; !ok || !got.Status.IsActive() {
			t.Errorf("mission finding %s %s: stored %v, status %s", f.RuleID, f.ShortID(), ok, got.Status)
		}
	}
}
