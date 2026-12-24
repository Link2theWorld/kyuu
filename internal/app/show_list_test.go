package app

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The audit prints the ID of each finding and the commands that show the fixes. kyuu show without an ID lists all.
func TestAuditLeadsToTheFixes(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), demoFixtureTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	g.Program = "./kyuu"

	rep, err := RunAudit(ctx, g, AuditOptions{NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"./kyuu show " + rep.PushFindings[0].ShortID() + " --config " + cfgPath, "./kyuu show --config " + cfgPath}
	for _, f := range rep.PushFindings {
		want = append(want, f.ShortID())
	}
	requireText(t, "the audit", out.String(), want...)

	list := func() ([]core.Finding, error) {
		out.Reset()
		l, err := RunShowList(ctx, g)
		return l.Findings, err
	}
	listed, err := list()
	if err != nil || len(listed) != len(rep.Findings) {
		t.Fatalf("%d findings listed, want %d (%v)", len(listed), len(rep.Findings), err)
	}
	for _, f := range rep.Findings {
		requireText(t, "the list", out.String(), f.ShortID())
	}

	gone := listed[0].ShortID()
	if _, err := RunShow(ctx, g, ShowOptions{FindingID: gone, Accept: true, Expires: "24h"}); err != nil {
		t.Fatal(err)
	}
	if _, err := list(); err != nil || strings.Contains(out.String(), gone) {
		t.Errorf("an accepted finding is listed (%v):\n%s", err, out.String())
	}

	// The findings of a host that the next audit cannot read stay in the list, which says so and fails.
	cfg.Targets[1].FixturePath += "-missing"
	savePartialAuditConfig(t, cfgPath, &cfg)
	if _, err := RunAudit(ctx, g, AuditOptions{NoNotify: true, Quiet: true}); err == nil {
		t.Fatal("the audit misses a host and reports success")
	}
	listed, err = list()
	var partial *PartialAuditError
	if !errors.As(err, &partial) || len(listed) != len(rep.Findings)-1 {
		t.Errorf("%d findings listed, error %v", len(listed), err)
	}
	requireText(t, "the list", out.String(), "Source failed", "host-02")
}

// Without the host, "No active findings" would say more than the audit knows.
func TestNoFindingsOnlyInWhatWasChecked(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, missingTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var audit, list bytes.Buffer
	if _, err := RunAudit(context.Background(), partialAuditGlobals(cfgPath, &audit), AuditOptions{NoNotify: true}); err == nil {
		t.Error("the audit reports success")
	}
	if _, err := RunShowList(context.Background(), partialAuditGlobals(cfgPath, &list)); err == nil {
		t.Error("the list reports success")
	}
	for name, text := range map[string]string{"the audit": audit.String(), "the list": list.String()} {
		requireText(t, name, text, "Source failed · target host-01 · ", " No findings in what was checked\n")
	}
}

func TestFindingListBeforeTheFirstAudit(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	if _, err := RunShowList(context.Background(), partialAuditGlobals(cfgPath, &out)); err == nil || !strings.Contains(err.Error(), "run kyuu audit first") {
		t.Errorf("error %v, output:\n%s", err, out.String())
	}
}

func requireText(t *testing.T, name, text string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(text, s) {
			t.Errorf("%s lacks %q:\n%s", name, s, text)
		}
	}
}
