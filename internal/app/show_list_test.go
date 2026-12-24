package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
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

	out.Reset()
	listed, err := RunShowList(ctx, g)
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
	out.Reset()
	if _, err := RunShowList(ctx, g); err != nil || strings.Contains(out.String(), gone) {
		t.Errorf("an accepted finding is listed (%v):\n%s", err, out.String())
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
