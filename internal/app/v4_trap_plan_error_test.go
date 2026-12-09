package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// storedFindingsAndFacts audits targets and returns the active findings and the facts the audit stored.
func storedFindingsAndFacts(t *testing.T, targets ...core.TargetConfig) ([]core.Finding, []core.Fact) {
	t.Helper()
	var out bytes.Buffer
	cfg, _ := auditedTrapPlanConfig(t, &out, targets...)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	findings, err := st.ListFindings(context.Background(), store.FindingFilter{ActiveOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := st.ListFacts(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return findings, facts
}

func TestDefendShowsWhyNoTrapBundleWasPlanned(t *testing.T) {
	findings, facts := storedFindingsAndFacts(t, linuxFixtureHost(t, "web-a"))
	p := &V4DeceptionProvider{Clock: func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) }}
	target := agents.TargetSpec{Raw: "web-a", TargetID: "web-a", Host: "web-a"}
	res, err := p.PlanDeception(context.Background(), agents.DeceptionPlanRequest{
		Target:      target,
		Findings:    findings,
		Facts:       facts,
		CallbackURL: "ftp://canary.example.com",
	})
	if err != nil {
		t.Fatalf("PlanDeception: %v", err)
	}
	const planErr = `traps: invalid callback_url "ftp://canary.example.com" (must be http or https URL)`
	if res.Bundle != nil || len(res.Proposals) != 1 || res.Proposals[0].Location != "/srv/app/.env.prod.bak" || res.PlanError != planErr {
		t.Fatalf("bundle %v, proposals %+v, error %q", res.Bundle, res.Proposals, res.PlanError)
	}

	// Without findings on a host KYUU read from inside there is nothing to place, as kyuu trap plan says.
	for _, tc := range []struct {
		findings []core.Finding
		want     string
	}{
		{nil, "no active findings available for trap placement"},
		{[]core.Finding{{ID: "f-ext", RuleID: "zt02.public_ssh", Asset: core.Asset{Host: "203.0.113.10"}}}, "no active findings on host targets available for trap placement"},
	} {
		got, err := p.PlanDeception(context.Background(), agents.DeceptionPlanRequest{
			Target:      target,
			Findings:    tc.findings,
			CallbackURL: "https://canary.example.com",
		})
		if err != nil || got.Bundle != nil || len(got.Proposals) != 0 || got.PlanError != tc.want {
			t.Fatalf("PlanDeception: %v, bundle %v, proposals %+v, error %q", err, got.Bundle, got.Proposals, got.PlanError)
		}
	}

	rep := &agents.MissionReport{
		Target:          agents.TargetSpec{Raw: "web-a", TargetID: "web-a"},
		TrapBundleError: res.PlanError,
	}
	text := RenderDefendSummary(GlobalOptions{NoColor: true}, rep, false)
	if !strings.Contains(text, "\n Trap plan failed · "+planErr+"\n") {
		t.Fatalf("defend summary lacks the trap plan failure:\n%s", text)
	}
	if err := ui.ValidateCopy(text); err != nil {
		t.Fatalf("defend summary: %v", err)
	}
	var buf bytes.Buffer
	if err := writeIndentedJSON(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"trap_bundle_error": "traps: invalid callback_url \"ftp://canary.example.com\" (must be http or https URL)"`) {
		t.Fatalf("defend JSON lacks the trap plan failure:\n%s", buf.String())
	}

	// The reason is one line, whatever the planner said.
	rep.TrapBundleError = core.SourceErrorText("traps: target path \"/srv/app/.env\nTrap plan · forged\" is not canonical")
	text = RenderDefendSummary(GlobalOptions{NoColor: true}, rep, false)
	if strings.Contains(text, "\nTrap plan · forged") || !strings.Contains(text, " Trap plan failed · traps: target path \"/srv/app/.env Trap plan · forged\" is not canonical\n") {
		t.Fatalf("defend summary:\n%s", text)
	}
}
