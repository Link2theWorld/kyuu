package agents

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// failingPlanner places the agent's drafts, plans no TrapBundle and says why.
type failingPlanner struct {
	*fixtureProviders
	calls int
}

func (p *failingPlanner) PlanDeception(_ context.Context, req DeceptionPlanRequest) (DeceptionPlanResult, error) {
	p.calls++
	return DeceptionPlanResult{Proposals: req.Proposals, PlanError: `traps: unknown plugin "env_canary"`}, nil
}

func TestMissionReportCarriesTrapPlanFailure(t *testing.T) {
	fp := newFixtureProviders(true)
	planner := &failingPlanner{fixtureProviders: fp}
	providers := fp.providers()
	providers.Deception = planner
	orch := NewOrchestrator(OrchestratorConfig{LLM: core.LLMConfig{NoLLM: true}, Providers: providers})
	rep, err := orch.RunMission(context.Background(), MissionRequest{
		Target: "ssh://deploy@203.0.113.42:2222",
		Now:    time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("RunMission: %v", err)
	}
	if planner.calls == 0 {
		t.Fatal("the mission never planned decoys")
	}
	if rep.TrapBundle != nil || rep.TrapBundleError != `traps: unknown plugin "env_canary"` {
		t.Fatalf("trap bundle %v, error %q", rep.TrapBundle, rep.TrapBundleError)
	}
	if len(rep.DecoyProposals) == 0 || rep.ForensicBundle == nil || rep.Containment == nil || !rep.Containment.Triggered {
		t.Fatal("the mission stopped at the failed trap plan")
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"trap_bundle_error":"traps: unknown plugin \"env_canary\""`) {
		t.Fatalf("mission JSON lacks the trap plan failure")
	}

	// A planned bundle leaves no failure behind.
	ok, err := NewOrchestrator(OrchestratorConfig{LLM: core.LLMConfig{NoLLM: true}, Providers: newFixtureProviders(true).providers()}).
		RunMission(context.Background(), MissionRequest{Target: "ssh://deploy@203.0.113.42:2222"})
	if err != nil {
		t.Fatalf("RunMission: %v", err)
	}
	raw, err = json.Marshal(ok)
	if err != nil {
		t.Fatal(err)
	}
	if ok.TrapBundle == nil || ok.TrapBundleError != "" || strings.Contains(string(raw), "trap_bundle_error") {
		t.Fatalf("trap bundle %v, error %q", ok.TrapBundle != nil, ok.TrapBundleError)
	}
}

func TestBlackboardDropsTrapPlanFailureOnceABundleIsPlanned(t *testing.T) {
	bb := NewBlackboard(BlackboardConfig{})
	bb.SetTrapBundleError("traps: first try failed")
	if got := bb.TrapBundleError(); got != "traps: first try failed" {
		t.Fatalf("TrapBundleError = %q", got)
	}
	bb.SetDeceptionPlan(&core.TrapBundle{ID: "bundle_0000000000000000"}, nil)
	if got := bb.TrapBundleError(); got != "" {
		t.Fatalf("TrapBundleError after a planned bundle = %q", got)
	}
	bb.SetTrapBundleError("traps: later try failed")
	bb.SetDeceptionPlan(nil, nil)
	if got := bb.TrapBundleError(); got != "" || bb.TrapBundle() == nil {
		t.Fatalf("a later failure replaced the planned bundle: %q", got)
	}
}
