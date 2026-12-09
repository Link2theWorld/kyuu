package agents

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// placingPlanner places its own decoys and records the agent's drafts.
type placingPlanner struct {
	*fixtureProviders
	placed []DecoyProposal
	drafts []DecoyProposal
}

func (p *placingPlanner) PlanDeception(_ context.Context, req DeceptionPlanRequest) (DeceptionPlanResult, error) {
	p.drafts = req.Proposals
	return DeceptionPlanResult{Proposals: p.placed}, nil
}

func TestMissionReportsTheProviderPlacementsNotTheDrafts(t *testing.T) {
	placed := DecoyProposal{
		ID:       "placed-01",
		PluginID: "trap.fake_env",
		Tier:     core.TrapTierInternal,
		TargetID: "web-a",
		Host:     "web-a",
		Location: "/home/deploy/.env.prod.bak",
		Reason:   "Legacy or privileged account exposure on host.",
	}
	for _, tc := range []struct {
		name   string
		placed []DecoyProposal
	}{
		{"one placement", []DecoyProposal{placed}},
		{"no placement", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := newFixtureProviders(false)
			planner := &placingPlanner{fixtureProviders: fp, placed: tc.placed}
			providers := fp.providers()
			providers.Deception = planner
			rep, err := NewOrchestrator(OrchestratorConfig{LLM: core.LLMConfig{NoLLM: true}, Providers: providers}).
				RunMission(context.Background(), MissionRequest{
					Target: "ssh://deploy@203.0.113.42:2222",
					Now:    time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
				})
			if err != nil {
				t.Fatalf("RunMission: %v", err)
			}
			if len(planner.drafts) == 0 {
				t.Fatal("the provider got no drafts")
			}
			if len(rep.DecoyProposals) != len(tc.placed) {
				t.Fatalf("mission reports %d decoys, provider placed %d: %+v", len(rep.DecoyProposals), len(tc.placed), rep.DecoyProposals)
			}
			for i, dp := range rep.DecoyProposals {
				if dp.ID != tc.placed[i].ID || dp.Location != tc.placed[i].Location {
					t.Fatalf("decoy %d = %+v", i, dp)
				}
			}
		})
	}
}

func TestDecoyDraftsUseRegisteredPluginsAndTargetPaths(t *testing.T) {
	reg := core.NewRegistry()
	if err := traps.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	local := "/home/operator/kyuu/demo/fixtures/host-01"
	target := TargetSpec{Raw: local, TargetID: "fixture-host-01", Kind: TargetKindFixture, LocalPath: local}
	for _, stack := range []StackFingerprint{
		{},
		{Frameworks: []string{"nextjs"}, ComposeDirs: []string{"/srv/checkout"}, ProxyPrefixes: []string{"/api/v1"}},
	} {
		drafts, _ := buildStackMatchedDecoys(target, stack, nil, "https://canary.example.com")
		if len(drafts) == 0 {
			t.Fatal("no drafts")
		}
		for _, d := range drafts {
			if _, ok := reg.TrapPlugin(d.PluginID); !ok {
				t.Fatalf("draft plugin %q is not registered", d.PluginID)
			}
			if strings.HasPrefix(d.Location, local) || strings.HasPrefix(d.RunbookPath, local) {
				t.Fatalf("draft %s is placed under the local fixture path: %s", d.PluginID, d.Location)
			}
		}
	}
}
