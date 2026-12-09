package agents

import (
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestBlackboardTrapBundleCopiesHostParts(t *testing.T) {
	bb := NewBlackboard(BlackboardConfig{})
	in := &core.TrapBundle{
		ID:    "bundle_hosts",
		Traps: []core.IssuedTrap{{ID: "trap-a", TargetID: "web-a"}, {ID: "trap-b", TargetID: "web-b"}},
		Hosts: []core.TrapBundleHost{
			{ID: "web-a", TrapIDs: []string{"trap-a"}, Files: []core.TrapBundleFile{{Path: "/srv/app/.env.prod.bak"}}},
			{ID: "web-b", TrapIDs: []string{"trap-b"}, Files: []core.TrapBundleFile{{Path: "/srv/app/.env.prod.bak"}}},
		},
	}
	bb.SetDeceptionPlan(in, nil)
	in.Hosts[0].TrapIDs[0] = "changed"
	in.Hosts[1].Files[0].Path = "/changed"

	got := bb.TrapBundle()
	if got == nil || len(got.Hosts) != 2 || got.Hosts[0].TrapIDs[0] != "trap-a" || got.Hosts[1].Files[0].Path != "/srv/app/.env.prod.bak" {
		t.Fatalf("stored host parts changed with the caller's bundle: %+v", got)
	}
	got.Hosts[0].ID = "changed"
	got.Hosts[0].TrapIDs[0] = "changed"
	got.Hosts[1].Files[0].Path = "/changed"
	if again := bb.TrapBundle(); again.Hosts[0].ID != "web-a" || again.Hosts[0].TrapIDs[0] != "trap-a" || again.Hosts[1].Files[0].Path != "/srv/app/.env.prod.bak" {
		t.Fatalf("stored host parts changed through a returned copy: %+v", again.Hosts)
	}
}
