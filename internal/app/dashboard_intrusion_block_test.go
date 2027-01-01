package app

import (
	"context"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// Even where KYUU may block by itself, the button on the page of an intrusion only asks, and two clicks ask once. The
// page has no button and no command against the address of the owner.
func TestBlockingAnIntrusionWaitsForAYes(t *testing.T) {
	ctx := context.Background()
	e := newChatTestEnv(t, core.EnforcementModeAuto, nil)
	x := e.home(t).Intrusions[0]
	if x.NoBlock != "" || x.Keep != "" || x.Block != "" {
		t.Fatalf("before: %+v", x)
	}
	for range 2 {
		if err := e.chat.BlockIntrusion(ctx, x.ID, "web:loopback"); err != nil {
			t.Fatal(err)
		}
	}
	home := e.home(t)
	x = home.Intrusions[0]
	if len(home.Actions) != 1 || home.Actions[0].Status != string(core.EnforcementPending) || x.Block != home.Actions[0].ID || x.Steps[1] {
		t.Fatalf("after two clicks: actions %+v, intrusion %+v", home.Actions, x)
	}
	if _, err := e.enf.enforcer.Approve(ctx, x.Block, "web:loopback", ""); err != nil {
		t.Fatal(err)
	}
	if x = e.home(t).Intrusions[0]; !x.Steps[1] {
		t.Errorf("the block is in effect, and the step is open: %+v", x)
	}

	// Where the server has no firewall tool, the page says so before anybody presses the button.
	bare := newChatTestEnv(t, core.EnforcementModeApproveOnly, nil)
	if err := bare.st.SetEnforcementState(ctx, "check:"+chatTestHost, `{"tried": "2026-07-01T00:00:00Z", "error": "kyuu-enforce refused list: `+containment.ErrNoFirewall.Error()+`"}`); err != nil {
		t.Fatal(err)
	}
	if x := bare.home(t).Intrusions[0]; x.NoBlock != dashboard.CodeNoTool {
		t.Errorf("no firewall tool: no_block = %q", x.NoBlock)
	}

	mine := newChatTestEnv(t, core.EnforcementModeAuto, nil)
	if _, err := mine.st.UpsertFacts(ctx, []core.Fact{core.NewFact("ssh", chatTestHost, "host.meta", chatTestHost, map[string]any{"os_id": "debian"})}); err != nil {
		t.Fatal(err)
	}
	if x := mine.home(t).Intrusions[0]; len(x.ByHand) != 4 || len(x.ByHand[1].Commands) == 0 {
		t.Fatalf("no command against the attacker: %+v", x)
	}
	if _, err := mine.enf.enforcer.AddOwner(ctx, chatTestAttacker, "web:loopback"); err != nil {
		t.Fatal(err)
	}
	if x := mine.home(t).Intrusions[0]; x.Keep != dashboard.KeepOwner || len(x.ByHand[1].Commands) != 0 || len(x.ByHand[0].Commands) == 0 {
		t.Errorf("the address of the owner: %+v", x)
	}
}
