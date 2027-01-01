package containment

import (
	"context"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Somebody always blocks: fail2ban stops only once KYUU can read the firewall there, and runs while KYUU only watches.
func TestKYUUTakesThePlaceOfFail2ban(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	web := h.servers["web-1"]
	web.fail2ban = Fail2banFree
	want := func(when, state string) {
		t.Helper()
		if h.minute(); web.fail2ban != state {
			t.Fatalf("%s: fail2ban is %q, want %q", when, web.fail2ban, state)
		}
	}
	want("nobody asked", Fail2banFree)
	if err := h.e.ReplaceFail2ban(ctx, "web-1"); err != nil {
		t.Fatal(err)
	}
	web.down = true
	want("the server does not answer", Fail2banFree)
	web.down = false
	want("KYUU can block", Fail2banStopped)

	if err := h.e.SetMode(ctx, ModeObserve, "test"); err != nil {
		t.Fatal(err)
	}
	want("KYUU only watches", Fail2banFree)
	if err := h.e.SetMode(ctx, ModeAuto, "test"); err != nil {
		t.Fatal(err)
	}
	want("KYUU blocks again", Fail2banStopped)
	web.fail2ban = Fail2banFree
	want("a person started it", Fail2banFree)

	web.fail2ban = Fail2banStopped
	web.lost = map[EnforceOp]bool{EnforceFail2banOn: false}
	if err := h.e.ReturnFail2ban(ctx, "web-1", "test"); err == nil {
		t.Error("the lost request is not reported")
	}
	want("the next check tries again", Fail2banFree)
}
