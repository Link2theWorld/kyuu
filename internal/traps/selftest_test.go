package traps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The event of an earlier self-test does not prove that this callback address works.
func TestSelfTestNeedsItsOwnEvent(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	trap := core.IssuedTrap{ID: "trap-1", TokenID: "tok-1", PluginID: PluginIDFakeEnv, Tier: core.TrapTierInternal, TargetID: "host-01", Host: "host-01", Active: true}
	if err := st.SaveTrap(ctx, trap); err != nil {
		t.Fatal(err)
	}
	receiver, err := NewReceiver(ReceiverConfig{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	works := httptest.NewServer(receiver)
	defer works.Close()
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()

	probe := func(base string) (SelfTestResult, error) {
		at := trap
		at.CallbackURL = base + "/canary/internal/" + trap.TokenID
		return RunSelfTest(ctx, nil, st, at, nil)
	}
	first, err := probe(works.URL)
	if err != nil || first.EventID == "" {
		t.Fatalf("receiver: %+v %v", first, err)
	}
	if res, err := probe(other.URL); err == nil {
		t.Errorf("a server that is no receiver passed: %+v", res)
	}
	if again, err := probe(works.URL); err != nil || again.EventID == first.EventID {
		t.Errorf("second probe of the receiver: %+v %v", again, err)
	}
}
