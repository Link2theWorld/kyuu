package containment

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// visited records that visitors of a website come from an address.
func (h *enforceHarness) visited(addr string) {
	h.t.Helper()
	if err := h.store.SeeOwner(context.Background(), core.Owner{Address: core.ClientKey(addr), How: core.SeenVisitors, LastSeen: h.clock()}); err != nil {
		h.t.Fatal(err)
	}
}

// A proxy stands in front of the server, and its address is all that the log shows of the visitors and of a scanner.
func TestAddressOfVisitorsIsNotBlockedWithoutAPerson(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{Allow: []string{"block_source"}})
	h.visited("203.0.113.7")
	rep := h.process(seenInLog(blockCand("web-1", "203.0.113.7", true, true)))
	if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued || h.blocks("web-1", "203.0.113.7") || len(h.edge.applied) != 0 {
		t.Fatalf("%+v", rep)
	}
	rec := h.get(rep.Outcomes[0].Record.ID)
	if rec.Reason != "visitors_address" || len(h.notices) != 1 || !strings.HasPrefix(h.notices[0].Owner.Whose(), "visitors of a website") {
		t.Fatalf("%+v %+v", rec, h.notices)
	}
	if got, err := h.e.Approve(ctx, rec.ID, "cli:alice", "cli"); err != nil || got.Status != core.EnforcementActive || !h.blocks("web-1", "203.0.113.7") {
		t.Fatalf("%v %+v", err, got)
	}
	if h.minute(); !h.blocks("web-1", "203.0.113.7") {
		t.Fatal("KYUU took back what a person approved")
	}

	// KYUU blocked an address before it read who comes from there.
	early := h.block("web-1", "203.0.113.8", true)
	h.visited("203.0.113.8")
	h.minute()
	if got := h.get(early.ID); got.Status != core.EnforcementRolledBack || h.blocks("web-1", "203.0.113.8") || len(h.edge.revoked) != 1 || !got.Wrong() {
		t.Fatalf("%+v, edge %v", got, h.edge.revoked)
	}

	// The owner works from there too.
	h.visited("203.0.113.9")
	h.used("203.0.113.9")
	h.visited("203.0.113.10")
	for source, how := range map[string]string{"203.0.113.9": core.OwnerByConsole, "203.0.113.8/29": core.OwnerByConsole, "203.0.113.10": core.SeenVisitors} {
		rep := h.process(blockCand("web-1", source, true, true))
		if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued || h.get(rep.Outcomes[0].Record.ID).Owner.How != how {
			t.Fatalf("%s: %+v", source, rep)
		}
	}
}

// A limit counts by address: everybody behind a proxy would share one count.
func TestLimitLeavesOutWhatStandsForManyVisitors(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{Allow: []string{"block_source"}})
	h.visited("203.0.113.7")
	web := h.servers["web-1"]
	cloudflares := core.CloudflareNetworks[0].String()

	rep := h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true))
	if got := web.rules[rep.Outcomes[0].Record.ID].req.Allow; !slices.Equal(got, []string{"198.51.100.0/24"}) {
		t.Fatalf("a closed port stays open to %v", got)
	}
	limit := Candidate{
		Key: candidateKey(ActionRateLimitPort, "web-1", "443"), Kind: ActionRateLimitPort, TargetID: "web-1", Severity: core.RiskHigh, Source: "auto_defense",
		Confirmed: true, RateLimit: &RateLimitPortSpec{TargetID: "web-1", Port: 443, Proto: "tcp", RatePerSec: 20, Burst: 40},
	}
	out, err := h.e.ProcessDirect(ctx, limit, time.Hour, "", "", false)
	if err != nil || out.Event != EventExecuted {
		t.Fatalf("%v %+v", err, out)
	}
	allowed := func() []string { return web.rules[out.Record.ID].req.Allow }
	if got := allowed(); !slices.Contains(got, "203.0.113.7/32") || !slices.Contains(got, cloudflares) {
		t.Fatalf("the limit counts %v", got)
	}
	if rep := h.minute(); len(rep.Outcomes) != 0 {
		t.Fatalf("%+v", rep)
	}
	h.visited("2001:db8:5::1")
	if h.minute(); !slices.Contains(allowed(), "2001:db8:5::/64") || len(allowed()) > MaxEnforceAllows {
		t.Fatalf("%v", allowed())
	}

	// Whoever blocks the network of a proxy means the connections of the proxy too.
	out, err = h.e.ProcessDirect(ctx, blockCand("web-1", "203.0.113.0/26", true, false), time.Hour, "cli:alice", "", false)
	if err != nil || out.Event != EventExecuted || len(web.last[EnforceApply].Owners) != 0 {
		t.Fatalf("%v %+v, owners %v", err, out, web.last[EnforceApply].Owners)
	}
}

func TestAutomaticWAFRuleAgainstVisitorsAsks(t *testing.T) {
	h, _, _ := ownWAFHarness(t, nil)
	if err := h.store.SeeOwner(context.Background(), core.Owner{Address: "203.0.113.7", How: core.SeenVisitors, LastSeen: h.now}); err != nil {
		t.Fatal(err)
	}
	deploy := func(p cloudflare.WAFRulePredicate) WAFRuleDeployResult {
		t.Helper()
		res, err := h.ctrl.DeployWAFRule(context.Background(), WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
			Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: 2 * time.Hour, Predicate: p, Actor: cloudflare.AutoDefenseApproverID,
		}, Confirmed: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := deploy(cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.7"}}); res.Status != "queued_approval" || len(h.zone.live()) != 0 {
		t.Fatalf("%+v, %d rules", res, len(h.zone.live()))
	}
	// So does one for a network, which has other people in it.
	if res := deploy(cloudflare.WAFRulePredicate{SourceCIDRs: []string{"198.51.100.0/26"}}); res.Status != "queued_approval" || len(h.zone.live()) != 0 {
		t.Fatalf("%+v, %d rules", res, len(h.zone.live()))
	}
	// A rule against what somebody does also counts for those who come through the proxy.
	res := deploy(cloudflare.WAFRulePredicate{PathPrefixes: []string{"/old-admin"}})
	if _, err := h.ctrl.ApproveWAFRule(context.Background(), res.ActionID, "cli:operator", "cli"); err != nil {
		t.Fatal(err)
	}
	if live := h.zone.live(); len(live) != 1 || strings.Contains(live[0]["expression"].(string), "203.0.113.7") {
		t.Fatalf("%v", live)
	}
}
