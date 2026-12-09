package zerotrust_test

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

var coverageNow = time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)

// l0OnlyFacts mirrors what `kyuu defend <ip>` collects without host access: a network probe only.
func l0OnlyFacts() []core.Fact {
	const tid = "edge-01"
	return []core.Fact{
		core.NewFact(core.CollectorTargetL0, tid, "host.meta", tid, map[string]any{
			"host_id": tid, "hostname": "edge-01.example.com", "public_ip": "203.0.113.10", "os_id": "unknown",
		}),
		core.NewFact(core.CollectorTargetL0, tid, "host.socket", "tcp:203.0.113.10:443:caddy", map[string]any{
			"proto": "tcp", "bind_address": "203.0.113.10", "port": 443, "process": "caddy", "service": "caddy",
			"external_verified": true,
		}),
		core.NewFact(core.CollectorTargetL0, tid, "external.exposure", "l0_external_probe:203.0.113.10", map[string]any{
			"public_ip": "203.0.113.10", "source": "l0_external_probe", "open_ports": []int{443},
		}),
	}
}

func lawByID(t *testing.T, zt core.ZeroTrustScore, id core.ZeroTrustLawID) core.ZeroTrustLawAssessment {
	t.Helper()
	for _, l := range zt.Laws {
		if l.ID == id {
			return l
		}
	}
	t.Fatalf("law %s missing from %+v", id, zt.Laws)
	return core.ZeroTrustLawAssessment{}
}

func TestZeroTrustNetworkProbeOnlyDoesNotPassHostLaws(t *testing.T) {
	eval := core.NewEvalContext(l0OnlyFacts(), nil, coverageNow)
	for name, zt := range map[string]core.ZeroTrustScore{
		"v0.1": zerotrust.EvaluateZeroTrust(eval, nil),
		"v2":   ztv2.EvaluateAllLaws(context.Background(), eval, nil),
	} {
		for _, id := range []core.ZeroTrustLawID{core.LawZT01, core.LawZT06} {
			l := lawByID(t, zt, id)
			if l.Status != core.ZTNotAssessed || l.Score != nil || l.Summary != zerotrust.NotAssessedLabel {
				t.Fatalf("%s %s with only a network probe = %s %q, want Not assessed", name, id, l.Status, l.Summary)
			}
		}
		zt02 := lawByID(t, zt, core.LawZT02)
		if zt02.Status != core.ZTPass || zt02.Summary != "No reachable management ports found" {
			t.Fatalf("%s ZT-02 = %s %q, want pass worded for a network probe", name, zt02.Status, zt02.Summary)
		}
		if zt.AssessedCount != 1 {
			t.Fatalf("%s assessed %d laws from a network probe, want 1 (%s)", name, zt.AssessedCount, zt.Summary())
		}
	}
}

func TestZeroTrustExternalVantageFlagExcludesHostInspection(t *testing.T) {
	f := core.NewFact("shodan", "edge-01", "host.socket", "tcp:203.0.113.10:22:sshd", map[string]any{
		"port": 22, "vantage": core.VantageExternal,
	})
	eval := core.NewEvalContext([]core.Fact{f}, nil, coverageNow)
	if core.HasHostInspection(eval) {
		t.Fatal("externally observed socket counted as host inspection")
	}
	if l := lawByID(t, zerotrust.EvaluateZeroTrust(eval, nil), core.LawZT01); l.Status != core.ZTNotAssessed {
		t.Fatalf("ZT-01 from external socket = %s, want Not assessed", l.Status)
	}
}

func TestZeroTrustHostInspectionWithoutContainerInventory(t *testing.T) {
	facts := []core.Fact{
		core.NewFact("ssh", "app-01", "host.meta", "app-01", map[string]any{"host_id": "app-01"}),
		core.NewFact("ssh", "app-01", "host.user", "deploy", map[string]any{"username": "deploy"}),
	}
	eval := core.NewEvalContext(facts, nil, coverageNow)
	zt := zerotrust.EvaluateZeroTrust(eval, nil)
	if l := lawByID(t, zt, core.LawZT01); l.Status != core.ZTPass {
		t.Fatalf("ZT-01 after a clean host inspection = %s %q, want pass", l.Status, l.Summary)
	}
	if l := lawByID(t, zt, core.LawZT06); l.Status != core.ZTNotAssessed {
		t.Fatalf("ZT-06 without a container inventory = %s %q, want Not assessed", l.Status, l.Summary)
	}
}

func TestZeroTrustEmptyContainerInventoryPasses(t *testing.T) {
	facts := []core.Fact{
		core.NewFact("docker_proxy", "app-01", core.FactKindContainerInventory, "docker_proxy", map[string]any{
			"source": "docker_proxy", "count": 0,
		}),
	}
	eval := core.NewEvalContext(facts, nil, coverageNow)
	for name, zt := range map[string]core.ZeroTrustScore{
		"v0.1": zerotrust.EvaluateZeroTrust(eval, nil),
		"v2":   ztv2.EvaluateAllLaws(context.Background(), eval, nil),
	} {
		l := lawByID(t, zt, core.LawZT06)
		if l.Status != core.ZTPass || l.Score == nil || *l.Score != 100 {
			t.Fatalf("%s ZT-06 with an empty inventory = %s %q, want pass", name, l.Status, l.Summary)
		}
	}
}
