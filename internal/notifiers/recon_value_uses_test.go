package notifiers

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestFormatNotification_ReconValueUses(t *testing.T) {
	recon := sampleReconDigest()
	readAt := recon.WindowEnd.Add(-3 * time.Hour)
	recon.ValueUses = []core.ValueUseStat{
		{Route: "/.env", ValueKind: "postgres", ReadNetwork: "203.0.113.0/24", UseNetwork: "198.51.100.0/24", UseNetworks: 2, ReadAt: readAt, UsedAt: readAt.Add(82 * time.Second)},
		{Route: "/backup/", ValueKind: "backup", Depth: 1, ReadNetwork: "2001:db8:5::/48", UseNetwork: "2001:db8:5::/48", SameNetwork: true, UseNetworks: 1, UsedAt: recon.WindowEnd},
	}
	ev := core.NotificationEvent{Kind: core.NotifyReconDigest, Recon: recon}

	full := FormatNotification(ev, false, nil)
	for _, want := range []string{
		"Served values used later · Route · Value · Depth · Read by · Used by · Delay · Networks",
		"/.env · postgres · 0 · 203.0.113.0/24 · 198.51.100.0/24 · 1m22s · 2",
		"/backup/ · backup · 1 · 2001:db8:5::/48 · 2001:db8:5::/48 (same) · – · 1",
	} {
		if !strings.Contains(full.PlainText, want) {
			t.Errorf("recon text missing %q:\n%s", want, full.PlainText)
		}
	}
	if full.DominantRisk != core.RiskRecon || strings.Contains(full.PlainText, "!") {
		t.Errorf("value uses must stay recon-level copy: %v", full.DominantRisk)
	}

	minimal := FormatNotification(ev, true, nil)
	if len(minimal.SummaryLines) != 1 || !strings.HasSuffix(minimal.SummaryLines[0], " · 2 served values used") {
		t.Errorf("minimal summary = %q", minimal.SummaryLines)
	}
	if strings.Contains(minimal.PlainText, "203.0.113.0/24") {
		t.Error("minimal detail leaks networks")
	}
}
