package ui_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestRenderReconDigest_ValueUses(t *testing.T) {
	end := time.Date(2026, 12, 8, 23, 59, 0, 0, time.UTC)
	readAt := end.Add(-2 * time.Hour)
	uses := []core.ValueUseStat{
		{Route: "/.env", ValueKind: "openai", ReadNetwork: "203.0.113.0/24", UseNetwork: "192.0.2.0/24", UseNetworks: 2, ReadAt: readAt, UsedAt: readAt.Add(82 * time.Second)},
		{Route: "/backup/", ValueKind: "backup", Depth: 1, ReadNetwork: "2001:db8:5::/48", UseNetwork: "2001:db8:5::/48", SameNetwork: true, UseNetworks: 1, UsedAt: end},
	}
	plain := ui.NewRenderer(ui.Options{ColorMode: ui.ColorModePlain})

	onlyUses := plain.RenderReconDigest(core.ReconDigest{ID: "recon-uses", Severity: core.RiskRecon, WindowStart: end.Add(-24 * time.Hour), WindowEnd: end, ValueUses: uses})
	for _, want := range []string{
		"Served values used later",
		"Route", "Value", "Depth", "Read by", "Used by", "Delay", "Networks",
		"/.env", "openai", "203.0.113.0/24", "192.0.2.0/24", "1m22s",
		"2001:db8:5::/48 (same)",
	} {
		if !strings.Contains(onlyUses, want) {
			t.Errorf("value uses missing %q:\n%s", want, onlyUses)
		}
	}
	if strings.Contains(onlyUses, "No external decoy hits") {
		t.Errorf("digest with value uses reported no activity:\n%s", onlyUses)
	}
	if err := ui.ValidateCopy(onlyUses); err != nil {
		t.Error(err)
	}

	withASN := plain.RenderReconDigest(core.ReconDigest{
		ID: "recon-both", Severity: core.RiskRecon, WindowStart: end.Add(-24 * time.Hour), WindowEnd: end, TotalHits: 3,
		ByASN:     []core.ReconASNStat{{ASN: "AS64500", Hits: 3, TopPath: "/.env"}},
		ValueUses: uses,
	})
	if !strings.Contains(withASN, "AS64500") || !strings.Contains(withASN, "Served values used later") {
		t.Errorf("digest with hits and uses:\n%s", withASN)
	}

	for d, want := range map[time.Duration]string{
		time.Second:                  "1s",
		82 * time.Second:             "1m22s",
		14*time.Hour + 5*time.Minute: "14h05m",
		74 * time.Hour:               "3d02h",
	} {
		if got := ui.FormatDelay(d); got != want {
			t.Errorf("FormatDelay(%s) = %q, want %q", d, got, want)
		}
	}
}
