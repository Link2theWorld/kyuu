package ui_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestAuditSummaryFlagsStaleIntel(t *testing.T) {
	r := ui.NewRenderer(ui.Options{ColorMode: ui.ColorModePlain})
	report := core.AuditReport{
		GeneratedAt:    time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC),
		TargetsScanned: 1,
		IntelUpdatedAt: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
	}
	if got := r.RenderAuditSummary(report); !strings.Contains(got, "Intel 12 d old · kyuu intel sync") {
		t.Fatalf("stale intel not flagged:\n%s", got)
	}
	report.IntelUpdatedAt = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	if got := r.RenderAuditSummary(report); strings.Contains(got, "Intel ") {
		t.Fatalf("fresh intel flagged:\n%s", got)
	}
	report.IntelUpdatedAt = time.Time{}
	if got := r.RenderAuditSummary(report); strings.Contains(got, "Intel ") {
		t.Fatalf("unknown intel age flagged:\n%s", got)
	}
}
