package notifiers

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func incompleteReport(failed, unread int) *core.AuditReport {
	rep := &core.AuditReport{ID: "audit_1", GeneratedAt: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), TargetsScanned: 1}
	for i := range failed {
		rep.FailedSources = append(rep.FailedSources, core.SourceFailure{
			Kind: core.SourceKindTarget, ID: fmt.Sprintf("web-%d", i+1), Collector: "ssh",
			Error: "dial tcp 192.0.2.10:22: connection refused" + strings.Repeat(" while connecting", 10),
		})
	}
	for i := range unread {
		rep.Unread = append(rep.Unread, core.UnreadPart{TargetID: fmt.Sprintf("db-%d", i+1), Part: "firewall: needs root"})
	}
	return rep
}

func TestAuditMessageListsWhatWasNotChecked(t *testing.T) {
	render := func(rep *core.AuditReport, minimal bool) RenderedNotification {
		return FormatNotification(core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: rep}, minimal, TelegramLabel)
	}

	full := render(incompleteReport(1, 1), false)
	for _, text := range []string{full.PlainText, strings.Join(full.SummaryLines, "\n")} {
		if strings.Contains(text, "PASS") || strings.Contains(text, "No active findings") {
			t.Errorf("an incomplete audit reads as passed:\n%s", text)
		}
		for _, want := range []string{
			"No findings in what was checked",
			"Source failed · target web-1 · dial tcp 192.0.2.10:22: connection refused",
			"Not read · db-1 · firewall: needs root",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q in\n%s", want, text)
			}
		}
	}
	if full.DominantRisk != core.RiskNA {
		t.Errorf("dominant risk %q", full.DominantRisk)
	}

	// A message without details gives the counts only.
	minimal := render(incompleteReport(2, 3), true)
	if text := minimal.PlainText; strings.Contains(text, "PASS") || strings.Contains(text, "web-1") || strings.Contains(text, "db-1") ||
		!strings.Contains(text, "Sources failed 2 · Not read 3") {
		t.Errorf("minimal message:\n%s", text)
	}

	// Telegram refuses messages over 4096 characters.
	many := render(incompleteReport(40, 40), false).PlainText
	if utf8.RuneCountInString(many) > 4096 || !strings.Contains(many, "Source failed · +35") || !strings.Contains(many, "Not read · +35") {
		t.Errorf("%d characters:\n%s", utf8.RuneCountInString(many), many)
	}

	// Parts that were not read do not turn a pass into a failure.
	partly := render(incompleteReport(0, 1), false)
	if !strings.Contains(partly.PlainText, "PASS  No active findings") || !strings.Contains(partly.PlainText, "Not read · db-1") || partly.DominantRisk != core.RiskPass {
		t.Errorf("only unread parts:\n%s", partly.PlainText)
	}
}
