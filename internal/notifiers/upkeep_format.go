package notifiers

import (
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

func upkeepRisk(u *core.UpkeepNotice) core.RiskLevel {
	if u == nil || u.Test {
		return core.RiskLow
	}
	if u.Release != "" {
		if u.Security {
			return core.RiskHigh
		}
		return core.RiskLow
	}
	return core.RiskMedium
}

// formatUpkeep is about KYUU itself: a new version, a time it did not run, or a channel that is tried out.
func formatUpkeep(out *RenderedNotification, u *core.UpkeepNotice, minimal bool, labelFn RiskLabelFunc) {
	l := out.Lang
	if u != nil && u.Test {
		out.Title = l.Say("upkeepTest", nil)
		out.PlainText = out.Title
		return
	}
	risk := labelFn(upkeepRisk(u))
	if minimal || u == nil {
		out.Title = l.Say("live", nil)
		formatCount(out, risk+" 1", "")
		return
	}

	if u.Release != "" {
		key := "upkeepRelease"
		if u.Security {
			key = "upkeepSecurity"
		}
		out.Title = l.Say(key, wording.Vars{"v": CleanCopy(core.SanitizeUntrustedText(u.Release, 40))})
		// KYUU's own page is not defanged, like a ticket link.
		if link := sanitizeTicketURL(u.URL); link != "" {
			out.SummaryLines = []string{link}
		}
	} else {
		from, to := l.Say("unknown", nil), l.Say("unknown", nil)
		if !u.From.IsZero() {
			from = core.ClockTime(u.From)
		}
		if !u.To.IsZero() {
			to = core.ClockTime(u.To)
		}
		out.Title = l.Say("upkeepPause", wording.Vars{"from": from, "to": to})
		switch u.Why {
		case "crashed":
			out.SummaryLines = append(out.SummaryLines, l.Say("upkeepCrashed", nil))
		case "slept":
			out.SummaryLines = append(out.SummaryLines, l.Say("upkeepSlept", nil))
		}
		out.SummaryLines = append(out.SummaryLines, l.Say("upkeepNotWatched", nil))
	}

	lines := []string{fmt.Sprintf("%s  %s", risk, out.Title)}
	lines = append(lines, out.SummaryLines...)
	out.PlainText = strings.Join(lines, "\n")
}
