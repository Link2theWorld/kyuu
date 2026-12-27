package notifiers

import (
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func liveRisk(f *core.Finding) core.RiskLevel {
	if f == nil || f.Severity == "" {
		return core.RiskMedium
	}
	return f.Severity
}

// formatLiveFinding is about something that the logs show, with what to do about it.
func formatLiveFinding(out *RenderedNotification, f *core.Finding, minimal bool, labelFn RiskLabelFunc) {
	l, risk := out.Lang, labelFn(liveRisk(f))
	if minimal || f == nil {
		out.Title = l.Say("live", nil)
		cmd := ""
		if f != nil {
			cmd = "kyuu show " + safeFindingShowID(*f)
		}
		formatCount(out, risk+" 1", cmd)
		return
	}

	title, _ := l.Alert(*f)
	out.Title = CleanCopy(DefangURLsInText(title))
	out.Fields = []RenderedField{{Name: l.Say("host", nil), Value: CleanCopy(f.Asset.Host), Inline: true}}
	if site, _ := f.Evidence["site"].(string); site != "" && site != f.Asset.Host {
		out.Fields = append(out.Fields, RenderedField{Name: l.Say("site", nil), Value: CleanCopy(site), Inline: true})
	}
	if request, _ := f.Evidence["request"].(string); request != "" {
		out.Fields = append(out.Fields, RenderedField{Name: l.Say("request", nil), Value: CleanCopy(core.SanitizeUntrustedText(DefangURLsInText(request), 200))})
	}
	for _, n := range f.Remediation.Before {
		out.SummaryLines = append(out.SummaryLines, CleanCopy(l.Note(n)))
	}
	out.ShowCommands = []string{"kyuu show " + safeFindingShowID(*f)}
	out.ActionsLine = out.ShowCommands[0]

	lines := []string{fmt.Sprintf("%s  %s", risk, out.Title)}
	for _, field := range out.Fields {
		lines = append(lines, l.Label(field.Name, field.Value))
	}
	if len(out.SummaryLines) > 0 {
		lines = append(append(lines, ""), out.SummaryLines...)
	}
	out.PlainText = strings.Join(append(lines, l.Label(out.ActionsLabel, out.ActionsLine)), "\n")
}
