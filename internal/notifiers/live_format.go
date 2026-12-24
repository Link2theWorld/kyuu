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
	risk := labelFn(liveRisk(f))
	if minimal || f == nil {
		out.Title = "KYUU notice"
		out.SummaryLines = []string{risk + " 1"}
		out.Fields = []RenderedField{{Name: "Counts", Value: out.SummaryLines[0], Inline: true}}
		lines := []string{out.Title, out.SummaryLines[0]}
		if f != nil {
			out.ShowCommands = []string{"View details locally: kyuu show " + safeFindingShowID(*f)}
			out.Fields = append(out.Fields, RenderedField{Name: "Local inspection", Value: out.ShowCommands[0]})
			lines = append(lines, out.ShowCommands...)
		}
		out.PlainText = strings.Join(lines, "\n")
		return
	}

	out.Title = CleanCopy(DefangURLsInText(f.Title))
	out.Fields = []RenderedField{{Name: "Host", Value: CleanCopy(f.Asset.Host), Inline: true}}
	if site, _ := f.Evidence["site"].(string); site != "" && site != f.Asset.Host {
		out.Fields = append(out.Fields, RenderedField{Name: "Site", Value: CleanCopy(site), Inline: true})
	}
	for _, n := range f.Remediation.Before {
		out.SummaryLines = append(out.SummaryLines, CleanCopy(n.Text))
	}
	out.ShowCommands = []string{"kyuu show " + safeFindingShowID(*f)}
	out.ActionsLine = out.ShowCommands[0]

	lines := []string{fmt.Sprintf("%s  %s", risk, out.Title)}
	for _, field := range out.Fields {
		lines = append(lines, field.Name+": "+field.Value)
	}
	if len(out.SummaryLines) > 0 {
		lines = append(append(lines, ""), out.SummaryLines...)
	}
	out.PlainText = strings.Join(append(lines, "Actions: "+out.ActionsLine), "\n")
}
