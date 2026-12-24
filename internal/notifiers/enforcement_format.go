package notifiers

import (
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Enforcement notice events.
const (
	EnforcementEventPending  = "pending"
	EnforcementEventExecuted = "executed"
	// EnforcementEventUndone: KYUU took back what it did by itself. Reason says why.
	EnforcementEventUndone = "undone"
)

func enforcementRisk(n *core.EnforcementNotice) core.RiskLevel {
	if n == nil || n.Severity == "" {
		return core.RiskHigh
	}
	return n.Severity
}

func formatEnforcement(out *RenderedNotification, n *core.EnforcementNotice, minimal bool, labelFn RiskLabelFunc) {
	undone := n != nil && n.Event == EnforcementEventUndone
	pending := n == nil || n.Event != EnforcementEventExecuted && !undone
	title := "KYUU approval needed"
	if undone {
		title = "KYUU action undone"
	} else if !pending {
		title = "KYUU action applied"
	}
	if minimal || n == nil {
		out.Title = title
		var rawID string
		var forbidden []string
		if n != nil {
			rawID = n.ActionID
			forbidden = []string{n.TargetID, n.Subject}
		}
		id := safeOpaqueID(rawID, "enforcement", forbidden...)
		showCmd := "View details locally: kyuu enforce list --active"
		if undone {
			showCmd = "View details locally: kyuu enforce list"
		} else if pending {
			showCmd = "View details locally: kyuu enforce list --pending · " + id
		}
		out.SummaryLines = []string{title}
		out.ShowCommands = []string{showCmd}
		out.Fields = []RenderedField{{Name: "Local inspection", Value: showCmd}}
		out.PlainText = strings.Join([]string{out.Title, showCmd}, "\n")
		return
	}

	kind := CleanCopy(n.Kind)
	subject := CleanCopy(core.SanitizeUntrustedText(n.Subject, 120))
	target := CleanCopy(firstNonEmpty(n.TargetID, "edge"))
	out.Title = TruncateRunes(fmt.Sprintf("%s · %s · %s", title, kind, subject), 150)

	id := CleanCopy(n.ActionID)
	expires := "None"
	if n.ExpiresAt != nil && !n.ExpiresAt.IsZero() {
		expires = n.ExpiresAt.UTC().Format(time.RFC3339)
	}
	out.Fields = []RenderedField{
		{Name: "Action", Value: kind, Inline: true},
		{Name: "Target", Value: target, Inline: true},
		{Name: "Subject", Value: subject},
		{Name: "Reason", Value: CleanCopy(core.SanitizeUntrustedText(n.Reason, 160))},
	}
	if n.Owner != nil {
		out.Fields = append(out.Fields, RenderedField{Name: "Address of the owner", Value: CleanCopy(core.SanitizeUntrustedText(n.Owner.Sign(), 160))})
	}
	if undone {
		out.ShowCommands = []string{"kyuu enforce list"}
	} else if pending {
		out.Fields = append(out.Fields, RenderedField{Name: "Approval expires", Value: expires, Inline: true})
		out.ShowCommands = []string{"kyuu enforce approve " + id, "kyuu enforce deny " + id}
	} else {
		out.Fields = append(out.Fields, RenderedField{Name: "Expires", Value: expires, Inline: true})
		out.ShowCommands = []string{"kyuu enforce rollback " + id}
	}
	if s := CleanCopy(DefangURLsInText(core.SanitizeUntrustedText(n.Summary, 200))); s != "" {
		out.SummaryLines = []string{s}
	}
	out.ActionsLine = strings.Join(out.ShowCommands, " · ")

	lines := []string{fmt.Sprintf("%s  %s", labelFn(enforcementRisk(n)), out.Title)}
	for _, f := range out.Fields {
		lines = append(lines, fmt.Sprintf("%s: %s", f.Name, f.Value))
	}
	if len(out.SummaryLines) > 0 {
		lines = append(lines, "", out.SummaryLines[0])
	}
	lines = append(lines, "Actions: "+out.ActionsLine)
	out.PlainText = strings.Join(lines, "\n")
}
