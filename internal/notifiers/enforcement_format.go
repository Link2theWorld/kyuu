package notifiers

import (
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func enforcementRisk(n *core.EnforcementNotice) core.RiskLevel {
	if n == nil || n.Severity == "" {
		return core.RiskHigh
	}
	return n.Severity
}

// enforcementVerbs begin the titles about each kind of action: to be decided, done, and undone.
var enforcementVerbs = map[string][3]string{
	"block_source":          {"Block", "Blocked", "Unblocked"},
	"block_sources":         {"Block", "Blocked", "Unblocked"},
	"restrict_service_port": {"Close", "Closed", "Reopened"},
	"rate_limit_port":       {"Limit requests to", "Limited requests to", "Lifted the limit on"},
	"block_oob_egress":      {"Stop connections to", "Stopped connections to", "Allowed connections to"},
	"waf_rule":              {"Add a website rule for", "Added a website rule for", "Removed the website rule for"},
	"disable_chat_ui_item":  {"Disable", "Disabled", "Enabled"},
	"block_gateway_key":     {"Disable the gateway key", "Disabled the gateway key", "Enabled the gateway key"},
}

func enforcementTitle(n *core.EnforcementNotice) string {
	verbs, ok := enforcementVerbs[n.Kind]
	if !ok {
		verbs = [3]string{"Carry out " + n.Kind + " on", "Carried out " + n.Kind + " on", "Undid " + n.Kind + " on"}
	}
	about, where := n.Subject, " on "+n.TargetID
	switch {
	case n.Count < 2:
	case n.Kind != "block_source" && n.Kind != "block_sources":
		about = firstOf(n)
	case n.Reason == string(core.AskNetworkRange):
		about = fmt.Sprintf("%d networks", n.Count)
	default:
		about = fmt.Sprintf("%d addresses", n.Count)
	}
	if n.TargetID == "" {
		where = ""
	}
	switch n.Event {
	case core.NoticeUndone:
		return verbs[2] + " " + about + where
	case core.NoticeExecuted:
		return verbs[1] + " " + about + where
	}
	return verbs[0] + " " + about + where + "?"
}

// firstOf names the first of those that a notice is about, and how many more there are.
func firstOf(n *core.EnforcementNotice) string {
	s := strings.Join(n.Subjects, ", ")
	if more := n.Count - len(n.Subjects); more > 0 {
		s += fmt.Sprintf(" and %d more", more)
	}
	return s
}

// enforcementStory says what the source did, and what is left to do when that worked.
func enforcementStory(n *core.EnforcementNotice) []string {
	who, lines := "It", []string(nil)
	if n.Count > 1 {
		who = "They"
	}
	switch {
	case n.Event == core.NoticeUndone:
		return []string{"Why: " + n.Reason}
	case n.Deed != "":
		lines = append(lines, who+" "+n.Deed.String()+".")
	case n.Summary != "" && n.Count < 2:
		lines = append(lines, n.Summary)
	}
	switch n.Deed {
	case core.DeedGotIn:
		lines = append(lines, "A block does not end the session. Sign the account out everywhere, change its password and keys, and look at what it did since.")
	case core.DeedSecretsTaken:
		lines = append(lines, "A block does not take them back. Replace the passwords and keys in these files.")
	case core.DeedFlood:
		if n.Event == core.NoticePending {
			lines = append(lines, "Do not approve this if you just shared a link that many people open.")
		}
	}
	return lines
}

func formatEnforcement(out *RenderedNotification, n *core.EnforcementNotice, minimal bool, labelFn RiskLabelFunc) {
	if minimal || n == nil {
		formatMinimalEnforcement(out, n)
		return
	}
	clean := func(s string, most int) string {
		return CleanCopy(DefangURLsInText(core.SanitizeUntrustedText(s, most)))
	}
	out.Title = TruncateRunes(clean(enforcementTitle(n), 200), 150)
	for _, s := range enforcementStory(n) {
		out.SummaryLines = append(out.SummaryLines, clean(s, 240))
	}

	field := func(name, value string) {
		out.Fields = append(out.Fields, RenderedField{Name: name, Value: clean(value, 300)})
	}
	if n.Count > 1 && (n.Kind == "block_source" || n.Kind == "block_sources") {
		field("Addresses", firstOf(n))
	}
	if why := core.AskReason(n.Reason).String(); why != "" && n.Event == core.NoticePending {
		if n.Owner != nil {
			why += ": " + n.Owner.Sign()
		}
		field("Why KYUU asks", why)
	} else if n.Owner != nil {
		field("Take care", n.Owner.Whose())
	}
	command := func(name, cmd string) {
		out.ShowCommands = append(out.ShowCommands, cmd)
		out.PlainText += "\n" + name + ": " + cmd
	}
	until := "Until"
	switch id := n.AnswerID(); {
	case n.Event == core.NoticeUndone:
		until = ""
		command("List", "kyuu enforce list")
	case n.Event == core.NoticeExecuted:
		if n.ActionID != "" {
			command("Undo", "kyuu enforce rollback "+n.ActionID)
		} else {
			command("List", "kyuu enforce list --active")
		}
		if n.Attack != "" {
			until = "New ones that do the same are blocked until"
			command("Stop that", "kyuu enforce deny "+n.Attack)
		}
	case id == "":
		until = "Waits until"
		command("List", "kyuu enforce list --pending")
	default:
		until = "Waits until"
		command("Approve", "kyuu enforce approve "+id)
		command("Deny", "kyuu enforce deny "+id)
		if n.Attack != "" && n.Attack != id {
			command("Approve for all that do the same", "kyuu enforce approve "+n.Attack)
		} else if n.Attack != "" {
			out.SummaryLines = append(out.SummaryLines, "The answer also holds for new addresses that do the same.")
		}
	}
	if until != "" && n.ExpiresAt != nil && !n.ExpiresAt.IsZero() {
		field(until, n.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	out.ActionsLine = strings.Join(out.ShowCommands, " · ")

	lines := []string{fmt.Sprintf("%s  %s", labelFn(enforcementRisk(n)), out.Title)}
	lines = append(lines, out.SummaryLines...)
	for _, f := range out.Fields {
		lines = append(lines, f.Name+": "+f.Value)
	}
	out.PlainText = strings.Join(lines, "\n") + out.PlainText
}

// Slack action IDs of the buttons under a request.
const (
	SlackActionEnforceApprove = "kyuu_enforce_approve"
	SlackActionEnforceDeny    = "kyuu_enforce_deny"
)

func enforcementButtons(n *core.EnforcementNotice) []map[string]any {
	if n == nil || n.Event != core.NoticePending || !core.IsEnforcementID(n.AnswerID()) {
		return nil
	}
	button := func(label, action string) map[string]any {
		return map[string]any{"type": "button", "text": map[string]any{"type": "plain_text", "text": label}, "action_id": action, "value": n.AnswerID()}
	}
	return []map[string]any{{"type": "actions", "elements": []map[string]any{
		button("Approve", SlackActionEnforceApprove), button("Deny", SlackActionEnforceDeny),
	}}}
}

// formatMinimalEnforcement leaves out what the notice is about.
func formatMinimalEnforcement(out *RenderedNotification, n *core.EnforcementNotice) {
	title, show := "KYUU approval needed", "View details locally: kyuu enforce list --pending"
	if n == nil {
		n = &core.EnforcementNotice{}
	}
	switch n.Event {
	case core.NoticeUndone:
		title, show = "KYUU action undone", "View details locally: kyuu enforce list"
	case core.NoticeExecuted:
		title, show = "KYUU action applied", "View details locally: kyuu enforce list --active"
	default:
		if id := n.AnswerID(); id != "" {
			show += " · " + safeOpaqueID(id, "enforcement", n.TargetID, n.Subject)
		}
	}
	out.Title = title
	out.SummaryLines = []string{title}
	out.ShowCommands = []string{show}
	out.Fields = []RenderedField{{Name: "Local inspection", Value: show}}
	out.PlainText = strings.Join([]string{title, show}, "\n")
}
