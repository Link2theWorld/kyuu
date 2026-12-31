package notifiers

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

func enforcementRisk(n *core.EnforcementNotice) core.RiskLevel {
	if n == nil || n.Severity == "" {
		return core.RiskHigh
	}
	return n.Severity
}

// noticeMark tells the texts of a title apart: to be decided, done, undone, and not possible.
func noticeMark(event string) string {
	switch event {
	case core.NoticeUndone:
		return "-"
	case core.NoticeExecuted:
		return "+"
	case core.NoticeUnable:
		return "!"
	}
	return "?"
}

var portNumber = regexp.MustCompile(`[:/](\d+)`)

func enforcementTitle(l wording.Lang, n *core.EnforcementNotice) string {
	on := n.TargetID
	if len(n.Servers) > 1 {
		on = l.List(n.Servers)
	}
	v := wording.Vars{"kind": n.Kind, "host": on, "where": ""}
	if on != "" {
		v["where"] = " on " + on
	} else {
		v["host"] = "Cloudflare" // where there is no server to name
	}
	kind := n.Kind
	if kind == "block_sources" {
		kind = "block_source"
	}
	if n.Decoy {
		kind = "decoy"
	}
	switch count := (wording.Vars{"n": n.Count}); {
	case n.Count < 2:
		v["x"] = subjectOf(l, n.Kind, n.Subject)
	case kind != "block_source":
		v["x"] = firstOf(l, n)
	case n.Reason == string(core.AskNetworkRange):
		v["x"] = l.Say("nNetworks", count)
	default:
		v["x"] = l.Say("nAddresses", count)
	}
	if title := l.Say(kind+noticeMark(n.Event), v); title != "" {
		return title
	}
	return l.Say("other"+noticeMark(n.Event), v)
}

// subjectOf is what an action is about. The titles say that a port is one, except in English: "redis:6379", "tcp/22(30/s)".
func subjectOf(l wording.Lang, kind, subject string) string {
	if m := portNumber.FindStringSubmatch(subject); m != nil && l != wording.English && (kind == "restrict_service_port" || kind == "rate_limit_port") {
		return m[1]
	}
	return subject
}

// firstOf names the first of those that a notice is about, and how many more there are.
func firstOf(l wording.Lang, n *core.EnforcementNotice) string {
	names := make([]string, len(n.Subjects))
	for i, s := range n.Subjects {
		names[i] = subjectOf(l, n.Kind, s)
	}
	list := l.List(names)
	if more := n.Count - len(n.Subjects); more > 0 {
		list = l.Say("andMore", wording.Vars{"list": list, "n": more})
	}
	return list
}

// enforcementStory says what the source did, and what is left to do when that worked.
func enforcementStory(l wording.Lang, n *core.EnforcementNotice) []string {
	if n.Event == core.NoticeUndone {
		return []string{l.Say("why", wording.Vars{"reason": undoneWhy(l, n)})}
	}
	if n.Event == core.NoticeUnable {
		return []string{l.Say("onlyLooks", nil), l.Say("turnOn", nil)}
	}
	if l != wording.English {
		what := l.Blocking("d:"+string(n.Deed), nil)
		if what == "" && n.Event == core.NoticeExecuted {
			what = l.Blocking("y:"+n.Reason, nil)
		}
		left := l.Blocking("l:"+string(n.Deed), nil)
		if n.Deed == core.DeedFlood && n.Event != core.NoticePending {
			left = ""
		}
		out := []string{what}
		if n.Decoy {
			out = append(out, l.Blocking("decoyCost", nil))
		}
		if n.Page != nil && n.Count < 2 {
			out = append(out, pageCost(l, n.Page)...)
		}
		return slices.DeleteFunc(append(out, left), func(s string) bool { return s == "" })
	}

	who, lines := "It", []string(nil)
	if n.Count > 1 {
		who = "They"
	}
	switch {
	case n.Deed != "":
		lines = append(lines, who+" "+n.Deed.String()+".")
	case n.Summary != "" && n.Count < 2:
		lines = append(lines, n.Summary)
	}
	if n.Decoy {
		lines = append(lines, l.Blocking("decoyCost", nil))
	}
	if n.Page != nil && n.Count < 2 {
		lines = append(lines, n.Page.Cost()...)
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

// pageCost says what a rule about one page does to its visitors, in the words of the console.
func pageCost(l wording.Lang, p *core.PageRule) []string {
	v := wording.Vars{"limit": p.Limit, "one_in": p.OneIn, "usual": p.Usual, "seen": p.Seen, "minutes": p.Minutes}
	out := []string{l.Blocking("p:"+p.Engine, v)}
	if p.Seen > 0 {
		out = append(out, l.Blocking("p:seen", v))
	}
	return append(out, l.Blocking("p:lasts", v))
}

// undoneWhy says why KYUU took an action back. The reason that KYUU stores is in English.
func undoneWhy(l wording.Lang, n *core.EnforcementNotice) string {
	why := l.Worse(n.Reason)
	if l == wording.English {
		return why
	}
	if why == n.Reason {
		why = ""
	}
	if why = wording.Join(l.Blocking("e:"+n.Ended, nil), why); why == "" {
		return n.Reason
	}
	return why
}

// ownerSign says whose address it is and how KYUU recognised it, or only how.
func ownerSign(l wording.Lang, o *core.Owner, whose bool) string {
	if l == wording.English {
		if whose {
			return o.Whose()
		}
		return o.Sign()
	}
	var of, seen string
	if whose {
		reason := core.AskOwnerAddress
		if o.How == core.SeenVisitors {
			reason = core.AskVisitorsAddress
		} else if o.Guess() {
			reason = core.AskMaybeOwner
		}
		of = l.Blocking("y:"+string(reason), nil)
	}
	if o.How == core.OwnerByKey || o.How == core.OwnerByConsole || o.How == core.SeenVisitors { // as in blocking.js
		seen = l.Blocking("lastSeen", wording.Vars{"time": noticeTime(o.LastSeen)})
	}
	return wording.Join(of, l.Blocking("h:"+o.How, wording.Vars{"server": o.Server}), o.Account, seen)
}

// noticeTime is by the clock of the computer that runs KYUU.
func noticeTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04 MST") }

func formatEnforcement(out *RenderedNotification, n *core.EnforcementNotice, minimal bool, labelFn RiskLabelFunc) {
	if minimal || n == nil {
		formatMinimalEnforcement(out, n)
		return
	}
	l := out.Lang
	clean := func(s string, most int) string {
		return CleanCopy(DefangURLsInText(core.SanitizeUntrustedText(s, most)))
	}
	out.Title = TruncateRunes(clean(enforcementTitle(l, n), 200), 150)
	for _, s := range enforcementStory(l, n) {
		out.SummaryLines = append(out.SummaryLines, clean(s, 240))
	}

	field := func(key, value string) {
		out.Fields = append(out.Fields, RenderedField{Name: l.Say(key, nil), Value: clean(value, 300)})
	}
	if n.Count > 1 && (n.Kind == "block_source" || n.Kind == "block_sources") {
		field("addresses", firstOf(l, n))
	}
	if len(n.Unable) > 0 {
		field("notOn", l.List(n.Unable))
	}
	if why := core.AskReason(n.Reason).String(); why != "" && n.Event == core.NoticePending {
		joint := ": "
		if l != wording.English {
			why, joint = l.Blocking("y:"+n.Reason, nil), " · "
		}
		if n.Owner != nil {
			why += joint + ownerSign(l, n.Owner, false)
		}
		field("whyAsk", why)
	} else if n.Owner != nil {
		field("takeCare", ownerSign(l, n.Owner, true))
	}
	command := func(key, cmd string) {
		out.ShowCommands = append(out.ShowCommands, cmd)
		out.PlainText += "\n" + l.Label(l.Say(key, nil), cmd)
	}
	until := "until"
	switch id := n.AnswerID(); {
	case n.Event == core.NoticeUndone, n.Event == core.NoticeUnable:
		until = ""
		command("list", "kyuu enforce list")
	case n.Event == core.NoticeExecuted:
		if n.ActionID != "" {
			command("undo", "kyuu enforce rollback "+n.ActionID)
		} else {
			command("list", "kyuu enforce list --active")
		}
		if n.Attack != "" {
			until = "newUntil"
			command("stop", "kyuu enforce deny "+n.Attack)
		}
	case id == "":
		until = "waitsUntil"
		command("list", "kyuu enforce list --pending")
	default:
		until = "waitsUntil"
		if n.OnPage {
			out.SummaryLines = append(out.SummaryLines, l.Say("onPage", nil))
		}
		command("approve", "kyuu enforce approve "+id)
		command("deny", "kyuu enforce deny "+id)
		if n.Attack != "" && n.Attack != id {
			command("approveAlike", "kyuu enforce approve "+n.Attack)
		} else if n.Attack != "" {
			out.SummaryLines = append(out.SummaryLines, l.Say("alsoNew", nil))
		}
	}
	if n.Event == core.NoticePending && n.HeldUntil != nil {
		field("heldUntil", noticeTime(*n.HeldUntil))
	}
	if until != "" && n.ExpiresAt != nil && !n.ExpiresAt.IsZero() {
		field(until, noticeTime(*n.ExpiresAt))
	}
	out.ActionsLine = strings.Join(out.ShowCommands, " · ")

	lines := []string{fmt.Sprintf("%s  %s", labelFn(enforcementRisk(n)), out.Title)}
	lines = append(lines, out.SummaryLines...)
	for _, f := range out.Fields {
		lines = append(lines, l.Label(f.Name, f.Value))
	}
	out.PlainText = strings.Join(lines, "\n") + out.PlainText
}

// Names of the buttons under a message, in Slack and Discord.
const (
	ActionEnforceApprove    = "kyuu_enforce_approve"
	ActionEnforceDeny       = "kyuu_enforce_deny"
	ActionCreateGitHubIssue = "kyuu_create_github_issue"
	ActionCreateLinearIssue = "kyuu_create_linear_issue"
	ActionCreateIssue       = "kyuu_create_issue"
	ActionApproveCFBlock    = "kyuu_approve_cf_block"
	ActionAllowlist         = "kyuu_allowlist"
)

func enforcementButtons(l wording.Lang, n *core.EnforcementNotice) []map[string]any {
	if n == nil || n.Event != core.NoticePending || !core.IsEnforcementID(n.AnswerID()) {
		return nil
	}
	button := func(label, action string) map[string]any {
		return map[string]any{"type": "button", "text": map[string]any{"type": "plain_text", "text": l.Say(label, nil)}, "action_id": action, "value": n.AnswerID()}
	}
	return []map[string]any{{"type": "actions", "elements": []map[string]any{
		button("approve", ActionEnforceApprove), button("deny", ActionEnforceDeny),
	}}}
}

// formatMinimalEnforcement leaves out what the notice is about.
func formatMinimalEnforcement(out *RenderedNotification, n *core.EnforcementNotice) {
	title, cmd := "needsYou", "kyuu enforce list --pending"
	if n == nil {
		n = &core.EnforcementNotice{}
	}
	switch n.Event {
	case core.NoticeUndone:
		title, cmd = "undone", "kyuu enforce list"
	case core.NoticeUnable:
		title, cmd = "unable", "kyuu enforce list"
	case core.NoticeExecuted:
		title, cmd = "applied", "kyuu enforce list --active"
	default:
		if id := n.AnswerID(); id != "" {
			cmd += " · " + safeOpaqueID(id, "enforcement", n.TargetID, n.Subject)
		}
	}
	out.Title = out.Lang.Say(title, nil)
	show := viewLocally(out.Lang, cmd)
	out.SummaryLines = []string{out.Title}
	out.ShowCommands = []string{show}
	out.Fields = []RenderedField{{Name: out.Lang.Say("local", nil), Value: show}}
	out.PlainText = strings.Join([]string{out.Title, show}, "\n")
}
