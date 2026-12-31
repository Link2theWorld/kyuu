package notifiers

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	// DiscordColorIntrusion is error (#BA1A1A), reserved strictly for INTRUSION.
	DiscordColorIntrusion = 0xBA1A1A
	// DiscordColorWarning is warning (#8B5000), used for CRITICAL and HIGH.
	DiscordColorWarning = 0x8B5000

	// SlackColorIntrusion is error (#BA1A1A), reserved strictly for INTRUSION.
	SlackColorIntrusion = "#BA1A1A"
	// SlackColorWarning is warning (#8B5000), used for CRITICAL and HIGH.
	SlackColorWarning = "#8B5000"

	maxFindingTitleRunes = 72
	// maxCoverageLines caps the lines per kind in coverageLines, so a message fits the size limits of the channels.
	maxCoverageLines = 5
)

var (
	httpURLPattern    = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)
	pct100Pattern     = regexp.MustCompile(`(?i)100%\s*`)
	guaranteedPattern = regexp.MustCompile(`(?i)\bguaranteed\b\s*`)
	multiSpacePattern = regexp.MustCompile(`[ \t]{2,}`)
	ipLikePattern     = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
)

// RiskLabelFunc formats a core.RiskLevel label for a specific notification channel.
type RiskLabelFunc func(core.RiskLevel) string

// PlainRiskLabel returns the uppercase text label for a risk level.
func PlainRiskLabel(level core.RiskLevel) string {
	if level == "" {
		return string(core.RiskNA)
	}
	return string(level)
}

// TelegramLabel formats a risk level:
// INTRUSION 🟥 · CRITICAL 🟧 · HIGH 🟨 · PASS ✅; all others use text label only.
func TelegramLabel(level core.RiskLevel) string {
	switch level {
	case core.RiskIntrusion:
		return "🟥 INTRUSION"
	case core.RiskCritical:
		return "🟧 CRITICAL"
	case core.RiskHigh:
		return "🟨 HIGH"
	case core.RiskPass:
		return "✅ PASS"
	case core.RiskMedium:
		return "MEDIUM"
	case core.RiskLow:
		return "LOW"
	case core.RiskRecon:
		return "RECON"
	case core.RiskNA:
		return "N/A"
	default:
		return PlainRiskLabel(level)
	}
}

// EffectiveKind resolves NotificationEvent.Kind, inferring from non-nil payload pointers when omitted.
func EffectiveKind(ev core.NotificationEvent) core.NotificationKind {
	if ev.Kind != "" {
		return ev.Kind
	}
	switch {
	case ev.Intrusion != nil:
		return core.NotifyIntrusionAlert
	case ev.Recon != nil:
		return core.NotifyReconDigest
	case ev.Enforcement != nil:
		return core.NotifyEnforcement
	case ev.Finding != nil:
		return core.NotifyLiveFinding
	case ev.Upkeep != nil:
		return core.NotifyUpkeep
	case ev.Digest != nil:
		return core.NotifyDigest
	default:
		return core.NotifyAuditSummary
	}
}

// DominantRisk returns the highest active severity represented in ev for channel headers/colors.
func DominantRisk(ev core.NotificationEvent) core.RiskLevel {
	switch EffectiveKind(ev) {
	case core.NotifyIntrusionAlert:
		return core.RiskIntrusion
	case core.NotifyReconDigest:
		return core.RiskRecon
	case core.NotifyEnforcement:
		return enforcementRisk(ev.Enforcement)
	case core.NotifyLiveFinding:
		return liveRisk(ev.Finding)
	case core.NotifyUpkeep:
		return upkeepRisk(ev.Upkeep)
	case core.NotifyDigest:
		return core.RiskLow
	case core.NotifyAuditSummary:
		if ev.Report == nil {
			return core.RiskPass
		}
		if len(ev.Report.ActiveIntrusions) > 0 {
			return core.RiskIntrusion
		}
		src := ev.Report.PushFindings
		if len(src) == 0 {
			src = ev.Report.Findings
		}
		best := core.RiskPass
		hasActionable := false
		for _, f := range src {
			if !isCountableFinding(f) {
				continue
			}
			if !hasActionable || f.Severity.Weight() > best.Weight() {
				best = f.Severity
				hasActionable = true
			}
		}
		for _, f := range ev.Report.Findings {
			if isCountableFinding(f) && f.Severity == core.RiskIntrusion {
				return core.RiskIntrusion
			}
		}
		switch {
		case hasActionable:
			return best
		case len(ev.Report.FailedSources) > 0:
			return core.RiskNA
		default:
			return core.RiskPass
		}
	default:
		return core.RiskPass
	}
}

// NtfyPriority returns the ntfy Priority header value:
// INTRUSION: 5, CRITICAL: 4, HIGH & audit summary: 3, recon digest and daily summary: 2.
func NtfyPriority(ev core.NotificationEvent) string {
	if kind := EffectiveKind(ev); kind == core.NotifyReconDigest || kind == core.NotifyDigest {
		return "2"
	}
	switch DominantRisk(ev) {
	case core.RiskIntrusion:
		return "5"
	case core.RiskCritical:
		return "4"
	default:
		return "3"
	}
}

// EmailSubjectPrefix returns the bracketed email subject tag, in English
// [INTRUSION], [CRITICAL], [HIGH], [AUDIT], [RECON], [ENFORCE], or [NOTICE].
func EmailSubjectPrefix(ev core.NotificationEvent) string {
	l, tag := wording.Of(ev.Language), ""
	switch risk := DominantRisk(ev); {
	case EffectiveKind(ev) == core.NotifyEnforcement:
		tag = l.Say("tagBlock", nil)
	case slices.Contains([]core.NotificationKind{core.NotifyLiveFinding, core.NotifyUpkeep, core.NotifyDigest}, EffectiveKind(ev)):
		tag = l.Say("tagLive", nil)
	case risk == core.RiskIntrusion || risk == core.RiskCritical || risk == core.RiskHigh || risk == core.RiskRecon:
		tag = l.Level(risk)
	default:
		tag = l.Say("tagAudit", nil)
	}
	return "[" + tag + "]"
}

// DiscordColor returns the Discord embed sidebar color, or nil when no color bar applies.
func DiscordColor(ev core.NotificationEvent) *int {
	switch DominantRisk(ev) {
	case core.RiskIntrusion:
		c := DiscordColorIntrusion
		return &c
	case core.RiskCritical, core.RiskHigh:
		c := DiscordColorWarning
		return &c
	default:
		return nil
	}
}

// SlackColor returns the Slack attachment hex color bar, or "" when neutral (no color bar).
func SlackColor(ev core.NotificationEvent) string {
	switch DominantRisk(ev) {
	case core.RiskIntrusion:
		return SlackColorIntrusion
	case core.RiskCritical, core.RiskHigh:
		return SlackColorWarning
	default:
		return ""
	}
}

// CleanCopy enforces copy restraint: factual short phrases, zero '!', zero "100%" or "guaranteed".
func CleanCopy(s string) string {
	if s == "" {
		return ""
	}
	out := strings.ReplaceAll(s, "!", "")
	out = pct100Pattern.ReplaceAllString(out, "")
	out = guaranteedPattern.ReplaceAllString(out, "")
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSpace(multiSpacePattern.ReplaceAllString(line, " "))
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// TruncateRunes limits s to at most maxRunes characters.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

// EnsureDefangedURL idempotently neutralizes HTTP(S) decoy/callback URLs via core.DefangURL.
func EnsureDefangedURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "hxxp[://]") || strings.HasPrefix(lower, "hxxps[://]") {
		return trimmed
	}
	return core.DefangURL(trimmed)
}

// DefangURLsInText passes every embedded HTTP(S) URL in s through core.DefangURL.
func DefangURLsInText(s string) string {
	if s == "" {
		return ""
	}
	return httpURLPattern.ReplaceAllStringFunc(s, EnsureDefangedURL)
}

// RenderedField represents a key-value section for rich embeds or Block Kit cards.
type RenderedField struct {
	Name   string
	Value  string
	Inline bool
}

// RenderedFindingItem holds pre-sanitized per-finding display data for chat cards.
type RenderedFindingItem struct {
	Severity  core.RiskLevel
	Label     string
	Title     string
	Meta      string
	Do        string // what to do, in words
	Fix       string // the template of the fix
	History   string
	ShortID   string
	TicketURL string
}

// RenderedNotification holds channel-ready, sanitized notification fields and text.
type RenderedNotification struct {
	Lang          wording.Lang
	Kind          core.NotificationKind
	Minimal       bool
	DominantRisk  core.RiskLevel
	Title         string
	SubjectPrefix string
	EmailSubject  string
	NtfyPriority  string
	DiscordColor  *int
	SlackColor    string
	PlainText     string
	SummaryLines  []string
	Fields        []RenderedField
	Findings      []RenderedFindingItem
	ShowCommands  []string
	ActionsLabel  string
	ActionsLine   string
	Footer        string
}

// Next says what to do about the finding.
func (i RenderedFindingItem) Next() string { return firstNonEmpty(i.Do, i.Fix) }

// FormatNotification renders a NotificationEvent applying MinimalDetail redaction, URL defanging, and per-channel formatting rules.
func FormatNotification(ev core.NotificationEvent, channelMinimal bool, labelFn RiskLabelFunc) RenderedNotification {
	if labelFn == nil {
		labelFn = PlainRiskLabel
	}
	minimal := ev.MinimalDetail || channelMinimal
	kind := EffectiveKind(ev)
	if kind == core.NotifyDigest && ev.Digest != nil {
		ev.Language = ev.Digest.Language
	}
	prefix := EmailSubjectPrefix(ev)
	lang := wording.Of(ev.Language)
	inEnglish := labelFn
	labelFn = func(level core.RiskLevel) string {
		return strings.Replace(inEnglish(level), PlainRiskLabel(level), lang.Level(level), 1)
	}

	out := RenderedNotification{
		Lang:          lang,
		Kind:          kind,
		Minimal:       minimal,
		DominantRisk:  DominantRisk(ev),
		SubjectPrefix: prefix,
		NtfyPriority:  NtfyPriority(ev),
		DiscordColor:  DiscordColor(ev),
		SlackColor:    SlackColor(ev),
		ActionsLabel:  lang.Say("commands", nil),
	}

	switch kind {
	case core.NotifyIntrusionAlert:
		formatIntrusion(&out, ev.Intrusion, minimal, ev.Late, labelFn)
	case core.NotifyReconDigest:
		formatRecon(&out, ev.Recon, minimal, labelFn)
	case core.NotifyEnforcement:
		formatEnforcement(&out, ev.Enforcement, minimal, labelFn)
	case core.NotifyLiveFinding:
		formatLiveFinding(&out, ev.Finding, minimal, labelFn)
	case core.NotifyUpkeep:
		formatUpkeep(&out, ev.Upkeep, minimal, labelFn)
	case core.NotifyDigest:
		formatDigest(&out, ev.Digest, minimal)
	default:
		formatAuditSummary(&out, ev.Report, minimal, labelFn)
	}

	out.EmailSubject = strings.TrimSpace(out.SubjectPrefix + " " + out.Title)
	return out
}

// viewLocally says where the details of a message without them are.
func viewLocally(l wording.Lang, cmd string) string {
	return l.Say("locally", wording.Vars{"cmd": cmd})
}

func formatAuditSummary(out *RenderedNotification, report *core.AuditReport, minimal bool, labelFn RiskLabelFunc) {
	l := out.Lang
	zeroTrust := l.Say("zeroTrust", nil)
	if report == nil {
		out.Title = l.Say("audit", nil)
		out.SummaryLines = []string{zeroTrust + " " + l.Score(core.ZeroTrustScore{}), labelFn(core.RiskPass) + " 0"}
		out.PlainText = out.Title + "\n" + strings.Join(out.SummaryLines, "\n")
		return
	}

	score := CleanCopy(l.Score(report.ZeroTrust))
	ztSummary := zeroTrust + " " + score
	pushed := report.PushFindings
	if len(pushed) == 0 && len(report.Findings) > 0 {
		pushed = core.SelectTopPushFindings(report.Findings)
	}

	if minimal {
		out.Title = l.Say("audit", nil)
		countsLine := formatSeverityCounts(l, report, labelFn)
		out.SummaryLines = []string{ztSummary, countsLine}
		out.Fields = []RenderedField{
			{Name: zeroTrust, Value: score, Inline: true},
			{Name: l.Say("counts", nil), Value: countsLine, Inline: true},
		}
		seenIDs := make(map[string]bool)
		show := func(id string) {
			if !seenIDs[id] {
				seenIDs[id] = true
				out.ShowCommands = append(out.ShowCommands, viewLocally(l, "kyuu show "+id))
			}
		}
		for _, intr := range report.ActiveIntrusions {
			show(safeOpaqueID(intr.ID, "intrusion", intr.Trap.Host, intr.Event.Host, intr.Event.SourceIP, intr.Trap.Location))
		}
		for _, f := range pushed {
			show(safeFindingShowID(f))
		}
		if len(out.ShowCommands) == 0 {
			show(safeOpaqueID(report.ID, "audit"))
		}
		out.Fields = append(out.Fields, RenderedField{Name: l.Say("local", nil), Value: strings.Join(out.ShowCommands, "\n")})
		lines := append([]string{out.Title}, out.SummaryLines...)
		lines = append(lines, out.ShowCommands...)
		out.PlainText = strings.Join(lines, "\n")
		return
	}

	hostCount := report.TargetsScanned
	if hostCount <= 0 && len(report.TargetIDs) > 0 {
		hostCount = len(report.TargetIDs)
	}
	out.Title = l.Say("auditOf", wording.Vars{"n": hostCount, "date": formatDate(report.GeneratedAt)})

	unknown := l.Say("unknown", nil)
	var lines []string
	// Pin active intrusions first.
	for _, intr := range report.ActiveIntrusions {
		intrHost := CleanCopy(firstNonEmpty(intr.Trap.Host, intr.Event.Host, unknown))
		intrTitle := l.DecoyUsed(CleanCopy(DefangURLsInText(intr.Title)), intrHost)
		pinLine := fmt.Sprintf("%s  %s", labelFn(core.RiskIntrusion), intrTitle)
		if cb := firstNonEmpty(intr.Trap.DefangedURL, intr.Trap.CallbackURL); cb != "" {
			pinLine += " · " + EnsureDefangedURL(cb)
		}
		out.SummaryLines = append(out.SummaryLines, pinLine)
		lines = append(lines, pinLine)
	}

	state := append([]string{ztSummary}, coverageLines(l, report)...)
	if len(pushed) == 0 && len(report.ActiveIntrusions) == 0 {
		if len(report.FailedSources) > 0 {
			state = append(state, l.Say("noneChecked", nil))
		} else {
			state = append(state, labelFn(core.RiskPass)+"  "+l.Say("noneActive", nil))
		}
	}
	lines = append(append(lines, out.Title), state...)
	out.SummaryLines = append(out.SummaryLines, state...)

	if len(pushed) > 0 {
		lines = append(lines, "")
	}
	fix, issue := l.Say("fix", nil), l.Say("issue", nil)
	for _, f := range pushed {
		title, do := l.Alert(f)
		title = TruncateRunes(CleanCopy(DefangURLsInText(title)), maxFindingTitleRunes)
		if title == "" {
			title = CleanCopy(f.RuleID)
		}
		shortID := f.ShortID()
		host := CleanCopy(firstNonEmpty(f.Asset.Host, f.Asset.Name, f.Asset.ID, unknown))
		metaParts := []string{host, l.Reach(f.Reachability.Level), shortID}
		row := fmt.Sprintf("%s  %s · %s (%s)", labelFn(f.Severity), title, host, shortID)
		if flaw := vulnID(f); flaw != "" && !strings.Contains(title, flaw) {
			metaParts = append(metaParts, flaw)
			row += " · " + flaw
		}
		var histLabel string
		if f.HistoryDays != nil && *f.HistoryDays > 0 && *f.HistoryDays < 90 {
			histLabel = l.Say("history", wording.Vars{"n": *f.HistoryDays})
		}
		item := RenderedFindingItem{
			Severity:  f.Severity,
			Label:     labelFn(f.Severity),
			Title:     title,
			Meta:      strings.Join(metaParts, " · "),
			Do:        CleanCopy(do),
			Fix:       CleanCopy(f.Remediation.TemplateID),
			History:   histLabel,
			ShortID:   shortID,
			TicketURL: sanitizeTicketURL(f.TicketURL),
		}
		out.Findings = append(out.Findings, item)

		fieldVal := item.Meta
		if histLabel != "" {
			row += " · " + histLabel
			fieldVal += "\n" + histLabel
		}
		if next := item.Next(); next != "" {
			row += " · " + l.Label(fix, next)
			fieldVal += "\n" + fix + " · " + next
		}
		if item.TicketURL != "" {
			row += " · " + item.TicketURL
			fieldVal += "\n" + issue + " · " + item.TicketURL
		}
		lines = append(lines, row)
		out.Fields = append(out.Fields, RenderedField{Name: fmt.Sprintf("%s  %s", item.Label, item.Title), Value: fieldVal})
	}

	remaining := report.RemainingCount
	if remaining <= 0 && len(report.Findings) > len(pushed) {
		totalActionable := 0
		for _, f := range report.Findings {
			if isCountableFinding(f) {
				totalActionable++
			}
		}
		if totalActionable > len(pushed) {
			remaining = totalActionable - len(pushed)
		}
	}
	if remaining > 0 {
		remLine := fmt.Sprintf("+%d", remaining)
		lines = append(lines, remLine)
		out.Footer = remLine
	}

	out.PlainText = strings.Join(lines, "\n")
}

// vulnID names the known flaw that a finding is about.
func vulnID(f core.Finding) string {
	if f.Vuln == nil {
		return ""
	}
	return CleanCopy(core.SanitizeUntrustedText(firstNonEmpty(f.Vuln.CVE, f.Vuln.ID), 40))
}

func usedAt(l wording.Lang, alert *core.IntrusionAlert) string {
	ts := alert.Event.TriggeredAt
	if ts.IsZero() {
		ts = alert.CreatedAt
	}
	if ts.IsZero() {
		return l.Say("unknown", nil)
	}
	return core.ClockTime(ts)
}

// known returns the parts that KYUU could find out.
func known(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" || p == "Unknown" }), " · ")
}

// restOfBrief leaves out of the stored brief what the fields of the message say, see internal/traps/intel.go.
func restOfBrief(brief string) string {
	lines := slices.DeleteFunc(strings.Split(brief, "\n"), func(line string) bool {
		return line == "Networks using token: 1" || slices.ContainsFunc([]string{"Time: ", "Decoy: ", "Used by: ", "Credential: "}, func(label string) bool { return strings.HasPrefix(line, label) })
	})
	return strings.Join(lines, "\n")
}

func formatIntrusion(out *RenderedNotification, alert *core.IntrusionAlert, minimal, late bool, labelFn RiskLabelFunc) {
	l := out.Lang
	if minimal || alert == nil {
		out.Title = l.Say("intrusion", nil)
		countLine := labelFn(core.RiskIntrusion) + " 1"
		var rawID string
		var forbidden []string
		if alert != nil {
			rawID = alert.ID
			forbidden = []string{alert.Trap.Host, alert.Event.Host, alert.Event.SourceIP, alert.Trap.Location}
		}
		formatCount(out, countLine, "kyuu show "+safeOpaqueID(rawID, "intrusion", forbidden...))
		if late && alert != nil { // or it reads as if it happened just now
			when := RenderedField{Name: l.Say("time", nil), Value: usedAt(l, alert), Inline: true}
			out.Fields = append(out.Fields, when)
			out.PlainText += "\n" + l.Label(when.Name, when.Value)
		}
		return
	}

	unknown := l.Say("unknown", nil)
	host := CleanCopy(firstNonEmpty(alert.Trap.Host, alert.Event.Host, unknown))
	out.Title = l.DecoyUsed(CleanCopy(DefangURLsInText(alert.Title)), host)

	decoyParts := []string{}
	if alert.Trap.PluginID != "" {
		decoyParts = append(decoyParts, CleanCopy(alert.Trap.PluginID))
	}
	if alert.Trap.Location != "" {
		decoyParts = append(decoyParts, CleanCopy(DefangURLsInText(alert.Trap.Location)))
	}
	if cb := firstNonEmpty(alert.Trap.DefangedURL, alert.Trap.CallbackURL); cb != "" {
		decoyParts = append(decoyParts, EnsureDefangedURL(cb))
	}
	if alert.Event.RoutePath != "" {
		decoyParts = append(decoyParts, core.SanitizeUntrustedText(DefangURLsInText(alert.Event.RoutePath), 120))
	}
	decoyVal := unknown
	if len(decoyParts) > 0 {
		decoyVal = strings.Join(decoyParts, " · ")
	}

	srcIP := CleanCopy(firstNonEmpty(alert.Event.SourceIP, unknown))
	asnVal := known(CleanCopy(alert.Event.ASN), CleanCopy(alert.Event.Country))

	uaVal := unknown
	if strings.TrimSpace(alert.Event.UserAgent) != "" {
		uaVal = "`" + core.SanitizeUntrustedText(DefangURLsInText(alert.Event.UserAgent), 160) + "`"
	}

	credVal := CleanCopy(firstNonEmpty(
		core.SanitizeUntrustedText(alert.Event.CredentialUsed, 120),
		alert.Trap.CredentialHint,
		alert.Trap.TokenID,
		unknown,
	))

	// A fake login is known by its name alone, which goes nowhere.
	on, from := alert.Event.Headers[core.LoginSeenOnHeader], alert.Event.Headers[core.LoginFromServerHeader]
	if on != "" {
		decoyVal = l.Say("decoyLogin", wording.Vars{"host": CleanCopy(on)})
	}
	source := srcIP
	if from != "" {
		source += " · " + CleanCopy(from)
	}

	out.Fields = []RenderedField{
		{Name: l.Say("time", nil), Value: usedAt(l, alert), Inline: true},
		{Name: l.Say("host", nil), Value: host, Inline: true},
		{Name: l.Say("decoy", nil), Value: decoyVal},
		{Name: l.Say("sourceIP", nil), Value: source, Inline: true},
	}
	if asnVal != "" {
		out.Fields = append(out.Fields, RenderedField{Name: "ASN", Value: asnVal, Inline: true})
	}
	if on == "" {
		out.Fields = append(out.Fields, RenderedField{Name: l.Say("credential", nil), Value: credVal, Inline: true}, RenderedField{Name: "User-Agent", Value: uaVal})
		if strings.TrimSpace(alert.Event.RequestSummary) != "" {
			reqVal := "`" + core.SanitizeUntrustedText(DefangURLsInText(alert.Event.RequestSummary), 200) + "`"
			out.Fields = append(out.Fields, RenderedField{Name: l.Say("request", nil), Value: reqVal})
		}
	}

	brief := l.Brief(CleanCopy(DefangURLsInText(restOfBrief(alert.IntelBrief))))
	if brief != "" {
		out.SummaryLines = append(out.SummaryLines, brief)
	}
	aiBrief := CleanCopy(DefangURLsInText(alert.AIIntelBrief))
	if aiBrief != "" {
		out.SummaryLines = append(out.SummaryLines, "AI · "+aiBrief)
	}

	steps := l.Steps(alert.ResponseChecklist, host, srcIP)
	cleanActions := make([]string, 0, len(steps))
	for _, a := range steps {
		if ca := CleanCopy(DefangURLsInText(a)); ca != "" {
			cleanActions = append(cleanActions, ca)
		}
	}
	out.ActionsLabel = l.Say("actions", nil)
	out.ActionsLine = strings.Join(cleanActions, " · ")

	var lines []string
	lines = append(lines, fmt.Sprintf("%s  %s", labelFn(core.RiskIntrusion), out.Title))
	for _, f := range out.Fields {
		lines = append(lines, l.Label(f.Name, f.Value))
	}
	if len(out.SummaryLines) > 0 {
		lines = append(lines, "")
		lines = append(lines, out.SummaryLines...)
	}
	if out.ActionsLine != "" {
		lines = append(lines, l.Label(out.ActionsLabel, out.ActionsLine))
	}
	out.PlainText = strings.Join(lines, "\n")
}

// formatCount is a message without details: how many of what, and the command that shows them.
func formatCount(out *RenderedNotification, countLine, cmd string) {
	l := out.Lang
	lines := []string{out.Title, countLine}
	out.SummaryLines = []string{countLine}
	out.Fields = []RenderedField{{Name: l.Say("counts", nil), Value: countLine, Inline: true}}
	if cmd != "" {
		out.ShowCommands = []string{viewLocally(l, cmd)}
		out.Fields = append(out.Fields, RenderedField{Name: l.Say("local", nil), Value: out.ShowCommands[0]})
		lines = append(lines, out.ShowCommands...)
	}
	out.PlainText = strings.Join(lines, "\n")
}

func formatRecon(out *RenderedNotification, recon *core.ReconDigest, minimal bool, labelFn RiskLabelFunc) {
	l := out.Lang
	hits := 0
	var rawID string
	var end time.Time
	if recon != nil {
		hits = recon.TotalHits
		rawID = recon.ID
		end = recon.WindowEnd
	}
	out.Title = l.Say("recon", nil)
	if minimal || recon == nil {
		countLine := fmt.Sprintf("%s %d", labelFn(core.RiskRecon), hits)
		if recon != nil && len(recon.ValueUses) > 0 {
			countLine += " · " + l.Say("valuesUsed", wording.Vars{"n": len(recon.ValueUses)})
		}
		formatCount(out, countLine, "kyuu show "+safeOpaqueID(rawID, "recon"))
		return
	}

	out.Title += " · " + formatDate(end)
	totalLine := l.Say("totalHits", wording.Vars{"n": recon.TotalHits})
	out.SummaryLines = []string{totalLine}

	lines := []string{
		fmt.Sprintf("%s  %s", labelFn(core.RiskRecon), out.Title),
		totalLine,
	}

	if len(recon.ByASN) > 0 {
		lines = append(lines, l.Say("asnHead", nil))
		for _, row := range recon.ByASN {
			asn := CleanCopy(firstNonEmpty(row.ASN, l.Say("unknown", nil)))
			topPath := CleanCopy(core.SanitizeUntrustedText(DefangURLsInText(firstNonEmpty(row.TopPath, "/")), 80))
			delta := fmt.Sprintf("%+d", row.PrevWeekDelta)
			if row.PrevWeekDelta == 0 {
				delta = "0"
			}
			val := l.Say("asnHits", wording.Vars{"n": row.Hits, "path": topPath, "delta": delta})
			out.Fields = append(out.Fields, RenderedField{Name: asn, Value: val, Inline: true})
			lines = append(lines, fmt.Sprintf("%s · %d · %s · %s", asn, row.Hits, topPath, delta))
		}
	}
	if len(recon.ValueUses) > 0 {
		unknown := l.Say("unknownPart", nil)
		lines = append(lines, l.Say("usesHead", nil))
		for _, u := range recon.ValueUses {
			route := CleanCopy(core.SanitizeUntrustedText(DefangURLsInText(firstNonEmpty(u.Route, "/")), 80))
			kind := CleanCopy(firstNonEmpty(u.ValueKind, unknown))
			readBy := CleanCopy(firstNonEmpty(u.ReadNetwork, unknown))
			usedBy := CleanCopy(firstNonEmpty(u.UseNetwork, unknown))
			if u.SameNetwork {
				usedBy = l.Say("sameNetwork", wording.Vars{"network": usedBy})
			}
			delay := "–"
			if !u.ReadAt.IsZero() && !u.UsedAt.IsZero() {
				delay = ui.FormatDelay(u.UsedAt.Sub(u.ReadAt))
			}
			val := l.Say("useOf", wording.Vars{"kind": kind, "depth": u.Depth, "read": readBy, "use": usedBy, "delay": delay, "n": u.UseNetworks})
			out.Fields = append(out.Fields, RenderedField{Name: l.Say("valueUsed", wording.Vars{"route": route}), Value: val})
			lines = append(lines, fmt.Sprintf("%s · %s · %d · %s · %s · %s · %d", route, kind, u.Depth, readBy, usedBy, delay, u.UseNetworks))
		}
	}
	out.PlainText = strings.Join(lines, "\n")
}

// coverageLines lists what an audit did not check: the sources that failed, then the parts of hosts
// that were not read.
func coverageLines(l wording.Lang, report *core.AuditReport) []string {
	var lines []string
	list := func(key string, n int, line func(int) string) {
		name := l.Say(key, nil) + " · "
		for i := range min(n, maxCoverageLines) {
			lines = append(lines, name+line(i))
		}
		if n > maxCoverageLines {
			lines = append(lines, fmt.Sprintf("%s+%d", name, n-maxCoverageLines))
		}
	}
	list("sourceFailed", len(report.FailedSources), func(i int) string {
		return CleanCopy(DefangURLsInText(l.Failure(report.FailedSources[i])))
	})
	list("notRead", len(report.Unread), func(i int) string { return CleanCopy(l.Unread(report.Unread[i])) })
	return lines
}

func formatSeverityCounts(l wording.Lang, report *core.AuditReport, labelFn RiskLabelFunc) string {
	counts := make(map[string]int)
	if len(report.ActiveIntrusions) > 0 {
		counts[labelFn(core.RiskIntrusion)] += len(report.ActiveIntrusions)
	}
	src := report.Findings
	if len(src) == 0 {
		src = report.PushFindings
	}
	for _, f := range src {
		if !isCountableFinding(f) {
			continue
		}
		counts[labelFn(f.Severity)]++
	}
	order := []core.RiskLevel{
		core.RiskIntrusion,
		core.RiskCritical,
		core.RiskHigh,
		core.RiskMedium,
		core.RiskLow,
	}
	var parts []string
	for _, lvl := range order {
		label := labelFn(lvl)
		if counts[label] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", label, counts[label]))
			counts[label] = 0 // two levels may have one word
		}
	}
	if len(parts) == 0 && len(report.FailedSources) == 0 {
		parts = append(parts, labelFn(core.RiskPass)+" 0")
	}
	if n := len(report.FailedSources); n > 0 {
		parts = append(parts, l.Say("sourcesFailed", wording.Vars{"n": n}))
	}
	if n := len(report.Unread); n > 0 {
		parts = append(parts, l.Say("partsNotRead", wording.Vars{"n": n}))
	}
	return strings.Join(parts, " · ")
}

func isCountableFinding(f core.Finding) bool {
	switch f.Status {
	case core.StatusFixed, core.StatusAccepted, core.StatusAllowlisted:
		return false
	}
	switch f.Severity {
	case core.RiskPass, core.RiskNA, core.RiskRecon:
		return false
	}
	return true
}

func safeFindingShowID(f core.Finding) string {
	if isCleanShortID(f.Fingerprint, f.Asset.Host, f.Asset.Location) {
		if len(f.Fingerprint) > 8 {
			return f.Fingerprint[:8]
		}
		return f.Fingerprint
	}
	if isCleanShortID(f.ID, f.Asset.Host, f.Asset.Location) {
		if len(f.ID) > 8 {
			return f.ID[:8]
		}
		return f.ID
	}
	return core.ComputeFingerprint(f.RuleID, f.Asset.ID, f.ID)[:8]
}

func safeOpaqueID(rawID, kind string, forbidden ...string) string {
	if isCleanShortID(rawID, forbidden...) {
		if len(rawID) > 12 {
			return rawID[:8]
		}
		return rawID
	}
	return core.ComputeFingerprint("kyuu."+kind, rawID, strings.Join(forbidden, "|"))[:8]
}

func isCleanShortID(id string, forbidden ...string) bool {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return false
	}
	if strings.ContainsAny(trimmed, "/\\:@ \t\r\n") || ipLikePattern.MatchString(trimmed) {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, bad := range forbidden {
		b := strings.ToLower(strings.TrimSpace(bad))
		if b != "" && strings.Contains(lower, b) {
			return false
		}
	}
	return true
}

func sanitizeTicketURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "https://") && !strings.HasPrefix(trimmed, "http://") {
		return ""
	}
	if strings.ContainsAny(trimmed, " \t\r\n<>\"'") {
		return ""
	}
	return trimmed
}

// formatDate is by the clock of the computer that runs KYUU, as core.ClockTime is.
func formatDate(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Local().Format("2006-01-02")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
