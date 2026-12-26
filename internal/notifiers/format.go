package notifiers

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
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

// DefaultResponseActions lists the canonical intrusion response actions.
var DefaultResponseActions = []string{
	"Isolate host",
	"Block source",
	"Rotate credentials",
	"Review logins",
}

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
// INTRUSION: 5, CRITICAL: 4, HIGH & audit summary: 3, recon digest: 2.
func NtfyPriority(ev core.NotificationEvent) string {
	if EffectiveKind(ev) == core.NotifyReconDigest {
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

// EmailSubjectPrefix returns the bracketed email subject tag:
// [INTRUSION], [CRITICAL], [HIGH], [AUDIT], [RECON], [ENFORCE], or [NOTICE].
func EmailSubjectPrefix(ev core.NotificationEvent) string {
	if EffectiveKind(ev) == core.NotifyReconDigest {
		return "[RECON]"
	}
	if EffectiveKind(ev) == core.NotifyEnforcement {
		return "[ENFORCE]"
	}
	if EffectiveKind(ev) == core.NotifyLiveFinding {
		return "[NOTICE]"
	}
	switch DominantRisk(ev) {
	case core.RiskIntrusion:
		return "[INTRUSION]"
	case core.RiskCritical:
		return "[CRITICAL]"
	case core.RiskHigh:
		return "[HIGH]"
	default:
		return "[AUDIT]"
	}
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
	Fix       string
	History   string
	ShortID   string
	TicketURL string
}

// RenderedNotification holds channel-ready, sanitized notification fields and text.
type RenderedNotification struct {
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
	ActionsLine   string
	Footer        string
}

// FormatNotification renders a NotificationEvent applying MinimalDetail redaction, URL defanging, and per-channel formatting rules.
func FormatNotification(ev core.NotificationEvent, channelMinimal bool, labelFn RiskLabelFunc) RenderedNotification {
	if labelFn == nil {
		labelFn = PlainRiskLabel
	}
	minimal := ev.MinimalDetail || channelMinimal
	kind := EffectiveKind(ev)
	prefix := EmailSubjectPrefix(ev)

	out := RenderedNotification{
		Kind:          kind,
		Minimal:       minimal,
		DominantRisk:  DominantRisk(ev),
		SubjectPrefix: prefix,
		NtfyPriority:  NtfyPriority(ev),
		DiscordColor:  DiscordColor(ev),
		SlackColor:    SlackColor(ev),
	}

	switch kind {
	case core.NotifyIntrusionAlert:
		formatIntrusion(&out, ev.Intrusion, minimal, labelFn)
	case core.NotifyReconDigest:
		formatRecon(&out, ev.Recon, minimal, labelFn)
	case core.NotifyEnforcement:
		formatEnforcement(&out, ev.Enforcement, minimal, labelFn)
	case core.NotifyLiveFinding:
		formatLiveFinding(&out, ev.Finding, minimal, labelFn)
	default:
		formatAuditSummary(&out, ev.Report, minimal, labelFn)
	}

	out.EmailSubject = strings.TrimSpace(out.SubjectPrefix + " " + out.Title)
	return out
}

func formatAuditSummary(out *RenderedNotification, report *core.AuditReport, minimal bool, labelFn RiskLabelFunc) {
	if report == nil {
		out.Title = "KYUU audit summary"
		out.SummaryLines = []string{"Zero trust N/A · 0/6", labelFn(core.RiskPass) + " 0"}
		out.PlainText = out.Title + "\n" + strings.Join(out.SummaryLines, "\n")
		return
	}

	ztSummary := "Zero trust " + CleanCopy(report.ZeroTrust.Summary())
	pushed := report.PushFindings
	if len(pushed) == 0 && len(report.Findings) > 0 {
		pushed = core.SelectTopPushFindings(report.Findings)
	}

	if minimal {
		out.Title = "KYUU audit summary"
		countsLine := formatSeverityCounts(report, labelFn)
		out.SummaryLines = []string{ztSummary, countsLine}
		out.Fields = []RenderedField{
			{Name: "Zero trust", Value: CleanCopy(report.ZeroTrust.Summary()), Inline: true},
			{Name: "Counts", Value: countsLine, Inline: true},
		}
		seenIDs := make(map[string]bool)
		for _, intr := range report.ActiveIntrusions {
			id := safeOpaqueID(intr.ID, "intrusion", intr.Trap.Host, intr.Event.Host, intr.Event.SourceIP, intr.Trap.Location)
			if !seenIDs[id] {
				seenIDs[id] = true
				out.ShowCommands = append(out.ShowCommands, "View details locally: kyuu show "+id)
			}
		}
		for _, f := range pushed {
			id := safeFindingShowID(f)
			if !seenIDs[id] {
				seenIDs[id] = true
				out.ShowCommands = append(out.ShowCommands, "View details locally: kyuu show "+id)
			}
		}
		if len(out.ShowCommands) == 0 {
			id := safeOpaqueID(report.ID, "audit")
			out.ShowCommands = append(out.ShowCommands, "View details locally: kyuu show "+id)
		}
		out.Fields = append(out.Fields, RenderedField{
			Name:  "Local inspection",
			Value: strings.Join(out.ShowCommands, "\n"),
		})
		lines := append([]string{out.Title}, out.SummaryLines...)
		lines = append(lines, out.ShowCommands...)
		out.PlainText = strings.Join(lines, "\n")
		return
	}

	hostCount := report.TargetsScanned
	if hostCount <= 0 && len(report.TargetIDs) > 0 {
		hostCount = len(report.TargetIDs)
	}
	dateStr := formatDateUTC(report.GeneratedAt)
	hostWord := "hosts"
	if hostCount == 1 {
		hostWord = "host"
	}
	out.Title = fmt.Sprintf("KYUU · %d %s · %s", hostCount, hostWord, dateStr)

	var lines []string
	// Pin active intrusions first.
	for _, intr := range report.ActiveIntrusions {
		intrHost := CleanCopy(firstNonEmpty(intr.Trap.Host, intr.Event.Host, "Unknown"))
		intrTitle := CleanCopy(DefangURLsInText(intr.Title))
		if intrTitle == "" {
			intrTitle = "Decoy used · " + intrHost
		}
		pinLine := fmt.Sprintf("%s  %s", labelFn(core.RiskIntrusion), intrTitle)
		if cb := firstNonEmpty(intr.Trap.DefangedURL, intr.Trap.CallbackURL); cb != "" {
			pinLine += " · " + EnsureDefangedURL(cb)
		}
		out.SummaryLines = append(out.SummaryLines, pinLine)
		lines = append(lines, pinLine)
	}

	state := append([]string{ztSummary}, coverageLines(report)...)
	if len(pushed) == 0 && len(report.ActiveIntrusions) == 0 {
		if len(report.FailedSources) > 0 {
			state = append(state, "No findings in what was checked")
		} else {
			state = append(state, labelFn(core.RiskPass)+"  No active findings")
		}
	}
	lines = append(append(lines, out.Title), state...)
	out.SummaryLines = append(out.SummaryLines, state...)

	if len(pushed) > 0 {
		lines = append(lines, "")
	}
	for _, f := range pushed {
		title := TruncateRunes(CleanCopy(DefangURLsInText(f.Title)), maxFindingTitleRunes)
		if title == "" {
			title = CleanCopy(f.RuleID)
		}
		shortID := f.ShortID()
		host := CleanCopy(firstNonEmpty(f.Asset.Host, f.Asset.Name, f.Asset.ID, "Unknown"))
		reach := string(f.Reachability.Level)
		if reach == "" {
			reach = "unknown"
		}
		metaParts := []string{host, reach, shortID}
		fixID := CleanCopy(f.Remediation.TemplateID)
		var histLabel string
		if f.HistoryDays != nil && *f.HistoryDays > 0 && *f.HistoryDays < 90 {
			histLabel = fmt.Sprintf("Last login: unknown · history %d d", *f.HistoryDays)
		}
		ticketURL := sanitizeTicketURL(f.TicketURL)

		item := RenderedFindingItem{
			Severity:  f.Severity,
			Label:     labelFn(f.Severity),
			Title:     title,
			Meta:      strings.Join(metaParts, " · "),
			Fix:       fixID,
			History:   histLabel,
			ShortID:   shortID,
			TicketURL: ticketURL,
		}
		out.Findings = append(out.Findings, item)

		row := fmt.Sprintf("%s  %s · %s (%s)", item.Label, item.Title, host, shortID)
		if histLabel != "" {
			row += " · " + histLabel
		}
		if fixID != "" {
			row += " · Fix " + fixID
		}
		if ticketURL != "" {
			row += " · " + ticketURL
		}
		lines = append(lines, row)

		fieldVal := item.Meta
		if histLabel != "" {
			fieldVal += "\n" + histLabel
		}
		if fixID != "" {
			fieldVal += "\nFix · " + fixID
		}
		if ticketURL != "" {
			fieldVal += "\nIssue · " + ticketURL
		}
		out.Fields = append(out.Fields, RenderedField{
			Name:  fmt.Sprintf("%s  %s", PlainRiskLabel(f.Severity), item.Title),
			Value: fieldVal,
		})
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

func formatIntrusion(out *RenderedNotification, alert *core.IntrusionAlert, minimal bool, labelFn RiskLabelFunc) {
	if minimal || alert == nil {
		out.Title = "KYUU intrusion alert"
		countLine := labelFn(core.RiskIntrusion) + " 1"
		var rawID string
		var forbidden []string
		if alert != nil {
			rawID = alert.ID
			forbidden = []string{alert.Trap.Host, alert.Event.Host, alert.Event.SourceIP, alert.Trap.Location}
		}
		showCmd := "View details locally: kyuu show " + safeOpaqueID(rawID, "intrusion", forbidden...)
		out.SummaryLines = []string{countLine}
		out.ShowCommands = []string{showCmd}
		out.Fields = []RenderedField{
			{Name: "Counts", Value: countLine, Inline: true},
			{Name: "Local inspection", Value: showCmd},
		}
		out.PlainText = strings.Join([]string{out.Title, countLine, showCmd}, "\n")
		return
	}

	host := CleanCopy(firstNonEmpty(alert.Trap.Host, alert.Event.Host, "Unknown"))
	title := CleanCopy(DefangURLsInText(alert.Title))
	if title == "" {
		title = "Decoy used · " + host
	}
	out.Title = title

	ts := alert.Event.TriggeredAt
	if ts.IsZero() {
		ts = alert.CreatedAt
	}
	timeVal := "Unknown"
	if !ts.IsZero() {
		timeVal = ts.UTC().Format(time.RFC3339)
	}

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
	decoyVal := "Unknown"
	if len(decoyParts) > 0 {
		decoyVal = strings.Join(decoyParts, " · ")
	}

	srcIP := CleanCopy(firstNonEmpty(alert.Event.SourceIP, "Unknown"))
	asnVal := CleanCopy(firstNonEmpty(alert.Event.ASN, "Unknown"))
	if alert.Event.Country != "" {
		asnVal += " · " + CleanCopy(alert.Event.Country)
	}

	uaVal := "Unknown"
	if strings.TrimSpace(alert.Event.UserAgent) != "" {
		uaVal = "`" + core.SanitizeUntrustedText(DefangURLsInText(alert.Event.UserAgent), 160) + "`"
	}

	credVal := CleanCopy(firstNonEmpty(
		core.SanitizeUntrustedText(alert.Event.CredentialUsed, 120),
		alert.Trap.CredentialHint,
		alert.Trap.TokenID,
		"Unknown",
	))

	out.Fields = []RenderedField{
		{Name: "Time", Value: timeVal, Inline: true},
		{Name: "Host", Value: host, Inline: true},
		{Name: "Decoy", Value: decoyVal},
		{Name: "Source IP", Value: srcIP, Inline: true},
		{Name: "ASN", Value: asnVal, Inline: true},
		{Name: "Credential used", Value: credVal, Inline: true},
		{Name: "User-Agent", Value: uaVal},
	}

	if strings.TrimSpace(alert.Event.RequestSummary) != "" {
		reqVal := "`" + core.SanitizeUntrustedText(DefangURLsInText(alert.Event.RequestSummary), 200) + "`"
		out.Fields = append(out.Fields, RenderedField{Name: "Request", Value: reqVal})
	}

	brief := CleanCopy(DefangURLsInText(alert.IntelBrief))
	if brief != "" {
		out.SummaryLines = append(out.SummaryLines, brief)
	}
	aiBrief := CleanCopy(DefangURLsInText(alert.AIIntelBrief))
	if aiBrief != "" {
		out.SummaryLines = append(out.SummaryLines, "AI · "+aiBrief)
	}

	actions := alert.ResponseChecklist
	if len(actions) == 0 {
		actions = DefaultResponseActions
	}
	cleanActions := make([]string, 0, len(actions))
	for _, a := range actions {
		if ca := CleanCopy(DefangURLsInText(a)); ca != "" {
			cleanActions = append(cleanActions, ca)
		}
	}
	out.ActionsLine = strings.Join(cleanActions, " · ")

	var lines []string
	lines = append(lines, fmt.Sprintf("%s  %s", labelFn(core.RiskIntrusion), out.Title))
	for _, f := range out.Fields {
		lines = append(lines, fmt.Sprintf("%s: %s", f.Name, f.Value))
	}
	if len(out.SummaryLines) > 0 {
		lines = append(lines, "")
		lines = append(lines, out.SummaryLines...)
	}
	if out.ActionsLine != "" {
		lines = append(lines, "Actions: "+out.ActionsLine)
	}
	out.PlainText = strings.Join(lines, "\n")
}

func formatRecon(out *RenderedNotification, recon *core.ReconDigest, minimal bool, labelFn RiskLabelFunc) {
	hits := 0
	var rawID string
	var end time.Time
	if recon != nil {
		hits = recon.TotalHits
		rawID = recon.ID
		end = recon.WindowEnd
	}
	if minimal || recon == nil {
		out.Title = "KYUU recon digest"
		countLine := fmt.Sprintf("%s %d", labelFn(core.RiskRecon), hits)
		if recon != nil && len(recon.ValueUses) > 0 {
			countLine += fmt.Sprintf(" · %d served values used", len(recon.ValueUses))
		}
		showCmd := "View details locally: kyuu show " + safeOpaqueID(rawID, "recon")
		out.SummaryLines = []string{countLine}
		out.ShowCommands = []string{showCmd}
		out.Fields = []RenderedField{
			{Name: "Counts", Value: countLine, Inline: true},
			{Name: "Local inspection", Value: showCmd},
		}
		out.PlainText = strings.Join([]string{out.Title, countLine, showCmd}, "\n")
		return
	}

	dateStr := formatDateUTC(end)
	out.Title = fmt.Sprintf("KYUU recon digest · %s", dateStr)
	totalLine := fmt.Sprintf("Total hits: %d", recon.TotalHits)
	out.SummaryLines = []string{totalLine}

	lines := []string{
		fmt.Sprintf("%s  %s", labelFn(core.RiskRecon), out.Title),
		totalLine,
	}

	if len(recon.ByASN) > 0 {
		lines = append(lines, "ASN · Hits · Top path · vs last week")
		for _, row := range recon.ByASN {
			asn := CleanCopy(firstNonEmpty(row.ASN, "Unknown"))
			topPath := CleanCopy(core.SanitizeUntrustedText(DefangURLsInText(firstNonEmpty(row.TopPath, "/")), 80))
			delta := fmt.Sprintf("%+d", row.PrevWeekDelta)
			if row.PrevWeekDelta == 0 {
				delta = "0"
			}
			val := fmt.Sprintf("%d hits · %s · %s", row.Hits, topPath, delta)
			out.Fields = append(out.Fields, RenderedField{Name: asn, Value: val, Inline: true})
			lines = append(lines, fmt.Sprintf("%s · %d · %s · %s", asn, row.Hits, topPath, delta))
		}
	}
	if len(recon.ValueUses) > 0 {
		lines = append(lines, "Served values used later · Route · Value · Depth · Read by · Used by · Delay · Networks")
		for _, u := range recon.ValueUses {
			route := CleanCopy(core.SanitizeUntrustedText(DefangURLsInText(firstNonEmpty(u.Route, "/")), 80))
			usedBy := CleanCopy(firstNonEmpty(u.UseNetwork, "unknown"))
			if u.SameNetwork {
				usedBy += " (same)"
			}
			delay := "–"
			if !u.ReadAt.IsZero() && !u.UsedAt.IsZero() {
				delay = ui.FormatDelay(u.UsedAt.Sub(u.ReadAt))
			}
			val := fmt.Sprintf("%s · depth %d · read by %s · used by %s · %s · %d networks",
				CleanCopy(firstNonEmpty(u.ValueKind, "unknown")), u.Depth, CleanCopy(firstNonEmpty(u.ReadNetwork, "unknown")), usedBy, delay, u.UseNetworks)
			out.Fields = append(out.Fields, RenderedField{Name: "Value used · " + route, Value: val})
			lines = append(lines, fmt.Sprintf("%s · %s · %d · %s · %s · %s · %d", route,
				CleanCopy(firstNonEmpty(u.ValueKind, "unknown")), u.Depth, CleanCopy(firstNonEmpty(u.ReadNetwork, "unknown")), usedBy, delay, u.UseNetworks))
		}
	}
	out.PlainText = strings.Join(lines, "\n")
}

// coverageLines lists what an audit did not check: the sources that failed, then the parts of hosts
// that were not read.
func coverageLines(report *core.AuditReport) []string {
	var lines []string
	for i, f := range report.FailedSources {
		if i == maxCoverageLines {
			lines = append(lines, fmt.Sprintf("Source failed · +%d", len(report.FailedSources)-i))
			break
		}
		lines = append(lines, "Source failed · "+CleanCopy(DefangURLsInText(f.Label()+" · "+f.Error)))
	}
	for i, u := range report.Unread {
		if i == maxCoverageLines {
			lines = append(lines, fmt.Sprintf("Not read · +%d", len(report.Unread)-i))
			break
		}
		lines = append(lines, "Not read · "+CleanCopy(u.TargetID+" · "+u.Part))
	}
	return lines
}

func formatSeverityCounts(report *core.AuditReport, labelFn RiskLabelFunc) string {
	counts := make(map[core.RiskLevel]int)
	if len(report.ActiveIntrusions) > 0 {
		counts[core.RiskIntrusion] += len(report.ActiveIntrusions)
	}
	src := report.Findings
	if len(src) == 0 {
		src = report.PushFindings
	}
	for _, f := range src {
		if !isCountableFinding(f) {
			continue
		}
		counts[f.Severity]++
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
		if counts[lvl] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", labelFn(lvl), counts[lvl]))
		}
	}
	if len(parts) == 0 && len(report.FailedSources) == 0 {
		parts = append(parts, labelFn(core.RiskPass)+" 0")
	}
	if n := len(report.FailedSources); n > 0 {
		parts = append(parts, fmt.Sprintf("Sources failed %d", n))
	}
	if n := len(report.Unread); n > 0 {
		parts = append(parts, fmt.Sprintf("Not read %d", n))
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

func formatDateUTC(t time.Time) string {
	if t.IsZero() {
		return time.Now().UTC().Format("2006-01-02")
	}
	return t.UTC().Format("2006-01-02")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
