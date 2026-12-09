package ui

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/i18n"
)

// Options configures a terminal UI Renderer.
type Options struct {
	Locale    string
	Catalog   *i18n.Catalog
	Theme     ThemeMode
	Palette   *Palette
	ColorMode ColorMode
	Writer    io.Writer
	ExpandAI  bool
}

// Renderer renders PRD Section 11.8 components with localized English-first strings and terminal-aware styling.
type Renderer struct {
	cat      *i18n.Catalog
	styler   Styler
	expandAI bool
}

// NewRenderer builds a Renderer, auto-detecting terminal color capabilities when opts.ColorMode == ColorModeAuto.
func NewRenderer(opts Options) *Renderer {
	cat := opts.Catalog
	if cat == nil {
		if opts.Locale != "" {
			cat = i18n.Get(opts.Locale)
		} else {
			cat = i18n.Default()
		}
	}

	var pal Palette
	if opts.Palette != nil {
		pal = *opts.Palette
	} else {
		pal = PaletteForMode(opts.Theme)
	}

	mode := opts.ColorMode
	if mode == ColorModeAuto {
		w := opts.Writer
		if w == nil {
			w = os.Stdout
		}
		mode = DetectColorMode(w)
	}

	return &Renderer{
		cat:      cat,
		styler:   NewStyler(mode, pal),
		expandAI: opts.ExpandAI,
	}
}

// ColorMode returns the active terminal color mode.
func (r *Renderer) ColorMode() ColorMode {
	return r.styler.Mode
}

// Palette returns the active Myntra color palette.
func (r *Renderer) Palette() Palette {
	return r.styler.Palette
}

// Catalog returns the active localization catalog.
func (r *Renderer) Catalog() *i18n.Catalog {
	return r.cat
}

// WithExpandAI returns a shallow copy of Renderer with AI explanation folding toggled.
func (r *Renderer) WithExpandAI(expand bool) *Renderer {
	cp := *r
	cp.expandAI = expand
	return &cp
}

// RenderFindingCard renders Component 1 (Finding Card) per PRD Section 11.8 & 11.9:
//  1. Severity label + Title (<= 72 chars)
//  2. asset · reachability (plus login history data-gap line when applicable)
//  3. Fix · <template_id> + indented deterministic commands
//  4. Folded (default) or expanded AI explanation block with only the "AI" badge
//  5. shortID · YYYY-MM-DD
func (r *Renderer) RenderFindingCard(f core.Finding) string {
	var b strings.Builder

	sevLabel := r.riskText(f.Severity)
	title := TruncateTitle(f.Title, MaxFindingTitleRunes)
	b.WriteString(" ")
	b.WriteString(r.styler.RiskLabel(f.Severity, sevLabel))
	b.WriteString("  ")
	b.WriteString(r.styler.Primary(title))
	b.WriteString("\n")

	// Line 2: asset · reachability
	asset := resolveFindingAssetLabel(f)
	reach := r.formatReachability(f.Reachability)
	metaLine := asset + " · " + reach
	b.WriteString(" ")
	b.WriteString(r.styler.Secondary(SanitizeCopy(metaLine)))
	b.WriteString("\n")

	// Optional data-gap line (PRD 11.9: "Last login: unknown · history 12 d")
	if histLine := r.formatLoginHistoryLine(f); histLine != "" {
		b.WriteString(" ")
		b.WriteString(r.styler.Secondary(SanitizeCopy(histLine)))
		b.WriteString("\n")
	}

	// Section 3: Deterministic Remediation block
	if f.Remediation.TemplateID != "" || len(f.Remediation.Commands) > 0 || f.Remediation.Notes != "" {
		b.WriteString("\n ")
		if f.Remediation.TemplateID != "" {
			b.WriteString(r.styler.Primary(r.cat.T(i18n.KeyFindingFixWithID, SanitizeCopy(f.Remediation.TemplateID))))
		} else {
			b.WriteString(r.styler.Primary(r.cat.T(i18n.KeyFindingFix)))
		}
		b.WriteString("\n")
		for _, cmd := range f.Remediation.Commands {
			trimmed := strings.TrimSpace(cmd)
			if trimmed == "" {
				continue
			}
			b.WriteString("   ")
			b.WriteString(trimmed)
			b.WriteString("\n")
		}
		if len(f.Remediation.Commands) == 0 && strings.TrimSpace(f.Remediation.Notes) != "" {
			b.WriteString("   ")
			b.WriteString(SanitizeCopy(f.Remediation.Notes))
			b.WriteString("\n")
		}
	}

	// Section 4: AI explanation (folded by default, with "AI" badge only — zero disclaimers per PRD 11.8 & 11.9)
	aiProse := SanitizeCopy(f.AIExplanation)
	if aiProse != "" {
		b.WriteString("\n ")
		aiBadge := r.styler.Accent(r.cat.T(i18n.KeyBadgeAI))
		if r.expandAI {
			b.WriteString(aiBadge)
			b.WriteString("  ")
			b.WriteString(r.styler.Secondary(flattenSingleParagraph(aiProse)))
		} else {
			b.WriteString("▸ ")
			b.WriteString(aiBadge)
		}
		b.WriteString("\n")
	} else if r.expandAI && strings.TrimSpace(f.Explanation) != "" {
		// Deterministic template explanation when --no-llm is active (no AI badge).
		b.WriteString("\n ")
		b.WriteString(r.styler.Secondary(flattenSingleParagraph(SanitizeCopy(f.Explanation))))
		b.WriteString("\n")
	}

	// Section 5: Fingerprint ShortID · FirstSeen YYYY-MM-DD
	dateStr := formatDateUTC(f.FirstSeenAt, f.LastSeenAt)
	b.WriteString("\n ")
	b.WriteString(r.styler.Secondary(fmt.Sprintf("%s · %s", f.ShortID(), dateStr)))

	return b.String()
}

// RenderZeroTrustBar renders the 6-segment Zero Trust score bar per PRD Section 11.8:
// PASS -> success (███), partial/fail -> warning (▓▓▓ / ▒▒▒), N/A -> inset slash segment (///).
func (r *Renderer) RenderZeroTrustBar(zt core.ZeroTrustScore) string {
	canonical := core.DefaultZeroTrustLaws()
	byID := make(map[core.ZeroTrustLawID]core.ZeroTrustStatus, len(zt.Laws))
	for _, l := range zt.Laws {
		byID[l.ID] = l.Status
	}

	segments := make([]string, 0, len(canonical))
	for _, law := range canonical {
		st, ok := byID[law.ID]
		if !ok || !st.Valid() {
			st = core.ZTNotAssessed
		}
		switch st {
		case core.ZTPass:
			segments = append(segments, r.styler.Success("███"))
		case core.ZTPartial:
			segments = append(segments, r.styler.Warning("▓▓▓"))
		case core.ZTFail:
			segments = append(segments, r.styler.Warning("▒▒▒"))
		default: // ZTNotAssessed -> inset slash segment per PRD 11.8
			segments = append(segments, r.styler.Inset("///"))
		}
	}
	return strings.Join(segments, " ")
}

// RenderAuditSummary renders Component 2 (Audit Summary) per PRD Section 11.8:
// - Pinned active INTRUSION alerts at top when present
// - KYUU · N hosts · YYYY-MM-DD
// - Zero trust 55/100 · 3/6 + 6-segment Zero Trust bar
// - Top-5 rows with ●/○ glyphs + aligned host + "+N" remaining count
func (r *Renderer) RenderAuditSummary(report core.AuditReport) string {
	var b strings.Builder

	// Pin active INTRUSION alerts at the very top (PRD 11.8: "有未处理的入侵告警时置顶")
	for _, intr := range report.ActiveIntrusions {
		host := resolveIntrusionHost(intr)
		title := r.cat.T(i18n.KeyIntrusionTitle)
		if host != "" {
			title = r.cat.T(i18n.KeyIntrusionTitleWithHost, SanitizeCopy(host))
		}
		b.WriteString(" ")
		b.WriteString(r.styler.IntrusionBadge(" " + r.cat.T(i18n.KeyRiskIntrusion) + " "))
		b.WriteString("  ")
		b.WriteString(r.styler.IntrusionSurface(SanitizeCopy(title)))
		b.WriteString("\n\n")
	}

	hostCount := report.TargetsScanned
	if hostCount <= 0 && len(report.TargetIDs) > 0 {
		hostCount = len(report.TargetIDs)
	}
	dateStr := formatDateUTC(report.GeneratedAt, time.Time{})
	var header string
	if hostCount == 1 {
		header = r.cat.T(i18n.KeyAuditHeaderOne, dateStr)
	} else {
		header = r.cat.T(i18n.KeyAuditHeaderMany, hostCount, dateStr)
	}
	b.WriteString(" ")
	b.WriteString(r.styler.Primary(header))
	b.WriteString("\n")

	ztSummary := report.ZeroTrust.Summary()
	b.WriteString(" ")
	b.WriteString(r.styler.Secondary(r.cat.T(i18n.KeyZTHeader, ztSummary)))
	b.WriteString("  ")
	b.WriteString(r.RenderZeroTrustBar(report.ZeroTrust))
	b.WriteString("\n")

	push := report.PushFindings
	if len(push) == 0 && len(report.Findings) > 0 {
		push = core.SelectTopPushFindings(report.Findings)
	}

	if len(push) == 0 {
		b.WriteString("\n ")
		b.WriteString(r.styler.Secondary(r.cat.T(i18n.KeyAuditNoFindings)))
		return b.String()
	}

	b.WriteString("\n")
	// Pre-compute title column width for neat tabular alignment matching PRD 11.8.
	titles := make([]string, len(push))
	maxTitleWidth := 0
	for i, f := range push {
		t := TruncateTitle(f.Title, MaxFindingTitleRunes)
		titles[i] = t
		if w := utf8.RuneCountInString(t); w > maxTitleWidth {
			maxTitleWidth = w
		}
	}

	for i, f := range push {
		glyph := f.Severity.TerminalSymbol()
		sevText := fmt.Sprintf("%-8s", r.riskText(f.Severity))
		styledLead := r.styler.RiskLabel(f.Severity, glyph+" "+sevText)

		pad := maxTitleWidth - utf8.RuneCountInString(titles[i])
		if pad < 0 {
			pad = 0
		}
		host := resolveFindingHostLabel(f)

		b.WriteString(" ")
		b.WriteString(styledLead)
		b.WriteString("  ")
		b.WriteString(r.styler.Primary(titles[i]))
		if host != "" {
			b.WriteString(strings.Repeat(" ", pad+4))
			b.WriteString(r.styler.Secondary(SanitizeCopy(host)))
		}
		if i < len(push)-1 {
			b.WriteString("\n")
		}
	}

	remaining := report.RemainingCount
	if remaining <= 0 && len(report.Findings) > len(push) {
		actionableTotal := countActionable(report.Findings)
		if actionableTotal > len(push) {
			remaining = actionableTotal - len(push)
		}
	}
	if remaining > 0 {
		b.WriteString("\n ")
		b.WriteString(r.styler.Secondary(r.cat.T(i18n.KeyAuditRemaining, remaining)))
	}

	return b.String()
}

// RenderIntrusionAlert renders Component 3 (Intrusion Alert) per PRD Section 11.8:
// - Reverse-video " INTRUSION " badge (error / errorContainer; zero blinking; zero '!')
// - Title: "Decoy used · <host>"
// - Deterministic fields: Time, Decoy (defanged), Source IP, ASN, Credential
// - Escaped & truncated monospace attacker block (User-Agent + Request summary)
// - Optional <= 5 line Intel Brief (with AI badge if AI-generated)
// - Actions: "Isolate host · Rotate credentials · Review logins · Block source"
func (r *Renderer) RenderIntrusionAlert(alert core.IntrusionAlert) string {
	var b strings.Builder

	host := resolveIntrusionHost(alert)
	title := r.cat.T(i18n.KeyIntrusionTitle)
	if host != "" {
		title = r.cat.T(i18n.KeyIntrusionTitleWithHost, SanitizeCopy(host))
	}

	badge := r.styler.IntrusionBadge(" " + r.cat.T(i18n.KeyRiskIntrusion) + " ")
	b.WriteString(" ")
	b.WriteString(badge)
	b.WriteString("  ")
	b.WriteString(r.styler.IntrusionSurface(SanitizeCopy(title)))
	b.WriteString("\n\n")

	ts := alert.Event.TriggeredAt
	if ts.IsZero() {
		ts = alert.CreatedAt
	}
	timeVal := r.cat.T(i18n.KeyStatusUnknown)
	if !ts.IsZero() {
		timeVal = ts.UTC().Format(time.RFC3339)
	}

	decoyVal := resolveDecoyLabel(alert)
	srcIP := nonEmptyOrUnknown(r.cat, alert.Event.SourceIP)
	asn := nonEmptyOrUnknown(r.cat, alert.Event.ASN)
	if alert.Event.Country != "" && asn != r.cat.T(i18n.KeyStatusUnknown) {
		asn = asn + " · " + SanitizeCopy(alert.Event.Country)
	}
	cred := alert.Event.CredentialUsed
	if strings.TrimSpace(cred) == "" {
		cred = alert.Trap.CredentialHint
	}
	credVal := escapeUntrustedMonospace(nonEmptyOrUnknown(r.cat, cred), 128)

	fields := [][2]string{
		{r.cat.T(i18n.KeyIntrusionFieldTime), timeVal},
		{r.cat.T(i18n.KeyIntrusionFieldDecoy), decoyVal},
		{r.cat.T(i18n.KeyIntrusionFieldSourceIP), escapeUntrustedMonospace(srcIP, 64)},
		{r.cat.T(i18n.KeyIntrusionFieldASN), SanitizeCopy(asn)},
		{r.cat.T(i18n.KeyIntrusionFieldCred), credVal},
	}
	for _, kv := range fields {
		line := fmt.Sprintf(" %-12s  %s", kv[0], kv[1])
		b.WriteString(r.styler.IntrusionSurface(line))
		b.WriteString("\n")
	}

	// Attacker-controlled payload isolated in truncated, escaped monospace block (PRD 6.3 & 11.8).
	ua := escapeUntrustedMonospace(nonEmptyOrUnknown(r.cat, alert.Event.UserAgent), 160)
	b.WriteString("\n")
	b.WriteString(r.styler.IntrusionSurface(fmt.Sprintf("   %s: %s", r.cat.T(i18n.KeyIntrusionFieldUA), ua)))
	b.WriteString("\n")
	if strings.TrimSpace(alert.Event.RequestSummary) != "" || strings.TrimSpace(alert.Event.RoutePath) != "" {
		reqRaw := strings.TrimSpace(alert.Event.RequestSummary)
		if reqRaw == "" {
			reqRaw = alert.Event.RoutePath
		}
		reqEsc := escapeUntrustedMonospace(core.DefangURL(reqRaw), 200)
		b.WriteString(r.styler.IntrusionSurface(fmt.Sprintf("   %s: %s", r.cat.T(i18n.KeyIntrusionFieldRequest), reqEsc)))
		b.WriteString("\n")
	}

	// Optional Attacker Intel Brief (<= 5 lines)
	if strings.TrimSpace(alert.AIIntelBrief) != "" {
		lines := capNonEmptyLines(SanitizeCopy(alert.AIIntelBrief), 5)
		if len(lines) > 0 {
			b.WriteString("\n ")
			b.WriteString(r.styler.Accent(r.cat.T(i18n.KeyBadgeAI)))
			b.WriteString("\n")
			for _, l := range lines {
				b.WriteString(r.styler.IntrusionSurface("   " + l))
				b.WriteString("\n")
			}
		}
	} else if strings.TrimSpace(alert.IntelBrief) != "" {
		lines := capNonEmptyLines(SanitizeCopy(alert.IntelBrief), 5)
		if len(lines) > 0 {
			b.WriteString("\n")
			for _, l := range lines {
				b.WriteString(r.styler.IntrusionSurface("   " + l))
				b.WriteString("\n")
			}
		}
	}

	actions := strings.Join([]string{
		r.cat.T(i18n.KeyIntrusionActionIsolate),
		r.cat.T(i18n.KeyIntrusionActionRotate),
		r.cat.T(i18n.KeyIntrusionActionReview),
		r.cat.T(i18n.KeyIntrusionActionBlock),
	}, " · ")
	b.WriteString("\n")
	b.WriteString(r.styler.IntrusionSurface(" " + actions))

	return b.String()
}

// RenderReconDigest renders Component 4 (Recon Digest) as a neutral-colored table per PRD Section 11.8:
// Columns: ASN, Hits, Top path, vs last week. Never uses error or warning colors.
func (r *Renderer) RenderReconDigest(digest core.ReconDigest) string {
	var b strings.Builder

	dateStr := formatDateUTC(digest.WindowEnd, digest.WindowStart)
	title := fmt.Sprintf("%s  %s", r.cat.T(i18n.KeyRiskRecon), r.cat.T(i18n.KeyReconTitle, dateStr))
	b.WriteString(" ")
	b.WriteString(r.styler.Secondary(title))
	b.WriteString("\n\n")

	if len(digest.ByASN) == 0 {
		b.WriteString(" ")
		b.WriteString(r.styler.Secondary(r.cat.T(i18n.KeyReconEmpty)))
		return b.String()
	}

	colASN := r.cat.T(i18n.KeyReconColASN)
	colHits := r.cat.T(i18n.KeyReconColHits)
	colPath := r.cat.T(i18n.KeyReconColTopPath)
	colDelta := r.cat.T(i18n.KeyReconColVsLastWeek)

	asnWidth := len(colASN)
	hitsWidth := len(colHits)
	pathWidth := len(colPath)

	type rowData struct {
		asn   string
		hits  string
		path  string
		delta string
	}
	rows := make([]rowData, 0, len(digest.ByASN))
	for _, st := range digest.ByASN {
		asn := strings.TrimSpace(st.ASN)
		if asn == "" {
			asn = r.cat.T(i18n.KeyStatusUnknown)
		} else {
			asn = SanitizeCopy(asn)
		}
		hits := strconv.Itoa(st.Hits)
		topPath := strings.TrimSpace(st.TopPath)
		if topPath == "" {
			topPath = "–"
		} else {
			topPath = escapeUntrustedMonospace(topPath, 48)
		}
		delta := formatWeekDelta(st.PrevWeekDelta)

		if len(asn) > asnWidth {
			asnWidth = len(asn)
		}
		if len(hits) > hitsWidth {
			hitsWidth = len(hits)
		}
		if len(topPath) > pathWidth {
			pathWidth = len(topPath)
		}
		rows = append(rows, rowData{asn: asn, hits: hits, path: topPath, delta: delta})
	}

	headerLine := fmt.Sprintf(" %-*s  %*s  %-*s  %s",
		asnWidth, colASN, hitsWidth, colHits, pathWidth, colPath, colDelta)
	b.WriteString(r.styler.Secondary(headerLine))

	for _, rd := range rows {
		b.WriteString("\n")
		line := fmt.Sprintf(" %-*s  %*s  %-*s  %s",
			asnWidth, rd.asn, hitsWidth, rd.hits, pathWidth, rd.path, rd.delta)
		b.WriteString(r.styler.Primary(line))
	}

	return b.String()
}

// RenderDiffPreview renders Component 5 (Diff Preview) per PRD Section 11.8:
// Added lines (+) in success, removed lines (-) in onSurfaceVariant.
func (r *Renderer) RenderDiffPreview(diff string) string {
	trimmed := strings.TrimRight(diff, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return " " + r.styler.Secondary(r.cat.T(i18n.KeyDiffEmpty))
	}
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "+"):
			out = append(out, " "+r.styler.Success(line))
		case strings.HasPrefix(line, "-"):
			out = append(out, " "+r.styler.Secondary(line))
		default:
			out = append(out, " "+line)
		}
	}
	return strings.Join(out, "\n")
}

// RenderZeroTrustLawStatus formats a Zero Trust law status per PRD 11.9 ("Not assessed" with zero excuses).
func (r *Renderer) RenderZeroTrustLawStatus(status core.ZeroTrustStatus) string {
	switch status {
	case core.ZTPass:
		return r.styler.Success(r.cat.T(i18n.KeyZTPass))
	case core.ZTPartial:
		return r.styler.Warning(r.cat.T(i18n.KeyZTPartial))
	case core.ZTFail:
		return r.styler.Warning(r.cat.T(i18n.KeyZTFail))
	default:
		return r.styler.Secondary(r.cat.T(i18n.KeyStatusNotAssessed))
	}
}

func (r *Renderer) riskText(level core.RiskLevel) string {
	switch level {
	case core.RiskIntrusion:
		return r.cat.T(i18n.KeyRiskIntrusion)
	case core.RiskCritical:
		return r.cat.T(i18n.KeyRiskCritical)
	case core.RiskHigh:
		return r.cat.T(i18n.KeyRiskHigh)
	case core.RiskMedium:
		return r.cat.T(i18n.KeyRiskMedium)
	case core.RiskLow:
		return r.cat.T(i18n.KeyRiskLow)
	case core.RiskRecon:
		return r.cat.T(i18n.KeyRiskRecon)
	case core.RiskPass:
		return r.cat.T(i18n.KeyRiskPass)
	case core.RiskNA:
		return r.cat.T(i18n.KeyRiskNA)
	default:
		return string(level)
	}
}

func (r *Renderer) formatReachability(reach core.Reachability) string {
	var base string
	switch reach.Level {
	case core.ReachPublicVerified:
		base = r.cat.T(i18n.KeyReachPublicVerified)
	case core.ReachPublicInferred:
		base = r.cat.T(i18n.KeyReachPublicInferred)
	case core.ReachInternalOnly:
		base = r.cat.T(i18n.KeyReachInternalOnly)
	case core.ReachLocalOnly:
		base = r.cat.T(i18n.KeyReachLocalOnly)
	case core.ReachInstalledNotRunning:
		base = r.cat.T(i18n.KeyReachInstalledNotRunning)
	default:
		base = r.cat.T(i18n.KeyReachUnknown)
	}
	if detail := strings.TrimSpace(reach.Detail); detail != "" {
		return base + " · " + SanitizeCopy(detail)
	}
	return base
}

func (r *Renderer) formatLoginHistoryLine(f core.Finding) string {
	if f.HistoryDays == nil {
		return ""
	}
	days := *f.HistoryDays
	if days < 0 {
		days = 0
	}
	if f.Evidence != nil {
		if inact, ok := extractIntEvidence(f.Evidence, "inactive_days"); ok && inact >= 0 {
			return r.cat.T(i18n.KeyHistoryLastLoginDays, inact, days)
		}
		if lastDays, ok := extractIntEvidence(f.Evidence, "last_login_days"); ok && lastDays >= 0 {
			return r.cat.T(i18n.KeyHistoryLastLoginDays, lastDays, days)
		}
	}
	return r.cat.T(i18n.KeyHistoryLastLoginUnknown, days)
}

func extractIntEvidence(ev map[string]any, key string) (int, bool) {
	raw, ok := ev[key]
	if !ok || raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	default:
		return 0, false
	}
}

func resolveFindingAssetLabel(f core.Finding) string {
	if h := strings.TrimSpace(f.Asset.Host); h != "" {
		return h
	}
	if n := strings.TrimSpace(f.Asset.Name); n != "" {
		return n
	}
	if id := strings.TrimSpace(f.Asset.ID); id != "" {
		return id
	}
	return i18n.T(i18n.KeyStatusUnknown)
}

func resolveFindingHostLabel(f core.Finding) string {
	if h := strings.TrimSpace(f.Asset.Host); h != "" {
		return h
	}
	if n := strings.TrimSpace(f.Asset.Name); n != "" {
		return n
	}
	return strings.TrimSpace(f.Asset.ID)
}

func resolveIntrusionHost(alert core.IntrusionAlert) string {
	if h := strings.TrimSpace(alert.Event.Host); h != "" {
		return h
	}
	return strings.TrimSpace(alert.Trap.Host)
}

func resolveDecoyLabel(alert core.IntrusionAlert) string {
	parts := make([]string, 0, 2)
	if p := strings.TrimSpace(alert.Trap.PluginID); p != "" {
		parts = append(parts, SanitizeCopy(p))
	}
	loc := strings.TrimSpace(alert.Trap.Location)
	if loc != "" {
		if strings.HasPrefix(strings.ToLower(loc), "http://") || strings.HasPrefix(strings.ToLower(loc), "https://") {
			loc = core.DefangURL(loc)
		} else {
			loc = escapeUntrustedMonospace(loc, 96)
		}
		parts = append(parts, loc)
	} else if alert.Trap.DefangedURL != "" {
		parts = append(parts, escapeUntrustedMonospace(alert.Trap.DefangedURL, 96))
	} else if alert.Trap.CallbackURL != "" {
		parts = append(parts, escapeUntrustedMonospace(core.DefangURL(alert.Trap.CallbackURL), 96))
	}
	if len(parts) == 0 {
		return i18n.T(i18n.KeyStatusUnknown)
	}
	return strings.Join(parts, " · ")
}

func nonEmptyOrUnknown(cat *i18n.Catalog, s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return cat.T(i18n.KeyStatusUnknown)
	}
	return trimmed
}

// escapeUntrustedMonospace truncates and escapes attacker-controlled text via core.SanitizeUntrustedText,
// additionally escaping '!' as '\x21' so untrusted payloads can never inject exclamation marks into UI cards.
func escapeUntrustedMonospace(raw string, maxLen int) string {
	safe := core.SanitizeUntrustedText(raw, maxLen)
	return strings.ReplaceAll(safe, "!", `\x21`)
}

func formatDateUTC(primary, fallback time.Time) string {
	if !primary.IsZero() {
		return primary.UTC().Format("2006-01-02")
	}
	if !fallback.IsZero() {
		return fallback.UTC().Format("2006-01-02")
	}
	return "1970-01-01"
}

func formatWeekDelta(delta int) string {
	switch {
	case delta > 0:
		return fmt.Sprintf("+%d", delta)
	case delta < 0:
		return strconv.Itoa(delta)
	default:
		return "0"
	}
}

func flattenSingleParagraph(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(reMultiSpaces.ReplaceAllString(s, " "))
}

func capNonEmptyLines(s string, maxLines int) []string {
	raw := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, min(len(raw), maxLines))
	for _, l := range raw {
		trimmed := strings.TrimSpace(l)
		if trimmed == "" {
			continue
		}
		out = append(out, trimmed)
		if len(out) >= maxLines {
			break
		}
	}
	return out
}

func countActionable(findings []core.Finding) int {
	n := 0
	for _, f := range findings {
		if !f.Status.IsSuppressed() && f.Status != core.StatusFixed &&
			f.Severity != core.RiskPass && f.Severity != core.RiskNA && f.Severity != core.RiskRecon {
			n++
		}
	}
	return n
}
