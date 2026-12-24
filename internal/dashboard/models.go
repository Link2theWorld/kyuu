package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// ZeroTrustLawView represents one of the 6 Zero Trust laws for API and UI score-bar rendering.
type ZeroTrustLawView struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	StatusLabel string   `json:"status_label"`
	SegmentKind string   `json:"segment_kind"` // "pass" | "warning" | "na"
	Score       *int     `json:"score,omitempty"`
	FindingIDs  []string `json:"finding_ids,omitempty"`
	Summary     string   `json:"summary"`
}

// ZeroTrustView bundles the overall Zero Trust score, mandatory coverage ratio, and 6-segment law states.
type ZeroTrustView struct {
	Score         int                `json:"score"`
	HasScore      bool               `json:"has_score"`
	AssessedCount int                `json:"assessed_count"`
	TotalLaws     int                `json:"total_laws"`
	Summary       string             `json:"summary"`
	HeaderText    string             `json:"header_text"`
	Laws          []ZeroTrustLawView `json:"laws"`
}

// EvidenceEntry is a deterministic key-value pair from sanitized Finding.Evidence.
type EvidenceEntry struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	IsMono bool   `json:"is_mono"`
}

// VulnView holds sanitized vulnerability intelligence fields.
type VulnView struct {
	ID               string  `json:"id,omitempty"`
	CVE              string  `json:"cve,omitempty"`
	Package          string  `json:"package,omitempty"`
	Ecosystem        string  `json:"ecosystem,omitempty"`
	InstalledVersion string  `json:"installed_version,omitempty"`
	FixedVersion     string  `json:"fixed_version,omitempty"`
	KEV              bool    `json:"kev"`
	EPSS             string  `json:"epss"`
	CVSS             string  `json:"cvss"`
	EPSSRaw          float64 `json:"epss_raw"`
	CVSSRaw          float64 `json:"cvss_raw"`
}

// FindingView is the sanitized, read-only representation of a Finding for API and SSR templates.
type FindingView struct {
	ID                  string          `json:"id"`
	Fingerprint         string          `json:"fingerprint"`
	ShortID             string          `json:"short_id"`
	DetailPath          string          `json:"detail_path"`
	RuleID              string          `json:"rule_id"`
	Module              string          `json:"module"`
	Title               string          `json:"title"`
	Severity            core.RiskLevel  `json:"severity"`
	SeverityLabel       string          `json:"severity_label"`
	RiskRole            string          `json:"risk_role"` // "error" (INTRUSION only), "warning", "success", "onSurfaceVariant"
	IsIntrusionCard     bool            `json:"is_intrusion_card"`
	IsCriticalBadge     bool            `json:"is_critical_badge"`
	HasWarningIcon      bool            `json:"has_warning_icon"`
	HasPassIcon         bool            `json:"has_pass_icon"`
	Status              string          `json:"status"`
	StatusLabel         string          `json:"status_label"`
	AssetHost           string          `json:"asset_host"`
	AssetLabel          string          `json:"asset_label"`
	AssetLocation       string          `json:"asset_location,omitempty"`
	AssetScope          string          `json:"asset_scope"`
	ReachabilityLevel   string          `json:"reachability_level"`
	ReachabilityLabel   string          `json:"reachability_label"`
	MetaLine            string          `json:"meta_line"`
	HistoryLine         string          `json:"history_line,omitempty"`
	HasRemediation      bool            `json:"has_remediation"`
	FixHeader           string          `json:"fix_header,omitempty"`
	TemplateID          string          `json:"template_id,omitempty"`
	Before              []core.PlanNote `json:"before,omitempty"`
	Commands            []string        `json:"commands,omitempty"`
	CommandsJoined      string          `json:"commands_joined,omitempty"`
	Tried               []core.PlanNote `json:"tried,omitempty"`
	Confirm             []string        `json:"confirm,omitempty"`
	After               []core.PlanNote `json:"after,omitempty"`
	Undo                []string        `json:"undo,omitempty"`
	RemediationNotes    string          `json:"remediation_notes,omitempty"`
	AIExplanation       string          `json:"ai_explanation,omitempty"`
	TemplateExplanation string          `json:"template_explanation,omitempty"`
	Vuln                *VulnView       `json:"vuln,omitempty"`
	Evidence            map[string]any  `json:"evidence,omitempty"`
	EvidenceEntries     []EvidenceEntry `json:"evidence_entries,omitempty"`
	AttackPath          []string        `json:"attack_path,omitempty"`
	TicketURL           string          `json:"ticket_url,omitempty"`
	FirstSeenDate       string          `json:"first_seen_date"`
	LastSeenDate        string          `json:"last_seen_date"`
	FooterLine          string          `json:"footer_line"`
	CLICommand          string          `json:"cli_command"`
}

// IntrusionAlertView is the sanitized read-only representation of an internal canary intrusion alert.
type IntrusionAlertView struct {
	ID              string   `json:"id"`
	Severity        string   `json:"severity"`
	SeverityLabel   string   `json:"severity_label"`
	Title           string   `json:"title"`
	Host            string   `json:"host"`
	Time            string   `json:"time"`
	Decoy           string   `json:"decoy"`
	SourceIP        string   `json:"source_ip"`
	ASN             string   `json:"asn"`
	Credential      string   `json:"credential"`
	UserAgent       string   `json:"user_agent"`
	RequestSummary  string   `json:"request_summary,omitempty"`
	IntelBriefLines []string `json:"intel_brief_lines,omitempty"`
	AIIntelLines    []string `json:"ai_intel_lines,omitempty"`
	Actions         []string `json:"actions"`
}

// TrapView is the sanitized read-only representation of an IssuedTrap (raw CallbackURL is never exposed).
type TrapView struct {
	ID             string `json:"id"`
	TokenID        string `json:"token_id"`
	PluginID       string `json:"plugin_id"`
	Tier           string `json:"tier"`
	TierLabel      string `json:"tier_label"`
	Host           string `json:"host"`
	Location       string `json:"location"`
	DefangedURL    string `json:"defanged_url"`
	CredentialHint string `json:"credential_hint,omitempty"`
	Active         bool   `json:"active"`
	CreatedDate    string `json:"created_date"`
}

// DiffLineView represents one line in a Component 5 Diff Preview (+ in success, - in onSurfaceVariant).
type DiffLineView struct {
	Kind string `json:"kind"` // "add" | "remove" | "context"
	Text string `json:"text"`
}

// ChartPoint represents one day in the 7-day recon activity chart (Series 1 = accent, Series 2 = accent 45%).
type ChartPoint struct {
	Label       string `json:"label"`
	CurrentHits int    `json:"current_hits"`
	PriorHits   int    `json:"prior_hits"`
	CurrentPct  int    `json:"current_pct"`
	PriorPct    int    `json:"prior_pct"`
}

// ReconRowView represents one neutral-colored row in the Recon Digest table.
type ReconRowView struct {
	ASN           string `json:"asn"`
	Hits          int    `json:"hits"`
	UniqueIPs     int    `json:"unique_ips"`
	TopPath       string `json:"top_path"`
	PrevWeekDelta int    `json:"prev_week_delta"`
	DeltaLabel    string `json:"delta_label"`
}

// ReconResponse is returned by GET /api/v1/recon.
type ReconResponse struct {
	ID          string         `json:"id"`
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Date        string         `json:"date"`
	WindowStart string         `json:"window_start"`
	WindowEnd   string         `json:"window_end"`
	TotalHits   int            `json:"total_hits"`
	Rows        []ReconRowView `json:"rows"`
	Series      []ChartPoint   `json:"series"`
}

// TrapsResponse is returned by GET /api/v1/traps.
type TrapsResponse struct {
	ActiveIntrusions []IntrusionAlertView `json:"active_intrusions"`
	Traps            []TrapView           `json:"traps"`
	InternalCount    int                  `json:"internal_count"`
	ExternalCount    int                  `json:"external_count"`
	DiffPreview      []DiffLineView       `json:"diff_preview,omitempty"`
}

// OverviewResponse is returned by GET /api/v1/overview.
type OverviewResponse struct {
	Header           string               `json:"header"`
	GeneratedDate    string               `json:"generated_date"`
	HostsScanned     int                  `json:"hosts_scanned"`
	ActiveFindings   int                  `json:"active_findings"`
	ActiveTraps      int                  `json:"active_traps"`
	ReconHits24h     int                  `json:"recon_hits_24h"`
	SeverityCounts   map[string]int       `json:"severity_counts"`
	ActiveIntrusions []IntrusionAlertView `json:"active_intrusions"`
	ZeroTrust        ZeroTrustView        `json:"zero_trust"`
	PushFindings     []FindingView        `json:"push_findings"`
	RemainingCount   int                  `json:"remaining_count"`
	RemainingLabel   string               `json:"remaining_label,omitempty"`
}

// FindingsResponse is returned by GET /api/v1/findings.
type FindingsResponse struct {
	Total    int           `json:"total"`
	Findings []FindingView `json:"findings"`
}

// scrubSecretString ensures no raw credential pattern survives inside any free-text string.
func scrubSecretString(raw string) string {
	if raw == "" {
		return ""
	}
	sanitized := core.SanitizeEvidence(map[string]any{"value": raw})
	if out, ok := sanitized["value"].(string); ok {
		return out
	}
	return raw
}

// cleanSafeProse redacts accidental secret patterns, defangs embedded HTTP(S) URLs, and enforces copy restraint.
func cleanSafeProse(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	s := scrubSecretString(raw)
	s = defangEmbeddedURLs(s)
	return ui.SanitizeCopy(s)
}

// escapeUntrustedField truncates and escapes attacker-controlled strings and neutralizes '!' as '\x21'.
func escapeUntrustedField(raw string, maxLen int) string {
	s := scrubSecretString(raw)
	safe := core.SanitizeUntrustedText(s, maxLen)
	return strings.ReplaceAll(safe, "!", `\x21`)
}

// defangEmbeddedURLs neutralizes http:// and https:// URLs in prose so links cannot trigger decoys.
func defangEmbeddedURLs(s string) string {
	if !strings.Contains(s, "http://") && !strings.Contains(s, "https://") &&
		!strings.Contains(s, "HTTP://") && !strings.Contains(s, "HTTPS://") {
		return s
	}
	tokens := strings.Fields(s)
	changed := false
	for i, tok := range tokens {
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			trimmed := strings.TrimRight(tok, ".,;)")
			suffix := tok[len(trimmed):]
			tokens[i] = core.DefangURL(trimmed) + suffix
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(tokens, " ")
}

// sanitizeExternalLink permits ONLY http:// or https:// external issue links, blocking javascript:/data: XSS URIs.
func sanitizeExternalLink(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ""
	}
	return u.String()
}

func isTechnicalKey(key string) bool {
	k := strings.ToLower(key)
	for _, tok := range []string{
		"ip", "port", "path", "file", "cve", "id", "hash", "fingerprint",
		"asn", "cmd", "command", "package", "version", "user", "host", "url", "socket", "image",
	} {
		if strings.Contains(k, tok) {
			return true
		}
	}
	return false
}

// buildFindingView converts a core.Finding into a sanitized, localized FindingView.
func (s *Server) buildFindingView(f core.Finding) FindingView {
	f.EnsureFingerprint("")
	shortID := f.ShortID()
	sev := f.Severity
	if !sev.Valid() {
		sev = core.RiskMedium
	}

	var (
		riskRole        = "onSurfaceVariant"
		isIntrusionCard = false
		isCriticalBadge = false
		hasWarningIcon  = false
		hasPassIcon     = false
	)
	switch sev {
	case core.RiskIntrusion:
		riskRole = "error"
		isIntrusionCard = true
	case core.RiskCritical:
		riskRole = "warning"
		isCriticalBadge = true
	case core.RiskHigh:
		riskRole = "warning"
		hasWarningIcon = true
	case core.RiskPass:
		riskRole = "success"
		hasPassIcon = true
	default:
		riskRole = "onSurfaceVariant"
	}

	sevLabel := s.riskLabel(sev)
	title := ui.TruncateTitle(cleanSafeProse(f.Title), ui.MaxFindingTitleRunes)
	if title == "" {
		title = ui.TruncateTitle(cleanSafeProse(f.RuleID), ui.MaxFindingTitleRunes)
	}

	assetLabel := firstNonEmpty(
		cleanSafeProse(f.Asset.Host),
		cleanSafeProse(f.Asset.Name),
		cleanSafeProse(f.Asset.ID),
		s.bundle.msg(i18n.KeyStatusUnknown),
	)
	reachLabel := s.formatReachability(f.Reachability)
	metaLine := assetLabel + " · " + reachLabel

	sanitizedEvidence := core.SanitizeEvidence(f.Evidence)
	historyLine := s.formatHistoryLine(f, sanitizedEvidence)

	// Deterministic RemediationPlan ONLY.
	tplID := cleanSafeProse(f.Remediation.TemplateID)
	// Commands stay as they are apart from secrets, since people copy them into a shell.
	plan := f.Remediation.Map(func(cmd string) string { return strings.TrimSpace(scrubSecretString(cmd)) }, cleanSafeProse)
	for _, n := range slices.Concat(plan.Before, plan.After) {
		for name, v := range n.Args {
			n.Args[name] = cleanSafeProse(v)
		}
	}
	commands := plan.Commands
	remNotes := plan.Notes
	hasRemediation := !plan.Empty()
	var fixHeader string
	if hasRemediation {
		if tplID != "" {
			fixHeader = fmt.Sprintf(s.bundle.msg(i18n.KeyFindingFixWithID), tplID)
		} else {
			fixHeader = s.bundle.msg(i18n.KeyFindingFix)
		}
	}

	// AIExplanation is strictly plain text: flatten markdown code fences/backticks into ordinary prose
	// and remove any AI disclaimers so it is never rendered as a command block.
	aiPlain := flattenPlainAIProse(f.AIExplanation)
	tplPlain := ""
	if aiPlain == "" && strings.TrimSpace(f.Explanation) != "" {
		tplPlain = flattenPlainAIProse(f.Explanation)
	}

	var vulnView *VulnView
	if f.Vuln != nil {
		vulnView = &VulnView{
			ID:               cleanSafeProse(f.Vuln.ID),
			CVE:              cleanSafeProse(f.Vuln.CVE),
			Package:          cleanSafeProse(f.Vuln.Package),
			Ecosystem:        cleanSafeProse(f.Vuln.Ecosystem),
			InstalledVersion: cleanSafeProse(f.Vuln.InstalledVersion),
			FixedVersion:     cleanSafeProse(f.Vuln.FixedVersion),
			KEV:              f.Vuln.KEV,
			EPSS:             fmt.Sprintf("%.3f", f.EPSSScore()),
			CVSS:             fmt.Sprintf("%.1f", f.CVSSScore()),
			EPSSRaw:          f.EPSSScore(),
			CVSSRaw:          f.CVSSScore(),
		}
	}

	evEntries := buildEvidenceEntries(sanitizedEvidence)

	var attackPath []string
	for _, step := range f.AttackPath {
		if cleanedStep := cleanSafeProse(step); cleanedStep != "" {
			attackPath = append(attackPath, cleanedStep)
		}
	}

	firstDate := formatUTCDate(f.FirstSeenAt, f.LastSeenAt, s.now())
	lastDate := formatUTCDate(f.LastSeenAt, f.FirstSeenAt, s.now())

	status := f.Status
	if !status.Valid() {
		status = core.StatusNew
	}

	return FindingView{
		ID:                  f.ID,
		Fingerprint:         f.Fingerprint,
		ShortID:             shortID,
		DetailPath:          FindingDetailPath(shortID),
		RuleID:              cleanSafeProse(f.RuleID),
		Module:              cleanSafeProse(f.Module),
		Title:               title,
		Severity:            sev,
		SeverityLabel:       sevLabel,
		RiskRole:            riskRole,
		IsIntrusionCard:     isIntrusionCard,
		IsCriticalBadge:     isCriticalBadge,
		HasWarningIcon:      hasWarningIcon,
		HasPassIcon:         hasPassIcon,
		Status:              string(status),
		StatusLabel:         s.statusLabel(status),
		AssetHost:           cleanSafeProse(f.Asset.Host),
		AssetLabel:          assetLabel,
		AssetLocation:       cleanSafeProse(f.Asset.Location),
		AssetScope:          firstNonEmpty(string(f.Asset.Scope), string(core.AssetScopeHost)),
		ReachabilityLevel:   firstNonEmpty(string(f.Reachability.Level), string(core.ReachUnknown)),
		ReachabilityLabel:   reachLabel,
		MetaLine:            metaLine,
		HistoryLine:         historyLine,
		HasRemediation:      hasRemediation,
		FixHeader:           fixHeader,
		TemplateID:          tplID,
		Before:              plan.Before,
		Commands:            commands,
		CommandsJoined:      strings.Join(commands, "\n"),
		Tried:               plan.Tried,
		Confirm:             plan.Confirm,
		After:               plan.After,
		Undo:                plan.Undo,
		RemediationNotes:    remNotes,
		AIExplanation:       aiPlain,
		TemplateExplanation: tplPlain,
		Vuln:                vulnView,
		Evidence:            sanitizedEvidence,
		EvidenceEntries:     evEntries,
		AttackPath:          attackPath,
		TicketURL:           sanitizeExternalLink(f.TicketURL),
		FirstSeenDate:       firstDate,
		LastSeenDate:        lastDate,
		FooterLine:          shortID + " · " + firstDate,
		CLICommand:          fmt.Sprintf(s.bundle.msg(KeyLocalCLIHint), shortID),
	}
}

// flattenPlainAIProse strips markdown code fences and backticks, scrubs secrets, and runs SanitizeCopy
// so LLM explanations always render as plain prose and never as command blocks.
func flattenPlainAIProse(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	cleaned := strings.ReplaceAll(raw, "```bash", " ")
	cleaned = strings.ReplaceAll(cleaned, "```sh", " ")
	cleaned = strings.ReplaceAll(cleaned, "```shell", " ")
	cleaned = strings.ReplaceAll(cleaned, "```", " ")
	cleaned = strings.ReplaceAll(cleaned, "`", "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", " ")
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	return cleanSafeProse(cleaned)
}

func buildEvidenceEntries(ev map[string]any) []EvidenceEntry {
	if len(ev) == 0 {
		return nil
	}
	keys := make([]string, 0, len(ev))
	for k := range ev {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]EvidenceEntry, 0, len(keys))
	for _, k := range keys {
		val := ev[k]
		if val == nil {
			continue
		}
		var strVal string
		switch tv := val.(type) {
		case string:
			strVal = cleanSafeProse(tv)
		case bool:
			if tv {
				strVal = "true"
			} else {
				strVal = "false"
			}
		case float64:
			if tv == float64(int64(tv)) {
				strVal = strconv.FormatInt(int64(tv), 10)
			} else {
				strVal = strconv.FormatFloat(tv, 'f', -1, 64)
			}
		case int:
			strVal = strconv.Itoa(tv)
		case int64:
			strVal = strconv.FormatInt(tv, 10)
		default:
			b, err := json.Marshal(tv)
			if err == nil {
				strVal = cleanSafeProse(string(b))
			}
		}
		if strVal == "" {
			continue
		}
		entries = append(entries, EvidenceEntry{
			Key:    cleanSafeProse(k),
			Value:  strVal,
			IsMono: isTechnicalKey(k),
		})
	}
	return entries
}

func (s *Server) formatReachability(r core.Reachability) string {
	var base string
	switch r.Level {
	case core.ReachPublicVerified:
		base = s.bundle.msg(i18n.KeyReachPublicVerified)
	case core.ReachPublicInferred:
		base = s.bundle.msg(i18n.KeyReachPublicInferred)
	case core.ReachInternalOnly:
		base = s.bundle.msg(i18n.KeyReachInternalOnly)
	case core.ReachLocalOnly:
		base = s.bundle.msg(i18n.KeyReachLocalOnly)
	case core.ReachInstalledNotRunning:
		base = s.bundle.msg(i18n.KeyReachInstalledNotRunning)
	default:
		base = s.bundle.msg(i18n.KeyReachUnknown)
	}
	if detail := cleanSafeProse(r.Detail); detail != "" {
		return base + " · " + detail
	}
	return base
}

func (s *Server) formatHistoryLine(f core.Finding, ev map[string]any) string {
	if f.HistoryDays == nil {
		return ""
	}
	days := *f.HistoryDays
	if days < 0 {
		days = 0
	}
	if ev != nil {
		if inact, ok := intFromMap(ev, "inactive_days"); ok && inact >= 0 {
			return fmt.Sprintf(s.bundle.msg(i18n.KeyHistoryLastLoginDays), inact, days)
		}
		if lastDays, ok := intFromMap(ev, "last_login_days"); ok && lastDays >= 0 {
			return fmt.Sprintf(s.bundle.msg(i18n.KeyHistoryLastLoginDays), lastDays, days)
		}
	}
	return fmt.Sprintf(s.bundle.msg(i18n.KeyHistoryLastLoginUnknown), days)
}

func intFromMap(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func (s *Server) riskLabel(r core.RiskLevel) string {
	switch r {
	case core.RiskIntrusion:
		return s.bundle.msg(i18n.KeyRiskIntrusion)
	case core.RiskCritical:
		return s.bundle.msg(i18n.KeyRiskCritical)
	case core.RiskHigh:
		return s.bundle.msg(i18n.KeyRiskHigh)
	case core.RiskMedium:
		return s.bundle.msg(i18n.KeyRiskMedium)
	case core.RiskLow:
		return s.bundle.msg(i18n.KeyRiskLow)
	case core.RiskRecon:
		return s.bundle.msg(i18n.KeyRiskRecon)
	case core.RiskPass:
		return s.bundle.msg(i18n.KeyRiskPass)
	case core.RiskNA:
		return s.bundle.msg(i18n.KeyRiskNA)
	default:
		return string(r)
	}
}

func (s *Server) statusLabel(st core.FindingStatus) string {
	switch st {
	case core.StatusFixed:
		return s.bundle.msg(i18n.KeyStatusFixed)
	case core.StatusNotified:
		return s.bundle.msg(i18n.KeyStatusNotified)
	case core.StatusTicketed:
		return s.bundle.msg(i18n.KeyStatusTicketed)
	case core.StatusRegressed:
		return s.bundle.msg(i18n.KeyStatusRegressed)
	case core.StatusAccepted:
		return s.bundle.msg(i18n.KeyStatusAccepted)
	case core.StatusAllowlisted:
		return s.bundle.msg(i18n.KeyStatusAllowlisted)
	default:
		return s.bundle.msg(i18n.KeyStatusNew)
	}
}

// buildZeroTrustView computes the 6-law Zero Trust score and coverage view.
func (s *Server) buildZeroTrustView(facts []core.Fact, findings []core.Finding, now time.Time) ZeroTrustView {
	evalFn := s.cfg.ZeroTrustEvaluator
	if evalFn == nil {
		evalFn = func(eval core.EvalContext, fs []core.Finding) core.ZeroTrustScore {
			return ztv2.EvaluateAllLaws(context.Background(), eval, fs)
		}
	}
	evalCtx := core.NewEvalContext(facts, s.cfg.AppConfig, now)
	zt := core.CalculateZeroTrustScore(evalFn(evalCtx, findings).Laws)

	lawViews := make([]ZeroTrustLawView, 0, len(zt.Laws))
	for _, law := range zt.Laws {
		statusLabel := s.bundle.msg(i18n.KeyStatusNotAssessed)
		segmentKind := "na"
		summary := s.bundle.msg(i18n.KeyStatusNotAssessed)

		switch law.Status {
		case core.ZTPass:
			statusLabel = s.bundle.msg(i18n.KeyZTPass)
			segmentKind = "pass"
			if cleaned := cleanSafeProse(law.Summary); cleaned != "" {
				summary = cleaned
			} else {
				summary = statusLabel
			}
		case core.ZTPartial:
			statusLabel = s.bundle.msg(i18n.KeyZTPartial)
			segmentKind = "warning"
			if cleaned := cleanSafeProse(law.Summary); cleaned != "" {
				summary = cleaned
			} else {
				summary = statusLabel
			}
		case core.ZTFail:
			statusLabel = s.bundle.msg(i18n.KeyZTFail)
			segmentKind = "warning"
			if cleaned := cleanSafeProse(law.Summary); cleaned != "" {
				summary = cleaned
			} else {
				summary = statusLabel
			}
		default:
			// Unassessed laws strictly display "Not assessed" without explanatory excuses.
			statusLabel = s.bundle.msg(i18n.KeyStatusNotAssessed)
			segmentKind = "na"
			summary = s.bundle.msg(i18n.KeyStatusNotAssessed)
		}

		lawViews = append(lawViews, ZeroTrustLawView{
			ID:          string(law.ID),
			Name:        cleanSafeProse(law.Name),
			Status:      string(law.Status),
			StatusLabel: statusLabel,
			SegmentKind: segmentKind,
			Score:       law.Score,
			FindingIDs:  law.FindingIDs,
			Summary:     summary,
		})
	}

	ztSummary := cleanSafeProse(zt.Summary())
	return ZeroTrustView{
		Score:         zt.Score,
		HasScore:      zt.HasScore,
		AssessedCount: zt.AssessedCount,
		TotalLaws:     zt.TotalLaws,
		Summary:       ztSummary,
		HeaderText:    fmt.Sprintf(s.bundle.msg(i18n.KeyZTHeader), ztSummary),
		Laws:          lawViews,
	}
}

// loadActiveIntrusions queries internal canary intrusion alerts from SQLite and merges any configured alerts,
// truncating and escaping all untrusted attacker fields.
func (s *Server) loadActiveIntrusions(ctx context.Context) ([]IntrusionAlertView, error) {
	trapsList, err := s.cfg.Store.ListTraps(ctx, "", false)
	if err != nil {
		return nil, err
	}
	trapByID := make(map[string]core.IssuedTrap, len(trapsList))
	trapByToken := make(map[string]core.IssuedTrap, len(trapsList))
	for _, t := range trapsList {
		trapByID[t.ID] = t
		trapByToken[t.TokenID] = t
	}

	events, err := s.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            core.TrapTierInternal,
		Kind:            core.TrapEventIntrusion,
		ExcludeSelfTest: true,
	})
	if err != nil {
		return nil, err
	}

	out := make([]IntrusionAlertView, 0, len(events))
	for _, ev := range events {
		if ev.SelfTest || ev.PublicScanner {
			continue
		}
		trap, ok := trapByID[ev.TrapID]
		if !ok {
			trap = trapByToken[ev.TokenID]
		}
		alert := core.IntrusionAlert{
			ID:        ev.ID,
			Severity:  core.RiskIntrusion,
			Trap:      trap,
			Event:     ev,
			CreatedAt: ev.TriggeredAt,
		}
		out = append(out, s.buildIntrusionView(alert))
	}
	return out, nil
}

func (s *Server) buildIntrusionView(alert core.IntrusionAlert) IntrusionAlertView {
	unknown := s.bundle.msg(i18n.KeyStatusUnknown)
	host := cleanSafeProse(firstNonEmpty(alert.Event.Host, alert.Trap.Host))
	title := s.bundle.msg(i18n.KeyIntrusionTitle)
	if host != "" {
		title = fmt.Sprintf(s.bundle.msg(i18n.KeyIntrusionTitleWithHost), host)
	} else {
		host = unknown
	}

	ts := alert.Event.TriggeredAt
	if ts.IsZero() {
		ts = alert.CreatedAt
	}
	timeStr := unknown
	if !ts.IsZero() {
		timeStr = ts.UTC().Format(time.RFC3339)
	}

	decoyParts := make([]string, 0, 2)
	if p := cleanSafeProse(alert.Trap.PluginID); p != "" {
		decoyParts = append(decoyParts, p)
	}
	if loc := strings.TrimSpace(alert.Trap.Location); loc != "" {
		if strings.HasPrefix(strings.ToLower(loc), "http://") || strings.HasPrefix(strings.ToLower(loc), "https://") {
			decoyParts = append(decoyParts, escapeUntrustedField(core.DefangURL(loc), 120))
		} else {
			decoyParts = append(decoyParts, escapeUntrustedField(loc, 120))
		}
	} else if alert.Trap.DefangedURL != "" {
		decoyParts = append(decoyParts, escapeUntrustedField(alert.Trap.DefangedURL, 120))
	} else if alert.Trap.CallbackURL != "" {
		decoyParts = append(decoyParts, escapeUntrustedField(core.DefangURL(alert.Trap.CallbackURL), 120))
	}
	decoyStr := unknown
	if len(decoyParts) > 0 {
		decoyStr = strings.Join(decoyParts, " · ")
	}

	srcIP := unknown
	if strings.TrimSpace(alert.Event.SourceIP) != "" {
		srcIP = escapeUntrustedField(alert.Event.SourceIP, 64)
	}
	asn := unknown
	if strings.TrimSpace(alert.Event.ASN) != "" {
		asn = escapeUntrustedField(alert.Event.ASN, 64)
		if c := strings.TrimSpace(alert.Event.Country); c != "" {
			asn += " · " + escapeUntrustedField(c, 16)
		}
	}

	credRaw := strings.TrimSpace(alert.Event.CredentialUsed)
	if credRaw == "" {
		credRaw = strings.TrimSpace(alert.Trap.CredentialHint)
	}
	cred := unknown
	if credRaw != "" {
		cred = escapeUntrustedField(credRaw, 128)
	}

	ua := unknown
	if strings.TrimSpace(alert.Event.UserAgent) != "" {
		ua = escapeUntrustedField(alert.Event.UserAgent, 160)
	}

	reqRaw := strings.TrimSpace(alert.Event.RequestSummary)
	if reqRaw == "" {
		reqRaw = strings.TrimSpace(alert.Event.RoutePath)
	}
	reqSummary := ""
	if reqRaw != "" {
		reqSummary = escapeUntrustedField(core.DefangURL(reqRaw), 200)
	}

	var aiLines, detLines []string
	if strings.TrimSpace(alert.AIIntelBrief) != "" {
		aiLines = splitMaxLines(flattenPlainAIProse(alert.AIIntelBrief), 5)
	} else if strings.TrimSpace(alert.IntelBrief) != "" {
		detLines = splitMaxLines(cleanSafeProse(alert.IntelBrief), 5)
	}

	return IntrusionAlertView{
		ID:              firstNonEmpty(cleanSafeProse(alert.ID), "intrusion"),
		Severity:        string(core.RiskIntrusion),
		SeverityLabel:   s.bundle.msg(i18n.KeyRiskIntrusion),
		Title:           cleanSafeProse(title),
		Host:            host,
		Time:            timeStr,
		Decoy:           decoyStr,
		SourceIP:        srcIP,
		ASN:             asn,
		Credential:      cred,
		UserAgent:       ua,
		RequestSummary:  reqSummary,
		IntelBriefLines: detLines,
		AIIntelLines:    aiLines,
		Actions: []string{
			s.bundle.msg(i18n.KeyIntrusionActionIsolate),
			s.bundle.msg(i18n.KeyIntrusionActionBlock),
			s.bundle.msg(i18n.KeyIntrusionActionRotate),
			s.bundle.msg(i18n.KeyIntrusionActionReview),
		},
	}
}

// buildOverview constructs the OverviewResponse for GET /api/v1/overview and SSR "/".
func (s *Server) buildOverview(ctx context.Context) (OverviewResponse, error) {
	now := s.now()
	allFindings, err := s.cfg.Store.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return OverviewResponse{}, err
	}
	facts, err := s.cfg.Store.ListFacts(ctx, "", "")
	if err != nil {
		return OverviewResponse{}, err
	}
	intrusions, err := s.loadActiveIntrusions(ctx)
	if err != nil {
		return OverviewResponse{}, err
	}
	activeTrapsList, err := s.cfg.Store.ListTraps(ctx, "", true)
	if err != nil {
		return OverviewResponse{}, err
	}
	reconDigest, err := traps.BuildReconDigest(ctx, s.cfg.Store, now)
	if err != nil {
		return OverviewResponse{}, err
	}

	hostSet := make(map[string]bool)
	if s.cfg.AppConfig != nil {
		for _, t := range s.cfg.AppConfig.Targets {
			if id := strings.TrimSpace(t.ID); id != "" {
				hostSet[id] = true
			}
		}
	}
	for _, fact := range facts {
		if tid := strings.TrimSpace(fact.TargetID); tid != "" {
			hostSet[tid] = true
		}
	}
	for _, f := range allFindings {
		if h := strings.TrimSpace(f.Asset.Host); h != "" {
			hostSet[h] = true
		}
	}
	hostCount := len(hostSet)

	sevCounts := map[string]int{
		string(core.RiskIntrusion): len(intrusions),
		string(core.RiskCritical):  0,
		string(core.RiskHigh):      0,
		string(core.RiskMedium):    0,
		string(core.RiskLow):       0,
	}
	activeTotal := 0
	for _, f := range allFindings {
		if f.Status.IsSuppressed() || f.Status == core.StatusFixed {
			continue
		}
		if f.Severity == core.RiskPass || f.Severity == core.RiskNA || f.Severity == core.RiskRecon {
			continue
		}
		activeTotal++
		sevCounts[string(f.Severity)]++
	}

	pushedRaw := core.SelectTopPushFindings(allFindings)
	pushedViews := make([]FindingView, 0, len(pushedRaw))
	for _, f := range pushedRaw {
		pushedViews = append(pushedViews, s.buildFindingView(f))
	}

	remaining := 0
	if activeTotal > len(pushedViews) {
		remaining = activeTotal - len(pushedViews)
	}
	remLabel := ""
	if remaining > 0 {
		remLabel = fmt.Sprintf(s.bundle.msg(i18n.KeyAuditRemaining), remaining)
	}

	genDate := now.UTC().Format("2006-01-02")
	var header string
	if hostCount == 1 {
		header = fmt.Sprintf(s.bundle.msg(i18n.KeyAuditHeaderOne), genDate)
	} else {
		header = fmt.Sprintf(s.bundle.msg(i18n.KeyAuditHeaderMany), hostCount, genDate)
	}

	ztView := s.buildZeroTrustView(facts, allFindings, now)

	return OverviewResponse{
		Header:           cleanSafeProse(header),
		GeneratedDate:    genDate,
		HostsScanned:     hostCount,
		ActiveFindings:   activeTotal,
		ActiveTraps:      len(activeTrapsList),
		ReconHits24h:     reconDigest.TotalHits,
		SeverityCounts:   sevCounts,
		ActiveIntrusions: intrusions,
		ZeroTrust:        ztView,
		PushFindings:     pushedViews,
		RemainingCount:   remaining,
		RemainingLabel:   remLabel,
	}, nil
}

// buildTraps constructs the sanitized TrapsResponse for GET /api/v1/traps.
func (s *Server) buildTraps(ctx context.Context) (TrapsResponse, error) {
	intrusions, err := s.loadActiveIntrusions(ctx)
	if err != nil {
		return TrapsResponse{}, err
	}
	list, err := s.cfg.Store.ListTraps(ctx, "", false)
	if err != nil {
		return TrapsResponse{}, err
	}

	views := make([]TrapView, 0, len(list))
	internalCount := 0
	externalCount := 0
	var diffLines []DiffLineView

	for _, t := range list {
		tierLabel := s.bundle.msg(KeyTrapTierExternal)
		if t.Tier == core.TrapTierInternal {
			tierLabel = s.bundle.msg(KeyTrapTierInternal)
			internalCount++
		} else {
			externalCount++
		}
		defanged := t.DefangedURL
		if defanged == "" && t.CallbackURL != "" {
			defanged = core.DefangURL(t.CallbackURL)
		} else if defanged != "" {
			defanged = core.DefangURL(defanged)
		}

		loc := t.Location
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(loc)), "http://") ||
			strings.HasPrefix(strings.ToLower(strings.TrimSpace(loc)), "https://") {
			loc = core.DefangURL(loc)
		}

		views = append(views, TrapView{
			ID:             cleanSafeProse(t.ID),
			TokenID:        cleanSafeProse(t.TokenID),
			PluginID:       cleanSafeProse(t.PluginID),
			Tier:           string(t.Tier),
			TierLabel:      tierLabel,
			Host:           firstNonEmpty(cleanSafeProse(t.Host), s.bundle.msg(i18n.KeyStatusUnknown)),
			Location:       escapeUntrustedField(loc, 160),
			DefangedURL:    escapeUntrustedField(defanged, 200),
			CredentialHint: escapeUntrustedField(t.CredentialHint, 96),
			Active:         t.Active,
			CreatedDate:    formatUTCDate(t.CreatedAt, time.Time{}, s.now()),
		})

		if rawDiff, ok := t.Metadata["diff_preview"]; ok && len(diffLines) == 0 && strings.TrimSpace(rawDiff) != "" {
			diffLines = parseDiffLines(rawDiff)
		}
	}

	return TrapsResponse{
		ActiveIntrusions: intrusions,
		Traps:            views,
		InternalCount:    internalCount,
		ExternalCount:    externalCount,
		DiffPreview:      diffLines,
	}, nil
}

func parseDiffLines(diff string) []DiffLineView {
	trimmed := strings.TrimRight(diff, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return nil
	}
	rawLines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	out := make([]DiffLineView, 0, len(rawLines))
	for _, line := range rawLines {
		safeLine := strings.ReplaceAll(scrubSecretString(line), "!", `\x21`)
		switch {
		case strings.HasPrefix(safeLine, "+"):
			out = append(out, DiffLineView{Kind: "add", Text: safeLine})
		case strings.HasPrefix(safeLine, "-"):
			out = append(out, DiffLineView{Kind: "remove", Text: safeLine})
		default:
			out = append(out, DiffLineView{Kind: "context", Text: safeLine})
		}
	}
	return out
}

// buildRecon constructs the neutral-colored ReconResponse + 7-day 2-series chart data for GET /api/v1/recon.
func (s *Server) buildRecon(ctx context.Context) (ReconResponse, error) {
	now := s.now()
	digest, err := traps.BuildReconDigest(ctx, s.cfg.Store, now)
	if err != nil {
		return ReconResponse{}, err
	}

	rows := make([]ReconRowView, 0, len(digest.ByASN))
	for _, st := range digest.ByASN {
		asn := escapeUntrustedField(st.ASN, 64)
		if strings.TrimSpace(asn) == "" {
			asn = s.bundle.msg(i18n.KeyStatusUnknown)
		}
		topPath := escapeUntrustedField(st.TopPath, 96)
		if strings.TrimSpace(topPath) == "" {
			topPath = "/"
		}
		deltaLabel := "0"
		if st.PrevWeekDelta > 0 {
			deltaLabel = fmt.Sprintf("+%d", st.PrevWeekDelta)
		} else if st.PrevWeekDelta < 0 {
			deltaLabel = strconv.Itoa(st.PrevWeekDelta)
		}
		rows = append(rows, ReconRowView{
			ASN:           asn,
			Hits:          st.Hits,
			UniqueIPs:     st.UniqueIPs,
			TopPath:       topPath,
			PrevWeekDelta: st.PrevWeekDelta,
			DeltaLabel:    deltaLabel,
		})
	}

	// Query 14 days of external recon events for the 2-series chart (Series 1 = current 7d, Series 2 = prior 7d).
	events14d, err := s.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            core.TrapTierExternal,
		Kind:            core.TrapEventRecon,
		ExcludeSelfTest: true,
		Since:           now.Add(-14 * 24 * time.Hour),
		Until:           now,
	})
	if err != nil {
		return ReconResponse{}, err
	}

	series := buildSevenDaySeries(events14d, now)
	dateStr := formatUTCDate(digest.WindowEnd, digest.WindowStart, now)

	return ReconResponse{
		ID:          digest.ID,
		Severity:    s.bundle.msg(i18n.KeyRiskRecon),
		Title:       fmt.Sprintf(s.bundle.msg(i18n.KeyReconTitle), dateStr),
		Date:        dateStr,
		WindowStart: digest.WindowStart.UTC().Format(time.RFC3339),
		WindowEnd:   digest.WindowEnd.UTC().Format(time.RFC3339),
		TotalHits:   digest.TotalHits,
		Rows:        rows,
		Series:      series,
	}, nil
}

func buildSevenDaySeries(events []core.TrapTriggerEvent, now time.Time) []ChartPoint {
	endDay := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	hitsByDay := make(map[string]int, 14)
	for _, ev := range events {
		if ev.SelfTest || ev.PublicScanner || ev.Tier != core.TrapTierExternal {
			continue
		}
		dayKey := ev.TriggeredAt.UTC().Format("2006-01-02")
		hitsByDay[dayKey]++
	}

	points := make([]ChartPoint, 7)
	maxHits := 1
	for i := 0; i < 7; i++ {
		day := endDay.AddDate(0, 0, -(6 - i))
		prevDay := day.AddDate(0, 0, -7)
		cur := hitsByDay[day.Format("2006-01-02")]
		prv := hitsByDay[prevDay.Format("2006-01-02")]
		if cur > maxHits {
			maxHits = cur
		}
		if prv > maxHits {
			maxHits = prv
		}
		points[i] = ChartPoint{
			Label:       day.Format("01-02"),
			CurrentHits: cur,
			PriorHits:   prv,
		}
	}
	for i := range points {
		points[i].CurrentPct = (points[i].CurrentHits * 100) / maxHits
		points[i].PriorPct = (points[i].PriorHits * 100) / maxHits
	}
	return points
}

func splitMaxLines(s string, maxLines int) []string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, maxLines)
	for _, l := range lines {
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

func formatUTCDate(primary, secondary, fallback time.Time) string {
	if !primary.IsZero() {
		return primary.UTC().Format("2006-01-02")
	}
	if !secondary.IsZero() {
		return secondary.UTC().Format("2006-01-02")
	}
	return fallback.UTC().Format("2006-01-02")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
