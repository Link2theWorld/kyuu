package exporters

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

// DefaultHTMLToolVersion is the default KYUU version recorded in HTML output.
const DefaultHTMLToolVersion = "0.1.0"

// HTMLOption configures optional HTML audit report behavior.
type HTMLOption func(*htmlConfig)

type htmlConfig struct {
	toolVersion string
}

// WithHTMLToolVersion sets the KYUU version recorded in the generated HTML report.
func WithHTMLToolVersion(version string) HTMLOption {
	return func(c *htmlConfig) {
		if strings.TrimSpace(version) != "" {
			c.toolVersion = strings.TrimSpace(version)
		}
	}
}

type htmlSeverityCounts struct {
	Intrusion int
	Critical  int
	High      int
	Medium    int
	Low       int
	Other     int
}

type htmlReportView struct {
	GeneratedAt            string
	ToolVersion            string
	TargetsScanned         int
	TotalFindings          int
	ActiveFindings         int
	RemainingCount         int
	LLMUsed                bool
	IntelUpdatedAt         string
	ZeroTrustSummary       string
	ZeroTrustScoreValue    string
	ZeroTrustCoverageValue string
	ZeroTrustAssessed      bool
	Laws                   []htmlLawView
	Intrusions             []htmlIntrusionView
	FailedSources          []htmlSourceFailureView
	Unread                 []htmlSourceFailureView
	Findings               []htmlFindingView
	Counts                 htmlSeverityCounts
	IntrusionCount         int
}

type htmlLawView struct {
	ID          string
	Name        string
	Status      string
	StatusClass string
	Score       string
	Summary     string
}

type htmlIntrusionView struct {
	Title     string
	CreatedAt string
	TrapID    string
	Source    string
}

type htmlSourceFailureView struct {
	Label string
	Error string
}

type htmlFindingView struct {
	ShortID             string
	Title               string
	RuleID              string
	Module              string
	Severity            string
	SeverityClass       string
	Status              string
	TicketURL           string
	Asset               string
	Reachability        string
	Vuln                string
	Explanation         string
	AIExplanation       string
	RemediationTemplate string
	RemediationNotes    string
	Plan                []htmlPlanPart
	AttackPath          []string
	EvidenceJSON        string
	HasEvidence         bool
	FirstSeenAt         string
	LastSeenAt          string
}

// WriteAuditHTML writes a self-contained, script-free HTML audit report to w.
// Findings pass through the same evidence and copy sanitization used by JSONL/SARIF exports.
func WriteAuditHTML(w io.Writer, report *core.AuditReport, opts ...HTMLOption) error {
	if w == nil {
		return errors.New("exporters(html): nil writer")
	}
	if report == nil {
		return errors.New("exporters(html): nil audit report")
	}
	cfg := htmlConfig{toolVersion: DefaultHTMLToolVersion}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	view, err := buildHTMLReportView(report, cfg)
	if err != nil {
		return err
	}
	return htmlReportTemplate.Execute(w, view)
}

// ValidateAuditHTMLPath checks that path can be replaced by an atomic HTML export without writing the report.
// It creates missing parent directories and a temporary probe beside the target, then removes that probe.
func ValidateAuditHTMLPath(path string) error {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return errors.New("exporters(html): output path cannot be empty")
	}
	if htmlPathImpliesDirectory(clean) {
		return fmt.Errorf("exporters(html): output path %q denotes a directory", clean)
	}
	if info, err := os.Stat(clean); err == nil {
		if info.IsDir() {
			return fmt.Errorf("exporters(html): output path %q is a directory", clean)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("exporters(html): inspect output path: %w", err)
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("exporters(html): create output directory: %w", err)
	}
	probe, err := os.CreateTemp(dir, ".kyuu-html-preflight-*")
	if err != nil {
		return fmt.Errorf("exporters(html): probe output directory: %w", err)
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if closeErr != nil {
		if removeErr != nil {
			_ = os.Remove(probePath)
		}
		return fmt.Errorf("exporters(html): close output probe: %w", closeErr)
	}
	if removeErr != nil {
		return fmt.Errorf("exporters(html): remove output probe: %w", removeErr)
	}
	return nil
}

// ExportAuditHTMLFile atomically writes a self-contained HTML audit report to path with 0600 permissions.
func ExportAuditHTMLFile(path string, report *core.AuditReport, opts ...HTMLOption) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("exporters(html): output path cannot be empty")
	}
	var buf bytes.Buffer
	if err := WriteAuditHTML(&buf, report, opts...); err != nil {
		return err
	}
	return writeFileAtomic(path, buf.Bytes(), 0o600)
}

func buildHTMLReportView(report *core.AuditReport, cfg htmlConfig) (htmlReportView, error) {
	scoreValue, coverageValue := htmlZeroTrustSummaryParts(report.ZeroTrust)
	view := htmlReportView{
		GeneratedAt:            formatHTMLTime(report.GeneratedAt),
		ToolVersion:            cfg.toolVersion,
		TargetsScanned:         report.TargetsScanned,
		TotalFindings:          len(report.Findings),
		RemainingCount:         report.RemainingCount,
		LLMUsed:                report.LLMUsed,
		IntelUpdatedAt:         formatHTMLTime(report.IntelUpdatedAt),
		ZeroTrustSummary:       report.ZeroTrust.Summary(),
		ZeroTrustScoreValue:    scoreValue,
		ZeroTrustCoverageValue: coverageValue,
		ZeroTrustAssessed:      report.ZeroTrust.HasScore,
	}

	for _, law := range report.ZeroTrust.Laws {
		status := string(law.Status)
		if !law.Status.Valid() {
			status = string(core.ZTNotAssessed)
		}
		score := "—"
		if status != string(core.ZTNotAssessed) {
			score = fmt.Sprintf("%d/100", law.ResolvedScore())
		}
		view.Laws = append(view.Laws, htmlLawView{
			ID:          string(law.ID),
			Name:        cleanHTMLText(law.Name),
			Status:      strings.ReplaceAll(status, "_", " "),
			StatusClass: "zt-" + strings.ReplaceAll(status, "_", "-"),
			Score:       score,
			Summary:     cleanHTMLText(law.Summary),
		})
	}

	view.IntrusionCount = len(report.ActiveIntrusions)
	for _, alert := range report.ActiveIntrusions {
		view.Intrusions = append(view.Intrusions, htmlIntrusionView{
			Title:     cleanHTMLText(alert.Title),
			CreatedAt: formatHTMLTime(alert.CreatedAt),
			TrapID:    cleanHTMLText(alert.Trap.ID),
			Source:    cleanHTMLText(alert.Event.SourceIP),
		})
	}

	for _, failed := range report.FailedSources {
		view.FailedSources = append(view.FailedSources, htmlSourceFailureView{
			Label: cleanHTMLText(failed.Label()),
			Error: cleanHTMLText(failed.Error),
		})
	}

	for _, u := range report.Unread {
		view.Unread = append(view.Unread, htmlSourceFailureView{Label: cleanHTMLText(u.TargetID), Error: cleanHTMLText(u.Part)})
	}

	for i, raw := range report.Findings {
		clean := sanitizeFindingForExport(raw)
		if err := core.ValidateEvidence(clean.Evidence); err != nil {
			return htmlReportView{}, fmt.Errorf("exporters(html): finding %d failed evidence sanitization: %w", i, err)
		}
		item := htmlFindingView{
			ShortID:             clean.ShortID(),
			Title:               clean.Title,
			RuleID:              clean.RuleID,
			Module:              clean.Module,
			Severity:            string(clean.Severity),
			SeverityClass:       htmlSeverityClass(clean.Severity),
			Status:              string(clean.Status),
			TicketURL:           redactSecretText(strings.TrimSpace(clean.TicketURL)),
			Asset:               htmlAssetLabel(clean.Asset),
			Reachability:        htmlReachabilityLabel(clean.Reachability),
			Vuln:                htmlVulnLabel(clean),
			Explanation:         clean.Explanation,
			AIExplanation:       clean.AIExplanation,
			RemediationTemplate: clean.Remediation.TemplateID,
			RemediationNotes:    clean.Remediation.Notes,
			Plan:                htmlPlan(clean.Remediation),
			AttackPath:          clean.AttackPath,
			FirstSeenAt:         formatHTMLTime(clean.FirstSeenAt),
			LastSeenAt:          formatHTMLTime(clean.LastSeenAt),
		}
		if len(clean.Evidence) > 0 {
			rawEvidence, err := json.MarshalIndent(clean.Evidence, "", "  ")
			if err != nil {
				return htmlReportView{}, fmt.Errorf("exporters(html): encode finding %d evidence: %w", i, err)
			}
			item.EvidenceJSON = string(rawEvidence)
			item.HasEvidence = true
		}
		view.Findings = append(view.Findings, item)
		if clean.Status.IsActive() {
			view.ActiveFindings++
		}
		switch clean.Severity {
		case core.RiskIntrusion:
			view.Counts.Intrusion++
		case core.RiskCritical:
			view.Counts.Critical++
		case core.RiskHigh:
			view.Counts.High++
		case core.RiskMedium:
			view.Counts.Medium++
		case core.RiskLow:
			view.Counts.Low++
		default:
			view.Counts.Other++
		}
	}
	return view, nil
}

func htmlPathImpliesDirectory(path string) bool {
	end := len(path)
	for end > 0 && os.IsPathSeparator(path[end-1]) {
		end--
	}
	if end != len(path) {
		return true
	}
	if end == 0 {
		return false
	}
	base := filepath.Base(path[:end])
	return base == "." || base == ".."
}

func cleanHTMLText(s string) string {
	return notifiers.CleanCopy(notifiers.DefangURLsInText(redactSecretText(s)))
}

func formatHTMLTime(t time.Time) string {
	if t.IsZero() {
		return "not recorded"
	}
	return t.UTC().Format(time.RFC3339)
}

func htmlZeroTrustSummaryParts(score core.ZeroTrustScore) (string, string) {
	total := score.TotalLaws
	if total <= 0 {
		total = core.TotalZeroTrustLaws
	}
	if !score.HasScore || score.AssessedCount == 0 {
		return "N/A", fmt.Sprintf("0/%d assessed", total)
	}
	return fmt.Sprintf("%d/100", score.Score), fmt.Sprintf("%d/%d assessed", score.AssessedCount, total)
}

func htmlSeverityClass(severity core.RiskLevel) string {
	switch severity {
	case core.RiskIntrusion:
		return "severity-intrusion"
	case core.RiskCritical:
		return "severity-critical"
	case core.RiskHigh:
		return "severity-high"
	case core.RiskMedium:
		return "severity-medium"
	case core.RiskLow:
		return "severity-low"
	case core.RiskRecon:
		return "severity-recon"
	case core.RiskPass:
		return "severity-pass"
	default:
		return "severity-other"
	}
}

// htmlPlanPart is a part of a plan. Label is empty when the plan has no other part.
type htmlPlanPart struct {
	Label string
	core.PlanPart
}

func htmlPlan(p core.RemediationPlan) []htmlPlanPart {
	var out []htmlPlanPart
	parts := p.Parts()
	for _, part := range parts {
		h := htmlPlanPart{PlanPart: part}
		if len(parts) > 1 {
			h.Label = part.Kind.Label()
		}
		out = append(out, h)
	}
	return out
}

func htmlAssetLabel(asset core.Asset) string {
	name := cleanHTMLText(asset.Name)
	if name == "" {
		name = cleanHTMLText(asset.ID)
	}
	host := cleanHTMLText(asset.Host)
	if host != "" && !strings.Contains(name, host) {
		if name == "" {
			return host
		}
		return name + " · " + host
	}
	if name == "" {
		return "unknown asset"
	}
	return name
}

func htmlReachabilityLabel(r core.Reachability) string {
	level := strings.ReplaceAll(string(r.Level), "_", " ")
	if level == "" {
		return "unknown"
	}
	if r.Verified {
		return level + " · verified"
	}
	return level
}

func htmlVulnLabel(f core.Finding) string {
	if f.Vuln == nil {
		return ""
	}
	id := f.Vuln.CVE
	if id == "" {
		id = f.Vuln.ID
	}
	parts := make([]string, 0, 4)
	if id != "" {
		parts = append(parts, cleanHTMLText(id))
	}
	if f.Vuln.KEV {
		parts = append(parts, "CISA KEV")
	}
	if f.Vuln.EPSS > 0 {
		parts = append(parts, fmt.Sprintf("EPSS %.1f%%", f.EPSSScore()*100))
	}
	if f.Vuln.FixedVersion != "" {
		parts = append(parts, "fixed in "+cleanHTMLText(f.Vuln.FixedVersion))
	}
	return strings.Join(parts, " · ")
}

var htmlReportTemplate = template.Must(template.New("kyuu-audit-html").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>KYUU audit report · {{ .GeneratedAt }}</title>
<style>
:root {
  color-scheme: light;
  --bg: #f7f5f2;
  --panel: #fffdfa;
  --ink: #242126;
  --muted: #6f6873;
  --line: #ded8d2;
  --accent: #8f2d56;
  --critical: #9c2f42;
  --high: #a6531f;
  --medium: #826516;
  --low: #4f6f52;
  --pass: #3f7558;
  --recon: #5d638f;
  font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); line-height: 1.5; }
header { padding: 48px 24px 28px; background: #241f27; color: #fff; }
main { width: min(1180px, calc(100% - 32px)); margin: 28px auto 56px; }
h1, h2, h3 { margin: 0; line-height: 1.2; }
h1 { font-size: clamp(2rem, 5vw, 3.5rem); letter-spacing: -0.04em; }
h2 { font-size: 1.35rem; margin-bottom: 16px; }
h3 { font-size: 1.05rem; }
p { margin: 0; }
.eyebrow { color: #e2b5ca; font-size: 0.78rem; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; margin-bottom: 10px; }
.subtitle { color: #d9d1dc; margin-top: 12px; max-width: 760px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
.card, .panel, .finding { background: var(--panel); border: 1px solid var(--line); border-radius: 18px; box-shadow: 0 10px 24px rgba(37, 29, 42, 0.05); }
.card { padding: 18px; }
.card .value { font-size: 2rem; font-weight: 750; letter-spacing: -0.03em; }
.card .zt-card-value { display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; }
.card .zt-coverage { color: var(--muted); font-size: 1rem; font-weight: 650; letter-spacing: 0; white-space: nowrap; }
.card .label { color: var(--muted); font-size: 0.86rem; margin-top: 4px; }
.panel { padding: 22px; margin-top: 18px; }
.meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; color: var(--muted); }
.meta-grid strong { color: var(--ink); display: block; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 2px; }
.zt-score { font-size: 2.4rem; font-weight: 760; letter-spacing: -0.04em; margin-bottom: 14px; }
table { width: 100%; border-collapse: collapse; font-size: 0.94rem; }
th, td { padding: 10px 8px; border-top: 1px solid var(--line); text-align: left; vertical-align: top; }
th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; border-top: 0; }
.badge { display: inline-flex; align-items: center; border-radius: 999px; padding: 3px 9px; font-size: 0.76rem; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; white-space: nowrap; }
.zt-pass { background: #e6f2eb; color: var(--pass); }
.zt-partial { background: #f4ecd8; color: var(--medium); }
.zt-fail { background: #f7e2e5; color: var(--critical); }
.zt-not-assessed { background: #eee9e5; color: var(--muted); }
.severity-intrusion, .severity-critical { --sev: var(--critical); }
.severity-high { --sev: var(--high); }
.severity-medium { --sev: var(--medium); }
.severity-low { --sev: var(--low); }
.severity-pass { --sev: var(--pass); }
.severity-recon { --sev: var(--recon); }
.severity-other { --sev: var(--muted); }
.finding { border-left: 6px solid var(--sev); padding: 20px; margin-top: 14px; }
.finding-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.finding-title { margin-top: 4px; }
.severity-badge { color: #fff; background: var(--sev); }
.finding-meta { display: flex; flex-wrap: wrap; gap: 8px 16px; color: var(--muted); font-size: 0.86rem; margin: 12px 0; }
.finding-section { margin-top: 14px; }
.finding-section strong { display: block; color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 5px; }
pre { margin: 6px 0 0; padding: 12px; overflow-x: auto; border-radius: 12px; background: #f0ebe6; color: #363039; font-size: 0.84rem; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
ol, ul { margin: 6px 0 0 20px; padding: 0; }
li + li { margin-top: 4px; }
.intrusion { border-color: #c98999; background: #fff7f8; }
.intrusion h2 { color: var(--critical); }
.warning { border-color: #dec47e; background: #fffaf0; }
.empty { color: var(--muted); font-style: italic; }
footer { color: var(--muted); font-size: 0.82rem; margin: 26px 4px 0; }
@media print {
  body { background: #fff; }
  header { padding: 24px; }
  main { width: auto; margin: 16px 24px; }
  .card, .panel, .finding { box-shadow: none; break-inside: avoid; }
}
</style>
</head>
<body>
<header>
  <div class="eyebrow">KYUU continuous threat exposure management</div>
  <h1>Audit report</h1>
  <p class="subtitle">Generated {{ .GeneratedAt }} · KYUU {{ .ToolVersion }} · {{ .TargetsScanned }} target(s) scanned</p>
</header>
<main>
  <section class="summary-grid" aria-label="Audit summary">
    <div class="card"><div class="value">{{ .TotalFindings }}</div><div class="label">findings in report</div></div>
    <div class="card"><div class="value">{{ .ActiveFindings }}</div><div class="label">active findings</div></div>
    <div class="card"><div class="value">{{ .IntrusionCount }}</div><div class="label">intrusion signals</div></div>
    <div class="card"><div class="value">{{ .Counts.Critical }}</div><div class="label">critical findings</div></div>
    <div class="card"><div class="value">{{ .Counts.High }}</div><div class="label">high findings</div></div>
    <div class="card"><div class="value zt-card-value"><span>{{ .ZeroTrustScoreValue }}</span><span class="zt-coverage">{{ .ZeroTrustCoverageValue }}</span></div><div class="label">Zero Trust score</div></div>
  </section>

  <section class="panel">
    <h2>Audit context</h2>
    <div class="meta-grid">
      <div><strong>Generated</strong>{{ .GeneratedAt }}</div>
      <div><strong>Targets scanned</strong>{{ .TargetsScanned }}</div>
      <div><strong>LLM explanations</strong>{{ if .LLMUsed }}enabled{{ else }}not used{{ end }}</div>
      <div><strong>Intelligence updated</strong>{{ .IntelUpdatedAt }}</div>
    </div>
  </section>

  {{ if .Intrusions }}
  <section class="panel intrusion">
    <h2>Active intrusion signals</h2>
    {{ range .Intrusions }}
    <div class="finding-section">
      <h3>{{ .Title }}</h3>
      <div class="finding-meta">
        <span>{{ .CreatedAt }}</span>
        {{ if .TrapID }}<span>trap {{ .TrapID }}</span>{{ end }}
        {{ if .Source }}<span>source {{ .Source }}</span>{{ end }}
      </div>
    </div>
    {{ end }}
  </section>
  {{ end }}

  <section class="panel">
    <h2>Zero Trust posture</h2>
    <div class="zt-score">{{ .ZeroTrustSummary }}</div>
    {{ if .ZeroTrustAssessed }}
    <table>
      <thead><tr><th>Law</th><th>Status</th><th>Score</th><th>Summary</th></tr></thead>
      <tbody>
      {{ range .Laws }}
        <tr>
          <td><strong>{{ .ID }}</strong><br>{{ .Name }}</td>
          <td><span class="badge {{ .StatusClass }}">{{ .Status }}</span></td>
          <td>{{ .Score }}</td>
          <td>{{ if .Summary }}{{ .Summary }}{{ else }}<span class="empty">No summary recorded</span>{{ end }}</td>
        </tr>
      {{ end }}
      </tbody>
    </table>
    {{ else }}
    <p class="empty">Zero Trust laws were not assessed in this audit.</p>
    {{ end }}
  </section>

  {{ if or .FailedSources .Unread }}
  <section class="panel warning">
    <h2>Incomplete collection</h2>
    {{ if .FailedSources }}
    <p>This report covers the sources that were collected successfully. These sources failed:</p>
    <ul>
      {{ range .FailedSources }}<li><strong>{{ .Label }}</strong> — {{ .Error }}</li>{{ end }}
    </ul>
    {{ end }}
    {{ if .Unread }}
    <p>Not read:</p>
    <ul>
      {{ range .Unread }}<li><strong>{{ .Label }}</strong> — {{ .Error }}</li>{{ end }}
    </ul>
    {{ end }}
  </section>
  {{ end }}

  <section class="panel">
    <h2>Findings</h2>
    {{ if .Findings }}
    {{ range .Findings }}
    <article class="finding {{ .SeverityClass }}">
      <div class="finding-head">
        <div>
          <span class="badge severity-badge">{{ .Severity }}</span>
          <h3 class="finding-title">{{ .Title }}</h3>
        </div>
        <span class="badge zt-not-assessed">{{ .Status }}</span>
      </div>
      <div class="finding-meta">
        <span>id {{ .ShortID }}</span>
        <span>{{ .Asset }}</span>
        <span>{{ .Reachability }}</span>
        {{ if .RuleID }}<span>{{ .RuleID }}</span>{{ end }}
        {{ if .TicketURL }}<span>ticket {{ .TicketURL }}</span>{{ end }}
        {{ if .Vuln }}<span>{{ .Vuln }}</span>{{ end }}
      </div>
      {{ if .Explanation }}<div class="finding-section"><strong>Why it matters</strong><p>{{ .Explanation }}</p></div>{{ end }}
      {{ if .AIExplanation }}<div class="finding-section"><strong>AI explanation</strong><p>{{ .AIExplanation }}</p></div>{{ end }}
      {{ if .AttackPath }}<div class="finding-section"><strong>Attack path</strong><ol>{{ range .AttackPath }}<li>{{ . }}</li>{{ end }}</ol></div>{{ end }}
      {{ if or .Plan .RemediationNotes }}
      <div class="finding-section"><strong>Remediation{{ if .RemediationTemplate }} · {{ .RemediationTemplate }}{{ end }}</strong>
        {{ range .Plan }}{{ if .Label }}<p><strong>{{ .Label }}</strong></p>{{ end }}{{ range .Notes }}<p>{{ .Text }}</p>{{ end }}
        {{ if .Commands }}<pre>{{ range .Commands }}{{ . }}
{{ end }}</pre>{{ end }}{{ end }}
        {{ if .RemediationNotes }}<p>{{ .RemediationNotes }}</p>{{ end }}
      </div>
      {{ end }}
      {{ if .HasEvidence }}<div class="finding-section"><strong>Sanitized evidence</strong><pre>{{ .EvidenceJSON }}</pre></div>{{ end }}
      <div class="finding-meta">
        <span>first seen {{ .FirstSeenAt }}</span>
        <span>last seen {{ .LastSeenAt }}</span>
      </div>
    </article>
    {{ end }}
    {{ else }}
    <p class="empty">No findings were recorded in this audit.</p>
    {{ end }}
  </section>

  <footer>Self-contained KYUU report. Evidence is sanitized before export; review remediation commands before running them.</footer>
</main>
</body>
</html>
`))
