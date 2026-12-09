package dashboard

import (
	"bytes"
	"html/template"
)

// PageData holds server-side rendered state for any Web Dashboard view.
type PageData struct {
	Lang        string
	PageTitle   string
	ThemeMode   string // "auto", "light", "dark"
	Accent      string // "rose", "blue", "purple", "green", "yellow", "monochrome"
	AccentStyle string // "vivid", "tinted", "soft", "monochrome"
	ActiveNav   string // "overview", "findings", "traps", "recon"
	ViewMode    string // "overview", "findings", "finding_detail", "traps", "recon", "not_found"
	Msg         map[string]string

	Overview *OverviewResponse
	Findings *FindingsResponse
	Detail   *FindingView
	Traps    *TrapsResponse
	Recon    *ReconResponse
	NotFound string
}

var pageTemplate = template.Must(template.New("dashboard").Funcs(template.FuncMap{
	"add1": func(i int) int { return i + 1 },
	"dictIntrusion": func(alert IntrusionAlertView, msg map[string]string) map[string]any {
		return map[string]any{
			"Alert": alert,
			"Msg":   msg,
		}
	},
	"dictFinding": func(f any, msg map[string]string, fullDetail bool) map[string]any {
		return map[string]any{
			"Finding":    f,
			"Msg":        msg,
			"FullDetail": fullDetail,
		}
	},
	"chartBarX": func(i int) int {
		return 24 + i*76
	},
	"chartBarS1X": func(i int) int {
		return 24 + i*76 + 18
	},
	"chartLabelX": func(i int) int {
		return 24 + i*76 + 16
	},
	"chartBarH": func(pct int) int {
		h := (pct * 88) / 100
		if h < 4 {
			return 4
		}
		return h
	},
	"chartBarY": func(pct int) int {
		h := (pct * 88) / 100
		if h < 4 {
			h = 4
		}
		return 98 - h
	},
}).Parse(dashboardHTMLTemplate))

func renderPageHTML(data PageData) ([]byte, error) {
	var buf bytes.Buffer
	if err := pageTemplate.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const dashboardHTMLTemplate = `<!DOCTYPE html>
<html lang="{{.Lang}}"{{if ne .ThemeMode "auto"}} data-theme="{{.ThemeMode}}"{{end}} data-accent="{{.Accent}}" data-accent-style="{{.AccentStyle}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>KYUU · {{.PageTitle}}</title>
  <link rel="stylesheet" href="/assets/styles.css">
  <script src="/assets/app.js" defer></script>
</head>
<body>
  <div class="app-shell">
    <header class="topbar">
      <a href="/" class="brand-lockup" data-view-link="overview">
        <span class="brand-wordmark">{{index .Msg "brand.name"}}</span>
      </a>

      <nav class="nav-bar" aria-label="Primary">
        <a href="/" class="nav-tab{{if eq .ActiveNav "overview"}} is-active{{end}}" data-view="overview"{{if eq .ActiveNav "overview"}} aria-current="page"{{end}}>
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <rect class="icon-fillable" x="3" y="3" width="5.5" height="5.5" rx="1.5"></rect>
            <rect class="icon-fillable" x="11.5" y="3" width="5.5" height="5.5" rx="1.5"></rect>
            <rect class="icon-fillable" x="3" y="11.5" width="5.5" height="5.5" rx="1.5"></rect>
            <rect class="icon-fillable" x="11.5" y="11.5" width="5.5" height="5.5" rx="1.5"></rect>
          </svg>
          <span>{{index .Msg "dashboard.nav.overview"}}</span>
        </a>
        <a href="/?view=findings" class="nav-tab{{if eq .ActiveNav "findings"}} is-active{{end}}" data-view="findings"{{if eq .ActiveNav "findings"}} aria-current="page"{{end}}>
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <rect class="icon-fillable" x="3" y="4" width="14" height="3.2" rx="1.2"></rect>
            <rect class="icon-fillable" x="3" y="9.4" width="14" height="3.2" rx="1.2"></rect>
            <path d="M3 15.8h9"></path>
          </svg>
          <span>{{index .Msg "dashboard.nav.findings"}}</span>
        </a>
        <a href="/?view=traps" class="nav-tab{{if eq .ActiveNav "traps"}} is-active{{end}}" data-view="traps"{{if eq .ActiveNav "traps"}} aria-current="page"{{end}}>
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <circle class="icon-fillable" cx="10" cy="10" r="6.5"></circle>
            <circle cx="10" cy="10" r="2.5"></circle>
          </svg>
          <span>{{index .Msg "dashboard.nav.traps"}}</span>
        </a>
        <a href="/?view=recon" class="nav-tab{{if eq .ActiveNav "recon"}} is-active{{end}}" data-view="recon"{{if eq .ActiveNav "recon"}} aria-current="page"{{end}}>
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <rect class="icon-fillable" x="3.5" y="10" width="3" height="6.5" rx="1"></rect>
            <rect class="icon-fillable" x="8.5" y="5.5" width="3" height="11" rx="1"></rect>
            <rect class="icon-fillable" x="13.5" y="8" width="3" height="8.5" rx="1"></rect>
          </svg>
          <span>{{index .Msg "dashboard.nav.recon"}}</span>
        </a>
      </nav>

      <div class="topbar-actions">
        <button type="button" id="btn-refresh" class="icon-btn" title="{{index .Msg "dashboard.nav.refresh"}}" aria-label="{{index .Msg "dashboard.nav.refresh"}}">
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <path d="M15.8 9.2A6 6 0 1 0 14.5 14"></path>
            <path d="M16 5v4.3h-4.3"></path>
          </svg>
        </button>
        <button type="button" id="btn-appearance" class="icon-btn" title="{{index .Msg "dashboard.nav.appearance"}}" aria-label="{{index .Msg "dashboard.nav.appearance"}}">
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <path d="M3.5 6h13"></path>
            <circle cx="7.5" cy="6" r="2"></circle>
            <path d="M3.5 14h13"></path>
            <circle cx="12.5" cy="14" r="2"></circle>
          </svg>
        </button>
      </div>
    </header>

    <div id="page-loader" class="page-loader" role="status" aria-live="polite" hidden>
      <svg class="icon-svg spinner-ring" viewBox="0 0 24 24" aria-hidden="true">
        <circle cx="12" cy="12" r="9" stroke-opacity="0.24"></circle>
        <path d="M12 3a9 9 0 0 1 9 9"></path>
      </svg>
      <span>{{index .Msg "dashboard.state.loading"}}</span>
    </div>

    <main id="view-content">
      {{if eq .ViewMode "overview"}}
        {{template "viewOverview" .}}
      {{else if eq .ViewMode "findings"}}
        {{template "viewFindings" .}}
      {{else if eq .ViewMode "finding_detail"}}
        {{template "viewFindingDetail" .}}
      {{else if eq .ViewMode "traps"}}
        {{template "viewTraps" .}}
      {{else if eq .ViewMode "recon"}}
        {{template "viewRecon" .}}
      {{else if eq .ViewMode "not_found"}}
        <div class="operational-notice" role="status">
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <circle cx="10" cy="10" r="6.5"></circle>
            <circle cx="10" cy="10" r="2"></circle>
          </svg>
          <span>{{.NotFound}}</span>
        </div>
      {{end}}
    </main>
  </div>

  <div id="appearance-backdrop" class="sheet-backdrop" hidden>
    <section class="floating-overlay appearance-sheet" role="dialog" aria-modal="true" aria-labelledby="appearance-sheet-title">
      <div class="sheet-header">
        <h2 id="appearance-sheet-title" class="sheet-title">{{index .Msg "dashboard.appearance.title"}}</h2>
        <button type="button" id="btn-close-sheet" class="icon-btn" title="{{index .Msg "dashboard.action.close"}}" aria-label="{{index .Msg "dashboard.action.close"}}">
          <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
            <path d="M5.5 5.5l9 9"></path>
            <path d="M14.5 5.5l-9 9"></path>
          </svg>
        </button>
      </div>

      <div class="option-group">
        <span class="option-group-label">{{index .Msg "dashboard.appearance.theme"}}</span>
        <div class="option-chips">
          <button type="button" class="option-chip" data-set-theme="auto" aria-pressed="{{if eq .ThemeMode "auto"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.theme.auto"}}</button>
          <button type="button" class="option-chip" data-set-theme="light" aria-pressed="{{if eq .ThemeMode "light"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.theme.light"}}</button>
          <button type="button" class="option-chip" data-set-theme="dark" aria-pressed="{{if eq .ThemeMode "dark"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.theme.dark"}}</button>
        </div>
      </div>

      <div class="option-group">
        <span class="option-group-label">{{index .Msg "dashboard.appearance.accent"}}</span>
        <div class="option-chips">
          <button type="button" class="option-chip" data-set-accent="rose" aria-pressed="{{if eq .Accent "rose"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.accent.rose"}}</button>
          <button type="button" class="option-chip" data-set-accent="blue" aria-pressed="{{if eq .Accent "blue"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.accent.blue"}}</button>
          <button type="button" class="option-chip" data-set-accent="purple" aria-pressed="{{if eq .Accent "purple"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.accent.purple"}}</button>
          <button type="button" class="option-chip" data-set-accent="green" aria-pressed="{{if eq .Accent "green"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.accent.green"}}</button>
          <button type="button" class="option-chip" data-set-accent="yellow" aria-pressed="{{if eq .Accent "yellow"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.accent.yellow"}}</button>
          <button type="button" class="option-chip" data-set-accent="monochrome" aria-pressed="{{if eq .Accent "monochrome"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.accent.monochrome"}}</button>
        </div>
      </div>

      <div class="option-group">
        <span class="option-group-label">{{index .Msg "dashboard.appearance.style"}}</span>
        <div class="option-chips">
          <button type="button" class="option-chip" data-set-style="vivid" aria-pressed="{{if eq .AccentStyle "vivid"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.style.vivid"}}</button>
          <button type="button" class="option-chip" data-set-style="tinted" aria-pressed="{{if eq .AccentStyle "tinted"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.style.tinted"}}</button>
          <button type="button" class="option-chip" data-set-style="soft" aria-pressed="{{if eq .AccentStyle "soft"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.style.soft"}}</button>
          <button type="button" class="option-chip" data-set-style="monochrome" aria-pressed="{{if eq .AccentStyle "monochrome"}}true{{else}}false{{end}}">{{index .Msg "dashboard.appearance.style.monochrome"}}</button>
        </div>
      </div>
    </section>
  </div>
</body>
</html>

{{define "riskBadge"}}
  {{if .IsIntrusionCard}}
    <span class="risk-intrusion-badge">{{.SeverityLabel}}</span>
  {{else if .IsCriticalBadge}}
    <span class="risk-critical-badge">{{.SeverityLabel}}</span>
  {{else if .HasWarningIcon}}
    <span class="risk-tag risk-high">
      <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
        <circle cx="10" cy="10" r="6.5"></circle>
        <circle cx="10" cy="10" r="2"></circle>
      </svg>
      <span>{{.SeverityLabel}}</span>
    </span>
  {{else if .HasPassIcon}}
    <span class="risk-tag risk-pass">
      <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
        <path d="M4.5 10.5L8.2 14.2L15.5 6.5"></path>
      </svg>
      <span>{{.SeverityLabel}}</span>
    </span>
  {{else}}
    <span class="risk-tag risk-medium">{{.SeverityLabel}}</span>
  {{end}}
{{end}}

{{define "intrusionCard"}}
  <article class="card-intrusion">
    <div class="intrusion-header">
      <span class="risk-intrusion-badge">{{.Alert.SeverityLabel}}</span>
      <h2 class="intrusion-title">{{.Alert.Title}}</h2>
    </div>
    <div class="intrusion-grid">
      <div>
        <span class="intrusion-kv-label">{{index .Msg "intrusion.field.time"}}</span>
        <span class="intrusion-kv-value mono">{{.Alert.Time}}</span>
      </div>
      <div>
        <span class="intrusion-kv-label">{{index .Msg "intrusion.field.decoy"}}</span>
        <span class="intrusion-kv-value mono">{{.Alert.Decoy}}</span>
      </div>
      <div>
        <span class="intrusion-kv-label">{{index .Msg "intrusion.field.source_ip"}}</span>
        <span class="intrusion-kv-value mono">{{.Alert.SourceIP}}</span>
      </div>
      <div>
        <span class="intrusion-kv-label">{{index .Msg "intrusion.field.asn"}}</span>
        <span class="intrusion-kv-value">{{.Alert.ASN}}</span>
      </div>
      <div>
        <span class="intrusion-kv-label">{{index .Msg "intrusion.field.credential"}}</span>
        <span class="intrusion-kv-value mono">{{.Alert.Credential}}</span>
      </div>
    </div>
    <div class="intrusion-payload-box">
      <div>{{index .Msg "intrusion.field.user_agent"}}: {{.Alert.UserAgent}}</div>
      {{if .Alert.RequestSummary}}
        <div>{{index .Msg "intrusion.field.request"}}: {{.Alert.RequestSummary}}</div>
      {{end}}
    </div>
    {{if .Alert.AIIntelLines}}
      <details class="ai-fold">
        <summary class="ai-fold-summary">
          <svg class="icon-svg ai-fold-chevron" viewBox="0 0 20 20" aria-hidden="true">
            <path d="M7.5 5L12.5 10L7.5 15"></path>
          </svg>
          <span class="ai-badge">{{index .Msg "badge.ai"}}</span>
        </summary>
        <p class="ai-plain-text">{{range $i, $line := .Alert.AIIntelLines}}{{if $i}} {{end}}{{$line}}{{end}}</p>
      </details>
    {{else if .Alert.IntelBriefLines}}
      <p class="ai-plain-text">{{range $i, $line := .Alert.IntelBriefLines}}{{if $i}} {{end}}{{$line}}{{end}}</p>
    {{end}}
    <div class="intrusion-actions">
      {{range $i, $act := .Alert.Actions}}
        {{if $i}}<span class="intrusion-action-dot">·</span>{{end}}
        <span>{{$act}}</span>
      {{end}}
    </div>
  </article>
{{end}}

{{define "findingCard"}}
  <article class="{{if .Finding.IsIntrusionCard}}card-intrusion{{else}}surface-card{{end}} finding-card">
    <div class="finding-card-header">
      <div class="finding-card-headline">
        {{template "riskBadge" .Finding}}
        <h3 class="finding-card-title">
          {{if .FullDetail}}
            {{.Finding.Title}}
          {{else}}
            <a href="{{.Finding.DetailPath}}" data-nav-finding="{{.Finding.ShortID}}">{{.Finding.Title}}</a>
          {{end}}
        </h3>
      </div>
      <span class="status-tag">{{.Finding.StatusLabel}}</span>
    </div>

    <p class="finding-card-sub mono">{{.Finding.MetaLine}}</p>
    {{if .Finding.HistoryLine}}
      <p class="finding-history-line tabular-nums">{{.Finding.HistoryLine}}</p>
    {{end}}

    {{if .Finding.HasRemediation}}
      <div class="surface-block remediation-block">
        <div class="remediation-header">
          <span class="remediation-title mono">{{.Finding.FixHeader}}</span>
          {{if .Finding.Commands}}
            <button type="button" class="icon-btn copy-cmd-btn" title="{{index .Msg "dashboard.action.copy_commands"}}" aria-label="{{index .Msg "dashboard.action.copy_commands"}}" data-commands="{{.Finding.CommandsJoined}}">
              <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
                <rect x="7" y="7" width="9" height="9" rx="2"></rect>
                <path d="M13 7V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2"></path>
              </svg>
            </button>
          {{end}}
        </div>
        {{if .Finding.Commands}}
          <pre class="remediation-commands mono"><code>{{.Finding.CommandsJoined}}</code></pre>
        {{else if .Finding.RemediationNotes}}
          <p class="remediation-notes">{{.Finding.RemediationNotes}}</p>
        {{end}}
      </div>
    {{end}}

    {{if .Finding.AIExplanation}}
      <details class="ai-fold">
        <summary class="ai-fold-summary">
          <svg class="icon-svg ai-fold-chevron" viewBox="0 0 20 20" aria-hidden="true">
            <path d="M7.5 5L12.5 10L7.5 15"></path>
          </svg>
          <span class="ai-badge">{{index .Msg "badge.ai"}}</span>
        </summary>
        <p class="ai-plain-text">{{.Finding.AIExplanation}}</p>
      </details>
    {{else if .Finding.TemplateExplanation}}
      <p class="ai-plain-text">{{.Finding.TemplateExplanation}}</p>
    {{end}}

    {{if .FullDetail}}
      {{if .Finding.Vuln}}
        <div class="detail-kv-grid">
          {{if .Finding.Vuln.CVE}}
            <div class="detail-kv-item">
              <span class="detail-kv-key">{{index .Msg "dashboard.field.cve"}}</span>
              <span class="detail-kv-val mono">{{.Finding.Vuln.CVE}}</span>
            </div>
          {{end}}
          {{if .Finding.Vuln.Package}}
            <div class="detail-kv-item">
              <span class="detail-kv-key">{{index .Msg "dashboard.field.package"}}</span>
              <span class="detail-kv-val mono">{{.Finding.Vuln.Package}}</span>
            </div>
          {{end}}
          <div class="detail-kv-item">
            <span class="detail-kv-key">{{index .Msg "dashboard.field.kev"}}</span>
            <span class="detail-kv-val">{{if .Finding.Vuln.KEV}}{{index .Msg "dashboard.value.yes"}}{{else}}{{index .Msg "dashboard.value.no"}}{{end}}</span>
          </div>
          <div class="detail-kv-item">
            <span class="detail-kv-key">{{index .Msg "dashboard.field.epss"}}</span>
            <span class="detail-kv-val mono">{{.Finding.Vuln.EPSS}}</span>
          </div>
          <div class="detail-kv-item">
            <span class="detail-kv-key">{{index .Msg "dashboard.field.cvss"}}</span>
            <span class="detail-kv-val mono">{{.Finding.Vuln.CVSS}}</span>
          </div>
        </div>
      {{end}}

      {{if .Finding.EvidenceEntries}}
        <h4 class="section-heading">{{index .Msg "dashboard.section.evidence"}}</h4>
        <div class="detail-kv-grid">
          {{range .Finding.EvidenceEntries}}
            <div class="detail-kv-item">
              <span class="detail-kv-key mono">{{.Key}}</span>
              <span class="detail-kv-val{{if .IsMono}} mono{{end}}">{{.Value}}</span>
            </div>
          {{end}}
        </div>
      {{end}}

      {{if .Finding.AttackPath}}
        <h4 class="section-heading">{{index .Msg "dashboard.section.attack_path"}}</h4>
        <div class="surface-block">
          {{range $idx, $step := .Finding.AttackPath}}
            <p class="remediation-notes">{{add1 $idx}}. {{$step}}</p>
          {{end}}
        </div>
      {{end}}
    {{end}}

    <div class="finding-card-footer">
      <span class="mono tabular-nums">{{.Finding.FooterLine}}</span>
      {{if .Finding.TicketURL}}
        <a href="{{.Finding.TicketURL}}" class="mono" rel="noopener noreferrer">{{index .Msg "dashboard.action.open_issue"}}</a>
      {{else if .FullDetail}}
        <span class="mono">{{.Finding.CLICommand}}</span>
      {{end}}
    </div>
  </article>
{{end}}

{{define "viewOverview"}}
  {{$msg := .Msg}}
  {{if .Overview}}
    {{range .Overview.ActiveIntrusions}}
      {{template "intrusionCard" (dictIntrusion . $msg)}}
    {{end}}

    <div class="page-header">
      <h1 class="page-title">{{index .Msg "dashboard.page.overview"}}</h1>
      <span class="page-meta tabular-nums">{{.Overview.Header}}</span>
    </div>

    <div class="metrics-grid">
      <div class="surface-card-md">
        <span class="metric-label">{{index .Msg "dashboard.metric.active_findings"}}</span>
        <span class="metric-value tabular-nums">{{.Overview.ActiveFindings}}</span>
      </div>
      <div class="surface-card-md">
        <span class="metric-label">{{index .Msg "dashboard.metric.hosts_scanned"}}</span>
        <span class="metric-value tabular-nums">{{.Overview.HostsScanned}}</span>
      </div>
      <div class="surface-card-md">
        <span class="metric-label">{{index .Msg "dashboard.metric.active_traps"}}</span>
        <span class="metric-value tabular-nums">{{.Overview.ActiveTraps}}</span>
      </div>
      <div class="surface-card-md">
        <span class="metric-label">{{index .Msg "dashboard.metric.recon_24h"}}</span>
        <span class="metric-value tabular-nums">{{.Overview.ReconHits24h}}</span>
      </div>
    </div>

    <section class="surface-card">
      <div class="zt-header-row">
        <h2 class="finding-card-title">{{index .Msg "dashboard.section.zero_trust"}}</h2>
        <span class="zt-score-number tabular-nums">{{.Overview.ZeroTrust.Summary}}</span>
      </div>
      <div class="zt-bar-track" role="img" aria-label="{{.Overview.ZeroTrust.HeaderText}}">
        {{range .Overview.ZeroTrust.Laws}}
          <div class="zt-segment zt-segment-{{.SegmentKind}}"></div>
        {{end}}
      </div>
      <div class="zt-laws-list">
        {{range .Overview.ZeroTrust.Laws}}
          <div class="zt-law-item">
            <div>
              <span class="zt-law-id mono">{{.ID}}</span>
              <span class="zt-law-title">{{.Name}}</span>
            </div>
            <span class="zt-law-status zt-status-{{.SegmentKind}}">{{.StatusLabel}}</span>
          </div>
        {{end}}
      </div>
    </section>

    <div class="page-header">
      <h2 class="section-heading">{{index .Msg "dashboard.section.top_findings"}}</h2>
      <a href="/?view=findings" class="btn btn-primary" data-view-link="findings">{{index .Msg "dashboard.action.view_findings"}}</a>
    </div>

    {{if .Overview.PushFindings}}
      <div class="list-group">
        {{range .Overview.PushFindings}}
          <a href="{{.DetailPath}}" class="finding-row" data-nav-finding="{{.ShortID}}">
            <div class="finding-row-main">
              {{template "riskBadge" .}}
              <span class="finding-row-title">{{.Title}}</span>
            </div>
            <div class="finding-row-meta">
              <span class="mono">{{.AssetLabel}}</span>
              <span class="mono tabular-nums">{{.ShortID}}</span>
            </div>
          </a>
        {{end}}
        {{if .Overview.RemainingLabel}}
          <a href="/?view=findings" class="finding-row" data-view-link="findings">
            <span class="page-meta tabular-nums">{{.Overview.RemainingLabel}}</span>
          </a>
        {{end}}
      </div>
    {{else}}
      <div class="surface-card empty-state">{{index .Msg "audit.no_findings"}}</div>
    {{end}}
  {{end}}
{{end}}

{{define "viewFindings"}}
  {{$msg := .Msg}}
  <div class="page-header">
    <h1 class="page-title">{{index .Msg "dashboard.page.findings"}}</h1>
    {{if .Findings}}<span class="page-meta tabular-nums">{{.Findings.Total}}</span>{{end}}
  </div>
  <div class="filter-bar">
    <input type="search" id="findings-search" class="search-input" placeholder="{{index .Msg "dashboard.search.findings"}}" aria-label="{{index .Msg "dashboard.search.findings"}}">
  </div>
  {{if and .Findings .Findings.Findings}}
    <div class="finding-cards-stack">
      {{range .Findings.Findings}}
        {{template "findingCard" (dictFinding . $msg false)}}
      {{end}}
    </div>
  {{else}}
    <div class="surface-card empty-state">{{index .Msg "audit.no_findings"}}</div>
  {{end}}
{{end}}

{{define "viewFindingDetail"}}
  <div class="page-header">
    <a href="/?view=findings" class="btn" data-view-link="findings">
      <svg class="icon-svg" viewBox="0 0 20 20" aria-hidden="true">
        <path d="M12.5 5L7.5 10L12.5 15"></path>
      </svg>
      <span>{{index .Msg "dashboard.nav.back"}}</span>
    </a>
    {{if .Detail}}<span class="page-meta mono tabular-nums">{{.Detail.ShortID}}</span>{{end}}
  </div>
  {{if .Detail}}
    {{template "findingCard" (dictFinding .Detail .Msg true)}}
  {{end}}
{{end}}

{{define "viewTraps"}}
  {{$msg := .Msg}}
  {{if .Traps}}
    {{range .Traps.ActiveIntrusions}}
      {{template "intrusionCard" (dictIntrusion . $msg)}}
    {{end}}
    <div class="page-header">
      <h1 class="page-title">{{index .Msg "dashboard.page.traps"}}</h1>
      <span class="page-meta tabular-nums">{{len .Traps.Traps}}</span>
    </div>
    {{if .Traps.Traps}}
      <div class="finding-cards-stack">
        {{range .Traps.Traps}}
          <article class="surface-card">
            <div class="finding-card-header">
              <h3 class="finding-card-title">{{.TierLabel}} · {{.Host}}</h3>
              <span class="status-tag mono">{{.PluginID}}</span>
            </div>
            <p class="finding-card-sub mono">{{.Location}}</p>
            <div class="surface-block remediation-block">
              <span class="detail-kv-key">{{index $msg "dashboard.field.endpoint"}}</span>
              <span class="remediation-commands mono">{{.DefangedURL}}</span>
            </div>
            <div class="finding-card-footer">
              <span class="mono tabular-nums">{{.ID}} · {{.CreatedDate}}</span>
            </div>
          </article>
        {{end}}
      </div>
    {{else}}
      <div class="surface-card empty-state">{{index .Msg "dashboard.traps.empty"}}</div>
    {{end}}
    {{if .Traps.DiffPreview}}
      <h2 class="section-heading">{{index .Msg "dashboard.section.diff_preview"}}</h2>
      <div class="surface-card diff-box">
        {{range .Traps.DiffPreview}}
          <div class="diff-line diff-{{.Kind}}">{{.Text}}</div>
        {{end}}
      </div>
    {{end}}
  {{end}}
{{end}}

{{define "viewRecon"}}
  {{if .Recon}}
    <div class="page-header">
      <h1 class="page-title">{{index .Msg "dashboard.page.recon"}}</h1>
      <span class="page-meta tabular-nums">{{.Recon.Title}}</span>
    </div>
    {{if .Recon.Series}}
      <section class="surface-card">
        <h2 class="finding-card-title">{{index .Msg "dashboard.section.recon_trend"}}</h2>
        <div class="chart-legend">
          <span><span class="legend-swatch legend-series-1"></span>{{index .Msg "dashboard.chart.current_week"}}</span>
          <span><span class="legend-swatch legend-series-2"></span>{{index .Msg "dashboard.chart.prior_week"}}</span>
        </div>
        <svg class="recon-chart-svg" viewBox="0 0 560 132" role="img" aria-label="{{index .Msg "dashboard.section.recon_trend"}}">
          {{range $i, $pt := .Recon.Series}}
            <rect x="{{chartBarX $i}}" y="{{chartBarY $pt.PriorPct}}" width="14" height="{{chartBarH $pt.PriorPct}}" rx="4" class="svg-bar-s2"></rect>
            <rect x="{{chartBarS1X $i}}" y="{{chartBarY $pt.CurrentPct}}" width="14" height="{{chartBarH $pt.CurrentPct}}" rx="4" class="svg-bar-s1"></rect>
            <text x="{{chartLabelX $i}}" y="118" text-anchor="middle" class="svg-chart-label">{{$pt.Label}}</text>
          {{end}}
        </svg>
      </section>
    {{end}}
    <h2 class="section-heading">{{.Recon.Severity}}</h2>
    {{if .Recon.Rows}}
      <div class="surface-card recon-table-wrap">
        <table class="recon-table">
          <thead>
            <tr>
              <th>{{index .Msg "recon.col.asn"}}</th>
              <th class="num-col">{{index .Msg "recon.col.hits"}}</th>
              <th>{{index .Msg "recon.col.top_path"}}</th>
              <th class="num-col">{{index .Msg "recon.col.vs_last_week"}}</th>
            </tr>
          </thead>
          <tbody>
            {{range .Recon.Rows}}
              <tr>
                <td class="mono">{{.ASN}}</td>
                <td class="num-col tabular-nums">{{.Hits}}</td>
                <td class="mono">{{.TopPath}}</td>
                <td class="num-col tabular-nums">{{.DeltaLabel}}</td>
              </tr>
            {{end}}
          </tbody>
        </table>
      </div>
    {{else}}
      <div class="surface-card empty-state">{{index .Msg "recon.empty"}}</div>
    {{end}}
  {{end}}
{{end}}
`
