package dashboard

import (
	"sort"

	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// Dashboard-specific localization message keys supplementing internal/i18n.
// Every English string contains facts and verbs only: zero '!', zero '100%', zero 'guaranteed',
// zero defensive AI disclaimers, and zero explanatory excuses on 'Not assessed'.
const (
	KeyEdition       = "dashboard.edition"
	KeyAssessed      = "dashboard.assessed"
	KeyNavOverview   = "dashboard.nav.overview"
	KeyNavTopology   = "dashboard.nav.topology"
	KeyNavFindings   = "dashboard.nav.findings"
	KeyNavDefense    = "dashboard.nav.defense"
	KeyNavTraps      = "dashboard.nav.traps"
	KeyNavRecon      = "dashboard.nav.recon"
	KeyNavAppearance = "dashboard.nav.appearance"
	KeyNavRefresh    = "dashboard.nav.refresh"
	KeyNavSidebar    = "dashboard.nav.sidebar"
	KeyNavBack       = "dashboard.nav.back"

	KeyPageOverview      = "dashboard.page.overview"
	KeyPageTopology      = "dashboard.page.topology"
	KeyPageFindings      = "dashboard.page.findings"
	KeyPageFindingDetail = "dashboard.page.finding_detail"
	KeyPageDefense       = "dashboard.page.defense"
	KeyPageTraps         = "dashboard.page.traps"
	KeyPageRecon         = "dashboard.page.recon"

	KeySectionZeroTrust     = "dashboard.section.zero_trust"
	KeySectionTopFindings   = "dashboard.section.top_findings"
	KeySectionAllFindings   = "dashboard.section.all_findings"
	KeySectionActiveTraps   = "dashboard.section.active_traps"
	KeySectionDiffPreview   = "dashboard.section.diff_preview"
	KeySectionReconTrend    = "dashboard.section.recon_trend"
	KeySectionEvidence      = "dashboard.section.evidence"
	KeySectionAttackPath    = "dashboard.section.attack_path"
	KeySectionTopologyGraph = "dashboard.section.topology_graph"
	KeySectionInspector     = "dashboard.section.inspector"
	KeySectionPendingQueue  = "dashboard.section.pending_queue"
	KeySectionActiveRules   = "dashboard.section.active_rules"
	KeySectionMissionRunner = "dashboard.section.mission_runner"
	KeySectionLiveStream    = "dashboard.section.live_stream"
	KeySectionRecentWakes   = "dashboard.section.recent_wakes"

	KeyMetricActiveFindings = "dashboard.metric.active_findings"
	KeyMetricHostsScanned   = "dashboard.metric.hosts_scanned"
	KeyMetricActiveTraps    = "dashboard.metric.active_traps"
	KeyMetricRecon24h       = "dashboard.metric.recon_24h"
	KeyMetricDefenseMode    = "dashboard.metric.defense_mode"
	KeyMetricPendingActions = "dashboard.metric.pending_actions"
	KeyMetricActiveRules    = "dashboard.metric.active_rules"
	KeyMetricAutoWakes      = "dashboard.metric.auto_wakes"
	KeyMetricGraphNodes     = "dashboard.metric.graph_nodes"
	KeyMetricGraphEdges     = "dashboard.metric.graph_edges"
	KeyMetricPublicExposed  = "dashboard.metric.public_exposed"
	KeyMetricLateralPaths   = "dashboard.metric.lateral_paths"

	KeyActionMoreFindings = "dashboard.action.more_findings"
	KeyActionViewFindings = "dashboard.action.view_findings"
	KeyActionCopyCommands = "dashboard.action.copy_commands"
	KeyActionCopied       = "dashboard.action.copied"
	KeyActionClose        = "dashboard.action.close"
	KeyActionFilterAll    = "dashboard.action.filter_all"
	KeyActionFilterActive = "dashboard.action.filter_active"
	KeyActionOpenIssue    = "dashboard.action.open_issue"
	KeyActionApprove      = "dashboard.action.approve"
	KeyActionDeny         = "dashboard.action.deny"
	KeyActionRollback     = "dashboard.action.rollback"
	KeyActionStopEnforce  = "dashboard.action.stop_enforcement"
	KeyActionResumeEnf    = "dashboard.action.resume_enforcement"
	KeyActionConfirmStop  = "dashboard.action.confirm_stop"
	KeyActionCancel       = "dashboard.action.cancel"
	KeyActionRunAudit     = "dashboard.action.run_audit"
	KeyActionRunDefend    = "dashboard.action.run_defend"
	KeyActionRunWake      = "dashboard.action.run_wake"
	KeyActionPauseStream  = "dashboard.action.pause_stream"
	KeyActionResumeStream = "dashboard.action.resume_stream"
	KeyActionClearStream  = "dashboard.action.clear_stream"
	KeyActionZoomIn       = "dashboard.action.zoom_in"
	KeyActionZoomOut      = "dashboard.action.zoom_out"
	KeyActionZoomFit      = "dashboard.action.zoom_fit"

	KeyStreamConnected    = "dashboard.stream.connected"
	KeyStreamLive         = "dashboard.stream.live"
	KeyStreamPaused       = "dashboard.stream.paused"
	KeyStreamPolling      = "dashboard.stream.polling"
	KeyStreamEmpty        = "dashboard.stream.empty"
	KeyTopologyEmpty      = "dashboard.topology.empty"
	KeyTopologySearch     = "dashboard.topology.search"
	KeyDefenseReadOnly    = "dashboard.defense.read_only"
	KeyDefenseInteractive = "dashboard.defense.interactive"
	KeyDefenseEmptyQueue  = "dashboard.defense.empty_queue"
	KeyDefenseEmptyRules  = "dashboard.defense.empty_rules"
	KeyDefenseEmptyWakes  = "dashboard.defense.empty_wakes"
	KeyDefenseEmptyJobs   = "dashboard.defense.empty_jobs"

	KeyFieldAsset        = "dashboard.field.asset"
	KeyFieldReachability = "dashboard.field.reachability"
	KeyFieldModule       = "dashboard.field.module"
	KeyFieldRule         = "dashboard.field.rule"
	KeyFieldStatus       = "dashboard.field.status"
	KeyFieldFingerprint  = "dashboard.field.fingerprint"
	KeyFieldFirstSeen    = "dashboard.field.first_seen"
	KeyFieldLastSeen     = "dashboard.field.last_seen"
	KeyFieldPackage      = "dashboard.field.package"
	KeyFieldCVE          = "dashboard.field.cve"
	KeyFieldEPSS         = "dashboard.field.epss"
	KeyFieldCVSS         = "dashboard.field.cvss"
	KeyFieldKEV          = "dashboard.field.kev"
	KeyFieldTier         = "dashboard.field.tier"
	KeyFieldPlugin       = "dashboard.field.plugin"
	KeyFieldLocation     = "dashboard.field.location"
	KeyFieldEndpoint     = "dashboard.field.endpoint"
	KeyFieldUniqueIPs    = "dashboard.field.unique_ips"

	KeyTrapTierInternal = "dashboard.trap.internal"
	KeyTrapTierExternal = "dashboard.trap.external"
	KeyTrapsEmpty       = "dashboard.traps.empty"

	KeyChartCurrentWeek = "dashboard.chart.current_week"
	KeyChartPriorWeek   = "dashboard.chart.prior_week"

	KeyAppearanceTitle       = "dashboard.appearance.title"
	KeyAppearanceTheme       = "dashboard.appearance.theme"
	KeyAppearanceThemeAuto   = "dashboard.appearance.theme.auto"
	KeyAppearanceThemeLight  = "dashboard.appearance.theme.light"
	KeyAppearanceThemeDark   = "dashboard.appearance.theme.dark"
	KeyAppearanceAccent      = "dashboard.appearance.accent"
	KeyAppearanceAccentRose  = "dashboard.appearance.accent.rose"
	KeyAppearanceAccentBlue  = "dashboard.appearance.accent.blue"
	KeyAppearanceAccentPurp  = "dashboard.appearance.accent.purple"
	KeyAppearanceAccentGreen = "dashboard.appearance.accent.green"
	KeyAppearanceAccentYel   = "dashboard.appearance.accent.yellow"
	KeyAppearanceAccentMono  = "dashboard.appearance.accent.monochrome"
	KeyAppearanceStyle       = "dashboard.appearance.style"
	KeyAppearanceStyleVivid  = "dashboard.appearance.style.vivid"
	KeyAppearanceStyleTinted = "dashboard.appearance.style.tinted"
	KeyAppearanceStyleSoft   = "dashboard.appearance.style.soft"
	KeyAppearanceStyleMono   = "dashboard.appearance.style.monochrome"

	KeyLoadingLabel    = "dashboard.state.loading"
	KeyErrorLoadFailed = "dashboard.state.load_failed"
	KeyErrorNotFound   = "dashboard.state.not_found"
	KeyErrorAuthNeeded = "dashboard.state.auth_required"
	KeySearchFindings  = "dashboard.search.findings"
	KeyValueYes        = "dashboard.value.yes"
	KeyValueNo         = "dashboard.value.no"
	KeyLocalCLIHint    = "dashboard.cli.show"
)

var dashboardEnglishMessages = map[string]string{
	KeyEdition:       "Security review",
	KeyAssessed:      "assessed",
	KeyNavOverview:   "Overview",
	KeyNavTopology:   "Topology",
	KeyNavFindings:   "Findings",
	KeyNavDefense:    "Defense",
	KeyNavTraps:      "Traps",
	KeyNavRecon:      "Recon",
	KeyNavAppearance: "Appearance",
	KeyNavRefresh:    "Refresh data",
	KeyNavSidebar:    "Toggle sidebar",
	KeyNavBack:       "Back to findings",

	KeyPageOverview:      "Audit overview",
	KeyPageTopology:      "Asset topology",
	KeyPageFindings:      "Findings",
	KeyPageFindingDetail: "Finding detail",
	KeyPageDefense:       "Defense console",
	KeyPageTraps:         "Canary traps",
	KeyPageRecon:         "Recon digest",

	KeySectionZeroTrust:     "Zero trust laws",
	KeySectionTopFindings:   "Priority findings",
	KeySectionAllFindings:   "All findings",
	KeySectionActiveTraps:   "Issued decoys",
	KeySectionDiffPreview:   "Change preview",
	KeySectionReconTrend:    "Seven-day activity",
	KeySectionEvidence:      "Structured evidence",
	KeySectionAttackPath:    "Attack path",
	KeySectionTopologyGraph: "Interactive asset graph",
	KeySectionInspector:     "Node inspector",
	KeySectionPendingQueue:  "Pending approvals",
	KeySectionActiveRules:   "Active rules",
	KeySectionMissionRunner: "Mission runner",
	KeySectionLiveStream:    "Live event stream",
	KeySectionRecentWakes:   "Autonomous wakes",

	KeyMetricActiveFindings: "Active findings",
	KeyMetricHostsScanned:   "Monitored hosts",
	KeyMetricActiveTraps:    "Active decoys",
	KeyMetricRecon24h:       "External hits · 24 h",
	KeyMetricDefenseMode:    "Defense mode",
	KeyMetricPendingActions: "Pending approvals",
	KeyMetricActiveRules:    "Active rules",
	KeyMetricAutoWakes:      "Autonomous wakes",
	KeyMetricGraphNodes:     "Assets",
	KeyMetricGraphEdges:     "Connections",
	KeyMetricPublicExposed:  "Public exposed",
	KeyMetricLateralPaths:   "Lateral paths",

	KeyActionMoreFindings: "more to review",
	KeyActionViewFindings: "View all findings",
	KeyActionCopyCommands: "Copy commands",
	KeyActionCopied:       "Copied",
	KeyActionClose:        "Close",
	KeyActionFilterAll:    "All",
	KeyActionFilterActive: "Active",
	KeyActionOpenIssue:    "Open issue",
	KeyActionApprove:      "Approve",
	KeyActionDeny:         "Deny",
	KeyActionRollback:     "Rollback",
	KeyActionStopEnforce:  "Stop enforcement",
	KeyActionResumeEnf:    "Resume enforcement",
	KeyActionConfirmStop:  "Confirm stop",
	KeyActionCancel:       "Cancel",
	KeyActionRunAudit:     "Run audit",
	KeyActionRunDefend:    "Run defend",
	KeyActionRunWake:      "Run dry-run wake",
	KeyActionPauseStream:  "Pause",
	KeyActionResumeStream: "Resume",
	KeyActionClearStream:  "Clear",
	KeyActionZoomIn:       "Zoom in",
	KeyActionZoomOut:      "Zoom out",
	KeyActionZoomFit:      "Reset view",

	KeyStreamConnected:    "Stream connected",
	KeyStreamLive:         "Live",
	KeyStreamPaused:       "Paused",
	KeyStreamPolling:      "Polling",
	KeyStreamEmpty:        "Waiting for live events",
	KeyTopologyEmpty:      "No topology assets collected yet",
	KeyTopologySearch:     "Filter assets by host, domain, IP, port, or service",
	KeyDefenseReadOnly:    "Read-only mode",
	KeyDefenseInteractive: "Interactive console enabled",
	KeyDefenseEmptyQueue:  "No pending approvals",
	KeyDefenseEmptyRules:  "No active enforcement rules",
	KeyDefenseEmptyWakes:  "No autonomous wakes recorded",
	KeyDefenseEmptyJobs:   "No missions launched in this session",

	KeyFieldAsset:        "Asset",
	KeyFieldReachability: "Reachability",
	KeyFieldModule:       "Module",
	KeyFieldRule:         "Rule",
	KeyFieldStatus:       "Status",
	KeyFieldFingerprint:  "Fingerprint",
	KeyFieldFirstSeen:    "First seen",
	KeyFieldLastSeen:     "Last seen",
	KeyFieldPackage:      "Package",
	KeyFieldCVE:          "CVE",
	KeyFieldEPSS:         "EPSS",
	KeyFieldCVSS:         "CVSS",
	KeyFieldKEV:          "KEV",
	KeyFieldTier:         "Tier",
	KeyFieldPlugin:       "Type",
	KeyFieldLocation:     "Location",
	KeyFieldEndpoint:     "Callback",
	KeyFieldUniqueIPs:    "Unique IPs",

	KeyTrapTierInternal: "Internal canary",
	KeyTrapTierExternal: "External decoy",
	KeyTrapsEmpty:       "No decoys issued",

	KeyChartCurrentWeek: "Current 7 d",
	KeyChartPriorWeek:   "Prior 7 d",

	KeyAppearanceTitle:       "Appearance",
	KeyAppearanceTheme:       "Theme",
	KeyAppearanceThemeAuto:   "System",
	KeyAppearanceThemeLight:  "Light",
	KeyAppearanceThemeDark:   "Dark",
	KeyAppearanceAccent:      "Accent",
	KeyAppearanceAccentRose:  "Rose",
	KeyAppearanceAccentBlue:  "Blue",
	KeyAppearanceAccentPurp:  "Purple",
	KeyAppearanceAccentGreen: "Green",
	KeyAppearanceAccentYel:   "Yellow",
	KeyAppearanceAccentMono:  "Monochrome",
	KeyAppearanceStyle:       "Accent style",
	KeyAppearanceStyleVivid:  "Vivid",
	KeyAppearanceStyleTinted: "Tinted",
	KeyAppearanceStyleSoft:   "Soft",
	KeyAppearanceStyleMono:   "Monochrome",

	KeyLoadingLabel:    "Loading telemetry",
	KeyErrorLoadFailed: "Telemetry load failed",
	KeyErrorNotFound:   "Finding not found",
	KeyErrorAuthNeeded: "Authentication required",
	KeySearchFindings:  "Filter by host, rule, CVE, or ID",
	KeyValueYes:        "Yes",
	KeyValueNo:         "No",
	KeyLocalCLIHint:    "kyuu show %s",
}

// LocaleBundle represents the JSON localization bundle served by /api/v1/i18n/{locale}.
type LocaleBundle struct {
	Locale   string            `json:"locale"`
	Messages map[string]string `json:"messages"`
}

// BuildLocaleBundle constructs the merged English-first resource map combining internal/i18n
// and dashboard UI strings, falling back cleanly to "en".
func BuildLocaleBundle(locale string) LocaleBundle {
	cat := i18n.Get(locale)
	base := i18n.Default()

	merged := make(map[string]string, len(dashboardEnglishMessages)+64)
	keys := base.Keys()
	sort.Strings(keys)
	for _, k := range keys {
		merged[k] = ui.SanitizeCopy(cat.T(k))
	}
	for k, v := range dashboardEnglishMessages {
		if cat.Has(k) {
			merged[k] = ui.SanitizeCopy(cat.T(k))
		} else {
			merged[k] = ui.SanitizeCopy(v)
		}
	}

	resolvedLocale := string(cat.Locale())
	if resolvedLocale == "" {
		resolvedLocale = string(i18n.LocaleEN)
	}
	return LocaleBundle{
		Locale:   resolvedLocale,
		Messages: merged,
	}
}

// msg resolves a localized message from a LocaleBundle, falling back to dashboardEnglishMessages.
func (b LocaleBundle) msg(key string) string {
	if val, ok := b.Messages[key]; ok {
		return val
	}
	if val, ok := dashboardEnglishMessages[key]; ok {
		return val
	}
	return i18n.T(key)
}
