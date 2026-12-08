package i18n

// Message key constants for all KYUU v0.1 UI headers, labels, statuses, actions, and tradeoffs.
// All English strings adhere strictly to PRD Section 11.9:
// - Facts and actions only; zero exclamation marks, zero "100%", zero "guaranteed".
// - Zero defensive disclaimers; AI output uses only the "AI" badge.
// - Unknown values use "Unknown"; unassessed laws use "Not assessed" without explanation.
// - Data gaps use concise data notation such as "history 12 d".
const (
	KeyBrandName = "brand.name"
	KeyBrandCLI  = "brand.cli"

	// Badges and generic values (PRD 11.9)
	KeyBadgeAI           = "badge.ai"
	KeyStatusNotAssessed = "status.not_assessed"
	KeyStatusUnknown     = "status.unknown"
	KeyStatusFixed       = "status.fixed"
	KeyStatusNew         = "status.new"
	KeyStatusNotified    = "status.notified"
	KeyStatusTicketed    = "status.ticketed"
	KeyStatusRegressed   = "status.regressed"
	KeyStatusAccepted    = "status.accepted"
	KeyStatusAllowlisted = "status.allowlisted"

	// Risk levels (PRD 11.3 & 11.4: ALL CAPS)
	KeyRiskIntrusion = "risk.intrusion"
	KeyRiskCritical  = "risk.critical"
	KeyRiskHigh      = "risk.high"
	KeyRiskMedium    = "risk.medium"
	KeyRiskLow       = "risk.low"
	KeyRiskRecon     = "risk.recon"
	KeyRiskPass      = "risk.pass"
	KeyRiskNA        = "risk.na"

	// Reachability labels (PRD Module 1 & 11.8)
	KeyReachPublicVerified      = "reach.public_verified"
	KeyReachPublicInferred      = "reach.public_inferred"
	KeyReachInternalOnly        = "reach.internal_only"
	KeyReachLocalOnly           = "reach.local_only"
	KeyReachInstalledNotRunning = "reach.installed_not_running"
	KeyReachUnknown             = "reach.unknown"

	// Login history & data gaps (PRD Module 2 & 11.9)
	KeyHistorySpan             = "history.span"
	KeyHistoryLastLoginUnknown = "history.last_login_unknown"
	KeyHistoryLastLoginDays    = "history.last_login_days"

	// Zero Trust statuses & law titles (PRD Module 4 & 11.8)
	KeyZTHeader      = "zt.header"
	KeyZTPass        = "zt.status.pass"
	KeyZTPartial     = "zt.status.partial"
	KeyZTFail        = "zt.status.fail"
	KeyZTNotAssessed = "zt.status.not_assessed"
	KeyZTLaw01       = "zt.law.01"
	KeyZTLaw02       = "zt.law.02"
	KeyZTLaw03       = "zt.law.03"
	KeyZTLaw04       = "zt.law.04"
	KeyZTLaw05       = "zt.law.05"
	KeyZTLaw06       = "zt.law.06"

	// Audit summary component (PRD 11.8)
	KeyAuditHeaderMany = "audit.header_many"
	KeyAuditHeaderOne  = "audit.header_one"
	KeyAuditRemaining  = "audit.remaining"
	KeyAuditNoFindings = "audit.no_findings"

	// Finding card component (PRD 11.8)
	KeyFindingFixWithID = "finding.fix_with_id"
	KeyFindingFix       = "finding.fix"

	// Intrusion alert component (PRD 11.8)
	KeyIntrusionTitleWithHost = "intrusion.title_with_host"
	KeyIntrusionTitle         = "intrusion.title"
	KeyIntrusionFieldTime     = "intrusion.field.time"
	KeyIntrusionFieldDecoy    = "intrusion.field.decoy"
	KeyIntrusionFieldSourceIP = "intrusion.field.source_ip"
	KeyIntrusionFieldASN      = "intrusion.field.asn"
	KeyIntrusionFieldUA       = "intrusion.field.user_agent"
	KeyIntrusionFieldCred     = "intrusion.field.credential"
	KeyIntrusionFieldRequest  = "intrusion.field.request"
	KeyIntrusionActionIsolate = "intrusion.action.isolate"
	KeyIntrusionActionRotate  = "intrusion.action.rotate"
	KeyIntrusionActionReview  = "intrusion.action.review"
	KeyIntrusionActionBlock   = "intrusion.action.block"

	// Recon digest component (PRD 11.8)
	KeyReconTitle         = "recon.title"
	KeyReconColASN        = "recon.col.asn"
	KeyReconColHits       = "recon.col.hits"
	KeyReconColTopPath    = "recon.col.top_path"
	KeyReconColVsLastWeek = "recon.col.vs_last_week"
	KeyReconEmpty         = "recon.empty"

	// Diff preview component (PRD 11.8)
	KeyDiffEmpty = "diff.empty"

	// External view tradeoffs (PRD 11.9)
	KeyTradeoffNone   = "tradeoff.none"
	KeyTradeoffShodan = "tradeoff.shodan"
	KeyTradeoffProbe  = "tradeoff.probe"

	// Read-only ask results (PRD 6.1)
	KeyAskHeaderMany = "ask.header_many"
	KeyAskHeaderOne  = "ask.header_one"
	KeyAskNoMatches  = "ask.no_matches"
)

var englishMessages = map[string]string{
	KeyBrandName: "KYUU",
	KeyBrandCLI:  "kyuu",

	KeyBadgeAI:           "AI",
	KeyStatusNotAssessed: "Not assessed",
	KeyStatusUnknown:     "Unknown",
	KeyStatusFixed:       "Fixed",
	KeyStatusNew:         "New",
	KeyStatusNotified:    "Notified",
	KeyStatusTicketed:    "Ticketed",
	KeyStatusRegressed:   "Regressed",
	KeyStatusAccepted:    "Accepted",
	KeyStatusAllowlisted: "Allowlisted",

	KeyRiskIntrusion: "INTRUSION",
	KeyRiskCritical:  "CRITICAL",
	KeyRiskHigh:      "HIGH",
	KeyRiskMedium:    "MEDIUM",
	KeyRiskLow:       "LOW",
	KeyRiskRecon:     "RECON",
	KeyRiskPass:      "PASS",
	KeyRiskNA:        "N/A",

	KeyReachPublicVerified:      "public · verified",
	KeyReachPublicInferred:      "public · inferred",
	KeyReachInternalOnly:        "internal",
	KeyReachLocalOnly:           "local",
	KeyReachInstalledNotRunning: "not running",
	KeyReachUnknown:             "unknown",

	KeyHistorySpan:             "history %d d",
	KeyHistoryLastLoginUnknown: "Last login: unknown · history %d d",
	KeyHistoryLastLoginDays:    "Last login: %d d ago · history %d d",

	KeyZTHeader:      "Zero trust %s",
	KeyZTPass:        "Pass",
	KeyZTPartial:     "Partial",
	KeyZTFail:        "Fail",
	KeyZTNotAssessed: "Not assessed",
	KeyZTLaw01:       "Static passwords and long-lived keys",
	KeyZTLaw02:       "Public management plane exposure",
	KeyZTLaw03:       "Privileged account MFA coverage",
	KeyZTLaw04:       "East-west default trust",
	KeyZTLaw05:       "Session and endpoint authentication",
	KeyZTLaw06:       "Container and runtime least privilege",

	KeyAuditHeaderMany: "KYUU · %d hosts · %s",
	KeyAuditHeaderOne:  "KYUU · 1 host · %s",
	KeyAuditRemaining:  "+%d",
	KeyAuditNoFindings: "No active findings",

	KeyFindingFixWithID: "Fix · %s",
	KeyFindingFix:       "Fix",

	KeyIntrusionTitleWithHost: "Decoy used · %s",
	KeyIntrusionTitle:         "Decoy used",
	KeyIntrusionFieldTime:     "Time",
	KeyIntrusionFieldDecoy:    "Decoy",
	KeyIntrusionFieldSourceIP: "Source IP",
	KeyIntrusionFieldASN:      "ASN",
	KeyIntrusionFieldUA:       "User-Agent",
	KeyIntrusionFieldCred:     "Credential",
	KeyIntrusionFieldRequest:  "Request",
	KeyIntrusionActionIsolate: "Isolate host",
	KeyIntrusionActionRotate:  "Rotate credentials",
	KeyIntrusionActionReview:  "Review logins",
	KeyIntrusionActionBlock:   "Block source",

	KeyReconTitle:         "Recon digest · %s",
	KeyReconColASN:        "ASN",
	KeyReconColHits:       "Hits",
	KeyReconColTopPath:    "Top path",
	KeyReconColVsLastWeek: "vs last week",
	KeyReconEmpty:         "No external decoy hits",

	KeyDiffEmpty: "No changes",

	KeyTradeoffNone:   "Disabled · local socket and firewall inference only",
	KeyTradeoffShodan: "Shodan InternetDB · non-commercial · weekly · sends IP",
	KeyTradeoffProbe:  "External probe · real-time · private · requires second host",

	KeyAskHeaderMany: "Query · %d findings",
	KeyAskHeaderOne:  "Query · 1 finding",
	KeyAskNoMatches:  "No matching findings",
}
