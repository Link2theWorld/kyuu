package anomaly

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

const (
	maxBundleEvents  = 32
	maxBundleItems   = 16
	maxHeaderEntries = 16
	maxEventSignals  = 24
)

// prioritySignals survive the maxEventSignals limit, most important first. The rest is cut in
// alphabetical order.
var prioritySignals = []string{
	"auth_success_after_failures", signalSSHAuthSuccess, "secret_files_taken", "decoy_console_data_read", "decoy_console_login", "decoy_inference_used",
	"internal_canary_triggered", "decoy_credential_used", "external_decoy_value_used",
	"multi_port_stage_progression", "multi_stage_ai_campaign",
	"exploit_payload_detected", "jwt_alg_none_probe", "oob_callback_in_request", "offensive_tool_header",
	"artex_autonomous_probe", "artex_framework_ua",
	"path_normalization_probe", "forged_oauth_callback", "auth_path_variant_sweep", "account_recovery_abuse",
	"forbidden_diff_fuzz", "client_bundle_recon_chain", "nonexistent_path_probe",
	"proxy_bypass_header_probe", "credential_bridge_path_hunt", "gateway_test_burst", signalBlockedBefore,
}

// signalBlockedBefore marks a request that no visitor sends, from a source that was blocked in the last weeks.
const signalBlockedBefore = "blocked_before"

// boundSignals deduplicates and sorts signals. Over the limit, prioritySignals are kept first.
func boundSignals(in []string, limit int) []string {
	all := dedupeSortedStrings(in, 0)
	if len(all) <= limit {
		return all
	}
	present := toStringSet(all)
	kept := make([]string, 0, limit)
	for _, s := range prioritySignals {
		if present[s] && len(kept) < limit {
			kept = append(kept, s)
			delete(present, s)
		}
	}
	for _, s := range all {
		if len(kept) == limit {
			break
		}
		if present[s] {
			kept = append(kept, s)
		}
	}
	return dedupeSortedStrings(kept, limit)
}

// FromTarpitObservation evaluates a sanitized tarpit TelemetryRecord (plus optional live DetectionAssessment)
// and emits a scored AnomalyEvent whenever ARTEX/AI-agent, exploit, brute-force, distributed replay,
// or high-confidence automated scanner behavior is observed. Benign background probes return (_, false).
func FromTarpitObservation(rec tarpit.TelemetryRecord, assessment *tarpit.DetectionAssessment) (AnomalyEvent, bool) {
	exploit := tarpit.ContainsExploitMarkers(rec.Path) || tarpit.ContainsExploitMarkers(rec.QuerySummary) || tarpit.ContainsExploitMarkers(rec.BodySummary)
	return fromObservation(rec, assessment, exploit)
}

// fromObservation is FromTarpitObservation for a request that was looked through for payloads already.
func fromObservation(rec tarpit.TelemetryRecord, assessment *tarpit.DetectionAssessment, exploit bool) (AnomalyEvent, bool) {
	label := rec.Classification
	agentScore := rec.AgentScore
	scannerScore := rec.ScannerScore
	signals := append([]string(nil), rec.Signals...)
	if assessment != nil {
		if assessment.Label != "" {
			label = assessment.Label
		}
		if assessment.AgentScore > agentScore {
			agentScore = assessment.AgentScore
		}
		if assessment.ScannerScore > scannerScore {
			scannerScore = assessment.ScannerScore
		}
		if len(assessment.Signals) > 0 {
			signals = append(signals, assessment.Signals...)
		}
	}

	ua := headerCI(rec.Headers, "User-Agent")
	uaProfile := tarpit.ClassifyUserAgent(ua)
	signals = append(signals, uaProfile.Signals...)
	if exploit {
		signals = append(signals, "exploit_payload_detected")
	}
	sigSet := toStringSet(signals)
	signals = boundSignals(signals, maxEventSignals)

	var (
		cat        ThreatCategory
		sev        core.RiskLevel
		confidence int
		mitre      []string
	)

	hasExploit := sigSet["exploit_payload_detected"]
	hasJWTAlgNone := sigSet["jwt_alg_none_probe"]
	hasProxyBypass := sigSet["proxy_bypass_header_probe"]
	hasCrossCT := sigSet["cross_content_type_schema_fuzz"]
	hasCaptchaOCR := sigSet["captcha_ocr_burst"]
	hasCredBridge := sigSet["credential_bridge_path_hunt"]
	hasLowSlow := sigSet["low_and_slow_enum"]
	hasMethodMatrix := sigSet["http_method_matrix_probe"]
	hasVhostEnum := sigSet["vhost_header_enumeration"]
	hasAdaptiveBackoff := sigSet["adaptive_backoff_cadence"]

	lowSlowAgentSignals := 0
	for _, flag := range []bool{hasLowSlow, hasMethodMatrix, hasVhostEnum, hasProxyBypass, hasCrossCT, hasJWTAlgNone, hasCaptchaOCR, hasCredBridge, hasAdaptiveBackoff} {
		if flag {
			lowSlowAgentSignals++
		}
	}

	// Field-report signals with a threshold that ordinary traffic does not reach. The others
	// (nonexistent_path_probe, forged_oauth_callback, oob_callback_in_request, client_bundle_recon_chain,
	// machine_cadence, strix_fixed_ua) have weak forms, so they act through the scores and the label.
	hasForbiddenDiff := sigSet["forbidden_diff_fuzz"]
	hasAuthVariants := sigSet["auth_path_variant_sweep"]
	hasRecoveryAbuse := sigSet["account_recovery_abuse"]
	hasPathNorm := sigSet["path_normalization_probe"]
	hasToolHeader := sigSet["offensive_tool_header"]
	hasGatewayTests := sigSet["gateway_test_burst"]
	fieldAgentSignals := 0
	for _, flag := range []bool{hasForbiddenDiff, hasAuthVariants, hasRecoveryAbuse, hasPathNorm, hasToolHeader, hasGatewayTests} {
		if flag {
			fieldAgentSignals++
		}
	}
	hasAuthSuccess := sigSet["auth_success_after_failures"]
	hasOOBCallback := sigSet["oob_callback_in_request"]
	hasDecoyLogin := sigSet["decoy_console_login"]
	hasDecoyRead := sigSet["decoy_console_data_read"]
	hasDecoyConsole := hasDecoyLogin || hasDecoyRead
	artxKey := strings.TrimSpace(headerCI(rec.Headers, "X-ARTX-KEY")) // "-" is an unset access-log field
	hasARTXHeader := (artxKey != "" && artxKey != "-") || (assessment != nil && assessment.OffensiveHeader == "X-ARTX-KEY")

	hasArtex := (hasDecoyConsole && sigSet["artex_framework_ua"]) || hasARTXHeader || sigSet["artex_autonomous_probe"] || (sigSet["artex_framework_ua"] && (label != tarpit.LabelBackgroundProbe || agentScore >= 45 || scannerScore >= 35 || hasExploit || lowSlowAgentSignals > 0))
	hasReplay := sigSet["distributed_replay"]
	hasBrute := sigSet["auth_bruteforce_burst"]
	hasSpoof := sigSet["crawler_ua_spoofed"] || sigSet["crawler_ua_rotation"] || sigSet["crawler_ip_mismatch"]
	hasFuzz := sigSet["tool_parameter_fuzzing"]

	switch {
	case hasArtex:
		cat = CategoryArtexAgent
		sev = core.RiskHigh
		confidence = maxInt(80, maxInt(agentScore, scannerScore+15))
		mitre = []string{"T1595", "T1190"}
		if hasExploit || hasFuzz || hasJWTAlgNone || lowSlowAgentSignals+fieldAgentSignals >= 2 || sigSet["sequential_discovery_chain"] || sigSet["decoy_cursor_traversal"] ||
			hasAuthSuccess || (hasDecoyLogin && hasDecoyRead) {
			sev = core.RiskCritical
			confidence = maxInt(confidence, 92)
		}
		if hasAuthSuccess || hasDecoyConsole {
			mitre = append(mitre, "T1078")
		}
	case hasAuthSuccess:
		// A working credential after a long run of failures: the account is in the attacker's hands.
		cat = CategoryAuthBruteForce
		sev = core.RiskCritical
		confidence = maxInt(94, maxInt(agentScore, scannerScore))
		mitre = []string{"T1110", "T1078"}
	case hasDecoyConsole:
		// The decoy console has no legitimate users.
		cat = CategoryAIPentestAgent
		sev = core.RiskHigh
		confidence = maxInt(86, agentScore)
		mitre = []string{"T1078", "T1595"}
		if hasDecoyRead {
			mitre = append(mitre, "T1213")
		}
		if (hasDecoyLogin && hasDecoyRead) || hasExploit || hasJWTAlgNone {
			sev = core.RiskCritical
			confidence = maxInt(confidence, 94)
		}
	case hasExploit || hasJWTAlgNone:
		cat = CategoryExploitAttempt
		sev = core.RiskCritical
		confidence = maxInt(88, maxInt(agentScore, scannerScore))
		mitre = []string{"T1190", "T1059"}
		if hasJWTAlgNone {
			mitre = append(mitre, "T1550.001")
		}
	case label == tarpit.LabelExperimentalAgentSuspected || agentScore >= 45 || hasCrossCT || hasCaptchaOCR || hasAdaptiveBackoff || lowSlowAgentSignals+fieldAgentSignals >= 2:
		cat = CategoryAIPentestAgent
		sev = core.RiskHigh
		confidence = maxInt(78, agentScore)
		mitre = []string{"T1595.002", "T1190"}
		if hasCaptchaOCR || hasRecoveryAbuse {
			mitre = append(mitre, "T1110")
		}
		if hasForbiddenDiff || hasAuthVariants || sigSet["nonexistent_path_probe"] {
			mitre = append(mitre, "T1595.003")
		}
		if hasFuzz || hasCrossCT || hasCaptchaOCR || hasAdaptiveBackoff || sigSet["json_error_recovery_retry"] || sigSet["decoy_cursor_traversal"] {
			confidence = maxInt(confidence, 86)
		}
		if (agentScore >= 80 && (sigSet["sequential_discovery_chain"] || hasFuzz || lowSlowAgentSignals >= 2)) || lowSlowAgentSignals+fieldAgentSignals >= 3 {
			sev = core.RiskCritical
			confidence = maxInt(confidence, 92)
		}
	case sigSet["secret_files_taken"]:
		cat = CategoryExploitAttempt
		sev = core.RiskHigh
		confidence = maxInt(84, maxInt(agentScore, scannerScore))
		mitre = []string{"T1552.001", "T1595.003"}
	case hasProxyBypass || hasCredBridge:
		cat = CategoryAIPentestAgent
		sev = core.RiskHigh
		confidence = maxInt(78, maxInt(agentScore, scannerScore))
		mitre = []string{"T1595.002", "T1552.001"}
	case hasOOBCallback && (label != tarpit.LabelBackgroundProbe || scannerScore >= 35):
		// A callback domain in a request asks the server to prove a blind injection.
		cat = CategoryExploitAttempt
		sev = core.RiskHigh
		confidence = maxInt(82, maxInt(agentScore, scannerScore))
		mitre = []string{"T1190", "T1595.002"}
	case hasToolHeader || hasForbiddenDiff || hasAuthVariants || hasPathNorm || hasGatewayTests:
		cat = CategoryAIPentestAgent
		sev = core.RiskHigh
		confidence = maxInt(80, maxInt(agentScore, scannerScore))
		mitre = []string{"T1595.002", "T1190"}
		if hasForbiddenDiff || hasAuthVariants {
			mitre = append(mitre, "T1595.003")
		}
	case hasRecoveryAbuse:
		cat = CategoryAuthBruteForce
		sev = core.RiskHigh
		confidence = maxInt(80, scannerScore)
		mitre = []string{"T1110", "T1078"}
	case hasReplay:
		cat = CategoryDistributedReplay
		sev = core.RiskHigh
		confidence = maxInt(84, scannerScore)
		mitre = []string{"T1595", "T1090"}
	case hasBrute:
		cat = CategoryAuthBruteForce
		sev = core.RiskHigh
		confidence = maxInt(80, scannerScore)
		mitre = []string{"T1110"}
	case sigSet[signalBlockedBefore]:
		cat = CategoryAutomatedScanner
		sev = core.RiskHigh
		confidence = maxInt(80, maxInt(agentScore, scannerScore))
		mitre = []string{"T1595.002"}
	case label == tarpit.LabelAutomatedScanner || scannerScore >= 35 || hasVhostEnum || hasMethodMatrix || hasLowSlow:
		cat = CategoryAutomatedScanner
		confidence = maxInt(60, scannerScore)
		sev = core.RiskMedium
		mitre = []string{"T1595.002"}
		if hasSpoof || hasFuzz || hasVhostEnum || hasMethodMatrix || hasLowSlow || scannerScore >= 65 || sigSet["known_scanner_signature"] || sigSet["forged_oauth_callback"] {
			sev = core.RiskHigh
			confidence = maxInt(confidence, 74)
		}
	default:
		// Plain background_probe with no active attack signal should not wake Kyuu.
		return AnomalyEvent{}, false
	}

	if confidence > 100 {
		confidence = 100
	}

	now := rec.RecordedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	srcIP := normalizeSourceIP(rec.SourceIP)
	srcCIDR := ""
	if cat == CategoryDistributedReplay && srcIP != "" {
		srcCIDR = sourceNetworkCIDR(srcIP)
	}

	// A password-reset path can carry a valid token of a third person.
	path := tarpit.RedactRecoveryToken(rec.Path)
	var ask core.AskReason
	metadata := map[string]string{
		"tarpit_classification": string(label),
		"template_id":           core.SanitizeUntrustedText(rec.TemplateID, 64),
		"lure_source":           string(rec.LureSource),
	}
	if assessment != nil {
		// Both are entries of built-in lists, not request text.
		if assessment.OOBService != "" {
			metadata["oob_service"] = assessment.OOBService
		}
		if assessment.OffensiveHeader != "" {
			metadata["offensive_header"] = assessment.OffensiveHeader
		}
		switch {
		case assessment.MaybeOwner:
			ask = core.AskMaybeOwner
		case assessment.ManyPeople:
			ask = core.AskManyPeople
		}
	}

	idSeed := firstNonEmpty(rec.ID, fmt.Sprintf("%s:%s:%s:%d", srcIP, rec.Method, rec.Path, now.UnixNano()))
	ev := AnomalyEvent{
		ID:             "anom_" + core.ComputeFingerprint("anomaly.tarpit", string(cat), idSeed)[:16],
		ObservedAt:     now,
		Source:         SourceTarpit,
		Category:       cat,
		Severity:       sev,
		Confidence:     confidence,
		SourceIP:       srcIP,
		SourceCIDR:     srcCIDR,
		SourceVerified: srcIP != "",
		Method:         core.SanitizeUntrustedText(strings.ToUpper(strings.TrimSpace(rec.Method)), 16),
		Path:           core.SanitizeUntrustedText(path, 256),
		UserAgent:      core.SanitizeUntrustedText(ua, 256),
		Signals:        signals,
		MITRE:          dedupeSortedStrings(mitre, 8),
		Summary:        formatAnomalySummary(cat, firstNonEmpty(srcIP, srcCIDR, "unknown"), path, signals),
		Headers:        sanitizeHeaderSubset(rec.Headers),
		Metadata:       metadata,
		RawEventID:     rec.ID,
		AskFirst:       ask,
	}
	return ev, true
}

// FromTrapEvent converts a canary TrapTriggerEvent (and optional IntrusionAlert) into an AnomalyEvent.
// Self-tests and public secret scanners are strictly ignored.
// Tier-1 internal intrusions always emit INTRUSION anomalies; Tier-2 external hits emit anomalies only
// on stolen value replay, ARTEX/AI-agent/scanner tooling, or active exploit payloads.
func FromTrapEvent(ev core.TrapTriggerEvent, alert *core.IntrusionAlert) (AnomalyEvent, bool) {
	if ev.SelfTest || ev.PublicScanner || ev.Kind == core.TrapEventSelfTest || ev.Kind == core.TrapEventPublicLeak {
		return AnomalyEvent{}, false
	}

	uaProf := tarpit.ClassifyUserAgent(ev.UserAgent)
	signals := append([]string(nil), uaProf.Signals...)
	hasExploit := tarpit.ContainsExploitMarkers(ev.RoutePath) || tarpit.ContainsExploitMarkers(ev.RequestSummary)
	if hasExploit {
		signals = append(signals, "exploit_payload_detected")
	}
	if ev.Headers[core.InferenceEventHeader] == core.InferenceStageUsed {
		signals = append(signals, core.SignalDecoyInferenceUsed)
	}

	now := ev.TriggeredAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	srcIP := normalizeSourceIP(ev.SourceIP)
	targetID := strings.TrimSpace(ev.Host)
	if alert != nil && strings.TrimSpace(alert.Trap.TargetID) != "" {
		targetID = strings.TrimSpace(alert.Trap.TargetID)
	}

	// Tier-1 internal decoy hit -> confirmed INTRUSION.
	if ev.Tier == core.TrapTierInternal || ev.Kind == core.TrapEventIntrusion || (alert != nil && alert.Severity == core.RiskIntrusion) {
		signals = append(signals, "internal_canary_triggered")
		if ev.CredentialUsed != "" {
			signals = append(signals, "decoy_credential_used")
		}
		conf := 88
		if ev.SourceVerified {
			conf = 98
		}
		cat := CategoryCanaryIntrusion
		if uaProf.Artex {
			cat = CategoryArtexAgent
			signals = append(signals, "artex_autonomous_probe")
		}
		signals = boundSignals(signals, maxEventSignals)
		idSeed := firstNonEmpty(ev.ID, fmt.Sprintf("%s:%s:%d", ev.TokenID, srcIP, now.UnixNano()))
		return AnomalyEvent{
			ID:             "anom_" + core.ComputeFingerprint("anomaly.trap_internal", ev.TokenID, idSeed)[:16],
			ObservedAt:     now,
			Source:         SourceTrapInternal,
			Category:       cat,
			Severity:       core.RiskIntrusion,
			Confidence:     conf,
			SourceIP:       srcIP,
			SourceVerified: ev.SourceVerified,
			TargetID:       targetID,
			Hostname:       core.SanitizeUntrustedText(ev.Host, 128),
			Path:           core.SanitizeUntrustedText(ev.RoutePath, 256),
			UserAgent:      core.SanitizeUntrustedText(ev.UserAgent, 256),
			Signals:        signals,
			MITRE:          []string{"T1078", "T1552.001"},
			Summary:        formatAnomalySummary(cat, firstNonEmpty(srcIP, "unknown"), ev.RoutePath, signals),
			Headers:        sanitizeHeaderSubset(ev.Headers),
			Metadata: map[string]string{
				"trap_id":  ev.TrapID,
				"token_id": ev.TokenID,
				"tier":     string(ev.Tier),
			},
			RawEventID: ev.ID,
		}, true
	}

	// Tier-2 external decoy value replay or explicit ARTEX/AI-agent/exploit probe.
	var (
		cat        ThreatCategory
		sev        core.RiskLevel
		confidence int
		mitre      []string
	)
	switch {
	case uaProf.Artex && (ev.Kind == core.TrapEventExternalValueUsed || hasExploit):
		cat = CategoryArtexAgent
		sev = core.RiskCritical
		confidence = 90
		signals = append(signals, "artex_autonomous_probe", "external_decoy_value_used")
		mitre = []string{"T1595", "T1078"}
	case hasExploit:
		cat = CategoryExploitAttempt
		sev = core.RiskCritical
		confidence = 88
		mitre = []string{"T1190"}
	case ev.Kind == core.TrapEventExternalValueUsed:
		cat = CategoryAIPentestAgent
		sev = core.RiskHigh
		confidence = 78
		signals = append(signals, "external_decoy_value_used")
		if uaProf.Artex || uaProf.Harness || uaProf.AgentTooling {
			confidence = 88
		}
		mitre = []string{"T1595", "T1078"}
	case uaProf.Artex || uaProf.Harness || uaProf.AgentTooling:
		// External decoy route probed with explicit ARTEX/harness/agent UA.
		cat = CategoryAIPentestAgent
		if uaProf.Artex {
			cat = CategoryArtexAgent
		}
		sev = core.RiskHigh
		confidence = 72
		mitre = []string{"T1595.002"}
	default:
		// Ordinary external recon noise stays in the daily RECON digest and does not wake Kyuu.
		return AnomalyEvent{}, false
	}

	signals = boundSignals(signals, maxEventSignals)
	idSeed := firstNonEmpty(ev.ID, fmt.Sprintf("%s:%s:%d", ev.TokenID, srcIP, now.UnixNano()))
	return AnomalyEvent{
		ID:             "anom_" + core.ComputeFingerprint("anomaly.trap_external", string(cat), idSeed)[:16],
		ObservedAt:     now,
		Source:         SourceTrapExternal,
		Category:       cat,
		Severity:       sev,
		Confidence:     confidence,
		SourceIP:       srcIP,
		SourceVerified: ev.SourceVerified,
		TargetID:       targetID,
		Hostname:       core.SanitizeUntrustedText(ev.Host, 128),
		Path:           core.SanitizeUntrustedText(ev.RoutePath, 256),
		UserAgent:      core.SanitizeUntrustedText(ev.UserAgent, 256),
		Signals:        signals,
		MITRE:          dedupeSortedStrings(mitre, 8),
		Summary:        formatAnomalySummary(cat, firstNonEmpty(srcIP, "unknown"), ev.RoutePath, signals),
		Headers:        sanitizeHeaderSubset(ev.Headers),
		Metadata: map[string]string{
			"trap_id":  ev.TrapID,
			"token_id": ev.TokenID,
			"tier":     string(ev.Tier),
		},
		RawEventID: ev.ID,
	}, true
}

// RuleIdPSignInAfterSpray is the audit rule for an identity provider account that signed in after a password spray.
// Its finding stays active for days while the event happened once, so callers submit it once per process.
const RuleIdPSignInAfterSpray = "idp.sign_in_after_spray"

// FromFindings extracts high-signal active compromise or edge-correlated anomalies from KYUU findings
// (forensics.* active compromise rules, egress.oob_service_endpoint, and edge correlations).
func FromFindings(findings []core.Finding) []AnomalyEvent {
	var out []AnomalyEvent
	for _, f := range findings {
		if f.Status != "" && !f.Status.IsActive() {
			continue
		}
		isForensics := strings.HasPrefix(f.RuleID, "forensics.")
		isOOB := f.RuleID == "egress.oob_service_endpoint"
		isIntrusion := f.Severity == core.RiskIntrusion
		isAccountTakeover := f.RuleID == RuleIdPSignInAfterSpray && f.Severity == core.RiskCritical
		if !isForensics && !isOOB && !isIntrusion && !isAccountTakeover {
			continue
		}
		if f.Severity.Weight() < core.RiskHigh.Weight() {
			continue
		}

		srcIP := ""
		if f.Evidence != nil {
			for _, key := range []string{"source_ip", "remote_ip", "remote_addr", "client_ip"} {
				if raw, ok := f.Evidence[key].(string); ok {
					hostPart := strings.TrimSpace(raw)
					if i := strings.LastIndexByte(hostPart, ':'); i > 0 && !strings.Contains(hostPart[:i], ":") {
						hostPart = hostPart[:i]
					}
					if parsed := normalizeSourceIP(hostPart); parsed != "" {
						srcIP = parsed
						break
					}
				}
			}
		}

		cat := CategoryHostCompromise
		src := SourceForensics
		conf := 85
		if isOOB {
			src = SourceAuditFinding
			conf = 78
		}
		if isAccountTakeover {
			cat, src = CategoryAuthBruteForce, SourceAuditFinding
		}
		if f.Severity == core.RiskCritical || f.Severity == core.RiskIntrusion {
			conf = 92
		}

		var mitre []string
		if f.Evidence != nil {
			if raw, ok := f.Evidence["mitre_techniques"].([]string); ok {
				mitre = append(mitre, raw...)
			} else if rawAny, ok := f.Evidence["mitre_techniques"].([]any); ok {
				for _, item := range rawAny {
					if s, ok := item.(string); ok {
						mitre = append(mitre, s)
					}
				}
			}
		}

		ts := f.LastSeenAt.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		targetID := strings.TrimSpace(f.Asset.Host)
		if idx := strings.Index(f.Asset.ID, ":"); idx > 0 && !isAccountTakeover {
			targetID = f.Asset.ID[:idx]
		}

		signals := []string{f.RuleID}
		if isOOB {
			signals = append(signals, "oob_exfiltration_endpoint")
		} else if isForensics {
			signals = append(signals, "active_host_compromise")
		}

		out = append(out, AnomalyEvent{
			ID:             "anom_" + core.ComputeFingerprint("anomaly.finding", f.Fingerprint, f.RuleID)[:16],
			ObservedAt:     ts,
			Source:         src,
			Category:       cat,
			Severity:       f.Severity,
			Confidence:     conf,
			SourceIP:       srcIP,
			SourceVerified: srcIP != "",
			TargetID:       core.SanitizeUntrustedText(targetID, 128),
			Hostname:       core.SanitizeUntrustedText(f.Asset.Host, 128),
			Path:           core.SanitizeUntrustedText(f.Asset.Location, 256),
			Signals:        dedupeSortedStrings(signals, 16),
			MITRE:          dedupeSortedStrings(mitre, 8),
			Summary:        core.SanitizeUntrustedText(f.Title, 240),
			Metadata: map[string]string{
				"finding_id": f.ShortID(),
				"rule_id":    f.RuleID,
			},
			RawEventID: f.Fingerprint,
		})
	}
	return out
}

// FromCloudflareCorrelations extracts AnomalyEvents from cloudflare.security_event_correlation facts.
func FromCloudflareCorrelations(facts []core.Fact) []AnomalyEvent {
	var out []AnomalyEvent
	for _, f := range facts {
		if f.Kind != "cloudflare.security_event_correlation" {
			continue
		}
		srcIP := normalizeSourceIP(mapStr(f.Data, "source_ip"))
		if srcIP == "" {
			continue
		}
		zoneID := core.SanitizeUntrustedText(mapStr(f.Data, "zone_id"), 64)
		matchedKind := core.SanitizeUntrustedText(mapStr(f.Data, "matched_kind"), 32)
		ts := f.CollectedAt.UTC()
		if rawAt := mapStr(f.Data, "event_at"); rawAt != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, rawAt); err == nil {
				ts = parsed.UTC()
			}
		}
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		sev := core.RiskHigh
		conf := 82
		ask := core.AskOutsideDecoy // everything else that was touched is open to anybody
		if attack, _ := f.Data["attack"].(bool); attack && matchedKind == "canary" {
			sev = core.RiskCritical
			conf = 92
			ask = ""
		}
		signals := []string{"cloudflare_edge_correlation", "matched_" + firstNonEmpty(matchedKind, "sensor")}
		out = append(out, AnomalyEvent{
			ID:             "anom_" + core.ComputeFingerprint("anomaly.cf_corr", f.ID, srcIP)[:16],
			ObservedAt:     ts,
			Source:         SourceCloudflareEdge,
			Category:       CategoryEdgeCorrelated,
			Severity:       sev,
			Confidence:     conf,
			SourceIP:       srcIP,
			SourceVerified: true,
			ZoneID:         zoneID,
			Signals:        signals,
			MITRE:          []string{"T1595", "T1190"},
			Summary:        formatAnomalySummary(CategoryEdgeCorrelated, srcIP, "", signals),
			Metadata: map[string]string{
				"edge_event_id":    mapStr(f.Data, "edge_event_id"),
				"matched_event_id": mapStr(f.Data, "matched_event_id"),
				"matched_kind":     matchedKind,
			},
			RawEventID: f.ID,
			AskFirst:   ask,
		})
	}
	return out
}

// FromWebhookPayload validates, sanitizes, and enriches an externally submitted anomaly payload
// (from reverse proxies, Cloudflare Workers, SIEMs, or `kyuu wake --anomaly-json`).
func FromWebhookPayload(p WebhookAnomalyPayload, hmacVerified bool, now time.Time) (AnomalyEvent, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	srcIP := ""
	if strings.TrimSpace(p.SourceIP) != "" {
		srcIP = normalizeSourceIP(p.SourceIP)
		if srcIP == "" {
			return AnomalyEvent{}, fmt.Errorf("anomaly: invalid source_ip %q", core.SanitizeUntrustedText(p.SourceIP, 64))
		}
	}
	srcCIDR := ""
	if strings.TrimSpace(p.SourceCIDR) != "" {
		srcCIDR = normalizeSourceCIDR(p.SourceCIDR)
		if srcCIDR == "" {
			return AnomalyEvent{}, fmt.Errorf("anomaly: invalid source_cidr %q", core.SanitizeUntrustedText(p.SourceCIDR, 64))
		}
	}

	ua := core.SanitizeUntrustedText(p.UserAgent, 256)
	path := core.SanitizeUntrustedText(p.Path, 256)
	method := core.SanitizeUntrustedText(strings.ToUpper(strings.TrimSpace(p.Method)), 16)
	payloadSample := core.SanitizeUntrustedText(p.PayloadSample, 512)

	uaProf := tarpit.ClassifyUserAgent(ua)
	var signals []string
	for _, s := range p.Signals {
		if clean := core.SanitizeUntrustedText(strings.TrimSpace(s), 64); clean != "" {
			signals = append(signals, clean)
		}
	}
	signals = append(signals, uaProf.Signals...)
	hasExploit := tarpit.ContainsExploitMarkers(path) || tarpit.ContainsExploitMarkers(payloadSample)
	if hasExploit {
		signals = append(signals, "exploit_payload_detected")
	}
	if tarpit.ContainsFuzzMarkers(path) || tarpit.ContainsFuzzMarkers(payloadSample) {
		signals = append(signals, "tool_parameter_fuzzing")
	}
	signals = boundSignals(signals, maxEventSignals)

	if srcIP == "" && srcCIDR == "" && len(signals) == 0 && strings.TrimSpace(p.Summary) == "" && ua == "" && path == "" {
		return AnomalyEvent{}, errors.New("anomaly: webhook payload must provide at least one indicator (source_ip, source_cidr, signals, path, user_agent, or summary)")
	}

	cat := ThreatCategory(strings.ToLower(strings.TrimSpace(p.Category)))
	if !cat.Valid() {
		switch {
		case uaProf.Artex:
			cat = CategoryArtexAgent
		case hasExploit:
			cat = CategoryExploitAttempt
		case uaProf.Harness || uaProf.AgentTooling:
			cat = CategoryAIPentestAgent
		case uaProf.Scanner:
			cat = CategoryAutomatedScanner
		default:
			cat = CategoryExternalSensor
		}
	}

	sev := core.RiskLevel(strings.ToUpper(strings.TrimSpace(p.Severity)))
	if !sev.Valid() {
		switch cat {
		case CategoryCanaryIntrusion:
			sev = core.RiskIntrusion
		case CategoryExploitAttempt, CategoryHostCompromise:
			sev = core.RiskCritical
		case CategoryArtexAgent:
			if hasExploit {
				sev = core.RiskCritical
			} else {
				sev = core.RiskHigh
			}
		case CategoryAIPentestAgent, CategoryDistributedReplay, CategoryAuthBruteForce, CategoryEdgeCorrelated:
			sev = core.RiskHigh
		default:
			sev = core.RiskMedium
		}
	}

	conf := p.Confidence
	if conf <= 0 {
		switch {
		case cat == CategoryCanaryIntrusion:
			conf = 95
		case cat == CategoryExploitAttempt || (cat == CategoryArtexAgent && hasExploit):
			conf = 90
		case cat == CategoryArtexAgent:
			conf = 82
		case cat == CategoryAIPentestAgent || cat == CategoryHostCompromise:
			conf = 78
		case cat == CategoryAutomatedScanner || cat == CategoryAuthBruteForce:
			conf = 72
		default:
			conf = 65
		}
	}
	if conf > 100 {
		conf = 100
	}

	obsAt := now
	if rawTS := strings.TrimSpace(p.ObservedAt); rawTS != "" {
		if parsed, err := time.Parse(time.RFC3339, rawTS); err == nil {
			obsAt = parsed.UTC()
		}
	}

	var mitre []string
	for _, m := range p.MITRE {
		if clean := core.SanitizeUntrustedText(strings.TrimSpace(m), 24); clean != "" {
			mitre = append(mitre, clean)
		}
	}
	if len(mitre) == 0 {
		switch cat {
		case CategoryArtexAgent, CategoryAIPentestAgent:
			mitre = []string{"T1595", "T1190"}
		case CategoryExploitAttempt:
			mitre = []string{"T1190"}
		case CategoryAuthBruteForce:
			mitre = []string{"T1110"}
		}
	}

	summary := core.SanitizeUntrustedText(strings.TrimSpace(p.Summary), 240)
	if summary == "" {
		summary = formatAnomalySummary(cat, firstNonEmpty(srcIP, srcCIDR, "unknown"), path, signals)
	}

	// Only trust SourceVerified when the ingestion channel itself was HMAC-verified (or local CLI).
	// Explicit "source_verified": false is strictly honored (e.g. untrusted X-Forwarded-For).
	verified := false
	if hmacVerified {
		if p.SourceVerified != nil {
			verified = *p.SourceVerified
		} else {
			verified = srcIP != ""
		}
	}

	idSeed := fmt.Sprintf("%s:%s:%s:%s:%d", cat, firstNonEmpty(srcIP, srcCIDR), path, ua, obsAt.UnixNano())
	return AnomalyEvent{
		ID:             "anom_" + core.ComputeFingerprint("anomaly.webhook", string(cat), idSeed)[:16],
		ObservedAt:     obsAt,
		Source:         SourceWebhook,
		Category:       cat,
		Severity:       sev,
		Confidence:     conf,
		SourceIP:       srcIP,
		SourceCIDR:     srcCIDR,
		SourceVerified: verified,
		TargetID:       core.SanitizeUntrustedText(strings.TrimSpace(p.TargetID), 128),
		ZoneID:         core.SanitizeUntrustedText(strings.TrimSpace(p.ZoneID), 64),
		Hostname:       core.SanitizeUntrustedText(strings.TrimSpace(p.Hostname), 128),
		Method:         method,
		Path:           path,
		UserAgent:      ua,
		Signals:        signals,
		MITRE:          dedupeSortedStrings(mitre, 8),
		Summary:        summary,
		Headers:        sanitizeHeaderSubset(p.Headers),
	}, nil
}

// CoalesceKey returns the deterministic grouping key used to merge burst events before waking Kyuu.
func CoalesceKey(ev AnomalyEvent) string {
	// Distributed replay coalesces by category + path/signal rather than per-IP since many IPs hit one path.
	if ev.Category == CategoryDistributedReplay && ev.Path != "" {
		return fmt.Sprintf("replay|%s|%s|%s", strings.ToLower(ev.TargetID), strings.ToLower(ev.Path), ev.SourceCIDR)
	}
	if ev.SourceIP != "" {
		return fmt.Sprintf("src|%s|%s|%s", core.ClientKey(ev.SourceIP), strings.ToLower(ev.TargetID), ev.Category)
	}
	if ev.SourceCIDR != "" {
		return fmt.Sprintf("cidr|%s|%s|%s", ev.SourceCIDR, strings.ToLower(ev.TargetID), ev.Category)
	}
	return fmt.Sprintf("sig|%s|%s|%s", ev.Category, strings.ToLower(ev.TargetID), strings.ToLower(ev.Path))
}

// BuildEvidenceBundle coalesces a slice of AnomalyEvents into one bounded AnomalyEvidenceBundle.
func BuildEvidenceBundle(events []AnomalyEvent, now time.Time) AnomalyEvidenceBundle {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if len(events) == 0 {
		return AnomalyEvidenceBundle{
			BundleID:  "abnd_" + core.ComputeFingerprint("anomaly.bundle", "empty", now.Format(time.RFC3339Nano))[:16],
			FirstSeen: now,
			LastSeen:  now,
		}
	}

	var (
		bestCat   = events[0].Category
		bestSev   = events[0].Severity
		bestConf  = events[0].Confidence
		targetID  = events[0].TargetID
		zoneID    = events[0].ZoneID
		hostname  = events[0].Hostname
		verified  = false
		firstSeen = events[0].ObservedAt
		lastSeen  = events[0].ObservedAt

		ips     []string
		cidrs   []string
		uas     []string
		paths       []string
		methods     []string
		signals     []string
		bypassHdrs  []string
		mitre       []string
	)

	for _, ev := range events {
		if ev.Severity.Weight() > bestSev.Weight() || (ev.Severity.Weight() == bestSev.Weight() && ev.Confidence > bestConf) {
			bestSev = ev.Severity
			bestCat = ev.Category
		}
		if ev.Confidence > bestConf {
			bestConf = ev.Confidence
		}
		if targetID == "" && ev.TargetID != "" {
			targetID = ev.TargetID
		}
		if zoneID == "" && ev.ZoneID != "" {
			zoneID = ev.ZoneID
		}
		if hostname == "" && ev.Hostname != "" {
			hostname = ev.Hostname
		}
		if ev.SourceVerified {
			verified = true
		}
		if !ev.ObservedAt.IsZero() {
			if firstSeen.IsZero() || ev.ObservedAt.Before(firstSeen) {
				firstSeen = ev.ObservedAt
			}
			if lastSeen.IsZero() || ev.ObservedAt.After(lastSeen) {
				lastSeen = ev.ObservedAt
			}
		}
		if ev.SourceIP != "" {
			ips = append(ips, ev.SourceIP)
		}
		if ev.SourceCIDR != "" {
			cidrs = append(cidrs, ev.SourceCIDR)
		}
		if ev.UserAgent != "" {
			uas = append(uas, ev.UserAgent)
		}
		if ev.Path != "" {
			paths = append(paths, ev.Path)
		}
		if ev.Method != "" {
			methods = append(methods, ev.Method)
		}
		signals = append(signals, ev.Signals...)
		bypassHdrs = append(bypassHdrs, ev.ProxyBypassHeaders...)
		mitre = append(mitre, ev.MITRE...)
	}

	// Multiple corroborating events boost confidence modestly (capped at 100).
	if len(events) >= 3 && bestConf < 96 {
		bestConf = minInt(100, bestConf+5)
	}

	if firstSeen.IsZero() {
		firstSeen = now
	}
	if lastSeen.IsZero() {
		lastSeen = now
	}

	ips = dedupeSortedStrings(ips, maxBundleItems)
	cidrs = dedupeSortedStrings(cidrs, maxBundleItems)
	uas = dedupeSortedStrings(uas, maxBundleItems)
	paths = dedupeSortedStrings(paths, maxBundleItems)
	methods = dedupeSortedStrings(methods, maxBundleItems)
	signals = boundSignals(signals, maxEventSignals)
	bypassHdrs = dedupeSortedStrings(bypassHdrs, 8)
	mitre = dedupeSortedStrings(mitre, 12)

	sig := CoalesceKey(events[0])
	if len(ips) > 1 && soleClient(ips) == "" && bestCat != CategoryDistributedReplay {
		sig = fmt.Sprintf("multi|%s|%s|%s", bestCat, strings.ToLower(targetID), strings.Join(ips[:minInt(len(ips), 3)], ","))
	}

	keptEvents := events
	if len(keptEvents) > maxBundleEvents {
		keptEvents = keptEvents[len(keptEvents)-maxBundleEvents:]
	}
	copiedEvents := make([]AnomalyEvent, len(keptEvents))
	copy(copiedEvents, keptEvents)

	srcLabel := "unknown"
	if len(ips) == 1 {
		srcLabel = ips[0]
	} else if len(ips) > 1 {
		srcLabel = fmt.Sprintf("%d source IPs (%s)", len(ips), ips[0])
	} else if len(cidrs) > 0 {
		srcLabel = cidrs[0]
	}

	pathLabel := ""
	if len(paths) > 0 {
		pathLabel = paths[0]
		if len(paths) > 1 {
			pathLabel = fmt.Sprintf("%s (+%d)", paths[0], len(paths)-1)
		}
	}

	summary := formatAnomalySummary(bestCat, srcLabel, pathLabel, signals)
	if len(events) > 1 {
		summary = fmt.Sprintf("%s (%d events)", summary, len(events))
	}
	for _, ev := range events {
		if ev.Metadata[metaSSHAccount] != "" && ev.Severity.Weight() >= bestSev.Weight() {
			summary = ev.Summary + " · " + summary
			break
		}
		if slices.Contains(ev.Signals, signalOneShotSources) {
			summary = ev.Summary // the last one counts the most clients
		}
	}

	bundleID := "abnd_" + core.ComputeFingerprint("anomaly.bundle", sig, lastSeen.Format(time.RFC3339Nano))[:16]
	return AnomalyEvidenceBundle{
		BundleID:       bundleID,
		Signature:      sig,
		Category:       bestCat,
		Severity:       bestSev,
		Confidence:     bestConf,
		TargetID:       targetID,
		ZoneID:         zoneID,
		Hostname:       hostname,
		SourceIPs:      ips,
		SourceCIDRs:    cidrs,
		SourceVerified: verified,
		UserAgents:     uas,
		Paths:          paths,
		Methods:            methods,
		Signals:            signals,
		ProxyBypassHeaders: bypassHdrs,
		MITRE:              mitre,
		SampleCount:    len(events),
		FirstSeen:      firstSeen.UTC(),
		LastSeen:       lastSeen.UTC(),
		Summary:        summary,
		Events:         copiedEvents,
		AskFirst:       askFirst(events),
	}
}

// askFirst returns the last reason to ask a person about the events, or none if there is one that KYUU may act on by itself.
func askFirst(events []AnomalyEvent) core.AskReason {
	var reason core.AskReason
	for i := range events {
		if reason = events[i].asks(); reason == "" {
			break
		}
	}
	return reason
}

func (ev *AnomalyEvent) asks() core.AskReason {
	if ev.AskFirst == "" && ev.Source == SourceTrapExternal {
		return core.AskOutsideDecoy
	}
	return ev.AskFirst
}

func headerCI(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return v
		}
	}
	return ""
}

func sanitizeHeaderSubset(h map[string]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]string, minInt(len(keys), maxHeaderEntries))
	for _, k := range keys {
		if len(out) >= maxHeaderEntries {
			break
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "authorization" || lk == "cookie" || lk == "set-cookie" || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "key") {
			continue
		}
		out[core.SanitizeUntrustedText(k, 48)] = core.SanitizeUntrustedText(h[k], 160)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func toStringSet(in []string) map[string]bool {
	m := make(map[string]bool, len(in))
	for _, s := range in {
		m[s] = true
	}
	return m
}

func mapStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
