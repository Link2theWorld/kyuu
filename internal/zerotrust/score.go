package zerotrust

import (
	"fmt"
	"math"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// NotAssessedLabel is the strict copy for unassessed Zero Trust laws (zero explanatory excuse).
const NotAssessedLabel = "Not assessed"

// EvaluateZeroTrust assesses host-scoped Zero Trust laws:
//   - ZT-01 (host/repo static passwords and long-lived tokens)
//   - ZT-02 (public management plane exposure)
//   - ZT-03, ZT-04 -> strictly ZTNotAssessed ("Not assessed", zero excuses)
//   - ZT-05 (Windows RDP/SMB session authentication when Windows ZT-05 evidence or zt05 findings exist; otherwise ZTNotAssessed)
//   - ZT-06 (container and host runtime least privilege)
//
// Score is computed via core.CalculateZeroTrustScore across ONLY assessed laws, paired with AssessedCount/6.
func EvaluateZeroTrust(eval core.EvalContext, findings []core.Finding) core.ZeroTrustScore {
	laws := core.DefaultZeroTrustLaws()
	for i := range laws {
		if laws[i].Status == core.ZTNotAssessed {
			laws[i].Summary = NotAssessedLabel
		}
	}

	if len(eval.Facts) == 0 && len(findings) == 0 {
		return core.CalculateZeroTrustScore(laws)
	}

	activeFindings := DedupeScoringFindings(findings)
	suppressedFindings := CollectSuppressedFindings(findings)

	var (
		zt01Findings   []core.Finding
		zt02Findings   []core.Finding
		zt05Findings   []core.Finding
		zt06Findings   []core.Finding
		suppressedZT06 []core.Finding
	)

	for _, f := range activeFindings {
		switch {
		case isZT01Finding(f):
			zt01Findings = append(zt01Findings, f)
		case isZT02Finding(f):
			zt02Findings = append(zt02Findings, f)
		case isZT05Finding(f):
			zt05Findings = append(zt05Findings, f)
		case isZT06Finding(f):
			zt06Findings = append(zt06Findings, f)
		}
	}
	for _, f := range suppressedFindings {
		if isZT06Finding(f) {
			suppressedZT06 = append(suppressedZT06, f)
		}
	}

	assessments := []core.ZeroTrustLawAssessment{
		assessZT01(eval, zt01Findings),
		assessZT02(eval, zt02Findings),
		notAssessed(core.LawZT03, "Privileged account MFA coverage"),
		notAssessed(core.LawZT04, "East-west default trust"),
		assessZT05(eval, zt05Findings),
		assessZT06(eval, zt06Findings, suppressedZT06),
	}

	return core.CalculateZeroTrustScore(assessments)
}

// IsScoringFinding reports whether a finding is active and represents a security violation
// (non-violation severities PASS, N/A, and RECON never deduct Zero Trust score points).
func IsScoringFinding(f core.Finding) bool {
	if f.Status != "" && !f.Status.IsActive() {
		return false
	}
	switch f.Severity {
	case core.RiskPass, core.RiskNA, core.RiskRecon:
		return false
	default:
		return true
	}
}

// DedupeScoringFindings filters to active violation findings and removes duplicates by canonical
// finding identity (Fingerprint, else ID, else RuleID+Asset.ID when both are populated).
func DedupeScoringFindings(findings []core.Finding) []core.Finding {
	out := make([]core.Finding, 0, len(findings))
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		if !IsScoringFinding(f) {
			continue
		}
		if key := scoringFindingDedupKey(f); key != "" {
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		out = append(out, f)
	}
	return out
}

// CollectSuppressedFindings returns findings suppressed via operator acceptance or allowlisting.
func CollectSuppressedFindings(findings []core.Finding) []core.Finding {
	var out []core.Finding
	for _, f := range findings {
		if f.Status.IsSuppressed() {
			out = append(out, f)
		}
	}
	return out
}

func scoringFindingDedupKey(f core.Finding) string {
	if fp := strings.TrimSpace(f.Fingerprint); fp != "" {
		return "fp:" + fp
	}
	if id := strings.TrimSpace(f.ID); id != "" {
		return "id:" + id
	}
	ruleID := strings.TrimSpace(f.RuleID)
	assetID := strings.TrimSpace(f.Asset.ID)
	if ruleID != "" && assetID != "" {
		return "ra:" + ruleID + "|" + assetID
	}
	return ""
}

// SeverityDeduction returns the standard monotonic Zero Trust point deduction for a finding severity.
func SeverityDeduction(sev core.RiskLevel) int {
	switch sev {
	case core.RiskCritical:
		return 35
	case core.RiskHigh:
		return 25
	case core.RiskMedium:
		return 15
	case core.RiskPass, core.RiskNA, core.RiskRecon:
		return 0
	default:
		return 10
	}
}

// ZT01SeverityDeduction returns the consistent ZT-01 point deduction across host, repo, AD, and cloud IAM findings.
func ZT01SeverityDeduction(sev core.RiskLevel) int {
	switch sev {
	case core.RiskCritical:
		return 25
	case core.RiskHigh:
		return 20
	case core.RiskMedium:
		return 15
	case core.RiskPass, core.RiskNA, core.RiskRecon:
		return 0
	default:
		return 10
	}
}

// RatioScore maps compliant/total onto [0, 100] monotonically:
//   - compliant <= 0 -> 0
//   - compliant >= total -> 100
//   - 0 < compliant < total -> rounded percentage clamped to [1, 99] so partial compliance never reports 100 or 0.
func RatioScore(compliant, total int) int {
	if total <= 0 {
		return 100
	}
	if compliant <= 0 {
		return 0
	}
	if compliant >= total {
		return 100
	}
	score := int(math.Round(float64(compliant) / float64(total) * 100))
	if score >= 100 {
		return 99
	}
	if score <= 0 {
		return 1
	}
	return score
}

// ZT02FindingsSummary returns accurate copy for active ZT-02 findings, distinguishing direct public
// management endpoints from host firewall or non-public configuration findings.
func ZT02FindingsSummary(zt02Findings []core.Finding) string {
	allPublicEndpoints := true
	for _, f := range zt02Findings {
		switch f.RuleID {
		case RuleZT02WindowsFirewallOff,
			RuleL0TLSIPCertLeak,
			RuleProxyMissingSSLRejectHandshake,
			RuleNetworkNonstandardOriginAPIExposed:
			allPublicEndpoints = false
		case RuleZT02AIServiceConfig:
			if !f.Reachability.IsPublic() {
				allPublicEndpoints = false
			}
		}
		if !allPublicEndpoints {
			break
		}
	}
	if allPublicEndpoints {
		if len(zt02Findings) == 1 {
			return "1 public management endpoint exposed"
		}
		return fmt.Sprintf("%d public management endpoints exposed", len(zt02Findings))
	}
	if len(zt02Findings) == 1 {
		return "1 management plane exposure finding"
	}
	return fmt.Sprintf("%d management plane exposure findings", len(zt02Findings))
}

func assessZT01(eval core.EvalContext, zt01Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Static passwords and long-lived keys"
	cov, partial := CoverageFor(eval, core.LawZT01)
	hasHostEvidence := core.HasHostInspection(cov) || core.HasInternalFacts(cov, "secret.credential_file")
	if len(zt01Findings) == 0 && !hasHostEvidence {
		return notAssessed(core.LawZT01, name)
	}
	if len(zt01Findings) == 0 {
		score := 100
		return WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT01,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: "No exposed passwords or keys found on hosts or in repositories",
		}, partial)
	}

	score := 100
	ids := make([]string, 0, len(zt01Findings))
	for _, f := range zt01Findings {
		ids = append(ids, findingRefID(f))
		score -= ZT01SeverityDeduction(f.Severity)
	}
	if score < 0 {
		score = 0
	}

	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}

	summary := fmt.Sprintf("%d static credential findings", len(zt01Findings))
	if len(zt01Findings) == 1 {
		summary = "1 static credential finding"
	}

	return WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT01,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}, partial)
}

func assessZT02(eval core.EvalContext, zt02Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Public management plane exposure"
	cov, partial := CoverageFor(eval, core.LawZT02)
	if len(zt02Findings) == 0 && !hasExposureEvidence(cov) {
		return notAssessed(core.LawZT02, name)
	}
	if len(zt02Findings) == 0 {
		score := 100
		return WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT02,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: zt02PassSummary(cov),
		}, partial)
	}

	score := 100
	ids := make([]string, 0, len(zt02Findings))
	for _, f := range zt02Findings {
		ids = append(ids, findingRefID(f))
		score -= SeverityDeduction(f.Severity)
	}
	if score < 0 {
		score = 0
	}

	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}

	return WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT02,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    ZT02FindingsSummary(zt02Findings),
	}, partial)
}

func assessZT05(eval core.EvalContext, zt05Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Session and endpoint authentication"
	cov, partial := CoverageFor(eval, core.LawZT05)
	hasWinZT05 := HasWindowsZT05Evidence(cov)
	hasProxyZT05 := HasProxyHardeningZT05Evidence(cov)
	hasL0ReconZT05 := HasL0AIReconZT05Evidence(cov)
	if len(zt05Findings) == 0 && !hasWinZT05 && !hasProxyZT05 && !hasL0ReconZT05 {
		return notAssessed(core.LawZT05, name)
	}
	if len(zt05Findings) == 0 {
		score := 100
		summary := "All inspected Windows remote authentication controls enforced"
		switch {
		case hasWinZT05:
			summary = "All inspected Windows remote authentication controls enforced"
		case hasProxyZT05:
			summary = "All inspected reverse-proxy API routes enforce uniform error interception"
		case hasL0ReconZT05:
			summary = "No exposed OpenAPI specs, recon metadata leaks, or error-envelope differentials detected"
		}
		return WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT05,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: summary,
		}, partial)
	}

	score := 100
	ids := make([]string, 0, len(zt05Findings))
	for _, f := range zt05Findings {
		ids = append(ids, findingRefID(f))
		score -= SeverityDeduction(f.Severity)
	}
	if score < 0 {
		score = 0
	}

	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}

	summary := fmt.Sprintf("%d session and endpoint authentication findings", len(zt05Findings))
	if len(zt05Findings) == 1 {
		summary = "1 session and endpoint authentication finding"
	}

	return WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT05,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}, partial)
}

func assessZT06(eval core.EvalContext, zt06Findings, suppressedZT06 []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Container and runtime least privilege"
	cov, partial := CoverageFor(eval, core.LawZT06)
	hasWinZT06 := HasWindowsZT06Evidence(cov)
	if len(zt06Findings) == 0 && len(collectContainers(cov)) == 0 && !core.HasContainerInventory(cov) && !hasWinZT06 {
		return notAssessed(core.LawZT06, name)
	}
	return WithPartialHosts(assessZT06Evidence(cov, zt06Findings, suppressedZT06, hasWinZT06), partial)
}

func assessZT06Evidence(cov core.EvalContext, zt06Findings, suppressedZT06 []core.Finding, hasWinZT06 bool) core.ZeroTrustLawAssessment {
	const name = "Container and runtime least privilege"
	total, compliant := EvaluateContainerCompliance(cov, suppressedZT06)

	ids := make([]string, 0, len(zt06Findings))
	var containerFindings, otherFindings []core.Finding
	for _, f := range zt06Findings {
		ids = append(ids, findingRefID(f))
		if f.RuleID == RuleZT06ContainerPrivilege {
			containerFindings = append(containerFindings, f)
		} else {
			otherFindings = append(otherFindings, f)
		}
	}

	if total > 0 {
		score := RatioScore(compliant, total)
		for _, f := range otherFindings {
			score -= SeverityDeduction(f.Severity)
		}
		if compliant == total {
			for _, f := range containerFindings {
				score -= SeverityDeduction(f.Severity)
			}
		}
		if score < 0 {
			score = 0
		}
		if len(zt06Findings) > 0 && score >= 100 {
			score = 99
		}

		summary := fmt.Sprintf("%d of %d containers meet least-privilege baseline", compliant, total)
		if len(otherFindings) == 1 {
			summary += "; 1 host least-privilege finding"
		} else if len(otherFindings) > 1 {
			summary += fmt.Sprintf("; %d host least-privilege findings", len(otherFindings))
		}

		if compliant == total && len(zt06Findings) == 0 {
			score = 100
			return core.ZeroTrustLawAssessment{
				ID:      core.LawZT06,
				Name:    name,
				Status:  core.ZTPass,
				Score:   &score,
				Summary: summary,
			}
		}
		status := core.ZTPartial
		if score == 0 {
			status = core.ZTFail
		}
		return core.ZeroTrustLawAssessment{
			ID:         core.LawZT06,
			Name:       name,
			Status:     status,
			Score:      &score,
			FindingIDs: ids,
			Summary:    summary,
		}
	}

	if len(zt06Findings) == 0 {
		hasInv := core.HasContainerInventory(cov)
		if !hasInv && !hasWinZT06 {
			return notAssessed(core.LawZT06, name)
		}
		score := 100
		summary := "No running containers"
		switch {
		case hasInv && hasWinZT06:
			summary = "No running containers; Windows host least-privilege controls enforced"
		case hasWinZT06:
			summary = "Windows Defender real-time protection enabled and autostart paths hardened"
		}
		return core.ZeroTrustLawAssessment{
			ID:      core.LawZT06,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: summary,
		}
	}

	score := 100
	for _, f := range zt06Findings {
		score -= SeverityDeduction(f.Severity)
	}
	if score < 0 {
		score = 0
	}
	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}
	summary := fmt.Sprintf("%d least-privilege findings", len(zt06Findings))
	if len(zt06Findings) == 1 {
		summary = "1 least-privilege finding"
	}
	return core.ZeroTrustLawAssessment{
		ID:         core.LawZT06,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}
}

func isZT01Finding(f core.Finding) bool {
	if f.Module == "module-2-secrets" || strings.HasPrefix(f.RuleID, "secrets.") {
		return true
	}
	return strVal(f.Evidence, "zt_law") == string(core.LawZT01)
}

func isZT02Finding(f core.Finding) bool {
	if strings.HasPrefix(f.RuleID, "zt02.") {
		return true
	}
	switch f.RuleID {
	case RuleL0TLSIPCertLeak, RuleProxyMissingSSLRejectHandshake, RuleNetworkNonstandardOriginAPIExposed:
		return true
	}
	return strVal(f.Evidence, "zt_law") == string(core.LawZT02)
}

func isZT05Finding(f core.Finding) bool {
	if strings.HasPrefix(f.RuleID, "zt05.") {
		return true
	}
	switch f.RuleID {
	case RuleL0AIReconMetadataLeak, RuleL0ErrorFingerprintDiff, RuleProxyMissingErrorInterception:
		return true
	}
	return strVal(f.Evidence, "zt_law") == string(core.LawZT05)
}

func isZT06Finding(f core.Finding) bool {
	if strings.HasPrefix(f.RuleID, "zt06.") {
		return true
	}
	return strVal(f.Evidence, "zt_law") == string(core.LawZT06)
}

func findingRefID(f core.Finding) string {
	if f.ID != "" {
		return f.ID
	}
	if f.Fingerprint != "" {
		return f.Fingerprint
	}
	return f.ShortID()
}

// notAssessed returns the strict "Not assessed" assessment used when no evidence exists for a law.
func notAssessed(id core.ZeroTrustLawID, name string) core.ZeroTrustLawAssessment {
	return core.ZeroTrustLawAssessment{
		ID:      id,
		Name:    name,
		Status:  core.ZTNotAssessed,
		Score:   nil,
		Summary: NotAssessedLabel,
	}
}

// hasExposureEvidence reports whether listening sockets, proxy routes, Windows firewall posture,
// reverse-proxy hardening, bare-IP TLS checks, or an external port check were observed,
// or an inside host inspection ran (which always reads listening sockets).
func hasExposureEvidence(eval core.EvalContext) bool {
	if core.HasAnyFacts(eval, "host.socket", "host.proxy_route", "external.exposure", core.FactKindL0TLSIPCertLeak) {
		return true
	}
	return core.HasInternalFacts(eval, "host.meta", "host.user", factWinFirewallProfile, core.FactKindHostProxyHardening)
}

// ZT02PassSummary words a clean ZT-02 result by vantage: a network probe alone cannot vouch for every endpoint.
// Partially collected Windows hosts do not count as inspected.
func ZT02PassSummary(eval core.EvalContext) string {
	cov, _ := CoverageFor(eval, core.LawZT02)
	return zt02PassSummary(cov)
}

func zt02PassSummary(cov core.EvalContext) string {
	if core.HasInternalFacts(cov, "host.socket", "host.proxy_route", "host.meta", "host.user", factWinFirewallProfile, core.FactKindHostProxyHardening) {
		return "All management plane endpoints isolated"
	}
	return "No reachable management ports found"
}
