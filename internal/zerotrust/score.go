package zerotrust

import (
	"fmt"
	"math"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// NotAssessedLabel is the strict PRD 11.9 copy for unassessed Zero Trust laws (zero explanatory excuse).
const NotAssessedLabel = "Not assessed"

// EvaluateZeroTrust assesses KYUU v0.1 Zero Trust laws:
// - ZT-01 (host/repo static passwords and long-lived tokens — partial scope in v0.1)
// - ZT-02 (public management plane exposure — full assessment)
// - ZT-03, ZT-04, ZT-05 -> strictly ZTNotAssessed ("Not assessed", zero excuses per PRD 11.9)
// - ZT-06 (container and runtime least privilege — full assessment)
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

	var (
		zt01Findings []core.Finding
		zt02Findings []core.Finding
		zt06Findings []core.Finding
	)

	for _, f := range findings {
		if f.Status != "" && !f.Status.IsActive() {
			continue
		}
		switch {
		case isZT01Finding(f):
			zt01Findings = append(zt01Findings, f)
		case isZT02Finding(f):
			zt02Findings = append(zt02Findings, f)
		case isZT06Finding(f):
			zt06Findings = append(zt06Findings, f)
		}
	}

	assessments := []core.ZeroTrustLawAssessment{
		assessZT01(zt01Findings),
		assessZT02(eval, zt02Findings),
		{
			ID:      core.LawZT03,
			Name:    "Privileged account MFA coverage",
			Status:  core.ZTNotAssessed,
			Score:   nil,
			Summary: NotAssessedLabel,
		},
		{
			ID:      core.LawZT04,
			Name:    "East-west default trust",
			Status:  core.ZTNotAssessed,
			Score:   nil,
			Summary: NotAssessedLabel,
		},
		{
			ID:      core.LawZT05,
			Name:    "Session and endpoint authentication",
			Status:  core.ZTNotAssessed,
			Score:   nil,
			Summary: NotAssessedLabel,
		},
		assessZT06(eval, zt06Findings),
	}

	return core.CalculateZeroTrustScore(assessments)
}

func assessZT01(zt01Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Static passwords and long-lived keys"
	if len(zt01Findings) == 0 {
		score := 100
		return core.ZeroTrustLawAssessment{
			ID:      core.LawZT01,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: "No static credentials detected on hosts or repositories",
		}
	}

	score := 100
	ids := make([]string, 0, len(zt01Findings))
	for _, f := range zt01Findings {
		ids = append(ids, findingRefID(f))
		switch f.Severity {
		case core.RiskCritical, core.RiskHigh:
			score -= 20
		case core.RiskMedium:
			score -= 15
		default:
			score -= 10
		}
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

	return core.ZeroTrustLawAssessment{
		ID:         core.LawZT01,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}
}

func assessZT02(eval core.EvalContext, zt02Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Public management plane exposure"
	if len(zt02Findings) == 0 {
		score := 100
		return core.ZeroTrustLawAssessment{
			ID:      core.LawZT02,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: "All management plane endpoints isolated",
		}
	}

	sockets := collectClassifiedSockets(eval)
	totalMgmt := 0
	isolatedMgmt := 0
	for _, s := range sockets {
		if !isMgmtPlaneSocket(s) {
			continue
		}
		totalMgmt++
		if !s.reachability.IsPublic() {
			isolatedMgmt++
		}
	}

	score := 100
	ids := make([]string, 0, len(zt02Findings))
	for _, f := range zt02Findings {
		ids = append(ids, findingRefID(f))
		switch f.Severity {
		case core.RiskCritical:
			score -= 35
		case core.RiskHigh:
			score -= 25
		case core.RiskMedium:
			score -= 15
		default:
			score -= 10
		}
	}
	if totalMgmt > 0 && isolatedMgmt == 0 {
		score = 0
	}
	if score < 0 {
		score = 0
	}

	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}

	summary := fmt.Sprintf("%d public management endpoints exposed", len(zt02Findings))
	if len(zt02Findings) == 1 {
		summary = "1 public management endpoint exposed"
	}

	return core.ZeroTrustLawAssessment{
		ID:         core.LawZT02,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}
}

func assessZT06(eval core.EvalContext, zt06Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Container and runtime least privilege"
	containers := collectContainers(eval)

	ids := make([]string, 0, len(zt06Findings))
	for _, f := range zt06Findings {
		ids = append(ids, findingRefID(f))
	}

	if len(containers) > 0 {
		total := len(containers)
		compliant := 0
		for _, c := range containers {
			if !c.hasViolation() {
				compliant++
			}
		}
		score := int(math.Round(float64(compliant) / float64(total) * 100))
		if compliant == total && len(zt06Findings) == 0 {
			score = 100
			return core.ZeroTrustLawAssessment{
				ID:      core.LawZT06,
				Name:    name,
				Status:  core.ZTPass,
				Score:   &score,
				Summary: fmt.Sprintf("%d of %d containers meet least-privilege baseline", compliant, total),
			}
		}
		if compliant == 0 || score <= 0 {
			score = 0
			return core.ZeroTrustLawAssessment{
				ID:         core.LawZT06,
				Name:       name,
				Status:     core.ZTFail,
				Score:      &score,
				FindingIDs: ids,
				Summary:    fmt.Sprintf("0 of %d containers meet least-privilege baseline", total),
			}
		}
		if score >= 100 {
			score = 50
		}
		return core.ZeroTrustLawAssessment{
			ID:         core.LawZT06,
			Name:       name,
			Status:     core.ZTPartial,
			Score:      &score,
			FindingIDs: ids,
			Summary:    fmt.Sprintf("%d of %d containers meet least-privilege baseline", compliant, total),
		}
	}

	if len(zt06Findings) == 0 {
		score := 100
		return core.ZeroTrustLawAssessment{
			ID:      core.LawZT06,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: "No privileged containers detected",
		}
	}

	score := 100 - 50*len(zt06Findings)
	if score < 0 {
		score = 0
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
		Summary:    fmt.Sprintf("%d container least-privilege findings", len(zt06Findings)),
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
	return strVal(f.Evidence, "zt_law") == string(core.LawZT02)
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
