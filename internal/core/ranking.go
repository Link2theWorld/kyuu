package core

import "sort"

// DefaultTopPushLimit is the maximum number of findings pushed per scan unless uncapped by KEV+Public (PRD Module 1 & Section 7).
const DefaultTopPushLimit = 5

// CompareFindings deterministically orders two findings according to PRD Module 1:
// ① KEV (true before false)
// ② Reachability (public_verified > public_inferred > internal_only > local_only > installed_not_running > unknown)
// ③ EPSS (higher probability first)
// ④ Impact (root_or_escape > data_exposure > service_compromise > low)
// ⑤ CVSS (higher base score first)
// Followed by deterministic tie-breakers (Severity, RuleID, Asset.ID, Fingerprint/ID).
//
// Returns -1 if a ranks ahead of b, +1 if b ranks ahead of a, or 0 if identical.
func CompareFindings(a, b Finding) int {
	// ① KEV
	aKEV, bKEV := a.IsKEV(), b.IsKEV()
	if aKEV != bKEV {
		if aKEV {
			return -1
		}
		return 1
	}

	// ② Reachability
	aReach, bReach := a.Reachability.Level.RankWeight(), b.Reachability.Level.RankWeight()
	if aReach != bReach {
		if aReach > bReach {
			return -1
		}
		return 1
	}

	// ③ EPSS
	aEPSS, bEPSS := a.EPSSScore(), b.EPSSScore()
	if aEPSS != bEPSS {
		if aEPSS > bEPSS {
			return -1
		}
		return 1
	}

	// ④ Impact
	aImpact, bImpact := a.EffectiveImpact().RankWeight(), b.EffectiveImpact().RankWeight()
	if aImpact != bImpact {
		if aImpact > bImpact {
			return -1
		}
		return 1
	}

	// ⑤ CVSS
	aCVSS, bCVSS := a.CVSSScore(), b.CVSSScore()
	if aCVSS != bCVSS {
		if aCVSS > bCVSS {
			return -1
		}
		return 1
	}

	// Deterministic tie-breakers
	aSev, bSev := a.Severity.Weight(), b.Severity.Weight()
	if aSev != bSev {
		if aSev > bSev {
			return -1
		}
		return 1
	}
	if a.RuleID != b.RuleID {
		if a.RuleID < b.RuleID {
			return -1
		}
		return 1
	}
	if a.Asset.ID != b.Asset.ID {
		if a.Asset.ID < b.Asset.ID {
			return -1
		}
		return 1
	}
	aFP, bFP := a.ShortID(), b.ShortID()
	if a.Fingerprint != "" || b.Fingerprint != "" {
		aFP, bFP = a.Fingerprint, b.Fingerprint
	} else if a.ID != "" || b.ID != "" {
		aFP, bFP = a.ID, b.ID
	}
	if aFP != bFP {
		if aFP < bFP {
			return -1
		}
		return 1
	}
	return 0
}

// RankFindings returns a new slice sorted in deterministic priority order without mutating the input slice.
func RankFindings(findings []Finding) []Finding {
	if len(findings) == 0 {
		return nil
	}
	out := make([]Finding, len(findings))
	copy(out, findings)
	sort.SliceStable(out, func(i, j int) bool {
		return CompareFindings(out[i], out[j]) < 0
	})
	return out
}

// isActionableForPush excludes resolved/suppressed findings and informational pass/recon statuses.
func isActionableForPush(f Finding) bool {
	switch f.Status {
	case StatusFixed, StatusAccepted, StatusAllowlisted:
		return false
	}
	switch f.Severity {
	case RiskPass, RiskNA, RiskRecon:
		return false
	}
	return true
}

// SelectTopPushFindings ranks actionable findings and selects at most Top 5,
// EXCEPT all items that are KEV && (public_verified || public_inferred) are ALWAYS included
// regardless of the 5-item cap (PRD Module 1 & Section 7).
func SelectTopPushFindings(findings []Finding) []Finding {
	return SelectTopPushFindingsWithLimit(findings, DefaultTopPushLimit)
}

// SelectTopPushFindingsWithLimit applies the Top-N cap with the mandatory KEV + public uncapped exception.
func SelectTopPushFindingsWithLimit(findings []Finding, limit int) []Finding {
	if limit <= 0 {
		limit = DefaultTopPushLimit
	}
	actionable := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if isActionableForPush(f) {
			actionable = append(actionable, f)
		}
	}
	ranked := RankFindings(actionable)
	if len(ranked) == 0 {
		return nil
	}

	selected := make([]Finding, 0, max(limit, len(ranked)))
	for i, f := range ranked {
		if i < limit || f.IsPublicKEV() {
			selected = append(selected, f)
		}
	}
	return selected
}
