package zerotrust

import (
	"fmt"
	"maps"
	"slices"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// RuleUnconfirmedChange reports a change that undoes itself soon, because nobody confirmed it. What it fixed is gone
// from the audit until then.
const RuleUnconfirmedChange = "fix.unconfirmed"

func evaluateUnconfirmedChanges(eval core.EvalContext) ([]core.Finding, error) {
	hosts := remediation.Hosts(eval.Facts)
	now := evalNow(eval)
	var findings []core.Finding
	for _, id := range slices.Sorted(maps.Keys(hosts)) {
		for _, unit := range hosts[id].Unconfirmed() {
			f := core.Finding{
				RuleID:   RuleUnconfirmedChange,
				Module:   ModuleID,
				Title:    fmt.Sprintf("A fix is not confirmed yet and will be undone · %s", id),
				Severity: core.RiskCritical, // there are minutes to act
				Impact:   core.ImpactServiceCompromise,
				Asset: core.Asset{
					Type:  "change",
					ID:    id + ":" + unit,
					Name:  unit,
					Host:  id,
					Scope: core.AssetScopeHost,
				},
				Remediation: core.RemediationPlan{TemplateID: remediation.TemplateKeepChange},
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			f.SetEvidence(map[string]any{"unit": unit})
			f.EnsureFingerprint(unit)
			attachSingleRemediation(&f)
			findings = append(findings, f)
		}
	}
	return findings, nil
}
