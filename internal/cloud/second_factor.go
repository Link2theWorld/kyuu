package cloud

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// secondFactorPages are where people turn on a second factor for themselves, and where an administrator requires one of
// everybody. The names in braces are values of the finding.
var secondFactorPages = map[string]struct{ own, everybody string }{
	"aws":              {own: "IAM → Users → {name} → Security credentials"},
	"github":           {"{server}/settings/security", "{server}/organizations/{org}/settings/security"},
	"gitlab":           {"{server} → Edit profile → Access → Password and authentication", "{server}/groups/{org} → Settings → General → Permissions and group features"},
	"google_workspace": {"myaccount.google.com → Security & sign-in → 2-Step Verification", "admin.google.com → Security → Authentication → 2-step verification"},
	"entra_id":         {"mysignins.microsoft.com/security-info", "entra.microsoft.com → Entra ID → Overview → Properties → Manage security defaults"},
	"okta":             {"Settings → Security Methods", "Security → Authentication Policies → App sign-in → Okta Admin Console"},
}

// passwordOnly reports whether somebody gets in with a password alone. A service that does not say leaves the field out,
// and then nobody knows.
func passwordOnly(person core.Fact) bool {
	if active, known := boolVal(person.Data, "active"); known && !active {
		return false
	}
	if gone, _ := boolVal(person.Data, "offboarded"); gone {
		return false
	}
	without, _ := boolVal(person.Data, "two_factor_disabled")
	with, known := boolVal(person.Data, "mfa_enabled")
	return without || known && !with
}

func personName(person core.Fact) string {
	if person.Kind == FactKindIdPUser {
		return cmp.Or(strVal(person.Data, "email"), strVal(person.Data, "username"))
	}
	return strVal(person.Data, "username")
}

// passwordOnlyFindings returns a finding for everybody of a kind who gets in with a password alone, as far as describe
// wants them. The rest of the finding is the same for all services.
func passwordOnlyFindings(eval core.EvalContext, kind string, describe func(person core.Fact, provider, name string) (f core.Finding, wanted bool)) ([]core.Finding, error) {
	var findings []core.Finding
	seen := map[string]bool{}
	for _, person := range eval.FactsOfKind(kind) {
		provider, name := strings.ToLower(strVal(person.Data, "provider")), personName(person)
		if provider == "" || name == "" || !passwordOnly(person) {
			continue
		}
		f, wanted := describe(person, provider, name)
		if !wanted || seen[f.Asset.ID] {
			continue
		}
		seen[f.Asset.ID] = true
		f.Module = ModuleCloudIdentity
		f.Status, f.FirstSeenAt, f.LastSeenAt = core.StatusNew, evalNow(eval), evalNow(eval)
		f.Asset.Name, f.Asset.Host, f.Asset.Scope = name, person.TargetID, core.AssetScopeHost
		f.Reachability = core.Reachability{Level: core.ReachPublicInferred, Sources: []string{kind}}
		ev := map[string]any{"provider": provider, "mfa_enabled": false}
		for _, key := range []string{"org", "account_id", "username", "email", "server", "grace_hours"} {
			if v, ok := person.Data[key]; ok {
				ev[key] = v
			}
		}
		if f.Severity.Weight() > core.RiskMedium.Weight() {
			ev["privileged"], ev["zt_law"] = true, string(core.LawZT03)
		}
		if secondFactorPages[provider].everybody != "" {
			ev["shut_out_user"], ev["taken_out_user"] = othersWithPassword(eval, kind, person), othersWithPassword(eval, FactKindOrgOutsideCollaborator, person)
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(provider + "|" + strVal(person.Data, "org") + strVal(person.Data, "account_id") + "|" + name)
		findings = append(findings, f)
	}
	sortFindingsDeterministically(findings)
	return findings, nil
}

// othersWithPassword returns who else gets in to the same place with a password alone. The administrator should know that
// before a second factor is required.
func othersWithPassword(eval core.EvalContext, kind string, person core.Fact) []string {
	names := []string{}
	for _, o := range eval.FactsOfKind(kind) {
		if o.TargetID == person.TargetID && personName(o) != personName(person) && passwordOnly(o) {
			names = append(names, personName(o))
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func evaluateOrgMembers(eval core.EvalContext, admins bool) ([]core.Finding, error) {
	return passwordOnlyFindings(eval, FactKindOrgMember, func(p core.Fact, provider, name string) (core.Finding, bool) {
		org, role := strVal(p.Data, "org"), strings.ToLower(strVal(p.Data, "role"))
		privileged, _ := boolVal(p.Data, "privileged")
		if admin := privileged || role == "admin" || role == "owner" || role == "maintainer"; org == "" || admin != admins {
			return core.Finding{}, false
		}
		f := core.Finding{
			RuleID: RuleOrgMember2FADisabled, Severity: core.RiskMedium, Impact: core.ImpactServiceCompromise,
			Title:       fmt.Sprintf("Org member 2FA disabled · %s/%s", org, name),
			Explanation: fmt.Sprintf("Member %s of %s on %s signs in with a password alone.", name, org, providerNamed(provider).name),
			Asset:       core.Asset{Type: "org_member", ID: fmt.Sprintf("%s:%s:member:%s", provider, org, name), Location: provider + ":" + org},
			Remediation: core.RemediationPlan{TemplateID: TemplateOrgEnforce2FA},
		}
		if admins {
			f.RuleID, f.Severity, f.Impact = RuleOrgAdmin2FADisabled, core.RiskCritical, core.ImpactRootOrEscape
			f.Title = fmt.Sprintf("Org admin 2FA disabled · %s/%s", org, name)
			f.Explanation = fmt.Sprintf("Administrator %s of %s on %s signs in with a password alone.", name, org, providerNamed(provider).name)
			f.Asset.ID = fmt.Sprintf("%s:%s:admin:%s", provider, org, name)
		}
		return f, true
	})
}

// evaluateOutsideCollaborators reports people from outside who get in with a password alone. That somebody from outside
// works on a repository is what the role is for.
func evaluateOutsideCollaborators(eval core.EvalContext) ([]core.Finding, error) {
	return passwordOnlyFindings(eval, FactKindOrgOutsideCollaborator, func(p core.Fact, provider, name string) (core.Finding, bool) {
		org := strVal(p.Data, "org")
		return core.Finding{
			RuleID: RuleOrgOutsideCollaborator, Severity: core.RiskMedium, Impact: core.ImpactDataExposure,
			Title:       fmt.Sprintf("Outside collaborator without 2FA · %s/%s", org, name),
			Explanation: fmt.Sprintf("Outside collaborator %s of %s on %s signs in with a password alone.", name, org, providerNamed(provider).name),
			Asset:       core.Asset{Type: "outside_collaborator", ID: fmt.Sprintf("%s:%s:collaborator:%s", provider, org, name), Location: provider + ":" + org},
			Remediation: core.RemediationPlan{TemplateID: TemplateOrgReviewCollaborator},
		}, org != ""
	})
}

func evaluateIdPPrivilegedMFA(eval core.EvalContext) ([]core.Finding, error) {
	return passwordOnlyFindings(eval, FactKindIdPUser, func(p core.Fact, provider, name string) (core.Finding, bool) {
		privileged, _ := boolVal(p.Data, "privileged")
		return core.Finding{
			RuleID: RuleIdPPrivilegedMFADisabled, Severity: core.RiskCritical, Impact: core.ImpactRootOrEscape,
			Title:       "Privileged IdP admin missing MFA · " + clipRunes(name, 36),
			Explanation: fmt.Sprintf("Administrator %s of %s signs in with a password alone.", name, providerNamed(provider).name),
			Asset:       core.Asset{Type: "idp_user", ID: fmt.Sprintf("%s:user:%s", provider, name), Location: provider},
			Remediation: core.RemediationPlan{TemplateID: TemplateIdPEnforceMFA},
		}, privileged
	})
}

// evaluateCloudUsers reports people who open the console of a cloud account with a password alone.
func evaluateCloudUsers(eval core.EvalContext) ([]core.Finding, error) {
	return passwordOnlyFindings(eval, FactKindCloudIAMUser, func(p core.Fact, provider, name string) (core.Finding, bool) {
		console, _ := boolVal(p.Data, "console_access")
		account, title := strVal(p.Data, "account_id"), providerNamed(provider).name
		f := core.Finding{
			RuleID: RuleCloudIAMPrivilegedMissingMFA, Severity: core.RiskMedium, Impact: core.ImpactServiceCompromise,
			Title:       fmt.Sprintf("%s console user without MFA · %s", title, clipRunes(name, 30)),
			Explanation: fmt.Sprintf("%s signs in to the console of %s account %s with a password alone.", name, title, account),
			Asset:       core.Asset{Type: "cloud_iam_user", ID: fmt.Sprintf("%s:%s:iam_user:%s", provider, account, name), Location: fmt.Sprintf("%s/%s/%s", provider, account, name)},
			Remediation: core.RemediationPlan{TemplateID: TemplateCloudEnforceConsoleMFA},
		}
		if admin, _ := boolVal(p.Data, "privileged"); admin {
			f.Severity, f.Impact = core.RiskHigh, core.ImpactRootOrEscape
			f.Title = fmt.Sprintf("%s administrator without MFA · %s", title, clipRunes(name, 30))
		}
		return f, console
	})
}

// writeSecondFactor lets the person turn on a second factor. Then the administrator requires one of everybody, where the
// service can do that, and knows whom it shuts out.
func writeSecondFactor(f core.Finding) core.RemediationPlan {
	provider, org := strVal(f.Evidence, "provider"), strVal(f.Evidence, "org")
	plan := core.RemediationPlan{Variant: provider}
	page := strings.NewReplacer("{name}", f.Asset.Name, "{org}", org, "{server}", serverOf(f))
	own, everybody := page.Replace(secondFactorPages[provider].own), page.Replace(secondFactorPages[provider].everybody)
	plan.Before = []core.PlanNote{remediation.Note("mfa_set_up", "name", f.Asset.Name, "page", cmp.Or(own, provider))}
	if everybody == "" {
		return plan
	}
	shutOut, takenOut := strings.Join(strSliceVal(f.Evidence, "shut_out_user"), ", "), strings.Join(strSliceVal(f.Evidence, "taken_out_user"), ", ")
	if provider == "gitlab" {
		if hours, ok := intVal(f.Evidence, "grace_hours"); ok && hours > 0 && shutOut != "" {
			plan.Before = append(plan.Before, remediation.Note("mfa_days_left", "hours", fmt.Sprint(hours), "names", shutOut))
		} else if shutOut != "" {
			plan.Before = append(plan.Before, remediation.Note("mfa_shuts_out", "names", shutOut))
		}
		plan.Before = append(plan.Before, providerOf(f).where(everybody))
		set := gitlabCLI(f) + " --method PUT groups/" + url.PathEscape(org) + " -F require_two_factor_authentication="
		plan.Commands, plan.Undo = []string{set + "true"}, []string{set + "false"}
		return plan
	}
	plan.Before = append(plan.Before, remediation.Note("mfa_require", "page", everybody))
	if provider == "entra_id" {
		plan.Before = append(plan.Before, remediation.Note("mfa_old_programs"))
	}
	// The policy of Okta is about its administrators only.
	if shutOut != "" && provider != "okta" {
		plan.Before = append(plan.Before, remediation.Note("mfa_shuts_out", "names", shutOut))
	}
	if takenOut != "" {
		plan.Before = append(plan.Before, remediation.Note("mfa_takes_out", "names", takenOut))
	}
	return plan
}

// writeOutsider leaves the choice to the administrator: the person turns on a second factor, or no longer gets in.
func writeOutsider(f core.Finding) core.RemediationPlan {
	provider := strVal(f.Evidence, "provider")
	page := strings.NewReplacer("{org}", strVal(f.Evidence, "org"), "{server}", serverOf(f))
	people := map[string]string{"github": "{server}/orgs/{org}/outside-collaborators", "gitlab": "{server}/groups/{org} → Manage → Members"}[provider]
	return core.RemediationPlan{Variant: provider, Before: []core.PlanNote{
		remediation.Note("mfa_set_up", "name", f.Asset.Name, "page", cmp.Or(page.Replace(secondFactorPages[provider].own), provider)),
		remediation.Note("org_take_out", "name", f.Asset.Name, "page", cmp.Or(page.Replace(people), provider)),
	}}
}
