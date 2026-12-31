package cloud

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Rule and remediation template IDs of the sign-in log detections (cloud.idps[].sign_in_logs).
const (
	RuleIdPPasswordSpray         = "idp.password_spray"
	RuleIdPSignInAfterSpray      = "idp.sign_in_after_spray"
	RuleIdPSPSignInAfterFailures = "idp.service_principal_sign_in_after_failures"
	RuleIdPSPsOneSource          = "idp.service_principals_one_source"
	RuleIdPAppCredentialAdded    = "idp.app_credential_added"

	TemplateIdPContainSpray        = "IDP-03/contain-password-spray"
	TemplateIdPResetAccount        = "IDP-04/reset-account-after-spray"
	TemplateIdPResetServiceAccount = "IDP-05/reset-service-principal"
	TemplateIdPReviewAppCredential = "IDP-06/remove-added-credential"
)

// MITRE ATT&CK techniques: https://attack.mitre.org/techniques/T1110/003/, /T1078/004/, /T1098/001/
const (
	mitreSpraying            = "T1110.003"
	mitreCloudAccounts       = "T1078.004"
	mitreAddCloudCredentials = "T1098.001"
)

// SignInRules returns the rules that turn sign-in log detections into findings.
func SignInRules() []core.Rule {
	rule := func(id, kind string, build func(core.Fact) core.Finding) core.Rule {
		return core.RuleFunc{RuleID: id, ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				now := evalNow(eval)
				var out []core.Finding
				for _, f := range eval.FactsOfKind(kind) {
					finding := build(f)
					finding.RuleID, finding.Module = id, ModuleCloudIdentity
					finding.Asset.Host = f.TargetID
					finding.Asset.Location = strVal(f.Data, "provider")
					finding.Asset.Scope = core.AssetScopeHost
					finding.Reachability = core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"idp"}}
					finding.Status, finding.FirstSeenAt, finding.LastSeenAt = core.StatusNew, now, now
					evidence := make(map[string]any, len(f.Data)+1)
					for k, v := range f.Data {
						evidence[k] = v
					}
					evidence["mitre_techniques"] = finding.Evidence["mitre_techniques"]
					finding.SetEvidence(evidence)
					finding.EnsureFingerprint(f.TargetID + "|" + f.Key)
					out = append(out, finding)
				}
				sortFindingsDeterministically(out)
				return out, nil
			}}
	}
	return []core.Rule{
		rule(RuleIdPPasswordSpray, FactKindSignInSpray, sprayFinding),
		rule(RuleIdPSignInAfterSpray, FactKindSignInAfterSpray, afterSprayFinding),
		rule(RuleIdPSPSignInAfterFailures, FactKindSPSignInAfterFail, appSignInFinding),
		rule(RuleIdPSPsOneSource, FactKindSPSharedSource, appSourceFinding),
		rule(RuleIdPAppCredentialAdded, FactKindAppCredentialAdded, addedCredentialFinding),
		newNetworkRule,
	}
}

func signInTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		remediation.Elsewhere{Name: TemplateIdPContainSpray, On: providerName, Write: writeContainSpray},
		remediation.Elsewhere{Name: TemplateIdPResetAccount, On: providerName, Write: writeResetAccount},
		remediation.Elsewhere{Name: TemplateIdPResetServiceAccount, On: providerName, Write: writeResetApp},
		remediation.Elsewhere{Name: TemplateIdPReviewAppCredential, On: providerName, Write: writeReviewAddedKey},
		remediation.Elsewhere{Name: TemplateIdPReplaceAppKey, On: providerName, Write: writeReplaceAppKey},
	}
}

// signInPages are the pages of an identity provider that the plans for its sign-in logs name, and two buttons. Reading
// the logs of Entra ID takes a license that has Conditional Access as well.
var signInPages = map[string]struct{ policy, block, user, reset, out, app string }{
	"entra_id": {
		policy: "Entra ID → Conditional Access → Policies", block: "Entra ID → Conditional Access → Named locations",
		user: "Entra ID → Users → {name}", reset: "Reset password", out: "Revoke sessions", app: "Entra ID → App registrations → {name} → Certificates & secrets",
	},
	"okta": {
		policy: "Security → Authentication Policies", block: "Security → Networks → BlockedIpZone",
		user: "Directory → People → {name}", reset: "Reset password", out: "More Actions → Clear User Sessions", app: "Security → API → Tokens",
	},
}

// writeContainSpray makes a guessed password useless. Only a single source that nobody shares can be blocked.
func writeContainSpray(f core.Finding) core.RemediationPlan {
	pages := signInPages[strVal(f.Evidence, "provider")]
	plan := core.RemediationPlan{Before: []core.PlanNote{remediation.Note("spray_require", "page", pages.policy)}}
	if strVal(f.Evidence, "provider") == "entra_id" {
		plan.Before = append(plan.Before, remediation.Note("mfa_old_programs"))
	}
	if shared, _ := boolVal(f.Evidence, "shared_address"); !shared && strVal(f.Evidence, "scope") == sprayScopeSource {
		plan.Before = append(plan.Before, remediation.Note("spray_block", "source", attackSource(f.Evidence), "page", pages.block))
	}
	return plan
}

func writeResetAccount(f core.Finding) core.RemediationPlan {
	pages, name := signInPages[strVal(f.Evidence, "provider")], strVal(f.Evidence, "affected_user")
	return core.RemediationPlan{Before: []core.PlanNote{
		remediation.Note("account_new_password", "name", name, "page", strings.ReplaceAll(pages.user, "{name}", name), "reset", pages.reset, "out", pages.out),
		remediation.Note("account_changed_since", "time", strVal(f.Evidence, "signed_in_at")),
		remediation.Note("spray_require", "page", pages.policy),
	}}
}

// writeResetApp starts with the harmless reasons: an expired key that somebody replaced, and programs that share a
// server.
func writeResetApp(f core.Finding) core.RemediationPlan {
	names := cmp.Or(strVal(f.Evidence, "service_principal"), strings.Join(strSliceVal(f.Evidence, "service_principals"), ", "))
	var plan core.RemediationPlan
	if at := strVal(f.Evidence, "signed_in_at"); at != "" {
		plan.Before = append(plan.Before, remediation.Note("app_own_change", "time", at))
	} else {
		plan.Before = append(plan.Before, remediation.Note("app_same_server", "source", strVal(f.Evidence, "source_network")))
	}
	page, _, _ := strings.Cut(signInPages["entra_id"].app, " → {name}")
	plan.Before = append(plan.Before, remediation.Note("app_new_key", "names", clipRunes(names, 200), "page", page))
	return plan
}

// writeReviewAddedKey leaves the choice to whoever made the change. The website shows the keys of an application, but not
// those that somebody added to its service principal: these take a command.
func writeReviewAddedKey(f core.Finding) core.RemediationPlan {
	ids := strSliceVal(f.Evidence, "key_ids")
	page := strings.ReplaceAll(signInPages[strVal(f.Evidence, "provider")].app, "{name}", strVal(f.Evidence, "application"))
	plan := core.RemediationPlan{Before: []core.PlanNote{remediation.Note("app_ask", "actor", strVal(f.Evidence, "actor"))}}
	// https://learn.microsoft.com/en-us/cli/azure/ad/sp/credential: --cert selects certificates, so the command needs one
	// known type.
	flag, known := map[string]string{keyTypeSecret: "", keyTypeCertificate: " --cert"}[strings.Join(strSliceVal(f.Evidence, "key_types"), ", ")]
	if id := safeID(strVal(f.Evidence, "object_id")); id != "" && known && len(ids) > 0 && strings.EqualFold(strVal(f.Evidence, "object_type"), "serviceprincipal") {
		commands := make([]string, len(ids))
		for i, key := range ids {
			commands[i] = fmt.Sprintf("az ad sp credential delete --id %s --key-id %s%s", id, key, flag)
		}
		plan.Before = append(plan.Before, remediation.Note("app_delete_command", "command", strings.Join(commands, " && ")))
		return plan
	}
	plan.Before = append(plan.Before, remediation.Note("app_delete_key", "page", page))
	if len(ids) > 0 {
		plan.Before = append(plan.Before, remediation.Note("app_key_ids", "ids", strings.Join(ids, ", ")))
	}
	return plan
}

func sprayFinding(f core.Fact) core.Finding {
	d := f.Data
	scope, source := strVal(d, "scope"), attackSource(d)
	severity := core.RiskHigh
	if strVal(d, "pace") == sprayPaceSlow {
		// One attempt per user over hours is weaker evidence than a burst.
		severity = core.RiskMedium
	}
	users, _ := intVal(d, "distinct_users")
	attempts, _ := intVal(d, "attempts")
	title := fmt.Sprintf("Password spray from %s · %d users", source, users)
	if scope != sprayScopeSource {
		title = fmt.Sprintf("Distributed password spray · %d users", users)
	}
	provider := strVal(d, "provider")
	return core.Finding{
		Title: title, Severity: severity, Impact: core.ImpactServiceCompromise,
		Asset: core.Asset{Type: "idp_tenant", ID: f.TargetID + ":" + f.Key, Name: source},
		Explanation: fmt.Sprintf("%s recorded %d failed sign-ins for %d users from %s between %s and %s.",
			provider, attempts, users, source, strVal(d, "first_seen_at"), strVal(d, "last_seen_at")),
		Remediation: core.RemediationPlan{TemplateID: TemplateIdPContainSpray},
		Evidence:    map[string]any{"mitre_techniques": []string{mitreSpraying}},
	}
}

func afterSprayFinding(f core.Fact) core.Finding {
	d := f.Data
	account, source := strVal(d, "affected_user"), attackSource(d)
	severity, title := core.RiskCritical, "Account signed in after password spray · "
	what := "signed in"
	if strVal(d, "outcome") == signInOutcomeAccepted {
		// The password is known to the source; MFA or Conditional Access stopped the session.
		severity, title = core.RiskHigh, "Password accepted after password spray · "
		what = "passed the password check, and another control stopped the sign-in,"
	} else if strVal(d, "provider") == "okta" {
		// user.session.start says so before a second factor or a policy ends the sign-in.
		title, what = "Sign-in accepted after password spray · ", "passed the check that starts a session"
	}
	attempts, _ := intVal(d, "attempts")
	users, _ := intVal(d, "distinct_users")
	return core.Finding{
		Title: title + clipRunes(account, 30), Severity: severity, Impact: core.ImpactRootOrEscape,
		Asset: core.Asset{Type: "idp_user", ID: f.TargetID + ":user:" + account, Name: account},
		Explanation: fmt.Sprintf("%s %s at %s from %s after %d failed sign-ins for %d users from %s.",
			account, what, strVal(d, "signed_in_at"), strVal(d, "sign_in_address"), attempts, users, source),
		Remediation: core.RemediationPlan{TemplateID: TemplateIdPResetAccount},
		Evidence:    map[string]any{"mitre_techniques": []string{mitreSpraying, mitreCloudAccounts}},
	}
}

func appSignInFinding(f core.Fact) core.Finding {
	d := f.Data
	name, source := strVal(d, "service_principal"), strVal(d, "source_address")
	failures, _ := intVal(d, "failures")
	failing, _ := intVal(d, "failing_service_principals")
	sprayed, _ := boolVal(d, "source_sprayed_users")
	severity := core.RiskMedium
	if failing > 1 || sprayed {
		severity = core.RiskHigh
	}
	return core.Finding{
		Title: "Service principal sign-in after failures · " + clipRunes(name, 28), Severity: severity, Impact: core.ImpactRootOrEscape,
		Asset: core.Asset{Type: "idp_service_principal", ID: f.TargetID + ":sp:" + f.Key, Name: name},
		Explanation: fmt.Sprintf("Service principal %s signed in from %s at %s after %d attempts with an invalid or expired client secret.",
			name, source, strVal(d, "signed_in_at"), failures),
		Remediation: core.RemediationPlan{TemplateID: TemplateIdPResetServiceAccount},
		Evidence:    map[string]any{"mitre_techniques": []string{mitreCloudAccounts}},
	}
}

func appSourceFinding(f core.Fact) core.Finding {
	d := f.Data
	source := strVal(d, "source_network")
	count, _ := intVal(d, "service_principal_count")
	elsewhere, _ := intVal(d, "running_elsewhere")
	failures, _ := intVal(d, "failures")
	severity := core.RiskMedium
	if elsewhere > 0 && failures > 0 {
		severity = core.RiskHigh
	}
	return core.Finding{
		Title: fmt.Sprintf("%d service principals used from %s", count, source), Severity: severity, Impact: core.ImpactRootOrEscape,
		Asset: core.Asset{Type: "idp_tenant", ID: f.TargetID + ":" + f.Key, Name: source},
		Explanation: fmt.Sprintf("%d service principals were used from %s between %s and %s. %d of them run from another network. Client secret failures: %d.",
			count, source, strVal(d, "first_seen_at"), strVal(d, "last_seen_at"), elsewhere, failures),
		Remediation: core.RemediationPlan{TemplateID: TemplateIdPResetServiceAccount},
		Evidence:    map[string]any{"mitre_techniques": []string{mitreCloudAccounts}},
	}
}

func addedCredentialFinding(f core.Fact) core.Finding {
	d := f.Data
	app, actor, types := strVal(d, "application"), strVal(d, "actor"), strings.Join(strSliceVal(d, "key_types"), ", ")
	severity := core.RiskLow
	if strVal(d, "actor_kind") == "application" {
		// An application that adds credentials to applications is ThreatDefence's hunt 5; an administrator
		// doing so is routine.
		severity = core.RiskMedium
	}
	after := ""
	switch follows := strVal(d, "follows_rule"); follows {
	case RuleIdPPasswordSpray, RuleIdPSignInAfterSpray:
		severity, after = core.RiskCritical, " The same actor or address appears in "+follows+"."
	case RuleIdPSPSignInAfterFailures, RuleIdPSPsOneSource:
		severity, after = core.RiskHigh, " The same actor or address appears in "+follows+"."
	}
	title, what := "Credential added to application · ", "added a credential ("+types+") to "+app
	if types == oktaAPIToken {
		// An Okta API token acts with the rights of the administrator who created it.
		title, what = "API token created · ", "created the API token "+app
	}
	return core.Finding{
		Title: title + clipRunes(app, 36), Severity: severity, Impact: core.ImpactRootOrEscape,
		Asset:       core.Asset{Type: "idp_application", ID: f.TargetID + ":app:" + f.Key, Name: app},
		Explanation: fmt.Sprintf("%s %s at %s.%s", actor, what, strVal(d, "last_seen_at"), after),
		Remediation: core.RemediationPlan{TemplateID: TemplateIdPReviewAppCredential},
		Evidence:    map[string]any{"mitre_techniques": []string{mitreAddCloudCredentials}},
	}
}

// attackSource names a cluster by its address, network, ASN, or number of addresses.
func attackSource(d map[string]any) string {
	if a := strVal(d, "source_address"); a != "" {
		return a
	}
	if n := strVal(d, "source_network"); n != "" {
		return n
	}
	n, _ := intVal(d, "source_count")
	if asn, ok := intVal(d, "asn"); ok && strVal(d, "scope") == sprayScopeNetwork {
		return fmt.Sprintf("%d addresses in AS%d", n, asn)
	}
	return fmt.Sprintf("%d addresses", n)
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-3]) + "..."
}
