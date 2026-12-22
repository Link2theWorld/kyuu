package cloud

import (
	"context"
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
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
	mitreSpraying              = "T1110.003"
	mitreCloudAccounts         = "T1078.004"
	mitreAddCloudCredentials   = "T1098.001"
	remedyBlockLegacyAuth      = "# Block legacy authentication (Exchange ActiveSync, IMAP, POP, SMTP) in the sign-in policy"
	remedyReviewConsentGrants  = "# Review OAuth consent grants, MFA methods, and app credentials added since %s"
	remedyEntraRevokeUser      = "az rest --method POST --uri https://graph.microsoft.com/v1.0/users/%s/revokeSignInSessions"
	remedyOktaRevokeUser       = "curl -X DELETE -H \"Authorization: SSWS $OKTA_ADMIN\" \"$OKTA_URL/api/v1/users/%s/sessions?oauthTokens=true\""
	remedyEntraListCredentials = "az ad app credential list --id %s"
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
	}
}

func signInTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		core.StaticRemediationTemplate{
			TemplateID: TemplateIdPContainSpray,
			CommandPatterns: []string{
				"# Block {{source}} in the {{provider}} sign-in policy",
				remedyBlockLegacyAuth,
			},
			NotesPattern: "Require MFA for all users and reset the password of every user who signed in from {{source}}.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateIdPResetAccount,
			CommandPatterns: []string{
				"# Revoke all {{provider}} sessions of {{account}}",
				"# Reset the password of {{account}}",
				remedyBlockLegacyAuth,
			},
			NotesPattern: "Revoke sessions, reset the password, then review MFA methods, consent grants, and app credentials of {{account}}.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateIdPResetServiceAccount,
			CommandPatterns: []string{
				"# Replace the client secrets of {{service_principal}} and delete the old ones",
			},
			NotesPattern: "Replace the client secrets of {{service_principal}} and review its role assignments and consent grants.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateIdPReviewAppCredential,
			CommandPatterns: []string{
				"# Remove the credential {{actor}} added to {{application}} unless a change record covers it",
			},
			NotesPattern: "Confirm the change with {{actor}}. Without a change record, remove the credential and review sign-ins of {{application}}.",
		},
	}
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
		Remediation: core.RemediationPlan{
			TemplateID: TemplateIdPContainSpray,
			Params:     map[string]string{"provider": provider, "source": source},
			Commands:   []string{fmt.Sprintf("# Block %s in the %s sign-in policy", source, provider), remedyBlockLegacyAuth},
			Notes:      fmt.Sprintf("Require MFA for all users and reset the password of every user who signed in from %s.", source),
		},
		Evidence: map[string]any{"mitre_techniques": []string{mitreSpraying}},
	}
}

func afterSprayFinding(f core.Fact) core.Finding {
	d := f.Data
	account, provider, source := strVal(d, "affected_user"), strVal(d, "provider"), attackSource(d)
	severity, title := core.RiskCritical, "Account signed in after password spray · "
	what := "signed in"
	if strVal(d, "outcome") == signInOutcomeAccepted {
		// The password is known to the source; MFA or Conditional Access stopped the session.
		severity, title = core.RiskHigh, "Password accepted after password spray · "
		what = "passed the password check, and another control stopped the sign-in,"
	}
	attempts, _ := intVal(d, "attempts")
	users, _ := intVal(d, "distinct_users")
	at := strVal(d, "signed_in_at")
	revoke := fmt.Sprintf("# Revoke all %s sessions of %s", provider, account)
	if id := safeID(strVal(d, "affected_user_id")); id != "" {
		if provider == "okta" {
			revoke = fmt.Sprintf(remedyOktaRevokeUser, id)
		} else {
			revoke = fmt.Sprintf(remedyEntraRevokeUser, id)
		}
	}
	return core.Finding{
		Title: title + clipRunes(account, 30), Severity: severity, Impact: core.ImpactRootOrEscape,
		Asset: core.Asset{Type: "idp_user", ID: f.TargetID + ":user:" + account, Name: account},
		Explanation: fmt.Sprintf("%s %s at %s from %s after %d failed sign-ins for %d users from %s.",
			account, what, at, strVal(d, "sign_in_address"), attempts, users, source),
		Remediation: core.RemediationPlan{
			TemplateID: TemplateIdPResetAccount,
			Params:     map[string]string{"provider": provider, "account": account},
			Commands: []string{revoke, "# Reset the password of " + account,
				fmt.Sprintf(remedyReviewConsentGrants, at), remedyBlockLegacyAuth},
			Notes: fmt.Sprintf("Revoke sessions, reset the password, then review MFA methods, consent grants, and app credentials of %s.", account),
		},
		Evidence: map[string]any{"mitre_techniques": []string{mitreSpraying, mitreCloudAccounts}},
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
		Remediation: servicePrincipalPlan(name, safeID(strVal(d, "app_id")), strVal(d, "first_seen_at")),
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
	names := strings.Join(strSliceVal(d, "service_principals"), ", ")
	return core.Finding{
		Title: fmt.Sprintf("%d service principals used from %s", count, source), Severity: severity, Impact: core.ImpactRootOrEscape,
		Asset: core.Asset{Type: "idp_tenant", ID: f.TargetID + ":" + f.Key, Name: source},
		Explanation: fmt.Sprintf("%d service principals were used from %s between %s and %s. %d of them run from another network. Client secret failures: %d.",
			count, source, strVal(d, "first_seen_at"), strVal(d, "last_seen_at"), elsewhere, failures),
		Remediation: servicePrincipalPlan(clipRunes(names, 200), "", strVal(d, "first_seen_at")),
		Evidence:    map[string]any{"mitre_techniques": []string{mitreCloudAccounts}},
	}
}

func servicePrincipalPlan(name, appID, since string) core.RemediationPlan {
	replace := "# Replace the client secrets of " + name + " and delete the old ones"
	cmds := []string{replace}
	if appID != "" {
		cmds = []string{fmt.Sprintf(remedyEntraListCredentials, appID), replace}
	}
	return core.RemediationPlan{
		TemplateID: TemplateIdPResetServiceAccount,
		Params:     map[string]string{"service_principal": name},
		Commands:   append(cmds, fmt.Sprintf(remedyReviewConsentGrants, since)),
		Notes:      fmt.Sprintf("Replace the client secrets of %s and review its role assignments and consent grants.", name),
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
	remove := fmt.Sprintf("# Remove the credential %s added to %s unless a change record covers it", actor, app)
	if types == oktaAPIToken {
		// An Okta API token acts with the rights of the administrator who created it.
		title, what = "API token created · ", "created the API token "+app
		remove = fmt.Sprintf("# Revoke the API token %s created by %s unless a change record covers it", app, actor)
	}
	cmds := []string{remove}
	// https://learn.microsoft.com/en-us/cli/azure/ad/app/credential and .../ad/sp/credential: --cert selects
	// certificates, so the command needs one known type.
	kind := map[string]string{"application": "app", "serviceprincipal": "sp"}[strings.ToLower(strVal(d, "object_type"))]
	flag, known := map[string]string{keyTypeSecret: "", keyTypeCertificate: " --cert"}[types]
	if id := safeID(strVal(d, "object_id")); id != "" && kind != "" && known {
		for _, key := range strSliceVal(d, "key_ids") {
			cmds = append(cmds, fmt.Sprintf("az ad %s credential delete --id %s --key-id %s%s", kind, id, key, flag))
		}
	}
	return core.Finding{
		Title: title + clipRunes(app, 36), Severity: severity, Impact: core.ImpactRootOrEscape,
		Asset:       core.Asset{Type: "idp_application", ID: f.TargetID + ":app:" + f.Key, Name: app},
		Explanation: fmt.Sprintf("%s %s at %s.%s", actor, what, strVal(d, "last_seen_at"), after),
		Remediation: core.RemediationPlan{
			TemplateID: TemplateIdPReviewAppCredential,
			Params:     map[string]string{"actor": actor, "application": app},
			Commands:   cmds,
			Notes:      fmt.Sprintf("Confirm the change with %s. Without a change record, remove the credential and review sign-ins of %s.", actor, app),
		},
		Evidence: map[string]any{"mitre_techniques": []string{mitreAddCloudCredentials}},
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
