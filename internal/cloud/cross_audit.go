package cloud

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

const (
	// Org & Enterprise IdP Rule IDs.
	RuleOrgAdmin2FADisabled      = "org.admin_2fa_disabled"
	RuleOrgMember2FADisabled     = "org.member_2fa_disabled"
	RuleOrgOutsideCollaborator   = "org.outside_collaborator_access"
	RuleOrgDeployKeyReadWrite    = "org.deploy_key_read_write"
	RuleIdPPrivilegedMFADisabled = "idp.privileged_mfa_disabled"
	RuleOffboardedUserActiveCred = "identity.offboarded_user_active_credential"

	// Deterministic Remediation Template IDs for Org, IdP, and Cross-Source Correlation findings.
	TemplateOrgEnforce2FA         = "ORG-01/enforce-org-2fa"
	TemplateOrgReviewCollaborator = "ORG-02/review-outside-collaborator"
	TemplateOrgRestrictDeployKey  = "ORG-03/replace-rw-deploy-key"
	TemplateIdPEnforceMFA         = "IDP-01/enforce-privileged-mfa"
	TemplateCrossRevokeOffboarded = "IDP-02/revoke-offboarded-credentials"
)

// CrossAuditRules returns all v0.2/v0.3 GitHub/GitLab Org, Enterprise IdP, and Cross-Source Correlation rules.
func CrossAuditRules() []core.Rule {
	return []core.Rule{
		core.RuleFunc{
			RuleID:     RuleOrgAdmin2FADisabled,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOrgAdmin2FA(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOrgMember2FADisabled,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOrgMember2FA(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOrgOutsideCollaborator,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOutsideCollaborators(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOrgDeployKeyReadWrite,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateReadWriteDeployKeys(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleIdPPrivilegedMFADisabled,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateIdPPrivilegedMFA(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOffboardedUserActiveCred,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOffboardedActiveCredentials(eval)
			},
		},
	}
}

func crossAuditTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		core.StaticRemediationTemplate{
			TemplateID: TemplateOrgEnforce2FA,
			CommandPatterns: []string{
				"gh api -X PATCH /orgs/{{org}} -f two_factor_requirement_enabled=true",
			},
			NotesPattern: "Enable mandatory organization two-factor authentication on {{provider}} {{org}} and require {{username}} to enroll hardware or TOTP 2FA.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateOrgReviewCollaborator,
			CommandPatterns: []string{
				"gh api -X DELETE /orgs/{{org}}/outside_collaborators/{{username}}",
			},
			NotesPattern: "Audit repository permissions granted to outside collaborator {{username}} in {{provider}} {{org}} and revoke unneeded access.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateOrgRestrictDeployKey,
			CommandPatterns: []string{
				"gh api -X DELETE /repos/{{repo}}/keys/{{key_id}}",
			},
			NotesPattern: "Delete read-write deploy key {{key_id}} on {{repo}} and replace it with a read-only deploy key or short-lived OIDC workflow token.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateIdPEnforceMFA,
			CommandPatterns: []string{
				"# Enforce phishing-resistant MFA policy for privileged {{provider}} administrator {{email}}",
			},
			NotesPattern: "Require MFA enrollment and conditional access enforcement for privileged {{provider}} account {{email}}.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateCrossRevokeOffboarded,
			CommandPatterns: []string{
				"# Revoke residual SSH keys, host accounts, and cloud IAM keys for offboarded identity {{idp_email}}",
			},
			NotesPattern: "Immediately revoke active credentials belonging to offboarded {{idp_provider}} identity {{idp_email}}.",
		},
	}
}

func evaluateOrgAdmin2FA(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindOrgMember) {
		active, hasActive := boolVal(f.Data, "active")
		if hasActive && !active {
			continue
		}
		offboarded, _ := boolVal(f.Data, "offboarded")
		if offboarded {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(strVal(f.Data, "role")))
		priv, _ := boolVal(f.Data, "privileged")
		if !priv && role != "admin" && role != "owner" && role != "maintainer" {
			continue
		}
		twoFADisabled, has2FAFlag := boolVal(f.Data, "two_factor_disabled")
		mfaEnabled, hasMFAFlag := boolVal(f.Data, "mfa_enabled")
		if !twoFADisabled && (!hasMFAFlag || mfaEnabled) {
			if !has2FAFlag && !hasMFAFlag {
				continue
			}
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		org := strings.TrimSpace(strVal(f.Data, "org"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		if provider == "" || org == "" || username == "" {
			continue
		}
		dedup := provider + "|" + org + "|" + username
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		cmd := fmt.Sprintf("gh api -X PATCH /orgs/%s -f two_factor_requirement_enabled=true", org)
		if provider == "gitlab" {
			cmd = fmt.Sprintf("glab api -X PUT /groups/%s -f require_two_factor_authentication=true", org)
		}
		plan := core.RemediationPlan{
			TemplateID: TemplateOrgEnforce2FA,
			Params: map[string]string{
				"provider": provider,
				"org":      org,
				"username": username,
			},
			Commands: []string{cmd},
			Notes:    fmt.Sprintf("Enforce mandatory 2FA across %s %s and require admin %s to enable two-factor authentication.", provider, org, username),
		}

		assetID := fmt.Sprintf("%s:%s:admin:%s", provider, org, username)
		finding := core.Finding{
			RuleID:   RuleOrgAdmin2FADisabled,
			Module:   ModuleCloudIdentity,
			Title:    fmt.Sprintf("Org admin 2FA disabled · %s/%s", org, username),
			Severity: core.RiskCritical,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "org_member",
				ID:       assetID,
				Name:     username,
				Host:     f.TargetID,
				Location: provider + ":" + org,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{provider + "_org"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Organization administrator %s in %s %s has two-factor authentication disabled. %s",
				username, provider, org, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":              string(core.LawZT03),
			"provider":            provider,
			"org":                 org,
			"username":            username,
			"role":                "admin",
			"privileged":          true,
			"two_factor_disabled": true,
			"mfa_enabled":         false,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func evaluateOrgMember2FA(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindOrgMember) {
		active, hasActive := boolVal(f.Data, "active")
		if hasActive && !active {
			continue
		}
		offboarded, _ := boolVal(f.Data, "offboarded")
		if offboarded {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(strVal(f.Data, "role")))
		priv, _ := boolVal(f.Data, "privileged")
		if priv || role == "admin" || role == "owner" || role == "maintainer" {
			continue
		}
		twoFADisabled, _ := boolVal(f.Data, "two_factor_disabled")
		mfaEnabled, hasMFA := boolVal(f.Data, "mfa_enabled")
		if !twoFADisabled && (!hasMFA || mfaEnabled) {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		org := strings.TrimSpace(strVal(f.Data, "org"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		if provider == "" || org == "" || username == "" {
			continue
		}
		dedup := provider + "|" + org + "|" + username
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		plan := core.RemediationPlan{
			TemplateID: TemplateOrgEnforce2FA,
			Params: map[string]string{
				"provider": provider,
				"org":      org,
				"username": username,
			},
			Commands: []string{
				fmt.Sprintf("gh api -X PATCH /orgs/%s -f two_factor_requirement_enabled=true", org),
			},
			Notes: fmt.Sprintf("Enable organization-wide 2FA requirement on %s %s for member %s.", provider, org, username),
		}

		finding := core.Finding{
			RuleID:   RuleOrgMember2FADisabled,
			Module:   ModuleCloudIdentity,
			Title:    fmt.Sprintf("Org member 2FA disabled · %s/%s", org, username),
			Severity: core.RiskMedium,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "org_member",
				ID:       fmt.Sprintf("%s:%s:member:%s", provider, org, username),
				Name:     username,
				Host:     f.TargetID,
				Location: provider + ":" + org,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{provider + "_org"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Member %s in %s %s does not have two-factor authentication enabled. %s",
				username, provider, org, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"provider":            provider,
			"org":                 org,
			"username":            username,
			"role":                "member",
			"two_factor_disabled": true,
			"mfa_enabled":         false,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func evaluateOutsideCollaborators(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindOrgOutsideCollaborator) {
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		org := strings.TrimSpace(strVal(f.Data, "org"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		if provider == "" || org == "" || username == "" {
			continue
		}
		dedup := provider + "|" + org + "|" + username
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		twoFADisabled, _ := boolVal(f.Data, "two_factor_disabled")
		severity := core.RiskMedium
		if twoFADisabled {
			severity = core.RiskHigh
		}

		plan := core.RemediationPlan{
			TemplateID: TemplateOrgReviewCollaborator,
			Params: map[string]string{
				"provider": provider,
				"org":      org,
				"username": username,
			},
			Commands: []string{
				fmt.Sprintf("gh api -X DELETE /orgs/%s/outside_collaborators/%s", org, username),
			},
			Notes: fmt.Sprintf("Review repository grants for outside collaborator %s in %s %s and remove stale external access.", username, provider, org),
		}

		title := fmt.Sprintf("Outside collaborator access · %s/%s", org, username)
		if twoFADisabled {
			title = fmt.Sprintf("Outside collaborator without 2FA · %s/%s", org, username)
		}

		finding := core.Finding{
			RuleID:   RuleOrgOutsideCollaborator,
			Module:   ModuleCloudIdentity,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "outside_collaborator",
				ID:       fmt.Sprintf("%s:%s:collaborator:%s", provider, org, username),
				Name:     username,
				Host:     f.TargetID,
				Location: provider + ":" + org,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{provider + "_org"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("External collaborator %s holds direct repository access in %s %s (2FA disabled: %t). %s",
				username, provider, org, twoFADisabled, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"provider":            provider,
			"org":                 org,
			"username":            username,
			"two_factor_disabled": twoFADisabled,
			"mfa_enabled":         !twoFADisabled,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func evaluateReadWriteDeployKeys(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindOrgDeployKey) {
		rw, hasRW := boolVal(f.Data, "read_write")
		ro, hasRO := boolVal(f.Data, "read_only")
		if (!hasRW || !rw) && (!hasRO || ro) {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		org := strings.TrimSpace(strVal(f.Data, "org"))
		repo := strings.TrimSpace(strVal(f.Data, "repo"))
		keyID := strings.TrimSpace(strVal(f.Data, "key_id"))
		titleVal := strings.TrimSpace(strVal(f.Data, "title"))
		fp := strings.TrimSpace(strVal(f.Data, "fingerprint"))
		if repo == "" || keyID == "" {
			continue
		}

		dedup := provider + "|" + repo + "|" + keyID
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		cmd := fmt.Sprintf("gh api -X DELETE /repos/%s/keys/%s", repo, keyID)
		if provider == "gitlab" {
			cmd = fmt.Sprintf("glab api -X DELETE /projects/%s/deploy_keys/%s", strings.ReplaceAll(repo, "/", "%2F"), keyID)
		}
		plan := core.RemediationPlan{
			TemplateID: TemplateOrgRestrictDeployKey,
			Params: map[string]string{
				"provider": provider,
				"repo":     repo,
				"key_id":   keyID,
			},
			Commands: []string{cmd},
			Notes:    fmt.Sprintf("Replace read-write deploy key %s (%s) on %s with a read-only key or short-lived OIDC token.", keyID, titleVal, repo),
		}

		finding := core.Finding{
			RuleID:   RuleOrgDeployKeyReadWrite,
			Module:   ModuleCloudIdentity,
			Title:    fmt.Sprintf("Read-write deploy key · %s", repo),
			Severity: core.RiskHigh,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "deploy_key",
				ID:       fmt.Sprintf("%s:repo:%s:deploy_key:%s", provider, repo, keyID),
				Name:     titleVal,
				Host:     f.TargetID,
				Location: repo,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{provider + "_org"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Repository %s grants push/write access to deploy key %s (%s). %s",
				repo, keyID, titleVal, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"provider":        provider,
			"org":             org,
			"repo":            repo,
			"key_id":          keyID,
			"title":           titleVal,
			"key_fingerprint": fp,
			"read_only":       false,
			"read_write":      true,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func evaluateIdPPrivilegedMFA(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindIdPUser) {
		offboarded, _ := boolVal(f.Data, "offboarded")
		if offboarded {
			continue
		}
		priv, _ := boolVal(f.Data, "privileged")
		mfa, _ := boolVal(f.Data, "mfa_enabled")
		if !priv || mfa {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		email := strings.TrimSpace(strVal(f.Data, "email"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		principal := email
		if principal == "" {
			principal = username
		}
		if provider == "" || principal == "" {
			continue
		}
		dedup := provider + "|" + principal
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		plan := core.RemediationPlan{
			TemplateID: TemplateIdPEnforceMFA,
			Params: map[string]string{
				"provider": provider,
				"email":    principal,
			},
			Commands: []string{
				fmt.Sprintf("# Require phishing-resistant MFA on %s privileged account %s", provider, principal),
			},
			Notes: fmt.Sprintf("Enforce mandatory MFA enrollment on privileged %s administrator %s.", provider, principal),
		}

		finding := core.Finding{
			RuleID:   RuleIdPPrivilegedMFADisabled,
			Module:   ModuleCloudIdentity,
			Title:    fmt.Sprintf("Privileged IdP admin missing MFA · %s", principal),
			Severity: core.RiskCritical,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "idp_user",
				ID:       fmt.Sprintf("%s:user:%s", provider, principal),
				Name:     principal,
				Host:     f.TargetID,
				Location: provider,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"idp"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Privileged %s administrator %s does not have multi-factor authentication enabled. %s",
				provider, principal, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":      string(core.LawZT03),
			"provider":    provider,
			"email":       email,
			"username":    username,
			"privileged":  true,
			"mfa_enabled": false,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

// ============================================================================
// Cross-Source Offboarded Identity Correlation (IdP/Org x Host SSH x Cloud IAM)
// ============================================================================

type offboardedIdentity struct {
	provider        string
	status          string
	primaryLabel    string
	emails          map[string]bool
	handles         map[string]bool
	sshFingerprints map[string]bool
}

func collectOffboardedIdentities(eval core.EvalContext) []*offboardedIdentity {
	byCanonical := make(map[string]*offboardedIdentity)
	var order []string

	registerHandleVariants := func(id *offboardedIdentity, raw string) {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" {
			return
		}
		if strings.Contains(t, "@") {
			id.emails[t] = true
			local := emailLocalPart(t)
			if !isGenericSystemUsername(local) {
				id.handles[local] = true
				id.handles[strings.ReplaceAll(local, ".", "_")] = true
				id.handles[strings.ReplaceAll(local, ".", "-")] = true
				id.handles[strings.ReplaceAll(local, "-", "_")] = true
			}
			return
		}
		if !isGenericSystemUsername(t) {
			id.handles[t] = true
			id.handles[strings.ReplaceAll(t, ".", "_")] = true
			id.handles[strings.ReplaceAll(t, "-", "_")] = true
		}
	}

	ensureEntry := func(canonicalKey, provider, status, label string) *offboardedIdentity {
		ent, exists := byCanonical[canonicalKey]
		if !exists {
			ent = &offboardedIdentity{
				provider:        provider,
				status:          status,
				primaryLabel:    label,
				emails:          make(map[string]bool),
				handles:         make(map[string]bool),
				sshFingerprints: make(map[string]bool),
			}
			byCanonical[canonicalKey] = ent
			order = append(order, canonicalKey)
		}
		return ent
	}

	for _, f := range eval.FactsOfKind(FactKindIdPUser) {
		status := strings.ToLower(strings.TrimSpace(strVal(f.Data, "status")))
		offboarded, _ := boolVal(f.Data, "offboarded")
		if !offboarded && status != "suspended" && status != "deprovisioned" && status != "archived" && status != "disabled" && status != "offboarded" {
			continue
		}
		if status == "" {
			status = "offboarded"
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		email := strings.ToLower(strings.TrimSpace(strVal(f.Data, "email")))
		username := strings.ToLower(strings.TrimSpace(strVal(f.Data, "username")))
		label := email
		if label == "" {
			label = username
		}
		if label == "" {
			continue
		}
		key := email
		if key == "" {
			key = provider + ":" + username
		}
		ent := ensureEntry(key, provider, status, label)
		registerHandleVariants(ent, email)
		registerHandleVariants(ent, username)
		for _, al := range strSliceVal(f.Data, "aliases") {
			registerHandleVariants(ent, al)
		}
		for _, fp := range strSliceVal(f.Data, "ssh_fingerprints") {
			if tfp := strings.TrimSpace(fp); tfp != "" {
				ent.sshFingerprints[tfp] = true
			}
		}
	}

	for _, f := range eval.FactsOfKind(FactKindOrgMember) {
		offboarded, _ := boolVal(f.Data, "offboarded")
		suspended, _ := boolVal(f.Data, "suspended")
		active, hasActive := boolVal(f.Data, "active")
		if !offboarded && !suspended && (!hasActive || active) {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		org := strings.TrimSpace(strVal(f.Data, "org"))
		username := strings.ToLower(strings.TrimSpace(strVal(f.Data, "username")))
		email := strings.ToLower(strings.TrimSpace(strVal(f.Data, "email")))
		label := email
		if label == "" {
			label = username
		}
		if label == "" {
			continue
		}
		key := email
		if key == "" {
			key = provider + ":" + org + ":" + username
		}
		ent := ensureEntry(key, provider+"_org", "suspended", label)
		registerHandleVariants(ent, email)
		registerHandleVariants(ent, username)
	}

	// Enrich SSH public key fingerprints from org.member_ssh_key facts matching offboarded handles/emails.
	for _, kf := range eval.FactsOfKind(FactKindOrgMemberSSHKey) {
		kUser := strings.ToLower(strings.TrimSpace(strVal(kf.Data, "username")))
		kEmail := strings.ToLower(strings.TrimSpace(strVal(kf.Data, "email")))
		fp := strings.TrimSpace(strVal(kf.Data, "fingerprint"))
		if fp == "" {
			if pub := strings.TrimSpace(strVal(kf.Data, "public_key")); pub != "" {
				if parsed, err := identity.ParseSSHPublicKey(pub); err == nil {
					fp = parsed.Fingerprint
				}
			}
		}
		if fp == "" {
			continue
		}
		for _, k := range order {
			ent := byCanonical[k]
			if (kEmail != "" && ent.emails[kEmail]) || (kUser != "" && ent.handles[kUser]) {
				ent.sshFingerprints[fp] = true
			}
		}
	}

	sort.Strings(order)
	out := make([]*offboardedIdentity, 0, len(order))
	for _, k := range order {
		out = append(out, byCanonical[k])
	}
	return out
}

func isGenericSystemUsername(u string) bool {
	switch strings.ToLower(strings.TrimSpace(u)) {
	case "", "root", "admin", "ubuntu", "debian", "ec2-user", "centos", "alpine", "nobody", "daemon", "www-data", "postgres", "redis", "git", "deploy", "kyuu-ro":
		return true
	default:
		return false
	}
}

func (id *offboardedIdentity) matchesPrincipal(username, email string) bool {
	lEmail := strings.ToLower(strings.TrimSpace(email))
	if lEmail != "" && id.emails[lEmail] {
		return true
	}
	if lEmail != "" && id.handles[emailLocalPart(lEmail)] {
		return true
	}
	lUser := strings.ToLower(strings.TrimSpace(username))
	if lUser == "" {
		return false
	}
	if strings.Contains(lUser, "@") {
		if id.emails[lUser] || id.handles[emailLocalPart(lUser)] {
			return true
		}
	}
	return id.handles[lUser]
}

func (id *offboardedIdentity) matchesAuthorizedKey(hostUser, fp, comment string) bool {
	trimmedFP := strings.TrimSpace(fp)
	if trimmedFP != "" && id.sshFingerprints[trimmedFP] {
		return true
	}
	lHostUser := strings.ToLower(strings.TrimSpace(hostUser))
	if lHostUser != "" && !isGenericSystemUsername(lHostUser) && id.handles[lHostUser] {
		return true
	}
	lComment := strings.ToLower(strings.TrimSpace(comment))
	if lComment == "" {
		return false
	}
	for em := range id.emails {
		if lComment == em || strings.Contains(lComment, em) {
			return true
		}
	}
	commentLocal := emailLocalPart(lComment)
	if commentLocal != "" && !isGenericSystemUsername(commentLocal) && id.handles[commentLocal] {
		return true
	}
	return false
}

type hostUserPrivilegeSummary struct {
	uid              int
	groups           []string
	nopasswd         bool
	interactiveShell bool
	home             string
}

func indexHostUsersForCrossAudit(eval core.EvalContext) map[string]map[string]hostUserPrivilegeSummary {
	res := make(map[string]map[string]hostUserPrivilegeSummary)
	for _, f := range eval.FactsOfKind("host.user") {
		u := strings.TrimSpace(strVal(f.Data, "username"))
		if f.TargetID == "" || u == "" {
			continue
		}
		if res[f.TargetID] == nil {
			res[f.TargetID] = make(map[string]hostUserPrivilegeSummary)
		}
		uid, _ := intVal(f.Data, "uid")
		np, _ := boolVal(f.Data, "nopasswd")
		inter, hasInter := boolVal(f.Data, "interactive_shell")
		if !hasInter {
			shell := strings.ToLower(strings.TrimSpace(strVal(f.Data, "shell")))
			inter = shell != "" && !strings.Contains(shell, "nologin") && !strings.Contains(shell, "false")
		}
		res[f.TargetID][u] = hostUserPrivilegeSummary{
			uid:              uid,
			groups:           strSliceVal(f.Data, "groups"),
			nopasswd:         np,
			interactiveShell: inter,
			home:             strVal(f.Data, "home"),
		}
	}
	for _, f := range eval.FactsOfKind("host.sudoer") {
		np, _ := boolVal(f.Data, "nopasswd")
		principal := strings.TrimSpace(strVal(f.Data, "principal"))
		if !np || f.TargetID == "" || principal == "" || strings.HasPrefix(principal, "%") {
			continue
		}
		if res[f.TargetID] == nil {
			res[f.TargetID] = make(map[string]hostUserPrivilegeSummary)
		}
		cur := res[f.TargetID][principal]
		cur.nopasswd = true
		res[f.TargetID][principal] = cur
	}
	return res
}

func resolveHostSSHPlane(eval core.EvalContext, targetID string) (bindAddr string, port int, reach core.Reachability) {
	port = 22
	bindAddr = "127.0.0.1"
	reach = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"host"}}

	extOpen := make(map[int]bool)
	for _, ef := range eval.TargetFacts(targetID, "external.exposure") {
		if raw, ok := ef.Data["open_ports"]; ok {
			switch tv := raw.(type) {
			case []int:
				for _, p := range tv {
					extOpen[p] = true
				}
			case []any:
				for _, item := range tv {
					if v, ok := intVal(map[string]any{"p": item}, "p"); ok {
						extOpen[v] = true
					}
				}
			}
		}
	}

	for _, sf := range eval.TargetFacts(targetID, "host.socket") {
		p, ok := intVal(sf.Data, "port")
		proc := strings.ToLower(strVal(sf.Data, "process"))
		svc := strings.ToLower(strVal(sf.Data, "service"))
		if !ok || (p != 22 && proc != "sshd" && svc != "ssh") {
			continue
		}
		b := strings.TrimSpace(strVal(sf.Data, "bind_address"))
		if b == "" {
			b = "0.0.0.0"
		}
		tunnel := strings.ToLower(strings.TrimSpace(strVal(sf.Data, "tunnel")))
		iface := strings.ToLower(strings.TrimSpace(strVal(sf.Data, "interface")))
		fwAllowed, hasFW := boolVal(sf.Data, "firewall_allowed")
		extVer, _ := boolVal(sf.Data, "external_verified")
		if extOpen[p] {
			extVer = true
		}

		cand := core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"socket"}}
		ip := net.ParseIP(strings.Trim(b, "[]"))
		switch {
		case b == "127.0.0.1" || b == "::1" || (ip != nil && ip.IsLoopback()) || iface == "lo":
			cand = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket"}}
		case tunnel != "" || strings.HasPrefix(iface, "tailscale") || strings.HasPrefix(iface, "wg"):
			cand = core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket", "tunnel"}}
		case ip != nil && (ip.IsPrivate() || (ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1] >= 64 && ip.To4()[1] <= 127)):
			cand = core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket"}}
		case hasFW && !fwAllowed && !extVer:
			cand = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket", "firewall"}}
		case extVer:
			cand = core.Reachability{Level: core.ReachPublicVerified, Verified: true, Sources: []string{"socket", "external_view"}}
		}

		if cand.Level.RankWeight() >= reach.Level.RankWeight() {
			port = p
			bindAddr = b
			reach = cand
		}
	}
	return bindAddr, port, reach
}

func evaluateOffboardedActiveCredentials(eval core.EvalContext) ([]core.Finding, error) {
	offboarded := collectOffboardedIdentities(eval)
	if len(offboarded) == 0 {
		return nil, nil
	}

	now := evalNow(eval)
	hostUsers := indexHostUsersForCrossAudit(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	// Pre-index active cloud IAM keys matched per offboarded identity so cross-cloud pivots can reference both!
	type matchedCloudKey struct {
		targetID  string
		provider  string
		accountID string
		username  string
		maskedID  string
		keyFP     string
		ageDays   int
		priv      bool
	}
	cloudKeysByOffboarded := make(map[string][]matchedCloudKey)
	for _, kf := range eval.FactsOfKind(FactKindCloudIAMAccessKey) {
		active, _ := boolVal(kf.Data, "active")
		if !active {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(kf.Data, "provider")))
		accountID := strings.TrimSpace(strVal(kf.Data, "account_id"))
		u := strings.TrimSpace(strVal(kf.Data, "username"))
		em := strings.TrimSpace(strVal(kf.Data, "email"))
		maskedID := MaskAccessKeyID(strVal(kf.Data, "key_id"))
		fp := strings.TrimSpace(strVal(kf.Data, "key_fingerprint"))
		ageDays, _ := intVal(kf.Data, "age_days")
		priv, _ := boolVal(kf.Data, "privileged")

		for _, id := range offboarded {
			if id.matchesPrincipal(u, em) {
				cloudKeysByOffboarded[id.primaryLabel] = append(cloudKeysByOffboarded[id.primaryLabel], matchedCloudKey{
					targetID:  kf.TargetID,
					provider:  provider,
					accountID: accountID,
					username:  u,
					maskedID:  maskedID,
					keyFP:     fp,
					ageDays:   ageDays,
					priv:      priv,
				})
			}
		}
	}

	reportedHostUser := make(map[string]bool)

	// 1. Match offboarded identities against host.authorized_key entries.
	for _, ak := range eval.FactsOfKind("host.authorized_key") {
		if ak.TargetID == "" {
			continue
		}
		hostUser := strings.TrimSpace(strVal(ak.Data, "username"))
		pubKey := strings.TrimSpace(strVal(ak.Data, "public_key"))
		fp := strings.TrimSpace(strVal(ak.Data, "fingerprint"))
		comment := strings.TrimSpace(strVal(ak.Data, "comment"))
		akPath := strings.TrimSpace(strVal(ak.Data, "path"))
		if pubKey != "" && (fp == "" || comment == "") {
			if parsed, err := identity.ParseSSHPublicKey(pubKey); err == nil {
				if fp == "" {
					fp = parsed.Fingerprint
				}
				if comment == "" {
					comment = parsed.Comment
				}
			}
		}
		if akPath == "" {
			if hostUser == "root" {
				akPath = "/root/.ssh/authorized_keys"
			} else {
				akPath = fmt.Sprintf("/home/%s/.ssh/authorized_keys", hostUser)
			}
		}

		for _, id := range offboarded {
			if !id.matchesAuthorizedKey(hostUser, fp, comment) {
				continue
			}
			dedup := "ssh|" + ak.TargetID + "|" + hostUser + "|" + fp + "|" + id.primaryLabel
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			reportedHostUser[ak.TargetID+"|"+hostUser+"|"+id.primaryLabel] = true

			bindAddr, sshPort, sshReach := resolveHostSSHPlane(eval, ak.TargetID)
			uPriv := hostUsers[ak.TargetID][hostUser]
			isRootEquiv := hostUser == "root" || uPriv.uid == 0 || uPriv.nopasswd || hasAnyGroup(uPriv.groups, "docker", "sudo", "wheel", "admin")

			attackPath := []string{
				fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
				fmt.Sprintf("%s SSH %s:%d (%s)", ak.TargetID, bindAddr, sshPort, sshReach.Level),
				fmt.Sprintf("active authorized_keys entry on account %s (%s)", hostUser, firstNonEmpty(comment, fp, "ssh-key")),
			}
			switch {
			case hostUser == "root" || uPriv.uid == 0:
				attackPath = append(attackPath, "uid 0 (direct root)", fmt.Sprintf("root compromise on %s", ak.TargetID))
			case hasAnyGroup(uPriv.groups, "docker"):
				attackPath = append(attackPath, "group docker (root-equivalent)", fmt.Sprintf("root compromise on %s", ak.TargetID))
			case uPriv.nopasswd:
				attackPath = append(attackPath, "sudo NOPASSWD (passwordless root escalation)", fmt.Sprintf("root compromise on %s", ak.TargetID))
			case hasAnyGroup(uPriv.groups, "sudo", "wheel", "admin"):
				attackPath = append(attackPath, "privileged sudoer group", fmt.Sprintf("root compromise on %s", ak.TargetID))
			default:
				attackPath = append(attackPath, fmt.Sprintf("interactive shell access on %s", ak.TargetID))
			}

			if ckList := cloudKeysByOffboarded[id.primaryLabel]; len(ckList) > 0 {
				ck := ckList[0]
				attackPath = append(attackPath, fmt.Sprintf("cross-cloud pivot: active %s IAM key %s in account %s",
					strings.ToUpper(ck.provider), ck.maskedID, ck.accountID))
			}

			severity := core.RiskHigh
			impact := core.ImpactServiceCompromise
			if isRootEquiv {
				impact = core.ImpactRootOrEscape
				if sshReach.IsPublic() {
					severity = core.RiskCritical
				}
			}

			matchTok := firstNonEmpty(comment, fp, hostUser)
			plan := core.RemediationPlan{
				TemplateID: TemplateCrossRevokeOffboarded,
				Params: map[string]string{
					"idp_provider":         id.provider,
					"idp_email":            id.primaryLabel,
					"host":                 ak.TargetID,
					"username":             hostUser,
					"authorized_keys_path": akPath,
				},
				Commands: []string{
					fmt.Sprintf("sudo cp %s %s.bak", akPath, akPath),
					fmt.Sprintf("sudo sed -i '/%s/d' %s", sanitizeSedToken(matchTok), akPath),
				},
				Notes: fmt.Sprintf("Remove SSH key %s belonging to offboarded %s user %s from %s on %s.",
					firstNonEmpty(fp, comment), id.provider, id.primaryLabel, akPath, ak.TargetID),
			}

			finding := core.Finding{
				RuleID:   RuleOffboardedUserActiveCred,
				Module:   ModuleCloudIdentity,
				Title:    fmt.Sprintf("Offboarded user SSH key active · %s on %s", id.primaryLabel, ak.TargetID),
				Severity: severity,
				Impact:   impact,
				Asset: core.Asset{
					Type:     "user",
					ID:       fmt.Sprintf("%s:user:%s:offboarded:%s", ak.TargetID, hostUser, id.primaryLabel),
					Name:     hostUser,
					Host:     ak.TargetID,
					Location: akPath,
					Scope:    core.AssetScopeHost,
				},
				Reachability: sshReach,
				AttackPath:   attackPath,
				Remediation:  plan,
				Explanation: fmt.Sprintf("Offboarded %s identity %s (%s) still holds an active SSH key on %s (%s). Attack path: %s. %s",
					id.provider, id.primaryLabel, id.status, ak.TargetID, akPath, strings.Join(attackPath, " -> "), plan.Notes),
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			finding.SetEvidence(map[string]any{
				"idp_provider":         id.provider,
				"idp_status":           id.status,
				"idp_email":            id.primaryLabel,
				"host_username":        hostUser,
				"authorized_keys_path": akPath,
				"key_fingerprint":      fp,
				"comment":              comment,
				"groups":               uPriv.groups,
				"nopasswd":             uPriv.nopasswd,
			})
			finding.EnsureFingerprint(dedup)
			findings = append(findings, finding)
		}
	}

	// 2. Match offboarded identities against active host.user accounts (interactive shell or NOPASSWD sudo).
	for targetID, uMap := range hostUsers {
		for hostUser, uPriv := range uMap {
			if isGenericSystemUsername(hostUser) || (!uPriv.interactiveShell && !uPriv.nopasswd) {
				continue
			}
			for _, id := range offboarded {
				if !id.matchesPrincipal(hostUser, "") {
					continue
				}
				if reportedHostUser[targetID+"|"+hostUser+"|"+id.primaryLabel] {
					continue
				}
				dedup := "host_user|" + targetID + "|" + hostUser + "|" + id.primaryLabel
				if seen[dedup] {
					continue
				}
				seen[dedup] = true

				bindAddr, sshPort, sshReach := resolveHostSSHPlane(eval, targetID)
				isRootEquiv := uPriv.uid == 0 || uPriv.nopasswd || hasAnyGroup(uPriv.groups, "docker", "sudo", "wheel", "admin")

				attackPath := []string{
					fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
					fmt.Sprintf("%s SSH %s:%d (%s)", targetID, bindAddr, sshPort, sshReach.Level),
					fmt.Sprintf("active Linux account %s on %s", hostUser, targetID),
				}
				if isRootEquiv {
					attackPath = append(attackPath, fmt.Sprintf("privileged escalation -> root compromise on %s", targetID))
				} else {
					attackPath = append(attackPath, fmt.Sprintf("interactive shell access on %s", targetID))
				}

				impact := core.ImpactServiceCompromise
				if isRootEquiv {
					impact = core.ImpactRootOrEscape
				}

				plan := core.RemediationPlan{
					TemplateID: TemplateCrossRevokeOffboarded,
					Params: map[string]string{
						"idp_provider": id.provider,
						"idp_email":    id.primaryLabel,
						"host":         targetID,
						"username":     hostUser,
					},
					Commands: []string{
						fmt.Sprintf("sudo usermod -L -s /usr/sbin/nologin %s", hostUser),
						fmt.Sprintf("sudo chage -E 0 %s", hostUser),
					},
					Notes: fmt.Sprintf("Lock Linux account %s on %s belonging to offboarded %s user %s.", hostUser, targetID, id.provider, id.primaryLabel),
				}

				finding := core.Finding{
					RuleID:   RuleOffboardedUserActiveCred,
					Module:   ModuleCloudIdentity,
					Title:    fmt.Sprintf("Offboarded user Linux account active · %s on %s", hostUser, targetID),
					Severity: core.RiskHigh,
					Impact:   impact,
					Asset: core.Asset{
						Type:     "user",
						ID:       fmt.Sprintf("%s:user:%s:offboarded", targetID, hostUser),
						Name:     hostUser,
						Host:     targetID,
						Location: "/etc/passwd",
						Scope:    core.AssetScopeHost,
					},
					Reachability: sshReach,
					AttackPath:   attackPath,
					Remediation:  plan,
					Explanation: fmt.Sprintf("Offboarded %s identity %s (%s) still has an active Linux account %s on %s. Attack path: %s. %s",
						id.provider, id.primaryLabel, id.status, hostUser, targetID, strings.Join(attackPath, " -> "), plan.Notes),
					Status:      core.StatusNew,
					FirstSeenAt: now,
					LastSeenAt:  now,
				}
				finding.SetEvidence(map[string]any{
					"idp_provider":  id.provider,
					"idp_status":    id.status,
					"idp_email":     id.primaryLabel,
					"host_username": hostUser,
					"groups":        uPriv.groups,
					"nopasswd":      uPriv.nopasswd,
				})
				finding.EnsureFingerprint(dedup)
				findings = append(findings, finding)
			}
		}
	}

	// 3. Match offboarded identities against active Cloud IAM access keys (AWS / GCP).
	for _, id := range offboarded {
		for _, ck := range cloudKeysByOffboarded[id.primaryLabel] {
			dedup := "cloud_key|" + ck.provider + "|" + ck.accountID + "|" + ck.username + "|" + ck.keyFP + "|" + id.primaryLabel
			if seen[dedup] {
				continue
			}
			seen[dedup] = true

			blast := fmt.Sprintf("programmatic API access in %s account %s", strings.ToUpper(ck.provider), ck.accountID)
			severity := core.RiskHigh
			impact := core.ImpactDataExposure
			if ck.priv {
				blast = fmt.Sprintf("privileged IAM control-plane compromise in %s account %s", strings.ToUpper(ck.provider), ck.accountID)
				severity = core.RiskCritical
				impact = core.ImpactRootOrEscape
			}

			attackPath := []string{
				fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
				fmt.Sprintf("active %s IAM key %s for %s (age %d d)", strings.ToUpper(ck.provider), ck.maskedID, ck.username, ck.ageDays),
				blast,
			}

			var cmd string
			if ck.provider == "gcp" {
				cmd = fmt.Sprintf("gcloud iam service-accounts keys delete %s --iam-account=%s --project=%s", ck.maskedID, ck.username, ck.accountID)
			} else {
				cmd = fmt.Sprintf("aws iam update-access-key --user-name %s --access-key-id %s --status Inactive", ck.username, ck.maskedID)
			}
			plan := core.RemediationPlan{
				TemplateID: TemplateCrossRevokeOffboarded,
				Params: map[string]string{
					"idp_provider":   id.provider,
					"idp_email":      id.primaryLabel,
					"cloud_provider": ck.provider,
					"account_id":     ck.accountID,
					"username":       ck.username,
					"key_id":         ck.maskedID,
				},
				Commands: []string{cmd},
				Notes: fmt.Sprintf("Deactivate active %s IAM key %s for %s belonging to offboarded %s user %s.",
					strings.ToUpper(ck.provider), ck.maskedID, ck.username, id.provider, id.primaryLabel),
			}

			finding := core.Finding{
				RuleID:   RuleOffboardedUserActiveCred,
				Module:   ModuleCloudIdentity,
				Title:    fmt.Sprintf("Offboarded user %s IAM key active · %s", strings.ToUpper(ck.provider), ck.username),
				Severity: severity,
				Impact:   impact,
				Asset: core.Asset{
					Type:     "cloud_iam_key",
					ID:       fmt.Sprintf("%s:%s:iam_key:%s:offboarded", ck.provider, ck.accountID, ck.maskedID),
					Name:     ck.username,
					Host:     ck.targetID,
					Location: fmt.Sprintf("%s/%s/%s", ck.provider, ck.accountID, ck.maskedID),
					Scope:    core.AssetScopeHost,
				},
				Reachability: core.Reachability{
					Level:   core.ReachPublicInferred,
					Sources: []string{"cloud_iam", "idp"},
				},
				AttackPath:  attackPath,
				Remediation: plan,
				Explanation: fmt.Sprintf("Offboarded %s identity %s (%s) still holds active %s IAM access key %s (age %d d) in account %s. Attack path: %s. %s",
					id.provider, id.primaryLabel, id.status, strings.ToUpper(ck.provider), ck.maskedID, ck.ageDays, ck.accountID, strings.Join(attackPath, " -> "), plan.Notes),
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			finding.SetEvidence(map[string]any{
				"idp_provider":    id.provider,
				"idp_status":      id.status,
				"idp_email":       id.primaryLabel,
				"cloud_provider":  ck.provider,
				"account_id":      ck.accountID,
				"username":        ck.username,
				"key_id":          ck.maskedID,
				"key_fingerprint": ck.keyFP,
				"age_days":        ck.ageDays,
				"privileged":      ck.priv,
			})
			finding.EnsureFingerprint(dedup)
			findings = append(findings, finding)
		}
	}

	// 4. Match offboarded identities against active Cloud IAM console accounts (cloud.iam_user).
	for _, uf := range eval.FactsOfKind(FactKindCloudIAMUser) {
		active, hasActive := boolVal(uf.Data, "active")
		if hasActive && !active {
			continue
		}
		consoleAccess, _ := boolVal(uf.Data, "console_access")
		if !consoleAccess {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(uf.Data, "provider")))
		accountID := strings.TrimSpace(strVal(uf.Data, "account_id"))
		u := strings.TrimSpace(strVal(uf.Data, "username"))
		em := strings.TrimSpace(strVal(uf.Data, "email"))
		priv, _ := boolVal(uf.Data, "privileged")

		for _, id := range offboarded {
			if !id.matchesPrincipal(u, em) {
				continue
			}
			// Skip if already reported via an active IAM access key for the same cloud account & user.
			alreadyHasKeyFinding := false
			for _, ck := range cloudKeysByOffboarded[id.primaryLabel] {
				if ck.provider == provider && ck.accountID == accountID && strings.EqualFold(ck.username, u) {
					alreadyHasKeyFinding = true
					break
				}
			}
			if alreadyHasKeyFinding {
				continue
			}

			dedup := "cloud_user|" + provider + "|" + accountID + "|" + u + "|" + id.primaryLabel
			if seen[dedup] {
				continue
			}
			seen[dedup] = true

			severity := core.RiskHigh
			impact := core.ImpactServiceCompromise
			blast := fmt.Sprintf("interactive console access in %s account %s", strings.ToUpper(provider), accountID)
			if priv {
				severity = core.RiskCritical
				impact = core.ImpactRootOrEscape
				blast = fmt.Sprintf("privileged console administration in %s account %s", strings.ToUpper(provider), accountID)
			}

			attackPath := []string{
				fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
				fmt.Sprintf("active %s console user %s", strings.ToUpper(provider), u),
				blast,
			}

			plan := core.RemediationPlan{
				TemplateID: TemplateCrossRevokeOffboarded,
				Params: map[string]string{
					"idp_provider":   id.provider,
					"idp_email":      id.primaryLabel,
					"cloud_provider": provider,
					"account_id":     accountID,
					"username":       u,
				},
				Commands: []string{
					fmt.Sprintf("aws iam delete-login-profile --user-name %s", u),
				},
				Notes: fmt.Sprintf("Delete %s console login profile for %s belonging to offboarded %s user %s.",
					strings.ToUpper(provider), u, id.provider, id.primaryLabel),
			}

			finding := core.Finding{
				RuleID:   RuleOffboardedUserActiveCred,
				Module:   ModuleCloudIdentity,
				Title:    fmt.Sprintf("Offboarded user %s console login active · %s", strings.ToUpper(provider), u),
				Severity: severity,
				Impact:   impact,
				Asset: core.Asset{
					Type:     "cloud_iam_user",
					ID:       fmt.Sprintf("%s:%s:iam_user:%s:offboarded", provider, accountID, u),
					Name:     u,
					Host:     uf.TargetID,
					Location: fmt.Sprintf("%s/%s/%s", provider, accountID, u),
					Scope:    core.AssetScopeHost,
				},
				Reachability: core.Reachability{
					Level:   core.ReachPublicInferred,
					Sources: []string{"cloud_iam", "idp"},
				},
				AttackPath:  attackPath,
				Remediation: plan,
				Explanation: fmt.Sprintf("Offboarded %s identity %s (%s) retains active %s console access as %s in account %s. Attack path: %s. %s",
					id.provider, id.primaryLabel, id.status, strings.ToUpper(provider), u, accountID, strings.Join(attackPath, " -> "), plan.Notes),
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			finding.SetEvidence(map[string]any{
				"idp_provider":   id.provider,
				"idp_status":     id.status,
				"idp_email":      id.primaryLabel,
				"cloud_provider": provider,
				"account_id":     accountID,
				"username":       u,
				"console_access": true,
				"privileged":     priv,
			})
			finding.EnsureFingerprint(dedup)
			findings = append(findings, finding)
		}
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func hasAnyGroup(groups []string, targets ...string) bool {
	for _, g := range groups {
		for _, t := range targets {
			if strings.EqualFold(strings.TrimSpace(g), t) {
				return true
			}
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func sanitizeSedToken(s string) string {
	r := strings.NewReplacer("/", `\/`, "'", "", `\`, `\\`, "&", `\&`, ";", "", "`", "")
	return r.Replace(strings.TrimSpace(s))
}
