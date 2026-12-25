package cloud

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// ModuleCloudIdentity is the canonical Module 2 identity & cloud IAM module name.
	ModuleCloudIdentity = "module-2-identity"
	// ModuleCloudZeroTrust is the canonical Module 4 Zero Trust module name.
	ModuleCloudZeroTrust = "module-4-zerotrust"

	// Cloud IAM & Security Group Rule IDs.
	RuleCloudIAMStaleAccessKey       = "cloud.iam_stale_access_key"
	RuleCloudIAMPrivilegedMissingMFA = "cloud.iam_privileged_missing_mfa"
	RuleCloudSGUnrestrictedMgmtPort  = "cloud.sg_unrestricted_mgmt_port"
	RuleCloudSGOpenPort              = "cloud.sg_open_port"

	// Deterministic Remediation Template IDs for Multi-Cloud & Org/IdP findings.
	TemplateCloudRotateIAMKey      = "CLOUD-01/rotate-iam-access-key"
	TemplateCloudRestrictSGIngress = "CLOUD-03/restrict-security-group-ingress"
	TemplateCloudEnforceConsoleMFA = "CLOUD-05/enforce-cloud-console-mfa"

	// Thresholds.
	StaleIAMKeyHighDays     = 90
	StaleIAMKeyCriticalDays = 180
)

// CloudRules returns the deterministic Multi-Cloud IAM and Security Group audit rules.
func CloudRules() []core.Rule {
	return []core.Rule{
		core.RuleFunc{
			RuleID:     RuleCloudIAMStaleAccessKey,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateStaleIAMAccessKeys(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleCloudIAMPrivilegedMissingMFA,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateCloudPrivilegedMissingMFA(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleCloudSGUnrestrictedMgmtPort,
			ModuleName: ModuleCloudZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateUnrestrictedCloudMgmtPorts(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleCloudSGOpenPort,
			ModuleName: ModuleCloudZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOpenCloudPorts(eval)
			},
		},
	}
}

// DefaultRules returns all Multi-Cloud, GitHub/GitLab Org, and Enterprise IdP Cross-Audit rules.
func DefaultRules() []core.Rule {
	rules := append([]core.Rule{}, CloudRules()...)
	rules = append(rules, CrossAuditRules()...)
	rules = append(rules, SignInRules()...)
	return rules
}

// BuiltinTemplates returns deterministic RemediationTemplate plugins for cloud, org, and IdP findings.
func BuiltinTemplates() []core.RemediationTemplate {
	tpls := []core.RemediationTemplate{
		core.StaticRemediationTemplate{
			TemplateID: TemplateCloudRotateIAMKey,
			CommandPatterns: []string{
				"aws iam update-access-key --user-name {{username}} --access-key-id {{key_id}} --status Inactive",
			},
			NotesPattern: "Deactivate unrotated cloud IAM key {{key_id}} for {{username}} and migrate workloads to short-lived STS or OIDC Workload Identity federation.",
		},
		remediation.Elsewhere{Name: TemplateCloudRestrictSGIngress, On: providerName, Write: writeCloseCloudPort},
		core.StaticRemediationTemplate{
			TemplateID: TemplateCloudEnforceConsoleMFA,
			CommandPatterns: []string{
				"aws iam list-mfa-devices --user-name {{username}}",
			},
			NotesPattern: "Require hardware or TOTP MFA enrollment for privileged {{provider}} console principal {{username}} in account {{account_id}}.",
		},
	}
	tpls = append(tpls, crossAuditTemplates()...)
	tpls = append(tpls, signInTemplates()...)
	return tpls
}

// RegisterAll registers all Multi-Cloud, Org, and IdP rules and deterministic remediation templates into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("cloud: nil registry")
	}
	for _, tpl := range BuiltinTemplates() {
		if _, exists := reg.RemediationTemplate(tpl.ID()); !exists {
			if err := reg.RegisterRemediationTemplate(tpl); err != nil {
				return err
			}
		}
	}
	for _, r := range DefaultRules() {
		if _, exists := reg.Rule(r.ID()); !exists {
			if err := reg.RegisterRule(r); err != nil {
				return err
			}
		}
	}
	return nil
}

func evaluateStaleIAMAccessKeys(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindCloudIAMAccessKey) {
		active, ok := boolVal(f.Data, "active")
		if !ok || !active {
			continue
		}
		ageDays, ok := intVal(f.Data, "age_days")
		if !ok || ageDays <= StaleIAMKeyHighDays {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		if provider == "" {
			provider = "cloud"
		}
		accountID := strings.TrimSpace(strVal(f.Data, "account_id"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		keyID := strings.TrimSpace(strVal(f.Data, "key_id"))
		maskedKeyID := MaskAccessKeyID(keyID)
		keyFP := strings.TrimSpace(strVal(f.Data, "key_fingerprint"))
		if keyFP == "" {
			keyFP = KeyIDFingerprint(provider + ":" + accountID + ":" + username + ":" + maskedKeyID)
		}

		dedup := provider + "|" + accountID + "|" + username + "|" + keyFP
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		severity := core.RiskHigh
		if ageDays > StaleIAMKeyCriticalDays {
			severity = core.RiskCritical
		}
		priv, _ := boolVal(f.Data, "privileged")
		impact := core.ImpactDataExposure
		if priv {
			impact = core.ImpactRootOrEscape
		}
		stsEnabled, _ := boolVal(f.Data, "sts_oidc_enabled")
		mfaEnabled, _ := boolVal(f.Data, "mfa_enabled")

		assetID := fmt.Sprintf("%s:%s:iam_key:%s:%s", provider, accountID, username, maskedKeyID)
		title := fmt.Sprintf("Unrotated %s IAM key (%d d) · %s", strings.ToUpper(provider), ageDays, username)
		if len(title) > 72 {
			title = fmt.Sprintf("Unrotated %s IAM key (%d d)", strings.ToUpper(provider), ageDays)
		}

		plan := renderCloudIAMRotateRemediation(provider, accountID, username, maskedKeyID)

		ev := map[string]any{
			"zt_law":           string(core.LawZT01),
			"provider":         provider,
			"account_id":       accountID,
			"username":         username,
			"key_id":           maskedKeyID,
			"key_fingerprint":  keyFP,
			"age_days":         ageDays,
			"active":           true,
			"privileged":       priv,
			"mfa_enabled":      mfaEnabled,
			"sts_oidc_enabled": stsEnabled,
		}
		if lastUsed, ok := intVal(f.Data, "last_used_days"); ok && lastUsed >= 0 {
			ev["last_used_days"] = lastUsed
		}

		finding := core.Finding{
			RuleID:   RuleCloudIAMStaleAccessKey,
			Module:   ModuleCloudIdentity,
			Title:    title,
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "cloud_iam_key",
				ID:       assetID,
				Name:     username,
				Host:     f.TargetID,
				Location: fmt.Sprintf("%s/%s/%s", provider, accountID, maskedKeyID),
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"cloud_iam"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("%s IAM key %s for %s in account %s has been active for %d days without rotation. %s",
				strings.ToUpper(provider), maskedKeyID, username, accountID, ageDays, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(ev)
		finding.EnsureFingerprint(keyFP)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func renderCloudIAMRotateRemediation(provider, accountID, username, maskedKeyID string) core.RemediationPlan {
	params := map[string]string{
		"provider":   provider,
		"account_id": accountID,
		"username":   username,
		"key_id":     maskedKeyID,
	}
	var cmds []string
	if provider == "gcp" {
		cmds = []string{
			fmt.Sprintf("gcloud iam service-accounts keys disable %s --iam-account=%s --project=%s", maskedKeyID, username, accountID),
		}
	} else {
		cmds = []string{
			fmt.Sprintf("aws iam update-access-key --user-name %s --access-key-id %s --status Inactive", username, maskedKeyID),
		}
	}
	return core.RemediationPlan{
		TemplateID: TemplateCloudRotateIAMKey,
		Params:     params,
		Commands:   cmds,
		Notes:      fmt.Sprintf("Deactivate long-lived %s IAM key %s for %s and migrate to short-lived STS or OIDC Workload Identity federation.", strings.ToUpper(provider), maskedKeyID, username),
	}
}

func evaluateCloudPrivilegedMissingMFA(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindCloudIAMUser) {
		active, hasActive := boolVal(f.Data, "active")
		if hasActive && !active {
			continue
		}
		priv, _ := boolVal(f.Data, "privileged")
		console, _ := boolVal(f.Data, "console_access")
		mfa, _ := boolVal(f.Data, "mfa_enabled")
		if !priv || !console || mfa {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		accountID := strings.TrimSpace(strVal(f.Data, "account_id"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		if provider == "" || username == "" {
			continue
		}
		dedup := provider + "|" + accountID + "|" + username
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		plan := core.RemediationPlan{
			TemplateID: TemplateCloudEnforceConsoleMFA,
			Params: map[string]string{
				"provider":   provider,
				"account_id": accountID,
				"username":   username,
			},
			Commands: []string{
				fmt.Sprintf("aws iam list-mfa-devices --user-name %s", username),
			},
			Notes: fmt.Sprintf("Enroll hardware or TOTP MFA on privileged %s console user %s in account %s.", strings.ToUpper(provider), username, accountID),
		}

		assetID := fmt.Sprintf("%s:%s:iam_user:%s", provider, accountID, username)
		finding := core.Finding{
			RuleID:   RuleCloudIAMPrivilegedMissingMFA,
			Module:   ModuleCloudIdentity,
			Title:    fmt.Sprintf("Privileged %s console user missing MFA · %s", strings.ToUpper(provider), username),
			Severity: core.RiskHigh,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "cloud_iam_user",
				ID:       assetID,
				Name:     username,
				Host:     f.TargetID,
				Location: fmt.Sprintf("%s/%s/%s", provider, accountID, username),
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"cloud_iam"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Privileged %s console user %s in account %s does not have MFA enabled. %s",
				strings.ToUpper(provider), username, accountID, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":         string(core.LawZT03),
			"provider":       provider,
			"account_id":     accountID,
			"username":       username,
			"privileged":     true,
			"console_access": true,
			"mfa_enabled":    false,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func sortFindingsDeterministically(findings []core.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].Asset.ID != findings[j].Asset.ID {
			return findings[i].Asset.ID < findings[j].Asset.ID
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
}

func evalNow(eval core.EvalContext) time.Time {
	if !eval.Now.IsZero() {
		return eval.Now.UTC()
	}
	return time.Now().UTC()
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func intVal(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n, true
		}
	}
	return 0, false
}

func boolVal(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	switch v := m[key].(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1":
			return true, true
		case "false", "no", "0":
			return false, true
		}
	}
	return false, false
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
