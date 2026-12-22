package cloud

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// ModuleCloudIdentity is the canonical Module 2 identity & cloud IAM module name.
	ModuleCloudIdentity = "module-2-identity"
	// ModuleCloudZeroTrust is the canonical Module 4 Zero Trust module name.
	ModuleCloudZeroTrust = "module-4-zerotrust"
	// ModuleCloudEgress is the canonical Module 3 Egress Audit module name.
	ModuleCloudEgress = "module-3-egress"

	// Cloud IAM & Security Group Rule IDs.
	RuleCloudIAMStaleAccessKey       = "cloud.iam_stale_access_key"
	RuleCloudIAMMissingSTSOIDC       = "cloud.iam_missing_sts_oidc"
	RuleCloudIAMPrivilegedMissingMFA = "cloud.iam_privileged_missing_mfa"
	RuleCloudSGUnrestrictedMgmtPort  = "cloud.sg_unrestricted_mgmt_port"
	RuleCloudSGUnrestrictedEgress    = "cloud.sg_unrestricted_egress"

	// Deterministic Remediation Template IDs for Multi-Cloud & Org/IdP findings.
	TemplateCloudRotateIAMKey      = "CLOUD-01/rotate-iam-access-key"
	TemplateCloudEnableSTSOIDC     = "CLOUD-02/enable-sts-oidc-federation"
	TemplateCloudRestrictSGIngress = "CLOUD-03/restrict-security-group-ingress"
	TemplateCloudRestrictSGEgress  = "CLOUD-04/restrict-security-group-egress"
	TemplateCloudEnforceConsoleMFA = "CLOUD-05/enforce-cloud-console-mfa"

	// Thresholds.
	StaleIAMKeyHighDays     = 90
	StaleIAMKeyCriticalDays = 180
)

type mgmtPortSpec struct {
	Port     int
	Service  string
	Category string // "database", "control_plane", "remote_admin", "panel"
}

var monitoredMgmtPorts = []mgmtPortSpec{
	{Port: 22, Service: "SSH", Category: "remote_admin"},
	{Port: 2375, Service: "Docker API", Category: "control_plane"},
	{Port: 2376, Service: "Docker TLS API", Category: "control_plane"},
	{Port: 3000, Service: "Grafana", Category: "panel"},
	{Port: 3306, Service: "MySQL", Category: "database"},
	{Port: 3389, Service: "RDP", Category: "remote_admin"},
	{Port: 5432, Service: "PostgreSQL", Category: "database"},
	{Port: 6379, Service: "Redis", Category: "database"},
	{Port: 6443, Service: "Kubernetes API", Category: "control_plane"},
	{Port: 8000, Service: "Coolify Panel", Category: "panel"},
	{Port: 9000, Service: "Portainer", Category: "panel"},
	{Port: 9443, Service: "Portainer TLS", Category: "panel"},
	{Port: 10250, Service: "Kubelet API", Category: "control_plane"},
	{Port: 27017, Service: "MongoDB", Category: "database"},
}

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
			RuleID:     RuleCloudIAMMissingSTSOIDC,
			ModuleName: ModuleCloudZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateMissingSTSOIDC(eval)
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
			RuleID:     RuleCloudSGUnrestrictedEgress,
			ModuleName: ModuleCloudEgress,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateUnrestrictedCloudEgress(eval)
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
		core.StaticRemediationTemplate{
			TemplateID: TemplateCloudEnableSTSOIDC,
			CommandPatterns: []string{
				"aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com",
			},
			NotesPattern: "Configure OIDC / Workload Identity federation on {{provider}} account {{account_id}} and retire static IAM access keys.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateCloudRestrictSGIngress,
			CommandPatterns: []string{
				"# Review and revoke 0.0.0.0/0 or ::/0 ingress on {{provider}} firewall {{firewall_id}} ({{ports}})",
			},
			NotesPattern: "Remove unrestricted {{cidr}} ingress on {{provider}} firewall {{firewall_name}} ({{firewall_id}}) and restrict management access to Tailscale, WireGuard, or Cloudflare Tunnel.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateCloudRestrictSGEgress,
			CommandPatterns: []string{
				"# Replace 0.0.0.0/0 egress allow-all on {{provider}} firewall {{firewall_id}} with required destination ports and CIDRs",
			},
			NotesPattern: "Scope outbound rules on {{provider}} firewall {{firewall_name}} ({{firewall_id}}) to required DNS, HTTPS, and package repository destinations.",
		},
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

func evaluateMissingSTSOIDC(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	type accountFedState struct {
		targetID       string
		provider       string
		accountID      string
		stsOIDCEnabled bool
		activeKeyCount int
		hasPrivKey     bool
	}
	byAccount := make(map[string]*accountFedState)
	var order []string

	ensureAcct := func(targetID, provider, accountID string) *accountFedState {
		k := provider + "|" + accountID
		st, ok := byAccount[k]
		if !ok {
			st = &accountFedState{
				targetID:  targetID,
				provider:  provider,
				accountID: accountID,
			}
			byAccount[k] = st
			order = append(order, k)
		}
		return st
	}

	for _, f := range eval.FactsOfKind(FactKindCloudIAMFederation) {
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		accountID := strings.TrimSpace(strVal(f.Data, "account_id"))
		if provider == "" || accountID == "" {
			continue
		}
		st := ensureAcct(f.TargetID, provider, accountID)
		if sts, ok := boolVal(f.Data, "sts_oidc_enabled"); ok && sts {
			st.stsOIDCEnabled = true
		}
		if cnt, ok := intVal(f.Data, "long_lived_keys_count"); ok && cnt > st.activeKeyCount {
			st.activeKeyCount = cnt
		}
	}

	keyCounts := make(map[string]int)
	for _, f := range eval.FactsOfKind(FactKindCloudIAMAccessKey) {
		active, _ := boolVal(f.Data, "active")
		if !active {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		accountID := strings.TrimSpace(strVal(f.Data, "account_id"))
		if provider == "" || accountID == "" {
			continue
		}
		st := ensureAcct(f.TargetID, provider, accountID)
		keyCounts[provider+"|"+accountID]++
		if sts, ok := boolVal(f.Data, "sts_oidc_enabled"); ok && sts {
			st.stsOIDCEnabled = true
		}
		if priv, _ := boolVal(f.Data, "privileged"); priv {
			st.hasPrivKey = true
		}
	}
	for k, cnt := range keyCounts {
		if cnt > byAccount[k].activeKeyCount {
			byAccount[k].activeKeyCount = cnt
		}
	}

	sort.Strings(order)
	for _, k := range order {
		st := byAccount[k]
		if st.stsOIDCEnabled || st.activeKeyCount <= 0 {
			continue
		}
		severity := core.RiskMedium
		impact := core.ImpactServiceCompromise
		if st.hasPrivKey {
			severity = core.RiskHigh
			impact = core.ImpactDataExposure
		}

		var cmd string
		if st.provider == "gcp" {
			cmd = fmt.Sprintf("gcloud iam workload-identity-pools create kyuu-cicd-pool --project=%s --location=global", st.accountID)
		} else {
			cmd = "aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com"
		}
		plan := core.RemediationPlan{
			TemplateID: TemplateCloudEnableSTSOIDC,
			Params: map[string]string{
				"provider":   st.provider,
				"account_id": st.accountID,
			},
			Commands: []string{cmd},
			Notes:    fmt.Sprintf("Configure OIDC or Workload Identity federation in %s account %s to replace %d static IAM keys.", strings.ToUpper(st.provider), st.accountID, st.activeKeyCount),
		}

		assetID := fmt.Sprintf("%s:%s:iam_federation", st.provider, st.accountID)
		finding := core.Finding{
			RuleID:   RuleCloudIAMMissingSTSOIDC,
			Module:   ModuleCloudZeroTrust,
			Title:    fmt.Sprintf("Static IAM keys without OIDC federation · %s %s", strings.ToUpper(st.provider), st.accountID),
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "cloud_account",
				ID:       assetID,
				Name:     st.accountID,
				Host:     st.targetID,
				Location: st.provider + "/" + st.accountID,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"cloud_iam"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("%s account %s relies on %d active static IAM keys without STS or OIDC short-lived credential federation. %s",
				strings.ToUpper(st.provider), st.accountID, st.activeKeyCount, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":                string(core.LawZT01),
			"provider":              st.provider,
			"account_id":            st.accountID,
			"sts_oidc_enabled":      false,
			"long_lived_keys_count": st.activeKeyCount,
			"privileged_keys":       st.hasPrivKey,
		})
		finding.EnsureFingerprint(st.provider + ":" + st.accountID)
		findings = append(findings, finding)
	}

	return findings, nil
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

func evaluateUnrestrictedCloudMgmtPorts(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	type sgAgg struct {
		targetID     string
		provider     string
		accountID    string
		firewallID   string
		firewallName string
		cidrs        []string
		ports        []int
		services     []string
		allPorts     bool
		hasCritical  bool
		attached     []string
	}
	grouped := make(map[string]*sgAgg)
	var order []string

	for _, f := range eval.FactsOfKind(FactKindCloudFirewallRule) {
		dir := strings.ToLower(strings.TrimSpace(strVal(f.Data, "direction")))
		if dir != "inbound" && dir != "in" && dir != "ingress" {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(strVal(f.Data, "action")))
		if action != "" && action != "allow" && action != "accept" {
			continue
		}
		cidr := strings.TrimSpace(strVal(f.Data, "cidr"))
		openWorld, hasOpen := boolVal(f.Data, "open_to_world")
		if (!hasOpen || !openWorld) && !IsWorldOpenCIDR(cidr) {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(strVal(f.Data, "protocol")))
		if proto != "tcp" && proto != "all" && proto != "-1" && proto != "" {
			continue
		}

		fromPort, ok1 := intVal(f.Data, "from_port")
		toPort, ok2 := intVal(f.Data, "to_port")
		if !ok1 || !ok2 {
			fromPort, toPort = 0, 65535
		}

		var matchedPorts []int
		var matchedServices []string
		hasCrit := false
		isAllPorts := fromPort <= 1 && toPort >= 65535
		if isAllPorts {
			hasCrit = true
		}

		for _, mp := range monitoredMgmtPorts {
			if mp.Port >= fromPort && mp.Port <= toPort {
				matchedPorts = append(matchedPorts, mp.Port)
				matchedServices = append(matchedServices, fmt.Sprintf("%s (%d)", mp.Service, mp.Port))
				if mp.Category == "database" || mp.Category == "control_plane" {
					hasCrit = true
				}
			}
		}
		if len(matchedPorts) == 0 && !isAllPorts {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		accountID := strings.TrimSpace(strVal(f.Data, "account_id"))
		fwID := strings.TrimSpace(strVal(f.Data, "firewall_id"))
		fwName := strings.TrimSpace(strVal(f.Data, "firewall_name"))
		if fwName == "" {
			fwName = fwID
		}

		gk := provider + "|" + accountID + "|" + fwID
		agg, exists := grouped[gk]
		if !exists {
			agg = &sgAgg{
				targetID:     f.TargetID,
				provider:     provider,
				accountID:    accountID,
				firewallID:   fwID,
				firewallName: fwName,
			}
			grouped[gk] = agg
			order = append(order, gk)
		}
		agg.cidrs = mergeUniqueStrings(agg.cidrs, []string{cidr})
		agg.services = mergeUniqueStrings(agg.services, matchedServices)
		agg.attached = mergeUniqueStrings(agg.attached, strSliceVal(f.Data, "attached_targets"))
		for _, p := range matchedPorts {
			if !containsInt(agg.ports, p) {
				agg.ports = append(agg.ports, p)
			}
		}
		if isAllPorts {
			agg.allPorts = true
		}
		if hasCrit {
			agg.hasCritical = true
		}
	}

	sort.Strings(order)
	for _, gk := range order {
		agg := grouped[gk]
		sort.Ints(agg.ports)

		severity := core.RiskHigh
		impact := core.ImpactServiceCompromise
		if agg.hasCritical {
			severity = core.RiskCritical
			impact = core.ImpactDataExposure
		}

		portSummary := formatPortListSummary(agg.ports, agg.allPorts)
		cidrSummary := strings.Join(agg.cidrs, ", ")
		remediationCmd := buildCloudSGIngressCommand(agg.provider, agg.firewallID, agg.ports, agg.cidrs, agg.allPorts)

		plan := core.RemediationPlan{
			TemplateID: TemplateCloudRestrictSGIngress,
			Params: map[string]string{
				"provider":      agg.provider,
				"firewall_id":   agg.firewallID,
				"firewall_name": agg.firewallName,
				"cidr":          cidrSummary,
				"ports":         portSummary,
			},
			Commands: []string{remediationCmd},
			Notes:    fmt.Sprintf("Revoke %s ingress on %s firewall %s (%s) for %s and isolate management ports via Tailscale, WireGuard, or Cloudflare Tunnel.", cidrSummary, strings.ToUpper(agg.provider), agg.firewallName, agg.firewallID, portSummary),
		}

		title := fmt.Sprintf("%s firewall %s open to %s (%s)", strings.ToUpper(agg.provider), agg.firewallName, agg.cidrs[0], portSummary)
		if len(title) > 72 {
			title = fmt.Sprintf("%s firewall %s open (%s)", strings.ToUpper(agg.provider), agg.firewallID, portSummary)
		}

		assetID := fmt.Sprintf("%s:%s:firewall:%s", agg.provider, agg.accountID, agg.firewallID)
		finding := core.Finding{
			RuleID:   RuleCloudSGUnrestrictedMgmtPort,
			Module:   ModuleCloudZeroTrust,
			Title:    title,
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "cloud_firewall",
				ID:       assetID,
				Name:     agg.firewallName,
				Host:     agg.targetID,
				Location: fmt.Sprintf("%s/%s/%s", agg.provider, agg.accountID, agg.firewallID),
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"cloud_firewall"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("%s security group or firewall %s (%s) allows inbound %s to management plane ports (%s). %s",
				strings.ToUpper(agg.provider), agg.firewallName, agg.firewallID, cidrSummary, portSummary, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":           string(core.LawZT02),
			"provider":         agg.provider,
			"account_id":       agg.accountID,
			"firewall_id":      agg.firewallID,
			"firewall_name":    agg.firewallName,
			"cidrs":            agg.cidrs,
			"exposed_ports":    agg.ports,
			"exposed_services": agg.services,
			"all_ports":        agg.allPorts,
			"attached_targets": agg.attached,
		})
		finding.EnsureFingerprint(gk + ":" + portSummary)
		findings = append(findings, finding)
	}

	return findings, nil
}

func buildCloudSGIngressCommand(provider, fwID string, ports []int, cidrs []string, allPorts bool) string {
	cidr := "0.0.0.0/0"
	if len(cidrs) > 0 {
		cidr = cidrs[0]
	}
	port := 22
	if len(ports) > 0 {
		port = ports[0]
	}
	switch provider {
	case "aws":
		if allPorts {
			return fmt.Sprintf("aws ec2 revoke-security-group-ingress --group-id %s --protocol -1 --cidr %s", fwID, cidr)
		}
		return fmt.Sprintf("aws ec2 revoke-security-group-ingress --group-id %s --protocol tcp --port %d --cidr %s", fwID, port, cidr)
	case "gcp":
		return fmt.Sprintf("gcloud compute firewall-rules update %s --source-ranges=10.0.0.0/8", fwID)
	case "hetzner":
		return fmt.Sprintf("hcloud firewall delete-rule %s --direction in --protocol tcp --port %d --source-ips %s", fwID, port, cidr)
	case "digitalocean":
		return fmt.Sprintf("doctl compute firewall remove-rules %s --inbound-rules protocol:tcp,ports:%d,address:%s", fwID, port, cidr)
	case "vultr":
		return fmt.Sprintf("vultr-cli firewall rule list %s", fwID)
	default:
		return fmt.Sprintf("# Revoke %s ingress on firewall %s", cidr, fwID)
	}
}

func evaluateUnrestrictedCloudEgress(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindCloudFirewallRule) {
		dir := strings.ToLower(strings.TrimSpace(strVal(f.Data, "direction")))
		if dir != "outbound" && dir != "out" && dir != "egress" {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(strVal(f.Data, "action")))
		if action != "" && action != "allow" && action != "accept" {
			continue
		}
		cidr := strings.TrimSpace(strVal(f.Data, "cidr"))
		openWorld, hasOpen := boolVal(f.Data, "open_to_world")
		if (!hasOpen || !openWorld) && !IsWorldOpenCIDR(cidr) {
			continue
		}
		fromPort, ok1 := intVal(f.Data, "from_port")
		toPort, ok2 := intVal(f.Data, "to_port")
		if ok1 && ok2 && !(fromPort <= 1 && toPort >= 65535) {
			continue
		}
		attached := strSliceVal(f.Data, "attached_targets")
		if len(attached) == 0 {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		accountID := strings.TrimSpace(strVal(f.Data, "account_id"))
		fwID := strings.TrimSpace(strVal(f.Data, "firewall_id"))
		fwName := strings.TrimSpace(strVal(f.Data, "firewall_name"))
		if fwName == "" {
			fwName = fwID
		}

		dedup := provider + "|" + accountID + "|" + fwID
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		plan := core.RemediationPlan{
			TemplateID: TemplateCloudRestrictSGEgress,
			Params: map[string]string{
				"provider":      provider,
				"firewall_id":   fwID,
				"firewall_name": fwName,
			},
			Commands: []string{
				fmt.Sprintf("# Restrict allow-all egress (%s) on %s firewall %s to required ports (53, 80, 443)", cidr, provider, fwID),
			},
			Notes: fmt.Sprintf("Replace allow-all outbound %s rule on %s firewall %s (%s) with an explicit destination port and CIDR allowlist.", cidr, strings.ToUpper(provider), fwName, fwID),
		}

		assetID := fmt.Sprintf("%s:%s:firewall_egress:%s", provider, accountID, fwID)
		finding := core.Finding{
			RuleID:   RuleCloudSGUnrestrictedEgress,
			Module:   ModuleCloudEgress,
			Title:    fmt.Sprintf("Unrestricted outbound 0.0.0.0/0 · %s %s", strings.ToUpper(provider), fwName),
			Severity: core.RiskMedium,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "cloud_firewall",
				ID:       assetID,
				Name:     fwName,
				Host:     f.TargetID,
				Location: fmt.Sprintf("%s/%s/%s", provider, accountID, fwID),
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachInternalOnly,
				Sources: []string{"cloud_firewall"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("%s firewall %s (%s) attached to %d workloads permits unrestricted outbound traffic (%s all ports). %s",
				strings.ToUpper(provider), fwName, fwID, len(attached), cidr, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"provider":         provider,
			"account_id":       accountID,
			"firewall_id":      fwID,
			"firewall_name":    fwName,
			"cidr":             cidr,
			"direction":        "outbound",
			"attached_targets": attached,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func formatPortListSummary(ports []int, allPorts bool) string {
	if allPorts && len(ports) > 4 {
		return "all ports"
	}
	if len(ports) == 0 {
		return "all ports"
	}
	strs := make([]string, 0, len(ports))
	for _, p := range ports {
		strs = append(strs, strconv.Itoa(p))
	}
	if allPorts {
		return "all ports incl. " + strings.Join(strs, ",")
	}
	return "TCP " + strings.Join(strs, ",")
}

func containsInt(slice []int, target int) bool {
	for _, v := range slice {
		if v == target {
			return true
		}
	}
	return false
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
