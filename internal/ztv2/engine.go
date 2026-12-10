package ztv2

import (
	"context"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

const (
	// ModuleID is the canonical Module 4 Zero Trust identifier.
	ModuleID = zerotrust.ModuleID

	// NotAssessedLabel is the strict copy for unassessed laws (zero explanatory excuse).
	NotAssessedLabel = zerotrust.NotAssessedLabel

	// RuleZT02CloudflareMgmtOrigin flags Cloudflare DNS records exposing management/DB origins without Tunnel/Access isolation.
	RuleZT02CloudflareMgmtOrigin = "zt02.cloudflare_unprotected_mgmt"

	// TemplateZT02CloudflareTunnel is the deterministic remediation template for exposed Cloudflare management DNS records.
	TemplateZT02CloudflareTunnel = "ZT-02/cloudflare-tunnel-access"
)

// DefaultRules returns the complete v0.1 + v0.2 + v0.3 Zero Trust ruleset (ZT-02, ZT-04, ZT-05, ZT-06).
func DefaultRules() []core.Rule {
	rules := append([]core.Rule{}, zerotrust.DefaultRules()...)
	rules = append(rules,
		core.RuleFunc{
			RuleID:     RuleZT02CloudflareMgmtOrigin,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateCloudflareMgmtExposure(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT04EastWestUnsegmented,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateZT04EastWestRules(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT05UnauthAdminRoute,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateZT05UnauthenticatedRoutes(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT05MissingTokenExpiry,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateZT05MissingTokenExpiration(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT05MissingRateLimit,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateZT05MissingRateLimits(eval)
			},
		},
	)
	return rules
}

// BuiltinTemplates returns deterministic RemediationTemplate plugins for v0.2/v0.3 Zero Trust laws.
func BuiltinTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		core.StaticRemediationTemplate{
			TemplateID: TemplateZT02CloudflareTunnel,
			CommandPatterns: []string{
				"cloudflared tunnel route dns kyuu-mgmt {{hostname}}",
			},
			NotesPattern: "Remove direct origin DNS exposure for {{hostname}} and route management access through Cloudflare Tunnel with Cloudflare Access MFA.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateZT04SegmentNetwork,
			CommandPatterns: []string{
				"sudo ufw deny in from any to any port {{target_port}} proto tcp",
			},
			NotesPattern: "Segment internal east-west traffic so {{service}} ({{target_host}}:{{target_port}}) only accepts connections from authorized application peers.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateZT05AddRouteAuth,
			CommandPatterns: []string{
				"# Add forward_auth / OAuth2-Proxy / basic_auth middleware to {{proxy_kind}} route {{route}} in {{config_path}}",
			},
			NotesPattern: "Protect internal/admin route {{route}} in {{config_path}} with authentication middleware.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateZT05EnforceTokenTTL,
			CommandPatterns: []string{
				"# Set bounded exp / TTL on {{subject}} in {{config_path}}",
			},
			NotesPattern: "Enforce finite expiration (exp / TTL) on JWTs and API keys defined in {{config_path}}.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateZT05EnableRateLimit,
			CommandPatterns: []string{
				"# Enable rate-limiting middleware in {{config_path}}",
			},
			NotesPattern: "Configure request rate-limiting middleware for public API and login routes in {{config_path}}.",
		},
	}
}

// RegisterAll registers all v0.1..v0.3 Zero Trust rules and remediation templates into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("ztv2: nil registry")
	}
	if err := remediation.RegisterAll(reg); err != nil {
		return err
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

// EvaluateAllLaws deterministically evaluates all 6 Zero Trust laws (ZT-01..ZT-06):
//   - ZT-01: Host/repo static secrets + v0.3 cloud IAM key age (>90d) + STS/OIDC short-lived federation
//     (Partial when only host/repo data is present; Full when cloud IAM data is present).
//   - ZT-02: Public management plane across host sockets, Cloudflare DNS/proxy facts, cloud security groups,
//     and K3s LoadBalancer/NodePort services (suppressing Tailscale, WireGuard, Cloudflare Tunnel).
//   - ZT-03: GitHub/GitLab Org admin 2FA (v0.2 Partial) + cloud console & Workspace/Entra/Okta privileged MFA (v0.3 Full);
//     not_assessed when no org/cloud/IdP facts exist.
//   - ZT-04: Opt-in passive TCP-handshake-only east-west segmentation; not_assessed when disabled/absent.
//   - ZT-05: Strictly static proxy/K8s-Ingress route auth + JWT/API-key TTL & rate-limit config/code inspection;
//     not_assessed when no static ZT-05 or K8s Ingress facts exist.
//   - ZT-06: Host Docker containers + K3s/Kubernetes runtime least privilege.
//
// Backward Compatibility: Given ONLY the v0.1 3-host golden set facts & findings, EvaluateAllLaws yields
// the exact "55/100 · 3/6" (ZT-01=65, ZT-02=50, ZT-06=50; ZT-03..05 "Not assessed").
func EvaluateAllLaws(ctx context.Context, eval core.EvalContext, findings []core.Finding) core.ZeroTrustScore {
	laws := core.DefaultZeroTrustLaws()
	for i := range laws {
		if laws[i].Status == core.ZTNotAssessed {
			laws[i].Summary = NotAssessedLabel
		}
	}
	if len(eval.Facts) == 0 && len(findings) == 0 {
		return core.CalculateZeroTrustScore(laws)
	}

	mergedFindings := enrichFindingsFromFacts(ctx, eval, findings)

	var (
		zt01Findings []core.Finding
		zt02Findings []core.Finding
		zt03Findings []core.Finding
		zt04Findings []core.Finding
		zt05Findings []core.Finding
		zt06Findings []core.Finding
	)

	for _, f := range mergedFindings {
		if f.Status != "" && !f.Status.IsActive() {
			continue
		}
		switch classifyFindingLaw(f) {
		case core.LawZT01:
			zt01Findings = append(zt01Findings, f)
		case core.LawZT02:
			zt02Findings = append(zt02Findings, f)
		case core.LawZT03:
			zt03Findings = append(zt03Findings, f)
		case core.LawZT04:
			zt04Findings = append(zt04Findings, f)
		case core.LawZT05:
			zt05Findings = append(zt05Findings, f)
		case core.LawZT06:
			zt06Findings = append(zt06Findings, f)
		}
	}

	assessments := []core.ZeroTrustLawAssessment{
		assessLawZT01(eval, zt01Findings),
		assessLawZT02(eval, zt02Findings),
		assessLawZT03(eval, zt03Findings),
		assessLawZT04(eval, zt04Findings),
		assessLawZT05(eval, zt05Findings),
		assessLawZT06(eval, zt06Findings),
	}

	return core.CalculateZeroTrustScore(assessments)
}

func enrichFindingsFromFacts(ctx context.Context, eval core.EvalContext, existing []core.Finding) []core.Finding {
	out := make([]core.Finding, 0, len(existing)+16)
	seenByRuleAsset := make(map[string]bool, len(existing))
	for _, f := range existing {
		out = append(out, f)
		seenByRuleAsset[f.RuleID+"|"+f.Asset.ID] = true
	}

	// Supplementally evaluate v0.2/v0.3 rules when relevant facts are present in eval
	// so callers need not manually pre-run every v0.2/v0.3 rule before calling EvaluateAllLaws.
	var supplementalRules []core.Rule
	if hasAnyFactKind(eval, cloud.FactKindCloudIAMAccessKey, cloud.FactKindCloudIAMFederation, cloud.FactKindCloudIAMUser,
		cloud.FactKindCloudFirewallRule, cloud.FactKindOrgMember, cloud.FactKindIdPUser) {
		supplementalRules = append(supplementalRules, cloud.DefaultRules()...)
	}
	if hasAnyFactKind(eval, k8s.FactKindK8sPod, k8s.FactKindK8sWorkload, k8s.FactKindK8sService) {
		supplementalRules = append(supplementalRules, k8s.DefaultRules()...)
	}
	if hasAnyFactKind(eval, FactKindZT04EastWestProbe, FactKindZT05RouteAuth, FactKindZT05AuthPolicy, k8s.FactKindK8sIngress) ||
		len(collectCloudflareDNSFacts(eval)) > 0 {
		supplementalRules = append(supplementalRules, DefaultRules()...)
	}

	for _, r := range supplementalRules {
		// Never re-run v0.1 host rules if host findings were already supplied, unless zero findings were passed.
		if len(existing) > 0 && isV01HostRule(r.ID()) {
			continue
		}
		fs, err := r.Evaluate(ctx, eval)
		if err != nil {
			continue
		}
		for _, f := range fs {
			k := f.RuleID + "|" + f.Asset.ID
			if seenByRuleAsset[k] {
				continue
			}
			seenByRuleAsset[k] = true
			out = append(out, f)
		}
	}
	return out
}

func isV01HostRule(ruleID string) bool {
	switch ruleID {
	case zerotrust.RuleZT02PublicDatabase,
		zerotrust.RuleZT02PublicSSH,
		zerotrust.RuleZT02PublicManagementPanel,
		zerotrust.RuleZT02AIServiceConfig,
		zerotrust.RuleZT06ContainerPrivilege:
		return true
	default:
		return false
	}
}

func classifyFindingLaw(f core.Finding) core.ZeroTrustLawID {
	if explicit := core.ZeroTrustLawID(strVal(f.Evidence, "zt_law")); explicit != "" {
		switch explicit {
		case core.LawZT01, core.LawZT02, core.LawZT03, core.LawZT04, core.LawZT05, core.LawZT06:
			return explicit
		}
	}
	switch {
	case f.Module == "module-2-secrets" || strings.HasPrefix(f.RuleID, "secrets.") ||
		f.RuleID == cloud.RuleCloudIAMStaleAccessKey || f.RuleID == cloud.RuleCloudIAMMissingSTSOIDC:
		return core.LawZT01
	case strings.HasPrefix(f.RuleID, "zt02.") || f.RuleID == cloud.RuleCloudSGUnrestrictedMgmtPort ||
		f.RuleID == k8s.RuleK8sExposedMgmtService:
		return core.LawZT02
	case strings.HasPrefix(f.RuleID, "zt03.") || f.RuleID == cloud.RuleOrgAdmin2FADisabled ||
		f.RuleID == cloud.RuleCloudIAMPrivilegedMissingMFA || f.RuleID == cloud.RuleIdPPrivilegedMFADisabled:
		return core.LawZT03
	case strings.HasPrefix(f.RuleID, "zt04."):
		return core.LawZT04
	case strings.HasPrefix(f.RuleID, "zt05."):
		return core.LawZT05
	case strings.HasPrefix(f.RuleID, "zt06.") ||
		f.RuleID == k8s.RuleK8sPrivilegedPod ||
		f.RuleID == k8s.RuleK8sRootContainer ||
		f.RuleID == k8s.RuleK8sSensitiveHostPath ||
		f.RuleID == k8s.RuleK8sHostNamespace ||
		f.RuleID == k8s.RuleK8sDangerousCapabilities:
		return core.LawZT06
	default:
		return ""
	}
}

// ============================================================================
// ZT-01: Static Passwords & Long-Lived Keys (Partial host/repo -> Full v0.3 Cloud IAM)
// ============================================================================

func assessLawZT01(eval core.EvalContext, zt01Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Static passwords and long-lived keys"

	cov, partial := zerotrust.CoverageFor(eval, core.LawZT01)
	hasHostOrRepoFacts := core.HasHostInspection(cov)
	hasCloudIAMFacts := hasAnyFactKind(eval, cloud.FactKindCloudIAMAccessKey, cloud.FactKindCloudIAMFederation)

	if !hasHostOrRepoFacts && !hasCloudIAMFacts && len(zt01Findings) == 0 {
		return unassessedLaw(core.LawZT01, name)
	}

	if len(zt01Findings) == 0 {
		score := 100
		if hasCloudIAMFacts {
			return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
				ID:      core.LawZT01,
				Name:    name,
				Status:  core.ZTPass,
				Score:   &score,
				Summary: "No static secrets detected; cloud IAM keys <= 90 d with STS/OIDC enabled",
			}, partial)
		}
		// Only host/repo data present (partial scope).
		return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT01,
			Name:    name,
			Status:  core.ZTPartial,
			Score:   &score,
			Summary: "No static credentials detected on hosts or repositories (partial scope)",
		}, partial)
	}

	score := 100
	ids := make([]string, 0, len(zt01Findings))
	for _, f := range zt01Findings {
		ids = append(ids, findingRefID(f))
		switch {
		case f.RuleID == cloud.RuleCloudIAMStaleAccessKey && f.Severity == core.RiskCritical:
			score -= 25
		case f.Severity == core.RiskCritical || f.Severity == core.RiskHigh:
			score -= 20
		case f.Severity == core.RiskMedium:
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

	summary := fmt.Sprintf("%d static credential or long-lived IAM key findings", len(zt01Findings))
	if !hasCloudIAMFacts {
		summary = fmt.Sprintf("%d static credential findings", len(zt01Findings))
		if len(zt01Findings) == 1 {
			summary = "1 static credential finding"
		}
	}

	return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT01,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}, partial)
}

// ============================================================================
// ZT-02: Public Management Plane Exposure (Host + Cloudflare + Cloud SG + K3s)
// ============================================================================

func assessLawZT02(eval core.EvalContext, zt02Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Public management plane exposure"

	cov, partial := zerotrust.CoverageFor(eval, core.LawZT02)
	hasExposureFacts := hasHostFacts(cov) ||
		hasAnyFactKind(cov, "host.socket", "host.proxy_route", "external.exposure", cloud.FactKindCloudFirewallRule, k8s.FactKindK8sService) ||
		len(collectCloudflareDNSFacts(cov)) > 0

	if !hasExposureFacts && len(zt02Findings) == 0 {
		return unassessedLaw(core.LawZT02, name)
	}

	if len(zt02Findings) == 0 {
		score := 100
		return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT02,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: zerotrust.ZT02PassSummary(eval),
		}, partial)
	}

	// Preserve exact v0.1 scoring parity via zerotrust.EvaluateZeroTrust when only host facts/findings exist
	// (the v0.1 assessment already notes partially collected hosts).
	onlyHostZT02 := !hasAnyFactKind(eval, cloud.FactKindCloudFirewallRule, k8s.FactKindK8sService) &&
		len(collectCloudflareDNSFacts(eval)) == 0
	if onlyHostZT02 {
		v1 := zerotrust.EvaluateZeroTrust(eval, zt02Findings)
		for _, l := range v1.Laws {
			if l.ID == core.LawZT02 {
				return l
			}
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

	return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT02,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}, partial)
}

func collectCloudflareDNSFacts(eval core.EvalContext) []core.Fact {
	var out []core.Fact
	for _, kind := range []string{"cloudflare.dns_record", "cloudflare.record", "cloudflare.exposure", "cf.dns_record"} {
		out = append(out, eval.FactsOfKind(kind)...)
	}
	return out
}

func evaluateCloudflareMgmtExposure(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range collectCloudflareDNSFacts(eval) {
		hostname := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(strVal(f.Data, "name"), strVal(f.Data, "hostname"))))
		recordType := strings.ToUpper(strings.TrimSpace(strVal(f.Data, "type")))
		targetAddr := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(strVal(f.Data, "content"), strVal(f.Data, "target"))))
		if hostname == "" {
			continue
		}
		if recordType != "" && recordType != "A" && recordType != "AAAA" && recordType != "CNAME" {
			continue
		}

		// Suppress records routed over Cloudflare Tunnel, Cloudflare Access, Tailscale, WireGuard, or private RFC1918/loopback IPs.
		tunnel, _ := boolVal(f.Data, "tunnel")
		accessProtected, _ := boolVal(f.Data, "access_protected")
		if tunnel || accessProtected || strings.HasSuffix(targetAddr, ".cfargotunnel.com") || isPrivateOrMeshTarget(targetAddr) {
			continue
		}

		proxied, _ := boolVal(f.Data, "proxied")
		port, _ := intVal(f.Data, "port")
		svcLabel, isCrit, isMgmt := classifyCloudflareMgmtHost(hostname, strVal(f.Data, "service"), port)
		if !isMgmt {
			continue
		}
		// If orange-cloud proxied AND zero-trust Access is configured, we already suppressed above;
		// unproxied (DNS-only) origin IPs or public panels without Access MFA remain exposed.
		dedup := hostname + "|" + targetAddr
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		severity := core.RiskHigh
		impact := core.ImpactServiceCompromise
		if isCrit || !proxied {
			if isCrit {
				severity = core.RiskCritical
				impact = core.ImpactDataExposure
			}
		}

		plan := core.RemediationPlan{
			TemplateID: TemplateZT02CloudflareTunnel,
			Params: map[string]string{
				"hostname": hostname,
			},
			Commands: []string{
				fmt.Sprintf("cloudflared tunnel route dns kyuu-mgmt %s", hostname),
			},
			Notes: fmt.Sprintf("Isolate %s (%s) behind Cloudflare Tunnel and enforce Cloudflare Access identity verification.", hostname, svcLabel),
		}

		targetHost := f.TargetID
		if targetHost == "" {
			targetHost = "cloudflare"
		}
		finding := core.Finding{
			RuleID:   RuleZT02CloudflareMgmtOrigin,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Public management DNS record (%s) · %s", svcLabel, hostname),
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "dns_record",
				ID:       fmt.Sprintf("%s:cf_dns:%s", targetHost, hostname),
				Name:     hostname,
				Host:     targetHost,
				Location: hostname,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"cloudflare_dns"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Cloudflare DNS record %s exposes %s (proxied: %t) without Cloudflare Tunnel or Access protection. %s",
				hostname, svcLabel, proxied, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":   string(core.LawZT02),
			"hostname": hostname,
			"type":     recordType,
			"target":   targetAddr,
			"proxied":  proxied,
			"service":  svcLabel,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Asset.ID < findings[j].Asset.ID
	})
	return findings, nil
}

func isPrivateOrMeshTarget(addr string) bool {
	ip := net.ParseIP(strings.Trim(addr, "[]"))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return false
}

func classifyCloudflareMgmtHost(hostname, explicitSvc string, port int) (label string, isCrit bool, ok bool) {
	comb := strings.ToLower(hostname + " " + explicitSvc)
	switch port {
	case 3306, 5432, 6379, 27017, 6443, 2375:
		return fmt.Sprintf("port %d", port), true, true
	case 22:
		return "SSH", false, true
	}
	for _, sub := range []string{"redis.", "postgres.", "db.", "mysql.", "mongo.", "k8s-api."} {
		if strings.HasPrefix(hostname, sub) {
			return strings.TrimSuffix(sub, "."), true, true
		}
	}
	if ai, ok := core.AIServiceForHostname(hostname); ok {
		return ai.Display, ai.Critical, true
	}
	if ai, ok := core.AIServiceForProcess("", port); ok {
		return ai.Display, ai.Critical, true
	}
	for _, sub := range []string{"ssh.", "bastion.", "portainer.", "coolify.", "dokploy.", "grafana."} {
		if strings.HasPrefix(hostname, sub) || strings.Contains(comb, strings.TrimSuffix(sub, ".")) {
			return strings.TrimSuffix(sub, "."), false, true
		}
	}
	return "", false, false
}

// ============================================================================
// ZT-03: Privileged Account MFA Coverage (v0.2 Org Partial -> v0.3 Cloud/IdP Full)
// ============================================================================

func assessLawZT03(eval core.EvalContext, zt03Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Privileged account MFA coverage"

	orgFacts := eval.FactsOfKind(cloud.FactKindOrgMember)
	cloudUserFacts := eval.FactsOfKind(cloud.FactKindCloudIAMUser)
	idpFacts := eval.FactsOfKind(cloud.FactKindIdPUser)

	if len(orgFacts) == 0 && len(cloudUserFacts) == 0 && len(idpFacts) == 0 && len(zt03Findings) == 0 {
		return unassessedLaw(core.LawZT03, name)
	}

	totalPriv := 0
	mfaCovered := 0

	for _, f := range orgFacts {
		active, hasActive := boolVal(f.Data, "active")
		offboarded, _ := boolVal(f.Data, "offboarded")
		if (hasActive && !active) || offboarded {
			continue
		}
		priv, _ := boolVal(f.Data, "privileged")
		role := strings.ToLower(strVal(f.Data, "role"))
		if !priv && role != "admin" && role != "owner" && role != "maintainer" {
			continue
		}
		totalPriv++
		twoFADisabled, _ := boolVal(f.Data, "two_factor_disabled")
		mfa, hasMFA := boolVal(f.Data, "mfa_enabled")
		if !twoFADisabled && (!hasMFA || mfa) {
			mfaCovered++
		}
	}

	for _, f := range cloudUserFacts {
		active, hasActive := boolVal(f.Data, "active")
		if hasActive && !active {
			continue
		}
		priv, _ := boolVal(f.Data, "privileged")
		console, _ := boolVal(f.Data, "console_access")
		if !priv || !console {
			continue
		}
		totalPriv++
		if mfa, _ := boolVal(f.Data, "mfa_enabled"); mfa {
			mfaCovered++
		}
	}

	for _, f := range idpFacts {
		if off, _ := boolVal(f.Data, "offboarded"); off {
			continue
		}
		if priv, _ := boolVal(f.Data, "privileged"); !priv {
			continue
		}
		totalPriv++
		if mfa, _ := boolVal(f.Data, "mfa_enabled"); mfa {
			mfaCovered++
		}
	}

	ids := make([]string, 0, len(zt03Findings))
	for _, f := range zt03Findings {
		ids = append(ids, findingRefID(f))
	}

	hasV03CloudOrIdP := len(cloudUserFacts) > 0 || len(idpFacts) > 0

	var score int
	if totalPriv > 0 {
		score = int(math.Round(float64(mfaCovered) / float64(totalPriv) * 100))
	} else if len(zt03Findings) == 0 {
		score = 100
	} else {
		score = 100 - 35*len(zt03Findings)
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	var status core.ZeroTrustStatus
	switch {
	case score == 0:
		status = core.ZTFail
	case score == 100 && len(zt03Findings) == 0 && hasV03CloudOrIdP:
		status = core.ZTPass
	default:
		// Either <100% MFA coverage OR v0.2 partial scope (Org 2FA only without Cloud/IdP MFA facts).
		status = core.ZTPartial
	}

	summary := fmt.Sprintf("%d of %d privileged accounts enforce MFA", mfaCovered, totalPriv)
	if totalPriv == 0 && len(zt03Findings) == 0 {
		summary = "No unguarded privileged accounts detected"
	}
	if !hasV03CloudOrIdP {
		summary += " (partial scope: org 2FA)"
	}

	return core.ZeroTrustLawAssessment{
		ID:         core.LawZT03,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}
}

// ============================================================================
// ZT-04: East-West Default Trust (Opt-In Passive TCP Handshake Only)
// ============================================================================

func assessLawZT04(eval core.EvalContext, zt04Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "East-west default trust"

	probeFacts := eval.FactsOfKind(FactKindZT04EastWestProbe)
	if len(probeFacts) == 0 && len(zt04Findings) == 0 {
		return unassessedLaw(core.LawZT04, name)
	}

	ids := make([]string, 0, len(zt04Findings))
	for _, f := range zt04Findings {
		ids = append(ids, findingRefID(f))
	}

	if len(probeFacts) > 0 {
		total := len(probeFacts)
		segmented := 0
		for _, pf := range probeFacts {
			reachable, _ := boolVal(pf.Data, "reachable")
			if !reachable {
				segmented++
			}
		}
		score := int(math.Round(float64(segmented) / float64(total) * 100))
		status := core.ZTPartial
		if segmented == total && len(zt04Findings) == 0 {
			score = 100
			status = core.ZTPass
		} else if segmented == 0 || score <= 0 {
			score = 0
			status = core.ZTFail
		}
		return core.ZeroTrustLawAssessment{
			ID:         core.LawZT04,
			Name:       name,
			Status:     status,
			Score:      &score,
			FindingIDs: ids,
			Summary:    fmt.Sprintf("%d of %d probed internal endpoints segmented from edge/test nodes", segmented, total),
		}
	}

	score := 100 - 35*len(zt04Findings)
	if score < 0 {
		score = 0
	}
	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}
	return core.ZeroTrustLawAssessment{
		ID:         core.LawZT04,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    fmt.Sprintf("%d unsegmented east-west endpoints reachable", len(zt04Findings)),
	}
}

// ============================================================================
// ZT-05: Session & Endpoint Authentication (100% Static Config & Code Only)
// ============================================================================

func assessLawZT05(eval core.EvalContext, zt05Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Session and endpoint authentication"

	cov, partial := zerotrust.CoverageFor(eval, core.LawZT05)
	hasStaticZT05Facts := hasAnyFactKind(cov, FactKindZT05RouteAuth, FactKindZT05AuthPolicy, k8s.FactKindK8sIngress)
	if !hasStaticZT05Facts && len(zt05Findings) == 0 {
		return unassessedLaw(core.LawZT05, name)
	}

	if len(zt05Findings) == 0 {
		score := 100
		return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT05,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: "All inspected routes enforce auth, token expiration, and rate limiting",
		}, partial)
	}

	score := 100
	ids := make([]string, 0, len(zt05Findings))
	for _, f := range zt05Findings {
		ids = append(ids, findingRefID(f))
		switch f.RuleID {
		case RuleZT05UnauthAdminRoute:
			if f.Severity == core.RiskCritical {
				score -= 35
			} else {
				score -= 25
			}
		case RuleZT05MissingTokenExpiry:
			score -= 20
		case RuleZT05MissingRateLimit:
			score -= 15
		default:
			score -= 20
		}
	}
	if score < 0 {
		score = 0
	}

	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}

	return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT05,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    fmt.Sprintf("%d session and endpoint authentication findings", len(zt05Findings)),
	}, partial)
}

// ============================================================================
// ZT-06: Container & Runtime Least Privilege (Docker + K3s / Kubernetes)
// ============================================================================

func assessLawZT06(eval core.EvalContext, zt06Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Container and runtime least privilege"

	hasK8sRuntime := hasAnyFactKind(eval, k8s.FactKindK8sPod, k8s.FactKindK8sWorkload)
	if !hasK8sRuntime {
		if !core.HasContainerInventory(eval) && len(zt06Findings) == 0 {
			return unassessedLaw(core.LawZT06, name)
		}
		// Exact parity with v0.1 container least-privilege scoring when no K8s facts exist (the v0.1
		// assessment already leaves out and notes partially collected hosts).
		v1 := zerotrust.EvaluateZeroTrust(eval, zt06Findings)
		for _, l := range v1.Laws {
			if l.ID == core.LawZT06 {
				return l
			}
		}
	}
	_, partial := zerotrust.CoverageFor(eval, core.LawZT06)
	return zerotrust.WithPartialHosts(assessRuntimeUnitsZT06(eval, zt06Findings), partial)
}

// assessRuntimeUnitsZT06 scores Docker containers and non-system K3s / Kubernetes pods and workloads.
func assessRuntimeUnitsZT06(eval core.EvalContext, zt06Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Container and runtime least privilege"

	totalUnits := 0
	compliantUnits := 0

	// 1. Docker runtime containers
	seenContainers := make(map[string]bool)
	for _, cf := range eval.FactsOfKind("container.runtime") {
		cName := strings.TrimPrefix(strings.TrimSpace(strVal(cf.Data, "name")), "/")
		if cf.TargetID == "" || cName == "" || seenContainers[cf.TargetID+"|"+cName] {
			continue
		}
		seenContainers[cf.TargetID+"|"+cName] = true
		totalUnits++
		priv, _ := boolVal(cf.Data, "privileged")
		sock, _ := boolVal(cf.Data, "docker_sock_mounted")
		user := strings.ToLower(strings.TrimSpace(strVal(cf.Data, "user")))
		runRoot, hasRoot := boolVal(cf.Data, "running_as_root")
		if !hasRoot {
			runRoot = user == "" || user == "0" || user == "root" || strings.HasPrefix(user, "0:") || strings.HasPrefix(user, "root:")
		}
		mounts := strSliceVal(cf.Data, "sensitive_host_mounts")
		caps := strSliceVal(cf.Data, "dangerous_caps")
		if !priv && !sock && !runRoot && len(mounts) == 0 && len(caps) == 0 {
			compliantUnits++
		}
	}

	// 2. Non-system K3s / Kubernetes pods (and standalone workloads with zero pods)
	coveredWorkloads := make(map[string]bool)
	for _, pf := range eval.FactsOfKind(k8s.FactKindK8sPod) {
		ns := strings.TrimSpace(strVal(pf.Data, "namespace"))
		sysNS, _ := boolVal(pf.Data, "is_system_namespace")
		if sysNS || k8s.IsSystemNamespace(ns) {
			continue
		}
		cluster := strings.TrimSpace(strVal(pf.Data, "cluster"))
		if wl := strings.TrimSpace(strVal(pf.Data, "workload_name")); wl != "" {
			coveredWorkloads[cluster+"|"+ns+"|"+wl] = true
		}
		totalUnits++
		if isK8sUnitCompliant(pf.Data) {
			compliantUnits++
		}
	}
	for _, wf := range eval.FactsOfKind(k8s.FactKindK8sWorkload) {
		ns := strings.TrimSpace(strVal(wf.Data, "namespace"))
		sysNS, _ := boolVal(wf.Data, "is_system_namespace")
		if sysNS || k8s.IsSystemNamespace(ns) {
			continue
		}
		cluster := strings.TrimSpace(strVal(wf.Data, "cluster"))
		wName := strings.TrimSpace(strVal(wf.Data, "name"))
		if coveredWorkloads[cluster+"|"+ns+"|"+wName] {
			continue
		}
		totalUnits++
		if isK8sUnitCompliant(wf.Data) {
			compliantUnits++
		}
	}

	ids := make([]string, 0, len(zt06Findings))
	for _, f := range zt06Findings {
		ids = append(ids, findingRefID(f))
	}

	if totalUnits > 0 {
		score := int(math.Round(float64(compliantUnits) / float64(totalUnits) * 100))
		if compliantUnits == totalUnits && len(zt06Findings) == 0 {
			score = 100
			return core.ZeroTrustLawAssessment{
				ID:      core.LawZT06,
				Name:    name,
				Status:  core.ZTPass,
				Score:   &score,
				Summary: fmt.Sprintf("%d of %d containers and pods meet least-privilege baseline", compliantUnits, totalUnits),
			}
		}
		if compliantUnits == 0 || score <= 0 {
			score = 0
			return core.ZeroTrustLawAssessment{
				ID:         core.LawZT06,
				Name:       name,
				Status:     core.ZTFail,
				Score:      &score,
				FindingIDs: ids,
				Summary:    fmt.Sprintf("0 of %d containers and pods meet least-privilege baseline", totalUnits),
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
			Summary:    fmt.Sprintf("%d of %d containers and pods meet least-privilege baseline", compliantUnits, totalUnits),
		}
	}

	if len(zt06Findings) == 0 {
		score := 100
		return core.ZeroTrustLawAssessment{
			ID:      core.LawZT06,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: "No privileged containers or pods detected",
		}
	}

	score := 100 - 30*len(zt06Findings)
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
		Summary:    fmt.Sprintf("%d least-privilege findings", len(zt06Findings)),
	}
}

func isK8sUnitCompliant(data map[string]any) bool {
	hostNet, _ := boolVal(data, "host_network")
	hostPID, _ := boolVal(data, "host_pid")
	hostIPC, _ := boolVal(data, "host_ipc")
	if hostNet || hostPID || hostIPC {
		return false
	}
	if len(strSliceVal(data, "privileged_containers")) > 0 {
		return false
	}
	if len(strSliceVal(data, "root_containers")) > 0 {
		return false
	}
	if len(strSliceVal(data, "sensitive_host_paths")) > 0 {
		return false
	}
	for _, hp := range strSliceVal(data, "host_paths") {
		if k8s.IsSensitiveK8sHostPath(hp) {
			return false
		}
	}
	if len(strSliceVal(data, "dangerous_caps")) > 0 {
		return false
	}
	return true
}

func unassessedLaw(id core.ZeroTrustLawID, name string) core.ZeroTrustLawAssessment {
	return core.ZeroTrustLawAssessment{
		ID:      id,
		Name:    name,
		Status:  core.ZTNotAssessed,
		Score:   nil,
		Summary: NotAssessedLabel,
	}
}

// hasHostFacts reports whether an inside host inspection ran. L0 external recon also emits host.meta and
// host.socket, so facts observed from outside the target are excluded.
func hasHostFacts(eval core.EvalContext) bool {
	return core.HasInternalFacts(eval, "host.meta", "host.user", "host.socket", "container.runtime")
}

func hasAnyFactKind(eval core.EvalContext, kinds ...string) bool {
	for _, k := range kinds {
		if len(eval.FactsOfKind(k)) > 0 {
			return true
		}
	}
	return false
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
