package ztv2

import (
	"context"
	"fmt"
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
// the exact "47/100 · 3/6" (ZT-01=65, ZT-02=25, ZT-06=50; ZT-03..05 "Not assessed").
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

	suppressedFindings := zerotrust.CollectSuppressedFindings(findings)
	mergedFindings := enrichFindingsFromFacts(ctx, eval, findings)
	activeFindings := zerotrust.DedupeScoringFindings(mergedFindings)

	var (
		zt01Findings   []core.Finding
		zt02Findings   []core.Finding
		zt03Findings   []core.Finding
		zt04Findings   []core.Finding
		zt05Findings   []core.Finding
		zt06Findings   []core.Finding
		suppressedZT03 []core.Finding
		suppressedZT04 []core.Finding
		suppressedZT06 []core.Finding
	)

	for _, f := range activeFindings {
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
	for _, f := range suppressedFindings {
		switch classifyFindingLaw(f) {
		case core.LawZT03:
			suppressedZT03 = append(suppressedZT03, f)
		case core.LawZT04:
			suppressedZT04 = append(suppressedZT04, f)
		case core.LawZT06:
			suppressedZT06 = append(suppressedZT06, f)
		}
	}

	assessments := []core.ZeroTrustLawAssessment{
		assessLawZT01(eval, zt01Findings),
		assessLawZT02(eval, zt02Findings),
		assessLawZT03(eval, zt03Findings, suppressedZT03),
		assessLawZT04(eval, zt04Findings, suppressedZT04),
		assessLawZT05(eval, zt05Findings),
		assessLawZT06(eval, zt06Findings, suppressedZT06),
	}

	return core.CalculateZeroTrustScore(assessments)
}

func enrichFindingsFromFacts(ctx context.Context, eval core.EvalContext, existing []core.Finding) []core.Finding {
	out := make([]core.Finding, 0, len(existing)+16)
	seenExisting := make(map[string]bool, len(existing))
	seenByRuleAsset := make(map[string]bool, len(existing))
	for _, f := range existing {
		if k := existingFindingKey(f); k != "" {
			if seenExisting[k] {
				continue
			}
			seenExisting[k] = true
		}
		out = append(out, f)
		if f.RuleID != "" && f.Asset.ID != "" && (f.Status == "" || f.Status.IsActive() || f.Status.IsSuppressed()) {
			seenByRuleAsset[f.RuleID+"|"+f.Asset.ID] = true
		}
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
	if hasAnyFactKind(eval, FactKindZT04EastWestProbe, FactKindZT05RouteAuth, FactKindZT05AuthPolicy, k8s.FactKindK8sIngress,
		core.FactKindL0TLSIPCertLeak, core.FactKindL0AIReconMetadata, core.FactKindL0ErrorFingerprintDiff, core.FactKindHostProxyHardening, "external.cdn_exposure",
		core.FactKindL0WebBundles, core.FactKindL0BundleKey, core.FactKindL0ConfigEndpoint, core.FactKindL0ErrorPage) ||
		len(collectCloudflareDNSFacts(eval)) > 0 {
		supplementalRules = append(supplementalRules, DefaultRules()...)
	}

	for _, r := range supplementalRules {
		// Never re-run v0.1/Windows host rules if host findings were already supplied, unless zero findings were passed.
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

func existingFindingKey(f core.Finding) string {
	if fp := strings.TrimSpace(f.Fingerprint); fp != "" {
		return "fp:" + fp
	}
	if id := strings.TrimSpace(f.ID); id != "" {
		return "id:" + id
	}
	if r, a := strings.TrimSpace(f.RuleID), strings.TrimSpace(f.Asset.ID); r != "" && a != "" {
		return "ra:" + r + "|" + a
	}
	return ""
}

func isV01HostRule(ruleID string) bool {
	if zerotrust.IsWindowsRule(ruleID) || zerotrust.IsProxyHardeningHostRule(ruleID) {
		return true
	}
	switch ruleID {
	case zerotrust.RuleZT02PublicDatabase,
		zerotrust.RuleZT02PublicSSH,
		zerotrust.RuleZT02SSHPasswordLogin,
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
		f.RuleID == k8s.RuleK8sExposedMgmtService ||
		f.RuleID == zerotrust.RuleL0TLSIPCertLeak ||
		f.RuleID == zerotrust.RuleProxyMissingSSLRejectHandshake ||
		f.RuleID == zerotrust.RuleNetworkNonstandardOriginAPIExposed:
		return core.LawZT02
	case strings.HasPrefix(f.RuleID, "zt03.") || f.RuleID == cloud.RuleOrgAdmin2FADisabled ||
		f.RuleID == cloud.RuleCloudIAMPrivilegedMissingMFA || f.RuleID == cloud.RuleIdPPrivilegedMFADisabled:
		return core.LawZT03
	case strings.HasPrefix(f.RuleID, "zt04."):
		return core.LawZT04
	case strings.HasPrefix(f.RuleID, "zt05.") ||
		f.RuleID == zerotrust.RuleL0AIReconMetadataLeak ||
		f.RuleID == zerotrust.RuleL0ErrorFingerprintDiff ||
		f.RuleID == zerotrust.RuleProxyMissingErrorInterception:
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
	hasHostOrRepoFacts := core.HasHostInspection(cov) || core.HasInternalFacts(cov, "secret.credential_file")
	hasCloudIAMFacts := hasAnyFactKind(eval, cloud.FactKindCloudIAMAccessKey, cloud.FactKindCloudIAMFederation)
	hasADFacts := hasAnyFactKind(eval, "ad.domain", "ad.user", "ad.computer")

	if !hasHostOrRepoFacts && !hasCloudIAMFacts && !hasADFacts && len(zt01Findings) == 0 {
		return unassessedLaw(core.LawZT01, name)
	}

	if len(zt01Findings) == 0 {
		score := 100
		summary := "No exposed passwords or keys found on hosts or in repositories (partial scope)"
		switch {
		case hasCloudIAMFacts:
			summary = "No static secrets detected; cloud IAM keys <= 90 d with STS/OIDC enabled"
		case hasADFacts && !hasHostOrRepoFacts:
			summary = "No Active Directory static credential or Kerberos weaknesses detected"
		case hasADFacts && hasHostOrRepoFacts:
			summary = "No exposed passwords or keys found on hosts, in repositories or in Active Directory (partial scope)"
		}
		return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT01,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: summary,
		}, partial)
	}

	score := 100
	ids := make([]string, 0, len(zt01Findings))
	for _, f := range zt01Findings {
		ids = append(ids, findingRefID(f))
		score -= zerotrust.ZT01SeverityDeduction(f.Severity)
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
	hasHostExposure := core.HasInternalFacts(cov, "host.meta", "host.user", "windows.firewall_profile", core.FactKindHostProxyHardening) ||
		hasAnyFactKind(cov, "host.socket", "host.proxy_route", "external.exposure", core.FactKindL0TLSIPCertLeak)
	hasCloudOrK8sExposure := hasAnyFactKind(cov, cloud.FactKindCloudFirewallRule, k8s.FactKindK8sService) ||
		len(collectCloudflareDNSFacts(cov)) > 0

	if !hasHostExposure && !hasCloudOrK8sExposure && len(zt02Findings) == 0 {
		return unassessedLaw(core.LawZT02, name)
	}

	if len(zt02Findings) == 0 {
		score := 100
		summary := zerotrust.ZT02PassSummary(cov)
		if !core.HasInternalFacts(cov, "host.socket", "host.proxy_route", "host.meta", "host.user", "windows.firewall_profile", core.FactKindHostProxyHardening) &&
			hasCloudOrK8sExposure && !hasAnyFactKind(cov, "external.exposure", core.FactKindL0TLSIPCertLeak) {
			summary = "No public management plane exposure detected across cloud, DNS, or cluster services"
		}
		return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT02,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: summary,
		}, partial)
	}

	score := 100
	ids := make([]string, 0, len(zt02Findings))
	for _, f := range zt02Findings {
		ids = append(ids, findingRefID(f))
		score -= zerotrust.SeverityDeduction(f.Severity)
	}
	if score < 0 {
		score = 0
	}
	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}

	return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT02,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    zerotrust.ZT02FindingsSummary(zt02Findings),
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
		return ai.Display, ai.Severity == core.RiskCritical, true
	}
	if ai, ok := core.AIServiceForProcess("", port); ok {
		return ai.Display, ai.Severity == core.RiskCritical, true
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

func assessLawZT03(eval core.EvalContext, zt03Findings, suppressedZT03 []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Privileged account MFA coverage"

	orgFacts := eval.FactsOfKind(cloud.FactKindOrgMember)
	cloudUserFacts := eval.FactsOfKind(cloud.FactKindCloudIAMUser)
	idpFacts := eval.FactsOfKind(cloud.FactKindIdPUser)

	if len(orgFacts) == 0 && len(cloudUserFacts) == 0 && len(idpFacts) == 0 && len(zt03Findings) == 0 {
		return unassessedLaw(core.LawZT03, name)
	}

	suppressedAssets := make(map[string]bool, len(suppressedZT03))
	suppressedOrgKeys := make(map[string]bool)
	suppressedCloudKeys := make(map[string]bool)
	suppressedIdPKeys := make(map[string]bool)
	for _, sf := range suppressedZT03 {
		if id := strings.ToLower(strings.TrimSpace(sf.Asset.ID)); id != "" {
			suppressedAssets[sf.RuleID+"|"+id] = true
			suppressedAssets["*|"+id] = true
		}
		prov := strings.ToLower(strings.TrimSpace(strVal(sf.Evidence, "provider")))
		user := strings.ToLower(strings.TrimSpace(strVal(sf.Evidence, "username")))
		if sf.RuleID == cloud.RuleOrgAdmin2FADisabled {
			org := strings.ToLower(strings.TrimSpace(strVal(sf.Evidence, "org")))
			if prov != "" && org != "" && user != "" {
				suppressedOrgKeys[prov+"|"+org+"|"+user] = true
			}
		}
		if sf.RuleID == cloud.RuleCloudIAMPrivilegedMissingMFA {
			acct := strings.ToLower(strings.TrimSpace(strVal(sf.Evidence, "account_id")))
			if prov != "" && user != "" {
				suppressedCloudKeys[prov+"|"+acct+"|"+user] = true
			}
		}
		if sf.RuleID == cloud.RuleIdPPrivilegedMFADisabled {
			email := strings.ToLower(strings.TrimSpace(strVal(sf.Evidence, "email")))
			principal := email
			if principal == "" {
				principal = user
			}
			if prov != "" && principal != "" {
				suppressedIdPKeys[prov+"|"+principal] = true
			}
		}
	}

	acctCovered := make(map[string]bool)
	unknownOrgMFA := 0

	for idx, f := range orgFacts {
		active, hasActive := boolVal(f.Data, "active")
		offboarded, _ := boolVal(f.Data, "offboarded")
		if (hasActive && !active) || offboarded {
			continue
		}
		priv, _ := boolVal(f.Data, "privileged")
		role := strings.ToLower(strings.TrimSpace(strVal(f.Data, "role")))
		if !priv && role != "admin" && role != "owner" && role != "maintainer" {
			continue
		}
		twoFADisabled, has2FA := boolVal(f.Data, "two_factor_disabled")
		mfa, hasMFA := boolVal(f.Data, "mfa_enabled")
		if !has2FA && !hasMFA {
			unknownOrgMFA++
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		org := strings.TrimSpace(strVal(f.Data, "org"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		dedupKey := fmt.Sprintf("org:idx:%d", idx)
		if provider != "" && org != "" && username != "" {
			dedupKey = "org:" + strings.ToLower(provider+"|"+org+"|"+username)
		} else if k := strings.TrimSpace(f.Key); k != "" {
			dedupKey = "org:key:" + strings.ToLower(k)
		}

		covered := (!has2FA || !twoFADisabled) && (!hasMFA || mfa)
		if !covered {
			assetID := strings.ToLower(fmt.Sprintf("%s:%s:admin:%s", provider, org, username))
			evKey := strings.ToLower(provider + "|" + org + "|" + username)
			if suppressedAssets[cloud.RuleOrgAdmin2FADisabled+"|"+assetID] ||
				suppressedAssets["*|"+assetID] ||
				suppressedOrgKeys[evKey] {
				covered = true
			}
		}
		if prev, seen := acctCovered[dedupKey]; seen {
			acctCovered[dedupKey] = prev && covered
		} else {
			acctCovered[dedupKey] = covered
		}
	}

	for idx, f := range cloudUserFacts {
		active, hasActive := boolVal(f.Data, "active")
		if hasActive && !active {
			continue
		}
		priv, _ := boolVal(f.Data, "privileged")
		console, _ := boolVal(f.Data, "console_access")
		if !priv || !console {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		accountID := strings.TrimSpace(strVal(f.Data, "account_id"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		dedupKey := fmt.Sprintf("cloud:idx:%d", idx)
		if provider != "" && username != "" {
			dedupKey = "cloud:" + strings.ToLower(provider+"|"+accountID+"|"+username)
		} else if k := strings.TrimSpace(f.Key); k != "" {
			dedupKey = "cloud:key:" + strings.ToLower(k)
		}

		covered, _ := boolVal(f.Data, "mfa_enabled")
		if !covered {
			assetID := strings.ToLower(fmt.Sprintf("%s:%s:iam_user:%s", provider, accountID, username))
			evKey := strings.ToLower(provider + "|" + accountID + "|" + username)
			if suppressedAssets[cloud.RuleCloudIAMPrivilegedMissingMFA+"|"+assetID] ||
				suppressedAssets["*|"+assetID] ||
				suppressedCloudKeys[evKey] {
				covered = true
			}
		}
		if prev, seen := acctCovered[dedupKey]; seen {
			acctCovered[dedupKey] = prev && covered
		} else {
			acctCovered[dedupKey] = covered
		}
	}

	for idx, f := range idpFacts {
		if off, _ := boolVal(f.Data, "offboarded"); off {
			continue
		}
		if priv, _ := boolVal(f.Data, "privileged"); !priv {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		email := strings.TrimSpace(strVal(f.Data, "email"))
		username := strings.TrimSpace(strVal(f.Data, "username"))
		principal := email
		if principal == "" {
			principal = username
		}
		dedupKey := fmt.Sprintf("idp:idx:%d", idx)
		if provider != "" && principal != "" {
			dedupKey = "idp:" + strings.ToLower(provider+"|"+principal)
		} else if k := strings.TrimSpace(f.Key); k != "" {
			dedupKey = "idp:key:" + strings.ToLower(k)
		}

		covered, _ := boolVal(f.Data, "mfa_enabled")
		if !covered {
			assetID := strings.ToLower(fmt.Sprintf("%s:user:%s", provider, principal))
			evKey := strings.ToLower(provider + "|" + principal)
			if suppressedAssets[cloud.RuleIdPPrivilegedMFADisabled+"|"+assetID] ||
				suppressedAssets["*|"+assetID] ||
				suppressedIdPKeys[evKey] {
				covered = true
			}
		}
		if prev, seen := acctCovered[dedupKey]; seen {
			acctCovered[dedupKey] = prev && covered
		} else {
			acctCovered[dedupKey] = covered
		}
	}

	totalPriv := len(acctCovered)
	mfaCovered := 0
	for _, ok := range acctCovered {
		if ok {
			mfaCovered++
		}
	}

	if totalPriv == 0 && unknownOrgMFA > 0 && len(cloudUserFacts) == 0 && len(idpFacts) == 0 && len(zt03Findings) == 0 {
		return unassessedLaw(core.LawZT03, name)
	}

	ids := make([]string, 0, len(zt03Findings))
	var accountFindings, extraFindings []core.Finding
	for _, f := range zt03Findings {
		ids = append(ids, findingRefID(f))
		switch f.RuleID {
		case cloud.RuleOrgAdmin2FADisabled, cloud.RuleCloudIAMPrivilegedMissingMFA, cloud.RuleIdPPrivilegedMFADisabled:
			accountFindings = append(accountFindings, f)
		default:
			extraFindings = append(extraFindings, f)
		}
	}

	hasV03CloudOrIdP := len(cloudUserFacts) > 0 || len(idpFacts) > 0

	var score int
	if totalPriv > 0 {
		score = zerotrust.RatioScore(mfaCovered, totalPriv)
		for _, f := range extraFindings {
			score -= zerotrust.SeverityDeduction(f.Severity)
		}
		if mfaCovered == totalPriv {
			for _, f := range accountFindings {
				score -= zerotrust.SeverityDeduction(f.Severity)
			}
		}
	} else if len(zt03Findings) == 0 {
		score = 100
	} else {
		score = 100
		for _, f := range zt03Findings {
			score -= zerotrust.SeverityDeduction(f.Severity)
		}
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	if len(zt03Findings) > 0 && score >= 100 {
		score = 99
	}

	var status core.ZeroTrustStatus
	switch {
	case score == 0:
		status = core.ZTFail
	case score == 100 && len(zt03Findings) == 0:
		status = core.ZTPass
	default:
		status = core.ZTPartial
	}

	summary := fmt.Sprintf("%d of %d privileged accounts enforce MFA", mfaCovered, totalPriv)
	if totalPriv == 0 && len(zt03Findings) == 0 {
		summary = "No unguarded privileged accounts detected"
	} else if totalPriv == 0 && len(zt03Findings) > 0 {
		if len(zt03Findings) == 1 {
			summary = "1 privileged account MFA finding"
		} else {
			summary = fmt.Sprintf("%d privileged account MFA findings", len(zt03Findings))
		}
	}
	if !hasV03CloudOrIdP && len(orgFacts) > 0 {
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

func assessLawZT04(eval core.EvalContext, zt04Findings, suppressedZT04 []core.Finding) core.ZeroTrustLawAssessment {
	const name = "East-west default trust"

	probeFacts := eval.FactsOfKind(FactKindZT04EastWestProbe)
	if len(probeFacts) == 0 && len(zt04Findings) == 0 {
		return unassessedLaw(core.LawZT04, name)
	}

	suppressedAssets := make(map[string]bool, len(suppressedZT04))
	suppressedTuples := make(map[string]bool, len(suppressedZT04))
	for _, sf := range suppressedZT04 {
		if id := strings.ToLower(strings.TrimSpace(sf.Asset.ID)); id != "" {
			suppressedAssets[id] = true
		}
		src := strings.TrimSpace(strVal(sf.Evidence, "source_node"))
		host := strings.TrimSpace(strVal(sf.Evidence, "target_host"))
		if port, ok := intVal(sf.Evidence, "target_port"); ok && src != "" && host != "" && port > 0 {
			suppressedTuples[strings.ToLower(fmt.Sprintf("%s->%s:%d", src, host, port))] = true
		}
	}

	ids := make([]string, 0, len(zt04Findings))
	var probeFindings, extraFindings []core.Finding
	for _, f := range zt04Findings {
		ids = append(ids, findingRefID(f))
		if f.RuleID == RuleZT04EastWestUnsegmented {
			probeFindings = append(probeFindings, f)
		} else {
			extraFindings = append(extraFindings, f)
		}
	}

	if len(probeFacts) > 0 {
		probeReachable := make(map[string]bool, len(probeFacts))
		for idx, pf := range probeFacts {
			sourceNode := strings.TrimSpace(strVal(pf.Data, "source_node"))
			if sourceNode == "" {
				sourceNode = pf.TargetID
			}
			targetHost := strings.TrimSpace(strVal(pf.Data, "target_host"))
			targetPort, hasPort := intVal(pf.Data, "target_port")
			dedupKey := fmt.Sprintf("idx:%d", idx)
			tupleKey := ""
			assetID := ""
			if sourceNode != "" && targetHost != "" && hasPort && targetPort > 0 {
				tupleKey = strings.ToLower(fmt.Sprintf("%s->%s:%d", sourceNode, targetHost, targetPort))
				dedupKey = tupleKey
				assetID = strings.ToLower(fmt.Sprintf("%s:eastwest:%s:%d", sourceNode, targetHost, targetPort))
			} else if k := strings.TrimSpace(pf.Key); k != "" {
				dedupKey = "key:" + strings.ToLower(k)
			}

			reachable, _ := boolVal(pf.Data, "reachable")
			if reachable && ((assetID != "" && suppressedAssets[assetID]) || (tupleKey != "" && suppressedTuples[tupleKey])) {
				reachable = false
			}
			probeReachable[dedupKey] = probeReachable[dedupKey] || reachable
		}

		total := len(probeReachable)
		segmented := 0
		for _, reachable := range probeReachable {
			if !reachable {
				segmented++
			}
		}

		score := zerotrust.RatioScore(segmented, total)
		for _, f := range extraFindings {
			score -= zerotrust.SeverityDeduction(f.Severity)
		}
		if segmented == total {
			for _, f := range probeFindings {
				score -= zerotrust.SeverityDeduction(f.Severity)
			}
		}
		if score < 0 {
			score = 0
		}
		if len(zt04Findings) > 0 && score >= 100 {
			score = 99
		}

		status := core.ZTPartial
		if segmented == total && len(zt04Findings) == 0 {
			score = 100
			status = core.ZTPass
		} else if score == 0 {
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

	score := 100
	for _, f := range zt04Findings {
		score -= zerotrust.SeverityDeduction(f.Severity)
	}
	if score < 0 {
		score = 0
	}
	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}
	summary := fmt.Sprintf("%d unsegmented east-west endpoints reachable", len(zt04Findings))
	if len(zt04Findings) == 1 {
		summary = "1 unsegmented east-west endpoint reachable"
	}
	return core.ZeroTrustLawAssessment{
		ID:         core.LawZT04,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}
}

// ============================================================================
// ZT-05: Session & Endpoint Authentication (100% Static Config, Windows & AD)
// ============================================================================

func assessLawZT05(eval core.EvalContext, zt05Findings []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Session and endpoint authentication"

	cov, partial := zerotrust.CoverageFor(eval, core.LawZT05)
	hasStaticZT05Facts := hasAnyFactKind(cov, FactKindZT05RouteAuth, FactKindZT05AuthPolicy, k8s.FactKindK8sIngress)
	hasWinZT05Facts := zerotrust.HasWindowsZT05Evidence(cov)
	hasADZT05Facts := hasAnyFactKind(eval, "ad.domain", "ad.user", "ad.computer")
	hasProxyZT05Facts := zerotrust.HasProxyHardeningZT05Evidence(cov)
	hasL0ReconZT05Facts := zerotrust.HasL0AIReconZT05Evidence(cov)
	if !hasStaticZT05Facts && !hasWinZT05Facts && !hasADZT05Facts && !hasProxyZT05Facts && !hasL0ReconZT05Facts && len(zt05Findings) == 0 {
		return unassessedLaw(core.LawZT05, name)
	}

	if len(zt05Findings) == 0 {
		score := 100
		summary := "All inspected routes enforce auth, token expiration, and rate limiting"
		switch {
		case hasStaticZT05Facts:
			summary = "All inspected routes enforce auth, token expiration, and rate limiting"
		case hasWinZT05Facts && hasADZT05Facts:
			summary = "All inspected Windows and Active Directory authentication controls enforced"
		case hasWinZT05Facts:
			summary = "All inspected Windows remote authentication controls enforced"
		case hasADZT05Facts:
			summary = "No Active Directory authentication or delegation weaknesses detected"
		case hasProxyZT05Facts:
			summary = "All inspected reverse-proxy API routes enforce uniform error interception"
		case hasL0ReconZT05Facts:
			summary = "No exposed OpenAPI specs, recon metadata leaks, or error-envelope differentials detected"
		}
		return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
			ID:      core.LawZT05,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: summary,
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
			score -= zerotrust.SeverityDeduction(f.Severity)
		}
	}
	if score < 0 {
		score = 0
	}

	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}

	summary := fmt.Sprintf("%d session and endpoint authentication findings", len(zt05Findings))
	if len(zt05Findings) == 1 {
		summary = "1 session and endpoint authentication finding"
	}

	return zerotrust.WithPartialHosts(core.ZeroTrustLawAssessment{
		ID:         core.LawZT05,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}, partial)
}

// ============================================================================
// ZT-06: Container & Runtime Least Privilege (Docker + K3s / Kubernetes + Host)
// ============================================================================

func assessLawZT06(eval core.EvalContext, zt06Findings, suppressedZT06 []core.Finding) core.ZeroTrustLawAssessment {
	const name = "Container and runtime least privilege"

	cov, partial := zerotrust.CoverageFor(eval, core.LawZT06)
	hasK8sRuntime := hasAnyFactKind(cov, k8s.FactKindK8sPod, k8s.FactKindK8sWorkload)
	hasContainerInv := core.HasContainerInventory(cov)
	hasWinZT06 := zerotrust.HasWindowsZT06Evidence(cov)

	if !hasK8sRuntime && !hasContainerInv && !hasWinZT06 && len(zt06Findings) == 0 {
		return unassessedLaw(core.LawZT06, name)
	}
	return zerotrust.WithPartialHosts(
		assessRuntimeUnitsZT06(cov, zt06Findings, suppressedZT06, hasK8sRuntime, hasContainerInv, hasWinZT06),
		partial,
	)
}

// assessRuntimeUnitsZT06 scores Docker containers, non-system K3s / Kubernetes pods and workloads,
// and non-container host least-privilege findings (such as Windows Defender / writable autostarts).
func assessRuntimeUnitsZT06(
	cov core.EvalContext,
	zt06Findings, suppressedZT06 []core.Finding,
	hasK8sRuntime, hasContainerInv, hasWinZT06 bool,
) core.ZeroTrustLawAssessment {
	const name = "Container and runtime least privilege"

	// 1. Docker runtime containers (shared rule-aligned compliance + suppression logic)
	dockerTotal, dockerCompliant := zerotrust.EvaluateContainerCompliance(cov, suppressedZT06)

	// 2. Non-system K3s / Kubernetes pods (and standalone workloads with zero pods)
	suppressedK8s := make(map[string]bool, len(suppressedZT06))
	for _, sf := range suppressedZT06 {
		if id := strings.ToLower(strings.TrimSpace(sf.Asset.ID)); id != "" {
			suppressedK8s[sf.RuleID+"|"+id] = true
		}
	}

	k8sTotal := 0
	k8sCompliant := 0
	seenPods := make(map[string]bool)
	coveredWorkloads := make(map[string]bool)
	for _, pf := range cov.FactsOfKind(k8s.FactKindK8sPod) {
		ns := strings.TrimSpace(strVal(pf.Data, "namespace"))
		if ns == "" {
			ns = "default"
		}
		sysNS, _ := boolVal(pf.Data, "is_system_namespace")
		if sysNS || k8s.IsSystemNamespace(ns) {
			continue
		}
		cluster := strings.TrimSpace(strVal(pf.Data, "cluster"))
		if cluster == "" {
			cluster = "k3s-default"
		}
		pName := strings.TrimSpace(strVal(pf.Data, "name"))
		if pName == "" {
			continue
		}
		podKey := cluster + "|" + ns + "|" + pName
		if seenPods[podKey] {
			continue
		}
		seenPods[podKey] = true
		if wl := strings.TrimSpace(strVal(pf.Data, "workload_name")); wl != "" {
			coveredWorkloads[cluster+"|"+ns+"|"+wl] = true
		}
		k8sTotal++
		if isK8sUnitCompliant(pf.Data, cluster, ns, pName, suppressedK8s) {
			k8sCompliant++
		}
	}
	seenWorkloads := make(map[string]bool)
	for _, wf := range cov.FactsOfKind(k8s.FactKindK8sWorkload) {
		ns := strings.TrimSpace(strVal(wf.Data, "namespace"))
		if ns == "" {
			ns = "default"
		}
		sysNS, _ := boolVal(wf.Data, "is_system_namespace")
		if sysNS || k8s.IsSystemNamespace(ns) {
			continue
		}
		cluster := strings.TrimSpace(strVal(wf.Data, "cluster"))
		if cluster == "" {
			cluster = "k3s-default"
		}
		wName := strings.TrimSpace(strVal(wf.Data, "name"))
		if wName == "" {
			continue
		}
		wlKey := cluster + "|" + ns + "|" + wName
		if coveredWorkloads[wlKey] || seenWorkloads[wlKey] {
			continue
		}
		seenWorkloads[wlKey] = true
		k8sTotal++
		if isK8sUnitCompliant(wf.Data, cluster, ns, wName, suppressedK8s) {
			k8sCompliant++
		}
	}

	totalUnits := dockerTotal + k8sTotal
	compliantUnits := dockerCompliant + k8sCompliant

	ids := make([]string, 0, len(zt06Findings))
	var runtimeFindings, otherFindings []core.Finding
	for _, f := range zt06Findings {
		ids = append(ids, findingRefID(f))
		if isZT06RuntimeUnitRule(f.RuleID) {
			runtimeFindings = append(runtimeFindings, f)
		} else {
			otherFindings = append(otherFindings, f)
		}
	}

	if totalUnits > 0 {
		score := zerotrust.RatioScore(compliantUnits, totalUnits)
		for _, f := range otherFindings {
			score -= zerotrust.SeverityDeduction(f.Severity)
		}
		if compliantUnits == totalUnits {
			for _, f := range runtimeFindings {
				score -= zerotrust.SeverityDeduction(f.Severity)
			}
		}
		if score < 0 {
			score = 0
		}
		if len(zt06Findings) > 0 && score >= 100 {
			score = 99
		}

		unitLabel := "containers"
		if k8sTotal > 0 {
			unitLabel = "containers and pods"
		}
		summary := fmt.Sprintf("%d of %d %s meet least-privilege baseline", compliantUnits, totalUnits, unitLabel)
		if len(otherFindings) == 1 {
			summary += "; 1 host least-privilege finding"
		} else if len(otherFindings) > 1 {
			summary += fmt.Sprintf("; %d host least-privilege findings", len(otherFindings))
		}

		if compliantUnits == totalUnits && len(zt06Findings) == 0 {
			score = 100
			return core.ZeroTrustLawAssessment{
				ID:      core.LawZT06,
				Name:    name,
				Status:  core.ZTPass,
				Score:   &score,
				Summary: summary,
			}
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
			Summary:    summary,
		}
	}

	if len(zt06Findings) == 0 {
		score := 100
		summary := "No privileged containers or pods detected"
		switch {
		case hasContainerInv && hasWinZT06:
			summary = "No running containers; Windows host least-privilege controls enforced"
		case hasWinZT06:
			summary = "Windows Defender real-time protection enabled and autostart paths hardened"
		case hasContainerInv && !hasK8sRuntime:
			summary = "No running containers"
		}
		return core.ZeroTrustLawAssessment{
			ID:      core.LawZT06,
			Name:    name,
			Status:  core.ZTPass,
			Score:   &score,
			Summary: summary,
		}
	}

	score := 100
	for _, f := range zt06Findings {
		score -= zerotrust.SeverityDeduction(f.Severity)
	}
	if score < 0 {
		score = 0
	}
	status := core.ZTPartial
	if score == 0 {
		status = core.ZTFail
	}
	summary := fmt.Sprintf("%d least-privilege findings", len(zt06Findings))
	if len(zt06Findings) == 1 {
		summary = "1 least-privilege finding"
	}
	return core.ZeroTrustLawAssessment{
		ID:         core.LawZT06,
		Name:       name,
		Status:     status,
		Score:      &score,
		FindingIDs: ids,
		Summary:    summary,
	}
}

func isZT06RuntimeUnitRule(ruleID string) bool {
	switch ruleID {
	case zerotrust.RuleZT06ContainerPrivilege,
		k8s.RuleK8sPrivilegedPod,
		k8s.RuleK8sRootContainer,
		k8s.RuleK8sSensitiveHostPath,
		k8s.RuleK8sHostNamespace,
		k8s.RuleK8sDangerousCapabilities:
		return true
	default:
		return false
	}
}

func isK8sUnitCompliant(data map[string]any, cluster, ns, name string, suppressedK8s map[string]bool) bool {
	assetID := strings.ToLower(fmt.Sprintf("k8s:%s:%s:pod:%s", cluster, ns, name))
	isSuppressed := func(ruleID string) bool {
		return suppressedK8s[ruleID+"|"+assetID]
	}

	hostNet, _ := boolVal(data, "host_network")
	hostPID, _ := boolVal(data, "host_pid")
	hostIPC, _ := boolVal(data, "host_ipc")
	if (hostNet || hostPID || hostIPC) && !isSuppressed(k8s.RuleK8sHostNamespace) {
		return false
	}
	if len(strSliceVal(data, "privileged_containers")) > 0 && !isSuppressed(k8s.RuleK8sPrivilegedPod) {
		return false
	}
	if len(strSliceVal(data, "root_containers")) > 0 && !isSuppressed(k8s.RuleK8sRootContainer) {
		return false
	}
	hasSensitivePath := len(strSliceVal(data, "sensitive_host_paths")) > 0
	if !hasSensitivePath {
		for _, hp := range strSliceVal(data, "host_paths") {
			if k8s.IsSensitiveK8sHostPath(hp) {
				hasSensitivePath = true
				break
			}
		}
	}
	if hasSensitivePath && !isSuppressed(k8s.RuleK8sSensitiveHostPath) {
		return false
	}
	hasDangerousCap := false
	for _, c := range strSliceVal(data, "dangerous_caps") {
		norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
		if k8s.IsDangerousCapability(norm) {
			hasDangerousCap = true
			break
		}
	}
	if hasDangerousCap && !isSuppressed(k8s.RuleK8sDangerousCapabilities) {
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
