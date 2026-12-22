package zerotrust

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// AI-era recon surface, reverse-proxy hardening, and CDN origin bypass rule IDs.
const (
	RuleL0TLSIPCertLeak                    = "l0.tls_ip_cert_leak"
	RuleL0AIReconMetadataLeak              = "l0.ai_recon_metadata_leak"
	RuleL0ErrorFingerprintDiff             = "l0.error_fingerprint_diff"
	RuleProxyMissingSSLRejectHandshake     = "proxy.missing_ssl_reject_handshake"
	RuleProxyMissingErrorInterception      = "proxy.missing_error_interception"
	RuleNetworkNonstandardOriginAPIExposed = "network.nonstandard_origin_api_exposed"

	TemplateProxySSLRejectHandshake   = remediation.TemplateProxyRejectBareIPTLS
	TemplateProxyErrorInterception    = remediation.TemplateProxyUniformErrorEnvelope
	TemplateReconHideMetadata         = "RECON-01/minimize-ai-recon-metadata"
	TemplateNetworkRestrictOriginPort = remediation.TemplateZT02OriginPortLockdown
)

func aiReconRules() []core.Rule {
	mk := func(id string, fn func(core.EvalContext) ([]core.Finding, error)) core.Rule {
		return core.RuleFunc{
			RuleID:     id,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return fn(eval)
			},
		}
	}
	return append([]core.Rule{
		mk(RuleL0TLSIPCertLeak, evaluateL0TLSIPCertLeak),
		mk(RuleL0AIReconMetadataLeak, evaluateL0AIReconMetadataLeak),
		mk(RuleL0ErrorFingerprintDiff, evaluateL0ErrorFingerprintDiff),
		mk(RuleProxyMissingSSLRejectHandshake, evaluateProxyMissingSSLRejectHandshake),
		mk(RuleProxyMissingErrorInterception, evaluateProxyMissingErrorInterception),
		mk(RuleNetworkNonstandardOriginAPIExposed, evaluateNetworkNonstandardOriginAPIExposed),
	}, webExposureRules(mk)...)
}

// IsProxyHardeningHostRule reports whether ruleID is a host-local reverse-proxy hardening rule.
func IsProxyHardeningHostRule(ruleID string) bool {
	return ruleID == RuleProxyMissingSSLRejectHandshake || ruleID == RuleProxyMissingErrorInterception
}

// HasProxyHardeningZT05Evidence reports whether cov contains internal host.proxy_hardening facts
// covering proxied API routes (so hardened proxies keep ZT-05 assessed as pass after fixing gaps).
func HasProxyHardeningZT05Evidence(cov core.EvalContext) bool {
	for _, f := range cov.FactsOfKind(core.FactKindHostProxyHardening) {
		if core.IsExternalVantage(f) {
			continue
		}
		if hasAPI, _ := boolVal(f.Data, "has_proxied_api"); hasAPI {
			return true
		}
	}
	return false
}

// HasL0AIReconZT05Evidence reports whether eval contains L0 AI recon metadata, error-diff, or assessed web
// bundle facts.
func HasL0AIReconZT05Evidence(eval core.EvalContext) bool {
	return core.HasAnyFacts(eval, core.FactKindL0AIReconMetadata, core.FactKindL0ErrorFingerprintDiff) || hasAssessedWebBundles(eval)
}

func evaluateL0TLSIPCertLeak(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(core.FactKindL0TLSIPCertLeak) {
		leaked := strSliceVal(f.Data, "leaked_domains")
		if len(leaked) == 0 {
			continue
		}
		host := strings.TrimSpace(strVal(f.Data, "host"))
		if host == "" {
			host = f.TargetID
		}
		port, ok := intVal(f.Data, "port")
		if !ok || port <= 0 {
			port = 443
		}
		dedup := fmt.Sprintf("%s|%s:%d", f.TargetID, host, port)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		hasInternal, _ := boolVal(f.Data, "has_internal_subdomain")
		severity := core.RiskMedium
		if hasInternal {
			severity = core.RiskHigh
		}

		sample := leaked
		if len(sample) > 4 {
			sample = sample[:4]
		}
		assetID := fmt.Sprintf("%s:tls_ip:%s:%d", f.TargetID, host, port)
		plan := core.RemediationPlan{
			TemplateID: TemplateProxySSLRejectHandshake,
			Params: map[string]string{
				"host": host,
				"port": strconv.Itoa(port),
			},
			Commands: []string{
				fmt.Sprintf("server { listen %d ssl default_server; listen [::]:%d ssl default_server; ssl_reject_handshake on; }", port, port),
			},
			Notes: fmt.Sprintf("Add a default catch-all TLS server on port %d with ssl_reject_handshake on so bare-IP handshakes without SNI do not disclose production domains.", port),
		}

		title := fmt.Sprintf("Bare-IP TLS certificate leaks %d domain names on %s:%d", len(leaked), host, port)
		if len(leaked) == 1 {
			title = fmt.Sprintf("Bare-IP TLS certificate leaks domain %s on %s:%d", leaked[0], host, port)
		}

		finding := core.Finding{
			RuleID:   RuleL0TLSIPCertLeak,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "tls_endpoint",
				ID:       assetID,
				Name:     fmt.Sprintf("%s:%d", host, port),
				Host:     f.TargetID,
				Location: fmt.Sprintf("%s:%d", host, port),
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicVerified,
				Verified: true,
				Sources:  []string{"l0_tls_bare_ip"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("A bare-IP TLS handshake without SNI on %s:%d returned a certificate exposing production hostnames (%s). Autonomous scanners use bare-IP SAN disclosure to map hidden vhosts and origin topology.",
				host, port, strings.Join(sample, ", ")),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":                 string(core.LawZT02),
			"host":                   host,
			"port":                   port,
			"leaked_domains":         leaked,
			"leaked_domain_count":    len(leaked),
			"has_internal_subdomain": hasInternal,
			"tls_version":            strVal(f.Data, "tls_version"),
			"sha256_fingerprint":     strVal(f.Data, "sha256_fingerprint"),
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsByRuleAsset(findings)
	return findings, nil
}

func evaluateL0AIReconMetadataLeak(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(core.FactKindL0AIReconMetadata) {
		robotsPaths := strSliceVal(f.Data, "robots_sensitive_paths")
		llmsSignals := strSliceVal(f.Data, "llms_txt_signals")
		llmsPaths := strSliceVal(f.Data, "llms_txt_paths")
		openAPIPaths := strSliceVal(f.Data, "exposed_openapi_paths")
		healthFields := strSliceVal(f.Data, "health_leaked_fields")
		legalSignals := strSliceVal(f.Data, "legal_signals")

		if len(robotsPaths) == 0 && len(llmsSignals) == 0 && len(openAPIPaths) == 0 && len(healthFields) == 0 && len(legalSignals) == 0 {
			continue
		}

		host := strings.TrimSpace(strVal(f.Data, "host"))
		if host == "" {
			host = f.TargetID
		}
		port, ok := intVal(f.Data, "port")
		if !ok || port <= 0 {
			port = 443
		}
		origin := strings.TrimSpace(strVal(f.Data, "origin"))
		dedup := fmt.Sprintf("%s|%s:%d", f.TargetID, host, port)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		severity := core.RiskMedium
		if len(openAPIPaths) > 0 {
			severity = core.RiskHigh
		}

		var categories []string
		if len(openAPIPaths) > 0 {
			categories = append(categories, fmt.Sprintf("OpenAPI docs (%s)", strings.Join(openAPIPaths, ", ")))
		}
		if len(robotsPaths) > 0 {
			categories = append(categories, fmt.Sprintf("robots.txt sensitive Disallow (%d paths)", len(robotsPaths)))
		}
		if len(llmsSignals) > 0 {
			categories = append(categories, fmt.Sprintf("llms.txt disclosures (%s)", strings.Join(llmsSignals, ", ")))
		}
		if len(healthFields) > 0 {
			categories = append(categories, fmt.Sprintf("verbose /health metadata (%s)", strings.Join(healthFields, ", ")))
		}
		if len(legalSignals) > 0 {
			categories = append(categories, fmt.Sprintf("/legal fingerprints (%s)", strings.Join(legalSignals, ", ")))
		}

		assetID := fmt.Sprintf("%s:ai_recon_meta:%s:%d", f.TargetID, host, port)
		plan := core.RemediationPlan{
			TemplateID: TemplateReconHideMetadata,
			Params: map[string]string{
				"host": host,
				"port": strconv.Itoa(port),
			},
			Commands: []string{
				"# Disable public OpenAPI/Swagger routes in production (docs_url=None, redoc_url=None, openapi_url=None), trim sensitive robots.txt/llms.txt paths, and minimize /health to {\"status\":\"ok\"}.",
			},
			Notes: "Remove unauthenticated OpenAPI/Swagger documentation, sensitive robots.txt or llms.txt route disclosures, and verbose /health or /legal version metadata from public origins.",
		}

		title := fmt.Sprintf("Public AI recon metadata disclosed on %s:%d", host, port)
		if len(openAPIPaths) > 0 {
			title = fmt.Sprintf("Public OpenAPI spec and recon metadata exposed on %s:%d", host, port)
		}

		finding := core.Finding{
			RuleID:   RuleL0AIReconMetadataLeak,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "http_endpoint",
				ID:       assetID,
				Name:     fmt.Sprintf("%s:%d", host, port),
				Host:     f.TargetID,
				Location: origin,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicVerified,
				Verified: true,
				Sources:  []string{"l0_http_recon"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Public HTTP metadata on %s:%d exposes %s. Autonomous AI agents parse these endpoints to map undocumented API routes, versions, and request schemas without brute force.",
				host, port, strings.Join(categories, "; ")),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":                 string(core.LawZT05),
			"host":                   host,
			"port":                   port,
			"origin":                 origin,
			"exposed_openapi_paths":  openAPIPaths,
			"robots_sensitive_paths": robotsPaths,
			"llms_txt_signals":       llmsSignals,
			"llms_txt_paths":         llmsPaths,
			"health_leaked_fields":   healthFields,
			"legal_signals":          legalSignals,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsByRuleAsset(findings)
	return findings, nil
}

func evaluateL0ErrorFingerprintDiff(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(core.FactKindL0ErrorFingerprintDiff) {
		diff, _ := boolVal(f.Data, "different")
		reasons := strSliceVal(f.Data, "diff_reasons")
		if !diff && len(reasons) == 0 {
			continue
		}
		host := strings.TrimSpace(strVal(f.Data, "host"))
		if host == "" {
			host = f.TargetID
		}
		port, ok := intVal(f.Data, "port")
		if !ok || port <= 0 {
			port = 443
		}
		origin := strings.TrimSpace(strVal(f.Data, "origin"))
		dedup := fmt.Sprintf("%s|%s:%d", f.TargetID, host, port)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		rootStatus, _ := intVal(f.Data, "root_status")
		apiStatus, _ := intVal(f.Data, "api_status")
		rootClass := strVal(f.Data, "root_body_class")
		apiClass := strVal(f.Data, "api_body_class")
		apiAllow := strVal(f.Data, "api_allow_header")

		assetID := fmt.Sprintf("%s:error_diff:%s:%d", f.TargetID, host, port)
		plan := core.RemediationPlan{
			TemplateID: TemplateProxyErrorInterception,
			Params: map[string]string{
				"host": host,
				"port": strconv.Itoa(port),
			},
			Commands: []string{
				"proxy_intercept_errors on; error_page 404 405 =404 /uniform_404.json;",
			},
			Notes: "Enable proxy_intercept_errors on (Nginx) or handle_errors (Caddy) so reverse-proxy and backend API routes return uniform error envelopes and status codes.",
		}

		finding := core.Finding{
			RuleID:   RuleL0ErrorFingerprintDiff,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Proxy vs backend 404 envelope differential on %s:%d", host, port),
			Severity: core.RiskMedium,
			Impact:   core.ImpactLow,
			Asset: core.Asset{
				Type:     "http_endpoint",
				ID:       assetID,
				Name:     fmt.Sprintf("%s:%d", host, port),
				Host:     f.TargetID,
				Location: origin,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicVerified,
				Verified: true,
				Sources:  []string{"l0_http_recon"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Nonexistent root probe returned HTTP %d (%s) while /api/v1/ probe returned HTTP %d (%s) on %s:%d. Differential error envelopes allow low-and-slow AI agents to identify proxied backend API prefixes.",
				rootStatus, rootClass, apiStatus, apiClass, host, port),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		ev := map[string]any{
			"zt_law":          string(core.LawZT05),
			"host":            host,
			"port":            port,
			"origin":          origin,
			"root_status":     rootStatus,
			"api_status":      apiStatus,
			"root_body_class": rootClass,
			"api_body_class":  apiClass,
			"diff_reasons":    reasons,
		}
		if apiAllow != "" {
			ev["api_allow_header"] = apiAllow
		}
		finding.SetEvidence(ev)
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsByRuleAsset(findings)
	return findings, nil
}

func evaluateProxyMissingSSLRejectHandshake(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	facts := eval.FactsOfKind(core.FactKindHostProxyHardening)
	if len(facts) == 0 {
		return nil, nil
	}

	// If any config file for (targetID, proxyKind) enables ssl_reject_handshake on a catch-all TLS block,
	// the host is protected against bare-IP SNI cert leaks across all virtual hosts.
	targetProtected := make(map[string]bool)
	for _, f := range facts {
		kind := strings.ToLower(strings.TrimSpace(strVal(f.Data, "proxy_kind")))
		if hasReject, _ := boolVal(f.Data, "has_ssl_reject_handshake"); hasReject {
			targetProtected[f.TargetID+"|"+kind] = true
		}
	}

	var findings []core.Finding
	seen := make(map[string]bool)
	for _, f := range facts {
		kind := strings.ToLower(strings.TrimSpace(strVal(f.Data, "proxy_kind")))
		hasPublicTLS, _ := boolVal(f.Data, "has_public_tls")
		if !hasPublicTLS {
			continue
		}
		if targetProtected[f.TargetID+"|"+kind] {
			continue
		}
		if kind == "caddy" {
			catchAllNoAbort, _ := boolVal(f.Data, "catchall_tls_without_abort")
			if !catchAllNoAbort {
				continue
			}
		} else if kind != "nginx" && kind != "npm" {
			continue
		}

		cfgPath := strings.TrimSpace(strVal(f.Data, "config_path"))
		if cfgPath == "" {
			cfgPath = f.Key
		}
		dedup := f.TargetID + "|" + kind + "|" + cfgPath
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		serverNames := strSliceVal(f.Data, "server_names")
		assetID := fmt.Sprintf("%s:proxy_tls:%s", f.TargetID, cfgPath)
		tplID := TemplateProxySSLRejectHandshake
		cmd := "server { listen 443 ssl default_server; listen [::]:443 ssl default_server; ssl_reject_handshake on; }"
		notes := fmt.Sprintf("Add a default catch-all TLS server block with ssl_reject_handshake on in %s so bare-IP connections without SNI cannot extract production SANs.", cfgPath)
		if kind == "caddy" {
			tplID = "PROXY-01/caddy-reject-unknown-sni"
			cmd = ":443 { abort }"
			notes = fmt.Sprintf("Abort unknown-SNI catch-all TLS handshakes in %s instead of serving a production certificate on bare-IP connections.", cfgPath)
		}

		finding := core.Finding{
			RuleID:   RuleProxyMissingSSLRejectHandshake,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Reverse proxy missing ssl_reject_handshake · %s", filepath.Base(cfgPath)),
			Severity: core.RiskMedium,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "proxy_config",
				ID:       assetID,
				Name:     filepath.Base(cfgPath),
				Host:     f.TargetID,
				Location: cfgPath,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"proxy_config"},
			},
			Remediation: core.RemediationPlan{
				TemplateID: tplID,
				Params: map[string]string{
					"proxy_kind":  kind,
					"config_path": cfgPath,
					"port":        "443",
				},
				Commands: []string{cmd},
				Notes:    notes,
			},
			Explanation: fmt.Sprintf("Public TLS configuration in %s (%s) does not configure a catch-all default server with ssl_reject_handshake on. Bare-IP TLS probes without SNI can extract production domain certificates.",
				cfgPath, kind),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":                   string(core.LawZT02),
			"proxy_kind":               kind,
			"config_path":              cfgPath,
			"has_public_tls":           true,
			"has_ssl_reject_handshake": false,
			"server_names":             serverNames,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsByRuleAsset(findings)
	return findings, nil
}

func evaluateProxyMissingErrorInterception(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(core.FactKindHostProxyHardening) {
		hasProxiedAPI, _ := boolVal(f.Data, "has_proxied_api")
		hasIntercept, _ := boolVal(f.Data, "has_proxy_intercept_errors")
		routes := strSliceVal(f.Data, "unintercepted_api_routes")
		if !hasProxiedAPI || hasIntercept || len(routes) == 0 {
			continue
		}

		kind := strings.ToLower(strings.TrimSpace(strVal(f.Data, "proxy_kind")))
		cfgPath := strings.TrimSpace(strVal(f.Data, "config_path"))
		if cfgPath == "" {
			cfgPath = f.Key
		}
		dedup := f.TargetID + "|" + kind + "|" + cfgPath
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		assetID := fmt.Sprintf("%s:proxy_errors:%s", f.TargetID, cfgPath)
		tplID := TemplateProxyErrorInterception
		cmd := "proxy_intercept_errors on; error_page 404 405 =404 /uniform_404.json;"
		notes := fmt.Sprintf("Enable proxy_intercept_errors on and a uniform error_page handler in %s for proxied API routes (%s) to prevent 404/405 envelope fingerprinting.", cfgPath, strings.Join(routes, ", "))
		if kind == "caddy" {
			tplID = "PROXY-02/caddy-handle-errors"
			cmd = "handle_errors { respond \"not found\" 404 }"
			notes = fmt.Sprintf("Configure handle_errors in %s for proxied API routes (%s) so proxy and backend return uniform error envelopes.", cfgPath, strings.Join(routes, ", "))
		}

		finding := core.Finding{
			RuleID:   RuleProxyMissingErrorInterception,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Proxied API missing error interception · %s", filepath.Base(cfgPath)),
			Severity: core.RiskMedium,
			Impact:   core.ImpactLow,
			Asset: core.Asset{
				Type:     "proxy_config",
				ID:       assetID,
				Name:     filepath.Base(cfgPath),
				Host:     f.TargetID,
				Location: cfgPath,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"proxy_config"},
			},
			Remediation: core.RemediationPlan{
				TemplateID: tplID,
				Params: map[string]string{
					"proxy_kind":  kind,
					"config_path": cfgPath,
				},
				Commands: []string{cmd},
				Notes:    notes,
			},
			Explanation: fmt.Sprintf("Proxied API locations (%s) in %s (%s) pass raw backend error responses without uniform error interception, allowing AI scanners to distinguish proxied API prefixes from proxy 404 pages.",
				strings.Join(routes, ", "), cfgPath, kind),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":                     string(core.LawZT05),
			"proxy_kind":                 kind,
			"config_path":                cfgPath,
			"has_proxy_intercept_errors": false,
			"unintercepted_api_routes":   routes,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsByRuleAsset(findings)
	return findings, nil
}

func evaluateNetworkNonstandardOriginAPIExposed(eval core.EvalContext) ([]core.Finding, error) {
	proxiedDomains, proxiedIPs, cfTargets := collectCloudflareProxiedSignals(eval)
	if len(proxiedDomains) == 0 && len(cfTargets) == 0 {
		return nil, nil
	}

	hostPublicIPs := make(map[string]string)
	for _, mf := range eval.FactsOfKind("host.meta") {
		if ip := strings.TrimSpace(strVal(mf.Data, "public_ip")); ip != "" && mf.TargetID != "" {
			hostPublicIPs[mf.TargetID] = ip
		}
	}

	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, s := range collectClassifiedSockets(eval) {
		if !s.reachability.IsPublic() || !isNonstandardOriginAPIPort(s.port) {
			continue
		}
		// Skip sockets already reported as public databases, SSH, or management/AI panels.
		if isSSHSocket(s) || isWindowsRemoteSocket(s) {
			continue
		}
		if _, _, ok := identifyDatabaseSocket(s); ok {
			continue
		}
		if _, _, _, ok := identifyManagementPanelSocket(s); ok {
			continue
		}

		// Scope Cloudflare fronting signals to matching hosts in multi-host audits:
		// 1. When Cloudflare fronting is known only via target-scoped external.cdn_exposure
		//    (no literal origin IPs from DNS records), only flag targets marked Cloudflare-fronted.
		// 2. When Cloudflare DNS records specify literal origin IPs, skip non-matching hosts
		//    unless the target itself is explicitly marked Cloudflare-fronted.
		if !cfTargets[s.targetID] {
			if len(proxiedIPs) == 0 && len(cfTargets) > 0 {
				continue
			}
			if len(proxiedIPs) > 0 {
				hostIP := hostPublicIPs[s.targetID]
				if hostIP == "" {
					if addr, err := netip.ParseAddr(strings.Trim(s.bindAddress, "[]")); err == nil && !addr.IsUnspecified() && !addr.IsPrivate() && !addr.IsLoopback() {
						hostIP = addr.Unmap().String()
					}
				}
				if hostIP != "" && !proxiedIPs[hostIP] {
					continue
				}
			}
		}

		dedup := fmt.Sprintf("%s|%s:%d", s.targetID, s.proto, s.port)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		sampleDomains := proxiedDomains
		if len(sampleDomains) > 4 {
			sampleDomains = sampleDomains[:4]
		}
		assetID := fmt.Sprintf("%s:origin_api:%s:%d", s.targetID, s.proto, s.port)
		plan := core.RemediationPlan{
			TemplateID: TemplateNetworkRestrictOriginPort,
			Params: map[string]string{
				"host": s.targetID,
				"port": strconv.Itoa(s.port),
			},
			Commands: []string{
				fmt.Sprintf("sudo ufw deny in proto %s to any port %d", s.proto, s.port),
			},
			Notes: fmt.Sprintf("Restrict direct public access to non-standard origin API port %d on %s so traffic must pass through Cloudflare edge/WAF or VPN allowlists.", s.port, s.targetID),
		}

		finding := core.Finding{
			RuleID:   RuleNetworkNonstandardOriginAPIExposed,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Direct origin API port %d bypasses Cloudflare proxy · %s", s.port, s.targetID),
			Severity: core.RiskHigh,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "socket",
				ID:       assetID,
				Name:     fmt.Sprintf("%s:%d", s.targetID, s.port),
				Host:     s.targetID,
				Location: fmt.Sprintf("%s:%d/%s", s.bindAddress, s.port, s.proto),
				Scope:    core.AssetScopeHost,
			},
			Reachability: s.reachability,
			AttackPath: []string{
				"discover origin IP via bare-IP TLS SAN or historical DNS",
				fmt.Sprintf("connect directly to %s:%d bypassing Cloudflare WAF", s.bindAddress, s.port),
				"probe origin API without edge rate limits or challenges",
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Host %s exposes non-standard HTTPS/API port %d on %s while domain traffic (%s) is proxied behind Cloudflare, enabling direct CDN and WAF bypass.",
				s.targetID, s.port, s.bindAddress, strings.Join(sampleDomains, ", ")),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":                     string(core.LawZT02),
			"bind_address":               s.bindAddress,
			"port":                       s.port,
			"proto":                      s.proto,
			"process":                    s.process,
			"service":                    s.service,
			"cloudflare_proxied_domains": sampleDomains,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sortFindingsByRuleAsset(findings)
	return findings, nil
}

func collectCloudflareProxiedSignals(eval core.EvalContext) (domains []string, originIPs map[string]bool, cfTargets map[string]bool) {
	originIPs = make(map[string]bool)
	cfTargets = make(map[string]bool)
	domainSet := make(map[string]bool)

	for _, kind := range []string{"cloudflare.dns_record", "cloudflare.record", "cloudflare.exposure", "cf.dns_record"} {
		for _, f := range eval.FactsOfKind(kind) {
			proxied, _ := boolVal(f.Data, "proxied")
			tunnel, _ := boolVal(f.Data, "tunnel")
			content := strings.TrimSpace(strVal(f.Data, "content"))
			if strings.Contains(strings.ToLower(content), "cfargotunnel.com") {
				tunnel = true
			}
			if !proxied || tunnel {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(strVal(f.Data, "name")))
			if name != "" && !domainSet[name] {
				domainSet[name] = true
				domains = append(domains, name)
			}
			if addr, err := netip.ParseAddr(content); err == nil {
				originIPs[addr.Unmap().String()] = true
			}
		}
	}

	for _, f := range eval.FactsOfKind("external.cdn_exposure") {
		fronted, _ := boolVal(f.Data, "cdn_fronted")
		prov := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		if fronted && prov == "cloudflare" {
			if f.TargetID != "" {
				cfTargets[f.TargetID] = true
			}
			host := strings.ToLower(strings.TrimSpace(strVal(f.Data, "host")))
			if host != "" && !domainSet[host] {
				domainSet[host] = true
				domains = append(domains, host)
			}
		}
	}

	sort.Strings(domains)
	return domains, originIPs, cfTargets
}

func isNonstandardOriginAPIPort(port int) bool {
	switch port {
	case 8443, 2053, 2083, 2087, 2096, 8080, 8081, 8880:
		return true
	default:
		return false
	}
}

func sortFindingsByRuleAsset(findings []core.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Asset.ID < findings[j].Asset.ID
	})
}
