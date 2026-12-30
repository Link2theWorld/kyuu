package zerotrust

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// AI-era recon surface and CDN origin bypass rule IDs.
const (
	RuleL0TLSIPCertLeak                    = "l0.tls_ip_cert_leak"
	RuleL0AIReconMetadataLeak              = "l0.ai_recon_metadata_leak"
	RuleNetworkNonstandardOriginAPIExposed = "network.nonstandard_origin_api_exposed"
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
		mk(RuleProxyMissingSSLRejectHandshake, evaluateProxyMissingSSLRejectHandshake),
		mk(RuleProxyVersionShown, evaluateProxyVersionShown),
		mk(RuleProxyVisitorsHidden, evaluateProxyVisitorsHidden),
		mk(RuleProxyScriptsInUploads, evaluateProxyScriptsInUploads),
		mk(RuleNetworkNonstandardOriginAPIExposed, evaluateNetworkNonstandardOriginAPIExposed),
	}, webExposureRules(mk)...)
}

// HasL0AIReconZT05Evidence reports whether eval contains L0 AI recon metadata or assessed web bundle facts.
func HasL0AIReconZT05Evidence(eval core.EvalContext) bool {
	return core.HasAnyFacts(eval, core.FactKindL0AIReconMetadata) || hasAssessedWebBundles(eval)
}

// evaluateL0TLSIPCertLeak reports what evaluateProxyMissingSSLRejectHandshake does, seen from the outside. A certificate
// that the settings of a web server explain is left to that rule, which knows where to change it.
func evaluateL0TLSIPCertLeak(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)
	servers := publicWebServers(eval)
	cloudflare := behindCloudflare(eval)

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
		// Nobody looks for servers at an address of the inside.
		if isLoopbackAddr(host) || isPrivateIP(host) {
			continue
		}
		dedup := fmt.Sprintf("%s|%s:%d", f.TargetID, host, port)
		explained := slices.ContainsFunc(servers, func(w publicWebServer) bool {
			at, _ := w.shownCertificates()
			return w.targetID == f.TargetID && slices.ContainsFunc(at, func(a website.TLSAddress) bool { return a.Port == port })
		})
		if seen[dedup] || explained {
			continue
		}
		seen[dedup] = true

		// Everybody can look up the names in certificates of public authorities. They tell more when the website is
		// behind Cloudflare, or when they are for the inside.
		hasInternal, _ := boolVal(f.Data, "has_internal_subdomain")
		severity := core.RiskLow
		if hasInternal || cloudflare(f.TargetID, leaked) {
			severity = core.RiskMedium
		}

		sample := leaked
		if len(sample) > 4 {
			sample = sample[:4]
		}
		assetID := fmt.Sprintf("%s:tls_ip:%s:%d", f.TargetID, host, port)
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
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateProxyRejectBareIPTLS},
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

// evaluateL0AIReconMetadataLeak reports a description of the whole API that is open to everybody, and versions of the
// software. What is made to be read by everybody, such as robots.txt, is no leak.
func evaluateL0AIReconMetadataLeak(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	seen := make(map[string]bool)
	for _, f := range eval.FactsOfKind(core.FactKindL0AIReconMetadata) {
		docs, fields := strSliceVal(f.Data, "exposed_openapi_paths"), strSliceVal(f.Data, "health_leaked_fields")
		ref := webOriginOf(f)
		dedup := ref.targetID + "|" + ref.hostPort()
		if len(docs)+len(fields) == 0 || seen[dedup] {
			continue
		}
		seen[dedup] = true

		finding := ref.finding(eval, RuleL0AIReconMetadataLeak, "ai_recon_meta", "", "")
		finding.Severity = core.RiskLow
		finding.Title = "Software versions shown to everybody on " + ref.hostPort()
		var parts []string
		if len(docs) > 0 {
			finding.Severity = core.RiskMedium
			finding.Title = "API description open to everybody on " + ref.hostPort()
			parts = append(parts, "a description of the API at "+strings.Join(docs, ", "))
		}
		if len(fields) > 0 {
			parts = append(parts, strings.Join(fields, ", ")+" at /health")
		}
		finding.Remediation = core.RemediationPlan{TemplateID: remediation.TemplateReconHideMetadata}
		finding.Explanation = fmt.Sprintf("%s shows everybody %s. Attackers read it to find routes, parameters and known holes without trying.", ref.hostPort(), strings.Join(parts, " and "))
		finding.SetEvidence(ref.evidence([]string{"T1594"}, map[string]any{"exposed_openapi_paths": docs, "health_leaked_fields": fields}))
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
		// Skip sockets that a rule for the service behind them reports.
		if isSSHSocket(s) || isWindowsRemoteSocket(s) || s.forOwner() {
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
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateZT02ClosePort},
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

	var records []core.Fact
	for _, kind := range []string{"cloudflare.dns_record", "cloudflare.record", "cloudflare.exposure", "cf.dns_record"} {
		records = append(records, eval.FactsOfKind(kind)...)
	}
	dnsName := func(s string) string { return strings.ToLower(strings.Trim(s, ". ")) }
	content := func(f core.Fact) string {
		return dnsName(firstNonEmptyStr(strVal(f.Data, "content"), strVal(f.Data, "target")))
	}
	pointsTo := make(map[string][]string)
	for _, f := range records {
		name := dnsName(strVal(f.Data, "name"))
		pointsTo[name] = append(pointsTo[name], content(f))
	}
	for _, f := range records {
		proxied, _ := boolVal(f.Data, "proxied")
		tunnel, _ := boolVal(f.Data, "tunnel")
		if !proxied || tunnel || strings.Contains(content(f), "cfargotunnel.com") {
			continue
		}
		// A name that stands for another one is followed to the addresses behind it.
		ends := []string{content(f)}
		var addresses []string
		for i := 0; i < len(ends) && i < 20; i++ {
			if addr, err := netip.ParseAddr(ends[i]); err == nil {
				addresses = append(addresses, addr.Unmap().String())
			} else if ends[i] != "" {
				ends = append(ends, pointsTo[ends[i]]...)
			}
		}
		// What stands for a name of somebody else is at a hosting company, not on a server that is looked at here.
		if len(addresses) == 0 && ends[0] != "" {
			continue
		}
		name := dnsName(strVal(f.Data, "name"))
		if name != "" && !domainSet[name] {
			domainSet[name] = true
			domains = append(domains, name)
		}
		for _, ip := range addresses {
			originIPs[ip] = true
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
