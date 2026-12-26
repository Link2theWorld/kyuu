package agents

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

var (
	safeWAFHeaderNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	safeWAFHostnameRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	safeWAFPathRe       = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,120}$`)
)

// knownSpecificUAMarkers lists specific autonomous-agent or offensive-scanner UA tokens safe to match in WAF rules
// without risking false positives against ordinary browser User-Agents.
var knownSpecificUAMarkers = []string{
	"artex-agent", "artex", "pentagi", "hexstrike", "cairn", "cai-agent",
	"strix", "xbow", "burp-ai", "nebula-agent", "pentestgpt", "autogpt-pentest",
	"nuclei", "sqlmap", "nikto", "ffuf", "gobuster", "feroxbuster", "dirsearch",
	"wpscan", "masscan", "zgrab", "httpx", "acunetix", "nessus", "openvas",
	"reconprobe", "cyberstrikeai", "cyberstrike/",
}

func shouldExposeAutoDefenseTools(bb *Blackboard, providers Providers) bool {
	if providers.WAF != nil || providers.Firewall != nil {
		return true
	}
	if bb == nil {
		return false
	}
	if bb.HasActiveAnomaly() {
		return true
	}
	p := bb.AutoDefensePolicy()
	return p.Enabled || p.AllowWAFModify || p.AllowFirewallHotDeploy
}

func registerAutoDefenseTools(reg *ToolRegistry, bb *Blackboard, providers Providers) {
	reg.MustRegister(ToolSpec{
		Name:        "inspect_waf_and_firewall",
		Description: "Inspect currently active WAF rules (Cloudflare or local Nginx/Caddy) and host firewall state before proposing or deploying changes.",
		ArgsSchema:  `{"target_id":"optional string","zone_id":"optional string"}`,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			target := bb.Target()
			if tid := strArg(args, "target_id"); tid != "" {
				target.TargetID = tid
			}
			zoneID := strArg(args, "zone_id")
			if zoneID == "" {
				for _, a := range bb.Anomalies() {
					if a.ZoneID != "" {
						zoneID = a.ZoneID
						break
					}
				}
			}

			out := map[string]any{
				"waf_configured":      providers.WAF != nil,
				"firewall_configured": providers.Firewall != nil,
				"policy_mode":         bb.AutoDefensePolicy().EffectiveMode(),
			}
			if providers.WAF != nil {
				rules, err := providers.WAF.InspectWAF(ctx, target, zoneID)
				if err != nil {
					out["waf_error"] = err.Error()
				} else {
					out["waf_rules_count"] = len(rules)
					out["waf_rules"] = rules
				}
			}
			if providers.Firewall != nil {
				state, err := providers.Firewall.InspectFirewall(ctx, target)
				if err != nil {
					out["firewall_error"] = err.Error()
				} else {
					out["firewall_state"] = state
				}
			}
			return out, nil
		},
	})

	reg.MustRegister(ToolSpec{
		Name:        "preview_waf_rule",
		Description: "Compile and safety-validate a structured WAF rule expression (Cloudflare or local Nginx/Caddy) without applying it.",
		ArgsSchema:  `{"backend":"cloudflare|local_nginx|local_caddy|auto","zone_id":"optional string","target_id":"optional string","rule_id":"optional rule that KYUU created, to change it","action":"managed_challenge|js_challenge|block|rate_limit|log","source_cidrs":[],"hostnames":[],"path_prefixes":[],"path_contains":[],"methods":[],"user_agent_contains":[],"header_matches":{},"header_exists":[],"rate_limit":{"requests_per_period":20,"period_seconds":60,"mitigation_seconds":600},"ttl":"1h","reason":"string"}`,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			if providers.WAF == nil {
				return nil, errors.New("agents: no WAF provider configured")
			}
			spec, err := parseWAFRuleSpecArgs(bb, args, true)
			if err != nil {
				return nil, err
			}
			return providers.WAF.PreviewWAFRule(ctx, spec)
		},
	})

	reg.MustRegister(ToolSpec{
		Name:        "upsert_waf_rule",
		Description: "Create a policy-gated, TTL-bounded WAF rule on Cloudflare or local Nginx/Caddy, or change one that KYUU created.",
		ArgsSchema:  `{"backend":"cloudflare|local_nginx|local_caddy|auto","zone_id":"optional string","target_id":"optional string","rule_id":"optional rule that KYUU created","description":"optional string","action":"managed_challenge|js_challenge|block|rate_limit|log","source_cidrs":[],"hostnames":[],"path_prefixes":[],"path_contains":[],"methods":[],"user_agent_contains":[],"header_matches":{},"header_exists":[],"rate_limit":{"requests_per_period":20,"period_seconds":60,"mitigation_seconds":600},"ttl":"1h","reason":"string","dry_run":false,"anomaly_id":"optional string"}`,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			if providers.WAF == nil {
				return nil, errors.New("agents: no WAF provider configured")
			}
			policy := bb.AutoDefensePolicy()
			mode := policy.EffectiveMode()

			spec, err := parseWAFRuleSpecArgs(bb, args, false)
			if err != nil {
				return nil, err
			}
			if !policy.AllowWAFModify {
				if !spec.DryRun && mode != core.AutoDefenseModeObserve && mode != core.AutoDefenseModeDryRun {
					return nil, errors.New("agents: auto_defense policy disables WAF modification (enable auto_defense.allow_waf_modify or --allow-waf-modify)")
				}
				spec.DryRun = true
			}
			if mode == core.AutoDefenseModeObserve || mode == core.AutoDefenseModeDryRun {
				spec.DryRun = true
			}
			spec.ApproveOnly = mode == core.AutoDefenseModeApproveOnly && !spec.DryRun

			res, err := providers.WAF.UpsertWAFRule(ctx, spec)
			if err != nil {
				return nil, err
			}
			bb.AddWAFAction(res)
			return res, nil
		},
	})

	reg.MustRegister(ToolSpec{
		Name:        "hot_deploy_firewall_rule",
		Description: "Atomically hot-deploy a policy-gated, TTL-bounded, anti-lockout-verified firewall rule (block_source, restrict_service_port, rate_limit_port, block_oob_egress).",
		ArgsSchema:  `{"target_id":"optional string","kind":"block_source|restrict_service_port|rate_limit_port|block_oob_egress","source":"ip_or_cidr","port":443,"proto":"tcp|udp","rate_per_sec":20,"burst":40,"domains":[],"allow_cidrs":[],"ttl":"1h","reason":"string","dry_run":false,"anomaly_id":"optional string"}`,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			if providers.Firewall == nil {
				return nil, errors.New("agents: no firewall hot-deploy provider configured")
			}
			policy := bb.AutoDefensePolicy()
			mode := policy.EffectiveMode()

			spec, target, err := parseFirewallRuleSpecArgs(bb, args)
			if err != nil {
				return nil, err
			}
			if !policy.AllowFirewallHotDeploy {
				if !spec.DryRun && mode != core.AutoDefenseModeObserve && mode != core.AutoDefenseModeDryRun {
					return nil, errors.New("agents: auto_defense policy disables firewall hot-deployment (enable auto_defense.allow_firewall_hot_deploy or --allow-firewall-hot-deploy)")
				}
				spec.DryRun = true
			}
			if mode == core.AutoDefenseModeObserve || mode == core.AutoDefenseModeDryRun {
				spec.DryRun = true
			}
			spec.ApproveOnly = mode == core.AutoDefenseModeApproveOnly && !spec.DryRun

			res, err := providers.Firewall.HotDeployFirewallRule(ctx, target, spec)
			if err != nil {
				return nil, err
			}
			bb.AddFirewallAction(res)
			return res, nil
		},
	})

	reg.MustRegister(ToolSpec{
		Name:        "rollback_defense_rule",
		Description: "Roll back a previously deployed Kyuu-managed WAF or firewall rule by action_id or rollback_token.",
		ArgsSchema:  `{"action_id":"string","plane":"waf|firewall|auto","reason":"string"}`,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			policy := bb.AutoDefensePolicy()
			mode := policy.EffectiveMode()
			if mode != core.AutoDefenseModeAuto {
				return nil, fmt.Errorf("agents: rollback_defense_rule requires auto mode (current mode: %s)", mode)
			}
			actionID := strArg(args, "action_id")
			if actionID == "" {
				return nil, errors.New("agents: rollback_defense_rule requires action_id")
			}
			reason := firstNonEmpty(strArg(args, "reason"), "autonomous rollback requested by ResponseAgent")
			plane := strings.ToLower(firstNonEmpty(strArg(args, "plane"), "auto"))
			switch plane {
			case "waf", "firewall", "auto":
			default:
				return nil, fmt.Errorf("agents: invalid rollback plane %q (allowed: waf, firewall, auto)", plane)
			}
			if plane == "waf" && !policy.AllowWAFModify {
				return nil, errors.New("agents: WAF rollback blocked because auto_defense.allow_waf_modify is disabled")
			}
			if plane == "firewall" && !policy.AllowFirewallHotDeploy {
				return nil, errors.New("agents: firewall rollback blocked because auto_defense.allow_firewall_hot_deploy is disabled")
			}
			if plane == "auto" && !policy.AllowWAFModify && !policy.AllowFirewallHotDeploy {
				return nil, errors.New("agents: rollback requires allow_waf_modify or allow_firewall_hot_deploy")
			}
			target := bb.Target()

			if (plane == "waf" || plane == "auto") && policy.AllowWAFModify && providers.WAF != nil {
				res, err := providers.WAF.RollbackWAFRule(ctx, actionID, reason)
				if err == nil && res.Status != "not_found" {
					return res, nil
				}
				if plane == "waf" {
					return res, err
				}
			}
			if (plane == "firewall" || plane == "auto") && policy.AllowFirewallHotDeploy && providers.Firewall != nil {
				return providers.Firewall.RollbackFirewallRule(ctx, target, actionID, reason)
			}
			return nil, fmt.Errorf("agents: no authorized provider available to roll back action %q on plane %q", actionID, plane)
		},
	})

	reg.MustRegister(ToolSpec{
		Name:        "list_active_defense_actions",
		Description: "List active, pending, or recent Kyuu-managed WAF and firewall enforcement actions.",
		ArgsSchema:  `{"status":"active|pending|all","limit":20}`,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			status := strings.ToLower(firstNonEmpty(strArg(args, "status"), "active"))
			limit := intArg(args, "limit", 20)
			if limit <= 0 || limit > 100 {
				limit = 20
			}
			seen := make(map[string]bool)
			var combined []DefenseActionSummary
			appendUnique := func(items []DefenseActionSummary) {
				for _, it := range items {
					key := it.Plane + ":" + it.ActionID
					if it.ActionID != "" && seen[key] {
						continue
					}
					seen[key] = true
					combined = append(combined, it)
				}
			}
			if providers.WAF != nil {
				if list, err := providers.WAF.ListWAFActions(ctx, status, limit); err == nil {
					appendUnique(list)
				}
			}
			if providers.Firewall != nil {
				if list, err := providers.Firewall.ListFirewallActions(ctx, status, limit); err == nil {
					appendUnique(list)
				}
			}
			if len(combined) > limit {
				combined = combined[:limit]
			}
			return map[string]any{
				"status":  status,
				"count":   len(combined),
				"actions": combined,
			}, nil
		},
	})
}

func runDeterministicAnomalyMitigation(ctx context.Context, tools *ToolRegistry, bb *Blackboard, providers Providers) error {
	anomalies := bb.Anomalies()
	if len(anomalies) == 0 || (providers.WAF == nil && providers.Firewall == nil) {
		return nil
	}

	_, _ = tools.Execute(ctx, "inspect_waf_and_firewall", nil)

	policy := bb.AutoDefensePolicy()
	mode := policy.EffectiveMode()
	ttlStr := policy.ClampTTL(0).String()

	// Cap deterministic anomaly batch to prevent runaway rule bursts.
	maxBundles := len(anomalies)
	if maxBundles > 4 {
		maxBundles = 4
	}

	var errs []error

	// 1. Deterministic WAF rule preview + upsert (when no WAF action has been taken yet).
	// Never let a single WAF validation/backend failure abort remaining WAF rules or firewall hot-deploy.
	if providers.WAF != nil && len(bb.WAFActions()) == 0 {
		wafCount := 0
		for _, a := range anomalies[:maxBundles] {
			wafSpecs := buildDeterministicWAFPlan(a, policy, ttlStr)
			for _, wafArgs := range wafSpecs {
				if wafCount >= 4 {
					break
				}
				_, _ = tools.Execute(ctx, "preview_waf_rule", wafArgs)

				if policy.AllowWAFModify || mode == core.AutoDefenseModeDryRun {
					if !policy.AllowWAFModify || mode == core.AutoDefenseModeObserve || mode == core.AutoDefenseModeDryRun {
						wafArgs["dry_run"] = true
					}
					if _, err := tools.Execute(ctx, "upsert_waf_rule", wafArgs); err != nil {
						errs = append(errs, err)
						bb.AppendTrace(RoleResponse, TraceToolResult, 0, "upsert_waf_rule",
							"deterministic WAF rule failed; continuing mitigation",
							map[string]string{"error": core.SanitizeUntrustedText(err.Error(), 200)})
						continue
					}
				}
				wafCount++
			}
		}
	}

	// 2. Deterministic Firewall hot-deployment (when no firewall action has been taken yet).
	if providers.Firewall != nil && len(bb.FirewallActions()) == 0 {
		if policy.AllowFirewallHotDeploy || mode == core.AutoDefenseModeDryRun {
			seenSubjects := make(map[string]bool)
			deployedCount := 0
			for _, a := range anomalies[:maxBundles] {
				fwSpecs := buildDeterministicFirewallArgs(a, bb.Target(), policy, ttlStr)
				for _, fwArgs := range fwSpecs {
					if deployedCount >= 4 {
						break
					}
					subjKey := fmt.Sprintf("%v|%v|%v", fwArgs["kind"], fwArgs["source"], fwArgs["port"])
					if seenSubjects[subjKey] {
						continue
					}
					seenSubjects[subjKey] = true
					if !policy.AllowFirewallHotDeploy || mode == core.AutoDefenseModeObserve || mode == core.AutoDefenseModeDryRun {
						fwArgs["dry_run"] = true
					}
					if _, err := tools.Execute(ctx, "hot_deploy_firewall_rule", fwArgs); err != nil {
						errs = append(errs, err)
						bb.AppendTrace(RoleResponse, TraceToolResult, 0, "hot_deploy_firewall_rule",
							"deterministic firewall hot-deploy failed; continuing mitigation",
							map[string]string{"error": core.SanitizeUntrustedText(err.Error(), 200)})
						continue
					}
					deployedCount++
				}
			}
		}
	}

	if len(errs) > 0 && len(bb.WAFActions()) == 0 && len(bb.FirewallActions()) == 0 {
		return errors.Join(errs...)
	}
	return nil
}

func buildDeterministicWAFPlan(a AnomalySummary, policy AutoDefensePolicy, ttlStr string) []map[string]any {
	var out []map[string]any

	hasProxyBypass := sliceContainsString(a.Signals, "proxy_bypass_header_probe") || len(a.ProxyBypassHeaders) > 0
	// A program in front of the site can send these headers with the request of every visitor, so the rule names the source.
	if sources := sourceCIDRs(a); hasProxyBypass && len(sources) > 0 {
		hdrs := sanitizeHeaderNameSlice(a.ProxyBypassHeaders)
		if len(hdrs) == 0 {
			hdrs = []string{"X-Original-URL", "X-Rewrite-URL"}
		}
		bypassAction := "block"
		if a.Severity.Weight() < core.RiskHigh.Weight() {
			bypassAction = firstNonEmpty(policy.DefaultWAFAction, core.DefaultAutoDefenseWAFAction)
		}
		bypassArgs := map[string]any{
			"backend":       firstNonEmpty(policy.WAFBackend, "auto"),
			"action":        bypassAction,
			"source_cidrs":  sources,
			"header_exists": hdrs,
			"ttl":           ttlStr,
			"reason":        whatFor(a),
			"description":   fmt.Sprintf("kyuu anti-artex proxy-bypass: %s", a.BundleID),
			"anomaly_id":    a.BundleID,
		}
		if a.ZoneID != "" {
			bypassArgs["zone_id"] = a.ZoneID
		}
		if a.TargetID != "" {
			bypassArgs["target_id"] = a.TargetID
		}
		// Intentionally omit `hostnames` on HeaderExists proxy-bypass rules so attacker-rotated or
		// malformed Host headers can neither bypass protection on real vhosts nor trigger rule rejection.
		out = append(out, bypassArgs)
	}

	if primary := buildDeterministicWAFArgs(a, policy, ttlStr); primary != nil {
		out = append(out, primary)
	}
	return out
}

// ruleEvidence returns what the anomalies say about a rule against these sources. A person decides when every anomaly about
// them asks for one. A rule without a source is judged by all of the anomalies, and is no part of an attack.
func ruleEvidence(anomalies []AnomalySummary, sources []string) RuleEvidence {
	ev := RuleEvidence{Confirmed: len(sources) > 0}
	for _, source := range sources {
		shows := func(a AnomalySummary) bool { return a.SourceVerified && a.names(source) }
		ev.Confirmed = ev.Confirmed && slices.ContainsFunc(anomalies, shows)
	}
	asks := true
	for _, a := range anomalies {
		if len(sources) > 0 && !slices.ContainsFunc(sources, a.names) {
			continue
		}
		if len(sources) > 0 && a.Deed.Worse(ev.Deed) {
			ev.Deed = a.Deed
		}
		ev.Ask = core.AskReason(firstNonEmpty(string(ev.Ask), string(a.AskFirst)))
		asks = asks && a.AskFirst != ""
	}
	if !asks {
		ev.Ask = ""
	}
	return ev
}

// names reports whether the anomaly is about this source.
func (a AnomalySummary) names(source string) bool {
	p, err := core.ParseAddrOrPrefix(source)
	return err == nil && slices.ContainsFunc(slices.Concat(a.SourceIPs, a.SourceCIDRs), func(s string) bool {
		seen, err := core.ParseAddrOrPrefix(s)
		return err == nil && (seen == p || core.OneClient(p) && core.ClientNetwork(seen.Addr()) == p)
	})
}

// whatFor says what an action is for, in words that the owner of the server knows.
func whatFor(a AnomalySummary) string {
	what := a.Deed.String()
	if cameOnce(a) || what == "" {
		return firstNonEmpty(a.Summary, "Signs of an attack: "+a.Category)
	}
	return strings.ToUpper(what[:1]) + what[1:]
}

// cameOnce reports an anomaly about many clients that sent a request or two each. Its summary says what they did.
func cameOnce(a AnomalySummary) bool { return sliceContainsString(a.Signals, "one_shot_sources") }

// onlySSH reports an anomaly that sshd saw and no website did.
func onlySSH(a AnomalySummary) bool {
	return len(a.Signals) > 0 && len(a.Paths) == 0 && !slices.ContainsFunc(a.Signals, func(s string) bool { return !strings.HasPrefix(s, "ssh_") })
}

// sourceCIDRs returns the networks that an anomaly came from, for a rule of a web firewall.
func sourceCIDRs(a AnomalySummary) []string {
	var cidrs []string
	seenCIDR := make(map[string]bool)
	addCIDR := func(raw string) {
		c := normalizeToCIDRString(raw)
		if c != "" && !seenCIDR[c] {
			seenCIDR[c] = true
			cidrs = append(cidrs, c)
		}
	}
	for _, c := range a.SourceCIDRs {
		addCIDR(c)
	}
	for _, ip := range a.SourceIPs {
		if addr, err := netip.ParseAddr(ip); err == nil {
			ip = core.ClientNetwork(addr).String() // the rule leaves out the addresses that are never blocked
		}
		addCIDR(ip)
	}
	return cidrs
}

func buildDeterministicWAFArgs(a AnomalySummary, policy AutoDefensePolicy, ttlStr string) map[string]any {
	if onlySSH(a) {
		return nil // SSH does not pass a web firewall.
	}
	cidrs := sourceCIDRs(a)
	uaMatches := extractSpecificUAMarkers(a.UserAgents)
	var pathPrefixes []string
	for _, p := range a.Paths {
		if clean := normalizePathPrefix(p); clean != "" {
			pathPrefixes = append(pathPrefixes, clean)
		}
		if len(pathPrefixes) >= 3 {
			break
		}
	}

	hasExploit := sliceContainsString(a.Signals, "exploit_payload_detected")
	hasJWTAlgNone := sliceContainsString(a.Signals, "jwt_alg_none_probe")
	hasMultiPort := sliceContainsString(a.Signals, "multi_port_stage_progression")
	hasCaptchaOCR := sliceContainsString(a.Signals, "captcha_ocr_burst")
	hasCrossCT := sliceContainsString(a.Signals, "cross_content_type_schema_fuzz")
	hasCredBridge := sliceContainsString(a.Signals, "credential_bridge_path_hunt")
	hasVhostEnum := sliceContainsString(a.Signals, "vhost_header_enumeration")
	hasProxyBypass := sliceContainsString(a.Signals, "proxy_bypass_header_probe") || len(a.ProxyBypassHeaders) > 0

	if len(pathPrefixes) == 0 {
		switch {
		case hasCaptchaOCR || hasCrossCT:
			pathPrefixes = []string{"/captcha", "/login", "/register", "/api/v1/auth/"}
		case hasCredBridge:
			pathPrefixes = []string{"/.env", "/.git/HEAD", "/id_rsa", "/backup.zip", "/openapi.json"}
		}
	}

	if len(cidrs) == 0 && len(uaMatches) == 0 && len(pathPrefixes) == 0 {
		return nil
	}

	action := firstNonEmpty(policy.DefaultWAFAction, core.DefaultAutoDefenseWAFAction)
	var rateLimit map[string]any

	switch {
	case a.Severity == core.RiskIntrusion || a.Severity == core.RiskCritical || a.Category == "exploit_attempt" || a.Category == "canary_intrusion" || hasExploit || hasJWTAlgNone || hasMultiPort:
		action = "block"
	case hasCaptchaOCR || hasCrossCT:
		action = "rate_limit"
		rateLimit = map[string]any{
			"requests_per_period": 15,
			"period_seconds":      60,
			"mitigation_seconds":  600,
		}
	case cameOnce(a): // which a limit for each address does not notice
	case a.Category == "auth_bruteforce" || a.Category == "distributed_replay":
		action = "rate_limit"
		rateLimit = map[string]any{
			"requests_per_period": 20,
			"period_seconds":      60,
			"mitigation_seconds":  600,
		}
	}

	args := map[string]any{
		"backend":     firstNonEmpty(policy.WAFBackend, "auto"),
		"action":      action,
		"ttl":         ttlStr,
		"reason":      whatFor(a),
		"description": fmt.Sprintf("kyuu auto-defense: %s (%s)", a.Category, a.BundleID),
		"anomaly_id":  a.BundleID,
	}
	if a.ZoneID != "" {
		args["zone_id"] = a.ZoneID
	}
	if a.TargetID != "" {
		args["target_id"] = a.TargetID
	}
	if len(cidrs) > 0 {
		args["source_cidrs"] = cidrs
	}
	if len(uaMatches) > 0 {
		args["user_agent_contains"] = uaMatches
	}
	if len(pathPrefixes) > 0 {
		args["path_prefixes"] = pathPrefixes
	}
	if !hasVhostEnum && !hasProxyBypass {
		if safeHost := normalizeSafeWAFHostname(a.Hostname); safeHost != "" {
			args["hostnames"] = []string{safeHost}
		}
	}
	if len(a.Methods) > 0 && len(a.Methods) <= 3 {
		args["methods"] = a.Methods
	}
	if rateLimit != nil {
		args["rate_limit"] = rateLimit
	}
	return args
}

func buildDeterministicFirewallArgs(a AnomalySummary, target TargetSpec, policy AutoDefensePolicy, ttlStr string) []map[string]any {
	var out []map[string]any
	targetID := firstNonEmpty(a.TargetID, target.TargetID, target.Host)
	reason := whatFor(a)

	// Host compromise with OOB exfiltration domain -> block_oob_egress.
	if a.Category == "host_compromise" && sliceContainsString(a.Signals, "oob_exfiltration_endpoint") && a.Hostname != "" {
		out = append(out, map[string]any{
			"target_id":  targetID,
			"kind":       "block_oob_egress",
			"domains":    []string{a.Hostname},
			"ttl":        ttlStr,
			"reason":     reason,
			"anomaly_id": a.BundleID,
		})
		return out
	}

	// Concrete verified sources or explicit CIDRs -> block_source on high-confidence active attacks.
	var sources []string
	for _, c := range a.SourceCIDRs {
		if norm := normalizeToCIDRString(c); norm != "" {
			sources = append(sources, norm)
		}
	}
	if len(sources) == 0 && a.SourceVerified && a.Category != "distributed_replay" { // none of those did much
		for _, ip := range a.SourceIPs {
			if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil && addr.Zone() == "" {
				sources = append(sources, addr.Unmap().String())
			}
		}
	}

	shouldBlockSource := a.Severity.Weight() >= core.RiskCritical.Weight() ||
		a.Category == "artex_agent" || a.Category == "ai_pentest_agent" ||
		a.Category == "exploit_attempt" || a.Category == "canary_intrusion" ||
		a.Category == "edge_waf_correlated" || a.Category == "distributed_replay" ||
		sliceContainsString(a.Signals, "multi_port_stage_progression") ||
		sliceContainsString(a.Signals, "jwt_alg_none_probe") ||
		sliceContainsString(a.Signals, "proxy_bypass_header_probe") ||
		sliceContainsString(a.Signals, "credential_bridge_path_hunt") ||
		sliceContainsString(a.Signals, "captcha_ocr_burst") ||
		sliceContainsString(a.Signals, "cross_content_type_schema_fuzz")
	// Guesses and scans of the website. A limit on the port slows down the visitors, and a guesser needs a request now and then.
	onWeb := (a.Category == "auth_bruteforce" || a.Category == "automated_scanner") && !onlySSH(a)
	shouldBlockSource = shouldBlockSource || (onWeb && a.Severity.Weight() >= core.RiskHigh.Weight())

	if shouldBlockSource && len(sources) > 0 {
		lim := len(sources)
		if lim > 3 {
			lim = 3
		}
		for _, src := range sources[:lim] {
			out = append(out, map[string]any{
				"target_id":  targetID,
				"kind":       "block_source",
				"source":     src,
				"ttl":        ttlStr,
				"reason":     reason,
				"anomaly_id": a.BundleID,
			})
		}
		return out
	}

	// Without a verified source, or below HIGH -> rate_limit_port. The port of SSH is never limited, and a limit on the website
	// does not slow down somebody who guesses SSH passwords.
	if onWeb {
		port := target.Port
		if port <= 0 {
			port = 443
		}
		out = append(out, map[string]any{
			"target_id":    targetID,
			"kind":         "rate_limit_port",
			"port":         port,
			"proto":        "tcp",
			"rate_per_sec": 20,
			"burst":        40,
			"ttl":          ttlStr,
			"reason":       reason,
			"anomaly_id":   a.BundleID,
		})
	}
	return out
}

func parseWAFRuleSpecArgs(bb *Blackboard, args map[string]any, previewOnly bool) (WAFRuleSpec, error) {
	policy := bb.AutoDefensePolicy()
	backend := normalizeWAFBackend(firstNonEmpty(strArg(args, "backend"), policy.WAFBackend, "auto"))
	action := strings.ToLower(firstNonEmpty(strArg(args, "action"), policy.DefaultWAFAction, core.DefaultAutoDefenseWAFAction))
	switch action {
	case "managed_challenge", "js_challenge", "block", "rate_limit", "log":
	default:
		return WAFRuleSpec{}, fmt.Errorf("agents: invalid WAF action %q (allowed: managed_challenge, js_challenge, block, rate_limit, log)", action)
	}

	var cidrs []string
	for _, raw := range stringSliceArg(args, "source_cidrs") {
		if norm := normalizeToCIDRString(raw); norm != "" {
			cidrs = append(cidrs, norm)
		}
	}
	for _, raw := range stringSliceArg(args, "source_ips") {
		if norm := normalizeToCIDRString(raw); norm != "" {
			cidrs = append(cidrs, norm)
		}
	}

	rawHeaderExists := stringSliceArg(args, "header_exists")
	for _, h := range rawHeaderExists {
		if !safeWAFHeaderNameRe.MatchString(strings.TrimSpace(h)) {
			return WAFRuleSpec{}, fmt.Errorf("agents: invalid header_exists entry %q", h)
		}
	}
	pred := WAFRulePredicate{
		SourceCIDRs:       mergeUniqueStrings(nil, cidrs),
		Hostnames:         stringSliceArg(args, "hostnames"),
		PathPrefixes:      stringSliceArg(args, "path_prefixes"),
		PathContains:      stringSliceArg(args, "path_contains"),
		Methods:           upperStrings(stringSliceArg(args, "methods")),
		UserAgentContains: stringSliceArg(args, "user_agent_contains"),
		HeaderMatches:     stringMapArg(args, "header_matches"),
		HeaderExists:      sanitizeHeaderNameSlice(rawHeaderExists),
	}
	if pred.IsEmpty() {
		return WAFRuleSpec{}, errors.New("agents: WAF rule predicate cannot be empty (provide source_cidrs, path_prefixes, path_contains, user_agent_contains, hostnames, methods, header_matches, or header_exists)")
	}
	if len(pred.SourceCIDRs)+len(pred.PathPrefixes)+len(pred.PathContains)+len(pred.HeaderMatches)+len(pred.HeaderExists) == 0 {
		for _, text := range pred.UserAgentContains {
			if ofEveryBrowser(text) {
				return WAFRuleSpec{}, fmt.Errorf("agents: ordinary browsers have %q in their User-Agent, so the rule would be about every visitor: name the sources in source_cidrs, or a text that only the attacker sends", core.SanitizeUntrustedText(text, 80))
			}
		}
	}

	var rl *WAFRateLimitSpec
	if rlRaw, ok := args["rate_limit"].(map[string]any); ok && len(rlRaw) > 0 {
		rl = &WAFRateLimitSpec{
			RequestsPerPeriod: intArg(rlRaw, "requests_per_period", 20),
			PeriodSeconds:     intArg(rlRaw, "period_seconds", 60),
			MitigationSeconds: intArg(rlRaw, "mitigation_seconds", 600),
		}
	} else if action == "rate_limit" {
		rl = &WAFRateLimitSpec{
			RequestsPerPeriod: 20,
			PeriodSeconds:     60,
			MitigationSeconds: 600,
		}
	}

	var reqTTL time.Duration
	if rawTTL := strArg(args, "ttl"); rawTTL != "" {
		parsed, err := time.ParseDuration(rawTTL)
		if err != nil || parsed <= 0 {
			return WAFRuleSpec{}, fmt.Errorf("agents: invalid ttl %q", rawTTL)
		}
		reqTTL = parsed
	}
	clampedTTL := policy.ClampTTL(reqTTL)

	dryRun := previewOnly || boolArg(args, "dry_run")
	targetID := firstNonEmpty(strArg(args, "target_id"), bb.Target().TargetID)
	zoneID := strArg(args, "zone_id")
	if zoneID == "" {
		for _, a := range bb.Anomalies() {
			if a.ZoneID != "" {
				zoneID = a.ZoneID
				break
			}
		}
	}

	return WAFRuleSpec{
		Backend:     backend,
		ZoneID:      zoneID,
		TargetID:    targetID,
		RuleID:      strArg(args, "rule_id"),
		Description: core.SanitizeUntrustedText(strArg(args, "description"), 180),
		Action:      action,
		Predicate:   pred,
		RateLimit:   rl,
		TTL:         clampedTTL,
		Reason:      core.SanitizeUntrustedText(firstNonEmpty(strArg(args, "reason"), "autonomous anomaly mitigation"), 240),
		DryRun:      dryRun,
		AnomalyID:   strArg(args, "anomaly_id"),

		RuleEvidence: ruleEvidence(bb.Anomalies(), pred.SourceCIDRs),
	}, nil
}

func parseFirewallRuleSpecArgs(bb *Blackboard, args map[string]any) (FirewallRuleSpec, TargetSpec, error) {
	policy := bb.AutoDefensePolicy()
	kind := strings.ToLower(strArg(args, "kind"))
	switch kind {
	case "block_source", "restrict_service_port", "rate_limit_port", "block_oob_egress":
	default:
		return FirewallRuleSpec{}, TargetSpec{}, fmt.Errorf("agents: invalid firewall rule kind %q (allowed: block_source, restrict_service_port, rate_limit_port, block_oob_egress)", kind)
	}

	source := strings.TrimSpace(strArg(args, "source"))
	port := intArg(args, "port", 0)
	proto := strings.ToLower(firstNonEmpty(strArg(args, "proto"), "tcp"))
	if proto != "tcp" && proto != "udp" {
		return FirewallRuleSpec{}, TargetSpec{}, fmt.Errorf("agents: invalid firewall proto %q", proto)
	}
	ratePerSec := intArg(args, "rate_per_sec", 0)
	burst := intArg(args, "burst", 0)
	domains := stringSliceArg(args, "domains")
	allowCIDRs := stringSliceArg(args, "allow_cidrs")

	switch kind {
	case "block_source":
		if source == "" {
			return FirewallRuleSpec{}, TargetSpec{}, errors.New("agents: block_source requires source IP or CIDR")
		}
		if _, err := core.ParseAddrOrPrefix(source); err != nil {
			return FirewallRuleSpec{}, TargetSpec{}, fmt.Errorf("agents: invalid block_source %q: %w", source, err)
		}
	case "restrict_service_port":
		if port <= 0 || port > 65535 {
			return FirewallRuleSpec{}, TargetSpec{}, fmt.Errorf("agents: restrict_service_port requires valid port (got %d)", port)
		}
	case "rate_limit_port":
		if port <= 0 || port > 65535 {
			return FirewallRuleSpec{}, TargetSpec{}, fmt.Errorf("agents: rate_limit_port requires valid port (got %d)", port)
		}
		if ratePerSec <= 0 {
			ratePerSec = 20
		}
		if burst <= 0 {
			burst = ratePerSec * 2
		}
	case "block_oob_egress":
		if len(domains) == 0 {
			return FirewallRuleSpec{}, TargetSpec{}, errors.New("agents: block_oob_egress requires at least one domain")
		}
	}

	var reqTTL time.Duration
	if rawTTL := strArg(args, "ttl"); rawTTL != "" {
		parsed, err := time.ParseDuration(rawTTL)
		if err != nil || parsed <= 0 {
			return FirewallRuleSpec{}, TargetSpec{}, fmt.Errorf("agents: invalid ttl %q", rawTTL)
		}
		reqTTL = parsed
	}
	clampedTTL := policy.ClampTTL(reqTTL)

	target := bb.Target()
	targetID := firstNonEmpty(strArg(args, "target_id"), target.TargetID)
	target.TargetID = targetID
	var sources []string
	if kind == "block_source" {
		sources = []string{source}
	}
	evidence := ruleEvidence(bb.Anomalies(), sources)
	var severity core.RiskLevel
	evidence.Confirmed, severity = deriveFirewallEvidenceAttributes(bb.Anomalies(), kind, source, domains)

	return FirewallRuleSpec{
		TargetID:   targetID,
		Kind:       kind,
		Source:     source,
		Port:       port,
		Proto:      proto,
		RatePerSec: ratePerSec,
		Burst:      burst,
		Domains:    domains,
		AllowCIDRs: allowCIDRs,
		TTL:        clampedTTL,
		Reason:     core.SanitizeUntrustedText(firstNonEmpty(strArg(args, "reason"), "autonomous firewall hot-deploy"), 240),
		DryRun:     boolArg(args, "dry_run"),
		AnomalyID:  strArg(args, "anomaly_id"),
		Severity:   severity,

		RuleEvidence: evidence,
	}, target, nil
}

// deriveFirewallEvidenceAttributes deterministically computes Confirmed and Severity from blackboard
// AnomalySummary records so an LLM can never self-certify an unverified or hallucinated source IP.
func deriveFirewallEvidenceAttributes(anomalies []AnomalySummary, kind, source string, domains []string) (bool, core.RiskLevel) {
	highestSev := core.RiskHigh
	for _, a := range anomalies {
		if a.Severity.Weight() > highestSev.Weight() {
			highestSev = a.Severity
		}
	}

	switch kind {
	case "block_source":
		reqPfx, err := core.ParseAddrOrPrefix(strings.TrimSpace(source))
		if err != nil {
			return false, highestSev
		}
		matchedConfirmed := false
		matchedSev := core.RiskLevel("")
		for _, a := range anomalies {
			matched := false
			for _, ip := range a.SourceIPs {
				if p, pErr := core.ParseAddrOrPrefix(strings.TrimSpace(ip)); pErr == nil && p == reqPfx {
					matched = true
					break
				}
			}
			if !matched {
				for _, cidr := range a.SourceCIDRs {
					if p, pErr := core.ParseAddrOrPrefix(strings.TrimSpace(cidr)); pErr == nil && p == reqPfx {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
			if a.Severity.Weight() > matchedSev.Weight() {
				matchedSev = a.Severity
			}
			if a.SourceVerified && (a.Category != "distributed_replay" || !core.OneClient(reqPfx)) {
				matchedConfirmed = true
			}
		}
		if matchedSev == "" {
			matchedSev = highestSev
		}
		return matchedConfirmed, matchedSev

	case "block_oob_egress":
		if len(domains) == 0 {
			return false, highestSev
		}
		for _, a := range anomalies {
			if a.Hostname == "" {
				continue
			}
			for _, d := range domains {
				if strings.EqualFold(strings.TrimSpace(d), strings.TrimSpace(a.Hostname)) {
					return a.SourceVerified || a.Severity.Weight() >= core.RiskHigh.Weight(), a.Severity
				}
			}
		}
		return false, highestSev

	default:
		// rate_limit_port / restrict_service_port confirmed only when backed by active anomaly evidence.
		return len(anomalies) > 0, highestSev
	}
}

func normalizeWAFBackend(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto"
	case "cloudflare":
		return "cloudflare"
	case "local_nginx", "nginx":
		return "local_nginx"
	case "local_caddy", "caddy":
		return "local_caddy"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func normalizeToCIDRString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if pfx, err := core.ParseAddrOrPrefix(trimmed); err == nil {
		return pfx.String()
	}
	return ""
}

var reNumbers = regexp.MustCompile(`\d+`)

// anyVersion makes the User-Agents of all versions of a program the same.
func anyVersion(userAgent string) string {
	return reNumbers.ReplaceAllString(strings.ToLower(userAgent), "0")
}

var browserUserAgents = anyVersion(`
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36 Edg/138.0.0.0
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36 OPR/120.0.0.0
Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36
Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36
Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Mobile Safari/537.36
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1
Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/138.0.7204.119 Mobile/15E148 Safari/604.1
Mozilla/5.0 (iPad; CPU OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/140.0 Mobile/15E148 Safari/605.1.15
Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0
Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0
Mozilla/5.0 (Android 15; Mobile; rv:140.0) Gecko/140.0 Firefox/140.0
`)

// ofEveryBrowser reports whether a text is part of the User-Agent of ordinary visitors.
func ofEveryBrowser(text string) bool {
	return strings.Contains(browserUserAgents, anyVersion(strings.TrimSpace(text)))
}

func extractSpecificUAMarkers(uas []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, ua := range uas {
		lower := strings.ToLower(ua)
		for _, marker := range knownSpecificUAMarkers {
			if strings.Contains(lower, marker) {
				if !seen[marker] {
					seen[marker] = true
					out = append(out, marker)
					if len(out) >= 3 {
						return out
					}
				}
				break
			}
		}
	}
	return out
}

func normalizePathPrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.Trim(trimmed, "/") == "" {
		return ""
	}
	if q := strings.IndexByte(trimmed, '?'); q >= 0 {
		trimmed = trimmed[:q]
	}
	if strings.Contains(trimmed, "//") || strings.Trim(trimmed, "/") == "" {
		return ""
	}
	if !safeWAFPathRe.MatchString(trimmed) {
		return ""
	}
	lower := strings.ToLower(trimmed)
	for _, protected := range []string{"/_kyuu", "/relay", "/canary", "/api/v1/traps/callback", "/healthz"} {
		if lower == protected || strings.HasPrefix(lower, protected+"/") {
			return ""
		}
	}
	if len(trimmed) > 96 {
		trimmed = trimmed[:96]
	}
	return trimmed
}

func sliceContainsString(items []string, needle string) bool {
	for _, s := range items {
		if strings.EqualFold(strings.TrimSpace(s), needle) {
			return true
		}
	}
	return false
}

func strArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	s, _ := args[key].(string)
	return strings.TrimSpace(s)
}

func boolArg(args map[string]any, key string) bool {
	if args == nil {
		return false
	}
	b, _ := args[key].(bool)
	return b
}

func intArg(args map[string]any, key string, def int) int {
	if args == nil {
		return def
	}
	switch v := args[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return def
	}
}

func stringSliceArg(args map[string]any, key string) []string {
	if args == nil {
		return nil
	}
	switch v := args[key].(type) {
	case []string:
		return mergeUniqueStrings(nil, v)
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return mergeUniqueStrings(nil, out)
	case string:
		if strings.TrimSpace(v) != "" {
			return []string{strings.TrimSpace(v)}
		}
	}
	return nil
}

func stringMapArg(args map[string]any, key string) map[string]string {
	if args == nil {
		return nil
	}
	raw, ok := args[key].(map[string]any)
	if !ok || len(raw) == 0 {
		if sm, ok := args[key].(map[string]string); ok && len(sm) > 0 {
			cp := make(map[string]string, len(sm))
			for k, v := range sm {
				cp[k] = v
			}
			return cp
		}
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok && strings.TrimSpace(k) != "" && strings.TrimSpace(s) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func upperStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToUpper(strings.TrimSpace(s))
	}
	return out
}

func sanitizeHeaderNameSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	var out []string
	for _, raw := range in {
		h := strings.TrimSpace(raw)
		if h == "" || !safeWAFHeaderNameRe.MatchString(h) {
			continue
		}
		key := strings.ToLower(h)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// normalizeSafeWAFHostname validates an observed HTTP Host value before placing it into a WAF predicate,
// rejecting IP literals, host:port strings, underscores, or attacker-controlled non-DNS characters.
func normalizeSafeWAFHostname(raw string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || len(h) > 253 || strings.ContainsAny(h, ": \t\r\n/\\") || strings.Contains(h, "..") {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	if !safeWAFHostnameRe.MatchString(h) {
		return ""
	}
	return h
}
