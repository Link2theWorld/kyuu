package zerotrust

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// RuleZT02AIServiceConfig flags self-hosted AI service settings that hand the service to whoever reaches it, and
// AI listeners without auth of their own that leave loopback. Everything is read from facts already collected:
// whitelisted container settings (core.AIConfigFromEnv) and listening sockets.
const RuleZT02AIServiceConfig = "zt02.ai_service_config"

type aiConfigIssue struct {
	key     string
	label   string
	setting string
	fix     string
	// envKeys are the container environment variables the fix changes.
	envKeys  []string
	severity core.RiskLevel
	impact   core.ImpactLevel
	// raise marks issues that become one level worse when the service is reachable from the internet.
	raise bool
}

func evaluateAIServiceConfig(eval core.EvalContext) ([]core.Finding, error) {
	sockets := collectClassifiedSockets(eval)
	now := evalNow(eval)
	var findings []core.Finding

	// 1. Settings read from container environments.
	for _, cf := range eval.FactsOfKind("container.runtime") {
		if cf.TargetID == "" || core.IsExternalVantage(cf) {
			continue
		}
		ai, ok := core.AIServiceForImage(strVal(cf.Data, "image"))
		if !ok {
			continue
		}
		cfg := stringMapVal(cf.Data["ai_config"])
		if cfg == nil {
			continue
		}
		complete, _ := boolVal(cf.Data, "ai_env_complete")
		public := aiServiceReachablePublicly(sockets, cf.TargetID, ai.Slug)
		issues := aiConfigIssues(ai.Slug, cfg, complete, public)
		if len(issues) == 0 {
			continue
		}

		name := strVal(cf.Data, "name")
		severity := core.RiskLow
		impact := core.ImpactServiceCompromise
		labels := make([]string, 0, len(issues))
		keys := make([]string, 0, len(issues))
		settings := make([]string, 0, len(issues))
		fixes := make([]string, 0, len(issues))
		var envKeys []string
		for _, is := range issues {
			sev := is.severity
			if is.raise && public {
				sev = raiseRisk(sev)
			}
			if riskRank(sev) > riskRank(severity) {
				severity = sev
			}
			if is.impact.RankWeight() > impact.RankWeight() {
				impact = is.impact
			}
			labels = append(labels, is.label)
			keys = append(keys, is.key)
			if is.setting != "" {
				settings = append(settings, is.setting)
			}
			fixes = append(fixes, upperFirst(is.fix)+".")
			for _, k := range is.envKeys {
				if !containsString(envKeys, k) {
					envKeys = append(envKeys, k)
				}
			}
		}
		location := strVal(cf.Data, "compose_path")
		if location == "" {
			location = name
		}
		f := core.Finding{
			RuleID:   RuleZT02AIServiceConfig,
			Module:   ModuleID,
			Title:    ai.Display + " " + strings.Join(labels, " · "),
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "container",
				ID:       fmt.Sprintf("%s:container:%s", cf.TargetID, name),
				Name:     name,
				Host:     cf.TargetID,
				Location: location,
				Scope:    core.AssetScopeHost,
			},
			Reachability: aiServiceReachability(sockets, cf.TargetID, ai.Slug),
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT02AIServiceSettings,
				Params: map[string]string{
					"fix":          strings.Join(fixes, " "),
					"container":    name,
					"compose_path": strVal(cf.Data, "compose_path"),
					"keys":         strings.Join(envKeys, ","),
				},
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":             string(core.LawZT02),
			"service":            ai.Slug,
			"container":          name,
			"image":              strVal(cf.Data, "image"),
			"issues":             keys,
			"settings":           settings,
			"internet_reachable": public,
		})
		f.EnsureFingerprint(ai.Slug + ":" + name)
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	// 2. Listeners with no auth of their own that leave loopback. Internet exposure is zt02.public_management_panel.
	emitted := make(map[string]bool)
	for _, s := range sockets {
		ai, ok := aiServiceForSocket(s)
		if !ok || (ai.Slug != "mcp-inspector" && ai.Slug != "ollama") {
			continue
		}
		bind := strings.Trim(strings.TrimSpace(s.bindAddress), "[]")
		if bind == "" || isLoopbackAddr(bind) || s.reachability.IsPublic() || s.reachability.Level == core.ReachLocalOnly {
			continue
		}
		assetID := fmt.Sprintf("%s:%s:%d", s.targetID, s.proto, s.port)
		if emitted[assetID] {
			continue
		}
		emitted[assetID] = true
		severity := core.RiskMedium
		if ai.Slug == "mcp-inspector" {
			severity = core.RiskHigh
		}
		f := core.Finding{
			RuleID:   RuleZT02AIServiceConfig,
			Module:   ModuleID,
			Title:    fmt.Sprintf("%s %d listening on %s", ai.Display, s.port, s.bindAddress),
			Severity: severity,
			Impact:   ai.Impact,
			Asset: core.Asset{
				Type:     "socket",
				ID:       assetID,
				Name:     ai.Display,
				Host:     s.targetID,
				Location: fmt.Sprintf("%s:%d", s.bindAddress, s.port),
				Scope:    core.AssetScopeHost,
			},
			Reachability: s.reachability,
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT02PanelTunnelIsolate,
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		if f.Impact == "" {
			f.Impact = core.ImpactServiceCompromise
		}
		f.SetEvidence(map[string]any{
			"zt_law":       string(core.LawZT02),
			"service":      ai.Slug,
			"process":      s.process,
			"bind_address": s.bindAddress,
			"port":         s.port,
			"proto":        s.proto,
		})
		f.EnsureFingerprint(fmt.Sprintf("%s:%d:bind", ai.Slug, s.port))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Asset.ID < findings[j].Asset.ID })
	return findings, nil
}

// aiConfigIssues maps whitelisted settings to issues. Settings that were not set are never guessed from defaults,
// because these services also keep them in their own database.
func aiConfigIssues(slug string, cfg map[string]string, envComplete, public bool) []aiConfigIssue {
	var out []aiConfigIssue
	add := func(is aiConfigIssue) { out = append(out, is) }
	switch slug {
	case "open-webui":
		role := cfg["DEFAULT_USER_ROLE"]
		elevatedRole := role == "user" || role == "admin"
		switch {
		case cfg["WEBUI_AUTH"] == "false":
			add(aiConfigIssue{key: "login_off", label: "login off", setting: "WEBUI_AUTH=false",
				fix: "set WEBUI_AUTH=true", envKeys: []string{"WEBUI_AUTH"}, severity: core.RiskHigh, impact: core.ImpactRootOrEscape, raise: true})
		case cfg["ENABLE_SIGNUP"] == "true" && elevatedRole:
			add(aiConfigIssue{key: "signup_open", label: "sign-up open · default role " + role,
				setting: "ENABLE_SIGNUP=true, DEFAULT_USER_ROLE=" + role, fix: "set ENABLE_SIGNUP=false or DEFAULT_USER_ROLE=pending",
				envKeys:  []string{"ENABLE_SIGNUP", "DEFAULT_USER_ROLE"},
				severity: core.RiskHigh, impact: roleImpact(role), raise: true})
		case cfg["ENABLE_SIGNUP"] == "true":
			add(aiConfigIssue{key: "signup_open", label: "sign-up open", setting: "ENABLE_SIGNUP=true",
				fix: "set ENABLE_SIGNUP=false", envKeys: []string{"ENABLE_SIGNUP"}, severity: core.RiskMedium, impact: core.ImpactServiceCompromise, raise: true})
		case cfg["ENABLE_SIGNUP"] != "false" && elevatedRole:
			add(aiConfigIssue{key: "default_role", label: "new accounts skip approval", setting: "DEFAULT_USER_ROLE=" + role,
				fix: "set DEFAULT_USER_ROLE=pending", envKeys: []string{"DEFAULT_USER_ROLE"}, severity: core.RiskMedium, impact: roleImpact(role), raise: true})
		}
	case "litellm":
		if cfg["STORE_MODEL_IN_DB"] == "true" {
			add(aiConfigIssue{key: "store_model_in_db", label: "models editable through the API", setting: "STORE_MODEL_IN_DB=true",
				fix: "set STORE_MODEL_IN_DB=false", envKeys: []string{"STORE_MODEL_IN_DB"}, severity: core.RiskLow, impact: core.ImpactServiceCompromise, raise: true})
		}
		if envComplete && public && cfg["DISABLE_ADMIN_UI"] != "true" && cfg["SSO"] == "" {
			add(aiConfigIssue{key: "admin_ui_no_sso", label: "admin UI without SSO",
				fix: "set DISABLE_ADMIN_UI=true or put the admin UI behind SSO", envKeys: []string{"DISABLE_ADMIN_UI"}, severity: core.RiskMedium, impact: core.ImpactServiceCompromise})
		}
	case "mcp-inspector":
		if cfg["DANGEROUSLY_OMIT_AUTH"] == "true" {
			add(aiConfigIssue{key: "proxy_auth_off", label: "proxy auth off", setting: "DANGEROUSLY_OMIT_AUTH",
				fix: "remove DANGEROUSLY_OMIT_AUTH", envKeys: []string{"DANGEROUSLY_OMIT_AUTH"}, severity: core.RiskHigh, impact: core.ImpactRootOrEscape, raise: true})
		}
	}
	return out
}

// roleImpact: an admin account can install code (Open WebUI functions); a user account reaches models and data.
func roleImpact(role string) core.ImpactLevel {
	if role == "admin" {
		return core.ImpactRootOrEscape
	}
	return core.ImpactServiceCompromise
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func aiServiceReachability(sockets []socketCandidate, targetID, slug string) core.Reachability {
	var best core.Reachability
	found := false
	for _, s := range sockets {
		if s.targetID != targetID {
			continue
		}
		if ai, ok := aiServiceForSocket(s); !ok || ai.Slug != slug {
			continue
		}
		if !found || (s.reachability.IsPublic() && !best.IsPublic()) {
			best, found = s.reachability, true
		}
	}
	if !found {
		return core.Reachability{Level: core.ReachUnknown}
	}
	return best
}

func aiServiceReachablePublicly(sockets []socketCandidate, targetID, slug string) bool {
	return aiServiceReachability(sockets, targetID, slug).IsPublic()
}

func raiseRisk(r core.RiskLevel) core.RiskLevel {
	switch r {
	case core.RiskLow:
		return core.RiskMedium
	case core.RiskMedium:
		return core.RiskHigh
	default:
		return core.RiskCritical
	}
}

func riskRank(r core.RiskLevel) int {
	switch r {
	case core.RiskCritical:
		return 4
	case core.RiskHigh:
		return 3
	case core.RiskMedium:
		return 2
	case core.RiskLow:
		return 1
	default:
		return 0
	}
}

func stringMapVal(v any) map[string]string {
	switch m := v.(type) {
	case map[string]string:
		return m
	case map[string]any:
		out := make(map[string]string, len(m))
		for k, val := range m {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
		return out
	default:
		return nil
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
