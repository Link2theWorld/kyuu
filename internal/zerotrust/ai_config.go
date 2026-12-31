package zerotrust

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// RuleZT02AIServiceConfig flags self-hosted AI service settings that hand the service to whoever reaches it, and
// AI listeners without auth of their own that leave loopback. Everything is read from facts already collected:
// whitelisted container settings (core.AIConfigFromEnv) and listening sockets.
const RuleZT02AIServiceConfig = "zt02.ai_service_config"

// aiConfigIssue is a setting that leaves an AI service without a login.
type aiConfigIssue struct {
	key      string
	label    string
	settings []string
	impact   core.ImpactLevel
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
		// The file with the key can have a finding of its own.
		if file := strVal(cf.Data, "ai_settings_file"); slices.ContainsFunc(eval.FactsOfKind(credfile.FactKindCredentialFile), func(f core.Fact) bool {
			return f.TargetID == cf.TargetID && file != "" && strVal(f.Data, "path") == file && strVal(f.Data, "file_class") == credfile.ClassLLMGateway
		}) {
			continue
		}
		complete, _ := boolVal(cf.Data, "ai_env_complete")
		issues := aiConfigIssuesOf(ai.Slug, cfg, complete)
		if len(issues) == 0 {
			continue
		}
		var keys, settings []string
		for _, issue := range issues {
			keys, settings = append(keys, issue.key), append(settings, issue.settings...)
		}
		reach := aiServiceReachability(sockets, cf.TargetID, ai.Slug)
		severity := core.RiskHigh
		if reach.IsPublic() {
			severity = core.RiskCritical
		}
		name := strVal(cf.Data, "name")
		location := strVal(cf.Data, "compose_path")
		if location == "" {
			location = name
		}
		f := core.Finding{
			RuleID:   RuleZT02AIServiceConfig,
			Module:   ModuleID,
			Title:    ai.Display + " " + issues[0].label,
			Severity: severity,
			Impact:   issues[0].impact,
			Asset: core.Asset{
				Type:     "container",
				ID:       fmt.Sprintf("%s:container:%s", cf.TargetID, name),
				Name:     name,
				Host:     cf.TargetID,
				Location: location,
				Scope:    core.AssetScopeHost,
			},
			Reachability: reach,
			Remediation:  core.RemediationPlan{TemplateID: remediation.TemplateZT02AIServiceSettings},
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		ev := map[string]any{
			"zt_law":             string(core.LawZT02),
			"service":            ai.Slug,
			"container":          name,
			"image":              strVal(cf.Data, "image"),
			"issues":             keys,
			"internet_reachable": reach.IsPublic(),
		}
		if len(settings) > 0 {
			ev["settings"] = settings
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(ai.Slug + ":" + name)
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	// 2. Listeners with no auth of their own that leave loopback. Internet exposure is zt02.public_management_panel.
	emitted := make(map[string]bool)
	for _, s := range sockets {
		ai := s.svc
		if ai.Slug != "mcp-inspector" && ai.Slug != "ollama" {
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
		findings = append(findings, listeningFinding(s, RuleZT02AIServiceConfig, severity, cmp.Or(ai.Impact, core.ImpactServiceCompromise), now))
	}

	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Asset.ID < findings[j].Asset.ID })
	return findings, nil
}

// listeningFinding reports a service without a login that a private network reaches. The fix closes its port for others.
func listeningFinding(s socketCandidate, ruleID string, severity core.RiskLevel, impact core.ImpactLevel, now time.Time) core.Finding {
	f := core.Finding{
		RuleID:   ruleID,
		Module:   ModuleID,
		Title:    fmt.Sprintf("%s %d listening on %s", s.svc.Display, s.port, s.bindAddress),
		Severity: severity,
		Impact:   impact,
		Asset: core.Asset{
			Type:     "socket",
			ID:       fmt.Sprintf("%s:%s:%d", s.targetID, s.proto, s.port),
			Name:     s.svc.Display,
			Host:     s.targetID,
			Location: fmt.Sprintf("%s:%d", s.bindAddress, s.port),
			Scope:    core.AssetScopeHost,
		},
		Reachability: s.reachability,
		Remediation: core.RemediationPlan{
			TemplateID: remediation.TemplateZT02ClosePort,
		},
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	f.SetEvidence(map[string]any{
		"zt_law":       string(core.LawZT02),
		"service":      s.svc.Slug,
		"process":      s.process,
		"bind_address": s.bindAddress,
		"port":         s.port,
		"proto":        s.proto,
	})
	f.EnsureFingerprint(fmt.Sprintf("%s:%d:bind", s.svc.Slug, s.port))
	attachSingleRemediation(&f)
	return f
}

// aiConfigIssuesOf finds the settings that let in whoever reaches the service, the worst first. Open WebUI reads sign-up
// and the role of new accounts from its database after the first start, unless ENABLE_PERSISTENT_CONFIG is off.
func aiConfigIssuesOf(slug string, cfg map[string]string, envComplete bool) (issues []aiConfigIssue) {
	switch slug {
	case "open-webui":
		role, signup := cfg["DEFAULT_USER_ROLE"], cfg["ENABLE_SIGNUP"]
		if cfg["WEBUI_AUTH"] == "false" {
			issues = append(issues, aiConfigIssue{"login_off", "login off", []string{"WEBUI_AUTH=false"}, core.ImpactRootOrEscape})
		}
		if cfg["ENABLE_PERSISTENT_CONFIG"] == "false" && (role == "user" || role == "admin") && (signup == "true" || signup == "" && envComplete) {
			settings := []string{"DEFAULT_USER_ROLE=" + role, "ENABLE_PERSISTENT_CONFIG=false"}
			if signup != "" {
				settings = append(settings, "ENABLE_SIGNUP="+signup)
			}
			impact := core.ImpactServiceCompromise
			if role == "admin" {
				impact = core.ImpactRootOrEscape // an administrator can install code
			}
			issues = append(issues, aiConfigIssue{"signup_open", "sign-up open · default role " + role, settings, impact})
		}
	case "litellm":
		switch cfg["MASTER_KEY"] {
		case "none":
			issues = append(issues, aiConfigIssue{"no_key", "without a key", nil, core.ImpactDataExposure})
		case "default":
			issues = append(issues, aiConfigIssue{"default_key", "example key in use", nil, core.ImpactDataExposure})
		case "default_in_file":
			issues = append(issues, aiConfigIssue{"default_key_in_file", "example key in use", nil, core.ImpactDataExposure})
		}
	case "mcp-inspector":
		if cfg["DANGEROUSLY_OMIT_AUTH"] == "true" {
			issues = append(issues, aiConfigIssue{"proxy_auth_off", "proxy auth off", []string{"DANGEROUSLY_OMIT_AUTH=true"}, core.ImpactRootOrEscape})
		}
	}
	return issues
}

func aiServiceReachability(sockets []socketCandidate, targetID, slug string) core.Reachability {
	var best core.Reachability
	found := false
	for _, s := range sockets {
		if s.targetID != targetID || s.svc.Slug != slug {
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
