package zerotrust_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// TestAIHostFixtureYieldsExposureAndConfigFindings is the #6 acceptance check: a host running self-hosted AI
// services yields ZT-02 exposure findings and config findings from data already collected, and no secret value
// from the container environment reaches a fact.
func TestAIHostFixtureYieldsExposureAndConfigFindings(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	cfg := core.DefaultConfig()
	target := core.TargetConfig{ID: "gpu-01", Type: core.TargetTypeFixture, FixturePath: filepath.Join("testdata", "ai-host")}
	cfg.Targets = []core.TargetConfig{target}
	facts, err := collectors.NewFixtureCollector(&cfg).Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range facts {
		if raw := fmt.Sprintf("%v", f.Data); strings.Contains(raw, "kyuu_synth_") {
			t.Fatalf("secret value reached fact %s %s: %s", f.Kind, f.Key, raw)
		}
	}

	run := func() map[string]core.Finding {
		eval := core.NewEvalContext(facts, &cfg, now)
		reg := core.NewRegistry()
		if err := zerotrust.RegisterAll(reg); err != nil {
			t.Fatal(err)
		}
		out := map[string]core.Finding{}
		for _, r := range reg.Rules() {
			fs, err := r.Evaluate(context.Background(), eval)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if strings.HasPrefix(f.RuleID, "zt02.") {
					out[f.Title] = f
				}
			}
		}
		return out
	}
	got := run()
	want := map[string]core.RiskLevel{
		"Open WebUI 3000 open to the internet":        core.RiskCritical,
		"LiteLLM 4000 open to the internet":           core.RiskCritical,
		"Open WebUI sign-up open · default role user": core.RiskCritical,
		"MCP Inspector proxy auth off":                core.RiskHigh,
		"MCP Inspector 6277 listening on 10.0.0.5":    core.RiskHigh,
		"Ollama 11434 open to the internet":           core.RiskHigh,
	}
	for title, sev := range want {
		f, ok := got[title]
		if !ok {
			t.Fatalf("missing %q; got %v", title, keys(got))
		}
		if f.Severity != sev {
			t.Fatalf("%q severity = %s, want %s", title, f.Severity, sev)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("unexpected ZT-02 findings: %v", keys(got))
	}
	signup := got["Open WebUI sign-up open · default role user"]
	if ev := signup.Evidence; fmt.Sprint(ev["settings"]) != "[DEFAULT_USER_ROLE=user ENABLE_PERSISTENT_CONFIG=false ENABLE_SIGNUP=true]" {
		t.Fatalf("settings evidence = %v", ev["settings"])
	}
	// The container was started with docker run: only its owner knows with which options.
	if plan := remediation.AttachRemediations(nil, []core.Finding{signup}, facts)[0].Remediation; plan.TemplateID != "ZT-02/ai-service-settings" || len(plan.Commands) > 0 ||
		len(plan.Before) != 2 || plan.Before[0].Code != "create_again" || plan.Before[1].Code != "add_options" {
		t.Fatalf("sign-up remediation = %+v", plan)
	}

	again := run()
	for title, f := range got {
		if again[title].Fingerprint != f.Fingerprint || again[title].Severity != f.Severity {
			t.Fatalf("non-deterministic finding %q", title)
		}
	}
}

func keys(m map[string]core.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// A setting is reported when it decides who can use the service. Open WebUI reads sign-up and the role of new accounts
// from its database after the first start, and LiteLLM has a login of its own.
func TestAIServicesWithoutALogin(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	container := func(image string, complete bool, settings map[string]string) core.Fact {
		return core.NewFact("ssh", "web", "container.runtime", "ai", map[string]any{
			"name": "ai", "image": image, "user": "", "running_as_root": true, "ai_config": settings, "ai_env_complete": complete,
		})
	}
	socket := func(process string, port int) core.Fact {
		return core.NewFact("ssh", "web", "host.socket", fmt.Sprintf("tcp:0.0.0.0:%d", port), map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": port, "process": process, "firewall_allowed": true,
		})
	}
	const webui, litellm, inspector = "ghcr.io/open-webui/open-webui:main", "docker.litellm.ai/berriai/litellm:main-stable", "ghcr.io/modelcontextprotocol/inspector:latest"
	mounted := container(litellm, true, map[string]string{"MASTER_KEY": "default_in_file"})
	mounted.Data["ai_settings_file"] = "/srv/gw/config.yaml"
	settingsFile := func(path string) core.Fact {
		return credfile.BuildFacts("ssh", "web", "protected", []credfile.FileRecord{{Path: path, Class: credfile.ClassLLMGateway, Mode: "0600"}}, now)[0]
	}

	for name, tc := range map[string]struct {
		facts  []core.Fact
		want   string // severity, title and issue
		public bool
	}{
		"Open WebUI login off":         {[]core.Fact{container(webui, true, map[string]string{"WEBUI_AUTH": "false"})}, "HIGH Open WebUI login off [login_off]", false},
		"Open WebUI login off, public": {[]core.Fact{container(webui, true, map[string]string{"WEBUI_AUTH": "false"}), socket("open-webui", 3000)}, "CRITICAL Open WebUI login off [login_off]", true},
		"Open WebUI login on":          {[]core.Fact{container(webui, true, map[string]string{"WEBUI_AUTH": "true"})}, "", false},
		"sign-up of the first start":   {[]core.Fact{container(webui, true, map[string]string{"ENABLE_SIGNUP": "true", "DEFAULT_USER_ROLE": "user"})}, "", false},
		"sign-up with approval":        {[]core.Fact{container(webui, true, map[string]string{"ENABLE_SIGNUP": "true", "ENABLE_PERSISTENT_CONFIG": "false"})}, "", false},
		"sign-up off":                  {[]core.Fact{container(webui, true, map[string]string{"ENABLE_SIGNUP": "false", "DEFAULT_USER_ROLE": "user", "ENABLE_PERSISTENT_CONFIG": "false"})}, "", false},
		"sign-up at every start":       {[]core.Fact{container(webui, true, map[string]string{"ENABLE_SIGNUP": "true", "DEFAULT_USER_ROLE": "user", "ENABLE_PERSISTENT_CONFIG": "false"})}, "HIGH Open WebUI sign-up open · default role user [signup_open]", false},
		"login off and sign-up open": {[]core.Fact{container(webui, true, map[string]string{"WEBUI_AUTH": "false", "ENABLE_SIGNUP": "true", "DEFAULT_USER_ROLE": "user", "ENABLE_PERSISTENT_CONFIG": "false"})},
			"HIGH Open WebUI login off [login_off signup_open]", false},
		"sign-up by default":            {[]core.Fact{container(webui, true, map[string]string{"DEFAULT_USER_ROLE": "admin", "ENABLE_PERSISTENT_CONFIG": "false"})}, "HIGH Open WebUI sign-up open · default role admin [signup_open]", false},
		"sign-up not known":             {[]core.Fact{container(webui, false, map[string]string{"DEFAULT_USER_ROLE": "admin", "ENABLE_PERSISTENT_CONFIG": "false"})}, "", false},
		"LiteLLM without a key":         {[]core.Fact{container(litellm, true, map[string]string{"MASTER_KEY": "none"})}, "HIGH LiteLLM without a key [no_key]", false},
		"LiteLLM with the example key":  {[]core.Fact{container(litellm, true, map[string]string{"MASTER_KEY": "default"})}, "HIGH LiteLLM example key in use [default_key]", false},
		"LiteLLM example key in a file": {[]core.Fact{container(litellm, true, map[string]string{"MASTER_KEY": "default_in_file"})}, "HIGH LiteLLM example key in use [default_key_in_file]", false},
		// secrets.llm_gateway_key names the file.
		"LiteLLM example key in a file with a finding of its own": {[]core.Fact{mounted, settingsFile("/srv/gw/config.yaml")}, "", false},
		"LiteLLM example key in another file":                     {[]core.Fact{mounted, settingsFile("/srv/other/config.yaml")}, "HIGH LiteLLM example key in use [default_key_in_file]", false},
		"LiteLLM with a key":                                      {[]core.Fact{container(litellm, true, map[string]string{"MASTER_KEY": "set"}), socket("litellm", 4000)}, "", true},
		"LiteLLM with a file nobody read":                         {[]core.Fact{container(litellm, true, map[string]string{"MASTER_KEY": "unread"})}, "", false},
		"LiteLLM with nothing known":                              {[]core.Fact{container(litellm, true, map[string]string{})}, "", false},
		"MCP Inspector login off":                                 {[]core.Fact{container(inspector, true, map[string]string{"DANGEROUSLY_OMIT_AUTH": "true"})}, "HIGH MCP Inspector proxy auth off [proxy_auth_off]", false},
		"MCP Inspector with its own logins":                       {[]core.Fact{container(inspector, true, map[string]string{})}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, f := range evaluateAll(t, tc.facts, now) {
				if f.RuleID != zerotrust.RuleZT02AIServiceConfig {
					continue
				}
				got = append(got, fmt.Sprintf("%s %s %v", f.Severity, f.Title, f.Evidence["issues"]))
				if f.Evidence["internet_reachable"] != tc.public {
					t.Errorf("internet_reachable = %v", f.Evidence["internet_reachable"])
				}
			}
			if strings.Join(got, "\n") != tc.want {
				t.Errorf("got  %s\nwant %s", strings.Join(got, "\n"), tc.want)
			}
		})
	}
}
