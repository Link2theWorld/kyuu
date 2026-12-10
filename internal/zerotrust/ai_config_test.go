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
		"Open WebUI 3000 open to the internet":                           core.RiskCritical,
		"LiteLLM 4000 open to the internet":                              core.RiskCritical,
		"Open WebUI sign-up open · default role user":                    core.RiskCritical,
		"LiteLLM models editable through the API · admin UI without SSO": core.RiskMedium,
		"MCP Inspector proxy auth off":                                   core.RiskHigh,
		"MCP Inspector 6277 listening on 10.0.0.5":                       core.RiskHigh,
		"Ollama 11434 open to the internet":                              core.RiskHigh,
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
	if ev := got["Open WebUI sign-up open · default role user"].Evidence; fmt.Sprint(ev["settings"]) != "[ENABLE_SIGNUP=true, DEFAULT_USER_ROLE=user]" {
		t.Fatalf("settings evidence = %v", ev["settings"])
	}

	signup := got["Open WebUI sign-up open · default role user"].Remediation
	if signup.TemplateID != "ZT-02/ai-service-settings" || len(signup.Commands) != 1 ||
		signup.Commands[0] != "docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' open-webui | grep -E '^(ENABLE_SIGNUP|DEFAULT_USER_ROLE)='" {
		t.Fatalf("sign-up remediation = %+v", signup)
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
