package zerotrust_test

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

func TestAIInfrastructureCountsAsManagementPlane(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	const tid = "gpu-01"
	sock := func(bind string, port int, proc string) core.Fact {
		return core.NewFact("ssh", tid, "host.socket", "tcp:"+bind+":"+proc, map[string]any{
			"proto": "tcp", "bind_address": bind, "port": port, "process": proc,
		})
	}
	facts := []core.Fact{
		core.NewFact("ssh", tid, "host.meta", tid, map[string]any{"host_id": tid, "public_ip": "203.0.113.20"}),
		sock("0.0.0.0", 11434, "ollama"),
		sock("0.0.0.0", 4000, "docker-proxy"),
		sock("127.0.0.1", 3000, "docker-proxy"),
		sock("0.0.0.0", 6277, "node"),
		sock("0.0.0.0", 8000, "python3"),
		core.NewFact("ssh", tid, "container.runtime", "litellm", map[string]any{
			"name": "litellm", "image": "ghcr.io/berriai/litellm:main-v1.55.3", "user": "1000", "ports": []string{"0.0.0.0:4000->4000/tcp"},
		}),
		core.NewFact("ssh", tid, "container.runtime", "open-webui", map[string]any{
			"name": "open-webui", "image": "ghcr.io/open-webui/open-webui:v0.6.30", "user": "1000", "ports": []string{"127.0.0.1:3000->8080/tcp"},
		}),
	}
	eval := core.NewEvalContext(facts, nil, now)
	reg := core.NewRegistry()
	if err := zerotrust.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	got := map[string]core.Finding{}
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("%s: %v", r.ID(), err)
		}
		for _, f := range fs {
			if f.RuleID == zerotrust.RuleZT02PublicManagementPanel {
				got[f.Asset.Name] = f
			}
		}
	}
	want := map[string]core.RiskLevel{"Ollama": core.RiskHigh, "LiteLLM": core.RiskCritical, "MCP Inspector": core.RiskCritical}
	for name, sev := range want {
		f, ok := got[name]
		if !ok {
			t.Fatalf("missing exposure finding for %s; got %v", name, keysOf(got))
		}
		if f.Severity != sev {
			t.Fatalf("%s severity = %s, want %s", name, f.Severity, sev)
		}
	}
	if _, ok := got["Open WebUI"]; ok {
		t.Fatal("loopback-only Open WebUI reported as exposed")
	}
	if len(got) != len(want) {
		t.Fatalf("unexpected exposure findings: %v (a generic python app on 8000 must not be assumed to be vLLM)", keysOf(got))
	}
}

func keysOf(m map[string]core.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
