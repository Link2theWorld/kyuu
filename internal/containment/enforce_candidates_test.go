package containment

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// fakeOOB is a name -> service directory with the matching rules of the shared list.
type fakeOOB map[string]OOBServiceInfo

func (f fakeOOB) Service(name string) (OOBServiceInfo, bool) {
	for k, v := range f {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return OOBServiceInfo{}, false
}

func (f fakeOOB) LookupHost(host string) (OOBServiceInfo, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, v := range f {
		for _, p := range v.Domains {
			d := strings.TrimPrefix(p, "*.")
			if (host == d && !strings.HasPrefix(p, "*.")) || strings.HasSuffix(host, "."+d) {
				return v, true
			}
		}
	}
	return OOBServiceInfo{}, false
}

func testOOB() fakeOOB {
	return fakeOOB{
		"Interactsh":               {Name: "Interactsh", Domains: []string{"oast.fun", "oast.pro", "*.interact.sh"}},
		"webhook.site":             {Name: "webhook.site", Domains: []string{"webhook.site"}},
		"Cloudflare Quick Tunnels": {Name: "Cloudflare Quick Tunnels", Domains: []string{"*.trycloudflare.com"}},
	}
}

func TestCandidatesFromFindings(t *testing.T) {
	cc := CandidateContext{
		OOB:               testOOB(),
		OOBExempt:         []string{"webhook.site"},
		ApprovedEndpoints: []string{"https://kyuu-canary.trycloudflare.com/c/abc", "api.example.com"},
		AIApps: []core.EnforcementAIApp{
			{ID: "webui", Type: core.EnforcementAppOpenWebUI, TargetID: "gpu-01"},
			{ID: "gw-a", Type: core.EnforcementAppLiteLLM, TargetID: "gpu-02"},
			{ID: "gw-b", Type: core.EnforcementAppLiteLLM, TargetID: "gpu-02"},
		},
	}
	mk := func(rule string, sev core.RiskLevel, asset core.Asset, ev map[string]any) core.Finding {
		f := core.Finding{RuleID: rule, Severity: sev, Asset: asset, Title: rule + " finding", Status: core.StatusNew, Fingerprint: "fp-" + asset.ID}
		f.SetEvidence(ev)
		return f
	}
	socket := func(port int) core.Asset {
		return core.Asset{Type: "socket", ID: fmt.Sprintf("gpu-01:tcp:%d", port), Host: "gpu-01"}
	}
	fixed := mk(SourceRuleZT02Panel, core.RiskHigh, socket(1234), map[string]any{"service": "lm-studio", "port": 1234})
	fixed.Status = core.StatusFixed

	findings := []core.Finding{
		mk(SourceRuleZT02Panel, core.RiskHigh, socket(11434), map[string]any{"service": "ollama", "port": float64(11434), "proto": "tcp"}),
		mk(SourceRuleZT02Panel, core.RiskCritical, socket(3000), map[string]any{"service": "open-webui", "port": 3000, "proto": "tcp", "auth_enabled": true}),
		mk(SourceRuleZT02Panel, core.RiskCritical, socket(4000), map[string]any{"service": "litellm", "port": "4000", "proto": "tcp"}),
		mk(SourceRuleZT02AIConfig, core.RiskHigh, core.Asset{Type: "container", ID: "gpu-01:container:litellm", Host: "gpu-01"},
			map[string]any{"service": "litellm", "issues": []any{"no_key"}}),
		mk(SourceRuleZT02Panel, core.RiskHigh, socket(9000), map[string]any{"service": "portainer", "port": 9000}),
		mk(SourceRuleZT02Panel, core.RiskHigh, socket(8000), map[string]any{"service": "vllm", "port": 8000, "proto": "udp"}),
		mk(SourceRuleZT02Panel, core.RiskHigh, core.Asset{Type: "proxy_route", ID: "gpu-01:route", Host: "gpu-01"}, map[string]any{"service": "ollama", "port": 11434}),
		fixed,
		mk(SourceRuleEgressOOB, core.RiskHigh, core.Asset{ID: "gpu-01:egress:interactsh", Host: "gpu-01"},
			map[string]any{"service": "Interactsh", "matched_domains": []string{"oast.fun"}}),
		mk(SourceRuleEgressOOB, core.RiskHigh, core.Asset{ID: "gpu-01:egress:cf", Host: "gpu-01"},
			map[string]any{"service": "Cloudflare Quick Tunnels", "non_core_host": true}),
		mk(SourceRuleEgressOOB, core.RiskHigh, core.Asset{ID: "gpu-01:egress:ws", Host: "gpu-01"}, map[string]any{"service": "webhook.site"}),
		mk(SourceRuleEgressOOB, core.RiskMedium, core.Asset{ID: "gpu-01:egress:bin", Host: "gpu-01"},
			map[string]any{"service": "Unlisted Bin", "matched_domains": []string{"*.bin.example.com", "Not A Domain"}}),
		mk(SourceRuleChatUICode, core.RiskCritical, core.Asset{Type: "ai_service_item", ID: "gpu-01:ai:chat_ui:/data/webui.db:tool:harvest_env", Host: "gpu-01.example.com"},
			map[string]any{"service": "chat_ui", "item_type": "tool", "item_id": "harvest_env", "active": true, "ioc_host": "abc.oast.pro"}),
		mk(SourceRuleChatUIPipe, core.RiskHigh, core.Asset{Type: "ai_service_item", ID: "gpu-01:ai:chat_ui:/data/webui.db:pipe:run_cmd"},
			map[string]any{"service": "chat_ui", "item_type": "pipe", "item_id": "run_cmd"}),
		mk(SourceRuleChatUICode, core.RiskCritical, core.Asset{Type: "ai_service_item", ID: "gpu-01:ai:chat_ui:x:tool:old"},
			map[string]any{"service": "chat_ui", "item_type": "tool", "item_id": "old", "active": false}),
		mk(SourceRuleChatUICode, core.RiskCritical, core.Asset{Type: "ai_service_item", ID: "gpu-01:ai:chat_ui:x:tool:bad"},
			map[string]any{"service": "chat_ui", "item_type": "tool", "item_id": "../etc/passwd"}),
		mk(SourceRuleGatewayMinted, core.RiskHigh, core.Asset{Type: "ai_service_item", ID: "gpu-02:ai:llm_gateway:keys:default_user_id"},
			map[string]any{"service": "llm_gateway", "virtual_key_ids": []any{"token_0123456789abcdef", "token_XYZ", "raw-key"}}),
	}

	got := CandidatesFromFindings(findings, cc)
	byKey := make(map[string]Candidate, len(got))
	var keys []string
	for _, c := range got {
		if err := c.Validate(); err != nil {
			t.Fatalf("invalid candidate %s: %v", c.Key, err)
		}
		byKey[c.Key] = c
		keys = append(keys, c.Key)
	}
	want := []string{
		"restrict_service_port|gpu-01|11434",
		"restrict_service_port|gpu-01|3000",
		"restrict_service_port|gpu-01|4000",
		"block_oob_egress|gpu-01|interactsh",
		"block_oob_egress|gpu-01|cloudflare-quick-tunnels",
		"block_oob_egress|gpu-01|unlisted-bin",
		"disable_chat_ui_item|gpu-01|tool:harvest_env",
		"disable_chat_ui_item|gpu-01|function:run_cmd",
		"block_gateway_key|gpu-02|0123456789abcdef",
	}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("candidate keys\n got %v\nwant %v", keys, want)
	}

	if c := byKey["restrict_service_port|gpu-01|11434"]; !c.AuthOff || c.Port.Service != "ollama" || c.Severity != core.RiskHigh {
		t.Errorf("ollama: %+v", c)
	}
	if c := byKey["restrict_service_port|gpu-01|3000"]; c.AuthOff {
		t.Errorf("open-webui with auth on must not be auth_off: %+v", c)
	}
	if c := byKey["restrict_service_port|gpu-01|4000"]; !c.AuthOff {
		t.Errorf("litellm without a key must be auth_off: %+v", c)
	}
	in := byKey["block_oob_egress|gpu-01|interactsh"]
	if !reflect.DeepEqual(in.Egress.Domains, []string{"oast.fun", "oast.pro"}) || !reflect.DeepEqual(in.Egress.Suffixes, []string{"interact.sh"}) ||
		in.Severity != core.RiskCritical || len(in.Egress.Except) != 0 {
		t.Errorf("interactsh must use the full list entry and merge the forensic IOC: %+v %+v", in, in.Egress)
	}
	cf := byKey["block_oob_egress|gpu-01|cloudflare-quick-tunnels"]
	if !cf.NonCoreHost || !reflect.DeepEqual(cf.Egress.Suffixes, []string{"trycloudflare.com"}) ||
		!reflect.DeepEqual(cf.Egress.Except, []string{"kyuu-canary.trycloudflare.com"}) {
		t.Errorf("quick tunnels: %+v %+v", cf, cf.Egress)
	}
	if bin := byKey["block_oob_egress|gpu-01|unlisted-bin"]; !reflect.DeepEqual(bin.Egress.Suffixes, []string{"bin.example.com"}) || len(bin.Egress.Domains) != 0 {
		t.Errorf("unlisted service must fall back to matched_domains: %+v", bin.Egress)
	}
	if c := byKey["disable_chat_ui_item|gpu-01|tool:harvest_env"]; c.ChatItem.App != "webui" || c.AppStatus != "" || c.TargetID != "gpu-01" {
		t.Errorf("chat tool: %+v %+v", c, c.ChatItem)
	}
	if c := byKey["disable_chat_ui_item|gpu-01|function:run_cmd"]; c.ChatItem.ItemType != "function" {
		t.Errorf("pipe must map to function: %+v", c.ChatItem)
	}
	if c := byKey["block_gateway_key|gpu-02|0123456789abcdef"]; c.GatewayKey.App != "" || c.AppStatus != "ambiguous" {
		t.Errorf("two litellm apps on one target must stay unresolved: %+v %+v", c, c.GatewayKey)
	}
	for _, c := range got {
		if strings.Contains(fmt.Sprintf("%+v %+v", c, c.GatewayKey), "raw-key") {
			t.Fatal("raw key material reached a candidate")
		}
	}

	if again := CandidatesFromFindings(findings, cc); !reflect.DeepEqual(again, got) {
		t.Fatal("CandidatesFromFindings is not deterministic")
	}
}

func TestOOBCandidateApprovedApexEndpointIsExcepted(t *testing.T) {
	c, ok := oobCandidate("gpu-01", "Interactsh", []string{"oast.fun"}, CandidateContext{
		ApprovedEndpoints: []string{"https://oast.fun/callback"},
	})
	if !ok {
		t.Fatal("expected OOB candidate")
	}
	if !reflect.DeepEqual(c.Egress.Except, []string{"oast.fun"}) {
		t.Fatalf("approved apex endpoint must be preserved as an exception, got %+v", c.Egress.Except)
	}
}

func TestCandidateFromIntrusion(t *testing.T) {
	alert := func(target, src string, mod func(*core.IntrusionAlert)) core.IntrusionAlert {
		a := core.IntrusionAlert{
			ID:       "alert-1",
			Severity: core.RiskIntrusion,
			Trap:     core.IssuedTrap{TargetID: target, Tier: core.TrapTierInternal},
			Event:    core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: src, SourceVerified: true},
		}
		if mod != nil {
			mod(&a)
		}
		return a
	}
	edge := CandidateContext{EdgeEnabled: true}

	c, ok := CandidateFromIntrusion(alert("web-1", "203.0.113.7", nil), edge)
	if !ok || c.Key != "block_source|web-1|203.0.113.7" || !c.Block.Edge || !c.Confirmed || c.Severity != core.RiskIntrusion ||
		c.SourceRef != "alert-1" || c.Source != SourceTrapIntrusion {
		t.Fatalf("internal decoy use: ok=%v %+v %+v", ok, c, c.Block)
	}
	reported := func(a *core.IntrusionAlert) { a.Event.SourceVerified = false }
	if c, ok := CandidateFromIntrusion(alert("web-1", "203.0.113.7", reported), edge); !ok || c.Confirmed {
		t.Fatalf("a reported source address must not be confirmed: ok=%v %+v", ok, c)
	}
	if c, ok := CandidateFromIntrusion(alert("web-1", "203.0.113.7", nil), CandidateContext{}); !ok || c.Block.Edge {
		t.Fatalf("edge must stay off unless configured: %+v", c.Block)
	}
	if c, ok := CandidateFromIntrusion(alert("web-1", "10.0.0.5", nil), edge); !ok || c.Block.Edge {
		t.Fatalf("private sources are host-only: %+v", c.Block)
	}
	if c, ok := CandidateFromIntrusion(alert("web-1", "::ffff:203.0.113.7", nil), edge); !ok || c.Block.Source != "203.0.113.7" {
		t.Fatalf("mapped address must be canonical: %+v", c.Block)
	}
	if c, ok := CandidateFromIntrusion(alert("../x", "203.0.113.7", nil), edge); !ok || c.TargetID != "" || !c.Block.Edge {
		t.Fatalf("invalid target falls back to edge only: %+v", c)
	}
	fromServer := func(a *core.IntrusionAlert) {
		a.Event.Headers = map[string]string{core.LoginFromServerHeader: "web-2"}
	}
	if _, ok := CandidateFromIntrusion(alert("web-1", "203.0.113.7", fromServer), edge); ok {
		t.Fatal("the address of another server of the owner must not produce a candidate")
	}
	if _, ok := CandidateFromIntrusion(alert("", "10.0.0.5", nil), edge); ok {
		t.Fatal("no target and no edge must not produce a candidate")
	}
	windows := map[string]bool{"win-01": true}
	if c, ok := CandidateFromIntrusion(alert("win-01", "203.0.113.7", nil), CandidateContext{EdgeEnabled: true, NoHostFirewall: windows}); !ok ||
		c.TargetID != "" || c.Block.TargetID != "" || !c.Block.Edge {
		t.Fatalf("a target without a host firewall is blocked at the edge only: ok=%v %+v", ok, c)
	}
	if c, ok := CandidateFromIntrusion(alert("win-01", "203.0.113.7", nil), CandidateContext{NoHostFirewall: windows}); ok {
		t.Fatalf("a target without a host firewall and no edge must not produce a candidate: %+v", c)
	}
	for name, mod := range map[string]func(*core.IntrusionAlert){
		"external tier":  func(a *core.IntrusionAlert) { a.Event.Tier = core.TrapTierExternal },
		"external trap":  func(a *core.IntrusionAlert) { a.Trap.Tier = core.TrapTierExternal },
		"recon":          func(a *core.IntrusionAlert) { a.Event.Kind = core.TrapEventRecon },
		"self test":      func(a *core.IntrusionAlert) { a.Event.SelfTest = true },
		"public scanner": func(a *core.IntrusionAlert) { a.Event.PublicScanner = true },
		"below":          func(a *core.IntrusionAlert) { a.Severity = core.RiskCritical },
		"network source": func(a *core.IntrusionAlert) { a.Event.SourceIP = "203.0.113.0/24" },
		"bad source":     func(a *core.IntrusionAlert) { a.Event.SourceIP = "203.0.113.7; reboot" },
	} {
		if c, ok := CandidateFromIntrusion(alert("web-1", "203.0.113.7", mod), edge); ok {
			t.Errorf("%s produced %+v", name, c)
		}
	}
}

func TestCandidatesSkipTargetsWithoutHostFirewall(t *testing.T) {
	mk := func(rule, host string, asset core.Asset, ev map[string]any) core.Finding {
		asset.Host = host
		f := core.Finding{RuleID: rule, Severity: core.RiskCritical, Asset: asset, Title: rule, Status: core.StatusNew, Fingerprint: "fp-" + host + asset.ID}
		f.SetEvidence(ev)
		return f
	}
	findingsFor := func(host string) []core.Finding {
		return []core.Finding{
			mk(SourceRuleZT02Panel, host, core.Asset{Type: "socket", ID: host + ":tcp:11434"},
				map[string]any{"service": "ollama", "port": 11434, "proto": "tcp"}),
			mk(SourceRuleEgressOOB, host, core.Asset{ID: host + ":egress:interactsh"},
				map[string]any{"service": "Interactsh", "matched_domains": []string{"oast.fun"}}),
		}
	}
	cc := CandidateContext{OOB: testOOB(), NoHostFirewall: map[string]bool{"win-01": true}}
	if got := CandidatesFromFindings(findingsFor("win-01"), cc); len(got) != 0 {
		t.Fatalf("a target without a host firewall must get no port or egress action: %+v", got)
	}
	got := CandidatesFromFindings(findingsFor("web-01"), cc)
	kinds := make(map[ActionKind]bool)
	for _, c := range got {
		kinds[c.Kind] = true
	}
	if len(got) != 2 || !kinds[ActionRestrictServicePort] || !kinds[ActionBlockOOBEgress] {
		t.Fatalf("other targets keep their actions: %+v", got)
	}
}
