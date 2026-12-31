package topology_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestBuildAssetGraphAllNodeAndEdgeKindsDeterministicAndSafe(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	facts := []core.Fact{
		core.NewFact("ssh", "edge-01", "host.meta", "edge-01", map[string]any{
			"host_id": "edge-01", "os_id": "debian", "public_ip": "203.0.113.10",
		}),
		core.NewFact("ssh", "db-01", "host.meta", "db-01", map[string]any{
			"host_id": "db-01", "os_id": "debian",
		}),
		core.NewFact("external", "edge-01", "external.cdn_exposure", "api.example.test", map[string]any{
			"host": "api.example.test", "cdn_fronted": true, "provider": "cloudflare",
		}),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "rec:api.example.test", map[string]any{
			"name": "api.example.test", "record_type": "A", "target": "203.0.113.10", "proxied": true,
		}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 443, "process": "nginx", "service": "https", "firewall_allowed": true,
		}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:11434:ollama", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 11434, "process": "ollama", "service": "ollama", "firewall_allowed": true,
		}),
		core.NewFact("ssh", "edge-01", "container.runtime", "pay-api", map[string]any{
			"name": "pay-api", "image": "registry.example.test/pay-api:1.2", "networks": []string{"app_net"}, "ports": []string{"127.0.0.1:8000->8000/tcp"},
		}),
		core.NewFact("ssh", "edge-01", "container.runtime", "open-webui", map[string]any{
			"name": "open-webui", "image": "ghcr.io/open-webui/open-webui:latest", "networks": []string{"app_net"},
		}),
		core.NewFact("ssh", "edge-01", "host.proxy_route", "nginx:api.example.test:/api/v1/", map[string]any{
			"proxy_kind": "nginx", "host": "api.example.test", "path": "/api/v1/", "upstream": "http://pay-api:8000", "public": true,
		}),
		core.NewFact("ad.ldap", "ad-corp", "ad.domain", "corp.example.test", map[string]any{
			"domain": "corp.example.test", "min_pwd_length": 12,
		}),
		core.NewFact("ad.ldap", "ad-corp", "ad.computer", "dc-01.corp.example.test", map[string]any{
			"dns_host_name": "dc-01.corp.example.test", "operating_system": "Windows Server 2022",
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-01", "zt04.eastwest_probe", "edge-01->db-01:5432", map[string]any{
			"source_node": "edge-01", "target_host": "db-01", "target_port": 5432, "service": "postgres", "reachable": true,
		}),
	}

	findings := []core.Finding{
		{
			ID:       "f-ollama",
			RuleID:   "zt02.public_ai_service",
			Severity: core.RiskCritical,
			Status:   core.StatusNew,
			Asset:    core.Asset{Type: "socket", ID: "edge-01:tcp:11434", Name: "ollama", Host: "edge-01"},
			Evidence: map[string]any{"zt_law": "ZT-02", "port": 11434},
		},
		{
			ID:       "f-ew",
			RuleID:   "zt04.eastwest_unsegmented_service",
			Severity: core.RiskHigh,
			Status:   core.StatusNew,
			Asset:    core.Asset{Type: "host", ID: "edge-01", Name: "edge-01", Host: "edge-01"},
			Evidence: map[string]any{"zt_law": "ZT-04"},
		},
	}

	traps := []core.IssuedTrap{
		{
			ID:          "trap-001",
			TokenID:     "tok-secret-value-never-emit",
			PluginID:    "env_canary",
			Tier:        core.TrapTierInternal,
			TargetID:    "edge-01",
			Host:        "edge-01",
			Location:    "/etc/pay-api/.env.decoy",
			CallbackURL: "https://canary.example.test/c/super-secret-callback-token",
			Active:      true,
		},
	}

	trapEvents := []core.TrapTriggerEvent{
		{
			ID:          "ev-1",
			TrapID:      "trap-001",
			Tier:        core.TrapTierInternal,
			Kind:        core.TrapEventIntrusion,
			Host:        "edge-01",
			SourceIP:    "198.51.100.77",
			ASN:         "AS64512",
			RoutePath:   "/c/env_canary",
			TriggeredAt: now.Add(-2 * time.Minute),
		},
		{
			ID:          "ev-selftest",
			TrapID:      "trap-001",
			Tier:        core.TrapTierInternal,
			Kind:        core.TrapEventSelfTest,
			Host:        "edge-01",
			SourceIP:    "198.51.100.99",
			SelfTest:    true,
			TriggeredAt: now.Add(-1 * time.Minute),
		},
	}

	anomalies := []anomaly.AnomalyEvent{
		{
			ID:         "an-1",
			ObservedAt: now.Add(-1 * time.Minute),
			Source:     anomaly.SourceAccessLog,
			Category:   anomaly.CategoryAIPentestAgent,
			Severity:   core.RiskCritical,
			Confidence: 92,
			SourceIP:   "198.51.100.77",
			TargetID:   "edge-01",
			Hostname:   "api.example.test",
			Signals:    []string{"proxy_bypass_header_probe", "multi_port_stage_progression"},
		},
	}

	enforcement := []core.EnforcementRecord{
		{
			ID:       "enf-1234567890abcdef",
			Key:      "block_source:198.51.100.77",
			Kind:     "block_source",
			TargetID: "edge-01",
			Subject:  "198.51.100.77",
			Summary:  "Block verified attacker 198.51.100.77 on edge-01",
			Status:   core.EnforcementActive,
			Severity: core.RiskCritical,
		},
	}

	in := topology.GraphInput{
		Facts:       facts,
		Findings:    findings,
		Traps:       traps,
		TrapEvents:  trapEvents,
		Enforcement: enforcement,
		Anomalies:   anomalies,
		Now:         now,
	}
	g := topology.BuildAssetGraphFromInput(in)

	// 1. Determinism check: second call produces byte-for-byte identical JSON.
	g2 := topology.BuildAssetGraphFromInput(in)
	b1, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal g: %v", err)
	}
	b2, err := json.Marshal(g2)
	if err != nil {
		t.Fatalf("marshal g2: %v", err)
	}
	if string(b1) != string(b2) {
		t.Fatalf("AssetGraph JSON is non-deterministic:\n%s\nvs\n%s", b1, b2)
	}

	// 2. Privacy & secret redaction check: raw callback URL and token must NEVER appear.
	rawJSON := string(b1)
	if strings.Contains(rawJSON, "https://canary.example.test") || strings.Contains(rawJSON, "tok-secret-value") {
		t.Fatalf("AssetGraph leaked raw trap callback URL or token: %s", rawJSON)
	}
	if strings.Contains(rawJSON, "198.51.100.99") {
		t.Fatalf("self-test trap event must not create attacker node: %s", rawJSON)
	}
	if strings.Contains(rawJSON, "host:cf:zone1") {
		t.Fatalf("control-plane target cf:zone1 must not create phantom host node: %s", rawJSON)
	}

	// 3. Verify all 10 NodeKinds and all 7 EdgeKinds exist.
	gotKinds := make(map[topology.NodeKind]int)
	for _, n := range g.Nodes {
		gotKinds[n.Kind]++
	}
	wantNodeKinds := []topology.NodeKind{
		topology.NodeEdgeCDN, topology.NodeDomain, topology.NodeHost,
		topology.NodePortService, topology.NodeProxyRoute, topology.NodeContainer,
		topology.NodeAIService, topology.NodeADDomain, topology.NodeCanaryTrap,
		topology.NodeAttackerIP,
	}
	for _, k := range wantNodeKinds {
		if gotKinds[k] == 0 {
			t.Errorf("missing expected NodeKind %q in graph (got %v)", k, gotKinds)
		}
	}

	gotEdges := make(map[topology.EdgeKind]int)
	for _, e := range g.Edges {
		gotEdges[e.Kind]++
	}
	wantEdgeKinds := []topology.EdgeKind{
		topology.EdgeFronts, topology.EdgeRoutesTo, topology.EdgeExposes,
		topology.EdgeHosts, topology.EdgeEastWestReachable,
		topology.EdgeAttacks, topology.EdgeMitigatedBy,
	}
	for _, ek := range wantEdgeKinds {
		if gotEdges[ek] == 0 {
			t.Errorf("missing expected EdgeKind %q in graph (got %v)", ek, gotEdges)
		}
	}

	// 4. Verify Finding & ZeroTrust Law linkage + Intrusion escalation.
	ollamaNode, ok := g.NodeByID("ai_service:edge-01:ollama:11434")
	if !ok {
		t.Fatalf("missing ai_service:edge-01:ollama:11434 node")
	}
	if ollamaNode.Risk != core.RiskCritical || ollamaNode.FindingCount != 1 || len(ollamaNode.ZeroTrustLaws) != 1 || ollamaNode.ZeroTrustLaws[0] != "ZT-02" {
		t.Fatalf("unexpected ollama node state: %+v", ollamaNode)
	}
	trapNode, ok := g.NodeByID("canary_trap:trap-001")
	if !ok || trapNode.Risk != core.RiskIntrusion {
		t.Fatalf("internal trap trigger should escalate canary_trap risk to INTRUSION, got %+v", trapNode)
	}
	if g.Stats.AttackerCount != 1 || g.Stats.MitigatedCount != 1 || g.Stats.LateralPaths < 1 {
		t.Fatalf("unexpected graph stats: %+v", g.Stats)
	}

	// 5. Subgraph & Filter tests.
	sub := g.Subgraph("host:edge-01", 1)
	if len(sub.Nodes) == 0 || len(sub.Nodes) >= len(g.Nodes) {
		t.Fatalf("expected strict 1-hop subgraph around host:edge-01, got %d/%d nodes", len(sub.Nodes), len(g.Nodes))
	}
	aiOnly := g.Filter(topology.FilterOptions{Kinds: []topology.NodeKind{topology.NodeAIService}})
	if len(aiOnly.Nodes) != 2 {
		t.Fatalf("expected 2 AI service nodes (ollama + open-webui), got %d (%+v)", len(aiOnly.Nodes), aiOnly.Nodes)
	}
	excludeMit := false
	unmitigated := g.Filter(topology.FilterOptions{IncludeMitigated: &excludeMit})
	if unmitigated.Stats.AttackerCount != 0 || unmitigated.Stats.MitigatedCount != 0 {
		t.Fatalf("IncludeMitigated=false should hide mitigated attacker, got %+v", unmitigated.Stats)
	}

	// 6. RenderGraphLines & ui.ValidateCopy compliance (plus folding behavior).
	lines := topology.RenderGraphLines(g, topology.RenderOptions{
		ShowStatsHeader: true,
		SelectedNodeID:  "host:edge-01",
	})
	if len(lines) < 5 {
		t.Fatalf("expected rich rendered graph lines, got %d", len(lines))
	}
	foundSelected := false
	for _, ln := range lines {
		if err := ui.ValidateCopy(ln.Text); err != nil {
			t.Fatalf("rendered graph line %q failed ValidateCopy: %v", ln.Text, err)
		}
		if ln.IsSelected && ln.NodeID == "host:edge-01" {
			foundSelected = true
		}
	}
	if !foundSelected {
		t.Fatalf("expected SelectedNodeID=host:edge-01 to mark rendered line selected")
	}
}

func TestRenderGraphLinesFoldingAndExpansion(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var facts []core.Fact
	facts = append(facts, core.NewFact("ssh", "web-01", "host.meta", "web-01", map[string]any{"host_id": "web-01"}))
	for port := 8001; port <= 8012; port++ {
		facts = append(facts, core.NewFact("ssh", "web-01", "host.socket", fmt.Sprintf("tcp:0.0.0.0:%d", port), map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": port, "process": "svc", "firewall_allowed": true,
		}))
	}
	g := topology.BuildAssetGraphFromInput(topology.GraphInput{Facts: facts, Now: now})

	folded := topology.RenderGraphLines(g, topology.RenderOptions{MaxChildrenPerKind: 4})
	var foldGroup string
	for _, ln := range folded {
		if ln.IsFold {
			foldGroup = ln.GroupKey
			if ln.HiddenCount != 8 {
				t.Fatalf("expected HiddenCount=8, got %d (%+v)", ln.HiddenCount, ln)
			}
		}
	}
	if foldGroup == "" {
		t.Fatalf("expected fold line when 12 children exceed MaxChildrenPerKind=4")
	}

	expanded := topology.RenderGraphLines(g, topology.RenderOptions{
		MaxChildrenPerKind: 4,
		ExpandedGroups:     map[string]bool{foldGroup: true},
	})
	for _, ln := range expanded {
		if ln.IsFold {
			t.Fatalf("expected 0 fold lines once %s is expanded, got %+v", foldGroup, ln)
		}
	}
	if len(expanded) <= len(folded) {
		t.Fatalf("expanded lines (%d) should exceed folded lines (%d)", len(expanded), len(folded))
	}
}

func TestBuildAssetGraphMultiNetworkAndMultiADDeterminismAndRenderSanitization(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	in := topology.GraphInput{
		Facts: []core.Fact{
			core.NewFact("ssh", "app-01", "container.runtime", "web", map[string]any{
				"name": "web", "image": "nginx:1.27", "networks": []string{"z_net", "a_net", "m_net"},
			}),
			core.NewFact("ssh", "app-01", "container.runtime", "api", map[string]any{
				"name": "api", "image": "pay-api:1.0", "networks": []string{"m_net", "z_net", "a_net"},
			}),
			core.NewFact("ad.ldap", "ad-z", "ad.domain", "z.example.test", map[string]any{"domain": "z.example.test"}),
			core.NewFact("ad.ldap", "ad-a", "ad.domain", "a.example.test", map[string]any{"domain": "a.example.test"}),
			core.NewFact("ad.ldap", "ad-m", "ad.domain", "m.example.test", map[string]any{"domain": "m.example.test"}),
		},
		Findings: []core.Finding{
			{
				ID:       "f-ad-1",
				RuleID:   "ad.weak_password_policy",
				Severity: core.RiskHigh,
				Status:   core.StatusNew,
				Asset:    core.Asset{Type: "ad_domain", ID: "ad-any", Name: "policy"},
			},
		},
		Now: now,
	}

	baseline, err := json.Marshal(topology.BuildAssetGraphFromInput(in))
	if err != nil {
		t.Fatalf("marshal baseline: %v", err)
	}
	for i := 0; i < 25; i++ {
		got, err := json.Marshal(topology.BuildAssetGraphFromInput(in))
		if err != nil {
			t.Fatalf("marshal iter %d: %v", i, err)
		}
		if string(got) != string(baseline) {
			t.Fatalf("non-deterministic AssetGraph on iteration %d:\n%s\nvs\n%s", i, got, baseline)
		}
	}

	// Directly constructed AssetGraph with raw ANSI/newlines must be sanitized by RenderGraphLines.
	dirty := topology.AssetGraph{
		Nodes: []topology.Node{
			{ID: "host:dirty", Kind: topology.NodeHost, Layer: 3, Label: "web\x1b[31m-evil\r\nnext", Sublabel: "sub\x1b[0m\nline", Risk: core.RiskHigh},
		},
	}
	for _, ln := range topology.RenderGraphLines(dirty, topology.RenderOptions{ASCII: true}) {
		if strings.ContainsAny(ln.Text, "\x1b\r\n") {
			t.Fatalf("RenderGraphLines failed to sanitize raw escape/newline: %q", ln.Text)
		}
	}
}
