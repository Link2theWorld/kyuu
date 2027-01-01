package containment

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func portCand(target, svc string, port int, sev core.RiskLevel, authOff bool) Candidate {
	return Candidate{
		Key: candidateKey(ActionRestrictServicePort, target, strconv.Itoa(port)), Kind: ActionRestrictServicePort,
		TargetID: target, Severity: sev, Source: SourceRuleZT02Panel, Summary: svc + " open to the internet", AuthOff: authOff,
		Port: &ServicePortSpec{TargetID: target, Service: svc, Port: port, Proto: "tcp"},
	}
}

func oobCand(target, svc string, domains, suffixes []string, sev core.RiskLevel, nonCore bool) Candidate {
	return Candidate{
		Key: candidateKey(ActionBlockOOBEgress, target, svc), Kind: ActionBlockOOBEgress, TargetID: target,
		Severity: sev, Source: SourceRuleEgressOOB, Summary: "Outbound traffic to " + svc, NonCoreHost: nonCore,
		Egress: &OOBEgressSpec{TargetID: target, Service: svc, Domains: domains, Suffixes: suffixes},
	}
}

func blockCand(target, src string, confirmed, edge bool) Candidate {
	return Candidate{
		Key: candidateKey(ActionBlockSource, target, src), Kind: ActionBlockSource, TargetID: target,
		Severity: core.RiskIntrusion, Source: SourceTrapIntrusion, Summary: "Internal decoy used", Confirmed: confirmed,
		Block: &SourceBlockSpec{TargetID: target, Source: src, Edge: edge},
	}
}

func seenInLog(c Candidate) Candidate {
	c.Source = "auto_defense"
	return c
}

func chatCand(target, app, itemType, itemID string, sev core.RiskLevel) Candidate {
	return Candidate{
		Key: candidateKey(ActionDisableChatUIItem, target, itemType+":"+itemID), Kind: ActionDisableChatUIItem, TargetID: target,
		Severity: sev, Source: SourceRuleChatUICode, Summary: "Chat UI tool with credential harvest",
		ChatItem: &ChatUIItemSpec{TargetID: target, App: app, ItemType: itemType, ItemID: itemID},
	}
}

func keyCand(target, app, hash string, sev core.RiskLevel) Candidate {
	return Candidate{
		Key: candidateKey(ActionBlockGatewayKey, target, hash), Kind: ActionBlockGatewayKey, TargetID: target,
		Severity: sev, Source: SourceRuleGatewayMinted, Summary: "Gateway keys minted by unlisted creator",
		GatewayKey: &GatewayKeySpec{TargetID: target, App: app, TokenHash: hash},
	}
}

// testGuard is a deterministic anti-lockout policy: mandatory CIDRs, allow_cidrs, and the KYUU host address.
func testGuard() Policy {
	return Policy{
		MaxBlockTTL:    MaxBlockTTL,
		ProtectedCIDRs: append(MandatoryProtectedCIDRs(), netip.MustParsePrefix("198.51.100.0/24")),
		HostIPs:        []netip.Addr{netip.MustParseAddr("192.0.2.250")},
		AllowedActions: AllActionKinds(),
	}
}

func testClassifierConfig(t *testing.T, rules core.EnforcementRules) ClassifierConfig {
	t.Helper()
	rs, err := CompileEnforcementRules(rules)
	if err != nil {
		t.Fatalf("CompileEnforcementRules: %v", err)
	}
	crawlers := []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25"), netip.MustParsePrefix("2001:db8:6::100/120")}
	return ClassifierConfig{
		Rules:       rs,
		Guard:       testGuard(),
		TargetAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")},
		SSHPorts:    map[string]int{"web-1": 2222},
		Shared: func(p netip.Prefix) (string, bool) {
			return "crawler GPTBot", slices.ContainsFunc(crawlers, p.Overlaps)
		},
	}
}

// The block of an IPv6 address holds for all that its client can switch to, but never for a server of yours or a crawler.
func TestBlockOfAnIPv6Client(t *testing.T) {
	e := &Enforcer{cfg: EnforcerConfig{Classifier: testClassifierConfig(t, core.EnforcementRules{})}}
	for source, want := range map[string]string{
		"2001:db8:5::7": "2001:db8:5::/64",
		"2001:db8::7":   "2001:db8::7",   // next to a server
		"2001:db8:6::7": "2001:db8:6::7", // next to a crawler
		"203.0.113.7":   "203.0.113.7",
	} {
		if c := e.wholeClient(blockCand("web-1", source, true, true)); c.Subject() != want || c.Key != candidateKey(ActionBlockSource, "web-1", want) {
			t.Errorf("%s: blocks %s with the key %s, want %s", source, c.Subject(), c.Key, want)
		}
	}
}

func TestClassifyDefaultsRulesAndAntiLockout(t *testing.T) {
	allowAll := core.EnforcementRules{Allow: []string{"*"}}
	cases := []struct {
		name   string
		c      Candidate
		rules  core.EnforcementRules
		want   Verdict
		reason string
		rule   string
	}{
		{name: "port no auth", c: portCand("web-1", "ollama", 11434, core.RiskHigh, true), want: VerdictExecute, reason: "no_auth"},
		{name: "port auth unknown", c: portCand("web-1", "open-webui", 3000, core.RiskCritical, false), want: VerdictAsk, reason: "auth_unknown"},
		{name: "port below high", c: portCand("web-1", "ollama", 11434, core.RiskMedium, true), want: VerdictAsk, reason: "evidence_below_high"},
		{name: "port 22", c: portCand("web-2", "ollama", 22, core.RiskCritical, true), rules: allowAll, want: VerdictDeny, reason: "ssh_port"},
		{name: "target ssh port", c: portCand("web-1", "ollama", 2222, core.RiskCritical, true), rules: allowAll, want: VerdictDeny, reason: "ssh_port"},
		{name: "allow rule", c: portCand("web-1", "open-webui", 3000, core.RiskHigh, false),
			rules: core.EnforcementRules{Allow: []string{"restrict_service_port(open-webui)"}}, want: VerdictExecute, reason: "rule_allow", rule: "restrict_service_port(open-webui)"},
		{name: "ask beats allow", c: portCand("web-1", "ollama", 11434, core.RiskHigh, true),
			rules: core.EnforcementRules{Allow: []string{"restrict_service_port(*)"}, Ask: []string{"restrict_service_port(ollama)"}}, want: VerdictAsk, reason: "rule_ask"},
		{name: "deny beats allow and ask", c: portCand("web-1", "ollama", 11434, core.RiskHigh, true),
			rules: core.EnforcementRules{Allow: []string{"*"}, Ask: []string{"restrict_service_port"}, Deny: []string{"restrict_service_port(ollama@web-1)"}},
			want:  VerdictDeny, reason: "rule_deny", rule: "restrict_service_port(ollama@web-1)"},
		{name: "deny on another target", c: portCand("web-1", "ollama", 11434, core.RiskHigh, true),
			rules: core.EnforcementRules{Deny: []string{"restrict_service_port(ollama@web-2)"}}, want: VerdictExecute, reason: "no_auth"},
		{name: "deny by port number", c: portCand("web-1", "ollama", 11434, core.RiskHigh, true),
			rules: core.EnforcementRules{Deny: []string{"RESTRICT_SERVICE_PORT(1143?)"}}, want: VerdictDeny, reason: "rule_deny"},

		{name: "oob core host", c: oobCand("web-1", "interactsh", []string{"oast.fun"}, nil, core.RiskHigh, false), want: VerdictExecute, reason: "oob_core_host"},
		{name: "oob non-core host", c: oobCand("web-1", "interactsh", []string{"oast.fun"}, nil, core.RiskHigh, true), want: VerdictAsk, reason: "non_core_host"},
		{name: "oob below high", c: oobCand("web-1", "interactsh", []string{"oast.fun"}, nil, core.RiskMedium, false), want: VerdictAsk, reason: "evidence_below_high"},
		{name: "oob quick tunnels", c: oobCand("web-1", "cloudflare-quick-tunnels", nil, []string{"trycloudflare.com"}, core.RiskHigh, false), want: VerdictExecute, reason: "oob_core_host"},
		{name: "oob covers cloudflare.com", c: oobCand("web-1", "x", nil, []string{"cloudflare.com"}, core.RiskHigh, false), rules: allowAll, want: VerdictDeny, reason: "protected_domain"},
		{name: "oob under cfargotunnel.com", c: oobCand("web-1", "x", []string{"abc.cfargotunnel.com"}, nil, core.RiskHigh, false), rules: allowAll, want: VerdictDeny, reason: "protected_domain"},
		{name: "oob covers com", c: oobCand("web-1", "x", nil, []string{"co.com"}, core.RiskHigh, false), want: VerdictExecute, reason: "oob_core_host"},
		{name: "oob rule by domain", c: oobCand("web-1", "interactsh", []string{"oast.fun"}, []string{"oast.pro"}, core.RiskHigh, false),
			rules: core.EnforcementRules{Ask: []string{"block_oob_egress(*.oast.pro)"}}, want: VerdictAsk, reason: "rule_ask"},

		{name: "decoy used", c: blockCand("web-1", "203.0.113.7", true, true), want: VerdictExecute, reason: "decoy_used"},
		{name: "attack in a log", c: seenInLog(blockCand("web-1", "203.0.113.7", true, true)), want: VerdictExecute, reason: "attack_seen"},
		{name: "unconfirmed", c: blockCand("web-1", "203.0.113.7", false, false), want: VerdictAsk, reason: "unconfirmed"},
		{name: "network", c: blockCand("web-1", "203.0.113.0/26", true, false), want: VerdictAsk, reason: "network_range"},
		{name: "cgnat", c: blockCand("web-1", "100.64.1.2", true, false), want: VerdictAsk, reason: "shared_range"},
		{name: "private", c: blockCand("web-1", "10.1.2.3", true, false), want: VerdictAsk, reason: "shared_range"},
		{name: "cloudflare edge", c: blockCand("web-1", "162.158.1.2", true, false), want: VerdictAsk, reason: "shared_range"},
		{name: "cloudflare edge v6", c: blockCand("web-1", "2606:4700::1", true, false), want: VerdictAsk, reason: "shared_range"},
		{name: "crawler range", c: blockCand("web-1", "203.0.113.200", true, true), want: VerdictAsk, reason: "shared_range"},
		{name: "ipv6 decoy used", c: blockCand("web-1", "2001:db8:5::7", true, false), want: VerdictExecute, reason: "decoy_used"},
		{name: "ipv6 client", c: blockCand("web-1", "2001:db8:5::/64", true, false), want: VerdictExecute, reason: "decoy_used"},
		{name: "ipv6 network", c: blockCand("web-1", "2001:db8:5::/63", true, false), want: VerdictAsk, reason: "network_range"},
		{name: "target address", c: blockCand("web-1", "192.0.2.10", true, false), rules: allowAll, want: VerdictDeny, reason: "protected_address"},
		{name: "network holding a target", c: blockCand("web-1", "192.0.2.0/24", true, false), rules: allowAll, want: VerdictDeny, reason: "protected_address"},
		{name: "kyuu host", c: blockCand("web-1", "192.0.2.250", true, false), rules: allowAll, want: VerdictDeny, reason: "protected_address"},
		{name: "allow_cidrs source", c: blockCand("web-1", "198.51.100.7", true, false), rules: allowAll, want: VerdictDeny, reason: "protected_address"},
		{name: "network overlapping allow_cidrs", c: blockCand("web-1", "198.51.0.0/16", true, false), rules: allowAll, want: VerdictDeny, reason: "protected_address"},
		{name: "loopback", c: blockCand("web-1", "127.0.0.1", true, false), rules: allowAll, want: VerdictDeny, reason: "protected_address"},
		{name: "link-local v6", c: blockCand("web-1", "fe80::1", true, false), rules: allowAll, want: VerdictDeny, reason: "protected_address"},
		{name: "too broad v4", c: blockCand("web-1", "0.0.0.0/0", true, false), rules: allowAll, want: VerdictDeny, reason: "too_broad"},
		{name: "too broad v6", c: blockCand("web-1", "2001::/16", true, false), rules: allowAll, want: VerdictDeny, reason: "too_broad"},
		{name: "cidr allow rule", c: blockCand("web-1", "203.0.113.0/26", true, false),
			rules: core.EnforcementRules{Allow: []string{"block_source(203.0.113.0/25)"}}, want: VerdictExecute, reason: "rule_allow"},
		{name: "cidr rule does not cover wider network", c: blockCand("web-1", "203.0.112.0/23", true, false),
			rules: core.EnforcementRules{Allow: []string{"block_source(203.0.113.0/24)"}}, want: VerdictAsk, reason: "network_range"},
		{name: "cidr deny rule", c: blockCand("web-1", "203.0.113.9", true, true),
			rules: core.EnforcementRules{Deny: []string{"block_source(203.0.113.0/24@web-*)"}}, want: VerdictDeny, reason: "rule_deny"},

		{name: "chat item critical", c: chatCand("web-1", "webui", "tool", "harvest_env", core.RiskCritical), want: VerdictExecute, reason: "critical_reversible"},
		{name: "chat item high", c: chatCand("web-1", "webui", "function", "pipe_exec", core.RiskHigh), want: VerdictAsk, reason: "below_critical"},
		{name: "chat item intrusion grade", c: chatCand("web-1", "webui", "tool", "x", core.RiskIntrusion), want: VerdictExecute, reason: "critical_reversible"},
		{name: "gateway key high", c: keyCand("web-1", "litellm", "0123456789abcdef", core.RiskHigh), want: VerdictAsk, reason: "below_critical"},
		{name: "gateway key critical", c: keyCand("web-1", "litellm", "0123456789abcdef", core.RiskCritical), want: VerdictExecute, reason: "critical_reversible"},
		{name: "gateway key rule by token", c: keyCand("web-1", "litellm", "0123456789abcdef", core.RiskCritical),
			rules: core.EnforcementRules{Deny: []string{"block_gateway_key(token_0123456789abcdef)"}}, want: VerdictDeny, reason: "rule_deny"},

		{name: "invalid port", c: portCand("web-1", "ollama", 0, core.RiskHigh, true), rules: allowAll, want: VerdictDeny, reason: "invalid"},
		{name: "invalid source", c: blockCand("web-1", "203.0.113.07", true, false), rules: allowAll, want: VerdictDeny, reason: "invalid"},
		{name: "deny everything", c: blockCand("web-1", "203.0.113.7", true, false), rules: core.EnforcementRules{Allow: []string{"*"}, Deny: []string{"*"}}, want: VerdictDeny, reason: "rule_deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testClassifierConfig(t, tc.rules)
			d := Classify(tc.c, cfg)
			if d.Verdict != tc.want || d.Reason != tc.reason {
				t.Fatalf("Classify = %s/%s (%s), want %s/%s", d.Verdict, d.Reason, d.Detail, tc.want, tc.reason)
			}
			if tc.rule != "" && d.Rule != tc.rule {
				t.Fatalf("rule = %q, want %q", d.Rule, tc.rule)
			}
			if again := Classify(tc.c, cfg); again != d {
				t.Fatalf("non-deterministic decision: %+v then %+v", d, again)
			}
		})
	}
}

func TestEnforcementRuleSyntax(t *testing.T) {
	for _, raw := range []string{"block_source", "block_source(*)", "restrict_service_port(ollama@gpu-*)", "*", "block_*(203.0.113.0/24)", "block_source(2001:db8::/48@web-1)"} {
		if _, err := ParseEnforcementRule(raw); err != nil {
			t.Errorf("%q rejected: %v", raw, err)
		}
	}
	for _, raw := range []string{"", "reboot_host", "block_source()", "block_source(a@b@c)", "block_source(a b)", "block_source((x))", "restrict_service_port(ollama"} {
		if _, err := ParseEnforcementRule(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
	r, err := ParseEnforcementRule("block_source(2001:db8::/48@web-1)")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Matches(blockCand("web-1", "2001:db8::7", true, false)) || r.Matches(blockCand("web-2", "2001:db8::7", true, false)) ||
		r.Matches(blockCand("web-1", "2001:db8:1::7", true, false)) {
		t.Fatalf("IPv6 CIDR rule matched wrongly: %+v", r)
	}
}
