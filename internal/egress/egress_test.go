package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func assertRestrainedCopy(t *testing.T, label, text string) {
	t.Helper()
	if strings.Contains(text, "!") {
		t.Errorf("%s contains exclamation mark prohibited: %q", label, text)
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "100%") || strings.Contains(lower, "guaranteed") {
		t.Errorf("%s contains prohibited marketing phrase: %q", label, text)
	}
}

func assertFindingInvariants(t *testing.T, f core.Finding) {
	t.Helper()
	if len(f.Title) == 0 || len(f.Title) > 72 {
		t.Errorf("finding %s title length %d invalid (want 1..72): %q", f.RuleID, len(f.Title), f.Title)
	}
	assertRestrainedCopy(t, f.RuleID+".Title", f.Title)
	assertRestrainedCopy(t, f.RuleID+".Explanation", f.Explanation)
	if err := core.ValidateEvidence(f.Evidence); err != nil {
		t.Errorf("finding %s failed ValidateEvidence: %v", f.RuleID, err)
	}
	if f.Fingerprint == "" || f.ID == "" {
		t.Errorf("finding %s missing fingerprint/id", f.RuleID)
	}
}

func TestFirewallAndDockerPolicyParsers(t *testing.T) {
	t.Run("iptables -S and -L unrestricted vs restricted", func(t *testing.T) {
		iptAllowAll := `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A OUTPUT -o lo -j ACCEPT
`
		pol := ParseIPTables(iptAllowAll)
		if !pol.Active || !pol.UnrestrictedOutbound || pol.DefaultPolicy != "ACCEPT" {
			t.Fatalf("expected unrestricted iptables OUTPUT ACCEPT, got %+v", pol)
		}

		iptRestricted := `-P INPUT DROP
-P OUTPUT DROP
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -d 1.1.1.1/32 -p udp -m udp --dport 53 -j ACCEPT
-A OUTPUT -d 34.234.50.1/32 -p tcp -m tcp --dport 443 -j ACCEPT
`
		polRest := ParseIPTables(iptRestricted)
		if !polRest.Active || polRest.UnrestrictedOutbound {
			t.Fatalf("expected restricted iptables policy, got %+v", polRest)
		}

		iptListExplicitAllow := `Chain INPUT (policy DROP)
target     prot opt source               destination

Chain OUTPUT (policy DROP)
target     prot opt source               destination
ACCEPT     all  --  0.0.0.0/0            0.0.0.0/0
`
		polExplicit := ParseIPTables(iptListExplicitAllow)
		if !polExplicit.UnrestrictedOutbound {
			t.Fatalf("expected explicit 0.0.0.0/0 ACCEPT rule to mark unrestricted, got %+v", polExplicit)
		}
	})

	t.Run("nftables output hook accept vs drop", func(t *testing.T) {
		nftOpen := `table inet filter {
	chain input {
		type filter hook input priority 0; policy drop;
	}
	chain output {
		type filter hook output priority 0; policy accept;
	}
}`
		polOpen := ParseNFTables(nftOpen)
		if !polOpen.Active || !polOpen.UnrestrictedOutbound {
			t.Fatalf("expected unrestricted nftables output policy accept, got %+v", polOpen)
		}
		if !containsStr(polOpen.UnrestrictedCIDRs, "0.0.0.0/0") || !containsStr(polOpen.UnrestrictedCIDRs, "::/0") {
			t.Fatalf("expected inet output accept to report both 0.0.0.0/0 and ::/0, got %v", polOpen.UnrestrictedCIDRs)
		}

		nftLocked := `table inet kyuu_egress {
	chain output {
		type filter hook output priority 0; policy drop;
		oif "lo" accept
		ct state established,related accept
		ip daddr 1.1.1.1 udp dport 53 accept
		ip daddr 34.234.50.1 tcp dport 443 accept
	}
}`
		polLocked := ParseNFTables(nftLocked)
		if !polLocked.Active || polLocked.UnrestrictedOutbound {
			t.Fatalf("expected locked-down nftables output chain, got %+v", polLocked)
		}
	})

	t.Run("ufw status verbose outbound parsing", func(t *testing.T) {
		ufwDefaultAllow := `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
`
		polOpen := ParseUFW(ufwDefaultAllow)
		if !polOpen.Active || !polOpen.UnrestrictedOutbound {
			t.Fatalf("expected default allow (outgoing) UFW to be unrestricted, got %+v", polOpen)
		}

		ufwDenyWithPortAllow := `Status: active
Default: deny (incoming), deny (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
1.1.1.1 53/udp             ALLOW OUT   Anywhere
443/tcp                    ALLOW OUT   Anywhere
`
		polScoped := ParseUFW(ufwDenyWithPortAllow)
		if !polScoped.Active || polScoped.UnrestrictedOutbound {
			t.Fatalf("expected port-scoped UFW deny(outgoing) to NOT be unrestricted Any, got %+v", polScoped)
		}

		ufwDenyWithBlanketAllow := `Status: active
Default: deny (incoming), deny (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
Anywhere                   ALLOW OUT   Anywhere
`
		polBlanket := ParseUFW(ufwDenyWithBlanketAllow)
		if !polBlanket.UnrestrictedOutbound {
			t.Fatalf("expected Anywhere ALLOW OUT Anywhere to be unrestricted, got %+v", polBlanket)
		}

		ufwInactive := `Status: inactive`
		polInact := ParseUFW(ufwInactive)
		if polInact.Active || polInact.UnrestrictedOutbound {
			t.Fatalf("expected inactive UFW to report Active=false, got %+v", polInact)
		}
	})

	t.Run("docker network inspect JSON", func(t *testing.T) {
		raw := `[
  {
    "Id": "net_bridge_1",
    "Name": "coolify",
    "Driver": "bridge",
    "Internal": false,
    "EnableIPv6": false,
    "Options": {"com.docker.network.bridge.enable_ip_masquerade": "true"},
    "IPAM": {"Config": [{"Subnet": "172.18.0.0/16"}]},
    "Containers": {
      "c1": {"Name": "/billing-worker", "IPv4Address": "172.18.0.5/16"}
    }
  },
  {
    "Id": "net_internal_2",
    "Name": "db_isolated",
    "Driver": "bridge",
    "Internal": true,
    "EnableIPv6": false,
    "Containers": {
      "c2": {"Name": "postgres", "IPv4Address": "172.19.0.2/16"}
    }
  }
]`
		nets, err := ParseDockerNetworks([]byte(raw))
		if err != nil {
			t.Fatalf("ParseDockerNetworks error: %v", err)
		}
		if len(nets) != 2 {
			t.Fatalf("expected 2 networks, got %d", len(nets))
		}
		if !nets[0].UnrestrictedOutbound || nets[1].UnrestrictedOutbound {
			t.Fatalf("unexpected network unrestricted flags: %+v", nets)
		}
		ipMap := ExtractContainerIPMap(nets)
		if ipMap["172.18.0.5"] != "billing-worker" || ipMap["172.19.0.2"] != "postgres" {
			t.Fatalf("unexpected container IP map: %+v", ipMap)
		}
	})
}

func TestAllowAllOutboundRuleAndCloudSecurityGroups(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "iptables.txt"), []byte("-P OUTPUT ACCEPT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ufw.txt"), []byte("Status: inactive\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	col := NewPolicyCollector(nil)
	col.Now = func() time.Time { return now }
	hostFacts, err := col.Collect(context.Background(), core.TargetConfig{
		ID:          "host-01",
		Type:        core.TargetTypeFixture,
		FixturePath: dir,
	})
	if err != nil {
		t.Fatalf("PolicyCollector.Collect failed: %v", err)
	}

	// Add a v0.3 cloud.security_group fact with 0.0.0.0/0 and ::/0 Any egress on sg-prod-web,
	// plus a restricted security group on sg-locked, and an ephemeral non-core host-ephemeral.
	sgOpen := core.NewFact("cloud.aws", "host-02", FactCloudSecurityGroup, "sg-prod-web", map[string]any{
		"group_id":   "sg-012345",
		"group_name": "prod-web-sg",
		"egress_rules": []any{
			map[string]any{
				"protocol":         "-1",
				"cidr_blocks":      []string{"0.0.0.0/0"},
				"ipv6_cidr_blocks": []string{"::/0"},
			},
		},
	})
	sgLocked := core.NewFact("cloud.aws", "host-03", FactCloudSecurityGroup, "sg-locked", map[string]any{
		"group_id":   "sg-999999",
		"group_name": "locked-sg",
		"egress_rules": []any{
			map[string]any{
				"protocol":    "tcp",
				"from_port":   443,
				"to_port":     443,
				"cidr_blocks": []string{"34.234.50.1/32"},
			},
		},
	})
	ephemeralMeta := core.NewFact("fixture", "host-sandbox", collectors.FactHostMeta, "host-sandbox", map[string]any{
		"host_id": "host-sandbox",
		"role":    "ephemeral",
	})
	ephemeralPol, _ := BuildPolicyFacts(CollectorPolicyID, "host-sandbox", PolicySnapshot{IPTables: "-P OUTPUT ACCEPT\n"}, now)

	var allFacts []core.Fact
	allFacts = append(allFacts, hostFacts...)
	allFacts = append(allFacts, sgOpen, sgLocked, ephemeralMeta)
	allFacts = append(allFacts, ephemeralPol...)

	rule := NewAllowAllOutboundRule()
	eval := core.NewEvalContext(allFacts, nil, now)
	findings, err := rule.Evaluate(context.Background(), eval)
	if err != nil {
		t.Fatalf("AllowAllOutboundRule.Evaluate failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (host-01 and host-02), got %d: %+v", len(findings), findings)
	}
	hostsFound := map[string]bool{}
	for _, f := range findings {
		assertFindingInvariants(t, f)
		hostsFound[f.Asset.Host] = true
	}
	if !hostsFound["host-01"] || !hostsFound["host-02"] {
		t.Fatalf("expected findings on host-01 and host-02, got %+v", hostsFound)
	}
}

func TestConnectionsWindowAggregationAndAnomalies(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)

	dockerJSON := []byte(`[{
		"Id": "net1",
		"Name": "app_net",
		"Driver": "bridge",
		"Internal": false,
		"Containers": {
			"c1": {"Name": "/saas-api", "IPv4Address": "172.18.0.5/16"},
			"c2": {"Name": "/worker-sync", "IPv4Address": "172.18.0.6/16"}
		}
	}]`)

	// exact scenario: business container `saas-api` (172.18.0.5) initiates 14 long-lived connections
	// in the past 24 hours to an unknown bare public IP `198.51.100.77:443` without prior DNS resolution.
	var conntrackLines []string
	for i := 1; i <= 14; i++ {
		ts := now.Add(-time.Duration(i) * time.Hour).Format(time.RFC3339)
		sport := 41000 + i
		conntrackLines = append(conntrackLines,
			"ipv4 2 tcp 6 431990 ESTABLISHED src=172.18.0.5 dst=198.51.100.77 sport="+itoaTest(sport)+
				" dport=443 src=198.51.100.77 dst=203.0.113.10 sport=443 dport="+itoaTest(sport)+
				" [ASSURED] delta-time=2400 timestamp="+ts)
	}
	// Add 1 aged connection from 10 days ago (outside both 24h and 7d windows) to verify window filtering.
	oldTS := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	conntrackLines = append(conntrackLines,
		"ipv4 2 tcp 6 431990 ESTABLISHED src=172.18.0.5 dst=198.51.100.250 sport=55000 dport=443 src=198.51.100.250 dst=203.0.113.10 sport=443 dport=55000 delta-time=60 timestamp="+oldTS)

	// Add 1 connection from 3 days ago (excluded by 24h window, included by 7d window).
	threeDaysTS := now.Add(-72 * time.Hour).Format(time.RFC3339)
	conntrackLines = append(conntrackLines,
		"ipv4 2 tcp 6 431990 ESTABLISHED src=172.18.0.6 dst=34.234.50.1 sport=55100 dport=443 src=34.234.50.1 dst=203.0.113.10 sport=443 dport=55100 delta-time=15 timestamp="+threeDaysTS)

	// Legitimate Stripe connection preceded by dnsmasq query+reply, plus mining pool connection,
	// approved S3 bucket `prod-assets.s3.us-east-1.amazonaws.com`, and unapproved bucket `shadow-drop.s3.us-east-1.amazonaws.com`.
	dnsAndProxyLogs := strings.Join([]string{
		now.Add(-4*24*time.Hour).Format(time.RFC3339) + " dnsmasq[99]: query[A] api.stripe.com from 172.18.0.6",
		now.Add(-4*24*time.Hour).Format(time.RFC3339) + " dnsmasq[99]: reply api.stripe.com is 34.234.50.1",
		now.Add(-2*time.Hour).Format(time.RFC3339) + " dnsmasq[99]: query[A] api.stripe.com from 172.18.0.5",
		now.Add(-2*time.Hour).Format(time.RFC3339) + " dnsmasq[99]: reply api.stripe.com is 34.234.50.1",
		`{"timestamp":"` + now.Add(-30*time.Minute).Format(time.RFC3339) + `","src_ip":"172.18.0.6","dst_ip":"52.217.40.10","port":443,"url":"https://prod-assets.s3.us-east-1.amazonaws.com/uploads/logo.png?X-Amz-Credential=AKIAIOSFODNN7EXAMPLE","duration_sec":4}`,
		`{"timestamp":"` + now.Add(-25*time.Minute).Format(time.RFC3339) + `","src_ip":"172.18.0.6","dst_ip":"52.217.40.99","port":443,"url":"https://shadow-drop.s3.us-east-1.amazonaws.com/db-dump.sql.gz","duration_sec":45}`,
		`{"timestamp":"` + now.Add(-20*time.Minute).Format(time.RFC3339) + `","src_ip":"172.18.0.6","dst_ip":"203.0.113.200","domain":"pool.minexmr.com","port":14444,"duration_sec":3900}`,
		`{"timestamp":"` + now.Add(-15*time.Minute).Format(time.RFC3339) + `","type":"dns","client_ip":"172.18.0.6","domain":"fresh-c2-panel.example","resolved_ips":["203.0.113.222"]}`,
	}, "\n")

	ssSnap := `Netid State  Recv-Q Send-Q Local Address:Port   Peer Address:Port  Process
LISTEN 0      128    0.0.0.0:8080         0.0.0.0:*          users:(("server",pid=100,fd=3))
tcp   ESTAB  0      0      172.18.0.5:53210     34.234.50.1:443    users:(("node",pid=210,fd=11)) duration=12s
`

	in := OutboundInput{
		SSSnapshots:        []TimedSnapshot{{CapturedAt: now.Add(-1 * time.Hour), Raw: ssSnap}},
		ConntrackSnapshots: []TimedSnapshot{{CapturedAt: now, Raw: strings.Join(conntrackLines, "\n")}},
		DNSAndProxyLogs:    dnsAndProxyLogs,
		DockerNetworkJSON:  dockerJSON,
	}

	// 1. Verify 24h window excludes 3-day-old and 10-day-old events.
	recs24h, dns24h := AnalyzeOutbound(in, AnalysisOptions{
		TargetID: "host-01",
		Now:      now,
		Window:   24 * time.Hour,
	})
	for _, r := range recs24h {
		if r.IP == "198.51.100.250" {
			t.Fatalf("10-day-old connection leaked into 24h window: %+v", r)
		}
		if r.Container == "worker-sync" && r.IP == "34.234.50.1" {
			t.Fatalf("3-day-old connection should be excluded from 24h window: %+v", r)
		}
	}

	// 2. Verify 7d window includes 3-day-old event while still excluding 10-day-old event.
	recs7d, _ := AnalyzeOutbound(in, AnalysisOptions{
		TargetID: "host-01",
		Now:      now,
		Window:   7 * 24 * time.Hour,
	})
	saw3d := false
	for _, r := range recs7d {
		if r.IP == "198.51.100.250" {
			t.Fatalf("10-day-old connection leaked into 7d window: %+v", r)
		}
		if r.Container == "worker-sync" && r.IP == "34.234.50.1" && r.Domain == "api.stripe.com" && r.HadPriorDNS {
			saw3d = true
		}
	}
	if !saw3d {
		t.Fatalf("expected 3-day-old worker-sync -> api.stripe.com connection in 7d window, got %+v", recs7d)
	}

	// 3. Evaluate all Module 3 rules on 24h facts with NewlyRegisteredDomain left at default (STRICTLY DISABLED).
	var rdapHits atomic.Int32
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rdapHits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		regDate := now.Add(-1500 * 24 * time.Hour)
		if strings.HasSuffix(r.URL.Path, "/fresh-c2-panel.example") {
			regDate = now.Add(-5 * 24 * time.Hour)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"events": []map[string]string{
				{"eventAction": "registration", "eventDate": regDate.Format(time.RFC3339)},
			},
		})
	}))
	defer rdapSrv.Close()

	facts := BuildOutboundFacts(CollectorConnectionsID, "host-01", recs24h, dns24h, now)
	reg := core.NewRegistry()
	ruleOpts := DefaultRuleOptions()
	ruleOpts.ApprovedBuckets = []string{"prod-assets"}
	// Point RDAPBaseURL at rdapSrv while keeping NewlyRegisteredDomain.Enabled at default (false)
	// to prove zero external calls are made when disabled.
	ruleOpts.NewlyRegisteredDomain.RDAPBaseURL = rdapSrv.URL
	ruleOpts.NewlyRegisteredDomain.WHOISFetcher = func(ctx context.Context, domain string) (string, error) {
		t.Fatalf("WHOISFetcher must never be invoked when NewlyRegisteredDomain is disabled by default")
		return "", nil
	}
	if ruleOpts.NewlyRegisteredDomain.Enabled {
		t.Fatal("DefaultRuleOptions().NewlyRegisteredDomain.Enabled must be false")
	}

	if err := RegisterAll(reg, ruleOpts); err != nil {
		t.Fatalf("RegisterAll failed: %v", err)
	}

	eval := core.NewEvalContext(facts, nil, now)
	var findings []core.Finding
	for _, rule := range reg.Rules() {
		fs, err := rule.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("rule %s failed: %v", rule.ID(), err)
		}
		findings = append(findings, fs...)
	}

	if rdapHits.Load() != 0 {
		t.Fatalf("expected 0 RDAP HTTP requests when disabled by default, got %d", rdapHits.Load())
	}

	byRule := map[string][]core.Finding{}
	for _, f := range findings {
		assertFindingInvariants(t, f)
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}

	// Check bare public IP finding: 14 connections to 198.51.100.77, while 34.234.50.1 (Stripe with DNS) is NOT flagged.
	bareFindings := byRule[RuleBarePublicIPID]
	if len(bareFindings) != 1 {
		t.Fatalf("expected exactly 1 bare public IP finding (198.51.100.77), got %d: %+v", len(bareFindings), bareFindings)
	}
	if bareFindings[0].Evidence["destination_ip"] != "198.51.100.77" || intVal(bareFindings[0].Evidence["connection_count"]) != 14 {
		t.Fatalf("unexpected bare public IP evidence: %+v", bareFindings[0].Evidence)
	}

	// Check suspicious long connection / C2-mining port rule.
	if len(byRule[RuleSuspiciousLongConnID]) < 2 {
		t.Fatalf("expected suspicious long connection findings for 2400s bare-IP and port 14444 mining sessions, got %+v", byRule[RuleSuspiciousLongConnID])
	}

	// Check unauthorized external endpoint rule: flags shadow-drop S3 bucket and pool.minexmr.com, NOT prod-assets S3 bucket.
	unauthFindings := byRule[RuleUnauthorizedEndpointID]
	if len(unauthFindings) != 2 {
		t.Fatalf("expected 2 unauthorized external endpoint findings (shadow-drop + minexmr), got %d: %+v", len(unauthFindings), unauthFindings)
	}
	for _, uf := range unauthFindings {
		if uf.Evidence["bucket"] == "prod-assets" {
			t.Fatalf("approved bucket prod-assets should not be flagged: %+v", uf)
		}
	}

	if len(byRule[RuleNewlyRegisteredDomainID]) != 0 {
		t.Fatalf("newly registered domain rule must emit 0 findings when disabled")
	}

	// 4. Now explicitly opt in (`Enabled: true`) and verify <30d domain triggers while >=30d domain does not.
	optIn := NewlyRegisteredDomainOptions{
		Enabled:     true,
		MaxAgeDays:  30,
		RDAPBaseURL: rdapSrv.URL,
	}
	nrdRule := NewNewlyRegisteredDomainRule(optIn)
	if !nrdRule.Enabled() {
		t.Fatal("expected NewlyRegisteredDomainRule.Enabled() == true when opted in")
	}
	nrdFindings, err := nrdRule.Evaluate(context.Background(), eval)
	if err != nil {
		t.Fatalf("NewlyRegisteredDomainRule.Evaluate failed: %v", err)
	}
	if rdapHits.Load() == 0 {
		t.Fatal("expected RDAP server to be queried when explicitly enabled")
	}
	if len(nrdFindings) != 1 {
		t.Fatalf("expected 1 newly registered domain finding for fresh-c2-panel.example, got %d: %+v", len(nrdFindings), nrdFindings)
	}
	assertFindingInvariants(t, nrdFindings[0])
}

func TestNewlyRegisteredDomainWHOISFallback(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	srv404 := httptest.NewServer(http.NotFoundHandler())
	defer srv404.Close()

	dnsFact := core.NewFact(CollectorConnectionsID, "host-01", FactEgressDNS, "brandnew-drop.org", map[string]any{
		"domain":       "api.brandnew-drop.org",
		"resolved_ips": []string{"198.51.100.80"},
	})
	oldDnsFact := core.NewFact(CollectorConnectionsID, "host-01", FactEgressDNS, "established-vendor.org", map[string]any{
		"domain":       "api.established-vendor.org",
		"resolved_ips": []string{"198.51.100.81"},
	})

	rule := NewNewlyRegisteredDomainRule(NewlyRegisteredDomainOptions{
		Enabled:     true,
		MaxAgeDays:  30,
		RDAPBaseURL: srv404.URL,
		WHOISFetcher: func(_ context.Context, domain string) (string, error) {
			if domain == "brandnew-drop.org" {
				return "Domain Name: BRANDNEW-DROP.ORG\nCreation Date: 2026-12-01T09:00:00Z\n", nil
			}
			return "Domain Name: ESTABLISHED-VENDOR.ORG\nCreation Date: 2021-03-15T00:00:00Z\n", nil
		},
	})

	findings, err := rule.Evaluate(context.Background(), core.NewEvalContext([]core.Fact{dnsFact, oldDnsFact}, nil, now))
	if err != nil {
		t.Fatalf("WHOIS fallback Evaluate failed: %v", err)
	}
	if len(findings) != 1 || findings[0].Evidence["registrable_domain"] != "brandnew-drop.org" {
		t.Fatalf("expected only <30d brandnew-drop.org finding, got %+v", findings)
	}
	assertFindingInvariants(t, findings[0])
}

func TestGenerateAllowlistScriptsShValidAndLedgerLogged(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	tmpDir := t.TempDir()
	ledger, err := security.OpenLedger(filepath.Join(tmpDir, "audit_ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	records := []DestinationRecord{
		// Legitimate dependencies
		{TargetID: "host-01", IP: "151.101.2.132", Domain: "deb.debian.org", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "54.236.113.205", Domain: "registry-1.docker.io", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "140.82.121.34", Domain: "ghcr.io", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "104.16.132.229", Domain: "api.cloudflare.com", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "34.234.50.1", Domain: "api.stripe.com", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "54.164.100.12", Domain: "api.twilio.com", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "140.82.121.6", Domain: "api.github.com", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "52.217.40.10", Domain: "prod-assets.s3.us-east-1.amazonaws.com", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		// Anomalous traffic that MUST be excluded from allowlist
		{TargetID: "host-01", IP: "198.51.100.77", Domain: "", Port: 443, Proto: "tcp", HadPriorDNS: false, IsPublicIP: true},
		{TargetID: "host-01", IP: "203.0.113.200", Domain: "pool.minexmr.com", Port: 14444, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
		{TargetID: "host-01", IP: "52.217.40.99", Domain: "shadow-drop.s3.us-east-1.amazonaws.com", Port: 443, Proto: "tcp", HadPriorDNS: true, IsPublicIP: true},
	}

	ruleOpts := DefaultRuleOptions()
	ruleOpts.ApprovedBuckets = []string{"prod-assets"}

	outDir := filepath.Join(tmpDir, "bundle")
	secretWebhookToken := "SUPER_SECRET_WEBHOOK_PATH_998877"
	bundle, err := GenerateAllowlist(AllowlistOptions{
		TargetID:           "host-01",
		Records:            records,
		RuleOpts:           ruleOpts,
		ConfiguredWebhooks: []string{"https://hooks.partner-webhook.example:8443/services/" + secretWebhookToken},
		Ledger:             ledger,
		Actor:              "alice",
		OutputDir:          outDir,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("GenerateAllowlist failed: %v", err)
	}

	if bundle.ExcludedAnomalousCount != 3 {
		t.Fatalf("expected 3 anomalous destinations excluded, got %d", bundle.ExcludedAnomalousCount)
	}

	for _, scriptContent := range []string{
		bundle.UFWScript,
		bundle.UFWRollbackScript,
		bundle.NFTablesScript,
		bundle.NFTablesRollbackScript,
		bundle.RollbackScript,
	} {
		if strings.Contains(scriptContent, "198.51.100.77") || strings.Contains(scriptContent, "203.0.113.200") || strings.Contains(scriptContent, "52.217.40.99") {
			t.Fatalf("anomalous IP leaked into generated allowlist script:\n%s", scriptContent)
		}
		if strings.Contains(scriptContent, secretWebhookToken) {
			t.Fatalf("webhook secret URL token leaked into generated script:\n%s", scriptContent)
		}
	}

	if !strings.Contains(bundle.UFWScript, "34.234.50.1") || !strings.Contains(bundle.NFTablesScript, "34.234.50.1") {
		t.Fatal("expected legitimate Stripe endpoint 34.234.50.1 in both ufw and nftables scripts")
	}
	if !strings.Contains(bundle.UFWScript, "hooks.partner-webhook.example") || !strings.Contains(bundle.NFTablesScript, "hooks.partner-webhook.example") {
		t.Fatal("expected configured webhook domain in both ufw and nftables scripts")
	}

	// A name cannot be looked up once everything else is refused.
	for script, refuses := range map[string]string{bundle.UFWScript: "ufw default deny outgoing", bundle.NFTablesScript: "nft -f -"} {
		if before, _, ok := strings.Cut(script, refuses); !ok || !strings.Contains(before, "$(resolvers)") || !strings.Contains(before, "'hooks.partner-webhook.example'") || !strings.Contains(before, "systemd-run") {
			t.Errorf("not all is looked up before %q:\n%s", refuses, script)
		}
	}

	// Verify `sh -n` syntax validity on every generated script on disk.
	scriptFiles := []string{
		"ufw_allowlist.sh",
		"ufw_rollback.sh",
		"nftables_allowlist.sh",
		"nftables_rollback.sh",
		"rollback.sh",
	}
	for _, name := range scriptFiles {
		fullPath := filepath.Join(outDir, name)
		cmd := exec.Command("sh", "-n", fullPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed on %s: %v\noutput: %s", name, err, string(out))
		}
	}

	// Verify tamper-evident Audit Ledger entry and hash chain.
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify failed: %v", err)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatalf("ledger.List failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Action != "egress.allowlist.generate" || entries[0].Actor != "alice" {
		t.Fatalf("unexpected ledger entries: %+v", entries)
	}
	rawLedger, _ := json.Marshal(entries)
	if strings.Contains(string(rawLedger), secretWebhookToken) {
		t.Fatal("secret webhook path leaked into ledger")
	}
}

func TestSquidKeyValueMultiSnapshotAndStorageProviders(t *testing.T) {
	now := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)

	if NormalizeWindow(0) != 24*time.Hour || NormalizeWindow(2*time.Hour) != 24*time.Hour || NormalizeWindow(14*24*time.Hour) != 7*24*time.Hour {
		t.Fatal("NormalizeWindow failed 24h..7d clamping")
	}
	if !IsCloudflareEdgeIP("104.16.132.229") || !IsCloudflareEdgeIP("2606:4700::6810:84e5") || IsCloudflareEdgeIP("198.51.100.42") {
		t.Fatal("IsCloudflareEdgeIP classification mismatch")
	}
	assertRestrainedCopy(t, "NewlyRegisteredDomainTradeoffs", NewlyRegisteredDomainTradeoffs)

	// Verbose `iptables -L -n -v` with loopback ACCEPT + catch-all DROP
	iptVerbose := `Chain OUTPUT (policy DROP 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
  100  6000 ACCEPT     all  --  *      lo      0.0.0.0/0            0.0.0.0/0
   50  4000 ACCEPT     tcp  --  *      eth0    0.0.0.0/0            34.234.50.1          tcp dpt:443
`
	polVerb := ParseIPTables(iptVerbose)
	if !polVerb.Active || polVerb.UnrestrictedOutbound {
		t.Fatalf("expected verbose iptables -L -n -v policy to be restricted, got %+v", polVerb)
	}

	// Verify 5 periodic `ss` snapshots of the SAME 4-tuple collapse into 1 connection with 45m duration.
	var snaps []TimedSnapshot
	for i := 0; i <= 3; i++ {
		snaps = append(snaps, TimedSnapshot{
			CapturedAt: now.Add(-time.Duration(45-i*15) * time.Minute),
			Raw:        "tcp ESTAB 0 0 172.18.0.5:49999 [2001:db8::99]:4444 users:((\"agent\",pid=777,fd=4))\n",
		})
	}

	epochStr := "1796765400.250" // within 24h of 2026-12-08T22:00:00Z
	logs := strings.Join([]string{
		epochStr + " 1200 172.18.0.5 TCP_TUNNEL/200 4096 CONNECT leak.r2.cloudflarestorage.com:443 - HIER_DIRECT/104.18.2.3 -",
		epochStr + " 800 172.18.0.5 TCP_MISS/200 2048 GET https://storage.googleapis.com/unapproved-gcs-bucket/export.csv - HIER_DIRECT/142.250.1.1 text/csv",
		now.Add(-10*time.Minute).Format(time.RFC3339) + " query=vault.blob.core.windows.net client=172.18.0.5 answer=20.60.1.1 container=app",
		now.Add(-9*time.Minute).Format(time.RFC3339) + " dst=20.60.1.1:443 host=exfil.blob.core.windows.net duration=20s container=app",
		now.Add(-8*time.Minute).Format(time.RFC3339) + " dst=162.243.10.1:443 host=dump.nyc3.digitaloceanspaces.com duration=10s container=app",
		now.Add(-7*time.Minute).Format(time.RFC3339) + " dst=149.137.10.1:443 host=loot.s3.us-west-002.backblazeb2.com duration=10s container=app",
	}, "\n")

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "ss.txt"), []byte(snaps[3].Raw), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "dns.log"), []byte(logs), 0o600)

	col := NewConnectionsCollector(nil, 24*time.Hour)
	col.Now = func() time.Time { return now }
	colFacts, err := col.Collect(context.Background(), core.TargetConfig{
		ID:          "host-05",
		Type:        core.TargetTypeFixture,
		FixturePath: dir,
	})
	if err != nil || len(colFacts) == 0 {
		t.Fatalf("ConnectionsCollector.Collect failed: len=%d err=%v", len(colFacts), err)
	}

	recs, dnsEvs := AnalyzeOutbound(OutboundInput{
		SSSnapshots:     snaps,
		DNSAndProxyLogs: logs,
	}, AnalysisOptions{
		TargetID:     "host-05",
		Now:          now,
		Window:       24 * time.Hour,
		ContainerIPs: map[string]string{"172.18.0.5": "app"},
	})

	foundPersistent := false
	for _, r := range recs {
		if r.Port == 4444 {
			foundPersistent = true
			if r.ConnectionCount != 1 || r.MaxDurationSeconds != 2700 {
				t.Fatalf("expected 4 periodic snapshots of same 4-tuple to collapse into count=1 maxDur=2700s, got %+v", r)
			}
		}
	}
	if !foundPersistent {
		t.Fatal("expected collapsed persistent IPv6 port 4444 connection")
	}

	facts := BuildOutboundFacts(CollectorConnectionsID, "host-05", recs, dnsEvs, now)
	unauth := NewUnauthorizedExternalEndpointRule(DefaultRuleOptions())
	fs, err := unauth.Evaluate(context.Background(), core.NewEvalContext(facts, nil, now))
	if err != nil {
		t.Fatal(err)
	}
	// Expect R2, GCS, Azure Blob, DO Spaces, and Backblaze B2 unapproved buckets all detected.
	if len(fs) != 5 {
		t.Fatalf("expected 5 unapproved multi-cloud object storage findings, got %d: %+v", len(fs), fs)
	}
	for _, f := range fs {
		assertFindingInvariants(t, f)
	}
}

func itoaTest(n int) string {
	return json.Number(strings.TrimSpace(func() string {
		b, _ := json.Marshal(n)
		return string(b)
	}())).String()
}

// auditOf returns what the rules say about the connections of in, on a host whose packet filter has the given tables.
func auditOf(t *testing.T, in OutboundInput, opts RuleOptions, tables ...string) []core.Finding {
	t.Helper()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for i := range in.SSSnapshots {
		in.SSSnapshots[i].CapturedAt = now
	}
	recs, dns := AnalyzeOutbound(in, AnalysisOptions{TargetID: "host-01", Now: now})
	facts := append(BuildOutboundFacts(CollectorConnectionsID, "host-01", recs, dns, now),
		core.NewFact("ssh", "host-01", collectors.FactHostFirewall, "host-01", map[string]any{"kyuu_tables": tables}))
	reg := core.NewRegistry()
	if err := RegisterRules(reg, opts); err != nil {
		t.Fatal(err)
	}
	var out []core.Finding
	for _, rule := range reg.Rules() {
		found, err := rule.Evaluate(context.Background(), core.NewEvalContext(facts, nil, now))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			assertFindingInvariants(t, f)
		}
		out = append(out, found...)
	}
	return out
}

func TestSessionsThatOthersOpenedAreNotOutbound(t *testing.T) {
	const login = `tcp ESTAB 0 0 203.0.113.10:22 198.51.100.50:51000 users:(("sshd",pid=812,fd=4)) duration=2h
tcp ESTAB 0 0 203.0.113.10:51515 198.51.100.60:443 users:(("worker",pid=900,fd=4)) duration=2h
`
	const visitor = "ipv4 2 tcp 6 431999 ESTABLISHED src=198.51.100.50 dst=203.0.113.10 sport=51001 dport=443 src=203.0.113.10 dst=198.51.100.50 sport=443 dport=51001 delta-time=7200\n"
	for name, snapshot := range map[string]string{
		"with listening ports":    "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=700,fd=3))\n" + login,
		"without listening ports": login,
		"on an unusual port":      "tcp LISTEN 0 128 0.0.0.0:40022 0.0.0.0:*\n" + strings.ReplaceAll(login, "203.0.113.10:22", "203.0.113.10:40022"),
	} {
		found := auditOf(t, OutboundInput{SSSnapshots: []TimedSnapshot{{Raw: snapshot}}, ConntrackSnapshots: []TimedSnapshot{{Raw: visitor}}}, DefaultRuleOptions())
		if len(found) != 1 || found[0].Evidence["destination_ip"] != "198.51.100.60" {
			t.Errorf("%s: %d findings, want the connection of worker alone: %+v", name, len(found), found)
		}
	}
}

// The children of a program hold its connections as well, and each audit sees others of them.
func TestAConnectionBelongsToTheProgramThatOpenedIt(t *testing.T) {
	const line = `tcp ESTAB 0 0 203.0.113.10:51515 198.51.100.60:4444 users:(("sleep",pid=1901,fd=3),("updater",pid=900,fd=3)) duration=2h` + "\n"
	found := auditOf(t, OutboundInput{SSSnapshots: []TimedSnapshot{{Raw: line}}}, DefaultRuleOptions())
	if len(found) != 1 || found[0].Asset.Name != "updater" {
		t.Errorf("%+v, want one finding about updater", found)
	}
}

func TestBareAddressNeedsALogOfLookups(t *testing.T) {
	in := OutboundInput{SSSnapshots: []TimedSnapshot{{Raw: "tcp ESTAB 0 0 172.18.0.5:51515 198.51.100.60:443 container=shop\n"}}}
	if found := auditOf(t, in, DefaultRuleOptions()); len(found) != 0 {
		t.Errorf("without a log of lookups: %+v, want nothing", found)
	}
	in.DNSAndProxyLogs = `{"type":"dns","query":"www.example.com","answers":["198.51.100.1"]}`
	if found := auditOf(t, in, DefaultRuleOptions()); len(found) != 1 || found[0].RuleID != RuleBarePublicIPID {
		t.Errorf("with a log that does not name the address: %+v, want %s", found, RuleBarePublicIPID)
	}
	in.DNSAndProxyLogs = `{"process":"updater","url":"http://198.51.100.70:8081/run.sh"}`
	if found := auditOf(t, in, DefaultRuleOptions()); len(found) != 1 || found[0].Evidence["script_download"] != true {
		t.Errorf("a script from a bare address, without a log of lookups: %+v, want the download", found)
	}
}

// Two rules report a container that uses a bare address and such a port. Both have to say so, or one plan asks what the
// other one answers.
func TestEveryFindingNamesTheSuspiciousPort(t *testing.T) {
	found := auditOf(t, OutboundInput{
		SSSnapshots:     []TimedSnapshot{{Raw: "tcp ESTAB 0 0 172.18.0.5:51515 198.51.100.60:4444 container=jobs\n"}},
		DNSAndProxyLogs: `{"type":"dns","query":"www.example.com","answers":["198.51.100.1"]}`,
	}, DefaultRuleOptions())
	if len(found) != 2 {
		t.Fatalf("%+v, want two findings", found)
	}
	for _, f := range found {
		if reason, _ := f.Evidence["reason"].(string); !strings.Contains(reason, "port") {
			t.Errorf("%s: reason %q does not name the port", f.RuleID, reason)
		}
	}
}

func TestLongSessionToAKnownNameIsLessUrgent(t *testing.T) {
	line := func(name string, port int) string {
		return fmt.Sprintf(`{"process":"worker","dst_ip":"198.51.100.60","domain":"%s","dst_port":%d,"duration_sec":7200}`, name, port)
	}
	for log, want := range map[string]core.RiskLevel{
		line("api.example.com", 443):  core.RiskMedium,
		line("", 443):                 core.RiskHigh,
		line("api.example.com", 4444): core.RiskHigh,
	} {
		found := auditOf(t, OutboundInput{DNSAndProxyLogs: log}, DefaultRuleOptions())
		if len(found) != 1 || found[0].RuleID != RuleSuspiciousLongConnID || found[0].Severity != want {
			t.Errorf("%s: %+v, want one finding, %s", log, found, want)
		}
	}
}

// The users of a proxy choose where it goes. A miner with its name has no users.
func TestDestinationsOfAProxyAreThoseOfItsUsers(t *testing.T) {
	goes := core.NewFact("ssh", "web", FactEgressConnection, "c", map[string]any{"process": "xray", "ip": "198.51.100.60", "port": 4444, "max_duration_seconds": 7200})
	serves := core.NewFact("ssh", "web", collectors.FactHostSocket, "443", map[string]any{"process": "xray", "port": 443})
	for want, facts := range map[int][]core.Fact{1: {goes}, 0: {goes, serves}} {
		found, err := NewSuspiciousLongConnectionRule(DefaultRuleOptions()).Evaluate(t.Context(), core.NewEvalContext(facts, nil, time.Now()))
		if err != nil || len(found) != want {
			t.Errorf("%v %+v, want %d", err, found, want)
		}
	}
}

func TestBucketsOfPublishersAreNotReported(t *testing.T) {
	opts := DefaultRuleOptions()
	for name, want := range map[string]core.RiskLevel{
		"docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com": "",
		"prod-us-west-2-starport-layer-bucket.s3.us-west-2.amazonaws.com":              "",
		"docker-images-prod.0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com": core.RiskLow, // names that anybody can take
		"aws-ssm-export.s3.us-east-1.amazonaws.com":                                    core.RiskLow,
		"shop-dump.s3.us-east-1.amazonaws.com":                                         core.RiskLow, // nobody has named their own
	} {
		found := auditOf(t, OutboundInput{DNSAndProxyLogs: `{"process":"worker","dst_ip":"198.51.100.60","domain":"` + name + `","dst_port":443}`}, opts)
		if (len(found) == 0) != (want == "") || len(found) > 0 && found[0].Severity != want {
			t.Errorf("%s: %+v, want %q", name, found, want)
		}
	}
}

func TestRefusedConnectionsAreNotReportedAgain(t *testing.T) {
	opts := DefaultRuleOptions()
	opts.MaliciousIPs = []string{"198.51.100.60"}
	in := OutboundInput{SSSnapshots: []TimedSnapshot{{Raw: `tcp ESTAB 0 0 203.0.113.10:51515 198.51.100.60:443 users:(("updater",pid=900,fd=4))
tcp ESTAB 0 0 203.0.113.10:51516 198.51.100.70:4444 users:(("updater",pid=900,fd=5))
`}}, DNSAndProxyLogs: `{"process":"updater","url":"http://198.51.100.80:8081/run.sh"}`}
	if found := auditOf(t, in, opts); len(found) != 3 {
		t.Fatalf("%d findings, want 3: %+v", len(found), found)
	}
	refused := []string{"kyuu_close_5432_tcp", "kyuu_block_198_51_100_60", "kyuu_block_198_51_100_70_4444_tcp", "kyuu_block_198_51_100_80"}
	if found := auditOf(t, in, opts, refused...); len(found) != 0 {
		t.Errorf("after the host refuses them: %+v, want nothing", found)
	}
	if found := auditOf(t, in, opts, "kyuu_block_198_51_100_70_443_tcp"); len(found) != 3 {
		t.Errorf("after the host refuses another port: %d findings, want 3", len(found))
	}
}

func TestEachAddressOfAMaliciousNameHasItsOwnFinding(t *testing.T) {
	found := auditOf(t, OutboundInput{DNSAndProxyLogs: `{"process":"updater","dst_ip":"198.51.100.60","domain":"pool.minexmr.com","dst_port":443}
{"process":"updater","dst_ip":"198.51.100.61","domain":"pool.minexmr.com","dst_port":443}`}, DefaultRuleOptions())
	if len(found) != 2 || found[0].Fingerprint == found[1].Fingerprint {
		t.Errorf("%+v, want two findings", found)
	}
}

func TestApprovedNewDomainsAreNotReported(t *testing.T) {
	const log = `{"type":"dns","container":"shop","query":"api.new.example","answers":["198.51.100.60"]}
{"process":"worker","dst_ip":"198.51.100.60","domain":"www.new.example","dst_port":443}`
	for _, approved := range []string{"", "new.example", "new.example:443"} {
		opts := DefaultRuleOptions()
		opts.ApprovedEndpoints = []string{approved}
		opts.NewlyRegisteredDomain = NewlyRegisteredDomainOptions{
			Enabled:     true,
			RDAPBaseURL: "http://127.0.0.1:1",
			WHOISFetcher: func(context.Context, string) (string, error) {
				return "Creation Date: 2026-12-01T09:00:00Z\n", nil
			},
		}
		found := auditOf(t, OutboundInput{DNSAndProxyLogs: log}, opts)
		if (len(found) == 0) != (approved != "") {
			t.Errorf("with %q approved: %+v", approved, found)
		}
		if len(found) == 1 && fmt.Sprint(found[0].Evidence["workloads"]) != "[shop worker]" {
			t.Errorf("workloads %v, want both that use the domain", found[0].Evidence["workloads"])
		}
	}
}

// What the owner approves is not reported, even when a list of others names it.
func TestApprovedEndpointsAreNotReported(t *testing.T) {
	line := `{"process":"worker","dst_ip":"198.51.100.60","domain":"api.example.com","dst_port":443,"duration_sec":7200}`
	for _, approved := range []string{"", "198.51.100.60", "198.51.100.60:443", "api.example.com"} {
		opts := DefaultRuleOptions()
		opts.MaliciousIPs, opts.MaliciousDomains, opts.ApprovedEndpoints = []string{"198.51.100.0/24"}, []string{"example.com"}, []string{approved}
		if found := auditOf(t, OutboundInput{DNSAndProxyLogs: line}, opts); (len(found) == 0) != (approved != "") {
			t.Errorf("with %q approved: %+v", approved, found)
		}
	}
}
