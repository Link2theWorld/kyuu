package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// The machine that is not meant to reach the port loses it, and nobody else does.
func TestSegment(t *testing.T) {
	socket := func(clients ...string) core.Fact {
		return socketFact(5432, map[string]any{"process": "postgres", "clients": clients})
	}
	base := func(more ...core.Fact) []core.Fact {
		return sshHost("ubuntu", "ufw", nil, append(more, networkFact("eth1 10.0.0.5/24", "eth1 fd00:1::5/64"))...)
	}
	for name, tc := range map[string]struct {
		facts          []core.Fact
		port           int
		source, target string
		code           string // of the first note
		want, undo     []string
	}{
		"in the same network": {
			facts: base(socket("10.0.0.8 via 10.0.0.5")), port: 5432, source: "10.0.0.4", target: "10.0.0.5", code: "segment_cuts",
			want: []string{"ct direction reply accept; ip saddr 10.0.0.4 tcp dport 5432 drop", "| sudo tee /etc/systemd/system/kyuu-close-5432-tcp-from-10-0-0-4.service", "sudo systemctl restart kyuu-close-5432-tcp-from-10-0-0-4"},
			undo: []string{"sudo systemctl disable --quiet --now kyuu-close-5432-tcp-from-10-0-0-4"},
		},
		"over IPv6":        {facts: base(socket()), port: 5432, source: "fd00:1::4", target: "fd00:1::5", code: "segment_cuts", want: []string{"ip6 saddr fd00:1::4 tcp dport 5432 drop"}},
		"over a tunnel":    {facts: base(socket(), tailscale()), port: 5432, source: "100.64.7.8", target: "100.101.102.103", code: "segment_cuts", want: []string{"ip saddr 100.64.7.8"}},
		"behind a router":  {facts: base(socket()), port: 5432, source: "192.168.7.4", target: "10.0.0.5", code: "segment_source"},
		"address unknown":  {facts: base(socket()), port: 5432, code: "segment_source"},
		"the host itself":  {facts: base(socket()), port: 5432, source: "10.0.0.5", target: "10.0.0.5", code: "segment_source"},
		"uses the port":    {facts: base(socket("10.0.0.4 via 10.0.0.5")), port: 5432, source: "10.0.0.4", target: "10.0.0.5", code: "segment_in_use"},
		"port of sshd":     {facts: base(), port: 22, source: "10.0.0.4", target: "10.0.0.5", code: "ssh_port"},
		"host not audited": {port: 5432, source: "10.0.0.4", target: "10.0.0.5", code: "no_access"},
	} {
		t.Run(name, func(t *testing.T) {
			f := core.Finding{
				RuleID: "zt04.eastwest_unsegmented_service", Asset: core.Asset{Type: "eastwest_service", ID: "laptop:eastwest:db:5432", Host: "web", Name: "postgresql"},
				Evidence:    map[string]any{"source_node": "laptop", "target_host": "db", "target_port": tc.port, "source_address": tc.source, "target_address": tc.target},
				Remediation: core.RemediationPlan{TemplateID: remediation.TemplateZT04SegmentNetwork},
			}
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, tc.facts)[0].Remediation
			if noteCodes(plan) != tc.code || (len(plan.Commands) == 1) != (len(tc.want) > 0) || len(plan.Commands) != len(plan.Undo) {
				t.Fatalf("plan = %+v, want %s", plan, tc.code)
			}
			if len(plan.Commands) == 1 {
				inOrder(t, plan.Commands[0], tc.want)
				inOrder(t, plan.Undo[0], tc.undo)
			}
		})
	}
}

func outboundFinding(rule string, evidence map[string]any) core.Finding {
	return core.Finding{
		RuleID: rule, Severity: core.RiskHigh, Asset: core.Asset{Type: "process", ID: "web:process:updater", Host: "web", Name: "updater"},
		Evidence:    evidence,
		Remediation: core.RemediationPlan{TemplateID: remediation.TemplateBlockOutbound},
	}
}

// An address is refused when its owner lists it or its use speaks against it. Any other can be one that the owner needs.
func TestBlockOutbound(t *testing.T) {
	const long, listed = "egress.suspicious_long_connection", "egress.unauthorized_external_endpoint"
	to := func(ip string, port int, more map[string]any) map[string]any {
		e := map[string]any{"process": "updater", "destination_ip": ip, "port": port, "proto": "tcp"}
		for k, v := range more {
			e[k] = v
		}
		return e
	}
	jobs := func(engine string) core.Fact {
		return hostFact("docker.container", "jobs", map[string]any{"name": "jobs", "engine": engine, "running": true})
	}
	admin := sshHost("ubuntu", "", nil, hostFact("host.socket", "tcp:admin", map[string]any{
		"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "clients": []string{"198.51.100.7 via 203.0.113.10"},
	}))
	host := sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"})
	for name, tc := range map[string]struct {
		facts        []core.Fact
		rule         string
		evidence     map[string]any
		before       string
		table        core.OutboundBlock
		want, absent []string
	}{
		"port of backdoors": {
			facts: host, rule: long, evidence: to("198.51.100.7", 4444, map[string]any{"reason": "suspicious port"}), before: "maybe_yours",
			want:   []string{"chain output { type filter hook output priority -150; ip daddr 198.51.100.7 tcp dport 4444 reject with tcp reset; }", "chain forward {", "chain prerouting { type filter hook prerouting priority -150; iifname lo accept; ip saddr 198.51.100.7 tcp sport 4444 drop; }", "| sudo tee /etc/systemd/system/kyuu-block-198-51-100-7-4444-tcp.service"},
			absent: []string{"ufw"},
		},
		"port of backdoors, over UDP": {
			facts: host, rule: long, evidence: to("198.51.100.7", 1337, map[string]any{"proto": "udp", "reason": "suspicious port"}), before: "maybe_yours",
			want: []string{"ip daddr 198.51.100.7 udp dport 1337 reject;", "udp sport 1337 drop"}, absent: []string{"tcp"},
		},
		"listed": {
			facts: host, rule: listed, evidence: to("2001:db8::7", 443, map[string]any{"indicator_kind": "malicious_ip"}),
			want: []string{"ip6 daddr 2001:db8::7 meta l4proto tcp reject with tcp reset; ip6 daddr 2001:db8::7 reject;", "ip6 saddr 2001:db8::7 drop"}, absent: []string{"dport"},
		},
		"address of a listed name": {
			facts: host, rule: listed, evidence: to("198.51.100.7", 443, map[string]any{"indicator_kind": "malicious_domain"}), before: "maybe_yours", want: []string{"ip daddr 198.51.100.7 reject"},
		},
		"script": {
			facts: host, rule: "egress.bare_public_ip_connection", evidence: to("198.51.100.7", 8081, map[string]any{"script_download": true}), before: "maybe_yours", want: []string{"ip daddr 198.51.100.7 reject"},
		},
		"unknown address":        {facts: host, rule: long, evidence: to("198.51.100.7", 443, map[string]any{"reason": "long session"}), before: "whose_address,see_program"},
		"address of Cloudflare":  {facts: host, rule: listed, evidence: to("104.16.0.7", 443, map[string]any{"indicator_kind": "malicious_domain"}), before: "shared_address,see_program"},
		"an administrator's":     {facts: admin, rule: listed, evidence: to("198.51.100.7", 443, map[string]any{"indicator_kind": "malicious_ip"}), before: "admin_address"},
		"a program's odd name":   {facts: host, rule: long, evidence: map[string]any{"process": "a; id", "destination_ip": "198.51.100.7", "port": 443}, before: "whose_address"},
		"a container of Podman":  {facts: append(host, jobs("podman")), rule: long, evidence: map[string]any{"container": "jobs", "destination_ip": "198.51.100.7", "port": 443}, before: "whose_address,see_program"},
		"a new name":             {facts: host, rule: "egress.newly_registered_domain", evidence: map[string]any{"registrable_domain": "new.example", "domain_age_days": 3, "workloads": []string{"updater"}}, before: "whose_domain,see_program"},
		"a service of testers":   {facts: host, rule: "egress.oob_service_endpoint", evidence: map[string]any{"process": "updater", "service": "webhook", "matched_domains": []string{"hook.example"}}, before: "whose_service,see_program,if_not_yours"},
		"a name without address": {facts: host, rule: listed, evidence: map[string]any{"process": "updater", "domain": "bad.example", "indicator_kind": "malicious_domain"}, before: "whose_name,see_program,if_not_yours"},
		"a bucket":               {facts: host, rule: listed, evidence: map[string]any{"process": "updater", "bucket": "dump", "indicator_kind": "unapproved_object_storage"}, before: "whose_bucket,see_program,if_not_yours"},
	} {
		t.Run(name, func(t *testing.T) {
			f := outboundFinding(tc.rule, tc.evidence)
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, tc.facts)[0].Remediation
			if got := noteCodes(plan); got != tc.before || (len(plan.Commands) == 1) != (len(tc.want) > 0) || len(plan.Commands) != len(plan.Undo) {
				t.Fatalf("notes %s, want %s, plan %+v", got, tc.before, plan)
			}
			if len(plan.Commands) == 0 {
				return
			}
			inOrder(t, plan.Commands[0], tc.want)
			for _, a := range tc.absent {
				if strings.Contains(plan.Commands[0], a) {
					t.Errorf("%q in\n%s", a, plan.Commands[0])
				}
			}
			if plan.After[0].Code != "still_runs" || plan.After[len(plan.After)-1].Code != "change_what_it_reads" {
				t.Errorf("after = %+v", plan.After)
			}
		})
	}
}

// The rules of the audit find what the command put into the firewall by the name of its table.
func TestTheAuditKnowsWhatIsRefused(t *testing.T) {
	for _, evidence := range []map[string]any{
		{"destination_ip": "198.51.100.7", "port": 4444, "proto": "tcp", "reason": "suspicious port"},
		{"destination_ip": "2001:db8::7", "port": 443, "indicator_kind": "malicious_ip"},
	} {
		plan := remediation.AttachRemediations(nil, []core.Finding{outboundFinding("egress.unauthorized_external_endpoint", evidence)}, sshHost("debian", "", nil))[0].Remediation
		_, rest, _ := strings.Cut(plan.Commands[0], "RULES=table inet ")
		table, _, _ := strings.Cut(rest, ";")
		b, ok := core.ParseOutboundBlock(table)
		if !ok || b.Addr.String() != evidence["destination_ip"] {
			t.Errorf("table %q of %v is read as %+v", table, evidence, b)
		}
	}
}
