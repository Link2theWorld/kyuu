package remediation_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

func sshFinding() core.Finding {
	return core.Finding{
		RuleID: "zt02.public_ssh", Title: "SSH 22 open to the internet · web",
		Asset:    core.Asset{ID: "web:tcp:22", Host: "web", Name: "ssh"},
		Evidence: map[string]any{"service": "ssh", "port": 22, "proto": "tcp"},
	}
}

func hostFact(kind, key string, data map[string]any) core.Fact {
	return core.NewFact("ssh", "web", kind, key, data)
}

// sshHost describes a host whose sshd is reachable through the given firewall front end.
func sshHost(osID, manager string, specs []string, more ...core.Fact) []core.Fact {
	unit := "ssh.service"
	if osID == "rocky" {
		unit = "sshd.service"
	}
	return append([]core.Fact{
		hostFact("host.meta", "web", map[string]any{"os_id": osID, "os_version": "1"}),
		hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{"sudo", "nft"}}),
		hostFact("host.firewall", "web", map[string]any{"known": true, "manager": manager}),
		hostFact("host.sshd", "web", map[string]any{"ports": []int{22}, "password_auth": false, "pubkey_auth": true, "include_dir": true}),
		hostFact("host.socket", "tcp:0.0.0.0:22:sshd", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "service": "ssh", "unit": unit,
			"firewall_allowed": true, "firewall_specs": specs,
		}),
	}, more...)
}

func tailscale() core.Fact {
	return hostFact("host.tunnel", "tailscale", map[string]any{
		"kind": "tailscale", "interface": "tailscale0", "addresses": []string{"100.101.102.103/32"}, "active": true,
	})
}

func noteCodes(p core.RemediationPlan) string {
	var codes []string
	for _, n := range p.Before {
		codes = append(codes, n.Code)
	}
	return strings.Join(codes, ",")
}

// Without a tunnel into the host, closing SSH locks its owner out, so there is nothing to run.
func TestSSHStaysOpenWithoutATunnel(t *testing.T) {
	inactive := hostFact("host.tunnel", "wg", map[string]any{"kind": "wireguard", "interface": "wg0", "addresses": []string{"10.9.0.1/24"}, "active": false})
	noAddress := hostFact("host.tunnel", "wg", map[string]any{"kind": "wireguard", "interface": "wg0", "addresses": []string{}, "active": true})
	cloudflared := hostFact("host.tunnel", "cf", map[string]any{"kind": "cloudflare_tunnel", "process": "cloudflared", "addresses": []string{}, "active": true})

	for name, tc := range map[string]struct {
		facts []core.Fact
		code  string
	}{
		"seen from outside only":  {nil, "no_access"},
		"ufw with a port rule":    {sshHost("ubuntu", "ufw", []string{"ufw allow 22/tcp"}), "need_tunnel"},
		"ufw with OpenSSH":        {sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}), "need_tunnel"},
		"firewalld":               {sshHost("rocky", "firewalld", []string{"firewalld public service ssh"}), "need_tunnel"},
		"no firewall":             {sshHost("debian", "", nil), "need_tunnel"},
		"tunnel that is down":     {sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, inactive), "need_tunnel"},
		"tunnel without address":  {sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, noAddress), "need_tunnel"},
		"Cloudflare Tunnel alone": {sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, cloudflared), "need_tunnel"},
	} {
		t.Run(name, func(t *testing.T) {
			plan := remediation.AttachRemediations(nil, []core.Finding{sshFinding()}, tc.facts)[0].Remediation
			if len(plan.Commands) != 0 {
				t.Errorf("commands = %q, want none", plan.Commands)
			}
			if got := noteCodes(plan); got != tc.code {
				t.Errorf("notes = %q, want %q", got, tc.code)
			}
		})
	}
}

// With a tunnel the command first installs the service that undoes it, and removes the rules the host really has.
func TestSSHClosesBehindATunnel(t *testing.T) {
	for name, tc := range map[string]struct {
		facts   []core.Fact
		variant string
		want    []string // in this order
		undo    []string
	}{
		"ufw": {
			sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, tailscale()), "ufw",
			[]string{"\nExecStart=-/usr/bin/env ufw allow OpenSSH\nExecStart=-/usr/bin/env ufw delete allow in on tailscale0 to any port 22 proto tcp\n", "systemd-run", "sudo ufw allow in on tailscale0 to any port 22 proto tcp", "sudo ufw delete allow OpenSSH"},
			[]string{"sudo ufw allow OpenSSH", "sudo ufw delete allow in on tailscale0 to any port 22 proto tcp"},
		},
		"firewalld": {
			sshHost("rocky", "firewalld", []string{"firewalld public service ssh"}, tailscale()), "firewalld",
			[]string{"\nExecStart=-/usr/bin/env firewall-cmd --quiet --zone=public --add-service=ssh\n", `ExecStart=-/usr/bin/env firewall-cmd --quiet --zone=public '\''--remove-rich-rule=rule family="ipv4"`, "systemd-run", `source address="100.64.0.0/10"`, "--remove-service=ssh"},
			[]string{"sudo firewall-cmd --quiet --zone=public --add-service=ssh"},
		},
		"no firewall": {
			sshHost("debian", "", nil, tailscale()), "nft",
			[]string{"\nExecStart=-/usr/bin/env systemctl disable --quiet --now kyuu-close-22-tcp\n", "systemd-run", "ct state established,related accept", "iifname tailscale0 accept", "tcp dport 22 fib daddr type { local, anycast, broadcast, multicast } drop", "systemctl enable", "systemctl restart"},
			[]string{"sudo systemctl disable --quiet --now kyuu-close-22-tcp"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := remediation.AttachRemediations(nil, []core.Finding{sshFinding()}, tc.facts)[0].Remediation
			if plan.Variant != tc.variant {
				t.Errorf("variant = %q, want %q", plan.Variant, tc.variant)
			}
			if len(plan.Commands) != 1 {
				t.Fatalf("commands = %q, want one that stops at the first failure", plan.Commands)
			}
			rest := plan.Commands[0]
			for _, w := range tc.want {
				_, after, ok := strings.Cut(rest, w)
				if !ok {
					t.Fatalf("%q missing or out of order in\n%s", w, plan.Commands[0])
				}
				rest = after
			}
			if len(plan.Confirm) != 1 || !strings.HasPrefix(plan.Confirm[0], "sudo systemctl stop kyuu-undo-ssh-tunnel-22.timer &&\n  sudo systemctl disable --quiet kyuu-undo-ssh-tunnel-22 &&") {
				t.Errorf("confirm = %q", plan.Confirm)
			}
			for _, u := range tc.undo {
				if !strings.Contains(strings.Join(plan.Undo, "\n"), u) {
					t.Errorf("undo lacks %q:\n%s", u, strings.Join(plan.Undo, "\n"))
				}
			}
			if !strings.Contains(noteCodes(plan), "login_over_tunnel") || !strings.Contains(plan.Before[0].Text, "100.101.102.103") {
				t.Errorf("before = %+v, want the tunnel address to log in to", plan.Before)
			}
		})
	}
}

// Closing port 22 is left to the SSH template: a database or panel finding on that port gets no commands.
func TestNoOtherTemplateClosesSSH(t *testing.T) {
	facts := sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, tailscale())
	for _, tpl := range remediation.BuiltinTemplates() {
		if tpl.ID() == remediation.TemplateZT02SSHRestrictTailscale {
			continue
		}
		f := sshFinding()
		f.RuleID, f.Title = "test.rule", "test"
		f.Remediation.TemplateID = tpl.ID()
		f.Evidence["service"] = "postgresql"
		plan := remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
		for _, cmd := range plan.Commands {
			for _, closing := range []string{"ufw delete", "ufw deny", "ufw prepend deny", "--remove-service", "--remove-port", "protocol=\"tcp\" reject", "tcp dport 22"} {
				if strings.Contains(cmd, closing) {
					t.Errorf("%s runs %q on the SSH port", tpl.ID(), cmd)
				}
			}
		}
	}
}

// The recorded output of three real systems, none of which has a tunnel, reaches the report without a command
// that touches SSH.
func TestRecordedHostsKeepSSH(t *testing.T) {
	files, err := filepath.Glob("../collectors/testdata/live/*.txt")
	if err != nil || len(files) != 3 {
		t.Fatalf("recorded hosts: %v %v", files, err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
			facts, err := collectors.ParseSSHOutput("ssh", core.TargetConfig{ID: "web", Host: "web"}, string(raw))
			if err != nil {
				t.Fatal(err)
			}
			findings, err := evaluateZeroTrust(facts, now)
			if err != nil {
				t.Fatal(err)
			}
			seen := false
			for _, f := range remediation.AttachRemediations(nil, findings, facts) {
				if f.RuleID == zerotrust.RuleZT02PublicSSH {
					seen = true
					if noteCodes(f.Remediation) != "need_tunnel" || len(f.Remediation.Commands) != 0 {
						t.Errorf("SSH plan = %+v, want need_tunnel and no commands", f.Remediation)
					}
				}
			}
			if !seen {
				t.Error("no SSH finding on a host with SSH open to the internet")
			}
		})
	}
}

func evaluateZeroTrust(facts []core.Fact, now time.Time) ([]core.Finding, error) {
	eval := core.NewEvalContext(facts, nil, now)
	var out []core.Finding
	for _, r := range zerotrust.DefaultRules() {
		found, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}
