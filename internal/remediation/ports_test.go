package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func redisFinding() core.Finding {
	return core.Finding{
		RuleID: "zt02.public_database", Title: "Redis 6379 open to the internet", Severity: core.RiskCritical,
		Asset:        core.Asset{Type: "socket", ID: "web:tcp:6379", Host: "web", Name: "Redis"},
		Reachability: core.Reachability{Level: core.ReachPublicInferred},
		Evidence:     map[string]any{"service": "redis", "port": 6379, "proto": "tcp"},
	}
}

func socketFact(port int, data map[string]any) core.Fact {
	d := map[string]any{"proto": "tcp", "bind_address": "0.0.0.0", "port": port, "process": "redis-server", "firewall_allowed": true, "clients_read": true}
	for k, v := range data {
		d[k] = v
	}
	return hostFact("host.socket", "tcp:redis", d)
}

func networkFact(addresses ...string) core.Fact {
	return hostFact("host.network", "web", map[string]any{"addresses": addresses, "address": "203.0.113.10", "login_address": "203.0.113.10"})
}

// The port closes with the rules that opened it, or with a table of its own when those rules have to stay.
func TestClosePort(t *testing.T) {
	const private = "ip saddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } accept"
	ufw := func(spec string, more ...core.Fact) []core.Fact {
		return sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, append(more, socketFact(6379, map[string]any{"firewall_specs": []string{spec}}))...)
	}
	for name, tc := range map[string]struct {
		facts   []core.Fact
		change  func(f *core.Finding)
		variant string
		want    []string // in this order
		absent  []string
		undo    []string
	}{
		"ufw rule for the port": {
			facts: ufw("ufw allow 6379/tcp"), variant: "ufw",
			want: []string{"sudo ufw delete allow 6379/tcp"}, absent: []string{"systemctl", "nft"}, undo: []string{"sudo ufw allow 6379/tcp"},
		},
		"ufw rule, tunnel and private networks": {
			facts:   ufw("ufw allow 6379/tcp", tailscale(), networkFact("eth0 203.0.113.10/24", "eth1 10.0.0.5/24", "docker0 172.17.0.1/16", "eth0 fe80::1/64")),
			variant: "ufw",
			want: []string{
				"sudo ufw allow in on tailscale0 to any port 6379 proto tcp &&", "sudo ufw allow from 10.0.0.0/24 to any port 6379 proto tcp &&",
				"sudo ufw allow from 172.17.0.0/16 to any port 6379 proto tcp &&", "sudo ufw delete allow 6379/tcp",
			},
			absent: []string{"203.0.113", "fe80"},
			undo:   []string{"sudo ufw allow 6379/tcp &&", "sudo ufw delete allow in on tailscale0", "sudo ufw delete allow from 10.0.0.0/24", "sudo ufw delete allow from 172.17.0.0/16"},
		},
		"ufw rule for one interface": {
			facts:   ufw("ufw allow in on eth0 to any port 6379 proto tcp", tailscale(), networkFact("eth0 203.0.113.10/24", "eth0 10.0.0.5/24", "eth1 10.1.0.5/24")),
			variant: "ufw", want: []string{"allow from 10.0.0.0/24", "ufw delete allow in on eth0"}, absent: []string{"10.1.0.0", "tailscale0"},
		},
		"ufw rule for more ports": {
			facts: ufw("ufw allow 6000:7000/tcp"), variant: "nft",
			want: []string{"ct direction reply accept; iifname lo accept;", private, "tcp dport 6379 fib daddr type { local, anycast, broadcast, multicast } drop", "| sudo tee /etc/systemd/system/kyuu-close-6379-tcp.service", "sudo systemctl enable --quiet kyuu-close-6379-tcp &&", "sudo systemctl restart kyuu-close-6379-tcp"},
			undo: []string{"sudo systemctl disable --quiet --now kyuu-close-6379-tcp", "sudo rm -f /etc/systemd/system/kyuu-close-6379-tcp.service"}, absent: []string{"ufw"},
		},
		"ufw application profile": {facts: ufw("ufw allow 'Redis Server'"), variant: "nft"},
		"two ufw rules": {
			facts:   sshHost("ubuntu", "ufw", nil, socketFact(6379, map[string]any{"firewall_specs": []string{"ufw allow 6379", "ufw allow 6379/tcp", "ufw allow from 198.51.100.7 to any port 6379 proto tcp"}})),
			variant: "ufw", want: []string{"ufw delete allow 6379 &&", "ufw delete allow 6379/tcp"}, absent: []string{"198.51.100.7"},
		},
		"container port behind ufw": {
			facts:   sshHost("ubuntu", "ufw", nil, socketFact(6379, map[string]any{"published": true, "container": "cache"})),
			variant: "nft", absent: []string{"ufw"},
		},
		"firewalld port": {
			facts:   sshHost("rocky", "firewalld", nil, networkFact("eth1 10.0.0.5/24"), socketFact(6379, map[string]any{"firewall_specs": []string{"firewalld public port 6379/tcp"}})),
			variant: "firewalld",
			want:    []string{`'--add-rich-rule=rule family="ipv4" source address="10.0.0.0/24" port port="6379" protocol="tcp" accept'`, "--zone=public --remove-port=6379/tcp &&", "--permanent --zone=public --remove-port=6379/tcp"},
			undo:    []string{"--zone=public --add-port=6379/tcp", "--remove-rich-rule="},
		},
		"firewalld service in its own zone": {
			facts:   sshHost("rocky", "firewalld", nil, socketFact(6379, map[string]any{"firewall_specs": []string{"firewalld edge service redis"}})),
			variant: "firewalld", want: []string{"--zone=edge --remove-service=redis"},
		},
		"firewalld port range": {
			facts:   sshHost("rocky", "firewalld", nil, socketFact(6379, map[string]any{"firewall_specs": []string{"firewalld public port 6000-7000/tcp"}})),
			variant: "nft",
		},
		"no firewall, no nft, no sudo": {
			facts: []core.Fact{
				hostFact("host.meta", "web", map[string]any{"os_id": "debian", "os_version": "12"}),
				hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{"curl"}}), socketFact(6379, nil),
			},
			variant: "nft", want: []string{"apt-get install -y -q nftables &&", "| tee /etc/systemd/system/kyuu-close-6379-tcp.service"}, absent: []string{"sudo"},
		},
		"several ports": {
			facts:   sshHost("ubuntu", "ufw", nil, socketFact(6379, map[string]any{"published": true}), socketFact(16379, map[string]any{"firewall_specs": []string{"ufw allow 16379"}})),
			change:  func(f *core.Finding) { f.Evidence["ports"] = []string{"6379/tcp", "16379/tcp"} },
			variant: "nft", want: []string{"Description=KYUU: close port 6379/tcp, 16379/tcp", "tcp dport { 6379, 16379 } fib daddr type { local, anycast, broadcast, multicast } drop", "enable --quiet kyuu-close-6379-tcp &&"}, absent: []string{"ufw"},
		},
		"several ports with ufw rules of their own": {
			facts: sshHost("ubuntu", "ufw", nil, networkFact("eth1 10.0.0.5/24"),
				socketFact(6379, map[string]any{"firewall_specs": []string{"ufw allow 6379/tcp"}}), socketFact(16379, map[string]any{"firewall_specs": []string{"ufw allow 16379"}})),
			change:  func(f *core.Finding) { f.Evidence["ports"] = []any{"6379/tcp", "16379/tcp"} },
			variant: "ufw", want: []string{"from 10.0.0.0/24 to any port 6379 proto tcp &&", "ufw delete allow 6379/tcp &&", "from 10.0.0.0/24 to any port 16379 proto tcp &&", "ufw delete allow 16379"},
			undo: []string{"ufw allow 16379 &&", "ufw delete allow from 10.0.0.0/24 to any port 16379", "ufw allow 6379/tcp &&", "ufw delete allow from 10.0.0.0/24 to any port 6379"},
		},
		"one ufw rule for TCP and UDP": {
			facts: sshHost("ubuntu", "ufw", nil, socketFact(11211, map[string]any{"firewall_specs": []string{"ufw allow 11211"}}),
				socketFact(11211, map[string]any{"proto": "udp", "firewall_specs": []string{"ufw allow 11211"}})),
			change:  func(f *core.Finding) { f.Evidence["ports"] = []string{"11211/tcp", "11211/udp"} },
			variant: "ufw", want: []string{"sudo ufw delete allow 11211"}, absent: []string{"&&"}, undo: []string{"sudo ufw allow 11211"},
		},
		"over TCP and UDP": {
			facts:   sshHost("debian", "", nil, socketFact(11211, nil), socketFact(11211, map[string]any{"proto": "udp"})),
			change:  func(f *core.Finding) { f.Evidence["ports"] = []string{"11211/tcp", "11211/udp"} },
			variant: "nft", want: []string{"tcp dport 11211 fib daddr type { local, anycast, broadcast, multicast } drop; udp dport 11211 fib daddr type { local, anycast, broadcast, multicast } drop", "enable --quiet kyuu-close-11211-tcp &&"},
		},
		"origin behind Cloudflare": {
			facts:   ufw("ufw allow 6379/tcp"),
			change:  func(f *core.Finding) { f.RuleID = "network.nonstandard_origin_api_exposed" },
			variant: "nft", want: []string{"173.245.48.0/20", "2c0f:f248::/32"},
		},
		"open to private networks": {
			facts:   sshHost("ubuntu", "ufw", nil, networkFact("eth0 10.0.0.5/24"), socketFact(6379, map[string]any{"bind_address": "10.0.0.5"})),
			change:  func(f *core.Finding) { f.Reachability.Level = core.ReachInternalOnly },
			variant: "nft", want: []string{"iifname docker* accept", "tcp dport 6379 fib daddr type { local, anycast, broadcast, multicast } drop"}, absent: []string{"saddr"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := redisFinding()
			if tc.change != nil {
				tc.change(&f)
			}
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, tc.facts)[0].Remediation
			if plan.TemplateID != remediation.TemplateZT02ClosePort || plan.Variant != tc.variant || len(plan.Commands) != 1 || len(plan.Undo) != 1 {
				t.Fatalf("plan = %+v, want the variant %q", plan, tc.variant)
			}
			inOrder(t, plan.Commands[0], tc.want)
			inOrder(t, plan.Undo[0], tc.undo)
			for _, a := range append(tc.absent, "!") { // the copy rules of the command line
				if strings.Contains(plan.Commands[0], a) {
					t.Errorf("%q in\n%s", a, plan.Commands[0])
				}
			}
		})
	}
}

func inOrder(t *testing.T, text string, want []string) {
	t.Helper()
	rest := text
	for _, w := range want {
		_, after, ok := strings.Cut(rest, w)
		if !ok {
			t.Fatalf("%q missing or out of order in\n%s", w, text)
		}
		rest = after
	}
}

func TestClosePortNotes(t *testing.T) {
	clients := socketFact(6379, map[string]any{
		"bind_address": "203.0.113.10", "firewall_specs": []string{"ufw allow 6379/tcp"},
		"clients": []string{"198.51.100.9 via 203.0.113.10", "10.0.0.8 via 10.0.0.5", "10.4.0.8 via 10.0.0.5"},
	})
	base := sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, networkFact("eth1 10.0.0.5/24"), clients)
	plan := remediation.AttachRemediations(nil, []core.Finding{redisFinding()}, base)[0].Remediation
	if got := noteCodes(plan); got != "clients_cut_off" || plan.Before[0].Args["clients"] != "198.51.100.9" {
		t.Errorf("before = %+v, want the client on the internet", plan.Before)
	}
	if !strings.Contains(plan.Commands[0], "allow from 10.4.0.8/32") {
		t.Errorf("the client in another private network is cut off:\n%s", plan.Commands[0])
	}
	if len(plan.After) != 1 || plan.After[0].Args["command"] != "ssh -L 6379:203.0.113.10:6379 <user>@203.0.113.10" || plan.After[0].Args["address"] != "127.0.0.1:6379" {
		t.Errorf("after = %+v", plan.After)
	}

	for name, tc := range map[string]struct {
		facts  []core.Fact
		change func(f *core.Finding)
		code   string
	}{
		"no facts": {nil, func(*core.Finding) {}, "no_access"},
		"site that passes visitors on": {base, func(f *core.Finding) {
			f.Asset.Type = "proxy_route"
			f.Evidence = map[string]any{"host": "panel.example.com", "config_path": "/etc/nginx/sites-enabled/panel"}
		}, "behind_proxy"},
		"no systemd": {[]core.Fact{
			hostFact("host.meta", "web", map[string]any{"os_id": "alpine", "os_version": "3"}),
			hostFact("host.services", "web", map[string]any{"init": "openrc"}), socketFact(6379, nil),
		}, func(*core.Finding) {}, "need_systemd"},
		"the only way in": {[]core.Fact{
			hostFact("host.meta", "web", map[string]any{"os_id": "debian", "os_version": "12"}),
			hostFact("host.services", "web", map[string]any{"init": "systemd"}), socketFact(8888, nil),
		}, func(f *core.Finding) {
			f.Evidence = map[string]any{"service": "bt-panel", "port": 8888, "proto": "tcp"}
		}, "need_ssh"},
		"port of sshd": {base, func(f *core.Finding) { f.Evidence["port"] = 22 }, "ssh_port"},
	} {
		t.Run(name, func(t *testing.T) {
			f := redisFinding()
			tc.change(&f)
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, tc.facts)[0].Remediation
			if len(plan.Commands) != 0 || noteCodes(plan) != tc.code {
				t.Errorf("plan = %+v, want no commands and %s", plan, tc.code)
			}
		})
	}
}

// Whoever uses the port now is named before the commands. Where the audit could not see that, the plan says it.
func TestClosePortCutsOff(t *testing.T) {
	unseen := map[string]any{"published": true, "container": "cache", "clients_read": nil}
	udp := map[string]any{"proto": "udp", "clients_read": nil}
	for name, tc := range map[string]struct {
		ports   []string
		sockets []core.Fact
		change  func(f *core.Finding)
		notes   string
		args    map[string]string // of the first note
	}{
		"nobody connected": {ports: []string{"6379/tcp"}, sockets: []core.Fact{socketFact(6379, nil)}},
		"visitor of a container": {
			ports:   []string{"6379/tcp"},
			sockets: []core.Fact{socketFact(6379, map[string]any{"published": true, "container": "cache", "clients": []string{"198.51.100.9", "172.17.0.3"}})},
			notes:   "clients_cut_off", args: map[string]string{"clients": "198.51.100.9", "port": "6379"},
		},
		"container whose connections were not read": {
			ports: []string{"6379/tcp"}, sockets: []core.Fact{socketFact(6379, unseen)},
			notes: "users_cut_off", args: map[string]string{"port": "6379"},
		},
		"over UDP": {
			ports: []string{"11211/tcp", "11211/udp"}, sockets: []core.Fact{socketFact(11211, map[string]any{"clients": []string{"198.51.100.9 via 203.0.113.10"}}), socketFact(11211, udp)},
			notes: "clients_cut_off,users_cut_off", args: map[string]string{"clients": "198.51.100.9", "port": "11211"},
		},
		"one port of two": {
			ports: []string{"9000/tcp", "9001/tcp"}, sockets: []core.Fact{socketFact(9000, nil), socketFact(9001, unseen)},
			notes: "users_cut_off", args: map[string]string{"port": "9001"},
		},
		"page of a panel": {
			ports: []string{"9443/tcp"}, sockets: []core.Fact{socketFact(9443, unseen)},
			change: func(f *core.Finding) { f.Evidence["service"] = "portainer" },
			notes:  "users_cut_off,only_over_ssh,local_address", args: map[string]string{"port": "9443"},
		},
		"DNS for devices elsewhere": {
			ports: []string{"53/tcp", "53/udp", "3000/tcp"}, sockets: []core.Fact{socketFact(53, nil), socketFact(53, udp), socketFact(3000, nil)},
			change: func(f *core.Finding) { f.Evidence["service"] = "adguardhome" },
			notes:  "dns_cut_off",
		},
		"DNS over TLS": {
			ports: []string{"853/tcp"}, sockets: []core.Fact{socketFact(853, nil)},
			change: func(f *core.Finding) { f.Evidence["service"] = "adguardhome" },
			notes:  "dns_cut_off",
		},
		"open to private networks only": {
			ports: []string{"6379/tcp"}, sockets: []core.Fact{socketFact(6379, unseen)},
			change: func(f *core.Finding) { f.Reachability.Level = core.ReachInternalOnly },
			notes:  "host_only", args: map[string]string{"name": "Redis"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := redisFinding()
			f.Evidence["ports"] = tc.ports
			if tc.change != nil {
				tc.change(&f)
			}
			facts := sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, append(tc.sockets, networkFact("eth0 203.0.113.10/24", "docker0 172.17.0.1/16"))...)
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
			if noteCodes(plan) != tc.notes || len(plan.Commands) != 1 {
				t.Fatalf("before = %+v, want %s", plan.Before, tc.notes)
			}
			for k, want := range tc.args {
				if got := plan.Before[0].Args[k]; got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
		})
	}
}

// The owner of a panel may have no other way in, so the change undoes itself unless it is confirmed.
func TestClosePanel(t *testing.T) {
	f := redisFinding()
	f.RuleID, f.Evidence = "zt02.public_management_panel", map[string]any{"service": "bt-panel", "port": 23456, "proto": "tcp"}
	facts := sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, networkFact("eth0 203.0.113.10/24"), socketFact(23456, map[string]any{"process": "BT-Panel", "firewall_specs": []string{"ufw allow 23456/tcp"}}))
	plan := remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
	if noteCodes(plan) != "only_over_ssh,local_address" || plan.Before[0].Args["command"] != "ssh -L 23456:127.0.0.1:23456 <user>@203.0.113.10" ||
		plan.Before[1].Args["address"] != "127.0.0.1:23456" || len(plan.After) != 0 {
		t.Errorf("before = %+v, after = %+v", plan.Before, plan.After)
	}
	if len(plan.Commands) != 1 || len(plan.Confirm) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	inOrder(t, plan.Commands[0], []string{"ExecStart=-/usr/bin/env ufw allow 23456/tcp", "systemd-run --quiet --on-active=", "ufw delete allow 23456/tcp"})
	inOrder(t, plan.Confirm[0], []string{"systemctl stop kyuu-undo-close-23456.timer"})
}

// Only an administrator can use the ports below 1024 of his own computer, so there the command takes others.
func TestLowPortsOverSSH(t *testing.T) {
	for name, tc := range map[string]struct {
		service          string
		ports            []string
		command, address string
	}{
		"page of Nginx Proxy Manager": {"nginx-proxy-manager", []string{"81/tcp"}, "-L 8081:127.0.0.1:81", "127.0.0.1:8081"},
		"SMB":                         {"samba", []string{"445/tcp", "139/tcp"}, "-L 8445:127.0.0.1:445 -L 8139:127.0.0.1:139", "127.0.0.1:8445, 127.0.0.1:8139"},
		"panel with ports next to it": {"rancher", []string{"443/tcp", "80/tcp", "8443/tcp"}, "-L 18443:127.0.0.1:443 -L 8080:127.0.0.1:80 -L 8443:127.0.0.1:8443", "127.0.0.1:18443, 127.0.0.1:8080, 127.0.0.1:8443"},
	} {
		t.Run(name, func(t *testing.T) {
			f := redisFinding()
			f.Evidence = map[string]any{"service": tc.service, "ports": tc.ports}
			facts := sshHost("ubuntu", "ufw", []string{"ufw allow OpenSSH"}, networkFact("eth0 203.0.113.10/24"))
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
			var command, address string
			for _, n := range append(plan.Before, plan.After...) {
				if n.Args["command"] != "" {
					command = n.Args["command"]
				}
				if n.Args["address"] != "" {
					address = n.Args["address"]
				}
			}
			if command != "ssh "+tc.command+" <user>@203.0.113.10" || address != tc.address {
				t.Errorf("command %q, address %q, want %q and %q", command, address, tc.command, tc.address)
			}
		})
	}
}
