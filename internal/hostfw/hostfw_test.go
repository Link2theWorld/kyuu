package hostfw

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func sample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type want struct {
	proto string
	port  int
	open  bool
}

func checkPorts(t *testing.T, r *Ruleset, cases []want) {
	t.Helper()
	for _, c := range cases {
		v := r.Port(c.proto, c.port, netip.Addr{})
		if v.Open != c.open {
			t.Errorf("%s/%d: open=%t, want %t (rule %q)", c.proto, c.port, v.Open, c.open, v.Rule)
		}
	}
}

// The ports of testdata/ufw.*, captured on Ubuntu 24.04 after: ufw allow OpenSSH, limit 2222/tcp,
// allow 80,443/tcp, allow 6000:6007/tcp, allow from 192.0.2.0/24 to any port 5432 proto tcp,
// deny 3306/tcp, allow in on tailscale0 to any port 8080 proto tcp, reject 25/tcp,
// allow from 198.51.100.7.
var ufwPorts1 = []want{
	{"tcp", 22, true}, {"tcp", 2222, true}, {"tcp", 80, true}, {"tcp", 443, true},
	{"tcp", 5999, false}, {"tcp", 6000, true}, {"tcp", 6007, true}, {"tcp", 6008, false},
	{"tcp", 5432, false}, {"tcp", 3306, false}, {"tcp", 8080, false}, {"tcp", 25, false},
	{"tcp", 6379, false}, {"udp", 22, false}, {"udp", 53, false},
}

func TestUFWSamples(t *testing.T) {
	for _, name := range []string{"ufw.nft", "ufw.iptables", "ufw.status-verbose", "ufw.status"} {
		t.Run(name, func(t *testing.T) {
			r := Parse(sample(t, name))
			if !r.Known() {
				t.Fatal("firewall state not recognized")
			}
			checkPorts(t, r, ufwPorts1)
			got := r.Port("tcp", 5432, netip.Addr{}).LimitedTo
			if len(got) == 0 || got[0] != "192.0.2.0/24" {
				t.Errorf("5432 limited to %v, want 192.0.2.0/24", got)
			}
		})
	}
}

func TestFirewalldSample(t *testing.T) {
	cases := []want{
		{"tcp", 22, true}, {"tcp", 9090, true}, {"tcp", 80, true}, {"tcp", 443, false}, {"tcp", 8443, true},
		{"tcp", 6003, true}, {"tcp", 5432, false}, {"tcp", 3306, false}, {"tcp", 6379, false}, {"tcp", 9000, true},
	}
	r := Parse(sample(t, "firewalld.nft"))
	r.SetInterfaces([]Interface{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}}}, []string{"eth0"})
	checkPorts(t, r, cases)
	if got := r.Manager(); got != "firewalld" {
		t.Errorf("manager = %q", got)
	}
}

func TestUFWSpecRoundTrip(t *testing.T) {
	u := parseUFW([]string{
		"Status: active", "Default: deny (incoming), allow (outgoing), deny (routed)",
		"22/tcp (OpenSSH)           ALLOW IN    Anywhere",
		"22/tcp                     LIMIT IN    Anywhere",
		"80,443/tcp (Nginx Full)    ALLOW IN    Anywhere                   # web",
		"5432/tcp                   ALLOW IN    192.0.2.0/24",
		"8080/tcp on tailscale0     ALLOW IN    Anywhere",
		"Anywhere on tailscale0     ALLOW IN    Anywhere",
		"Anywhere                   ALLOW IN    198.51.100.7",
		"6000:6007/tcp              ALLOW IN    Anywhere (log)",
		"53                         ALLOW IN    Anywhere",
		"192.0.2.9 443/tcp          ALLOW IN    Anywhere",
	})
	want := []string{
		"allow OpenSSH", "limit 22/tcp", "allow 'Nginx Full'",
		"allow from 192.0.2.0/24 to any port 5432 proto tcp",
		"allow in on tailscale0 to any port 8080 proto tcp",
		"allow in on tailscale0 to any",
		"allow from 198.51.100.7 to any",
		"allow 6000:6007/tcp", "allow 53",
		"allow from any to 192.0.2.9 port 443 proto tcp",
	}
	var got []string
	for _, r := range u.Rules {
		got = append(got, r.Spec())
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("specs:\n got %q\nwant %q", got, want)
	}
}

// testdata/ufw-docker.*: ufw allows OpenSSH only, and Docker publishes 6379 on every address and
// 6380 on 127.0.0.1. From another host 22 and 6379 answered, 6380 and 9000 did not.
func TestDockerPublishesPastUFW(t *testing.T) {
	ifaces := sample(t, "ufw-docker.interfaces")
	for name, text := range map[string]string{
		"nft":                 "[nft list ruleset]\n" + sample(t, "ufw-docker.nft"),
		"iptables":            sample(t, "ufw-docker.iptables"),
		"nft and iptables":    "[nft list ruleset]\n" + sample(t, "ufw-docker.nft") + "\n" + sample(t, "ufw-docker.iptables"),
		"without a header":    sample(t, "ufw-docker.nft"),
		"with interface list": "[nft list ruleset]\n" + sample(t, "ufw-docker.nft") + "\n" + ifaces,
	} {
		t.Run(name, func(t *testing.T) {
			r := Parse(text)
			checkPorts(t, r, []want{{"tcp", 22, true}, {"tcp", 6379, true}, {"tcp", 9000, false}, {"tcp", 443, false}})
			if v := r.Port("tcp", 6379, netip.Addr{}); v.DNAT != "172.17.0.2:6379" {
				t.Errorf("6379 forwarded to %q", v.DNAT)
			}
			if v := r.Port("tcp", 22, netip.Addr{}); v.DNAT != "" {
				t.Errorf("22 forwarded to %q", v.DNAT)
			}
		})
	}
}

func TestSmallRulesets(t *testing.T) {
	for name, tc := range map[string]struct {
		text  string
		known bool
		cases []want
	}{
		"nothing read":     {"", false, []want{{"tcp", 6379, true}}},
		"command failed":   {"unread|ufw status verbose|ERROR: You need to be root", false, []want{{"tcp", 6379, true}}},
		"no packet filter": {"[none]", true, []want{{"tcp", 6379, true}}},
		"ufw is off": {"[ufw status verbose]\nStatus: inactive\n[iptables -S]\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
			true, []want{{"tcp", 6379, true}}},
		"ufw is off, iptables drops": {"[ufw status verbose]\nStatus: inactive\n[iptables -S]\n-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n",
			true, []want{{"tcp", 6379, false}}},
		"ufw on, nft lists nothing": {"[ufw status verbose]\nStatus: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\n22/tcp ALLOW IN Anywhere\n[nft list ruleset]\n",
			true, []want{{"tcp", 22, true}, {"tcp", 6379, false}}},
		"tunnel interface only": {"-P INPUT DROP\n-A INPUT -i tailscale0 -j ACCEPT\n-A INPUT -p tcp --dport 443 -j ACCEPT\n",
			true, []want{{"tcp", 443, true}, {"tcp", 6379, false}}},
		"recorded host": {"backend=ufw status=active default_incoming=deny default_outgoing=allow\n22/tcp ALLOW IN Anywhere\nAnywhere on tailscale0 ALLOW IN Anywhere\n",
			true, []want{{"tcp", 22, true}, {"tcp", 6379, false}}},
		"legacy table next to nft": {"[nft list ruleset]\ntable ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\n[iptables-legacy -S]\n-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n",
			true, []want{{"tcp", 22, true}, {"tcp", 6379, false}}},
		"named port set and source set": {`table inet filter {
	set web {
		type inet_service
		elements = { 80, 443,
			     8000-8010 }
	}
	set office {
		type ipv4_addr
		flags interval
		elements = { 198.51.100.0/24 }
	}
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state { established, related } accept
		tcp dport @web accept
		ip saddr @office tcp dport 5432 accept
		tcp dport 22 ct state new limit rate 10/minute burst 5 packets accept
		tcp dport { 3000, 9090 } ip saddr != 198.51.100.0/24 drop
		tcp dport 3000 accept
		icmp type echo-request accept
		meta l4proto udp udp dport 53 accept
	}
}`, true, []want{{"tcp", 80, true}, {"tcp", 8005, true}, {"tcp", 5432, false}, {"tcp", 22, true}, {"tcp", 3000, false}, {"tcp", 9090, false}, {"udp", 53, true}, {"tcp", 53, false}}},
		"verdict map and two chains": {`table inet a {
	chain early {
		type filter hook prerouting priority -150; policy accept;
		iifname "eth0" tcp dport 8080 drop
	}
	chain input {
		type filter hook input priority 0; policy drop;
		tcp dport vmap { 22 : accept, 8080 : accept, 9000-9100 : jump admin, 25 : drop }
	}
	chain admin {
		tcp dport 9000 accept
	}
}`, true, []want{{"tcp", 22, true}, {"tcp", 8080, false}, {"tcp", 9000, true}, {"tcp", 9001, false}, {"tcp", 25, false}, {"tcp", 443, false}}},
		"interface patterns": {`table inet a {
	chain early {
		type filter hook prerouting priority -150; policy accept;
		iifname { "lo", "docker*", "br-*" } accept
		tcp dport 6379 drop
		iifname "docker*" tcp dport 5432 drop
		iifname != "wg*" tcp dport 3306 drop
		iifname "e*" tcp dport 9000 drop
	}
}`, true, []want{{"tcp", 22, true}, {"tcp", 6379, false}, {"tcp", 5432, true}, {"tcp", 3306, false}, {"tcp", 9000, false}}},
		"by who a packet is for": {`table inet a {
	chain early {
		type filter hook prerouting priority -150; policy accept;
		tcp dport 6379 fib daddr type { local, anycast, broadcast, multicast } drop
		tcp dport 5432 fib daddr type unicast drop
	}
}`, true, []want{{"tcp", 6379, false}, {"tcp", 5432, true}}},
	} {
		t.Run(name, func(t *testing.T) {
			r := Parse(tc.text)
			if r.Known() != tc.known {
				t.Errorf("known = %t, want %t", r.Known(), tc.known)
			}
			checkPorts(t, r, tc.cases)
		})
	}
}
