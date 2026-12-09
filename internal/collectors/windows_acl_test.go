package collectors

import (
	"strings"
	"testing"
)

func TestParseWinACEs(t *testing.T) {
	aces := parseWinACEs("A,S-1-5-18,001F01FF;D,s-1-1-0,00000002;X,S-1-5-32-545,1;A,not-a-sid,1;A,S-1-5-32-545,zz;A,S-1-5-32-545,10000000;A,S-1-5-32-545")
	if len(aces) != 3 {
		t.Fatalf("aces = %+v", aces)
	}
	if !aces[1].deny || aces[1].sid != sidEveryone {
		t.Errorf("deny entry = %+v", aces[1])
	}
	if aces[2].mask&winFileAllAccess != winFileAllAccess {
		t.Errorf("GENERIC_ALL not expanded: %08X", aces[2].mask)
	}
	if got := parseWinACEs(strings.Repeat("A,S-1-5-18,1;", 100)); len(got) != 64 {
		t.Errorf("entries kept = %d, want 64", len(got))
	}
	for _, sid := range []string{"S-1-5-21-1-2-3-1001", "S-1-1-0"} {
		if normalizeSID(strings.ToLower(sid)) != sid {
			t.Errorf("normalizeSID(%q) rejected", sid)
		}
	}
	for _, bad := range []string{"S-1-", "S-1-5--1", "S-1-5-x", "S-2-5-18", "S-1-" + strings.Repeat("1-", 20) + "1", "S-1-5-1234567890123"} {
		if normalizeSID(bad) != "" {
			t.Errorf("normalizeSID(%q) accepted", bad)
		}
	}
}

func TestWinACLGrantedBits(t *testing.T) {
	acl := &winACL{state: "ok", kind: "file", aces: parseWinACEs(
		"D,S-1-1-0,00000002;A,S-1-5-32-545,001301BF;A,S-1-5-21-1-2-3-1001,001F01FF")}
	users := winGenericUserSet()
	if acl.grantedBits(users, winFileWriteData) != 0 {
		t.Error("deny Everyone write ignored")
	}
	if acl.grantedBits(users, winFileReadData) == 0 {
		t.Error("Users read not granted")
	}
	alice := winUserSet("S-1-5-21-1-2-3-1001", nil)
	if acl.grantedBits(alice, winFileWriteData) != 0 {
		t.Error("deny entry before allow must win for alice")
	}
	if d := acl.permDigit(alice); d != 4 {
		t.Errorf("permDigit(alice) = %d, want 4", d)
	}
	// Allow before deny: the earlier allow wins.
	late := &winACL{state: "ok", kind: "file", aces: parseWinACEs("A,S-1-5-32-545,00000003;D,S-1-1-0,00000003")}
	if late.permDigit(users) != 6 {
		t.Errorf("permDigit = %d, want 6", late.permDigit(users))
	}
	if (&winACL{state: "denied", kind: "file"}).known() || (&winACL{state: "ok", kind: "missing"}).known() || (*winACL)(nil).known() {
		t.Error("unknown ACL reported as known")
	}
}

func TestLocalRID(t *testing.T) {
	m := "S-1-5-21-10-20-30"
	for sid, want := range map[string]int{
		m + "-500":                 500,
		m + "-1001":                1001,
		"S-1-5-21-10-20-31-1001":   -1,
		"S-1-5-21-10-20-30":        -1,
		"S-1-5-18":                 -1,
		m + "-x":                   -1,
		"S-1-5-21-10-20-300-1001":  -1,
		"S-1-5-21-10-20-30-1001-1": -1,
	} {
		if got := localRID(sid, m); got != want {
			t.Errorf("localRID(%q) = %d, want %d", sid, got, want)
		}
	}
	if localRID(m+"-500", "") != -1 {
		t.Error("empty machine SID matched")
	}
}

func winTestFirewall(t *testing.T, fwRecords, netRecords []string, services map[string]string) winFirewall {
	t.Helper()
	raw := winOutput(nil, append(append([]string{WinSectionFirewall}, fwRecords...), append([]string{WinSectionNetwork}, netRecords...)...)...)
	snap, err := parseWindowsOutput(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parseWinFirewall(snap.section(WinSectionFirewall), snap.section(WinSectionNetwork), services, snap.meta)
}

func TestWinFirewallEvaluate(t *testing.T) {
	profiles := []string{
		"profile|Domain|True|Block|Allow|True|True",
		"profile|Private|True|Block|Allow|True|True",
		"profile|Public|True|Block|Allow|True|True",
	}
	network := []string{
		"iface|6|Ethernet0|Public|Internet|NoTraffic",
		"iface|9|Tailscale|Private|Internet|NoTraffic",
		"addr|6|203.0.113.7|24",
		"addr|9|100.101.102.103|32",
	}
	rules := []string{
		"rule|rdp|Remote%20Desktop|Allow|Any|TCP|3389|Any|%25SystemRoot%25\\system32\\svchost.exe|termservice|Block",
		"rule|smb|SMB|Allow|Private%2C%20Public|TCP|445|LocalSubnet|System|Any|Block",
		"rule|blk|Block%20RPC|Block|Public|TCP|135|Any|Any|Any|Block",
		"rule|rpc|RPC%20dynamic|Allow|Any|TCP|RPC|Any|Any|Any|Block",
		"rule|tailnet|App%20on%20tailnet|Allow|Private|TCP|8080|Any|Any|Any|Block",
		"rule|range|Range|Allow|Public|UDP|5000-5010|Any|Any|Any|Block",
		"rule|net|Narrow|Allow|Public|TCP|9000|198.51.100.0/24|Any|Any|Block",
		"rule|wide|Wide|Allow|Public|TCP|9001|0.0.0.0/1;128.0.0.0/1|Any|Any|Block",
	}
	fw := winTestFirewall(t, append(append([]string{}, profiles...), rules...), network, map[string]string{"mpssvc": "running"})
	svchost := `C:\Windows\System32\svchost.exe`
	for _, tc := range []struct {
		name    string
		sock    winSocketView
		allowed bool
		basis   string
	}{
		{"rdp rule", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 3389, pid: 1000, process: "svchost", path: svchost, services: []string{"TermService"}}, true, "rule"},
		{"rdp wrong service", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 3389, pid: 1000, process: "svchost", path: svchost, services: []string{"Other"}}, false, "default_block"},
		{"smb local subnet", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 445, pid: 4, process: "system"}, false, "remote_restricted"},
		{"block rule wins", winSocketView{proto: "tcp", addr: "203.0.113.7", port: 135, pid: 900, process: "svchost", path: svchost}, false, "block_rule"},
		{"rpc keyword", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 49664, pid: 700, process: "lsass"}, true, "rule"},
		{"rpc keyword low port", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 8081, pid: 700, process: "app"}, false, "default_block"},
		{"private-only rule on public iface", winSocketView{proto: "tcp", addr: "203.0.113.7", port: 8080, pid: 50, process: "app"}, false, "default_block"},
		{"private rule on tailnet iface", winSocketView{proto: "tcp", addr: "100.101.102.103", port: 8080, pid: 50, process: "app"}, true, "rule"},
		{"port range", winSocketView{proto: "udp", addr: "0.0.0.0", port: 5005, pid: 50, process: "app"}, true, "rule"},
		{"range wrong proto", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 5005, pid: 50, process: "app"}, false, "default_block"},
		{"narrow remote", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 9000, pid: 50, process: "app"}, false, "remote_restricted"},
		{"wide remote", winSocketView{proto: "tcp", addr: "0.0.0.0", port: 9001, pid: 50, process: "app"}, true, "rule"},
	} {
		v := fw.evaluate(tc.sock)
		if !v.known || v.allowed != tc.allowed || v.basis != tc.basis {
			t.Errorf("%s: verdict %+v, want allowed=%v basis=%s", tc.name, v, tc.allowed, tc.basis)
		}
	}

	stopped := winTestFirewall(t, profiles, network, map[string]string{"mpssvc": "stopped"})
	if v := stopped.evaluate(winSocketView{proto: "tcp", addr: "0.0.0.0", port: 1, process: "x"}); !v.allowed || v.basis != "firewall_service_stopped" {
		t.Errorf("stopped service verdict %+v", v)
	}
	off := winTestFirewall(t, []string{"profile|Public|False|Block|Allow|True|True"}, network[:1], nil)
	if v := off.evaluate(winSocketView{proto: "tcp", addr: "0.0.0.0", port: 1, process: "x"}); !v.allowed || v.basis != "profile_disabled" {
		t.Errorf("disabled profile verdict %+v", v)
	}
	open := winTestFirewall(t, []string{"profile|Public|True|Allow|Allow|True|True"}, network[:1], nil)
	if v := open.evaluate(winSocketView{proto: "tcp", addr: "0.0.0.0", port: 1, process: "x"}); !v.allowed || v.basis != "default_allow" {
		t.Errorf("default allow verdict %+v", v)
	}
	shields := winTestFirewall(t, []string{"profile|Public|True|Block|Allow|False|True", "rule|any|Any|Allow|Any|Any|Any|Any|Any|Any|Block"}, network[:1], nil)
	if v := shields.evaluate(winSocketView{proto: "tcp", addr: "0.0.0.0", port: 1, process: "x"}); v.allowed || v.basis != "inbound_blocked" {
		t.Errorf("AllowInboundRules=False verdict %+v", v)
	}
	if v := (winFirewall{}).evaluate(winSocketView{proto: "tcp", addr: "0.0.0.0", port: 1}); v.known {
		t.Error("verdict known without firewall data")
	}
}
