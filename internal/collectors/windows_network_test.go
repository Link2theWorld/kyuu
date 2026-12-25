package collectors

import (
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const winSvchost = "|C:\\Windows\\System32\\svchost.exe|NT AUTHORITY\\NETWORK SERVICE|S-1-5-20|TermService"

// windowsHost returns the facts of a host with these records in the sections that say what the network can reach.
func windowsHost(t *testing.T, listening, network, firewall []string) []core.Fact {
	t.Helper()
	section := func(name string, records []string) []string { return append([]string{name}, records...) }
	return mustParseWindows(t, winOutput(nil, slices.Concat(section(WinSectionListening, listening),
		section(WinSectionNetwork, network), section(WinSectionFirewall, firewall), section(WinSectionServices, []string{"svc|MpsSvc|Firewall|Auto|running"}))...))
}

func TestWindowsWaysIntoTheServer(t *testing.T) {
	facts := windowsHost(t, []string{
		"sock|tcp|0.0.0.0|3389|1000|svchost" + winSvchost,
		"sock|tcp|::|3389|1000|svchost" + winSvchost,
		"conn|203.0.113.7|3389|198.51.100.9",
		"conn|2001:db8::7|3389|2001:db8:1::9",
		"conn|10.0.0.4|3389|10.0.0.9",
		"conn|203.0.113.7|3389|not an address",
	}, []string{
		"iface|6|Ethernet0|Public|Internet|NoTraffic",
		"addr|6|203.0.113.7|24", "addr|9|100.101.102.103|32", "addr|9|fd7a:115c:a1e0::1|128", "addr|9|fe80::1%259|64", "addr|11|10.8.0.2|24", "addr|12|10.9.0.2|24",
		"adapter|6|Ethernet0|Red Hat VirtIO Ethernet Adapter|Up",
		"adapter|9|Tailscale|Tailscale Tunnel|Up",
		"adapter|11|office|WireGuard Tunnel|Up",
		"adapter|12|old|WireGuard Tunnel|Disconnected",
		"kv|login|203.0.113.7",
	}, nil)

	var tunnels []string
	for _, f := range factsOf(facts, FactHostTunnel) {
		addresses, _ := f.Data["addresses"].([]string)
		active := "off"
		if f.Data["active"] == true {
			active = "on"
		}
		tunnels = append(tunnels, strings.Join([]string{f.Data["kind"].(string), f.Data["interface"].(string), strings.Join(addresses, ","), active}, " "))
	}
	if want := []string{"tailscale Tailscale 100.101.102.103/32,fd7a:115c:a1e0::1/128 on", "wireguard office 10.8.0.2/24 on", "wireguard old 10.9.0.2/24 off"}; !slices.Equal(tunnels, want) {
		t.Errorf("tunnels = %q, want %q", tunnels, want)
	}
	if network := factsOf(facts, FactHostNetwork); len(network) != 1 || network[0].Data["login_address"] != "203.0.113.7" {
		t.Errorf("network = %+v", network)
	}
	for _, f := range factsOf(facts, FactHostSocket) {
		clients, _ := f.Data["clients"].([]string)
		want := []string{"198.51.100.9 via 203.0.113.7", "10.0.0.9 via 10.0.0.4"}
		if f.Data["bind_address"] == "::" {
			want = []string{"2001:db8:1::9 via 2001:db8::7"}
		}
		slices.Sort(clients)
		slices.Sort(want)
		if !slices.Equal(clients, want) {
			t.Errorf("%s: clients = %q, want %q", f.Key, clients, want)
		}
	}
}

// An older collector names no adapters. Tailscale is known by the name of its interface.
func TestWindowsTailscaleWithoutAdapters(t *testing.T) {
	facts := windowsHost(t, nil, []string{"iface|9|Tailscale|Private|Internet|NoTraffic", "addr|9|100.101.102.103|32"}, nil)
	if tunnels := factsOf(facts, FactHostTunnel); len(tunnels) != 1 || tunnels[0].Data["kind"] != "tailscale" || tunnels[0].Data["active"] != true {
		t.Errorf("tunnels = %+v", tunnels)
	}
}

func TestWindowsFirewallForTheInternet(t *testing.T) {
	network := []string{
		"iface|6|Ethernet0|Public|Internet|NoTraffic", "iface|9|Tailscale|Private|Internet|NoTraffic",
		"addr|6|203.0.113.7|24", "addr|9|100.101.102.103|32",
	}
	on := []string{"profile|Domain|True|Block|Allow|True|True", "profile|Private|True|Block|Allow|True|True", "profile|Public|True|Block|Allow|True|True"}
	rdp := "rule|RemoteDesktop-UserMode-In-TCP|Remote Desktop|Allow|Any|TCP|3389|Any|Any|Any|Block"
	socket := []string{"sock|tcp|0.0.0.0|3389|1000|svchost" + winSvchost}
	internet := strings.Join(core.InternetRanges, ";")
	for name, tc := range map[string]struct {
		rules   []string
		allowed bool
		basis   string
	}{
		"one address is blocked":        {[]string{rdp, "rule|ban|Ban|Block|Any|TCP|3389|198.51.100.9|Any|Any|Block"}, true, "rule"},
		"IPv4 is blocked":               {[]string{rdp, "rule|v4|IPv4|Block|Any|TCP|3389|0.0.0.0-255.255.255.255|Any|Any|Block"}, true, "rule"},
		"the internet is blocked":       {[]string{rdp, "rule|kyuu|KYUU|Block|Any|TCP|3389|" + internet + "|Any|Any|Block"}, false, "block_rule"},
		"the keyword for the internet":  {[]string{rdp, "rule|net|Net|Block|Any|TCP|3389|Internet|Any|Any|Block"}, false, "block_rule"},
		"everybody is blocked":          {[]string{rdp, "rule|any|Any|Block|Any|Any|Any|Any|Any|Any|Block"}, false, "block_rule"},
		"two halves":                    {[]string{rdp, "rule|half|Half|Block|Any|TCP|3389|0.0.0.0/1;128.0.0.0/1;::/0|Any|Any|Block"}, false, "block_rule"},
		"a rule for the tunnel's side":  {[]string{"rule|private|Private|Allow|Domain, Private|TCP|3389|Any|Any|Any|Block"}, false, "default_block"},
		"a rule for the public network": {[]string{rdp}, true, "rule"},
	} {
		facts := windowsHost(t, socket, network, append(slices.Clone(on), tc.rules...))
		s := factsOf(facts, FactHostSocket)[0].Data
		if s["firewall_allowed"] != tc.allowed || s["firewall_basis"] != tc.basis {
			t.Errorf("%s: allowed %v by %v, want %v by %s", name, s["firewall_allowed"], s["firewall_basis"], tc.allowed, tc.basis)
		}
	}
}

// With the firewall off, the rules say what it would let through once it is on.
func TestWindowsPortsBehindAFirewallThatIsOff(t *testing.T) {
	rdp := "rule|RemoteDesktop-UserMode-In-TCP|Remote Desktop|Allow|Any|TCP|3389|Any|Any|Any|Block"
	web := "rule|web|Web|Allow|Any|TCP|8443|192.0.2.0/24|Any|Any|Block"
	for basis, profile := range map[string]string{"profile_disabled": "profile|Public|False|Allow|Allow|True|True", "default_allow": "profile|Public|True|Allow|Allow|True|True"} {
		facts := windowsHost(t, []string{
			"sock|tcp|0.0.0.0|3389|1000|svchost" + winSvchost, "sock|tcp|0.0.0.0|8443|2000|nginx", "sock|tcp|0.0.0.0|8080|2000|nginx",
		}, []string{"iface|6|Ethernet0|Public|Internet|NoTraffic", "addr|6|203.0.113.7|24"}, []string{profile, rdp, web})
		for _, f := range factsOf(facts, FactHostSocket) {
			if want := f.Data["port"] != 8080; f.Data["firewall_basis"] != basis || f.Data["rules_let_in"] != want {
				t.Errorf("%s, port %v: basis %v, rules let in %v, want %v", basis, f.Data["port"], f.Data["firewall_basis"], f.Data["rules_let_in"], want)
			}
		}
	}
}

// Windows answers no question about its firewall while the service is stopped.
func TestWindowsFirewallServiceStopped(t *testing.T) {
	facts := mustParseWindows(t, winOutput(nil, WinSectionListening, "sock|tcp|0.0.0.0|3389|1000|svchost"+winSvchost, WinSectionFirewall, "status|error|",
		WinSectionServices, "svc|MpsSvc|Windows Defender Firewall|Auto|stopped"))
	profiles := factsOf(facts, FactWindowsFirewallProfile)
	if len(profiles) != 3 {
		t.Fatalf("profiles = %+v", profiles)
	}
	for _, p := range profiles {
		if p.Data["enabled"] != false || p.Data["service_running"] != false {
			t.Errorf("%s = %+v", p.Key, p.Data)
		}
	}
	if s := factsOf(facts, FactHostSocket)[0].Data; s["firewall_allowed"] != true || s["firewall_basis"] != "firewall_service_stopped" {
		t.Errorf("socket = %+v", s)
	}
}

func TestWindowsFirewallSetByPolicy(t *testing.T) {
	facts := windowsHost(t, nil, nil, []string{"profile|Domain|False|Block|Allow|True|False", "profile|Public|False|Block|Allow|True|True",
		"policy|Domain|False|NotConfigured", "policy|Private|NotConfigured|NotConfigured", "policy|Public|NotConfigured|NotConfigured"})
	for _, f := range factsOf(facts, FactWindowsFirewallProfile) {
		if want := f.Key == "Domain"; (f.Data["by_policy"] == true) != want || (f.Data["local_rules"] == false) != want {
			t.Errorf("%s = %+v", f.Key, f.Data)
		}
	}
}

func TestWindowsNetworkSections(t *testing.T) {
	setup := `$env:SSH_CONNECTION = '198.51.100.9 50000 203.0.113.7 22'
$script:Elevated = $false
function Get-NetConnectionProfile { [CmdletBinding()] param() [pscustomobject]@{ InterfaceIndex = 6; InterfaceAlias = 'Ethernet0'; NetworkCategory = 'Public'; IPv4Connectivity = 'Internet'; IPv6Connectivity = 'NoTraffic' } }
function Get-NetIPAddress { [CmdletBinding()] param() [pscustomobject]@{ InterfaceIndex = 9; IPAddress = '100.101.102.103'; PrefixLength = 32 } }
function Get-NetAdapter { [CmdletBinding()] param() [pscustomobject]@{ InterfaceIndex = 9; Name = 'Tailscale'; InterfaceDescription = 'Tailscale Tunnel'; Status = 'Up' } }
function Get-Process { [CmdletBinding()] param([switch]$IncludeUserName) }
function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Namespace) }
function Get-NetUDPEndpoint { [CmdletBinding()] param() }
function Get-NetTCPConnection {
    [CmdletBinding()] param([string]$State)
    if ($State -ceq 'Listen') { return [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 3389; OwningProcess = 1000 } }
    if ($script:Alone) { Write-Error 'No matching MSFT_NetTCPConnection objects found.'; return }
    foreach ($port in 3389, 3389, 51000) { [pscustomobject]@{ LocalAddress = '203.0.113.7'; LocalPort = $port; RemoteAddress = '198.51.100.9'; RemotePort = 50001 } }
}
`
	_, secs := runCollectorSections(t, setup, WinSectionListening, WinSectionNetwork)
	if sec := secs[WinSectionListening]; sec.state != "ok" || strings.Join(recordFields(sec.recs("conn")), " ") != "203.0.113.7|3389|198.51.100.9" {
		t.Errorf("listening: %s %s, conn %q", sec.state, sec.detail, recordFields(sec.recs("conn")))
	}
	network := secs[WinSectionNetwork]
	if network.state != "ok" || network.kv()["login"] != "203.0.113.7" || strings.Join(recordFields(network.recs("adapter")), " ") != "9|Tailscale|Tailscale Tunnel|Up" {
		t.Errorf("network: %s %s, login %q, adapters %q", network.state, network.detail, network.kv()["login"], recordFields(network.recs("adapter")))
	}
	if sec := runCollectorSection(t, WinSectionListening, setup+"$script:Alone = $true\n"); sec.state != "ok" || len(sec.recs("sock")) != 1 || len(sec.recs("conn")) != 0 {
		t.Errorf("nobody connected: %s %s, conn %q", sec.state, sec.detail, recordFields(sec.recs("conn")))
	}
}

func TestWindowsFirewallSectionReadsPolicy(t *testing.T) {
	sec := runCollectorSection(t, WinSectionFirewall, `function Get-NetFirewallProfile {
    [CmdletBinding()] param([string]$PolicyStore)
    if ($PolicyStore -ceq 'RSOP') { return [pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'NotConfigured' } }
    [pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; AllowInboundRules = 'True'; AllowLocalFirewallRules = 'False' }
}
function Get-NetFirewallPortFilter { [CmdletBinding()] param([switch]$All, [string]$PolicyStore) }
function Get-NetFirewallAddressFilter { [CmdletBinding()] param([switch]$All, [string]$PolicyStore) }
function Get-NetFirewallApplicationFilter { [CmdletBinding()] param([switch]$All, [string]$PolicyStore) }
function Get-NetFirewallServiceFilter { [CmdletBinding()] param([switch]$All, [string]$PolicyStore) }
function Get-NetFirewallRule { [CmdletBinding()] param([string]$PolicyStore, [string]$Direction, [string]$Enabled) }
`)
	if sec.state != "ok" || strings.Join(recordFields(sec.recs("policy")), " ") != "Public|False|NotConfigured" {
		t.Errorf("%s %s, policy %q", sec.state, sec.detail, recordFields(sec.recs("policy")))
	}
}
