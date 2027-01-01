package remediation

import (
	"cmp"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// Host is what an audit read on one machine. The same finding takes other commands on another host: ufw and
// firewalld close a port differently, and a service in a container has no configuration file on the host.
type Host struct {
	ID         string
	OS         string // os-release ID: ubuntu, debian, rocky
	Version    string // os-release VERSION_ID: 24.04
	Address    string // address the audit was given to log in to, or the public address
	Login      string // address of the host at which that login arrived
	Init       string // systemd, openrc, other, or "" when not read
	Firewall   HostFirewall
	SSHD       *HostSSHD // nil when not read
	SSHDError  string    // what sshd says about settings that it does not accept
	Tunnels    []HostTunnel
	Networks   []HostNetwork
	Addresses  []netip.Addr // those of its interfaces
	Sockets    []HostSocket
	Accounts   []HostAccount
	Containers []HostContainer
	WebServers []website.WebServer

	Paths   []string // files and directories the collector looks for and found
	Tools   []string // programs it looks for and found, or nil when not read
	Windows bool
	// OnlyPolicyRules is true when Windows follows the firewall rules of the domain and none of its own.
	OnlyPolicyRules bool
	// ProgramsRead is true when the audit saw which accounts run programs, and what they work with.
	ProgramsRead bool
	// OldCollector is true when the collector on the host is too old to print Init, Tools and SSHD.
	OldCollector bool
	// SudoersDir is true when a file zz-kyuu-<user> in /etc/sudoers.d overrules every other rule of sudo.
	SudoersDir bool
	// Owner is the account that the person logs in with, or "" when KYUU does not know it.
	Owner string
	// UnknownKeys holds the fingerprints of the SSH keys that nobody registered. They are no way in for an administrator.
	UnknownKeys []string
	// Started tells when programs started, by process number, in ticks since the start of the server. Numbers are used again.
	Started map[int]int

	sudo string // its path, when the shell of the administrator can call another program sudo
}

// BehindProxy reports whether a web server of the host takes the address of a visitor from one machine of the private
// network. Whole networks say little: some panels list them all, with nobody there.
func (h *Host) BehindProxy() bool {
	return slices.ContainsFunc(h.WebServers, func(w website.WebServer) bool {
		return slices.ContainsFunc(w.Believes, func(b string) bool {
			p, err := netip.ParsePrefix(b)
			return err == nil && p.IsSingleIP() && p.Addr().IsPrivate() && !h.Has(p.Addr())
		})
	})
}

// HostFirewall is the packet filter of the host.
type HostFirewall struct {
	Known   bool
	Manager string // ufw, firewalld, nftables, iptables, or "" when nothing filters inbound connections
	// DefaultAllow is true when ufw accepts what no rule names.
	DefaultAllow bool
}

// HostSSHD holds the settings sshd applies.
type HostSSHD struct {
	Ports        []int
	PasswordAuth bool
	// EmptyPasswords is true when sshd lets accounts in that have no password.
	EmptyPasswords bool
	// ChallengeResponse is true when ChallengeResponseAuthentication is a setting of its own, before OpenSSH 8.7.
	ChallengeResponse bool
	PubkeyAuth        bool
	RootLogin         string
	KeysFile          string
	// IncludeDir is true when a file in sshd_config.d overrides sshd_config.
	IncludeDir  bool
	MatchBlocks int
	// KeysOnly is true when the audit read that a password alone lets nobody in, and that no Match block can say otherwise.
	KeysOnly    bool
	AllowUsers  []string
	AllowGroups []string
	DenyUsers   []string
	DenyGroups  []string
	AuthMethods string
}

// HostTunnel is a private network the host is part of.
type HostTunnel struct {
	Kind      string // tailscale, wireguard, cloudflare_tunnel
	Interface string
	Prefixes  []netip.Prefix
	Active    bool
}

// HostNetwork is a private network that an interface of the host is in: of the provider, or of its containers.
type HostNetwork struct {
	Interface string
	Prefix    netip.Prefix
}

// HostSocket is one listening socket.
type HostSocket struct {
	Proto      string
	Bind       string
	Port       int
	Process    string
	Service    string
	Unit       string
	SocketUnit string
	ConfigPath string
	Container  string
	// Published is true when the kernel forwards the port to the container.
	Published bool
	Tunnel    string
	// Open is true when an internet address can reach the port through the packet filter.
	Open bool
	// FirewallOff and LetsAllIn say why the firewall of Windows lets everybody in where no rule decides, RulesLetIn
	// that a rule would go on letting somebody in.
	FirewallOff, LetsAllIn, RulesLetIn bool
	// FirewallSpecs are the rules that open the port, as the front end writes them: "ufw allow OpenSSH",
	// "firewalld public service ssh".
	FirewallSpecs []string
	Clients       []HostClient
	// ClientsRead is false when the audit could not see who is connected.
	ClientsRead bool
}

// HostClient is a machine connected to a socket during the audit.
type HostClient struct {
	Peer netip.Addr
	Via  netip.Addr // address of the host it uses
}

// HostAccount is a user of the host.
type HostAccount struct {
	Name        string
	UID         int
	Home        string
	Shell       string
	Groups      []string
	Interactive bool
	// Admin is true for root and for accounts that can run every command with sudo.
	Admin bool
	// HasPassword is nil when the password state was not read.
	HasPassword *bool
	// EmptyPassword is true for an account that needs no password at all.
	EmptyPassword bool
	Expired       bool
	ExpireDay     string // days since 1970, or "" for an account that does not expire
	Keys          []HostKey
	Programs      []string // programs that ran as the account during the audit
	CronJobs      bool
	UserServices  bool // systemd starts services of the account with the host
}

// HostKey is an authorized SSH key.
type HostKey struct {
	Fingerprint   string
	Body          string // the key itself, in base64
	Comment       string
	Path          string
	ForcedCommand bool
	// FileAttributes and DirAttributes keep the file and its directory as they are: i for immutable, a for append only.
	FileAttributes, DirAttributes string
}

// HostContainer is a container of the host.
type HostContainer struct {
	Name           string
	ID             string
	Engine         string // docker, podman
	Image          string
	ComposeProject string
	ComposeService string
	ComposeDir     string
	ComposeFiles   []string
	ComposeLines   []ComposeLine
	EnvFiles       []string // files named with --env-file
	Unset          []string // variables of the Compose files that make another container of it when it is made again
	PaaS           string   // coolify, dokploy: the platform that writes the Compose file
	Unit           string   // the systemd unit that makes a container of Podman
	UnitFile       string
	NetworkMode    string
	Root           bool     // its main process runs as root
	UIDs           []int    // other accounts that its programs run as
	Homes          []string // the home directories that administrators of the host with these numbers have
	Privileged     bool
	HostPID        bool // it sees the processes of the host
	Confined       bool // AppArmor or SELinux keeps it from them and from systemd, as long as it has no full rights
	AutoRemove     bool // started with --rm
	Caps           []string
	Mounts         []string // files and directories of the host that it sees
	ReadOnly       []string // those of Mounts that it cannot write to
	MountPoints    []string // where it has them and its volumes
	// Uses are the devices its programs have open, "net:" with an interface they made, and "containers" when they
	// run some.
	Uses     []string
	EnvNames []string
	Settings []string
}

// ComposeLine is a line of a Compose file that says something about a container, with its indentation and without
// comments and values of variables.
type ComposeLine struct {
	File string
	Line int
	Text string
}

// reSSHDError matches what the audit notes when sshd names a line of its settings in place of printing them.
var reSSHDError = regexp.MustCompile(`^sshd: (/.*) \(sshd -T\)$`)

// reWindowsRelease finds the part of a name like "Microsoft Windows Server 2022 Datacenter" that names a release.
var reWindowsRelease = regexp.MustCompile(`Server \d+(?: R2)?|\d+`)

// Hosts builds the hosts that facts describe, by target ID. Hosts seen only from the outside are left out.
func Hosts(facts []core.Fact) map[string]*Host {
	hosts := map[string]*Host{}
	at := func(f core.Fact) *Host {
		h := hosts[f.TargetID]
		if h == nil {
			h = &Host{ID: f.TargetID}
			hosts[f.TargetID] = h
		}
		return h
	}
	for _, f := range facts {
		if f.TargetID == "" || factStr(f, "vantage") == core.VantageExternal || f.Collector == core.CollectorTargetL0 {
			continue
		}
		switch f.Kind {
		case "host.meta":
			h := at(f)
			h.OS, h.Version = strings.ToLower(factStr(f, "os_id")), factStr(f, "os_version")
			h.Address = cmp.Or(h.Address, factStr(f, "public_ip"))
			if h.Windows = strings.EqualFold(factStr(f, "platform"), core.PlatformWindows) || h.OS == core.PlatformWindows; h.Windows {
				h.Version = reWindowsRelease.FindString(factStr(f, "os_name"))
			}
			for _, unread := range factList(f, core.HostMetaUnread) {
				if m := reSSHDError.FindStringSubmatch(unread); m != nil {
					h.SSHDError = m[1]
				}
			}
			h.OldCollector = f.Collector == "ssh" && !h.Windows && factStr(f, "collector_version") == ""
		case "host.services":
			h := at(f)
			h.Init, h.Tools, h.Paths = cmp.Or(factStr(f, "init"), "other"), factList(f, "tools"), factList(f, "paths")
			h.ProgramsRead = factBool(f, "programs_read")
			h.SudoersDir = factBool(f, "sudoers_dir")
		case "host.network":
			h := at(f)
			h.Login, h.Networks, h.Addresses = factStr(f, "login_address"), networksFromFact(f), addressesFromFact(f)
			h.Address = cmp.Or(factStr(f, "address"), h.Address)
		case "host.firewall":
			at(f).Firewall = HostFirewall{
				Known: factBool(f, "known"), Manager: factStr(f, "manager"), DefaultAllow: factBool(f, "default_allow_incoming"),
			}
		case "host.sshd":
			at(f).SSHD = sshdFromFact(f)
		case "host.tunnel":
			at(f).Tunnels = append(at(f).Tunnels, tunnelFromFact(f))
		case "host.socket":
			at(f).Sockets = append(at(f).Sockets, socketFromFact(f))
		case "windows.firewall_profile":
			if local, read := f.Data["local_rules"].(bool); read && !local && factBool(f, "active") {
				at(f).OnlyPolicyRules = true
			}
		case "container.runtime":
			at(f).Containers = append(at(f).Containers, ContainerFromFact(f))
		case core.FactKindHostWebServer:
			at(f).WebServers = append(at(f).WebServers, website.FromData(f.Data))
		case "host.user":
			at(f).Accounts = append(at(f).Accounts, accountFromFact(f))
		case "forensics.process":
			h := at(f)
			if h.Started == nil {
				h.Started = map[int]int{}
			}
			h.Started[factInt(f, "pid")] = factInt(f, "start_ticks")
		}
	}
	// kyuu forensics capture reads less of a host than an audit.
	for _, f := range facts {
		if f.Kind == "forensics.meta" && f.TargetID != "" && at(f).Init == "" {
			h := at(f)
			h.OS, h.Version, h.Init, h.Tools = factStr(f, "os_id"), factStr(f, "os_version"), factStr(f, "init"), factList(f, "tools")
		}
	}
	// Keys belong to accounts that may come later in facts.
	for _, f := range facts {
		if h := hosts[f.TargetID]; h != nil && f.Kind == "host.authorized_key" {
			if a := h.Account(factStr(f, "username")); a != nil {
				a.Keys = append(a.Keys, keyFromFact(f))
			}
		}
	}
	for id, h := range hosts {
		if h.OS == "" && len(h.Sockets) == 0 && len(h.Accounts) == 0 {
			delete(hosts, id)
		}
		for i, c := range h.Containers {
			for _, a := range h.Accounts {
				if a.UID > 0 && slices.Contains(c.UIDs, a.UID) && (a.Admin || slices.Contains(a.Groups, "docker")) && len(a.Home) > 1 {
					h.Containers[i].Homes = append(h.Containers[i].Homes, a.Home)
				}
			}
		}
		h.Networks = slices.DeleteFunc(h.Networks, func(n HostNetwork) bool {
			return slices.ContainsFunc(h.Tunnels, func(t HostTunnel) bool { return t.Interface == n.Interface })
		})
	}
	return hosts
}

// Account returns the account with the given name, or nil.
func (h *Host) Account(name string) *HostAccount {
	for i := range h.Accounts {
		if h.Accounts[i].Name == name {
			return &h.Accounts[i]
		}
	}
	return nil
}

// Listening returns the sockets on a port.
func (h *Host) Listening(proto string, port int) []HostSocket {
	var out []HostSocket
	for _, s := range h.Sockets {
		if s.Port == port && (proto == "" || s.Proto == proto) {
			out = append(out, s)
		}
	}
	return out
}

// HasPath reports whether the collector found the file or directory.
func (h *Host) HasPath(p string) bool { return slices.Contains(h.Paths, p) }

// Family is the package family of the operating system: debian, rhel, alpine, or "".
func (h *Host) Family() string {
	switch h.OS {
	case "ubuntu", "debian", "linuxmint", "pop", "raspbian", "kali":
		return "debian"
	case "rhel", "rocky", "almalinux", "centos", "fedora", "ol", "amzn", "alinux", "openeuler", "opencloudos", "tencentos":
		return "rhel"
	case "alpine":
		return "alpine"
	}
	return ""
}

// systems holds the names of the operating systems by os-release ID.
var systems = map[string]string{
	"ubuntu": "Ubuntu", "debian": "Debian", "alpine": "Alpine Linux", "fedora": "Fedora",
	core.PlatformWindows: "Windows", "rhel": "Red Hat Enterprise Linux", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "centos": "CentOS", "ol": "Oracle Linux",
	"amzn": "Amazon Linux", "alinux": "Alibaba Cloud Linux", "tencentos": "TencentOS Server", "opencloudos": "OpenCloudOS", "openeuler": "openEuler",
}

// System is the name of the operating system with the part of its version that names a release, such as "Rocky Linux 9".
func (h *Host) System() string {
	name, version := cmp.Or(systems[h.OS], h.OS), h.Version
	if h.OS != "ubuntu" && h.OS != "alpine" && h.OS != "openeuler" {
		version, _, _ = strings.Cut(version, ".")
	}
	// The collectors write unknown for what they could not read.
	if name == "unknown" {
		name = ""
	}
	if version == "unknown" {
		version = ""
	}
	return strings.TrimSpace(cmp.Or(name, "this system") + " " + version)
}

// lacks reports whether the host is known not to have a program.
func (h *Host) lacks(tool string) bool { return h.Tools != nil && !slices.Contains(h.Tools, tool) }

// installMissing returns the step that installs a package when the host lacks the program it brings.
func (h *Host) installMissing(tool, pkg string) []step {
	if !h.lacks(tool) {
		return nil
	}
	switch h.Family() {
	case "debian":
		return []step{run("apt-get update -q"), run("apt-get install -y -q %s", pkg)}
	case "rhel":
		return []step{run("dnf install -y -q %s", pkg)}
	}
	return nil
}

func accountFromFact(f core.Fact) HostAccount {
	a := HostAccount{
		Name: factStr(f, "username"), UID: factInt(f, "uid"), Home: factStr(f, "home"), Shell: factStr(f, "shell"),
		Groups: factList(f, "groups"), Interactive: factBool(f, "interactive_shell"), Expired: factBool(f, "expired"),
		EmptyPassword: factBool(f, "empty_password"), ExpireDay: factStr(f, "expire_day"),
		Programs: factList(f, "programs"), CronJobs: factBool(f, "cron_jobs"), UserServices: factBool(f, "user_services"),
	}
	if v, ok := f.Data["has_password"].(bool); ok {
		a.HasPassword = &v
	}
	sudo, known := f.Data["sudo_all"].(bool)
	if !known {
		// The sudo rule of these groups ships with the distribution; sudoers.d may not be readable.
		sudo = slices.ContainsFunc(a.Groups, func(g string) bool { return g == "sudo" || g == "wheel" || g == "admin" })
	}
	a.Admin = a.UID == 0 && a.Name != "" || factBool(f, "nopasswd") || sudo && !a.Locked()
	return a
}

// Locked reports whether the account is known to have no password that works.
func (a HostAccount) Locked() bool {
	return a.HasPassword != nil && !*a.HasPassword && !a.EmptyPassword
}

func keyFromFact(f core.Fact) HostKey {
	k := HostKey{
		Fingerprint: factStr(f, "fingerprint"), Comment: factStr(f, "comment"), Path: factStr(f, "path"), ForcedCommand: factStr(f, "forced_command") != "",
		FileAttributes: factStr(f, "file_attributes"), DirAttributes: factStr(f, "dir_attributes"),
	}
	if parts := strings.Fields(factStr(f, "public_key")); len(parts) > 1 {
		k.Body = parts[1]
	}
	return k
}

func sshdFromFact(f core.Fact) *HostSSHD {
	s := &HostSSHD{
		PasswordAuth: factBool(f, "password_auth"), EmptyPasswords: factBool(f, "empty_password"), ChallengeResponse: factBool(f, "challenge_response"),
		PubkeyAuth: factBool(f, "pubkey_auth"), RootLogin: factStr(f, "root_login"),
		KeysFile: factStr(f, "authorized_keys_file"), IncludeDir: factBool(f, "include_dir"), MatchBlocks: factInt(f, "match_blocks"),
		AllowUsers: strings.Fields(factStr(f, "allowusers")), AllowGroups: strings.Fields(factStr(f, "allowgroups")),
		DenyUsers: strings.Fields(factStr(f, "denyusers")), DenyGroups: strings.Fields(factStr(f, "denygroups")),
		AuthMethods: factStr(f, "authenticationmethods"),
	}
	switch ports := f.Data["ports"].(type) {
	case []int:
		s.Ports = ports
	case []any:
		for _, p := range ports {
			if n, ok := toInt(p); ok {
				s.Ports = append(s.Ports, n)
			}
		}
	}
	_, read := f.Data["password_auth"].(bool)
	open, counted := toInt(f.Data["match_open"])
	s.KeysOnly = read && counted && open == 0 && !s.AcceptsPasswords()
	return s
}

func networksFromFact(f core.Fact) []HostNetwork {
	var out []HostNetwork
	for _, a := range factList(f, "addresses") {
		name, addr, _ := strings.Cut(a, " ")
		p, err := netip.ParsePrefix(addr)
		if err != nil || !p.Addr().IsPrivate() {
			continue
		}
		if n := (HostNetwork{Interface: name, Prefix: p.Masked()}); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func addressesFromFact(f core.Fact) []netip.Addr {
	var out []netip.Addr
	for _, a := range factList(f, "addresses") {
		_, addr, _ := strings.Cut(a, " ")
		if p, err := netip.ParsePrefix(addr); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

func tunnelFromFact(f core.Fact) HostTunnel {
	t := HostTunnel{Kind: factStr(f, "kind"), Interface: factStr(f, "interface"), Active: factBool(f, "active")}
	for _, a := range factList(f, "addresses") {
		if p, err := netip.ParsePrefix(a); err == nil {
			t.Prefixes = append(t.Prefixes, p)
		}
	}
	return t
}

func socketFromFact(f core.Fact) HostSocket {
	s := HostSocket{
		Proto: factStr(f, "proto"), Bind: factStr(f, "bind_address"), Port: factInt(f, "port"), Process: factStr(f, "process"),
		Service: factStr(f, "service"), Unit: factStr(f, "unit"), SocketUnit: factStr(f, "socket_unit"), ConfigPath: factStr(f, "config_path"),
		Container: factStr(f, "container"), Published: factBool(f, "published"), Tunnel: factStr(f, "tunnel"), Open: factBool(f, "firewall_allowed"), FirewallSpecs: factList(f, "firewall_specs"),
		RulesLetIn: factBool(f, "rules_let_in"), ClientsRead: factBool(f, "clients_read"),
	}
	switch factStr(f, "firewall_basis") {
	case "profile_disabled", "firewall_service_stopped":
		s.FirewallOff = true
	case "default_allow":
		s.LetsAllIn = true
	}
	for _, c := range factList(f, "clients") {
		peer, via, _ := strings.Cut(c, " via ")
		p, err := netip.ParseAddr(peer)
		if err != nil {
			continue
		}
		v, _ := netip.ParseAddr(via)
		s.Clients = append(s.Clients, HostClient{Peer: p, Via: v})
	}
	return s
}

// ContainerFromFact reads a container from the fact that describes it.
func ContainerFromFact(f core.Fact) HostContainer {
	c := HostContainer{
		Name: strings.TrimPrefix(factStr(f, "name"), "/"), ID: factStr(f, "container_id"), Engine: factStr(f, "engine"), Image: factStr(f, "image"),
		ComposeProject: factStr(f, "compose_project"), ComposeService: factStr(f, "compose_service"), ComposeDir: factStr(f, "compose_dir"),
		ComposeFiles: factList(f, "compose_files"), EnvFiles: factList(f, "compose_env_files"), Unset: factList(f, "compose_unset"),
		Unit: factStr(f, "service_unit"), UnitFile: factStr(f, "service_file"), PaaS: factStr(f, "paas_platform"), NetworkMode: factStr(f, "network_mode"),
		Privileged: factBool(f, "privileged"), HostPID: factStr(f, "pid_mode") == "host", Confined: factBool(f, "confined"), AutoRemove: factBool(f, "auto_remove"),
		Caps: factList(f, "dangerous_caps"), Mounts: factList(f, "sensitive_host_mounts"), ReadOnly: factList(f, "read_only_mounts"),
		MountPoints: factList(f, "mount_points"),
		Uses:        factList(f, "uses"), EnvNames: factList(f, "env_names"), Settings: factList(f, "settings"),
	}
	if root, known := f.Data["running_as_root"].(bool); known {
		c.Root = root
	} else {
		user, _, _ := strings.Cut(factStr(f, "user"), ":")
		c.Root = user == "" || user == "0" || user == "root"
	}
	switch uids := f.Data["uids"].(type) {
	case []int:
		c.UIDs = uids
	case []any:
		for _, u := range uids {
			if n, ok := toInt(u); ok {
				c.UIDs = append(c.UIDs, n)
			}
		}
	}
	for _, m := range factList(f, "writable_mounts") {
		if !slices.Contains(c.Mounts, m) {
			c.Mounts = append(slices.Clone(c.Mounts), m)
		}
	}
	if factBool(f, "docker_sock_mounted") && !slices.ContainsFunc(c.Mounts, engineSocket.MatchString) {
		c.Mounts = append(slices.Clone(c.Mounts), "/var/run/docker.sock")
	}
	for _, l := range factList(f, "compose_lines") {
		// file:line:content, where the content may hold colons.
		parts := strings.SplitN(l, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if n, err := strconv.Atoi(parts[1]); err == nil {
			c.ComposeLines = append(c.ComposeLines, ComposeLine{File: parts[0], Line: n, Text: parts[2]})
		}
	}
	return c
}

func factStr(f core.Fact, key string) string {
	s, _ := f.Data[key].(string)
	return strings.TrimSpace(s)
}

func factBool(f core.Fact, key string) bool {
	b, _ := f.Data[key].(bool)
	return b
}

func factInt(f core.Fact, key string) int {
	n, _ := toInt(f.Data[key])
	return n
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		return i, err == nil
	}
	return 0, false
}

func factList(f core.Fact, key string) []string {
	switch v := f.Data[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
