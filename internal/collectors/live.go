package collectors

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/hostfw"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// liveSections is the running system as the collector script prints it: sockets, services, firewall,
// network, sshd, containers, accounts and tunnels.
type liveSections struct {
	Sockets     []SocketEntry
	SocketsRead bool
	Firewall    *hostfw.Ruleset
	Services    ServiceTable
	Network     NetworkInfo
	SSHD        *SSHDSettings
	Containers  []ContainerRuntimeEntry
	// ContainersRead is true when the container engines were asked, or none is running.
	ContainersRead bool
	Swarm          []SwarmService
	Accounts       map[string]AccountState
	// SudoersDir is true when a file in /etc/sudoers.d can overrule every other rule of sudo.
	SudoersDir   bool
	Tunnels      []TunnelEntry
	AppFiles     []credfile.FileRecord
	Links        []Link
	Programs     []Program
	ProgramsRead bool
	WebServers   []*website.Server
	Fronts       []website.WebServer // what visitors of the WebServers meet
	// Sites describes the websites that hand out a file, by the path of the file.
	Sites map[string][]map[string]any
	// Loaded maps a package to the systemd services that run its code. It is nil when nobody could tell.
	Loaded  map[string][]string
	Updates PackageUpdates
	Kernel  string // release that runs, as uname prints it
	// DecoyLogs is true when the owner of the host named logs of honeypots there.
	DecoyLogs bool
	// Jails are what a running fail2ban watches, and Ignored the addresses, networks and names that it never blocks.
	Jails, Ignored []string
	// Unread lists what the collector could not read, with the reason.
	Unread []UnreadItem
}

// UnreadItem is something the collector tried to read and could not.
type UnreadItem struct {
	// firewall, sshd, containers, container ports, accounts, sudoers, packages, proxy, dependencies, loaded, passwords and keys in files
	Section string
	What    string
	Reason  string
}

// needsRoot matches the error texts of commands that only root may run.
var needsRoot = regexp.MustCompile(`(?i)\broot\b|not permitted|permission denied|superuser|must be run as`)

// summarizeUnread returns one line per section and reason: "firewall: needs root (ufw status verbose,
// nft list ruleset)".
func summarizeUnread(items []UnreadItem) []string {
	type key struct{ section, reason string }
	what := map[key][]string{}
	var order []key
	for _, u := range items {
		k := key{u.Section, u.Reason}
		if needsRoot.MatchString(u.Reason) {
			k.reason = "needs root"
		}
		if _, seen := what[k]; !seen {
			order = append(order, k)
		}
		what[k] = appendUniqueString(what[k], u.What)
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, fmt.Sprintf("%s: %s (%s)", k.section, k.reason, strings.Join(what[k], ", ")))
	}
	return out
}

// oldCollector ends the unread part of a host whose installed script does not print a section yet.
const oldCollector = ": the collector installed on the host is older, run kyuu-target-init.sh again"

// noteOldCollector adds what the script installed on a host does not read to host.meta.
func noteOldCollector(facts []core.Fact, raw string) {
	if isWindowsCollectorOutput(raw) {
		return
	}
	var missing []string
	files := strings.Contains(raw, "===KYUU_SECTION:app_files===")
	if !files {
		missing = append(missing, core.AppFilesPart+oldCollector, core.WebServersPart+oldCollector)
	}
	if !strings.Contains(raw, "\ncollector=") && !strings.Contains(raw, "===KYUU_SECTION:services===") {
		missing = append(missing, "services, containers and sshd settings"+oldCollector)
	}
	if !strings.Contains(raw, "\nkernel=") {
		missing = append(missing, core.KernelPart+oldCollector)
	}
	if len(missing) == 0 {
		return
	}
	for i, f := range facts {
		if f.Kind == FactHostMeta {
			had, _ := f.Data[core.HostMetaUnread].([]string)
			f.Data[core.HostMetaUnread] = append(slices.Clone(had), missing...)
			if !files {
				f.Data[core.HostMetaFilesUncollected] = true
			}
			facts[i].ContentHash = core.ComputeContentHash(f.Kind, f.Key, f.Data)
		}
	}
}

// ServiceTable maps listening processes to their systemd units.
type ServiceTable struct {
	Read  bool
	Init  string // systemd, openrc, or "" for anything else
	Units map[int]ProcessUnit
	// Listen maps an address systemd listens on to the units behind it.
	Listen map[string]ListenUnit
	Paths  []string
	// Tools lists the programs the host has, of the ones fixes call: sudo, nft, docker, compose.
	Tools []string
	Redis []RedisConf
}

// ProcessUnit is the systemd unit and program of a process.
type ProcessUnit struct {
	Unit    string
	Exe     string
	Program string // script, archive or class that a runtime such as Java runs
}

// ListenUnit is a systemd socket unit and the service it starts.
type ListenUnit struct {
	Socket  string
	Service string
}

// RedisConf holds the settings of a Redis or Valkey configuration file that decide who may connect.
type RedisConf struct {
	Path          string
	Auth          bool
	ProtectedMode bool
	Port          int
	Bind          []string
}

// NetworkInfo holds the addresses of the host and the clients connected to it now.
type NetworkInfo struct {
	Interfaces []hostfw.Interface
	Uplinks    []string
	// Login is the address of the host that the collector logged in to, and Address the one it was given for that.
	// They differ when the provider translates the public address.
	Login   string
	Address string
	// NAT is the private address of the host that the internet reaches under a public one, with all its ports.
	NAT string
	// Clients maps a local TCP port to the connections from other addresses. ClientsRead is false where the host could
	// not list them.
	Clients     map[int][]ClientConn
	ClientsRead bool
}

// ClientConn is an established connection from another address.
type ClientConn struct {
	Local string // address of this host the client uses, or "" for a port that a container answers
	Peer  string
}

// has reports whether an address is one of the host itself.
func (n NetworkInfo) has(a netip.Addr) bool {
	return a.IsLoopback() || slices.ContainsFunc(n.Interfaces, func(i hostfw.Interface) bool {
		return slices.ContainsFunc(i.Prefixes, func(p netip.Prefix) bool { return p.Addr() == a })
	})
}

// SSHDSettings are the settings sshd applies.
type SSHDSettings struct {
	Values      map[string]string // lower-case key, as sshd -T prints it
	IncludeDir  bool              // sshd_config includes sshd_config.d
	MatchBlocks int               // -1 when nobody counted them
	MatchOpen   int               // their lines that can let a password in, -1 when nobody counted those
}

// AccountState is what the accounts section tells about an account.
type AccountState struct {
	Password  string // set, locked, empty
	ExpireDay string // days since 1970, or ""
	Expired   bool
	// Sudo holds the rules that apply to the account, in the order sudo reads them. nil when sudo did not say.
	Sudo []SudoerEntry
	// Programs run as the account now. Cron is true when cron jobs do, and Linger when its own services start with
	// the host.
	Programs []string
	Cron     bool
	Linger   bool
	// Session is the last login of any kind that the journal holds.
	Session time.Time
}

// PackageUpdates is what the host knows about newer versions of its packages.
type PackageUpdates struct {
	Lists   time.Time         // when the host fetched the lists of its package sources
	Offered map[string]string // newer source version by package
	Locked  []string          // patterns of the packages that dnf leaves alone
}

func parseLoaded(content string) map[string][]string {
	var loaded map[string][]string
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(line, "unread|") {
			continue
		}
		if loaded == nil {
			loaded = map[string][]string{}
		}
		for _, pkg := range f[1:] {
			loaded[pkg] = append(loaded[pkg], f[0])
		}
	}
	return loaded
}

func parsePackageUpdates(content string) PackageUpdates {
	u := PackageUpdates{Offered: map[string]string{}}
	for _, line := range strings.Split(content, "\n") {
		if at, ok := strings.CutPrefix(line, "lists="); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(at), 10, 64); err == nil && n > 0 {
				u.Lists = time.Unix(n, 0).UTC()
			}
			continue
		}
		switch f := strings.Split(strings.TrimRight(line, "\r"), "\t"); {
		case f[0] == "offer" && len(f) == 4:
			u.Offered[f[1]] = cmp.Or(f[3], f[2])
		case f[0] == "locked" && len(f) == 2:
			u.Locked = append(u.Locked, f[1])
		}
	}
	return u
}

// locks reports whether dnf leaves the package alone. A pattern names it with or without its version and architecture.
func (u PackageUpdates) locks(p PackageEntry) bool {
	epoch, version, ok := strings.Cut(p.Version, ":")
	if !ok {
		epoch, version = "0", p.Version
	}
	for _, pattern := range u.Locked {
		for _, name := range []string{
			p.Name, p.Name + "-" + version, p.Name + "-" + version + ".noarch",
			p.Name + "-" + epoch + ":" + version, p.Name + "-" + epoch + ":" + version + ".noarch",
		} {
			if match, _ := path.Match(pattern, name); match {
				return true
			}
		}
	}
	return false
}

func parseUnread(section, content string) []UnreadItem {
	var out []UnreadItem
	for _, line := range strings.Split(content, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "unread|")
		if !ok {
			continue
		}
		what, reason, _ := strings.Cut(rest, "|")
		out = append(out, UnreadItem{Section: section, What: what, Reason: reason})
	}
	return out
}

func parseServices(content string) ServiceTable {
	t := ServiceTable{Read: strings.TrimSpace(content) != "", Units: map[int]ProcessUnit{}, Listen: map[string]ListenUnit{}}
	for _, line := range strings.Split(content, "\n") {
		kv := parseFieldPairs(line)
		switch {
		case kv["init"] != "":
			t.Init = kv["init"]
		case kv["pid"] != "":
			pid, err := strconv.Atoi(kv["pid"])
			if err != nil {
				continue
			}
			u := ProcessUnit{Unit: kv["unit"], Exe: kv["exe"], Program: kv["program"]}
			if u.Unit == "none" || u.Unit == "init.scope" {
				u.Unit = ""
			}
			if u.Exe == "unknown" {
				u.Exe = ""
			}
			t.Units[pid] = u
		case kv["listen"] != "":
			t.Listen[strings.TrimPrefix(kv["listen"], "*")] = ListenUnit{Socket: kv["unit"], Service: kv["activates"]}
		case kv["path"] != "":
			t.Paths = append(t.Paths, kv["path"])
		case kv["tools"] != "":
			t.Tools = strings.Split(kv["tools"], ",")
		case kv["redis_conf"] != "":
			port, _ := strconv.Atoi(kv["port"])
			t.Redis = append(t.Redis, RedisConf{
				Path: kv["redis_conf"], Auth: kv["auth"] == "yes", ProtectedMode: kv["protected_mode"] != "no", Port: port,
				Bind: strings.FieldsFunc(kv["bind"], func(r rune) bool { return r == ',' }),
			})
		}
	}
	return t
}

func parseFieldPairs(line string) map[string]string {
	out := map[string]string{}
	for _, f := range strings.Split(line, " ") { // Fields has more blanks, and a name can hold those.
		if k, v, ok := strings.Cut(f, "="); ok {
			out[k] = v
		}
	}
	return out
}

func parseNetwork(content string) NetworkInfo {
	blocks := map[string][]string{}
	current := ""
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		// A connection over IPv6 begins and ends with a bracket as well.
		if strings.HasPrefix(trimmed, "[") && strings.Index(trimmed, "]") == len(trimmed)-1 {
			current = strings.Trim(trimmed, "[]")
			if blocks[current] == nil {
				blocks[current] = []string{}
			}
			continue
		}
		blocks[current] = append(blocks[current], line)
	}
	n := NetworkInfo{
		Interfaces: hostfw.ParseInterfaces(blocks[hostfw.CmdInterfaces]),
		Uplinks:    hostfw.ParseDefaultRoutes(append(blocks[hostfw.CmdDefaultRoutes], blocks["ip -6 route show default"]...)),
		Clients:    map[int][]ClientConn{},
	}
	for _, line := range blocks["login"] {
		if a, err := netip.ParseAddr(strings.TrimSpace(line)); err == nil {
			n.Login = a.Unmap().String()
		}
	}
	established, read := blocks["established"]
	n.ClientsRead = read
	for _, line := range established {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		local, _, port, ok := splitBindAddrPort(f[0])
		peer, err := netip.ParseAddr(strings.Trim(f[1], "[]"))
		if !ok || err != nil {
			continue
		}
		if peer = peer.Unmap(); n.has(peer) {
			continue
		}
		local = strings.TrimPrefix(local, "::ffff:")
		n.Clients[port] = append(n.Clients[port], ClientConn{Local: local, Peer: peer.String()})
	}
	return n
}

func parseSSHD(content string) *SSHDSettings {
	s := &SSHDSettings{Values: map[string]string{}, MatchBlocks: -1, MatchOpen: -1}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "", strings.HasPrefix(line, "["), strings.HasPrefix(line, "unread|"):
		case strings.HasPrefix(line, "include_dir="):
			s.IncludeDir = strings.HasSuffix(line, "=yes")
		case strings.HasPrefix(line, "match_open="):
			if n, err := strconv.Atoi(strings.TrimPrefix(line, "match_open=")); err == nil {
				s.MatchOpen = n
			}
		case strings.HasPrefix(line, "match_blocks="):
			if n, err := strconv.Atoi(strings.TrimPrefix(line, "match_blocks=")); err == nil {
				s.MatchBlocks = n
			}
		default:
			k, v, _ := strings.Cut(line, " ")
			k = strings.ToLower(k)
			if have, ok := s.Values[k]; ok {
				v = have + " " + v
			}
			s.Values[k] = v
		}
	}
	if len(s.Values) == 0 {
		return nil
	}
	return s
}

// data returns the Data of the host.sshd fact.
func (s *SSHDSettings) data() map[string]any {
	yes := func(key string) bool { return s.Values[key] == "yes" }
	var ports []int
	for _, p := range strings.Fields(s.Values["port"]) {
		if n, err := strconv.Atoi(p); err == nil {
			ports = append(ports, n)
		}
	}
	data := map[string]any{
		"ports":                ports,
		"empty_password":       yes("permitemptypasswords"),
		"challenge_response":   s.Values["challengeresponseauthentication"] != "",
		"pubkey_auth":          yes("pubkeyauthentication"),
		"root_login":           s.Values["permitrootlogin"],
		"authorized_keys_file": s.Values["authorizedkeysfile"],
		"include_dir":          s.IncludeDir,
	}
	// What was not read is left out: a rule must not take it for off.
	if s.Values["passwordauthentication"] != "" {
		// PAM asks for the password through keyboard-interactive too.
		data["password_auth"] = yes("passwordauthentication") || yes("kbdinteractiveauthentication") && yes("usepam")
	}
	if s.MatchBlocks >= 0 {
		data["match_blocks"] = s.MatchBlocks
	}
	if s.MatchOpen >= 0 {
		data["match_open"] = s.MatchOpen
	}
	for _, k := range []string{"listenaddress", "allowusers", "allowgroups", "denyusers", "denygroups", "authenticationmethods"} {
		if v := s.Values[k]; v != "" && v != "any" {
			data[k] = v
		}
	}
	return data
}

func (l *liveSections) parseAccounts(content string, today int) {
	l.Accounts = map[string]AccountState{}
	unasked := map[string]bool{} // accounts that sudo asks for no password unless a rule says so
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if parts := strings.Split(line, ":"); len(parts) == 3 && (parts[1] == "set" || parts[1] == "locked" || parts[1] == "empty") {
			a := l.Accounts[parts[0]]
			a.Password, a.ExpireDay = parts[1], parts[2]
			day, err := strconv.Atoi(parts[2])
			a.Expired = err == nil && day >= 0 && day < today
			l.Accounts[parts[0]] = a
			continue
		}
		kind, rest, _ := strings.Cut(line, "|")
		name, value, _ := strings.Cut(rest, "|")
		a := l.Accounts[name]
		switch kind {
		case "sudoers_d":
			l.SudoersDir = name == "last"
			continue
		case "sudo":
			if value == "!authenticate" {
				unasked[name] = true
			}
			a.Sudo = append(a.Sudo, parseSudoerRule("", name+" ALL="+value, unasked[name])...)
			if a.Sudo == nil {
				a.Sudo = []SudoerEntry{}
			}
		case "runs":
			a.Programs = append(a.Programs, value)
		case "cron":
			a.Cron = true
		case "linger":
			a.Linger = true
		case "session":
			if at, err := strconv.ParseInt(value, 10, 64); err == nil {
				a.Session = time.Unix(at, 0).UTC()
			}
		default:
			continue
		}
		l.Accounts[name] = a
	}
}

// parseContainers parses the containers section: one JSON object per container followed by its
// environment names, labels, flags, what it uses of its rights, and the relevant lines of its Compose files.
func parseContainers(content string) (entries []ContainerRuntimeEntry, read bool) {
	type record struct {
		doc      dockerContainerDoc
		engine   string
		env      []string
		flags    []string
		uses     []string
		known    []string
		programs []Program
		litellm  string // whether the settings file of LiteLLM has a master key, and its path
		service  string // the unit that makes the container, and its file
		clients  map[int][]string
		uid      int
		free     bool // from AppArmor and SELinux
	}
	type unset struct{ file, service, name string }
	byID := map[string]*record{}
	var order []string
	labels := map[string]map[string]string{}
	confines := map[string]bool{} // by engine
	var compose []ComposeLine
	shares := map[[2]string]bool{} // services that take settings from others or give them, by file
	var missing []unset
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "engine="):
			read = true
		case strings.HasPrefix(line, "confines "):
			confines[strings.TrimPrefix(line, "confines ")] = true
		case strings.HasPrefix(line, "{"):
			var d struct {
				Engine string
				dockerContainerDoc
			}
			if err := json.Unmarshal([]byte(line), &d); err != nil || d.ID == "" {
				continue
			}
			if _, dup := byID[d.ID]; dup {
				continue // docker is podman's compatibility command
			}
			byID[d.ID] = &record{doc: d.dockerContainerDoc, engine: d.Engine, clients: map[int][]string{}, uid: -1}
			order = append(order, d.ID)
		case strings.HasPrefix(line, "compose|"):
			parts := strings.SplitN(line, "|", 5)
			if len(parts) != 5 {
				continue
			}
			n, _ := strconv.Atoi(parts[2])
			compose = append(compose, ComposeLine{File: parts[1], Line: n, Service: parts[3], Text: parts[4]})
			if sharedSetting.MatchString(parts[4]) {
				shares[[2]string{parts[1], parts[3]}] = true
			}
		case strings.HasPrefix(line, "unset|"):
			if parts := strings.Split(line, "|"); len(parts) == 4 {
				missing = append(missing, unset{file: parts[1], service: parts[2], name: parts[3]})
			}
		default:
			kind, rest, _ := strings.Cut(line, " ")
			id, val, ok := strings.Cut(rest, " ")
			rec := byID[id]
			if !ok || rec == nil {
				continue
			}
			switch kind {
			case "uid":
				if n, err := strconv.Atoi(val); err == nil {
					rec.uid = n
				}
			case "user":
				uid, more, _ := strings.Cut(val, " ")
				gids, name, _ := strings.Cut(more, " ")
				if n, err := strconv.Atoi(uid); err == nil {
					rec.programs = append(rec.programs, Program{Name: name, UID: n, GIDs: parseGIDs(gids)})
				}
			case "known":
				rec.known = appendUniqueString(rec.known, val)
			case "env":
				rec.env = append(rec.env, val)
			case "arg":
				rec.flags = appendUniqueString(rec.flags, val)
			case "uses":
				rec.uses = append(rec.uses, val)
			case "clients":
				port, peers, _ := strings.Cut(val, " ")
				if n, err := strconv.Atoi(port); err == nil {
					rec.clients[n] = strings.Fields(peers)
				}
			case "litellm":
				rec.litellm = val
			case "service":
				rec.service = val
			case "opt":
				rec.free = rec.free || val == "unconfined"
			case "label":
				if k, v, ok := strings.Cut(val, "="); ok {
					if labels[id] == nil {
						labels[id] = map[string]string{}
					}
					labels[id][k] = v
				}
			}
		}
	}
	for _, id := range order {
		rec := byID[id]
		if rec.doc.Config != nil {
			rec.doc.Config.Labels = labels[id]
			for _, e := range rec.env {
				if !strings.Contains(e, "=") {
					e += "=set"
				}
				rec.doc.Config.Env = append(rec.doc.Config.Env, e)
			}
		}
		c := convertDockerDocToRuntime(rec.doc)
		c.ID, c.Engine, c.Confined = id, rec.engine, confines[rec.engine] && !rec.free
		c.Routed = slices.ContainsFunc(extractTraefikRoutesFromLabels(labels[id], c.Name), func(r ProxyRouteEntry) bool { return r.Public })
		c.ComposeService = labels[id]["com.docker.compose.service"]
		c.ComposeProject = labels[id]["com.docker.compose.project"]
		c.ComposeDir = labels[id]["com.docker.compose.project.working_dir"]
		comma := func(r rune) bool { return r == ',' }
		c.ComposeFiles = strings.FieldsFunc(labels[id]["com.docker.compose.project.config_files"], comma)
		c.EnvFiles = strings.FieldsFunc(labels[id]["com.docker.compose.project.environment_file"], comma)
		c.ServiceUnit, c.ServiceFile, _ = strings.Cut(rec.service, " ")
		c.Uses, c.Clients = rec.uses, rec.clients
		if rec.uid >= 0 {
			c.RunningAsRoot = rec.uid == 0
			c.UIDKnown = true
		}
		c.Programs, c.KnownValues = rec.programs, rec.known
		if rec.uid > 0 {
			c.UIDs = []int{rec.uid}
		}
		for _, p := range rec.programs {
			if !slices.Contains(c.UIDs, p.UID) {
				c.UIDs = append(c.UIDs, p.UID)
			}
		}
		for _, m := range rec.doc.Mounts {
			if m.Type == "bind" {
				c.Mounts = append(c.Mounts, ContainerMount{Source: m.Source, Destination: m.Destination})
			}
		}
		if c.AIConfig != nil && rec.litellm != "" {
			key, file, _ := strings.Cut(rec.litellm, " ")
			env := cmp.Or(c.AIConfig["MASTER_KEY"], "none")
			switch {
			case key == "none", key == "env", key == "unread" && env == "default":
				key = env
			case key == "default":
				key, c.AISettingsFile = "default_in_file", c.outside(file)
			}
			c.AIConfig["MASTER_KEY"] = key
		}
		for _, e := range rec.env {
			name, _, _ := strings.Cut(e, "=")
			c.EnvNames = appendUniqueString(c.EnvNames, name)
			if strings.Contains(e, "=") {
				c.Settings = append(c.Settings, e)
			}
		}
		sort.Strings(c.EnvNames)
		c.Flags = rec.flags
		for _, l := range compose {
			if (l.Service == c.ComposeService || l.Service == "" || shares[[2]string{l.File, l.Service}]) && slices.Contains(c.ComposeFiles, l.File) {
				c.ComposeLines = append(c.ComposeLines, l)
			}
		}
		for _, u := range missing {
			if (u.service == c.ComposeService || u.service == "") && slices.Contains(c.ComposeFiles, u.file) {
				c.ComposeUnset = appendUniqueString(c.ComposeUnset, u.name)
			}
		}
		entries = append(entries, c)
	}
	return entries, read
}

// SwarmService is a service of the swarm the host is a member of. Every member answers on its published ports, and no
// container shows them.
type SwarmService struct {
	Name, Image string
	Ports       []publishedPort
}

// parseSwarm parses the services of a swarm: swarm NAME IMAGE *:8080->80/tcp, *:8443-8444->443-444/tcp
func parseSwarm(content string) []SwarmService {
	var out []SwarmService
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "swarm" {
			continue
		}
		svc := SwarmService{Name: f[1], Image: f[2]}
		for _, ports := range f[3:] {
			ports = strings.TrimSuffix(ports, ",")
			proto := ports[strings.LastIndex(ports, "/")+1:]
			for _, p := range core.PublishedPorts([]string{ports}) {
				svc.Ports = append(svc.Ports, publishedPort{HostIP: "0.0.0.0", HostPort: p.Host, ContainerPort: p.Container, Proto: proto})
			}
		}
		out = append(out, svc)
	}
	return out
}

// sharedSetting is a line of a Compose file with extends, an anchor or an alias.
var sharedSetting = regexp.MustCompile(`^ *extends *:|[:[,-] *[&*][A-Za-z0-9_.-]`)

// ComposeLine is a line of a Compose file with its indentation, without comments and values of variables.
type ComposeLine struct {
	File    string
	Line    int
	Service string
	Text    string
}

// publishedPort is one port a container publishes on the host.
type publishedPort struct {
	HostIP        string
	HostPort      int
	ContainerPort int
	Proto         string
}

func (c ContainerRuntimeEntry) publishedPorts() []publishedPort {
	var out []publishedPort
	for _, p := range c.Ports {
		host, inner, ok := strings.Cut(p, "->")
		if !ok {
			continue
		}
		ip, _, hostPort, ok := splitBindAddrPort(host)
		if !ok {
			continue
		}
		innerPort, proto, _ := strings.Cut(inner, "/")
		cp, err := strconv.Atoi(innerPort)
		if err != nil {
			continue
		}
		if proto == "" {
			proto = "tcp"
		}
		out = append(out, publishedPort{HostIP: ip, HostPort: hostPort, ContainerPort: cp, Proto: proto})
	}
	return out
}

// linkLiveSockets adds to every socket the unit, container and connected clients behind it, and adds
// the published container ports that have no listening process (Docker with userland-proxy off). It notes the ports
// of containers that no engine listed.
func linkLiveSockets(sockets []SocketEntry, live *liveSections) []SocketEntry {
	type portKey struct {
		proto string
		port  int
	}
	type target struct {
		publishedPort
		container ContainerRuntimeEntry
	}
	var targets []target
	for _, c := range live.Containers {
		for _, p := range c.publishedPorts() {
			targets = append(targets, target{p, c})
		}
	}
	for _, svc := range live.Swarm {
		c := ContainerRuntimeEntry{Name: svc.Name, Image: svc.Image}
		for _, task := range live.Containers {
			if strings.HasPrefix(task.Name, svc.Name+".") {
				c = task
				c.Clients = nil // the swarm puts addresses of its own in place of theirs
			}
		}
		c.OwnConfig = true // the swarm hands out files that its containers do not list
		for _, p := range svc.Ports {
			targets = append(targets, target{p, c})
		}
	}
	published := map[portKey]target{}
	for _, t := range targets {
		published[portKey{t.Proto, t.HostPort}] = t
	}
	// Docker holds published ports itself where docker-proxy is turned off, and in older versions those of its swarm.
	docker, _ := core.ServiceNamed("docker-api")
	unseen := live.containersUnread() || slices.ContainsFunc(sockets, func(s SocketEntry) bool { return s.Process == "dockerd" && s.Port == 7946 })
	listed := map[portKey]bool{}
	for i := range sockets {
		s := &sockets[i]
		to, isPublished := published[portKey{s.Proto, s.Port}]
		if own := slices.Contains(docker.Ports, s.Port) || slices.Contains(docker.Public, s.Port); s.Process == "dockerd" && (isPublished || unseen && !own) {
			s.Process, s.Service = "docker-proxy", ""
		}
		s.Published = s.Process == "docker-proxy"
		listed[portKey{s.Proto, s.Port}] = true
		u := live.Services.Units[s.PID]
		s.Unit, s.Exe, s.Program = u.Unit, u.Exe, cmp.Or(u.Program, s.Program)
		if l, ok := live.Services.listenUnit(s.BindAddress, s.Port); ok {
			s.SocketUnit = l.Socket
			if s.Unit == "" {
				s.Unit = l.Service
			}
			if s.Process == "systemd" || s.Process == "" {
				s.Process = strings.TrimSuffix(l.Service, ".service")
				if s.Process == "ssh" {
					s.Process = "sshd"
				}
			}
		}
		identifyService(s, "")
		if isPublished && (s.Process == "" || core.ContainerProcess(s.Process)) {
			s.Published, s.ContainerPort = !core.RelayProcess(s.Process), to.ContainerPort
			attachContainer(s, to.container)
		} else if id := containerIDFromUnit(s.Unit); id != "" {
			for _, c := range live.Containers {
				if strings.HasPrefix(c.ID, id) || strings.HasPrefix(id, c.ID) {
					attachContainer(s, c)
				}
			}
		}
		s.Clients, s.ClientsRead = live.clientsOf(*s, to.container)
		s.BehindNAT = live.Network.translates(*s)
		if s.Container == "" && !s.HasAuthInfo {
			for _, r := range live.Services.Redis {
				if r.Port == s.Port && s.Service != "" && strings.Contains(r.Path, s.Service) {
					s.HasAuthInfo, s.AuthEnabled, s.ConfigPath = true, r.Auth, r.Path
				}
			}
		}
	}
	for _, t := range targets {
		if listed[portKey{t.Proto, t.HostPort}] {
			continue
		}
		s := SocketEntry{Proto: t.Proto, BindAddress: t.HostIP, Port: t.HostPort, Published: true, ContainerPort: t.ContainerPort}
		attachContainer(&s, t.container)
		s.Clients, s.ClientsRead = live.clientsOf(s, t.container)
		s.BehindNAT = live.Network.translates(s)
		sockets = append(sockets, s)
	}
	for _, s := range sockets {
		if s.Container == "" && core.ContainerProcess(s.Process) && !IsLoopbackBind(s.BindAddress) {
			live.Unread = append(live.Unread, UnreadItem{Section: "container ports", What: fmt.Sprintf("%d/%s", s.Port, s.Proto), Reason: "the containers behind them are not visible"})
		}
	}
	return sockets
}

// clientsOf returns who is connected to a socket, and whether the audit could see that. The kernel passes the visitors of
// a published port on to the container behind it.
func (l *liveSections) clientsOf(s SocketEntry, behind ContainerRuntimeEntry) (clients []ClientConn, read bool) {
	if s.Proto != "tcp" {
		return nil, false
	}
	for _, c := range l.Network.Clients[s.Port] {
		if IsWildcardBind(s.BindAddress) || s.BindAddress == c.Local {
			clients = append(clients, c)
		}
	}
	if !s.Published {
		return clients, l.Network.ClientsRead
	}
	inside, read := behind.Clients[s.ContainerPort]
	for _, a := range inside {
		if peer, err := netip.ParseAddr(a); err == nil && !l.Network.has(peer.Unmap()) {
			clients = append(clients, ClientConn{Peer: peer.Unmap().String()})
		}
	}
	return clients, read
}

// containersUnread reports whether a container engine could not be asked for its containers.
func (l *liveSections) containersUnread() bool {
	return !l.ContainersRead || slices.ContainsFunc(l.Unread, func(u UnreadItem) bool { return u.Section == "containers" })
}

// containerIDFromUnit returns the container ID in a cgroup name such as docker-<id>.scope.
func containerIDFromUnit(unit string) string {
	id := strings.TrimSuffix(unit, ".scope")
	for _, p := range []string{"docker-", "libpod-conmon-", "libpod-", "cri-containerd-"} {
		id = strings.TrimPrefix(id, p)
	}
	if len(id) == 64 && strings.Trim(id, "0123456789abcdef") == "" {
		return id
	}
	return ""
}

// loginName matches the names of variables that can bring a login, or further arguments and settings.
var loginName = regexp.MustCompile(`(?i)auth|pass|user|acl|sasl|jaas|secur|cred|secret|conf|args|extra`)

// attachContainer adds the container behind a socket, the service it runs, and whether that asks for a login.
func attachContainer(s *SocketEntry, c ContainerRuntimeEntry) {
	s.Container = c.Name
	identifyService(s, c.Image)
	svc, ok := core.ServiceForImage(c.Image)
	if !ok {
		return
	}
	version := core.ImageVersion(c.Image)
	if asks, known := svc.LoginFrom(slices.Concat(c.Flags, c.EnvNames, c.Settings)); known {
		s.HasAuthInfo, s.AuthEnabled = true, asks
	} else if svc.LoginShows(version) && !c.OwnConfig && len(c.Flags) == 0 && !slices.ContainsFunc(c.EnvNames, loginName.MatchString) {
		s.HasAuthInfo, s.AuthEnabled = true, svc.AsksLogin(version)
	}
}

func (t ServiceTable) listenUnit(bind string, port int) (ListenUnit, bool) {
	for _, host := range []string{bind, "[" + bind + "]", "0.0.0.0", "[::]", ""} {
		if l, ok := t.Listen[fmt.Sprintf("%s:%d", host, port)]; ok {
			return l, true
		}
	}
	return ListenUnit{}, false
}

// parseLiveSections parses the sections of the running system. ok is false for the output of a
// collector that does not print them.
func parseLiveSections(sections map[string]string, today int) liveSections {
	meta := parseKeyValueLines(sections["META"])
	live := liveSections{
		Services: parseServices(sections["services"]),
		Network:  parseNetwork(sections["network"]),
		SSHD:     parseSSHD(sections["sshd"]),
		Tunnels:  ParseTunnels(sections["tunnels"]),
		Firewall: hostfw.Parse(sections["firewall"]),
		Loaded:   parseLoaded(sections["loaded"]),
		Updates:  parsePackageUpdates(sections["updates"]),
		Kernel:   meta["kernel"],
	}
	live.DecoyLogs = meta["decoy_logs"] == "yes"
	live.parseAccounts(sections["accounts"], today)
	for line := range strings.Lines(sections["fail2ban"]) {
		switch kind, value, _ := strings.Cut(strings.TrimSpace(line), "|"); kind {
		case "jail":
			live.Jails = append(live.Jails, value)
		case "ignore":
			live.Ignored = append(live.Ignored, value)
		}
	}
	live.Containers, live.ContainersRead = parseContainers(sections["containers"])
	live.Swarm = parseSwarm(sections["containers"])
	live.Sockets, live.SocketsRead = parseListeningSockets(sections["listening_sockets"])
	live.Firewall.SetInterfaces(live.Network.Interfaces, live.Network.Uplinks)
	live.AppFiles, _ = credfile.ParseRecords(sections[credfile.AppSectionName])
	live.Links = parseLinks(sections[credfile.AppSectionName])
	live.followMounts()
	programs, seen := sections["programs"]
	live.Programs, live.ProgramsRead = parsePrograms(programs), seen && len(parseUnread("programs", programs)) == 0
	live.WebServers, live.Sites = website.Parse(sections["websites"]), map[string][]map[string]any{}
	for _, s := range live.WebServers {
		if box := live.container(s.Container); box != nil {
			s.Outside = box.outside
		}
	}
	for _, f := range live.AppFiles {
		live.Sites[f.Path] = live.sitesOf(f)
	}
	for _, name := range []string{"sudoers", "firewall", "sshd", "containers", "accounts", "loaded"} {
		live.Unread = append(live.Unread, parseUnread(name, sections[name])...)
	}
	live.Unread = append(live.Unread, parseUnread("accounts", sections["authorized_keys"])...)
	live.Unread = append(live.Unread, live.unreadAppFiles(sections)...)
	live.readWebServers(sections)
	return live
}

func isPrivateAddress(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.IsPrivate()
}

func isPublicAddress(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !IsTailscaleIP(address)
}

// natAddress returns the private address of the host to which its provider translates a public one with all its ports, as
// cloud servers have it, or "". The login of the audit shows it: it went to an address that no interface has, or to a
// name and came from a public address.
func (l *liveSections) natAddress(target core.TargetConfig) string {
	n, port := l.Network, cmp.Or(target.SSHPort, 22)
	if n.Login != "" && !slices.ContainsFunc(l.Sockets, func(s SocketEntry) bool { return s.Proto == "tcp" && s.Port == port }) {
		return "" // the login came through a port of its own, and the others are closed
	}
	public := isPublicAddress(target.Host) || isPublicAddress(target.PublicIP)
	if _, err := netip.ParseAddr(target.Host); err != nil && target.Host != "" {
		public = public || slices.ContainsFunc(n.Clients[port], func(c ClientConn) bool { return c.Local == n.Login && isPublicAddress(c.Peer) })
	}
	address := n.Login
	for _, i := range n.Interfaces {
		for _, p := range i.Prefixes {
			if address == "" && slices.Contains(n.Uplinks, i.Name) && p.Addr().Is4() {
				address = p.Addr().String()
			}
		}
	}
	if !public || !isPrivateAddress(address) {
		return ""
	}
	return address
}

// translates reports whether the internet reaches the private address of a socket. A visitor shows it for the port he is
// connected to and no other one: a router at home forwards single ports.
func (n NetworkInfo) translates(s SocketEntry) bool {
	return isPrivateAddress(s.BindAddress) && (s.BindAddress == n.NAT || slices.ContainsFunc(s.Clients, func(c ClientConn) bool { return isPublicAddress(c.Peer) }))
}

// firewallUnread reports whether the packet filter of a host that has one could not be read.
func (l *liveSections) firewallUnread() bool {
	if l.Firewall.Known() {
		return false
	}
	for _, u := range l.Unread {
		if u.Section == "firewall" {
			return true
		}
	}
	return false
}

func buildFirewallFactData(fw *hostfw.Ruleset, unread bool) map[string]any {
	data := map[string]any{
		"known":   fw.Known(),
		"manager": fw.Manager(),
		"unread":  unread,
	}
	if fw.UFW != nil {
		data["ufw_active"] = fw.UFW.Active
		data["default_allow_incoming"] = fw.UFW.DefaultAllowIn
		rules := make([]string, 0, len(fw.UFW.Rules))
		for _, r := range fw.UFW.Rules {
			if !r.V6 && r.Direction == "in" {
				rules = append(rules, r.Spec())
			}
		}
		data["ufw_rules"] = rules
	}
	if tables := fw.Tables("kyuu_"); len(tables) > 0 {
		data["kyuu_tables"] = tables
	}
	return data
}

// socketFirewall fills the firewall fields of a socket.
func socketFirewall(s *SocketEntry, fw *hostfw.Ruleset, uplinks []string) {
	if IsLoopbackBind(s.BindAddress) || IsTailscaleIP(s.BindAddress) || strings.HasPrefix(s.Interface, "tailscale") || strings.HasPrefix(s.Interface, "wg") {
		s.FirewallAllowed = false
		return
	}
	addr, _ := netip.ParseAddr(s.BindAddress)
	s.PrivateClosed = addr.IsPrivate() && !fw.PortFromNetwork(s.Proto, s.Port, addr).Open
	ask := fw.Port
	if s.Published || s.Process == "docker-proxy" {
		ask = fw.PublishedPort
	}
	v := ask(s.Proto, s.Port, addr)
	s.FirewallAllowed = v.Open
	s.FirewallRule = v.Rule
	s.FirewallLimited = v.LimitedTo
	s.FirewallCertain = v.Certain
	s.DNAT = v.DNAT
	if u := fw.UFW; u != nil && u.Active {
		for _, r := range u.RulesFor(s.Proto, s.Port) {
			s.FirewallSpecs = append(s.FirewallSpecs, "ufw "+r.Spec())
		}
	}
	if z := fw.Firewalld.PublicZone(uplinks...); z != nil {
		s.FirewallSpecs = append(s.FirewallSpecs, z.SpecsFor(s.Proto, s.Port)...)
	}
}

// enrich links the sockets with packages, tunnels, units, containers and the firewall, and the packages with the
// services that run them and with newer versions.
func (l *liveSections) enrich(packages []PackageEntry, tunnels []TunnelEntry, ipToIface map[string]string) ([]SocketEntry, []PackageEntry) {
	for i := range packages {
		p := &packages[i]
		p.Services = l.Loaded[p.Name]
		p.Offered = l.Updates.Offered[p.Name]
		p.Held = p.Held || p.Manager == "rpm" && l.Updates.locks(*p)
	}
	return EnrichSocketsAndPackages(linkLiveSockets(l.Sockets, l), packages, tunnels, l.Firewall, l.Network.Uplinks, ipToIface)
}

// addLogins puts the logins of the journal into last when they are later.
func (l *liveSections) addLogins(last *LastlogSummary) {
	for name, a := range l.Accounts {
		if a.Session.After(last.LastLoginByUser[name]) {
			last.LastLoginByUser[name] = a.Session
		}
	}
}

// describeAccount adds to the host.user fact how the account can log in, what sudo lets it do, and what uses it.
// rules are those of the sudoers files.
func (l *liveSections) describeAccount(f *core.Fact, username string, groups []string, rules []SudoerEntry) {
	a, known := l.Accounts[username]
	all, free := SudoRights(username, groups, rules)
	if free != nil && free.File != "" {
		f.Data["sudoers_file"] = free.File
	}
	if a.Sudo != nil {
		all, free = SudoRights(username, groups, a.Sudo)
	}
	f.Data["nopasswd"] = free != nil
	if all || a.Sudo != nil {
		f.Data["sudo_all"] = all
	}
	if known && a.Password != "" {
		f.Data["has_password"] = a.Password == "set"
		if a.Password == "empty" {
			f.Data["empty_password"] = true
		}
		if a.ExpireDay != "" {
			f.Data["expire_day"] = a.ExpireDay
		}
		if a.Expired {
			f.Data["expired"] = true
		}
	}
	if len(a.Programs) > 0 {
		f.Data["programs"] = a.Programs
	}
	if a.Cron {
		f.Data["cron_jobs"] = true
	}
	if a.Linger {
		f.Data["user_services"] = true
	}
	f.ContentHash = core.ComputeContentHash(f.Kind, f.Key, f.Data)
}

func daysSinceEpoch(t time.Time) int { return int(t.Unix() / 86400) }

// readRecordedSections reads the sections of a recorded host from the files under network/.
func readRecordedSections(files *hostFiles) map[string]string {
	sections := map[string]string{}
	for section, names := range map[string][]string{
		"listening_sockets": {"listening_sockets.txt"},
		"services":          {"services.txt"},
		"loaded":            {"loaded.txt"},
		"updates":           {"updates.txt"},
		"firewall":          {"ufw_status.txt", "iptables.txt", "firewall.txt"},
		"network":           {"network.txt"},
		"sshd":              {"sshd.txt"},
		"containers":        {"containers.txt"},
		"accounts":          {"accounts.txt"},
		"fail2ban":          {"fail2ban.txt"},
		"tunnels":           {"tunnels.txt"},
	} {
		for _, name := range names {
			if raw, err := files.read(section, filepath.Join(files.root, "network", name)); err == nil && raw != "" {
				sections[section] = raw
				break
			}
		}
	}
	return sections
}

// readRunningSystem runs the collector on this machine and returns its sections, as splitCollectorSections does. The
// error says why they are missing.
func readRunningSystem(ctx context.Context, runner CommandRunner) (map[string]string, []UnreadItem, error) {
	out, err := runner(ctx, liveCommand[0], liveCommand[1:]...)
	if err != nil {
		return nil, nil, err
	}
	if !strings.Contains(string(out), "===KYUU_META===") {
		return nil, nil, ErrMalformedCollectorOutput
	}
	sections, odd := splitCollectorSections(string(out))
	return sections, odd, nil
}
