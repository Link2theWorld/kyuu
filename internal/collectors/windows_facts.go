package collectors

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Windows fact kinds. Hosts, users, sockets, packages and credential files reuse the
// existing kinds (host.meta, host.user, host.socket, host.package, secret.credential_file)
// so the Linux rules apply unchanged.
const (
	FactWindowsFirewallProfile = "windows.firewall_profile"
	FactWindowsFirewallRule    = "windows.firewall_rule"
	FactWindowsRDP             = "windows.rdp"
	FactWindowsSMB             = "windows.smb"
	FactWindowsWinRM           = "windows.winrm"
	FactWindowsDefender        = "windows.defender"
	FactWindowsService         = "windows.service"
	FactWindowsScheduledTask   = "windows.scheduled_task"
	FactWindowsLocalGroup      = "windows.local_group"
	FactWindowsCollection      = "windows.collection"

	// WindowsPackageManager is the host.package manager of Windows Uninstall entries.
	WindowsPackageManager = "windows"
	// PlatformWindows is the "platform" value set on Windows host.meta facts.
	PlatformWindows = core.PlatformWindows

	winMaxFirewallRuleFacts = 500
	winMaxServiceFacts      = 1000
	winMaxTaskFacts         = 1000
	winMaxPackageFacts      = 4000
)

type winUser struct {
	name     string
	sid      string
	enabled  bool
	lastLog  string
	blankPW  bool
	pwSet    string
	source   string
	profile  string
	groupSID []string
}

type winMember struct {
	groupSID string
	name     string
	sid      string
	class    string
	source   string
}

type winService struct {
	name, display, startMode, state, runAs, runAsSID string
	delayed                                          bool
	pid                                              int
	command, exe, payload                            string
	quoted                                           bool
	existsRaw                                        string
	plant                                            []string
}

type winFactBuilder struct {
	cid         string
	target      core.TargetConfig
	targetID    string
	hostname    string
	collectedAt time.Time
	snap        *windowsSnapshot
	meta        map[string]string
	machineSID  string
	elevated    bool
	users       []winUser
	userBySID   map[string]*winUser
	userByName  map[string]*winUser
	members     []winMember
	adminSIDs   map[string]bool
	services    []winService
	svcState    map[string]string
	acls        map[string]*winACL
	firewall    winFirewall
	facts       []core.Fact
}

// parseWindowsCollectorOutput converts kyuu-windows/1 output into facts.
func parseWindowsCollectorOutput(cid string, target core.TargetConfig, raw string) ([]core.Fact, error) {
	snap, err := parseWindowsOutput(raw)
	if err != nil {
		return nil, err
	}
	b := newWinFactBuilder(cid, target, snap)
	return b.build(), nil
}

func newWinFactBuilder(cid string, target core.TargetConfig, snap *windowsSnapshot) *winFactBuilder {
	b := &winFactBuilder{
		cid:        cid,
		target:     target,
		snap:       snap,
		meta:       snap.meta,
		userBySID:  make(map[string]*winUser),
		userByName: make(map[string]*winUser),
		adminSIDs:  make(map[string]bool),
		svcState:   make(map[string]string),
		acls:       make(map[string]*winACL),
	}
	b.hostname = cleanWindowsText(snap.meta["host"], 128)
	b.targetID = strings.TrimSpace(target.ID)
	if b.targetID == "" {
		b.targetID = b.hostname
	}
	if b.hostname == "" {
		b.hostname = b.targetID
	}
	b.collectedAt = time.Now().UTC()
	if ts, ok := parseFlexibleTimestamp(snap.meta["collected_at"]); ok {
		b.collectedAt = ts
	}
	b.machineSID = normalizeSID(snap.meta["machine_sid"])
	b.elevated, _ = winBool(snap.meta["elevated"])
	b.loadUsers()
	b.loadServices()
	b.loadACLs()
	b.firewall = parseWinFirewall(snap.section(WinSectionFirewall), snap.section(WinSectionNetwork), b.svcState, snap.meta)
	return b
}

func (b *winFactBuilder) add(kind, key string, data map[string]any) {
	b.facts = append(b.facts, stampFact(core.NewFact(b.cid, b.targetID, kind, key, data), b.collectedAt))
}

func (b *winFactBuilder) build() []core.Fact {
	b.buildHostMeta()
	b.buildUsers()
	sockets := b.buildSockets()
	b.buildPackages(sockets)
	b.buildNetwork()
	b.buildFirewall()
	b.buildRDP(sockets)
	b.buildSMB(sockets)
	b.buildWinRM(sockets)
	b.buildDefender()
	b.buildServices()
	b.buildTasks()
	b.facts = append(b.facts, b.buildCredentialFiles()...)
	b.buildWebFiles()
	b.buildCollection()
	return b.facts
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

func (b *winFactBuilder) loadUsers() {
	sec := b.snap.section(WinSectionUsers)
	for _, r := range sec.recs("member") {
		m := winMember{
			groupSID: normalizeSID(r.f(0)),
			name:     cleanWindowsText(r.f(1), 128),
			sid:      normalizeSID(r.f(2)),
			class:    cleanToken(r.f(3), 16),
			source:   cleanToken(r.f(4), 24),
		}
		if m.groupSID == "" || (m.sid == "" && m.name == "") {
			continue
		}
		b.members = append(b.members, m)
		if m.groupSID == sidAdministrators && m.sid != "" {
			b.adminSIDs[m.sid] = true
		}
	}
	for _, r := range sec.recs("user") {
		u := winUser{
			name:    cleanWindowsText(r.f(0), 64),
			sid:     normalizeSID(r.f(1)),
			lastLog: strings.TrimSpace(r.f(3)),
			pwSet:   strings.TrimSpace(r.f(5)),
			source:  cleanToken(r.f(6), 24),
			profile: cleanWindowsText(r.f(7), winMaxPathRunes),
		}
		u.enabled, _ = winBool(r.f(2))
		if req, ok := winBool(r.f(4)); ok {
			u.blankPW = !req
		}
		if u.name == "" || b.userByName[strings.ToLower(u.name)] != nil {
			continue
		}
		for _, m := range b.members {
			if m.sid != "" && m.sid == u.sid {
				u.groupSID = append(u.groupSID, m.groupSID)
			}
		}
		b.users = append(b.users, u)
	}
	sort.SliceStable(b.users, func(i, j int) bool { return b.users[i].name < b.users[j].name })
	for i := range b.users {
		u := &b.users[i]
		b.userByName[strings.ToLower(u.name)] = u
		if u.sid != "" {
			b.userBySID[u.sid] = u
		}
	}
}

func (b *winFactBuilder) loadServices() {
	seen := make(map[string]bool)
	for _, r := range b.snap.section(WinSectionServices).recs("svc") {
		name := cleanWindowsText(r.f(0), 128)
		lname := strings.ToLower(name)
		if name == "" || seen[lname] {
			continue
		}
		seen[lname] = true
		s := winService{
			name:      name,
			display:   cleanWindowsText(r.f(1), 256),
			startMode: cleanToken(r.f(2), 16),
			state:     cleanToken(r.f(3), 24),
			runAs:     cleanWindowsText(r.f(5), 128),
			runAsSID:  winAccountSID(r.f(5), r.f(6)),
			command:   redactWinCommandLine(r.f(8)),
			exe:       cleanWindowsText(r.f(9), winMaxPathRunes),
			payload:   cleanWindowsText(r.f(12), winMaxPathRunes),
			plant:     winList(r.f(13), 8, winMaxPathRunes),
		}
		s.delayed, _ = winBool(r.f(4))
		s.pid, _ = winInt(r.f(7))
		s.quoted, _ = winBool(r.f(10))
		s.existsRaw = strings.TrimSpace(r.f(11))
		b.services = append(b.services, s)
		b.svcState[lname] = s.state
	}
	sort.SliceStable(b.services, func(i, j int) bool {
		return strings.ToLower(b.services[i].name) < strings.ToLower(b.services[j].name)
	})
}

func (b *winFactBuilder) loadACLs() {
	for _, r := range b.snap.section(WinSectionACL).recs("acl") {
		p := cleanWindowsText(r.f(0), winMaxPathRunes)
		if p == "" {
			continue
		}
		key := winPathKey(p)
		if _, dup := b.acls[key]; dup {
			continue
		}
		b.acls[key] = &winACL{
			path:  p,
			kind:  cleanToken(r.f(1), 16),
			state: cleanToken(r.f(2), 16),
			owner: normalizeSID(r.f(3)),
			aces:  parseWinACEs(r.f(4)),
		}
	}
}

func winPathKey(p string) string {
	return strings.TrimRight(strings.ToLower(strings.ReplaceAll(p, "/", `\`)), `\`)
}

// winAccountSID returns the SID of a service or task account: the collected SID when
// valid, otherwise the well-known SID of the account name.
func winAccountSID(name, sid string) string {
	if s := normalizeSID(sid); s != "" {
		return s
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "localsystem", "system", `nt authority\system`:
		return sidLocalSystem
	case "localservice", `nt authority\localservice`, `nt authority\local service`:
		return sidLocalService
	case "networkservice", `nt authority\networkservice`, `nt authority\network service`:
		return sidNetworkService
	}
	return ""
}

// ---------------------------------------------------------------------------
// host.meta, host.user, windows.local_group
// ---------------------------------------------------------------------------

func (b *winFactBuilder) buildHostMeta() {
	m := b.meta
	productType := ""
	switch strings.TrimSpace(m["product_type"]) {
	case "1":
		productType = "workstation"
	case "2":
		productType = "domain_controller"
	case "3":
		productType = "server"
	}
	data := map[string]any{
		"host_id":              b.targetID,
		"hostname":             b.hostname,
		"public_ip":            b.target.PublicIP,
		"os_id":                core.PlatformWindows,
		"os_version":           cleanVersion(m["os_version"]),
		"ecosystem":            "",
		"login_history_days":   nil,
		"earliest_observed_at": "",
		"platform":             core.PlatformWindows,
		"os_name":              cleanWindowsText(m["os_name"], 128),
		"os_build":             cleanVersion(m["os_build"]),
		"os_edition":           cleanWindowsText(m["os_edition"], 64),
		"os_display_version":   cleanWindowsText(m["os_display_version"], 32),
		"product_type":         productType,
		"domain":               cleanWindowsText(m["domain"], 128),
	}
	if joined, ok := winBool(m["domain_joined"]); ok {
		data["domain_joined"] = joined
	}
	b.add(FactHostMeta, b.targetID, data)
}

// cleanVersion keeps version characters ([0-9A-Za-z.+_-]) up to 64 bytes.
func cleanVersion(s string) string {
	var out strings.Builder
	for _, c := range strings.TrimSpace(s) {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == '+' || c == '_' {
			out.WriteRune(c)
			if out.Len() >= 64 {
				break
			}
		}
	}
	return out.String()
}

func winGroupName(sid string) string {
	if n, ok := winSIDNames[sid]; ok {
		return n
	}
	return sid
}

func (b *winFactBuilder) buildUsers() {
	for _, u := range b.users {
		groups := make([]string, 0, len(u.groupSID))
		for _, g := range u.groupSID {
			groups = append(groups, winGroupName(g))
		}
		sort.Strings(groups)
		var lastLogin any
		var inactive any
		if ts, ok := parseFlexibleTimestamp(u.lastLog); ok {
			lastLogin = ts.UTC().Format(time.RFC3339)
			days := int(b.collectedAt.Sub(ts).Hours() / 24)
			if days < 0 {
				days = 0
			}
			inactive = days
		}
		uid := localRID(u.sid, b.machineSID)
		data := map[string]any{
			"username":            u.name,
			"uid":                 uid,
			"gid":                 -1,
			"home":                u.profile,
			"shell":               "",
			"groups":              groups,
			"interactive_shell":   u.enabled,
			"forced_command_only": false,
			"nopasswd":            false,
			"last_login_at":       lastLogin,
			"inactive_days":       inactive,
			"history_days":        nil,
			"sid":                 u.sid,
			"enabled":             u.enabled,
			"blank_pw_allowed":    u.blankPW,
			"account_source":      u.source,
			"administrator":       b.adminSIDs[u.sid],
		}
		if ts, ok := parseFlexibleTimestamp(u.pwSet); ok {
			data["pw_last_set"] = ts.UTC().Format(time.RFC3339)
		}
		b.add(FactHostUser, u.name, data)
	}

	byGroup := make(map[string][]winMember)
	for _, m := range b.members {
		byGroup[m.groupSID] = append(byGroup[m.groupSID], m)
	}
	groupSIDs := make([]string, 0, len(byGroup))
	for g := range byGroup {
		groupSIDs = append(groupSIDs, g)
	}
	sort.Strings(groupSIDs)
	for _, g := range groupSIDs {
		ms := byGroup[g]
		sort.SliceStable(ms, func(i, j int) bool { return ms[i].name < ms[j].name })
		members := make([]map[string]any, 0, len(ms))
		for i, m := range ms {
			if i >= 256 {
				break
			}
			members = append(members, map[string]any{
				"name":         m.name,
				"sid":          m.sid,
				"object_class": m.class,
				"source":       m.source,
				"local":        localRID(m.sid, b.machineSID) >= 0,
			})
		}
		b.add(FactWindowsLocalGroup, g, map[string]any{
			"sid":          g,
			"name":         winGroupName(g),
			"members":      members,
			"member_count": len(ms),
		})
	}
}

// isPrivilegedPrincipal reports accounts whose code runs with administrative or service
// privileges: SYSTEM, LOCAL SERVICE, NETWORK SERVICE, service SIDs, Administrators and
// its members.
func (b *winFactBuilder) isPrivilegedPrincipal(sid string) bool {
	switch {
	case sid == sidLocalSystem, sid == sidLocalService, sid == sidNetworkService, sid == sidAdministrators,
		sid == sidTrustedInstaller, strings.HasPrefix(sid, "S-1-5-80-"):
		return true
	}
	return b.adminSIDs[sid]
}

// isUnprivilegedPrincipal reports principals that hold no administrative rights: generic
// user groups and local users outside Administrators.
func (b *winFactBuilder) isUnprivilegedPrincipal(sid string) bool {
	if winUnprivilegedGroupSIDs[sid] || isDomainGenericGroupSID(sid) {
		return true
	}
	if localRID(sid, b.machineSID) >= 1000 && !b.adminSIDs[sid] {
		return true
	}
	return false
}

// sidName returns a display name for a SID.
func (b *winFactBuilder) sidName(sid string) string {
	if n, ok := winSIDNames[sid]; ok {
		return n
	}
	if u := b.userBySID[sid]; u != nil {
		return u.name
	}
	for _, m := range b.members {
		if m.sid == sid && m.name != "" {
			return m.name
		}
	}
	return sid
}

// ---------------------------------------------------------------------------
// host.socket
// ---------------------------------------------------------------------------

type winSocket struct {
	entry    SocketEntry
	view     winSocketView
	owner    string
	ownerSID string
	verdict  winFwVerdict
}

func (b *winFactBuilder) winrmPorts() map[int]bool {
	ports := make(map[int]bool)
	for _, r := range b.snap.section(WinSectionWinRM).recs("listener") {
		transport := strings.ToLower(r.f(1))
		if p, ok := winInt(r.f(2)); ok && p > 0 && p < 65536 {
			ports[p] = true
		} else if transport == "https" {
			ports[5986] = true
		} else {
			ports[5985] = true
		}
	}
	if len(ports) == 0 {
		ports[5985], ports[5986] = true, true
	}
	return ports
}

func (b *winFactBuilder) rdpPort() int {
	kv := b.snap.section(WinSectionRDP).kv()
	if p, ok := winInt(kv["port"]); ok && p > 0 && p < 65536 {
		return p
	}
	return 3389
}

// winProcessName lowercases a process name and drops the .exe suffix.
func winProcessName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".exe")
	var out strings.Builder
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == ' ' || c == '.' || c == '_' || c == '-' {
			out.WriteRune(c)
			if out.Len() >= 64 {
				break
			}
		}
	}
	return strings.TrimSpace(out.String())
}

func (b *winFactBuilder) collectSockets() []winSocket {
	winrm := b.winrmPorts()
	rdp := b.rdpPort()
	seen := make(map[string]bool)
	var out []winSocket
	for _, r := range b.snap.section(WinSectionListening).recs("sock") {
		proto := strings.ToLower(strings.TrimSpace(r.f(0)))
		if proto != "tcp" && proto != "udp" {
			continue
		}
		ip := net.ParseIP(stripZone(r.f(1)))
		port, ok := winInt(r.f(2))
		if ip == nil || !ok || port <= 0 || port > 65535 {
			continue
		}
		addr := ip.String()
		pid, _ := winInt(r.f(3))
		proc := winProcessName(r.f(4))
		if pid == 4 {
			proc = "system"
		}
		if proc == "" {
			proc = "unknown"
		}
		services := winList(r.f(8), 16, 128)
		s := SocketEntry{Proto: proto, BindAddress: addr, Port: port, Process: proc}
		switch {
		case pid == 4 && proto == "tcp" && (port == 445 || port == 139):
			s.Service = "smb"
		case pid == 4 && proto == "tcp" && winrm[port]:
			s.Service = "winrm"
		case containsFold(services, "TermService"), port == rdp && proc == "svchost":
			s.Service = "rdp"
		}
		s.Interface = strings.ToLower(b.firewall.ifaceFor(addr))
		inferSocketServiceAndTunnel(&s)
		key := fmt.Sprintf("%s:%s:%d:%s", s.Proto, s.BindAddress, s.Port, s.Process)
		if seen[key] {
			continue
		}
		seen[key] = true
		ws := winSocket{
			entry:    s,
			owner:    cleanWindowsText(r.f(6), 128),
			ownerSID: winAccountSID(r.f(6), r.f(7)),
			view: winSocketView{
				proto:    proto,
				addr:     addr,
				port:     port,
				pid:      pid,
				process:  proc,
				path:     cleanWindowsText(r.f(5), winMaxPathRunes),
				services: services,
			},
		}
		if !IsLoopbackBind(addr) {
			ws.verdict = b.firewall.evaluate(ws.view)
		}
		out = append(out, ws)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, c := out[i].entry, out[j].entry
		if a.Port != c.Port {
			return a.Port < c.Port
		}
		if a.Proto != c.Proto {
			return a.Proto < c.Proto
		}
		return a.BindAddress < c.BindAddress
	})
	return out
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// clients returns the machines connected to each listening TCP port.
func (b *winFactBuilder) clients() map[int][]ClientConn {
	out := make(map[int][]ClientConn)
	for _, r := range b.snap.section(WinSectionListening).recs("conn") {
		local, errA := netip.ParseAddr(stripZone(r.f(0)))
		peer, errB := netip.ParseAddr(stripZone(r.f(2)))
		port, ok := winInt(r.f(1))
		if c := (ClientConn{Peer: peer.Unmap().String(), Local: local.Unmap().String()}); ok && errA == nil && errB == nil && !slices.Contains(out[port], c) {
			out[port] = append(out[port], c)
		}
	}
	return out
}

func (b *winFactBuilder) buildSockets() []winSocket {
	sockets := b.collectSockets()
	clients := b.clients()
	onceOn := b.firewall.onceOn()
	for i := range sockets {
		ws := &sockets[i]
		s := ws.entry
		data := map[string]any{
			"proto":             s.Proto,
			"bind_address":      s.BindAddress,
			"interface":         s.Interface,
			"port":              s.Port,
			"process":           s.Process,
			"service":           s.Service,
			"package":           s.Package,
			"version":           s.Version,
			"auth_enabled":      false,
			"has_auth_info":     false,
			"tunnel":            s.Tunnel,
			"external_verified": false,
			"process_path":      ws.view.path,
			"services":          ws.view.services,
		}
		if s.ServiceGuess {
			data["service_guess"] = true
		}
		if ws.owner != "" {
			data["user"] = ws.owner
		}
		if ws.ownerSID == sidLocalSystem {
			data["uid"] = 0
		} else if rid := localRID(ws.ownerSID, b.machineSID); rid >= 0 {
			data["uid"] = rid
		}
		if v := ws.verdict; v.known {
			data["firewall_allowed"] = v.allowed
			data["firewall_basis"] = v.basis
			data["firewall_profiles"] = v.profiles
			if v.rule != "" {
				data["firewall_rule"] = v.rule
			}
			if len(v.remote) > 0 {
				data["firewall_remote"] = v.remote
			}
			if v.basis == "profile_disabled" || v.basis == "default_allow" {
				on := onceOn.evaluate(ws.view)
				data["rules_let_in"] = on.allowed || on.basis == "remote_restricted"
			}
		}
		if s.Proto == "tcp" {
			var connected []string
			for _, c := range clients[s.Port] {
				if IsWildcardBind(s.BindAddress) && strings.Contains(s.BindAddress, ":") == strings.Contains(c.Local, ":") || s.BindAddress == c.Local {
					connected = append(connected, c.Peer+" via "+c.Local)
				}
			}
			if len(connected) > 0 {
				data["clients"] = connected
			}
		}
		key := fmt.Sprintf("%s:%s:%d:%s", s.Proto, s.BindAddress, s.Port, s.Process)
		b.add(FactHostSocket, key, data)
	}
	return sockets
}

// ---------------------------------------------------------------------------
// host.package
// ---------------------------------------------------------------------------

var winTrailingVersionRe = regexp.MustCompile(`(?i)\s+(?:version\s+|v)?[0-9][0-9A-Za-z.+_-]*$`)

// windowsPackageName strips a trailing version from an Uninstall DisplayName
// ("Ollama version 0.5.7" -> "Ollama") when it repeats DisplayVersion.
func windowsPackageName(display, version string) string {
	name := strings.TrimSpace(display)
	if version != "" && strings.HasSuffix(strings.ToLower(name), strings.ToLower(version)) {
		if trimmed := strings.TrimSpace(winTrailingVersionRe.ReplaceAllString(name, "")); trimmed != "" {
			name = trimmed
		}
	}
	return name
}

func (b *winFactBuilder) buildPackages(sockets []winSocket) {
	type pkg struct {
		entry     PackageEntry
		publisher string
		location  string
		scope     string
		arch      string
	}
	seen := make(map[string]bool)
	var pkgs []pkg
	for _, r := range b.snap.section(WinSectionSoftware).recs("pkg") {
		if sys, _ := winBool(r.f(6)); sys {
			continue
		}
		version := cleanVersion(r.f(2))
		name := cleanWindowsText(windowsPackageName(r.f(1), r.f(2)), 200)
		if name == "" {
			continue
		}
		k := strings.ToLower(name) + "\x00" + version
		if seen[k] || len(pkgs) >= winMaxPackageFacts {
			continue
		}
		seen[k] = true
		scope, arch := "machine", ""
		switch sc := strings.ToLower(r.f(0)); {
		case sc == "machine64":
			arch = "x64"
		case sc == "machine32":
			arch = "x86"
		case strings.HasPrefix(sc, "user"):
			scope = "user"
		}
		pkgs = append(pkgs, pkg{
			entry:     PackageEntry{Name: name, Source: name, Version: version, Manager: WindowsPackageManager},
			publisher: cleanWindowsText(r.f(3), 128),
			location:  cleanWindowsText(r.f(4), winMaxPathRunes),
			scope:     scope,
			arch:      arch,
		})
	}
	// Link AI service sockets to their package (e.g. "Ollama" for the ollama process).
	for _, ws := range sockets {
		svc, ok := core.AIServiceBySlug(ws.entry.Service)
		if !ok {
			continue
		}
		for i := range pkgs {
			n := strings.ToLower(pkgs[i].entry.Name)
			if n == svc.Slug || n == strings.ToLower(svc.Display) {
				pkgs[i].entry.Running = true
				if pkgs[i].entry.ListeningPort == 0 || IsWildcardBind(ws.entry.BindAddress) {
					pkgs[i].entry.ListeningPort = ws.entry.Port
				}
			}
		}
	}
	sort.SliceStable(pkgs, func(i, j int) bool {
		if pkgs[i].entry.Name != pkgs[j].entry.Name {
			return pkgs[i].entry.Name < pkgs[j].entry.Name
		}
		return pkgs[i].entry.Version < pkgs[j].entry.Version
	})
	for _, p := range pkgs {
		var port any
		if p.entry.ListeningPort > 0 {
			port = p.entry.ListeningPort
		}
		data := map[string]any{
			"name":             p.entry.Name,
			"source":           p.entry.Source,
			"version":          p.entry.Version,
			"ecosystem":        "",
			"manager":          WindowsPackageManager,
			"running":          p.entry.Running,
			"listening_port":   port,
			"publisher":        p.publisher,
			"install_location": p.location,
			"scope":            p.scope,
			"arch":             p.arch,
		}
		key := fmt.Sprintf("%s:%s:%s", WindowsPackageManager, p.entry.Name, p.entry.Version)
		b.add(FactHostPackage, key, data)
	}
}

// ---------------------------------------------------------------------------
// host.network, host.tunnel
// ---------------------------------------------------------------------------

func (b *winFactBuilder) buildNetwork() {
	sec := b.snap.section(WinSectionNetwork)
	down := make(map[int]bool)
	for _, r := range sec.recs("adapter") {
		if idx, ok := winInt(r.f(0)); ok {
			down[idx] = !strings.EqualFold(r.f(3), "Up")
		}
	}
	var addresses []string
	tunnels := make(map[int]*TunnelEntry)
	for _, r := range sec.recs("addr") {
		idx, ok := winInt(r.f(0))
		ip, err := netip.ParseAddr(stripZone(r.f(1)))
		length, _ := winInt(r.f(2))
		if !ok || err != nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		p := netip.PrefixFrom(ip, length).String()
		alias := b.firewall.ifaceAlias[idx]
		addresses = append(addresses, strings.ReplaceAll(alias, " ", "_")+" "+p)
		if kind := b.firewall.ifaceTunnel[idx]; kind != "" {
			if tunnels[idx] == nil {
				tunnels[idx] = &TunnelEntry{Kind: kind, Interface: alias, Active: !down[idx]}
			}
			tunnels[idx].Addresses = append(tunnels[idx].Addresses, p)
		}
	}
	for _, idx := range slices.Sorted(maps.Keys(tunnels)) {
		b.facts = append(b.facts, buildTunnelFact(b.cid, b.targetID, *tunnels[idx], b.collectedAt))
	}
	if len(addresses) == 0 {
		return
	}
	data := map[string]any{"addresses": addresses}
	if login, err := netip.ParseAddr(stripZone(sec.kv()["login"])); err == nil {
		data["login_address"] = login.String()
	}
	if b.target.Host != "" {
		data["address"] = b.target.Host
	}
	b.add(FactHostNetwork, b.targetID, data)
}

// ---------------------------------------------------------------------------
// windows.firewall_profile, windows.firewall_rule
// ---------------------------------------------------------------------------

func (b *winFactBuilder) buildFirewall() {
	fw := b.firewall
	if !fw.known {
		return
	}
	if len(fw.profiles) == 0 {
		for _, name := range winAllProfiles {
			b.add(FactWindowsFirewallProfile, name, map[string]any{"profile": name, "enabled": false, "service_running": false})
		}
	}
	active := make(map[string]bool)
	for _, p := range fw.connectedProfiles() {
		active[p] = true
	}
	for _, name := range winAllProfiles {
		p, ok := fw.profiles[name]
		if !ok {
			continue
		}
		inbound := "block"
		if p.defaultAllow {
			inbound = "allow"
		}
		b.add(FactWindowsFirewallProfile, name, map[string]any{
			"profile":             name,
			"enabled":             p.enabled && !fw.serviceStopped,
			"profile_enabled":     p.enabled,
			"service_running":     !fw.serviceStopped,
			"default_inbound":     inbound,
			"default_outbound":    p.defaultOutput,
			"allow_inbound_rules": p.inboundRules,
			"local_rules":         p.localRules != "false",
			"by_policy":           p.byPolicy,
			"active":              active[name],
		})
	}
	n := 0
	seen := make(map[string]bool)
	for _, r := range fw.rules {
		if n >= winMaxFirewallRuleFacts || r.id == "" || seen[r.id] {
			continue
		}
		seen[r.id] = true
		n++
		profiles := make([]string, 0, 3)
		for _, p := range winAllProfiles {
			if r.profiles[p] {
				profiles = append(profiles, p)
			}
		}
		action := "block"
		if r.allow {
			action = "allow"
		}
		b.add(FactWindowsFirewallRule, r.id, map[string]any{
			"rule_id":          r.id,
			"display_name":     r.name,
			"action":           action,
			"profiles":         profiles,
			"protocol":         cleanToken(r.protocol, 16),
			"local_ports":      cleanList(r.localPorts, 64, 32),
			"remote_addresses": cleanList(r.remote, 64, 80),
			"program":          cleanWindowsText(r.program, winMaxPathRunes),
			"service":          cleanWindowsText(r.service, 128),
			"edge_traversal":   r.edge,
			"remote_any":       remoteUnrestricted(r.remote),
		})
	}
}

func cleanList(in []string, maxItems, maxRunes int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if len(out) >= maxItems {
			break
		}
		out = append(out, cleanWindowsText(s, maxRunes))
	}
	return out
}

// ---------------------------------------------------------------------------
// windows.rdp, windows.smb, windows.winrm, windows.defender
// ---------------------------------------------------------------------------

func socketsWithService(sockets []winSocket, svc string) (listening bool, ports []int) {
	seen := make(map[int]bool)
	for _, ws := range sockets {
		if ws.entry.Service != svc {
			continue
		}
		listening = true
		if !seen[ws.entry.Port] {
			seen[ws.entry.Port] = true
			ports = append(ports, ws.entry.Port)
		}
	}
	sort.Ints(ports)
	if ports == nil {
		ports = []int{}
	}
	return listening, ports
}

func optBool(m map[string]any, key, raw string) {
	if v, ok := winBool(raw); ok {
		m[key] = v
	}
}

func optInt(m map[string]any, key, raw string) {
	if v, ok := winInt(raw); ok {
		m[key] = v
	}
}

func (b *winFactBuilder) buildRDP(sockets []winSocket) {
	sec := b.snap.section(WinSectionRDP)
	if sec == nil {
		return
	}
	kv := sec.kv()
	if len(kv) == 0 {
		return
	}
	listening, ports := socketsWithService(sockets, "rdp")
	data := map[string]any{
		"port":          b.rdpPort(),
		"listening":     listening,
		"listen_ports":  ports,
		"service_state": b.svcState["termservice"],
	}
	// A registry key that could not be read leaves its values unknown (<key>_state). Policy values
	// override the others, so those are unknown too when the policy key could not be read.
	policyUnknown := kv["policy_state"] != ""
	deny, denyOK := winInt(kv["deny_connections"])
	if pd, ok := winInt(kv["policy_deny_connections"]); ok {
		deny, denyOK = pd, true
		data["enabled_by_policy"] = true
	} else if policyUnknown {
		denyOK = false
	}
	if denyOK {
		data["enabled"] = deny == 0
	}
	nla, nlaOK := winInt(kv["nla"])
	if pn, ok := winInt(kv["policy_nla"]); ok {
		nla, nlaOK = pn, true
		data["nla_by_policy"] = true
	} else if policyUnknown {
		nlaOK = false
	}
	layer, layerOK := winInt(kv["security_layer"])
	if pl, ok := winInt(kv["policy_security_layer"]); ok {
		layer, layerOK = pl, true
		data["security_layer_by_policy"] = true
	} else if policyUnknown {
		layerOK = false
	}
	if layerOK {
		data["security_layer"] = layer
	} else if nlaOK && nla == 1 && kv["rdp_tcp_state"] != "" {
		// Security layer 0 would turn NLA off, and RDP-Tcp could not be read.
		nlaOK = false
	}
	if nlaOK {
		// NLA needs TLS or negotiation; security layer 0 (RDP security) turns it off.
		data["nla_required"] = nla == 1 && (!layerOK || layer != 0)
		data["user_authentication"] = nla
	}
	optInt(data, "min_encryption", kv["min_encryption"])
	b.add(FactWindowsRDP, "rdp", data)
}

func (b *winFactBuilder) buildSMB(sockets []winSocket) {
	sec := b.snap.section(WinSectionSMB)
	if sec == nil {
		return
	}
	kv := sec.kv()
	if len(kv) == 0 {
		return
	}
	listening, ports := socketsWithService(sockets, "smb")
	data := map[string]any{
		"listening":     listening,
		"listen_ports":  ports,
		"server_state":  b.svcState["lanmanserver"],
		"config_status": cleanToken(kv["cfg_state"], 16),
	}
	smb1, basis := winSMB1State(kv)
	if basis != "" {
		data["smb1_enabled"] = smb1
		data["smb1_basis"] = basis
	}
	if v, ok := winBool(kv["smb2_server_cfg"]); ok {
		data["smb2_enabled"] = v
	} else if v, ok := winBool(kv["smb2_registry"]); ok {
		data["smb2_enabled"] = v
	}
	if v, ok := winBool(kv["signing_required_cfg"]); ok {
		data["signing_required"] = v
	} else if v, ok := winBool(kv["signing_required_registry"]); ok {
		data["signing_required"] = v
	}
	optBool(data, "encrypt_data", kv["encrypt_cfg"])
	optBool(data, "smb1_driver_present", kv["smb1_driver_present"])
	optInt(data, "smb1_driver_start", kv["smb1_driver_start"])
	optInt(data, "smb1_client_driver_start", kv["smb1_client_driver_start"])
	b.add(FactWindowsSMB, "smb", data)
}

// winSMB1State decides whether the SMBv1 server is enabled, in order of authority:
// Get-SmbServerConfiguration, the LanmanServer SMB1 value, then the srv driver. An absent or
// disabled driver turns SMBv1 off whatever the SMB1 value says. A registry key that could not be
// read (<key>_state) leaves undecided what it could have settled.
func winSMB1State(kv map[string]string) (bool, string) {
	if v, ok := winBool(kv["smb1_server_cfg"]); ok {
		return v, "server_configuration"
	}
	if present, ok := winBool(kv["smb1_driver_present"]); ok && !present {
		return false, "driver_absent"
	}
	if start, ok := winInt(kv["smb1_driver_start"]); ok && start == 4 {
		return false, "driver_disabled"
	}
	driverUnknown := kv["srv_state"] != ""
	if v, ok := winInt(kv["smb1_registry"]); ok {
		if v != 0 && driverUnknown {
			return false, ""
		}
		return v != 0, "registry"
	}
	if driverUnknown || kv["lanman_parameters_state"] != "" {
		return false, ""
	}
	if start, ok := winInt(kv["smb1_driver_start"]); ok && start <= 3 {
		return true, "driver"
	}
	return false, ""
}

func (b *winFactBuilder) buildWinRM(sockets []winSocket) {
	sec := b.snap.section(WinSectionWinRM)
	if sec == nil {
		return
	}
	kv := sec.kv()
	listeners := make([]map[string]any, 0)
	for _, r := range sec.recs("listener") {
		if len(listeners) >= 16 {
			break
		}
		l := map[string]any{
			"address":   cleanWindowsText(r.f(0), 128),
			"transport": strings.ToUpper(cleanToken(r.f(1), 8)),
		}
		optInt(l, "port", r.f(2))
		optBool(l, "enabled", r.f(3))
		listeners = append(listeners, l)
	}
	if len(kv) == 0 && len(listeners) == 0 && b.svcState["winrm"] == "" {
		return
	}
	listening, ports := socketsWithService(sockets, "winrm")
	data := map[string]any{
		"listeners":      listeners,
		"listener_count": len(listeners),
		"listening":      listening,
		"listen_ports":   ports,
		"service_state":  b.svcState["winrm"],
	}
	// Policy values override the service settings: both are unknown when the policy key could not
	// be read (policy_state).
	policyUnknown := kv["policy_state"] != ""
	unenc, unencOK := winBool(kv["service_allow_unencrypted"])
	if v, ok := winBool(kv["policy_allow_unencrypted"]); ok {
		unenc, unencOK = v, true
		data["policy_managed"] = true
	} else if policyUnknown {
		unencOK = false
	}
	if unencOK {
		data["allow_unencrypted"] = unenc
	}
	basic, basicOK := winBool(kv["service_auth_basic"])
	if v, ok := winBool(kv["policy_allow_basic"]); ok {
		basic, basicOK = v, true
		data["policy_managed"] = true
	} else if policyUnknown {
		basicOK = false
	}
	if basicOK {
		data["basic_auth"] = basic
	}
	b.add(FactWindowsWinRM, "winrm", data)
}

func (b *winFactBuilder) buildDefender() {
	sec := b.snap.section(WinSectionDefender)
	if sec == nil {
		return
	}
	kv := sec.kv()
	if len(kv) == 0 {
		return
	}
	data := map[string]any{
		"status_state": firstNonEmptyString(sec.state, "unknown"),
		"running_mode": cleanWindowsText(kv["am_running_mode"], 32),
		"version":      cleanVersion(kv["product_version"]),
	}
	// installed is false when the WinDefend service does not exist, absent when unknown.
	optBool(data, "installed", kv["installed"])
	optBool(data, "available", kv["available"])
	optBool(data, "service_enabled", kv["am_service_enabled"])
	optBool(data, "antivirus_enabled", kv["antivirus_enabled"])
	optBool(data, "realtime_enabled", kv["realtime_enabled"])
	optBool(data, "behavior_monitor_enabled", kv["behavior_monitor_enabled"])
	optBool(data, "ioav_enabled", kv["ioav_enabled"])
	optBool(data, "on_access_enabled", kv["on_access_enabled"])
	optBool(data, "tamper_protected", kv["tamper_protected"])
	optBool(data, "realtime_disabled_by_preference", kv["pref_realtime_disabled"])
	optBool(data, "exclusions_visible", kv["exclusions_visible"])
	optInt(data, "signature_age_days", kv["signature_age_days"])
	counts := map[string]int{"path": 0, "process": 0, "extension": 0}
	var exclusions []string
	for _, r := range sec.recs("excl") {
		t := cleanToken(r.f(0), 16)
		if _, ok := counts[t]; !ok {
			continue
		}
		counts[t]++
		if len(exclusions) < 32 {
			exclusions = append(exclusions, t+":"+cleanWindowsText(r.f(1), winMaxPathRunes))
		}
	}
	data["exclusion_path_count"] = counts["path"]
	data["exclusion_process_count"] = counts["process"]
	data["exclusion_extension_count"] = counts["extension"]
	if exclusions == nil {
		exclusions = []string{}
	}
	data["exclusions"] = exclusions
	var thirdParty []string
	for _, r := range sec.recs("av") {
		name := cleanWindowsText(r.f(0), 128)
		if name == "" || strings.Contains(strings.ToLower(name), "windows defender") || strings.Contains(strings.ToLower(name), "microsoft defender") {
			continue
		}
		if len(thirdParty) < 8 {
			thirdParty = append(thirdParty, name)
		}
	}
	if thirdParty == nil {
		thirdParty = []string{}
	}
	data["third_party_av"] = thirdParty
	// Security Center lists the antivirus products; Windows Server has none (unavailable).
	if st := kv["av_state"]; st != "" {
		data["third_party_av_known"] = st == "ok" || st == "unavailable"
	}
	b.add(FactWindowsDefender, "defender", data)
}

// ---------------------------------------------------------------------------
// windows.service, windows.scheduled_task
// ---------------------------------------------------------------------------

func (b *winFactBuilder) buildServices() {
	for i, s := range b.services {
		if i >= winMaxServiceFacts {
			break
		}
		w := b.autostartWritable(s.exe, s.existsRaw, s.payload, s.plant, s.runAsSID)
		data := map[string]any{
			"name":              s.name,
			"display_name":      s.display,
			"start_mode":        s.startMode,
			"state":             s.state,
			"delayed_start":     s.delayed,
			"run_as":            s.runAs,
			"run_as_sid":        s.runAsSID,
			"run_as_privileged": s.runAsSID == "" || b.isPrivilegedPrincipal(s.runAsSID),
			"binary_path":       s.exe,
			"quoted":            s.quoted,
			"command_line":      s.command,
			"payload_path":      s.payload,
		}
		// binary_exists is left out when the collector could not check the binary.
		optBool(data, "binary_exists", s.existsRaw)
		w.apply(data)
		b.add(FactWindowsService, strings.ToLower(s.name), data)
	}
}

type winTaskAction struct {
	kind, execute, args, workdir, exe, payload string
	existsRaw                                  string
	plant                                      []string
}

func (b *winFactBuilder) buildTasks() {
	sec := b.snap.section(WinSectionTasks)
	actions := make(map[string][]winTaskAction)
	for _, r := range sec.recs("action") {
		key := strings.ToLower(r.f(0) + "\x00" + r.f(1))
		if len(actions[key]) >= 16 {
			continue
		}
		a := winTaskAction{
			kind:    cleanToken(r.f(3), 16),
			execute: cleanWindowsText(r.f(4), winMaxPathRunes),
			args:    redactWinCommandLine(r.f(5)),
			workdir: cleanWindowsText(r.f(6), winMaxPathRunes),
			exe:     cleanWindowsText(r.f(7), winMaxPathRunes),
			payload: cleanWindowsText(r.f(9), winMaxPathRunes),
			plant:   winList(r.f(10), 8, winMaxPathRunes),
		}
		a.existsRaw = strings.TrimSpace(r.f(8))
		actions[key] = append(actions[key], a)
	}
	seen := make(map[string]bool)
	n := 0
	for _, r := range sec.recs("task") {
		path := cleanWindowsText(r.f(0), winMaxPathRunes)
		name := cleanWindowsText(r.f(1), 256)
		key := strings.ToLower(r.f(0) + "\x00" + r.f(1))
		if name == "" || seen[key] || n >= winMaxTaskFacts {
			continue
		}
		seen[key] = true
		n++
		userSID := winAccountSID(r.f(4), r.f(5))
		groupSID := normalizeSID(r.f(7))
		runAsSID := firstNonEmptyString(userSID, groupSID)
		runLevel := cleanToken(r.f(8), 16)
		privileged := runAsSID == sidLocalSystem || runAsSID == sidLocalService || runAsSID == sidNetworkService ||
			runAsSID == sidAdministrators || strings.HasPrefix(runAsSID, "S-1-5-80-") ||
			(b.adminSIDs[runAsSID] && runLevel == "highest")
		var acts []map[string]any
		var merged winWritable
		for _, a := range actions[key] {
			act := map[string]any{
				"type":              a.kind,
				"execute":           a.execute,
				"arguments":         a.args,
				"working_directory": a.workdir,
				"binary_path":       a.exe,
				"payload_path":      a.payload,
			}
			optBool(act, "binary_exists", a.existsRaw)
			acts = append(acts, act)
			if a.kind == "exec" {
				merged.merge(b.autostartWritable(a.exe, a.existsRaw, a.payload, a.plant, runAsSID))
			}
		}
		if acts == nil {
			acts = []map[string]any{}
		}
		data := map[string]any{
			"task_path":         path,
			"task_name":         name,
			"state":             cleanToken(r.f(2), 16),
			"author":            cleanWindowsText(r.f(3), 128),
			"run_as":            cleanWindowsText(firstNonEmptyString(r.f(4), r.f(6)), 128),
			"run_as_sid":        runAsSID,
			"run_as_group":      groupSID != "" && userSID == "",
			"run_level":         runLevel,
			"logon_type":        cleanToken(r.f(9), 32),
			"triggers":          winList(r.f(10), 16, 64),
			"actions":           acts,
			"run_as_privileged": privileged,
		}
		merged.apply(data)
		b.add(FactWindowsScheduledTask, strings.ToLower(path+name), data)
	}
}

// winWritable describes how unprivileged principals can change what an autostart entry runs.
type winWritable struct {
	writers map[string]bool // display names
	bases   map[string]bool
	paths   map[string]bool
	each    []map[string]any // basis, path and sids of each way
	aclRead bool
}

func (w *winWritable) add(basis, path string, writers, sids []string) {
	if len(writers) == 0 {
		return
	}
	w.each = append(w.each, map[string]any{"basis": basis, "path": path, "sids": sids})
	if w.writers == nil {
		w.writers, w.bases, w.paths = make(map[string]bool), make(map[string]bool), make(map[string]bool)
	}
	for _, s := range writers {
		w.writers[s] = true
	}
	w.bases[basis] = true
	w.paths[path] = true
}

func (w *winWritable) merge(o winWritable) {
	w.aclRead = w.aclRead || o.aclRead
	if len(o.writers) == 0 {
		return
	}
	w.each = append(w.each, o.each...)
	if w.writers == nil {
		w.writers, w.bases, w.paths = make(map[string]bool), make(map[string]bool), make(map[string]bool)
	}
	for k := range o.writers {
		w.writers[k] = true
	}
	for k := range o.bases {
		w.bases[k] = true
	}
	for k := range o.paths {
		w.paths[k] = true
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (w winWritable) apply(data map[string]any) {
	data["user_writable"] = len(w.writers) > 0
	data["writable_by"] = sortedKeys(w.writers)
	data["writable_basis"] = sortedKeys(w.bases)
	data["writable_paths"] = sortedKeys(w.paths)
	data["acl_checked"] = w.aclRead
	if len(w.each) > 0 {
		data["weaknesses"] = w.each
	}
}

// winUserWritableHeuristicRe matches user profile and temp locations, used when no ACL
// could be read for a path or its directory.
var winUserWritableHeuristicRe = regexp.MustCompile(`(?i)^[a-z]:\\(?:users\\[^\\]+\\|windows\\temp\\|temp\\|tmp\\)|\\(?:temp|tmp)\\`)

// autostartWritable checks whether unprivileged principals other than the run-as account
// can modify, replace or plant what a service or task runs. exists is "true", "false" or
// "" (unknown).
func (b *winFactBuilder) autostartWritable(exe, exists, payload string, plant []string, runAsSID string) winWritable {
	var w winWritable
	add := func(basis, path string, sids []string) { w.add(basis, path, b.names(sids), sids) }
	check := func(p string, present, missing bool, prefix string) {
		if p == "" {
			return
		}
		fileACL := b.acls[winPathKey(p)]
		dirACL := b.acls[winPathKey(winParentDir(p))]
		if fileACL.known() || dirACL.known() {
			w.aclRead = true
		}
		if present && fileACL.known() {
			add(prefix+"_writable", p, b.writerSIDs(fileACL, winFileWriteData|winWriteDAC|winWriteOwner, runAsSID))
		}
		if dirACL.known() {
			adders := b.writerSIDs(dirACL, winFileWriteData, runAsSID)
			switch {
			case present:
				var replacers []string
				for _, sid := range adders {
					set := winPrincipalSet(sid)
					if dirACL.grantedBits(set, winFileDeleteChild) != 0 || (fileACL.known() && fileACL.grantedBits(set, winDelete) != 0) {
						replacers = append(replacers, sid)
					}
				}
				add(prefix+"_replaceable", p, replacers)
			case missing:
				add(prefix+"_missing", p, adders)
			}
			add(prefix+"_dir_takeover", winParentDir(p), b.writerSIDs(dirACL, winWriteDAC|winWriteOwner, runAsSID))
		}
		if !fileACL.known() && !dirACL.known() && winUserWritableHeuristicRe.MatchString(p) {
			w.add("path_heuristic", p, []string{b.heuristicWriter(p)}, nil)
		}
	}
	exeExists, exeKnown := winBool(exists)
	check(exe, exeKnown && exeExists, exeKnown && !exeExists, "binary")
	if payload != "" {
		acl := b.acls[winPathKey(payload)]
		check(payload, acl != nil && acl.kind == "file", acl != nil && acl.kind == "missing", "payload")
	}
	for _, d := range plant {
		if acl := b.acls[winPathKey(d)]; acl.known() {
			w.aclRead = true
			add("unquoted_path", d, b.writerSIDs(acl, winFileWriteData, runAsSID))
		}
	}
	return w
}

func winParentDir(p string) string {
	p = strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`)
	i := strings.LastIndexByte(p, '\\')
	if i <= 0 {
		return ""
	}
	if i == 2 && p[1] == ':' {
		return p[:3]
	}
	return p[:i]
}

// heuristicWriter names the likely writer of a user-writable path: the profile owner for
// C:\Users\<name>\..., otherwise Users.
func (b *winFactBuilder) heuristicWriter(p string) string {
	lower := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if len(lower) > 9 && lower[1] == ':' && strings.HasPrefix(lower[2:], `\users\`) {
		rest := p[9:]
		if i := strings.IndexAny(rest, `\/`); i > 0 {
			name := rest[:i]
			if !strings.EqualFold(name, "public") && !strings.EqualFold(name, "default") {
				return name
			}
		}
	}
	return winSIDNames[sidUsers]
}

// winPrincipalSet is the token of a principal: its SID plus the generic user groups.
func winPrincipalSet(sid string) map[string]bool {
	set := winGenericUserSet()
	set[sid] = true
	return set
}

// writerSIDs returns the unprivileged principals other than skip that hold any of want on
// acl. Generic groups are evaluated together (a deny on Everyone covers Users); a specific
// principal counts when one of its own entries grants the right.
func (b *winFactBuilder) writerSIDs(acl *winACL, want uint32, skip string) []string {
	if !acl.known() {
		return nil
	}
	var out []string
	genericGrant := acl.grantedBits(winGenericUserSet(), want) != 0
	namedGeneric := false
	for _, sid := range acl.aceSIDs() {
		if sid == skip {
			continue
		}
		if winGenericUserSIDs[sid] {
			if genericGrant && acl.grantedBits(map[string]bool{sid: true}, want) != 0 {
				out = append(out, sid)
				namedGeneric = true
			}
			continue
		}
		if !b.isUnprivilegedPrincipal(sid) {
			continue
		}
		if acl.grantedBits(winPrincipalSet(sid), want) != 0 && acl.grantedBits(map[string]bool{sid: true}, want) != 0 {
			out = append(out, sid)
		}
	}
	if genericGrant && !namedGeneric {
		out = append(out, sidUsers)
	}
	return out
}

func (b *winFactBuilder) names(sids []string) []string {
	out := make([]string, 0, len(sids))
	for _, sid := range sids {
		out = append(out, b.sidName(sid))
	}
	return out
}

// ---------------------------------------------------------------------------
// windows.collection
// ---------------------------------------------------------------------------

func (b *winFactBuilder) buildCollection() {
	sections := make([]map[string]any, 0, len(WindowsSections))
	var missing []string
	for _, name := range WindowsSections {
		sec := b.snap.section(name)
		if sec == nil {
			missing = append(missing, name)
			continue
		}
		state := sec.state
		if state == "" {
			state = "incomplete"
		}
		sections = append(sections, map[string]any{
			"name":      name,
			"state":     state,
			"detail":    sec.detail,
			"records":   len(sec.records),
			"truncated": sec.truncated,
		})
	}
	if missing == nil {
		missing = []string{}
	}
	unknown := b.snap.unknown
	if unknown == nil {
		unknown = []string{}
	}
	dup := b.snap.duplicate
	if dup == nil {
		dup = []string{}
	}
	b.add(FactWindowsCollection, "collection", map[string]any{
		"format":             cleanWindowsText(b.meta["format"], 32),
		"mode":               cleanToken(b.meta["mode"], 16),
		"elevated":           b.elevated,
		"collector_user":     cleanWindowsText(b.meta["collector_user"], 128),
		"ps_version":         cleanVersion(b.meta["ps_version"]),
		"complete":           b.snap.complete,
		"sections":           sections,
		"missing_sections":   missing,
		"unknown_sections":   unknown,
		"duplicate_sections": dup,
		"dropped_lines":      b.snap.dropped,
	})
}

// ---------------------------------------------------------------------------
// Command line redaction
// ---------------------------------------------------------------------------

var (
	winSecretArgRe = regexp.MustCompile(`(?i)((?:^|[\s"'])(?:-{1,2}|/)?[a-z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|access[-_]?key|credential|auth[a-z]*)[a-z0-9_.-]*)(\s*[=:]\s*|\s+)("[^"]*"|'[^']*'|[^\s"']+)`)
	winURIUserRe   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]*:)[^/\s@]+@`)
)

// redactWinCommandLine removes values that follow secret-looking argument names and URI
// passwords from a collected command line, then bounds it for storage.
func redactWinCommandLine(s string) string {
	s = winURIUserRe.ReplaceAllString(s, "${1}[REDACTED]@")
	s = winSecretArgRe.ReplaceAllString(s, "${1}${2}[REDACTED]")
	return cleanWindowsText(s, winMaxCommandRunes)
}
