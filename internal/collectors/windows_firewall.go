package collectors

import (
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Windows Defender Firewall model: decides whether an inbound connection from any internet
// address can reach a listening socket, from the profile settings and the enabled inbound
// rules of the active policy store.

const (
	winProfileDomain  = "Domain"
	winProfilePrivate = "Private"
	winProfilePublic  = "Public"
)

var winAllProfiles = []string{winProfileDomain, winProfilePrivate, winProfilePublic}

type winFwProfile struct {
	name          string
	enabled       bool
	defaultAllow  bool
	inboundRules  bool // AllowInboundRules: false blocks every inbound connection
	localRules    string
	defaultOutput string
}

type winFwRule struct {
	id         string
	name       string
	allow      bool
	profiles   map[string]bool // empty: any profile
	protocol   string          // lowercased: any, tcp, udp, icmpv4, or a number
	localPorts []string
	remote     []string
	program    string
	service    string
	edge       string
}

type winFirewall struct {
	known          bool
	serviceStopped bool
	profiles       map[string]winFwProfile
	rules          []winFwRule
	// activeProfiles maps interface index to the firewall profile of its network category.
	ifaceProfile map[int]string
	ipIface      map[string]int
	ifaceAlias   map[int]string
	env          map[string]string // lowercased %VAR% -> value, for program paths
}

// winFwVerdict is the firewall decision for one socket.
type winFwVerdict struct {
	known    bool
	allowed  bool
	basis    string // profile_disabled, firewall_service_stopped, default_allow, rule, remote_restricted, block_rule, inbound_blocked, default_block
	profiles []string
	rule     string
	remote   []string
}

// winSocketView is what the firewall model needs to know about a listening socket.
type winSocketView struct {
	proto    string
	addr     string
	port     int
	pid      int
	process  string // lowercased name without .exe
	path     string
	services []string
}

func parseWinFirewall(fw, network *winSection, serviceStates map[string]string, meta map[string]string) winFirewall {
	out := winFirewall{
		profiles:     make(map[string]winFwProfile),
		ifaceProfile: make(map[int]string),
		ipIface:      make(map[string]int),
		ifaceAlias:   make(map[int]string),
		env:          winPathEnv(meta),
	}
	if fw == nil {
		return out
	}
	for _, r := range fw.recs("profile") {
		name := winProfileName(r.f(0))
		if name == "" {
			continue
		}
		p := winFwProfile{
			name:          name,
			enabled:       !strings.EqualFold(r.f(1), "false"),
			defaultAllow:  strings.EqualFold(r.f(2), "allow"),
			defaultOutput: cleanToken(r.f(3), 16),
			inboundRules:  !strings.EqualFold(r.f(4), "false"),
			localRules:    cleanToken(r.f(5), 16),
		}
		out.profiles[name] = p
	}
	out.known = len(out.profiles) > 0
	if st, ok := serviceStates["mpssvc"]; ok && !strings.EqualFold(st, "running") {
		out.serviceStopped = true
	}
	for _, r := range fw.recs("rule") {
		action := strings.ToLower(r.f(2))
		if action != "allow" && action != "block" {
			continue
		}
		rule := winFwRule{
			id:         cleanWindowsText(r.f(0), 200),
			name:       cleanWindowsText(r.f(1), 200),
			allow:      action == "allow",
			profiles:   parseWinProfiles(r.f(3)),
			protocol:   strings.ToLower(strings.TrimSpace(r.f(4))),
			localPorts: splitWinList(r.f(5)),
			remote:     splitWinList(r.f(6)),
			program:    strings.TrimSpace(r.f(7)),
			service:    strings.TrimSpace(r.f(8)),
			edge:       cleanToken(r.f(9), 16),
		}
		if rule.protocol == "" {
			rule.protocol = "any"
		}
		out.rules = append(out.rules, rule)
	}
	if network != nil {
		for _, r := range network.recs("iface") {
			idx, ok := winInt(r.f(0))
			if !ok {
				continue
			}
			out.ifaceAlias[idx] = cleanWindowsText(r.f(1), 64)
			if p := winCategoryProfile(r.f(2)); p != "" {
				out.ifaceProfile[idx] = p
			}
		}
		for _, r := range network.recs("addr") {
			idx, ok := winInt(r.f(0))
			ip := net.ParseIP(stripZone(r.f(1)))
			if !ok || ip == nil {
				continue
			}
			out.ipIface[ip.String()] = idx
		}
	}
	return out
}

func stripZone(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	return s
}

func winProfileName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "domain":
		return winProfileDomain
	case "private":
		return winProfilePrivate
	case "public":
		return winProfilePublic
	}
	return ""
}

func winCategoryProfile(category string) string {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "public":
		return winProfilePublic
	case "private":
		return winProfilePrivate
	case "domainauthenticated", "domain":
		return winProfileDomain
	}
	return ""
}

// parseWinProfiles reads "Any", "Domain, Private" or a numeric flag value.
func parseWinProfiles(s string) map[string]bool {
	out := make(map[string]bool)
	s = strings.TrimSpace(s)
	if n, err := strconv.Atoi(s); err == nil {
		if n&1 != 0 {
			out[winProfileDomain] = true
		}
		if n&2 != 0 {
			out[winProfilePrivate] = true
		}
		if n&4 != 0 {
			out[winProfilePublic] = true
		}
		return out
	}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if p := winProfileName(part); p != "" {
			out[p] = true
		}
	}
	return out
}

func splitWinList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ";") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
		if len(out) >= 256 {
			break
		}
	}
	return out
}

func winPathEnv(meta map[string]string) map[string]string {
	env := map[string]string{
		"systemroot":        firstNonEmptyString(meta["system_root"], `C:\Windows`),
		"windir":            firstNonEmptyString(meta["system_root"], `C:\Windows`),
		"systemdrive":       firstNonEmptyString(meta["system_drive"], `C:`),
		"programfiles":      firstNonEmptyString(meta["program_files"], `C:\Program Files`),
		"programfiles(x86)": firstNonEmptyString(meta["program_files_x86"], `C:\Program Files (x86)`),
		"programdata":       firstNonEmptyString(meta["program_data"], `C:\ProgramData`),
	}
	return env
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// expandWinPath expands %VAR% references known from META and normalizes a path for
// comparison (lowercase, backslashes).
func expandWinPath(p string, env map[string]string) string {
	p = strings.TrimSpace(strings.Trim(p, `"`))
	for i := 0; i < 4; i++ {
		start := strings.IndexByte(p, '%')
		if start < 0 {
			break
		}
		end := strings.IndexByte(p[start+1:], '%')
		if end < 0 {
			break
		}
		name := strings.ToLower(p[start+1 : start+1+end])
		val, ok := env[name]
		if !ok {
			break
		}
		p = p[:start] + val + p[start+2+end:]
	}
	return strings.ToLower(strings.ReplaceAll(p, "/", `\`))
}

func winBaseName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	return strings.ToLower(path.Base(p))
}

// profilesFor returns the firewall profiles that apply to traffic reaching addr.
func (fw winFirewall) profilesFor(addr string) []string {
	addr = stripZone(addr)
	if ip := net.ParseIP(addr); ip != nil && !ip.IsUnspecified() {
		if idx, ok := fw.ipIface[ip.String()]; ok {
			if p, ok := fw.ifaceProfile[idx]; ok {
				return []string{p}
			}
		}
		return fw.connectedProfiles()
	}
	return fw.connectedProfiles()
}

// connectedProfiles returns the profiles of connected interfaces, or all profiles when
// no network profile data was collected.
func (fw winFirewall) connectedProfiles() []string {
	set := make(map[string]bool)
	for _, p := range fw.ifaceProfile {
		set[p] = true
	}
	if len(set) == 0 {
		return append([]string(nil), winAllProfiles...)
	}
	var out []string
	for _, p := range winAllProfiles {
		if set[p] {
			out = append(out, p)
		}
	}
	return out
}

// ifaceFor returns the interface alias that owns addr, or "".
func (fw winFirewall) ifaceFor(addr string) string {
	ip := net.ParseIP(stripZone(addr))
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	if idx, ok := fw.ipIface[ip.String()]; ok {
		return fw.ifaceAlias[idx]
	}
	return ""
}

// evaluate decides whether the internet can reach s through the firewall.
func (fw winFirewall) evaluate(s winSocketView) winFwVerdict {
	if !fw.known {
		return winFwVerdict{}
	}
	profiles := fw.profilesFor(s.addr)
	v := winFwVerdict{known: true, profiles: profiles}
	if fw.serviceStopped {
		v.allowed, v.basis = true, "firewall_service_stopped"
		return v
	}
	restricted := false
	var remote []string
	blockedBasis := ""
	for _, pname := range profiles {
		p, ok := fw.profiles[pname]
		if !ok {
			// Profile not reported: Windows defaults (enabled, block inbound).
			p = winFwProfile{name: pname, enabled: true, inboundRules: true}
		}
		if !p.enabled {
			v.allowed, v.basis, v.rule = true, "profile_disabled", ""
			return v
		}
		if !p.inboundRules {
			blockedBasis = firstNonEmptyString(blockedBasis, "inbound_blocked")
			continue
		}
		if _, ok := fw.matchRule(s, pname, false); ok {
			blockedBasis = firstNonEmptyString(blockedBasis, "block_rule")
			continue
		}
		if p.defaultAllow {
			v.allowed, v.basis = true, "default_allow"
			return v
		}
		if r, ok := fw.matchRule(s, pname, true); ok {
			if remoteUnrestricted(r.remote) {
				v.allowed, v.basis, v.rule = true, "rule", r.name
				return v
			}
			restricted = true
			if v.rule == "" {
				v.rule = r.name
			}
			remote = append(remote, r.remote...)
			continue
		}
		blockedBasis = firstNonEmptyString(blockedBasis, "default_block")
	}
	if restricted {
		v.basis = "remote_restricted"
		v.remote = uniqueSorted(remote, 16)
		return v
	}
	v.basis = firstNonEmptyString(blockedBasis, "default_block")
	return v
}

func uniqueSorted(in []string, max int) []string {
	seen := make(map[string]bool)
	var out []string
	for _, s := range in {
		c := cleanWindowsText(s, 80)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// matchRule returns the first enabled inbound rule with the given action that applies to s
// in profile pname. Rules are evaluated in collection order; with several allow rules the
// one with an unrestricted remote scope is preferred.
func (fw winFirewall) matchRule(s winSocketView, pname string, allow bool) (winFwRule, bool) {
	var found *winFwRule
	for i := range fw.rules {
		r := &fw.rules[i]
		if r.allow != allow || !r.appliesTo(s, pname, fw.env) {
			continue
		}
		if !allow || remoteUnrestricted(r.remote) {
			return *r, true
		}
		if found == nil {
			found = r
		}
	}
	if found != nil {
		return *found, true
	}
	return winFwRule{}, false
}

func (r winFwRule) appliesTo(s winSocketView, pname string, env map[string]string) bool {
	if len(r.profiles) > 0 && !r.profiles[pname] {
		return false
	}
	if !r.protocolMatches(s.proto) {
		return false
	}
	if !r.portMatches(s.port) {
		return false
	}
	if !r.programMatches(s, env) {
		return false
	}
	return r.serviceMatches(s)
}

func (r winFwRule) protocolMatches(proto string) bool {
	switch r.protocol {
	case "any", "":
		return true
	case "tcp", "6":
		return proto == "tcp"
	case "udp", "17":
		return proto == "udp"
	}
	return false
}

func (r winFwRule) portMatches(port int) bool {
	if len(r.localPorts) == 0 {
		return true
	}
	for _, lp := range r.localPorts {
		switch strings.ToLower(lp) {
		case "any", "*":
			return true
		case "rpcepmap":
			if port == 135 {
				return true
			}
			continue
		case "rpc":
			if port >= 49152 {
				return true
			}
			continue
		}
		if lo, hi, ok := strings.Cut(lp, "-"); ok {
			a, errA := strconv.Atoi(strings.TrimSpace(lo))
			b, errB := strconv.Atoi(strings.TrimSpace(hi))
			if errA == nil && errB == nil && port >= a && port <= b {
				return true
			}
			continue
		}
		if n, err := strconv.Atoi(lp); err == nil && n == port {
			return true
		}
	}
	return false
}

func (r winFwRule) programMatches(s winSocketView, env map[string]string) bool {
	prog := strings.TrimSpace(r.program)
	if prog == "" || strings.EqualFold(prog, "any") {
		return true
	}
	if strings.EqualFold(prog, "system") {
		return s.pid == 4
	}
	want := expandWinPath(prog, env)
	if s.path != "" {
		return want == expandWinPath(s.path, env)
	}
	if s.process == "" {
		return false
	}
	return winBaseName(want) == s.process+".exe" || winBaseName(want) == s.process
}

func (r winFwRule) serviceMatches(s winSocketView) bool {
	svc := strings.TrimSpace(r.service)
	if svc == "" || strings.EqualFold(svc, "any") {
		return true
	}
	if svc == "*" {
		return len(s.services) > 0
	}
	for _, hosted := range s.services {
		if strings.EqualFold(hosted, svc) {
			return true
		}
	}
	return false
}

// remoteUnrestricted reports whether a rule's remote address scope admits internet hosts.
func remoteUnrestricted(remote []string) bool {
	if len(remote) == 0 {
		return true
	}
	for _, a := range remote {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "any", "*", "internet", "0.0.0.0/0", "::/0", "0.0.0.0/0.0.0.0", "0.0.0.0-255.255.255.255":
			return true
		}
		if publicRange(a) {
			return true
		}
	}
	return false
}

// publicRange reports a remote scope wide enough to count as the internet: an IPv4 prefix
// of /8 or shorter, or an IPv6 prefix of /16 or shorter, that is not private.
func publicRange(a string) bool {
	a = strings.TrimSpace(a)
	ipPart, maskPart, ok := strings.Cut(a, "/")
	if !ok {
		return false
	}
	ip := net.ParseIP(ipPart)
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	bits := -1
	if n, err := strconv.Atoi(maskPart); err == nil {
		bits = n
	} else if m := net.ParseIP(maskPart); m != nil && m.To4() != nil {
		ones, _ := net.IPMask(m.To4()).Size()
		bits = ones
	}
	if bits < 0 {
		return false
	}
	if ip.To4() != nil {
		return bits <= 8
	}
	return bits <= 16
}
