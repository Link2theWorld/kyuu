package zerotrust

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// ModuleID is the canonical Module 4 Zero Trust identifier.
	ModuleID = "module-4-zerotrust"

	RuleZT02PublicDatabase        = "zt02.public_database"
	RuleZT02PublicSSH             = "zt02.public_ssh"
	RuleZT02PublicManagementPanel = "zt02.public_management_panel"
	RuleZT06ContainerPrivilege    = "zt06.container_privileged_and_docker_sock"
)

// DefaultRules returns all deterministic Module 4 Zero Trust rules (ZT-02 and ZT-06).
func DefaultRules() []core.Rule {
	rules := []core.Rule{
		core.RuleFunc{
			RuleID:     RuleZT02PublicDatabase,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluatePublicDatabases(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT02PrivateCache,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluatePrivateCache(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT02AIServiceConfig,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateAIServiceConfig(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT02PublicSSH,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluatePublicSSH(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT02SSHPasswordLogin,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateSSHPasswordLogin(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT02PublicManagementPanel,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluatePublicManagementPanels(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleZT06ContainerPrivilege,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateContainerLeastPrivilege(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleUnconfirmedChange,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateUnconfirmedChanges(eval)
			},
		},
	}
	rules = append(rules, windowsRules()...)
	return append(rules, aiReconRules()...)
}

// RegisterAll registers all Module 4 Zero Trust rules into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("zerotrust: nil registry")
	}
	for _, r := range DefaultRules() {
		if _, exists := reg.Rule(r.ID()); exists {
			continue
		}
		if err := reg.RegisterRule(r); err != nil {
			return err
		}
	}
	return nil
}

type socketCandidate struct {
	targetID     string
	proto        string
	bindAddress  string
	iface        string
	port         int
	process      string
	service      string
	tunnel       string
	authEnabled  bool
	hasAuthInfo  bool
	signupOpen   bool
	hasSignup    bool
	reachability core.Reachability
	decoy        bool
	serviceBehind
}

func collectClassifiedSockets(eval core.EvalContext) []socketCandidate {
	type socketKey struct {
		targetID string
		proto    string
		port     int
	}
	bestByKey := make(map[socketKey]socketCandidate)
	var keyOrder []socketKey

	extEnabled := isExternalViewEnabled(eval.Config)
	extPortsCache := make(map[string]map[int]bool)

	for _, f := range eval.FactsOfKind("host.socket") {
		if f.TargetID == "" {
			continue
		}
		port, ok := intVal(f.Data, "port")
		if !ok || port <= 0 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(strVal(f.Data, "proto")))
		if proto == "" {
			proto = "tcp"
		}
		bindAddr := strings.TrimSpace(strVal(f.Data, "bind_address"))
		if bindAddr == "" {
			bindAddr = "0.0.0.0"
		}
		iface := strings.TrimSpace(strVal(f.Data, "interface"))
		tunnel := strings.TrimSpace(strVal(f.Data, "tunnel"))
		fwAllowed, hasFW := boolVal(f.Data, "firewall_allowed")
		privateClosed, _ := boolVal(f.Data, "private_closed")
		extVer, _ := boolVal(f.Data, "external_verified")

		extPorts, cached := extPortsCache[f.TargetID]
		if !cached {
			extPorts = externalOpenPortsForTarget(eval, f.TargetID)
			extPortsCache[f.TargetID] = extPorts
		}
		if extPorts[port] {
			extVer = true
		}

		tunnels := eval.TargetFacts(f.TargetID, "host.tunnel")
		seenAt := cmp.Or(core.SocketAddress(f.Data), bindAddr)
		reach := classifySocketReachability(seenAt, iface, tunnel, port, hasFW, fwAllowed, extEnabled && extVer, tunnels)
		if privateClosed && reach.Level == core.ReachInternalOnly {
			reach = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket", "firewall"}}
		}

		authEnabled, hasAuth := boolVal(f.Data, "auth_enabled")
		if explicitHasAuth, ok := boolVal(f.Data, "has_auth_info"); ok {
			hasAuth = explicitHasAuth
		}

		signupOpen, hasSignup := boolVal(f.Data, "signup_open")

		cand := socketCandidate{
			signupOpen:   signupOpen,
			hasSignup:    hasSignup,
			targetID:     f.TargetID,
			proto:        proto,
			bindAddress:  bindAddr,
			iface:        iface,
			port:         port,
			process:      strings.TrimSpace(strVal(f.Data, "process")),
			service:      strings.TrimSpace(strVal(f.Data, "service")),
			tunnel:       tunnel,
			authEnabled:  authEnabled,
			hasAuthInfo:  hasAuth,
			reachability: reach,
			decoy:        decoyRe.MatchString(strVal(f.Data, "unit")) || decoyRe.MatchString(strVal(f.Data, "process")),

			serviceBehind: identifyService(eval, f, proto, port),
		}

		sk := socketKey{targetID: f.TargetID, proto: proto, port: port}
		prev, exists := bestByKey[sk]
		if !exists {
			keyOrder = append(keyOrder, sk)
			bestByKey[sk] = cand
			continue
		}
		if cand.reachability.Level.RankWeight() > prev.reachability.Level.RankWeight() ||
			(cand.reachability.Level.RankWeight() == prev.reachability.Level.RankWeight() && isPreferredIPv4(cand.bindAddress, prev.bindAddress)) {
			bestByKey[sk] = cand
		}
	}

	sort.Slice(keyOrder, func(i, j int) bool {
		if keyOrder[i].targetID != keyOrder[j].targetID {
			return keyOrder[i].targetID < keyOrder[j].targetID
		}
		if keyOrder[i].port != keyOrder[j].port {
			return keyOrder[i].port < keyOrder[j].port
		}
		return keyOrder[i].proto < keyOrder[j].proto
	})

	out := make([]socketCandidate, 0, len(keyOrder))
	for _, k := range keyOrder {
		out = append(out, bestByKey[k])
	}
	return out
}

func evaluatePublicDatabases(eval core.EvalContext) ([]core.Finding, error) {
	kinds := []core.ServiceKind{core.ServiceDatabase, core.ServiceStore, core.ServiceFiles}
	return append(exposureFindings(eval, RuleZT02PublicDatabase, kinds...), routeFindings(eval, RuleZT02PublicDatabase, kinds...)...), nil
}

func evaluatePublicSSH(eval core.EvalContext) ([]core.Finding, error) {
	sockets := collectClassifiedSockets(eval)
	hosts := remediation.Hosts(eval.Facts)
	now := evalNow(eval)
	var findings []core.Finding

	for _, s := range sockets {
		if !isSSHSocket(s) {
			continue
		}
		if !s.reachability.IsPublic() || s.decoy || s.gitOverSSH() {
			continue
		}
		severity := core.RiskMedium
		if h := hosts[s.targetID]; h != nil && h.SSHD != nil {
			if h.SSHD.KeysOnly && answersAsSSHD(s, h.SSHD) {
				continue // only the holder of a key gets in, as it should be
			}
			if !h.SSHD.AcceptsPasswords() {
				severity = core.RiskLow
			}
		}

		ev := map[string]any{
			"zt_law":       string(core.LawZT02),
			"service":      "ssh",
			"process":      s.process,
			"bind_address": s.bindAddress,
			"port":         s.port,
			"proto":        s.proto,
		}

		assetID := fmt.Sprintf("%s:%s:%d", s.targetID, s.proto, s.port)
		f := core.Finding{
			RuleID:   RuleZT02PublicSSH,
			Module:   ModuleID,
			Title:    fmt.Sprintf("SSH %d open to the internet · %s", s.port, s.targetID),
			Severity: severity,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "socket",
				ID:       assetID,
				Name:     "ssh",
				Host:     s.targetID,
				Location: fmt.Sprintf("%s:%d", s.bindAddress, s.port),
				Scope:    core.AssetScopeHost,
			},
			Reachability: s.reachability,
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT02SSHRestrictTailscale,
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("ssh:%d", s.port))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	return findings, nil
}

func evaluatePublicManagementPanels(eval core.EvalContext) ([]core.Finding, error) {
	kinds := []core.ServiceKind{core.ServiceControl, core.ServiceDesktop, core.ServiceAdmin, core.ServiceMonitoring, core.ServiceApp}
	findings := append(exposureFindings(eval, RuleZT02PublicManagementPanel, kinds...), routeFindings(eval, RuleZT02PublicManagementPanel, kinds...)...)
	sockets := collectClassifiedSockets(eval)
	now := evalNow(eval)
	emitted := make(map[string]bool)

	// What is known about Traefik, and about web servers whose settings only a file or an audit without root showed
	// (not behind Cloudflare Tunnel / Tailscale).
	for _, rf := range eval.FactsOfKind("host.proxy_route") {
		if rf.TargetID == "" || slices.ContainsFunc(eval.TargetFacts(rf.TargetID, core.FactKindHostWebServer), func(w core.Fact) bool {
			return strVal(w.Data, "server") == strVal(rf.Data, "proxy_kind")
		}) {
			continue
		}
		pub, ok := boolVal(rf.Data, "public")
		if !ok || !pub {
			continue
		}
		upstream := strings.ToLower(strings.TrimSpace(strVal(rf.Data, "upstream")))
		hostHeader := strings.ToLower(strings.TrimSpace(strVal(rf.Data, "host")))
		svc, ok := panelBehindProxy(upstream, hostHeader, sockets, rf.TargetID)
		if !ok {
			continue
		}
		// Suppress if the target upstream is isolated via Cloudflare Tunnel.
		tunnels := eval.TargetFacts(rf.TargetID, "host.tunnel")
		if isProxyRouteBehindTunnel(upstream, hostHeader, tunnels) {
			continue
		}

		assetID := fmt.Sprintf("%s:proxy:%s", rf.TargetID, svc.Slug)
		if emitted[assetID] {
			continue
		}
		emitted[assetID] = true

		cfgPath := strVal(rf.Data, "config_path")
		ev := map[string]any{
			"zt_law":      string(core.LawZT02),
			"service":     svc.Slug,
			"proxy_kind":  strVal(rf.Data, "proxy_kind"),
			"config_path": cfgPath,
			"host":        strVal(rf.Data, "host"),
			"upstream":    strVal(rf.Data, "upstream"),
		}

		f := core.Finding{
			RuleID:   RuleZT02PublicManagementPanel,
			Module:   ModuleID,
			Title:    fmt.Sprintf("%s exposed via public reverse proxy · %s", svc.Display, rf.TargetID),
			Severity: core.RiskHigh,
			Impact:   svc.EffectiveImpact(),
			Asset: core.Asset{
				Type:     "proxy_route",
				ID:       assetID,
				Name:     svc.Display,
				Host:     rf.TargetID,
				Location: cfgPath,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"proxy_route"},
			},
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT02CloseRoute,
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(svc.Slug + ":" + hostHeader)
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	return findings, nil
}

// IsWindowsRule reports whether ruleID is one of the built-in Windows host rules.
func IsWindowsRule(ruleID string) bool {
	switch ruleID {
	case RuleZT02PublicRDP,
		RuleZT02PublicWinRM,
		RuleZT02PublicSMB,
		RuleZT02WindowsFirewallOff,
		RuleZT05WindowsRDPWithoutNLA,
		RuleZT05WindowsSMB1Enabled,
		RuleZT06WindowsDefenderOff,
		RuleZT06WindowsWritableAutorun:
		return true
	default:
		return false
	}
}

// decoyRe matches programs that pretend to be an SSH server, for attackers to waste their time on.
var decoyRe = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:cowrie|kippo|sshpot|sshesame|endlessh(?:-go)?|heralding|opencanaryd?|[a-z0-9]*honeypot|ssh-?tarpit)(?:[^a-z]|$)`)

// gitOverSSH reports whether a socket is the one through which Git comes to a server for repositories. It takes the keys
// of its users, and has no accounts of the host.
func (s socketCandidate) gitOverSSH() bool {
	return s.container != "" && s.known && !s.guess && slices.Contains([]string{"gitlab", "gitea", "forgejo", "gogs"}, s.svc.Slug)
}

func isSSHSocket(s socketCandidate) bool {
	svc := strings.ToLower(s.service)
	proc := strings.ToLower(s.process)
	return s.port == 22 || svc == "ssh" || proc == "sshd"
}

// answersAsSSHD reports whether the settings of the sshd of the host apply to the socket: a container or another SSH
// server has its own. systemd holds the socket until the first login.
func answersAsSSHD(s socketCandidate, sshd *remediation.HostSSHD) bool {
	return slices.Contains(sshd.Ports, s.port) && slices.Contains([]string{"sshd", "systemd"}, strings.ToLower(s.process))
}

func isProxyRouteBehindTunnel(upstream, hostHeader string, tunnels []core.Fact) bool {
	for _, tf := range tunnels {
		active, hasActive := boolVal(tf.Data, "active")
		if hasActive && !active {
			continue
		}
		kind := strings.ToLower(strVal(tf.Data, "kind"))
		proc := strings.ToLower(strVal(tf.Data, "process"))
		if kind != "cloudflare_tunnel" && proc != "cloudflared" && kind != "tailscale" && kind != "wireguard" {
			continue
		}
		tUp := strings.ToLower(strVal(tf.Data, "upstream"))
		tHost := strings.ToLower(strVal(tf.Data, "hostname"))
		if (tUp != "" && tUp == upstream) || (tHost != "" && tHost == hostHeader) {
			return true
		}
	}
	return false
}

func classifySocketReachability(
	bindAddr, iface, tunnel string,
	port int,
	hasFW, fwAllowed, externallyVerified bool,
	tunnels []core.Fact,
) core.Reachability {
	addr := strings.Trim(bindAddr, "[]")
	lowerTunnel := strings.ToLower(tunnel)
	lowerIface := strings.ToLower(iface)

	if isLoopbackAddr(addr) || lowerIface == "lo" {
		sources := []string{"socket"}
		if lowerTunnel != "" || matchesCloudflareTunnel(port, tunnels) {
			sources = append(sources, "cloudflare_tunnel")
		}
		return core.Reachability{
			Level:   core.ReachLocalOnly,
			Sources: sources,
		}
	}

	if isTunnelIsolated(addr, lowerIface, lowerTunnel, port, tunnels) {
		return core.Reachability{
			Level:   core.ReachInternalOnly,
			Sources: []string{"socket", "tunnel"},
		}
	}

	if isPrivateIP(addr) {
		return core.Reachability{
			Level:   core.ReachInternalOnly,
			Sources: []string{"socket"},
		}
	}

	if hasFW && !fwAllowed && !externallyVerified {
		return core.Reachability{
			Level:   core.ReachLocalOnly,
			Sources: []string{"socket", "firewall"},
		}
	}

	if externallyVerified {
		return core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
			Sources:  []string{"socket", "firewall", "external_view"},
		}
	}
	return core.Reachability{
		Level:    core.ReachPublicInferred,
		Verified: false,
		Sources:  []string{"socket", "firewall"},
	}
}

func isLoopbackAddr(addr string) bool {
	if addr == "localhost" || addr == "127.0.0.1" || addr == "::1" {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

func isTailscaleCGNAT(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func isPrivateIP(addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || isTailscaleCGNAT(ip)
}

func isTunnelIsolated(addr, lowerIface, lowerTunnel string, port int, tunnels []core.Fact) bool {
	switch lowerTunnel {
	case "tailscale", "headscale", "wireguard", "cloudflare_tunnel", "cloudflared":
		return true
	}
	if strings.HasPrefix(lowerIface, "tailscale") || strings.HasPrefix(lowerIface, "wg") {
		return true
	}
	if ip := net.ParseIP(addr); ip != nil && isTailscaleCGNAT(ip) {
		return true
	}
	for _, tf := range tunnels {
		active, hasActive := boolVal(tf.Data, "active")
		if hasActive && !active {
			continue
		}
		if tIface := strings.ToLower(strVal(tf.Data, "interface")); tIface != "" && tIface == lowerIface {
			return true
		}
		for _, cidr := range strSliceVal(tf.Data, "addresses") {
			hostPart := strings.Split(cidr, "/")[0]
			if hostPart != "" && hostPart == addr {
				return true
			}
		}
	}
	return matchesCloudflareTunnel(port, tunnels) && isLoopbackAddr(addr)
}

func matchesCloudflareTunnel(port int, tunnels []core.Fact) bool {
	portSuffix := fmt.Sprintf(":%d", port)
	for _, tf := range tunnels {
		kind := strings.ToLower(strVal(tf.Data, "kind"))
		proc := strings.ToLower(strVal(tf.Data, "process"))
		if kind != "cloudflare_tunnel" && proc != "cloudflared" {
			continue
		}
		active, hasActive := boolVal(tf.Data, "active")
		if hasActive && !active {
			continue
		}
		upstream := strVal(tf.Data, "upstream")
		if strings.HasSuffix(upstream, portSuffix) || strings.Contains(upstream, portSuffix+"/") {
			return true
		}
	}
	return false
}

func isExternalViewEnabled(cfg *core.Config) bool {
	if cfg == nil {
		return true
	}
	return cfg.ExternalView.ShodanEnabled() || cfg.ExternalView.ExternalProbeEnabled()
}

func externalOpenPortsForTarget(eval core.EvalContext, targetID string) map[int]bool {
	res := make(map[int]bool)
	for _, f := range eval.TargetFacts(targetID, "external.exposure") {
		switch raw := f.Data["open_ports"].(type) {
		case []int:
			for _, p := range raw {
				res[p] = true
			}
		case []any:
			for _, item := range raw {
				if p, ok := anyToInt(item); ok {
					res[p] = true
				}
			}
		}
	}
	return res
}

func isPreferredIPv4(cand, current string) bool {
	return !strings.Contains(cand, ":") && strings.Contains(current, ":")
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func evalNow(eval core.EvalContext) time.Time {
	if !eval.Now.IsZero() {
		return eval.Now.UTC()
	}
	return time.Now().UTC()
}

func attachSingleRemediation(f *core.Finding) {
	if f == nil {
		return
	}
	s := []core.Finding{*f}
	remediation.AttachRemediations(nil, s, nil)
	*f = s[0]
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func intVal(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	return anyToInt(m[key])
}

func anyToInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n, true
		}
	}
	return 0, false
}

func boolVal(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	switch v := m[key].(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1":
			return true, true
		case "false", "no", "0":
			return false, true
		}
	}
	return false, false
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
