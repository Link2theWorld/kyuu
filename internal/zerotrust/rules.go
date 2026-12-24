package zerotrust

import (
	"context"
	"fmt"
	"net"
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
	}
	rules = append(rules, windowsRules()...)
	return append(rules, aiReconRules()...)
}

// RegisterAll registers all Module 4 Zero Trust rules into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("zerotrust: nil registry")
	}
	for _, tpl := range WindowsTemplates() {
		if _, exists := reg.RemediationTemplate(tpl.ID()); exists {
			continue
		}
		if err := reg.RegisterRemediationTemplate(tpl); err != nil {
			return err
		}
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
	pkg          string
	tunnel       string
	authEnabled  bool
	hasAuthInfo  bool
	signupOpen   bool
	hasSignup    bool
	reachability core.Reachability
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

		service := strings.TrimSpace(strVal(f.Data, "service"))
		if service == "" || isGenericServiceLabel(service) {
			if ai, ok := aiServiceFromContainers(eval, f.TargetID, port); ok {
				service = ai.Slug
			}
		}

		tunnels := eval.TargetFacts(f.TargetID, "host.tunnel")
		reach := classifySocketReachability(bindAddr, iface, tunnel, port, hasFW, fwAllowed, extEnabled && extVer, tunnels)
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
			service:      service,
			pkg:          strings.TrimSpace(strVal(f.Data, "package")),
			tunnel:       tunnel,
			authEnabled:  authEnabled,
			hasAuthInfo:  hasAuth,
			reachability: reach,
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
	sockets := collectClassifiedSockets(eval)
	now := evalNow(eval)
	var findings []core.Finding

	for _, s := range sockets {
		dbDisplay, dbSlug, isDB := identifyDatabaseSocket(s)
		if !isDB {
			continue
		}
		if !s.reachability.IsPublic() {
			continue
		}

		ev := map[string]any{
			"zt_law":       string(core.LawZT02),
			"service":      dbSlug,
			"process":      s.process,
			"bind_address": s.bindAddress,
			"port":         s.port,
			"proto":        s.proto,
		}
		if s.hasAuthInfo {
			ev["auth_enabled"] = s.authEnabled
		}

		assetID := fmt.Sprintf("%s:%s:%d", s.targetID, s.proto, s.port)
		f := core.Finding{
			RuleID:   RuleZT02PublicDatabase,
			Module:   ModuleID,
			Title:    fmt.Sprintf("%s %d open to the internet", dbDisplay, s.port),
			Severity: core.RiskCritical,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "socket",
				ID:       assetID,
				Name:     dbDisplay,
				Host:     s.targetID,
				Location: fmt.Sprintf("%s:%d", s.bindAddress, s.port),
				Scope:    core.AssetScopeHost,
			},
			Reachability: s.reachability,
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT02ClosePort,
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("%s:%d", dbSlug, s.port))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	return findings, nil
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
		if !s.reachability.IsPublic() {
			continue
		}
		severity := core.RiskMedium
		if h := hosts[s.targetID]; h != nil && h.SSHD != nil && !h.SSHD.AcceptsPasswords() {
			severity = core.RiskLow // only the holder of a key gets in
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
		if isWindowsTarget(eval, s.targetID) {
			f.Remediation = winExposureRemediation(winSocketFirewall(eval, s), s)
		}
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	return findings, nil
}

func evaluatePublicManagementPanels(eval core.EvalContext) ([]core.Finding, error) {
	sockets := collectClassifiedSockets(eval)
	now := evalNow(eval)
	var findings []core.Finding
	emitted := make(map[string]bool)

	// 1. Direct listening sockets for Portainer, Coolify, Dokploy, Grafana.
	for _, s := range sockets {
		display, slug, impact, isPanel := identifyManagementPanelSocket(s)
		if !isPanel {
			continue
		}
		// Strictly suppress panels isolated behind Tailscale, WireGuard, Cloudflare Tunnel, or loopback (neg-01, neg-05).
		if !s.reachability.IsPublic() {
			continue
		}

		assetID := fmt.Sprintf("%s:%s:%d", s.targetID, s.proto, s.port)
		if emitted[assetID] {
			continue
		}
		emitted[assetID] = true

		ev := map[string]any{
			"zt_law":       string(core.LawZT02),
			"service":      slug,
			"process":      s.process,
			"bind_address": s.bindAddress,
			"port":         s.port,
			"proto":        s.proto,
		}

		severity := core.RiskHigh
		title := fmt.Sprintf("%s %d open to the internet", display, s.port)
		if ai, ok := core.AIServiceBySlug(slug); ok {
			if ai.Critical {
				severity = core.RiskCritical
			}
			if s.hasAuthInfo {
				ev["auth_enabled"] = s.authEnabled
				if !s.authEnabled {
					title += " · no auth"
					severity = core.RiskCritical
				}
			}
			if s.hasSignup {
				ev["signup_open"] = s.signupOpen
				if s.signupOpen {
					title += " · signup open"
				}
			}
		}

		f := core.Finding{
			RuleID:   RuleZT02PublicManagementPanel,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "socket",
				ID:       assetID,
				Name:     display,
				Host:     s.targetID,
				Location: fmt.Sprintf("%s:%d", s.bindAddress, s.port),
				Scope:    core.AssetScopeHost,
			},
			Reachability: s.reachability,
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT02ClosePort,
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("%s:%d", slug, s.port))
		if isWindowsTarget(eval, s.targetID) {
			f.Remediation = winExposureRemediation(winSocketFirewall(eval, s), s)
		}
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	// 2. Public reverse-proxy routes forwarding directly to a management panel (not behind Cloudflare Tunnel / Tailscale).
	for _, rf := range eval.FactsOfKind("host.proxy_route") {
		if rf.TargetID == "" {
			continue
		}
		pub, ok := boolVal(rf.Data, "public")
		if !ok || !pub {
			continue
		}
		upstream := strings.ToLower(strings.TrimSpace(strVal(rf.Data, "upstream")))
		hostHeader := strings.ToLower(strings.TrimSpace(strVal(rf.Data, "host")))
		display, slug, impact, isPanel := identifyPanelFromProxy(upstream, hostHeader, sockets, rf.TargetID)
		if !isPanel {
			continue
		}
		// Suppress if the target upstream is isolated via Cloudflare Tunnel.
		tunnels := eval.TargetFacts(rf.TargetID, "host.tunnel")
		if isProxyRouteBehindTunnel(upstream, hostHeader, tunnels) {
			continue
		}

		assetID := fmt.Sprintf("%s:proxy:%s", rf.TargetID, slug)
		if emitted[assetID] {
			continue
		}
		emitted[assetID] = true

		cfgPath := strVal(rf.Data, "config_path")
		ev := map[string]any{
			"zt_law":      string(core.LawZT02),
			"service":     slug,
			"proxy_kind":  strVal(rf.Data, "proxy_kind"),
			"config_path": cfgPath,
			"host":        strVal(rf.Data, "host"),
			"upstream":    strVal(rf.Data, "upstream"),
		}

		f := core.Finding{
			RuleID:   RuleZT02PublicManagementPanel,
			Module:   ModuleID,
			Title:    fmt.Sprintf("%s exposed via public reverse proxy · %s", display, rf.TargetID),
			Severity: core.RiskHigh,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "proxy_route",
				ID:       assetID,
				Name:     display,
				Host:     rf.TargetID,
				Location: cfgPath,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"proxy_route"},
			},
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT02ClosePort,
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(slug + ":" + hostHeader)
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

func identifyDatabaseSocket(s socketCandidate) (displayName, slug string, ok bool) {
	combined := strings.ToLower(s.service + " " + s.process + " " + s.pkg)
	switch {
	case s.port == 6379 || strings.Contains(combined, "redis"):
		return "Redis", "redis", true
	case s.port == 5432 || strings.Contains(combined, "postgres"):
		return "PostgreSQL", "postgresql", true
	case s.port == 3306 || strings.Contains(combined, "mysql") || strings.Contains(combined, "mariadb"):
		return "MySQL", "mysql", true
	case s.port == 27017 || strings.Contains(combined, "mongo"):
		return "MongoDB", "mongodb", true
	default:
		return "", "", false
	}
}

func isSSHSocket(s socketCandidate) bool {
	svc := strings.ToLower(s.service)
	proc := strings.ToLower(s.process)
	return s.port == 22 || svc == "ssh" || proc == "sshd"
}

func identifyManagementPanelSocket(s socketCandidate) (displayName, slug string, impact core.ImpactLevel, ok bool) {
	proc := strings.ToLower(strings.TrimSpace(s.process))
	svc := strings.ToLower(strings.TrimSpace(s.service))
	pkg := strings.ToLower(strings.TrimSpace(s.pkg))

	// Exclude reverse-proxy ingress daemons (e.g. Coolify's Traefik "coolify-proxy" on 80/443);
	// public proxy routes forwarding to an actual panel are evaluated separately via host.proxy_route facts.
	switch proc {
	case "traefik", "caddy", "nginx", "haproxy", "envoy":
		return "", "", "", false
	}
	if strings.HasSuffix(svc, "-proxy") || svc == "proxy" || svc == "reverse-proxy" {
		return "", "", "", false
	}

	if ai, ok := aiServiceForSocket(s); ok {
		return ai.Display, ai.Slug, ai.Impact, true
	}

	switch {
	case proc == "portainer" || svc == "portainer" || pkg == "portainer":
		return "Portainer", "portainer", core.ImpactRootOrEscape, true
	case proc == "coolify" || svc == "coolify" || svc == "coolify-panel" || pkg == "coolify":
		return "Coolify", "coolify", core.ImpactRootOrEscape, true
	case proc == "dokploy" || svc == "dokploy" || svc == "dokploy-panel" || pkg == "dokploy":
		return "Dokploy", "dokploy", core.ImpactRootOrEscape, true
	case proc == "grafana" || proc == "grafana-server" || svc == "grafana" || pkg == "grafana":
		return "Grafana", "grafana", core.ImpactDataExposure, true
	default:
		return "", "", "", false
	}
}

func identifyPanelFromProxy(upstream, hostHeader string, sockets []socketCandidate, targetID string) (string, string, core.ImpactLevel, bool) {
	if ai, ok := core.AIServiceForHostname(hostHeader); ok {
		return ai.Display, ai.Slug, ai.Impact, true
	}
	combined := upstream + " " + hostHeader
	switch {
	case strings.Contains(combined, "portainer"):
		return "Portainer", "portainer", core.ImpactRootOrEscape, true
	case strings.Contains(combined, "coolify"):
		return "Coolify", "coolify", core.ImpactRootOrEscape, true
	case strings.Contains(combined, "dokploy"):
		return "Dokploy", "dokploy", core.ImpactRootOrEscape, true
	case strings.Contains(combined, "grafana"):
		return "Grafana", "grafana", core.ImpactDataExposure, true
	}
	// Check if upstream points to 127.0.0.1:<port> where <port> is a local panel socket on targetID.
	for _, s := range sockets {
		if s.targetID != targetID {
			continue
		}
		portToken := fmt.Sprintf("127.0.0.1:%d", s.port)
		localhostToken := fmt.Sprintf("localhost:%d", s.port)
		if strings.Contains(upstream, portToken) || strings.Contains(upstream, localhostToken) {
			return identifyManagementPanelSocket(s)
		}
	}
	return "", "", "", false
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

func isMgmtPlaneSocket(s socketCandidate) bool {
	if isSSHSocket(s) || isWindowsRemoteSocket(s) {
		return true
	}
	if _, _, ok := identifyDatabaseSocket(s); ok {
		return true
	}
	if _, _, _, ok := identifyManagementPanelSocket(s); ok {
		return true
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

// aiServiceForSocket identifies a self-hosted AI service by its service label, process, or unique default port.
func aiServiceForSocket(s socketCandidate) (core.AIService, bool) {
	if ai, ok := core.AIServiceBySlug(s.service); ok {
		return ai, true
	}
	return core.AIServiceForProcess(s.process, s.port)
}

// aiServiceFromContainers maps a published host port to the AI service image of the container publishing it.
func aiServiceFromContainers(eval core.EvalContext, targetID string, port int) (core.AIService, bool) {
	for _, cf := range eval.TargetFacts(targetID, "container.runtime") {
		ai, ok := core.AIServiceForImage(strVal(cf.Data, "image"))
		if !ok {
			continue
		}
		for _, hp := range core.PublishedHostPorts(strSliceVal(cf.Data, "ports")) {
			if hp == port {
				return ai, true
			}
		}
	}
	return core.AIService{}, false
}

func isGenericServiceLabel(service string) bool {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "", "http", "https", "http-alt", "https-alt", "tcp-unknown", "unknown":
		return true
	}
	return false
}
