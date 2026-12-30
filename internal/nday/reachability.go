package nday

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// SocketMatch captures the winning listening socket correlated with an installed package.
type SocketMatch struct {
	Proto       string
	BindAddress string
	Interface   string
	Port        int
	Process     string
	Service     string
	Tunnel      string
	LoadedBy    string // the program that listens, when the package is a library that it has loaded
}

// IsExternalViewPermitted reports whether EvalContext permits treating ports as externally verified.
// When eval.Config is non-nil, external verification is strictly disabled if Mode == ExternalViewNone.
func IsExternalViewPermitted(cfg *core.Config) bool {
	if cfg == nil {
		return true
	}
	return collectors.IsExternalViewEnabled(cfg.ExternalView)
}

// ClassifySocketReachability deterministically classifies network exposure of a single host.socket fact
// by combining bind address, interface, host firewall, zero-trust tunnels (Tailscale / WireGuard / Cloudflare Tunnel),
// reverse proxy routes, and optional external view facts.
func ClassifySocketReachability(targetID string, socketFact core.Fact, eval core.EvalContext) core.Reachability {
	d := socketFact.Data
	bindAddr := core.SocketAddress(d)
	iface := strings.TrimSpace(strVal(d["interface"]))
	port := intVal(d["port"])
	process := strings.TrimSpace(strVal(d["process"]))
	service := strings.TrimSpace(strVal(d["service"]))
	tunnel := strings.ToLower(strings.TrimSpace(strVal(d["tunnel"])))
	fwAllowed, hasFW := boolVal(d["firewall_allowed"])
	extFlag, _ := boolVal(d["external_verified"])

	extPermitted := IsExternalViewPermitted(eval.Config)
	openExtPorts := collectVerifiedExternalPorts(targetID, eval, extPermitted)

	if tunnel == "" {
		tunnel = matchTunnelForSocket(targetID, bindAddr, iface, port, eval)
	}

	// 1. Loopback bind (127.0.0.1, ::1, localhost)
	if isLoopbackAddr(bindAddr) {
		if pubProxy, proxyVerified := isFrontedByPublicReverseProxy(targetID, bindAddr, port, service, process, eval, extPermitted, openExtPorts); pubProxy {
			if proxyVerified {
				return core.Reachability{
					Level:    core.ReachPublicVerified,
					Verified: true,
					Sources:  []string{"socket", "reverse_proxy", "external_view"},
					Detail:   fmt.Sprintf("%s:%d via public reverse proxy", bindAddr, port),
				}
			}
			return core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"socket", "reverse_proxy"},
				Detail:   fmt.Sprintf("%s:%d via public reverse proxy", bindAddr, port),
			}
		}

		sources := []string{"socket"}
		detail := fmt.Sprintf("%s:%d", bindAddr, port)
		if tunnel == "cloudflare_tunnel" || tunnel == "cloudflared" {
			sources = append(sources, "cloudflare_tunnel")
			detail = fmt.Sprintf("%s:%d behind cloudflare_tunnel", bindAddr, port)
		}
		return core.Reachability{
			Level:    core.ReachLocalOnly,
			Verified: false,
			Sources:  sources,
			Detail:   detail,
		}
	}

	// 2. Zero-trust mesh (Tailscale 100.64.0.0/10 / WireGuard) or private RFC1918 / ULA network bind
	if isMeshOrPrivateBind(bindAddr, iface, tunnel) {
		if pubProxy, proxyVerified := isFrontedByPublicReverseProxy(targetID, bindAddr, port, service, process, eval, extPermitted, openExtPorts); pubProxy {
			if proxyVerified {
				return core.Reachability{
					Level:    core.ReachPublicVerified,
					Verified: true,
					Sources:  []string{"socket", "reverse_proxy", "external_view"},
					Detail:   fmt.Sprintf("%s:%d via public reverse proxy", bindAddr, port),
				}
			}
			return core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"socket", "reverse_proxy"},
				Detail:   fmt.Sprintf("%s:%d via public reverse proxy", bindAddr, port),
			}
		}

		sources := []string{"socket"}
		if tunnel != "" {
			sources = append(sources, tunnel)
		} else if collectors.IsTailscaleIP(bindAddr) || strings.HasPrefix(iface, "tailscale") {
			sources = append(sources, "tailscale")
		} else if strings.HasPrefix(iface, "wg") {
			sources = append(sources, "wireguard")
		}
		return core.Reachability{
			Level:    core.ReachInternalOnly,
			Verified: false,
			Sources:  sources,
			Detail:   fmt.Sprintf("%s:%d", bindAddr, port),
		}
	}

	// 3. Wildcard (0.0.0.0, ::, *) or public IP bind
	verifiedExternally := extPermitted && (extFlag || openExtPorts[port])
	if verifiedExternally {
		sources := []string{"socket"}
		if hasFW {
			sources = append(sources, "firewall")
		}
		sources = append(sources, "external_view")
		return core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
			Sources:  sources,
			Detail:   fmt.Sprintf("%s:%d", bindAddr, port),
		}
	}

	if hasFW && !fwAllowed {
		// Check whether a public reverse proxy exposes this backend port anyway.
		if pubProxy, proxyVerified := isFrontedByPublicReverseProxy(targetID, bindAddr, port, service, process, eval, extPermitted, openExtPorts); pubProxy {
			if proxyVerified {
				return core.Reachability{
					Level:    core.ReachPublicVerified,
					Verified: true,
					Sources:  []string{"socket", "firewall", "reverse_proxy", "external_view"},
					Detail:   fmt.Sprintf("%s:%d via public reverse proxy", bindAddr, port),
				}
			}
			return core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"socket", "firewall", "reverse_proxy"},
				Detail:   fmt.Sprintf("%s:%d via public reverse proxy", bindAddr, port),
			}
		}
		return core.Reachability{
			Level:    core.ReachInternalOnly,
			Verified: false,
			Sources:  []string{"socket", "firewall"},
			Detail:   fmt.Sprintf("%s:%d blocked by host firewall", bindAddr, port),
		}
	}

	sources := []string{"socket"}
	if hasFW {
		sources = append(sources, "firewall")
	}
	return core.Reachability{
		Level:    core.ReachPublicInferred,
		Verified: false,
		Sources:  sources,
		Detail:   fmt.Sprintf("%s:%d", bindAddr, port),
	}
}

// ClassifyPackageReachability correlates a host.package fact with listening sockets, Docker port mappings,
// reverse proxy routes, and runtime flags to produce a deterministic Reachability classification. A package of the
// host is also reached through the services that have loaded a library of it.
func ClassifyPackageReachability(targetID string, pkgFact core.Fact, eval core.EvalContext) (core.Reachability, *SocketMatch) {
	d := pkgFact.Data
	pkgName := strings.TrimSpace(strVal(d["name"]))
	pkgSource := strings.TrimSpace(strVal(d["source"]))
	running, _ := boolVal(d["running"])
	listenPort := intVal(d["listening_port"])
	services := strSliceVal(d["services"])
	manager := strVal(d["manager"])
	ofHost := manager == "dpkg" || manager == "rpm" || manager == "apk"

	socketFacts := eval.TargetFacts(targetID, collectors.FactHostSocket)
	var bestReach core.Reachability
	var bestSock *SocketMatch
	foundSocket := false

	for _, sf := range socketFacts {
		sd := sf.Data
		process := strVal(sd["process"])
		if published, _ := boolVal(sd["published"]); ofHost && (published || strVal(sd["container"]) != "" || core.ContainerProcess(process)) {
			continue // what listens there is in a container, with packages of its own
		}
		loadedBy := ""
		if !socketMatchesPackage(sf, pkgName, pkgSource, listenPort) {
			if unit := strVal(sd["unit"]); unit == "" || !slices.Contains(services, unit) {
				continue
			}
			if !processNamesPackage(sf, pkgName, pkgSource) {
				loadedBy = cmp.Or(process, strVal(sd["unit"]))
			}
		}
		r := ClassifySocketReachability(targetID, sf, eval)
		if !foundSocket || isHigherReachability(r, bestReach) {
			foundSocket = true
			bestReach = r
			bestSock = &SocketMatch{
				Proto:       strVal(sd["proto"]),
				BindAddress: strVal(sd["bind_address"]),
				Interface:   strVal(sd["interface"]),
				Port:        intVal(sd["port"]),
				Process:     process,
				Service:     strVal(sd["service"]),
				Tunnel:      strVal(sd["tunnel"]),
				LoadedBy:    loadedBy,
			}
		}
	}
	if foundSocket {
		return bestReach, bestSock
	}

	// Check Docker published port mappings if a container corresponds to pkgName.
	if !ofHost {
		if cReach, cSock, ok := classifyDockerPortForPackage(targetID, pkgName, eval); ok {
			return cReach, cSock
		}
	}

	if running || len(services) > 0 {
		return core.Reachability{
			Level:    core.ReachLocalOnly,
			Verified: false,
			Sources:  []string{"package_runtime"},
			Detail:   pkgName + " running without network listener",
		}, nil
	}

	return core.Reachability{
		Level:    core.ReachInstalledNotRunning,
		Verified: false,
		Sources:  []string{"package_db"},
		Detail:   pkgName + " installed, not running",
	}, nil
}

// ClassifyDependencyReachability classifies reachability for a repo.dependency fact.
func ClassifyDependencyReachability(targetID string, depFact core.Fact, eval core.EvalContext) core.Reachability {
	d := depFact.Data
	if explicit := core.ReachabilityLevel(strings.TrimSpace(strVal(d["reachability"]))); explicit.Valid() {
		return core.Reachability{
			Level:    explicit,
			Verified: explicit == core.ReachPublicVerified && IsExternalViewPermitted(eval.Config),
			Sources:  []string{"repo_manifest"},
		}
	}
	if running, hasRunning := boolVal(d["running"]); hasRunning && !running {
		return core.Reachability{
			Level:    core.ReachInstalledNotRunning,
			Verified: false,
			Sources:  []string{"repo_manifest"},
		}
	}

	pkgName := strings.TrimSpace(strVal(d["package"]))
	manifestPath := strings.TrimSpace(strVal(d["manifest_path"]))

	// If a host socket directly binds this dependency package, inherit its socket reachability.
	for _, sf := range eval.TargetFacts(targetID, collectors.FactHostSocket) {
		if strings.EqualFold(strVal(sf.Data["package"]), pkgName) && pkgName != "" {
			return ClassifySocketReachability(targetID, sf, eval)
		}
	}

	reach := core.Reachability{
		Level:    core.ReachInternalOnly,
		Verified: false,
		Sources:  []string{"repo_manifest"},
		Detail:   manifestPath,
	}
	// A web shop is what visitors of the website meet. Of the packages that it brings along, nobody can tell.
	if strVal(d["program"]) != "" {
		for _, sf := range eval.TargetFacts(targetID, collectors.FactHostSocket) {
			if port := intVal(sf.Data["port"]); port != 80 && port != 443 || strings.EqualFold(strVal(sf.Data["proto"]), "udp") {
				continue
			}
			if at := ClassifySocketReachability(targetID, sf, eval); isHigherReachability(at, reach) {
				reach = at
			}
		}
	}
	return reach
}

func isHigherReachability(cand, cur core.Reachability) bool {
	cw := cand.Level.RankWeight()
	kw := cur.Level.RankWeight()
	if cw != kw {
		return cw > kw
	}
	return cand.Verified && !cur.Verified
}

func socketMatchesPackage(sf core.Fact, pkgName, pkgSource string, pkgListenPort int) bool {
	if sPkg := strings.TrimSpace(strVal(sf.Data["package"])); sPkg != "" {
		return strings.EqualFold(sPkg, pkgName) || pkgSource != "" && strings.EqualFold(sPkg, pkgSource)
	}
	return pkgListenPort > 0 && intVal(sf.Data["port"]) == pkgListenPort || processNamesPackage(sf, pkgName, pkgSource)
}

// processNamesPackage reports whether the listening program is called like the package.
func processNamesPackage(sf core.Fact, pkgName, pkgSource string) bool {
	pkg, known := core.ServiceNamed(pkgName)
	if !known {
		pkg, known = core.ServiceNamed(pkgSource)
	}
	for _, key := range []string{"service", "process"} {
		token := strings.TrimSpace(strVal(sf.Data[key]))
		if token == "" {
			continue
		}
		if strings.EqualFold(token, pkgName) || (pkgSource != "" && strings.EqualFold(token, pkgSource)) {
			return true
		}
		if svc, ok := core.ServiceNamed(token); ok && known && svc.Slug == pkg.Slug {
			return true
		}
	}
	return false
}

func classifyDockerPortForPackage(targetID, pkgName string, eval core.EvalContext) (core.Reachability, *SocketMatch, bool) {
	if pkgName == "" {
		return core.Reachability{}, nil, false
	}
	extPermitted := IsExternalViewPermitted(eval.Config)
	openExtPorts := collectVerifiedExternalPorts(targetID, eval, extPermitted)

	for _, cf := range eval.TargetFacts(targetID, collectors.FactContainerRuntime) {
		cName := strings.TrimSpace(strVal(cf.Data["name"]))
		cImg := strings.TrimSpace(strVal(cf.Data["image"]))
		if !strings.EqualFold(cName, pkgName) && !strings.HasPrefix(strings.ToLower(cImg), strings.ToLower(pkgName)+":") {
			continue
		}
		for _, spec := range strSliceVal(cf.Data["ports"]) {
			bindHost, hostPort, ok := parseDockerPortMapping(spec)
			if !ok {
				continue
			}
			synthSocket := core.Fact{
				TargetID: targetID,
				Kind:     collectors.FactHostSocket,
				Data: map[string]any{
					"proto":             "tcp",
					"bind_address":      bindHost,
					"port":              hostPort,
					"process":           "docker-proxy",
					"service":           cName,
					"external_verified": extPermitted && openExtPorts[hostPort],
				},
			}
			r := ClassifySocketReachability(targetID, synthSocket, eval)
			r.Sources = appendUniqueStr(r.Sources, "docker_port")
			return r, &SocketMatch{
				Proto:       "tcp",
				BindAddress: bindHost,
				Port:        hostPort,
				Process:     "docker-proxy",
				Service:     cName,
			}, true
		}
		// Check if a public reverse proxy routes directly to containerName:port
		if pubProxy, proxyVerified := isFrontedByPublicReverseProxy(targetID, cName, 0, cName, cName, eval, extPermitted, openExtPorts); pubProxy {
			lvl := core.ReachPublicInferred
			sources := []string{"container_runtime", "reverse_proxy"}
			if proxyVerified {
				lvl = core.ReachPublicVerified
				sources = append(sources, "external_view")
			}
			return core.Reachability{
				Level:    lvl,
				Verified: proxyVerified,
				Sources:  sources,
				Detail:   cName + " via public reverse proxy",
			}, nil, true
		}
	}
	return core.Reachability{}, nil, false
}

// parseDockerPortMapping parses strings like "0.0.0.0:8080->8080/tcp", "127.0.0.1:8080:8080", or "8080:80".
func parseDockerPortMapping(spec string) (bindHost string, hostPort int, ok bool) {
	s := strings.TrimSpace(spec)
	if arrow := strings.Index(s, "->"); arrow > 0 {
		lhs := s[:arrow]
		host, portStr, err := splitHostPortLoose(lhs)
		if err != nil {
			return "", 0, false
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 {
			return "", 0, false
		}
		if host == "" {
			host = "0.0.0.0"
		}
		return host, p, true
	}
	parts := strings.Split(strings.SplitN(s, "/", 2)[0], ":")
	switch len(parts) {
	case 2:
		p, err := strconv.Atoi(parts[0])
		if err != nil || p <= 0 {
			return "", 0, false
		}
		return "0.0.0.0", p, true
	case 3:
		p, err := strconv.Atoi(parts[1])
		if err != nil || p <= 0 {
			return "", 0, false
		}
		host := strings.Trim(parts[0], "[]")
		if host == "" {
			host = "0.0.0.0"
		}
		return host, p, true
	default:
		return "", 0, false
	}
}

func splitHostPortLoose(s string) (string, string, error) {
	lastColon := strings.LastIndex(s, ":")
	if lastColon < 0 {
		return "", "", fmt.Errorf("missing port in %q", s)
	}
	return strings.Trim(s[:lastColon], "[]"), s[lastColon+1:], nil
}

func collectVerifiedExternalPorts(targetID string, eval core.EvalContext, extPermitted bool) map[int]bool {
	out := make(map[int]bool)
	if !extPermitted {
		return out
	}
	for _, f := range eval.TargetFacts(targetID, collectors.FactExternalExposure) {
		for _, p := range intSliceVal(f.Data["open_ports"]) {
			if p > 0 {
				out[p] = true
			}
		}
	}
	return out
}

func matchTunnelForSocket(targetID, bindAddr, iface string, port int, eval core.EvalContext) string {
	for _, tf := range eval.TargetFacts(targetID, collectors.FactHostTunnel) {
		active, hasActive := boolVal(tf.Data["active"])
		if hasActive && !active {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(strVal(tf.Data["kind"])))
		tIface := strings.TrimSpace(strVal(tf.Data["interface"]))
		if iface != "" && tIface != "" && strings.EqualFold(iface, tIface) {
			return kind
		}
		for _, cidr := range strSliceVal(tf.Data["addresses"]) {
			ipOnly := strings.SplitN(cidr, "/", 2)[0]
			if ipOnly != "" && ipOnly == bindAddr {
				return kind
			}
		}
		upstream := strings.TrimSpace(strVal(tf.Data["upstream"]))
		if upstream != "" && port > 0 {
			uHost, uPort := extractUpstreamHostPort(upstream)
			if uPort == port && (uHost == bindAddr || (isLoopbackAddr(uHost) && isLoopbackAddr(bindAddr))) {
				return kind
			}
		}
	}
	return ""
}

func isFrontedByPublicReverseProxy(
	targetID, bindAddr string,
	port int,
	service, process string,
	eval core.EvalContext,
	extPermitted bool,
	openExtPorts map[int]bool,
) (bool, bool) {
	routes := eval.TargetFacts(targetID, collectors.FactHostProxyRoute)
	if len(routes) == 0 {
		return false, false
	}

	// Determine whether the host's public proxy listener (80/443) is externally verified.
	proxyPortVerified := extPermitted && (openExtPorts[80] || openExtPorts[443])
	if extPermitted && !proxyPortVerified {
		for _, sf := range eval.TargetFacts(targetID, collectors.FactHostSocket) {
			sp := intVal(sf.Data["port"])
			if sp == 80 || sp == 443 {
				if ev, _ := boolVal(sf.Data["external_verified"]); ev {
					proxyPortVerified = true
					break
				}
			}
		}
	}

	for _, rf := range routes {
		pub, _ := boolVal(rf.Data["public"])
		if !pub {
			continue
		}
		upstream := strings.TrimSpace(strVal(rf.Data["upstream"]))
		if upstream == "" {
			continue
		}
		uHost, uPort := extractUpstreamHostPort(upstream)
		if port > 0 && uPort == port {
			if strings.EqualFold(uHost, bindAddr) ||
				(isLoopbackAddr(bindAddr) && (isLoopbackAddr(uHost) || collectors.IsWildcardBind(uHost))) ||
				(collectors.IsWildcardBind(bindAddr) && isLoopbackAddr(uHost)) {
				return true, proxyPortVerified
			}
		}
		if port == 0 && uHost != "" {
			if strings.EqualFold(uHost, bindAddr) ||
				(service != "" && strings.EqualFold(uHost, service)) ||
				(process != "" && strings.EqualFold(uHost, process)) {
				return true, proxyPortVerified
			}
		}
	}
	return false, false
}

func extractUpstreamHostPort(upstream string) (host string, port int) {
	s := strings.TrimSpace(upstream)
	scheme := ""
	if idx := strings.Index(s, "://"); idx > 0 {
		scheme = strings.ToLower(s[:idx])
		s = s[idx+3:]
	}
	s = strings.SplitN(s, "/", 2)[0]
	if h, pStr, err := splitHostPortLoose(s); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil {
			return h, p
		}
	}
	if scheme == "https" {
		return strings.Trim(s, "[]"), 443
	}
	if scheme == "http" {
		return strings.Trim(s, "[]"), 80
	}
	return strings.Trim(s, "[]"), 0
}

func isLoopbackAddr(addr string) bool {
	return collectors.IsLoopbackBind(addr)
}

func isMeshOrPrivateBind(bindAddr, iface, tunnel string) bool {
	if tunnel == "tailscale" || tunnel == "wireguard" {
		return true
	}
	lowerIface := strings.ToLower(iface)
	if strings.HasPrefix(lowerIface, "tailscale") || strings.HasPrefix(lowerIface, "wg") || strings.HasPrefix(lowerIface, "tun") {
		return true
	}
	if collectors.IsTailscaleIP(bindAddr) {
		return true
	}
	ip := net.ParseIP(strings.Trim(bindAddr, "[]"))
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func strVal(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	default:
		return ""
	}
}

func intVal(v any) int {
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(tv))
		return n
	default:
		return 0
	}
}

func boolVal(v any) (val bool, ok bool) {
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		if strings.EqualFold(tv, "true") {
			return true, true
		}
		if strings.EqualFold(tv, "false") {
			return false, true
		}
		return false, false
	default:
		return false, false
	}
}

func strSliceVal(v any) []string {
	switch tv := v.(type) {
	case []string:
		return tv
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func intSliceVal(v any) []int {
	switch tv := v.(type) {
	case []int:
		return tv
	case []any:
		out := make([]int, 0, len(tv))
		for _, item := range tv {
			if n := intVal(item); n > 0 {
				out = append(out, n)
			}
		}
		return out
	default:
		return nil
	}
}

func appendUniqueStr(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}
