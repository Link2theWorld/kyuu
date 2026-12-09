package secrets

import (
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// Exposure hook for credential files: does an internet-facing AI service run as a user
// that can read the file?
//
// Data available today: host.socket facts name the listening process but carry no uid
// (ss -tulnp prints none), host.user facts give uid/gid and group names only, and
// container.runtime facts list sensitive host mounts. The service user is therefore taken
// from an optional host.socket "uid"/"user" field when a collector provides it, otherwise
// from a host account named after the service (ollama, litellm, ...). With no service user,
// only world-readable files count as readable. Supplementary groups are not resolved.

// aiServiceTokens are process names, service names or image segments of AI services.
var aiServiceTokens = []string{
	"ollama", "litellm", "vllm", "open-webui", "openwebui", "text-generation", "tgi-server",
	"llama-server", "llama.cpp", "localai", "local-ai", "lmdeploy", "sglang", "tritonserver",
	"xinference", "comfyui", "langflow", "flowise", "anythingllm", "librechat", "lobe-chat",
	"ragflow", "dify",
}

// aiServicePorts are default ports used only when the process name is unknown.
var aiServicePorts = map[int]string{11434: "ollama"}

const gatewayServiceName = "litellm"

type exposureUser struct {
	name string
	uid  int
	gid  int
}

type aiServiceRef struct {
	service   string
	port      int
	reach     core.Reachability
	user      *exposureUser // nil when the service user is unknown
	container bool
	mounts    []string
	asRoot    bool // container runs as root
}

// credExposure is the strongest internet-facing AI service able to read a credential file.
type credExposure struct {
	service string
	port    int
	reach   core.Reachability
	user    string
	basis   string // service_runs_as_root, service_user_owner, service_user_group, world_readable, container_mount, gateway_service
}

type exposureIndex struct {
	byTarget map[string][]aiServiceRef
}

// aiServiceName returns the canonical AI service name for a process or service string.
func aiServiceName(names ...string) string {
	for _, raw := range names {
		n := strings.ToLower(strings.TrimSpace(raw))
		if n == "" {
			continue
		}
		for _, tok := range aiServiceTokens {
			if n == tok || strings.HasPrefix(n, tok) {
				return canonicalAIService(tok)
			}
		}
	}
	return ""
}

// aiServiceFromImage matches image repository path segments, e.g. ghcr.io/berriai/litellm.
func aiServiceFromImage(image string) string {
	img := strings.ToLower(strings.TrimSpace(image))
	if at := strings.Index(img, "@"); at >= 0 {
		img = img[:at]
	}
	segs := strings.Split(img, "/")
	if last := len(segs) - 1; last >= 0 {
		if c := strings.LastIndex(segs[last], ":"); c >= 0 {
			segs[last] = segs[last][:c]
		}
	}
	for _, seg := range segs {
		for _, tok := range aiServiceTokens {
			if seg == tok || strings.HasPrefix(seg, tok+"-") || strings.HasSuffix(seg, "-"+tok) {
				return canonicalAIService(tok)
			}
		}
	}
	return ""
}

func canonicalAIService(tok string) string {
	switch tok {
	case "openwebui":
		return "open-webui"
	case "local-ai":
		return "localai"
	case "llama.cpp":
		return "llama-server"
	case "tgi-server":
		return "text-generation"
	}
	return tok
}

func newExposureIndex(eval core.EvalContext) exposureIndex {
	idx := exposureIndex{byTarget: make(map[string][]aiServiceRef)}
	extEnabled := eval.Config == nil || eval.Config.ExternalView.ShodanEnabled() || eval.Config.ExternalView.ExternalProbeEnabled()

	usersByName := make(map[string]map[string]exposureUser)
	usersByUID := make(map[string]map[int]exposureUser)
	for _, f := range eval.FactsOfKind("host.user") {
		name := strings.TrimSpace(strVal(f.Data, "username"))
		uid, okUID := intVal(f.Data, "uid")
		if f.TargetID == "" || name == "" || !okUID {
			continue
		}
		gid, okGID := intVal(f.Data, "gid")
		if !okGID {
			gid = -1
		}
		u := exposureUser{name: name, uid: uid, gid: gid}
		if usersByName[f.TargetID] == nil {
			usersByName[f.TargetID] = make(map[string]exposureUser)
			usersByUID[f.TargetID] = make(map[int]exposureUser)
		}
		usersByName[f.TargetID][name] = u
		if _, dup := usersByUID[f.TargetID][uid]; !dup {
			usersByUID[f.TargetID][uid] = u
		}
	}

	extPorts := make(map[string]map[int]bool)
	portsFor := func(targetID string) map[int]bool {
		if p, ok := extPorts[targetID]; ok {
			return p
		}
		p := externalOpenPorts(eval, targetID)
		extPorts[targetID] = p
		return p
	}

	socketReachByPort := make(map[string]map[int]core.Reachability)
	for _, f := range eval.FactsOfKind("host.socket") {
		port, ok := intVal(f.Data, "port")
		if f.TargetID == "" || !ok || port <= 0 {
			continue
		}
		reach := credSocketReachability(eval, f, extEnabled, portsFor(f.TargetID)[port])
		if socketReachByPort[f.TargetID] == nil {
			socketReachByPort[f.TargetID] = make(map[int]core.Reachability)
		}
		if prev, seen := socketReachByPort[f.TargetID][port]; !seen || reach.Level.RankWeight() > prev.Level.RankWeight() {
			socketReachByPort[f.TargetID][port] = reach
		}

		svc := aiServiceName(strVal(f.Data, "process"), strVal(f.Data, "service"))
		if svc == "" {
			proc := strings.TrimSpace(strVal(f.Data, "process"))
			if proc == "" || proc == "-" {
				svc = aiServicePorts[port]
			}
		}
		if svc == "" || !reach.Level.IsPublic() {
			continue
		}
		ref := aiServiceRef{service: svc, port: port, reach: reach}
		if uid, ok := intVal(f.Data, "uid"); ok && uid >= 0 {
			if u, found := usersByUID[f.TargetID][uid]; found {
				ref.user = &u
			} else {
				ref.user = &exposureUser{name: "uid " + strconv.Itoa(uid), uid: uid, gid: -1}
			}
		} else if name := firstNonEmpty(strVal(f.Data, "user"), strVal(f.Data, "username")); name != "" {
			if u, found := usersByName[f.TargetID][name]; found {
				ref.user = &u
			}
		} else if u, found := usersByName[f.TargetID][svc]; found {
			ref.user = &u
		}
		idx.byTarget[f.TargetID] = append(idx.byTarget[f.TargetID], ref)
	}

	for _, f := range eval.FactsOfKind("container.runtime") {
		if f.TargetID == "" {
			continue
		}
		svc := aiServiceFromImage(strVal(f.Data, "image"))
		if svc == "" {
			svc = aiServiceName(strVal(f.Data, "name"))
		}
		if svc == "" {
			continue
		}
		port, reach, ok := containerReachability(strSlice(f.Data, "ports"), socketReachByPort[f.TargetID])
		if !ok || !reach.Level.IsPublic() {
			continue
		}
		asRoot, _ := boolVal(f.Data, "running_as_root")
		idx.byTarget[f.TargetID] = append(idx.byTarget[f.TargetID], aiServiceRef{
			service:   svc,
			port:      port,
			reach:     reach,
			container: true,
			mounts:    strSlice(f.Data, "sensitive_host_mounts"),
			asRoot:    asRoot,
		})
	}

	for t, refs := range idx.byTarget {
		sort.SliceStable(refs, func(i, j int) bool {
			if wi, wj := refs[i].reach.Level.RankWeight(), refs[j].reach.Level.RankWeight(); wi != wj {
				return wi > wj
			}
			if refs[i].service != refs[j].service {
				return refs[i].service < refs[j].service
			}
			if refs[i].port != refs[j].port {
				return refs[i].port < refs[j].port
			}
			return !refs[i].container && refs[j].container
		})
		idx.byTarget[t] = refs
	}
	return idx
}

// exposure returns the strongest internet-facing AI service that can read rec, or nil.
func (idx exposureIndex) exposure(rec credFileRec) *credExposure {
	for _, s := range idx.byTarget[rec.targetID] {
		if s.container {
			if !mountCovers(s.mounts, rec.path) {
				continue
			}
			if s.asRoot || otherCanRead(rec) {
				return &credExposure{service: s.service, port: s.port, reach: s.reach, basis: "container_mount"}
			}
			continue
		}
		if s.user != nil {
			if s.user.uid == 0 {
				return &credExposure{service: s.service, port: s.port, reach: s.reach, user: s.user.name, basis: "service_runs_as_root"}
			}
			if ok, basis := userCanRead(rec, *s.user); ok {
				return &credExposure{service: s.service, port: s.port, reach: s.reach, user: s.user.name, basis: basis}
			}
			continue
		}
		if rec.worldAccessible {
			return &credExposure{service: s.service, port: s.port, reach: s.reach, basis: "world_readable"}
		}
	}
	return nil
}

// gatewayService returns the public LLM gateway service on the target, if any.
func (idx exposureIndex) gatewayService(targetID string) *credExposure {
	for _, s := range idx.byTarget[targetID] {
		if s.service == gatewayServiceName {
			ex := &credExposure{service: s.service, port: s.port, reach: s.reach, basis: "gateway_service"}
			if s.user != nil {
				ex.user = s.user.name
			}
			return ex
		}
	}
	return nil
}

// permits applies Unix permission selection: owner bits for the owner, else group bits for
// the primary group, else other bits. bit is 4 (read) or 1 (search).
func permits(mode string, ownerUID, ownerGID int, u exposureUser, bit uint32) (bool, string) {
	m := credfile.ParseMode(mode)
	switch {
	case ownerUID >= 0 && ownerUID == u.uid:
		return m&(bit<<6) != 0, "service_user_owner"
	case ownerGID >= 0 && u.gid >= 0 && ownerGID == u.gid:
		return m&(bit<<3) != 0, "service_user_group"
	default:
		return m&bit != 0, "world_readable"
	}
}

func userCanRead(rec credFileRec, u exposureUser) (bool, string) {
	if rec.mode == "" {
		return false, ""
	}
	for _, d := range rec.parents {
		if ok, _ := permits(d.mode, d.uid, d.gid, u, 1); !ok {
			return false, ""
		}
	}
	return permits(rec.mode, rec.uid, rec.gid, u, 4)
}

// otherCanRead reports whether a user that is neither owner nor in the group can read rec.
func otherCanRead(rec credFileRec) bool {
	ok, _ := userCanRead(rec, exposureUser{uid: -2, gid: -2})
	return ok
}

// mountCovers reports whether a host bind mount source contains p.
func mountCovers(mounts []string, p string) bool {
	for _, m := range mounts {
		src := strings.TrimSpace(m)
		if i := strings.Index(src, ":"); i >= 0 {
			src = src[:i]
		}
		if src == "" || !strings.HasPrefix(src, "/") {
			continue
		}
		src = path.Clean(src)
		if src == "/" || p == src || strings.HasPrefix(p, src+"/") {
			return true
		}
	}
	return false
}

// credSocketReachability is a reduced copy of the Module 4 socket classifier (internal/zerotrust),
// which is not exported: loopback is local, tunnel/private addresses are internal, a firewall
// block without external verification is local, otherwise public (verified when observed).
func credSocketReachability(eval core.EvalContext, f core.Fact, extEnabled, externallyOpen bool) core.Reachability {
	addr := strings.Trim(strings.TrimSpace(strVal(f.Data, "bind_address")), "[]")
	if addr == "" {
		addr = "0.0.0.0"
	}
	iface := strings.ToLower(strings.TrimSpace(strVal(f.Data, "interface")))
	tunnel := strings.ToLower(strings.TrimSpace(strVal(f.Data, "tunnel")))
	ip := net.ParseIP(addr)

	if addr == "localhost" || (ip != nil && ip.IsLoopback()) || iface == "lo" {
		return core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket"}}
	}
	switch tunnel {
	case "tailscale", "headscale", "wireguard", "cloudflare_tunnel", "cloudflared":
		return core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket", "tunnel"}}
	}
	if strings.HasPrefix(iface, "tailscale") || strings.HasPrefix(iface, "wg") {
		return core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket", "tunnel"}}
	}
	if ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast() || isCGNAT(ip)) {
		return core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket"}}
	}
	for _, tf := range eval.TargetFacts(f.TargetID, "host.tunnel") {
		if active, ok := boolVal(tf.Data, "active"); ok && !active {
			continue
		}
		if ti := strings.ToLower(strVal(tf.Data, "interface")); ti != "" && ti == iface {
			return core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket", "tunnel"}}
		}
	}
	verified, _ := boolVal(f.Data, "external_verified")
	verified = extEnabled && (verified || externallyOpen)
	if fwAllowed, hasFW := boolVal(f.Data, "firewall_allowed"); hasFW && !fwAllowed && !verified {
		return core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket", "firewall"}}
	}
	if verified {
		return core.Reachability{Level: core.ReachPublicVerified, Verified: true, Sources: []string{"socket", "external_view"}}
	}
	return core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"socket", "firewall"}}
}

func isCGNAT(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

// containerReachability picks the best published host port of a container: the host socket
// on that port when observed, otherwise the bind address in the port spec.
func containerReachability(ports []string, sockets map[int]core.Reachability) (int, core.Reachability, bool) {
	bestPort, found := 0, false
	var best core.Reachability
	for _, spec := range ports {
		hostIP, hostPort, ok := parsePublishedPort(spec)
		if !ok {
			continue
		}
		reach, seen := sockets[hostPort]
		if !seen {
			ip := net.ParseIP(strings.Trim(hostIP, "[]"))
			switch {
			case ip != nil && ip.IsLoopback():
				reach = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"container_port"}}
			case ip != nil && (ip.IsPrivate() || isCGNAT(ip)):
				reach = core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"container_port"}}
			default:
				reach = core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"container_port"}}
			}
		}
		if !found || reach.Level.RankWeight() > best.Level.RankWeight() || (reach.Level == best.Level && hostPort < bestPort) {
			bestPort, best, found = hostPort, reach, true
		}
	}
	return bestPort, best, found
}

// parsePublishedPort reads "0.0.0.0:11434->11434/tcp", "127.0.0.1:4000:4000" or "8080:8080".
func parsePublishedPort(spec string) (string, int, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", 0, false
	}
	if i := strings.Index(s, "->"); i >= 0 {
		s = s[:i]
		c := strings.LastIndex(s, ":")
		if c < 0 {
			return "", 0, false
		}
		p, err := strconv.Atoi(s[c+1:])
		return s[:c], p, err == nil && p > 0
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		p, err := strconv.Atoi(parts[0])
		return "", p, err == nil && p > 0
	case 3:
		p, err := strconv.Atoi(parts[1])
		return parts[0], p, err == nil && p > 0
	}
	return "", 0, false
}

func externalOpenPorts(eval core.EvalContext, targetID string) map[int]bool {
	res := make(map[int]bool)
	for _, f := range eval.TargetFacts(targetID, "external.exposure") {
		switch raw := f.Data["open_ports"].(type) {
		case []int:
			for _, p := range raw {
				res[p] = true
			}
		case []any:
			for _, item := range raw {
				switch v := item.(type) {
				case int:
					res[v] = true
				case int64:
					res[int(v)] = true
				case float64:
					res[int(v)] = true
				}
			}
		}
	}
	return res
}

func (e credExposure) detail() string {
	if e.user != "" {
		return fmt.Sprintf("%s on port %d runs as %s (%s)", e.service, e.port, e.user, e.basis)
	}
	return fmt.Sprintf("%s on port %d (%s)", e.service, e.port, e.basis)
}
