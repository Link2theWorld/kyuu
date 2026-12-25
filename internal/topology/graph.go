package topology

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// NodeKind classifies nodes in KYUU's unified defensive asset and threat topology graph.
type NodeKind string

const (
	NodeEdgeCDN     NodeKind = "edge_cdn"
	NodeDomain      NodeKind = "domain"
	NodeHost        NodeKind = "host"
	NodePortService NodeKind = "port_service"
	NodeProxyRoute  NodeKind = "proxy_route"
	NodeContainer   NodeKind = "container"
	NodeAIService   NodeKind = "ai_service"
	NodeADDomain    NodeKind = "ad_domain"
	NodeCanaryTrap  NodeKind = "canary_trap"
	NodeAttackerIP  NodeKind = "attacker_ip"
)

// EdgeKind classifies directed relationships between two topology Nodes.
type EdgeKind string

const (
	EdgeFronts            EdgeKind = "fronts"
	EdgeRoutesTo          EdgeKind = "routes_to"
	EdgeExposes           EdgeKind = "exposes"
	EdgeHosts             EdgeKind = "hosts"
	EdgeEastWestReachable EdgeKind = "east_west_reachable"
	EdgeAttacks           EdgeKind = "attacks"
	EdgeMitigatedBy       EdgeKind = "mitigated_by"
)

// LayerForKind returns the deterministic layout tier (0..5) for Web SVG/Canvas and TUI rendering:
// 0 = attacker_ip, 1 = edge_cdn, 2 = domain, 3 = host/ad_domain,
// 4 = proxy_route/port_service, 5 = container/ai_service/canary_trap.
func LayerForKind(k NodeKind) int {
	switch k {
	case NodeAttackerIP:
		return 0
	case NodeEdgeCDN:
		return 1
	case NodeDomain:
		return 2
	case NodeHost, NodeADDomain:
		return 3
	case NodeProxyRoute, NodePortService:
		return 4
	case NodeContainer, NodeAIService, NodeCanaryTrap:
		return 5
	default:
		return 3
	}
}

// Node represents one deduplicated, redaction-safe entity in the unified AssetGraph.
type Node struct {
	ID             string            `json:"id"`
	Kind           NodeKind          `json:"kind"`
	Layer          int               `json:"layer"`
	Label          string            `json:"label"`
	Sublabel       string            `json:"sublabel,omitempty"`
	TargetID       string            `json:"target_id,omitempty"`
	Host           string            `json:"host,omitempty"`
	Address        string            `json:"address,omitempty"`
	Port           int               `json:"port,omitempty"`
	Proto          string            `json:"proto,omitempty"`
	Exposure       string            `json:"exposure,omitempty"`
	Risk           core.RiskLevel    `json:"risk"`
	ZeroTrustLaws  []string          `json:"zero_trust_laws,omitempty"`
	FindingIDs     []string          `json:"finding_ids,omitempty"`
	FindingCount   int               `json:"finding_count"`
	ActionIDs      []string          `json:"action_ids,omitempty"`
	ActiveActions  int               `json:"active_actions"`
	PendingActions int               `json:"pending_actions"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// Edge represents one deduplicated directed relationship between two Nodes.
type Edge struct {
	ID       string         `json:"id"`
	From     string         `json:"from"`
	To       string         `json:"to"`
	Kind     EdgeKind       `json:"kind"`
	Label    string         `json:"label,omitempty"`
	Port     int            `json:"port,omitempty"`
	Proto    string         `json:"proto,omitempty"`
	Risk     core.RiskLevel `json:"risk,omitempty"`
	Evidence string         `json:"evidence,omitempty"`
}

// GraphStats summarizes node, edge, and risk counts for TUI/Web header pills and MCP summaries.
type GraphStats struct {
	NodeCount       int            `json:"node_count"`
	EdgeCount       int            `json:"edge_count"`
	ByKind          map[string]int `json:"by_kind"`
	ByRisk          map[string]int `json:"by_risk"`
	PublicEndpoints int            `json:"public_endpoints"`
	AttackerCount   int            `json:"attacker_count"`
	MitigatedCount  int            `json:"mitigated_count"`
	LateralPaths    int            `json:"lateral_paths"`
}

// AssetGraph is the canonical, deterministically ordered topology consumed by TUI, Web Console, and MCP.
type AssetGraph struct {
	GeneratedAt time.Time  `json:"generated_at"`
	Nodes       []Node     `json:"nodes"`
	Edges       []Edge     `json:"edges"`
	Stats       GraphStats `json:"stats"`
}

// GraphInput bundles all KYUU telemetry inputs for BuildAssetGraphFromInput.
type GraphInput struct {
	Facts       []core.Fact
	Findings    []core.Finding
	Traps       []core.IssuedTrap
	TrapEvents  []core.TrapTriggerEvent
	Enforcement []core.EnforcementRecord
	Anomalies   []anomaly.AnomalyEvent
	Now         time.Time
}

// FilterOptions scopes an AssetGraph without mutating the original.
type FilterOptions struct {
	Kinds            []NodeKind
	MinRisk          core.RiskLevel
	TargetID         string
	Host             string
	Query            string
	IncludeMitigated *bool
}

const (
	maxCTSubdomainsPerTarget = 25
	maxMetadataEntries       = 12
)

// BuildAssetGraph constructs the canonical AssetGraph from KYUU facts, findings, traps, enforcement records, and anomalies.
func BuildAssetGraph(
	facts []core.Fact,
	findings []core.Finding,
	traps []core.IssuedTrap,
	enforcement []core.EnforcementRecord,
	anomalies []anomaly.AnomalyEvent,
) AssetGraph {
	return BuildAssetGraphFromInput(GraphInput{
		Facts:       facts,
		Findings:    findings,
		Traps:       traps,
		Enforcement: enforcement,
		Anomalies:   anomalies,
	})
}

// BuildAssetGraphFromInput constructs the canonical AssetGraph including optional trap trigger events and deterministic clock.
func BuildAssetGraphFromInput(in GraphInput) AssetGraph {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	b := newBuilder(now)

	// Index host public IPs first so Cloudflare DNS records and external findings map accurately to hosts.
	hostByPublicIP := make(map[string]string) // public_ip -> host targetID
	for _, f := range in.Facts {
		if f.Kind == "host.meta" {
			tid := cleanIDToken(f.TargetID)
			if tid == "" {
				tid = cleanIDToken(strVal(f.Data, "host_id"))
			}
			if tid == "" {
				continue
			}
			pubIP := strings.TrimSpace(strVal(f.Data, "public_ip"))
			if pubIP != "" {
				if addr, err := netip.ParseAddr(pubIP); err == nil {
					hostByPublicIP[addr.Unmap().String()] = tid
				}
			}
			b.ensureHost(tid, map[string]string{
				"os_id":     strVal(f.Data, "os_id"),
				"hostname":  strVal(f.Data, "hostname"),
				"public_ip": pubIP,
				"vantage":   strVal(f.Data, "vantage"),
			})
		}
	}

	// Pass 1: Containers (so reverse proxy routes and shared networks can link directly to them).
	type containerRec struct {
		nodeID      string
		targetID    string
		name        string
		composePath string
		networkMode string
		networks    []string
		links       []string
	}
	containerByTargetName := make(map[string]string)
	containerByName := make(map[string]string)
	var containerRecs []containerRec

	for _, f := range in.Facts {
		if f.Kind != "container.runtime" {
			continue
		}
		tid := cleanIDToken(f.TargetID)
		if tid == "" {
			tid = "local"
		}
		hostID := b.ensureHost(tid, nil)
		cName := strings.TrimSpace(strVal(f.Data, "name"))
		if cName == "" {
			cName = strings.TrimSpace(f.Key)
		}
		if cName == "" {
			continue
		}
		lowerName := strings.ToLower(cleanLabel(cName, 96))
		image := strings.TrimSpace(strVal(f.Data, "image"))
		ports := strSliceVal(f.Data, "ports")
		exposure := string(core.ReachInternalOnly)
		if hasPublicPortSpec(ports) {
			exposure = string(core.ReachPublicInferred)
		}

		kind := NodeContainer
		nodeID := fmt.Sprintf("container:%s:%s", tid, slugToken(lowerName))
		sublabel := cleanLabel(image, 72)
		meta := map[string]string{
			"runtime":        "docker",
			"container_name": cleanLabel(cName, 96),
			"image":          cleanLabel(image, 120),
		}
		if cp := strings.TrimSpace(strVal(f.Data, "compose_path")); cp != "" {
			meta["compose_path"] = cleanLabel(cp, 120)
		}
		if aiSvc, ok := core.AIServiceForImage(image); ok {
			kind = NodeAIService
			nodeID = fmt.Sprintf("ai_service:%s:%s:%s", tid, aiSvc.Slug, slugToken(lowerName))
			meta["ai_service"] = aiSvc.Slug
			if sublabel == "" {
				sublabel = aiSvc.Display
			}
		}

		b.upsertNode(Node{
			ID:       nodeID,
			Kind:     kind,
			Label:    cleanLabel(cName, 96),
			Sublabel: sublabel,
			TargetID: tid,
			Host:     tid,
			Exposure: exposure,
			Risk:     core.RiskPass,
			Metadata: meta,
		})
		b.addEdge(Edge{
			From:     hostID,
			To:       nodeID,
			Kind:     EdgeHosts,
			Label:    "docker",
			Evidence: "container.runtime:" + cleanLabel(cName, 64),
		})

		containerByTargetName[tid+":"+lowerName] = nodeID
		if _, exists := containerByName[lowerName]; !exists {
			containerByName[lowerName] = nodeID
		}
		containerRecs = append(containerRecs, containerRec{
			nodeID:      nodeID,
			targetID:    tid,
			name:        lowerName,
			composePath: strings.TrimSpace(strVal(f.Data, "compose_path")),
			networkMode: strings.TrimSpace(strVal(f.Data, "network_mode")),
			networks:    strSliceVal(f.Data, "networks"),
			links:       strSliceVal(f.Data, "links"),
		})
	}

	// Link east-west container peers via links, network_mode: container:<peer>, shared networks/compose.
	{
		resolvePeer := func(tid, ref string) string {
			name := strings.ToLower(strings.TrimSpace(ref))
			if before, _, hasColon := strings.Cut(name, ":"); hasColon {
				name = strings.TrimSpace(before)
			}
			name = strings.TrimPrefix(name, "/")
			if id, ok := containerByTargetName[tid+":"+name]; ok {
				return id
			}
			return containerByName[name]
		}
		byNet := make(map[string][]containerRec)
		for _, rec := range containerRecs {
			if strings.HasPrefix(strings.ToLower(rec.networkMode), "container:") {
				if peer := resolvePeer(rec.targetID, rec.networkMode[len("container:"):]); peer != "" {
					b.addEdge(Edge{
						From:     rec.nodeID,
						To:       peer,
						Kind:     EdgeEastWestReachable,
						Label:    "container_net",
						Evidence: "network_mode:container",
					})
				}
			}
			for _, lnk := range rec.links {
				if peer := resolvePeer(rec.targetID, lnk); peer != "" {
					b.addEdge(Edge{
						From:     rec.nodeID,
						To:       peer,
						Kind:     EdgeEastWestReachable,
						Label:    "docker_link",
						Evidence: "docker_link",
					})
				}
			}
			for _, nw := range rec.networks {
				cleanNW := strings.ToLower(strings.TrimSpace(nw))
				if cleanNW == "" || cleanNW == "none" || cleanNW == "host" {
					continue
				}
				key := rec.targetID + "|" + cleanNW
				byNet[key] = append(byNet[key], rec)
			}
		}
		netKeys := make([]string, 0, len(byNet))
		for k := range byNet {
			netKeys = append(netKeys, k)
		}
		sort.Strings(netKeys)
		for _, k := range netKeys {
			grp := byNet[k]
			if len(grp) < 2 {
				continue
			}
			_, nw, _ := strings.Cut(k, "|")
			// Sort group deterministically before pairing.
			sort.Slice(grp, func(i, j int) bool { return grp[i].nodeID < grp[j].nodeID })
			// Cap pairwise edges on huge networks to keep graphs legible.
			limit := len(grp)
			if limit > 12 {
				limit = 12
			}
			for i := 0; i < limit; i++ {
				for j := i + 1; j < limit; j++ {
					b.addEdge(Edge{
						From:     grp[i].nodeID,
						To:       grp[j].nodeID,
						Kind:     EdgeEastWestReachable,
						Label:    "net:" + cleanLabel(nw, 32),
						Evidence: "docker_network:" + cleanLabel(nw, 48),
					})
				}
			}
		}
	}

	// Pass 2: All remaining Facts (CDN, DNS, TLS, L0, sockets, proxies, AD, east-west probes).
	portNodeByHostPort := make(map[string]string) // "<targetID>:<port>" -> nodeID
	adUserCounts := make(map[string]int)
	adGroupCounts := make(map[string]int)
	adDomainByTarget := make(map[string]string)
	ctCountByTarget := make(map[string]int)

	for _, f := range in.Facts {
		switch f.Kind {
		case "host.meta", "container.runtime":
			continue

		case "external.cdn_exposure":
			fronted, _ := boolVal(f.Data, "cdn_fronted")
			provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
			hostName := normalizeDomainToken(strVal(f.Data, "host"))
			tid := cleanIDToken(f.TargetID)
			var hostID string
			if tid != "" && !isControlPlaneTarget(tid) {
				hostID = b.ensureHost(tid, nil)
			}
			var domID string
			if hostName != "" {
				domID = b.ensureDomain(hostName, tid, "external.cdn_exposure")
				if hostID != "" {
					b.addEdge(Edge{From: domID, To: hostID, Kind: EdgeRoutesTo, Label: "origin", Evidence: "external.cdn_exposure"})
				}
			}
			if fronted && provider != "" && provider != "none" {
				cdnID := b.ensureEdgeCDN(provider)
				if domID != "" {
					b.addEdge(Edge{From: cdnID, To: domID, Kind: EdgeFronts, Label: "cdn_proxied", Evidence: "cdn:" + provider})
				} else if hostID != "" {
					b.addEdge(Edge{From: cdnID, To: hostID, Kind: EdgeFronts, Label: "cdn_proxied", Evidence: "cdn:" + provider})
				}
			}

		case "cloudflare.dns_record", "cloudflare.record", "cf.dns_record":
			recName := normalizeDomainToken(strVal(f.Data, "name"))
			recType := strings.ToUpper(strings.TrimSpace(strVal(f.Data, "type")))
			content := strings.TrimSpace(strVal(f.Data, "content"))
			proxied, _ := boolVal(f.Data, "proxied")
			if recName == "" {
				continue
			}
			domID := b.ensureDomain(recName, "", f.Kind)
			if proxied {
				cdnID := b.ensureEdgeCDN("cloudflare")
				b.addEdge(Edge{From: cdnID, To: domID, Kind: EdgeFronts, Label: "proxied:" + recType, Evidence: f.Kind})
			}
			if addr, err := netip.ParseAddr(content); err == nil {
				ipStr := addr.Unmap().String()
				if hostTID, ok := hostByPublicIP[ipStr]; ok {
					hostID := b.ensureHost(hostTID, nil)
					b.addEdge(Edge{From: domID, To: hostID, Kind: EdgeRoutesTo, Label: recType, Evidence: f.Kind})
				}
			}

		case "l0.dns_posture":
			tid := cleanIDToken(f.TargetID)
			hostID := ""
			if tid != "" && !isControlPlaneTarget(tid) {
				hostID = b.ensureHost(tid, nil)
			}
			if dom := normalizeDomainToken(strVal(f.Data, "host")); dom != "" {
				domID := b.ensureDomain(dom, tid, f.Kind)
				if hostID != "" {
					b.addEdge(Edge{From: domID, To: hostID, Kind: EdgeRoutesTo, Label: "dns", Evidence: f.Kind})
				}
			}
			if cname := normalizeDomainToken(strVal(f.Data, "cname")); cname != "" {
				cID := b.ensureDomain(cname, tid, f.Kind)
				if hostID != "" {
					b.addEdge(Edge{From: cID, To: hostID, Kind: EdgeRoutesTo, Label: "cname", Evidence: f.Kind})
				}
			}

		case "l0.tls_certificate":
			tid := cleanIDToken(f.TargetID)
			hostID := ""
			if tid != "" && !isControlPlaneTarget(tid) {
				hostID = b.ensureHost(tid, nil)
			}
			for _, san := range strSliceVal(f.Data, "sans") {
				if dom := normalizeDomainToken(san); dom != "" {
					domID := b.ensureDomain(dom, tid, f.Kind)
					if hostID != "" {
						b.addEdge(Edge{From: domID, To: hostID, Kind: EdgeRoutesTo, Label: "tls_san", Evidence: f.Kind})
					}
				}
			}

		case "l0.ct_subdomains":
			tid := cleanIDToken(f.TargetID)
			hostID := ""
			if tid != "" && !isControlPlaneTarget(tid) {
				hostID = b.ensureHost(tid, nil)
			}
			for _, sub := range strSliceVal(f.Data, "subdomains") {
				if ctCountByTarget[tid] >= maxCTSubdomainsPerTarget {
					break
				}
				if dom := normalizeDomainToken(sub); dom != "" {
					ctCountByTarget[tid]++
					domID := b.ensureDomain(dom, tid, f.Kind)
					if hostID != "" {
						b.addEdge(Edge{From: domID, To: hostID, Kind: EdgeRoutesTo, Label: "ct_subdomain", Evidence: f.Kind})
					}
				}
			}

		case core.FactKindL0TLSIPCertLeak:
			tid := cleanIDToken(f.TargetID)
			if tid == "" {
				tid = cleanIDToken(strVal(f.Data, "host"))
			}
			if tid == "" {
				continue
			}
			hostID := b.ensureHost(tid, map[string]string{"bare_ip_tls_leak": "true"})
			port := intVal(f.Data, "port")
			for _, domRaw := range strSliceVal(f.Data, "leaked_domains") {
				if dom := normalizeDomainToken(domRaw); dom != "" {
					domID := b.ensureDomain(dom, tid, f.Kind)
					b.addEdge(Edge{
						From:     domID,
						To:       hostID,
						Kind:     EdgeRoutesTo,
						Port:     port,
						Proto:    "tcp",
						Label:    "bare_ip_san_leak",
						Evidence: f.Kind,
					})
				}
			}

		case core.FactKindL0AIReconMetadata, core.FactKindL0ErrorFingerprintDiff:
			tid := cleanIDToken(f.TargetID)
			rawHost := strings.TrimSpace(strVal(f.Data, "host"))
			if tid == "" {
				tid = cleanIDToken(rawHost)
			}
			if tid == "" {
				continue
			}
			meta := map[string]string{}
			if f.Kind == core.FactKindL0AIReconMetadata {
				if hasLeak, _ := boolVal(f.Data, "has_leak"); hasLeak {
					meta["ai_recon_leak"] = "true"
				}
				if oa := strSliceVal(f.Data, "exposed_openapi_paths"); len(oa) > 0 {
					meta["exposed_openapi"] = strconv.Itoa(len(oa))
				}
			} else {
				if diff, _ := boolVal(f.Data, "different"); diff {
					meta["error_fingerprint_diff"] = "true"
				}
			}
			hostID := b.ensureHost(tid, meta)
			if dom := normalizeDomainToken(rawHost); dom != "" {
				domID := b.ensureDomain(dom, tid, f.Kind)
				b.addEdge(Edge{From: domID, To: hostID, Kind: EdgeRoutesTo, Port: intVal(f.Data, "port"), Proto: "tcp", Label: "web_origin", Evidence: f.Kind})
			}

		case "host.socket":
			tid := cleanIDToken(f.TargetID)
			if tid == "" {
				tid = "local"
			}
			hostID := b.ensureHost(tid, nil)
			port := intVal(f.Data, "port")
			if port <= 0 {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(strVal(f.Data, "proto")))
			if proto == "" {
				proto = "tcp"
			}
			bind := strings.TrimSpace(strVal(f.Data, "bind_address"))
			proc := strings.TrimSpace(strVal(f.Data, "process"))
			svc := strings.TrimSpace(strVal(f.Data, "service"))
			fwAllowed, hasFW := boolVal(f.Data, "firewall_allowed")
			exposure := classifySocketExposure(core.SocketAddress(f.Data), fwAllowed, hasFW)

			kind := NodePortService
			label := fmt.Sprintf("%s:%d", proto, port)
			if svc != "" {
				label = fmt.Sprintf("%s (%d/%s)", cleanLabel(svc, 40), port, proto)
			} else if proc != "" {
				label = fmt.Sprintf("%s (%d/%s)", cleanLabel(proc, 40), port, proto)
			}
			nodeID := fmt.Sprintf("port_service:%s:%s:%d", tid, proto, port)
			meta := map[string]string{
				"bind_address": cleanLabel(bind, 64),
				"process":      cleanLabel(proc, 64),
				"service":      cleanLabel(svc, 64),
			}
			if aiSvc, ok := core.AIServiceForProcess(proc, port); ok {
				kind = NodeAIService
				nodeID = fmt.Sprintf("ai_service:%s:%s:%d", tid, aiSvc.Slug, port)
				label = fmt.Sprintf("%s (%d/%s)", aiSvc.Display, port, proto)
				meta["ai_service"] = aiSvc.Slug
			}

			b.upsertNode(Node{
				ID:       nodeID,
				Kind:     kind,
				Label:    label,
				Sublabel: cleanLabel(bind, 48),
				TargetID: tid,
				Host:     tid,
				Address:  fmt.Sprintf("%s:%d", bind, port),
				Port:     port,
				Proto:    proto,
				Exposure: exposure,
				Risk:     core.RiskPass,
				Metadata: meta,
			})
			b.addEdge(Edge{
				From:     hostID,
				To:       nodeID,
				Kind:     EdgeExposes,
				Port:     port,
				Proto:    proto,
				Label:    fmt.Sprintf("%d/%s", port, proto),
				Evidence: "host.socket",
			})
			portNodeByHostPort[fmt.Sprintf("%s:%d", tid, port)] = nodeID

		case "external.exposure":
			tid := cleanIDToken(f.TargetID)
			if tid == "" {
				tid = cleanIDToken(strVal(f.Data, "public_ip"))
			}
			if tid == "" {
				continue
			}
			pubIP := strings.TrimSpace(strVal(f.Data, "public_ip"))
			if pubIP != "" {
				if addr, err := netip.ParseAddr(pubIP); err == nil {
					hostByPublicIP[addr.Unmap().String()] = tid
				}
			}
			hostID := b.ensureHost(tid, map[string]string{"public_ip": pubIP})
			for _, port := range intSliceVal(f.Data, "open_ports") {
				if port <= 0 {
					continue
				}
				kind := NodePortService
				nodeID := fmt.Sprintf("port_service:%s:tcp:%d", tid, port)
				label := fmt.Sprintf("tcp:%d", port)
				meta := map[string]string{"vantage": core.VantageExternal}
				if aiSvc, ok := core.AIServiceForProcess("", port); ok {
					kind = NodeAIService
					nodeID = fmt.Sprintf("ai_service:%s:%s:%d", tid, aiSvc.Slug, port)
					label = fmt.Sprintf("%s (%d/tcp)", aiSvc.Display, port)
					meta["ai_service"] = aiSvc.Slug
				}
				b.upsertNode(Node{
					ID:       nodeID,
					Kind:     kind,
					Label:    label,
					Sublabel: "external_probe",
					TargetID: tid,
					Host:     tid,
					Address:  fmt.Sprintf("%s:%d", pubIP, port),
					Port:     port,
					Proto:    "tcp",
					Exposure: string(core.ReachPublicVerified),
					Risk:     core.RiskPass,
					Metadata: meta,
				})
				b.addEdge(Edge{
					From:     hostID,
					To:       nodeID,
					Kind:     EdgeExposes,
					Port:     port,
					Proto:    "tcp",
					Label:    fmt.Sprintf("%d/tcp", port),
					Evidence: "external.exposure",
				})
				portNodeByHostPort[fmt.Sprintf("%s:%d", tid, port)] = nodeID
			}

		case "host.proxy_route", "zt05.route_auth":
			tid := cleanIDToken(f.TargetID)
			if tid == "" {
				tid = "local"
			}
			hostID := b.ensureHost(tid, nil)
			proxyKind := strings.ToLower(strings.TrimSpace(strVal(f.Data, "proxy_kind")))
			if proxyKind == "" {
				proxyKind = "proxy"
			}
			vhost := strings.TrimSpace(strVal(f.Data, "host"))
			routePath := strings.TrimSpace(strVal(f.Data, "path"))
			if routePath == "" {
				routePath = "/"
			}
			upstream := strings.TrimSpace(strVal(f.Data, "upstream"))
			isPublic, _ := boolVal(f.Data, "public")
			exposure := string(core.ReachInternalOnly)
			if isPublic {
				exposure = string(core.ReachPublicInferred)
			}
			routeLabel := routePath
			if vhost != "" {
				routeLabel = cleanLabel(vhost, 64) + cleanLabel(routePath, 48)
			}
			routeID := fmt.Sprintf("proxy_route:%s:%s:%s", tid, slugToken(proxyKind), slugToken(routeLabel))
			meta := map[string]string{
				"proxy_kind": proxyKind,
				"path":       cleanLabel(routePath, 80),
				"upstream":   cleanLabel(upstream, 96),
			}
			if cfg := strings.TrimSpace(strVal(f.Data, "config_path")); cfg != "" {
				meta["config_path"] = cleanLabel(cfg, 120)
			}
			if f.Kind == "zt05.route_auth" {
				if authOK, hasAuth := boolVal(f.Data, "auth_configured"); hasAuth {
					meta["auth_configured"] = strconv.FormatBool(authOK)
				}
				if rlOK, hasRL := boolVal(f.Data, "rate_limit_configured"); hasRL {
					meta["rate_limit_configured"] = strconv.FormatBool(rlOK)
				}
			}
			b.upsertNode(Node{
				ID:       routeID,
				Kind:     NodeProxyRoute,
				Label:    cleanLabel(routeLabel, 96),
				Sublabel: proxyKind,
				TargetID: tid,
				Host:     tid,
				Address:  cleanLabel(upstream, 96),
				Exposure: exposure,
				Risk:     core.RiskPass,
				Metadata: meta,
			})
			b.addEdge(Edge{
				From:     hostID,
				To:       routeID,
				Kind:     EdgeExposes,
				Label:    proxyKind,
				Evidence: f.Kind,
			})
			if dom := normalizeDomainToken(vhost); dom != "" {
				domID := b.ensureDomain(dom, tid, f.Kind)
				b.addEdge(Edge{From: domID, To: routeID, Kind: EdgeRoutesTo, Label: cleanLabel(routePath, 40), Evidence: f.Kind})
			}
			// Link proxy route to container or local port upstream when resolvable.
			if upHost, upPort := parseSimpleUpstream(upstream); upHost != "" {
				lowerUp := strings.ToLower(upHost)
				if cid, ok := containerByTargetName[tid+":"+lowerUp]; ok {
					b.addEdge(Edge{From: routeID, To: cid, Kind: EdgeRoutesTo, Port: upPort, Proto: "tcp", Label: "proxy_pass", Evidence: f.Kind})
				} else if cid, ok := containerByName[lowerUp]; ok {
					b.addEdge(Edge{From: routeID, To: cid, Kind: EdgeRoutesTo, Port: upPort, Proto: "tcp", Label: "proxy_pass", Evidence: f.Kind})
				} else if upPort > 0 {
					if pid, ok := portNodeByHostPort[fmt.Sprintf("%s:%d", tid, upPort)]; ok {
						b.addEdge(Edge{From: routeID, To: pid, Kind: EdgeRoutesTo, Port: upPort, Proto: "tcp", Label: "proxy_pass", Evidence: f.Kind})
					}
				}
			}

		case core.FactKindHostProxyHardening:
			tid := cleanIDToken(f.TargetID)
			if tid == "" {
				continue
			}
			reject, _ := boolVal(f.Data, "has_ssl_reject_handshake")
			intercept, _ := boolVal(f.Data, "has_proxy_intercept_errors")
			b.ensureHost(tid, map[string]string{
				"ssl_reject_handshake":   strconv.FormatBool(reject),
				"proxy_intercept_errors": strconv.FormatBool(intercept),
			})

		case "ad.domain":
			domName := normalizeDomainToken(strVal(f.Data, "domain"))
			if domName == "" {
				domName = cleanIDToken(strVal(f.Data, "name"))
			}
			if domName == "" {
				domName = cleanIDToken(f.TargetID)
			}
			if domName == "" {
				continue
			}
			adID := "ad_domain:" + slugToken(domName)
			adDomainByTarget[cleanIDToken(f.TargetID)] = adID
			meta := map[string]string{"domain": domName}
			if minPwd := intVal(f.Data, "min_pwd_length"); minPwd > 0 {
				meta["min_pwd_length"] = strconv.Itoa(minPwd)
			}
			b.upsertNode(Node{
				ID:       adID,
				Kind:     NodeADDomain,
				Label:    cleanLabel(domName, 96),
				Sublabel: "Active Directory",
				TargetID: cleanIDToken(f.TargetID),
				Host:     domName,
				Exposure: string(core.ReachInternalOnly),
				Risk:     core.RiskPass,
				Metadata: meta,
			})

		case "ad.computer":
			tid := cleanIDToken(f.TargetID)
			compName := strings.TrimSpace(strVal(f.Data, "dns_host_name"))
			if compName == "" {
				compName = strings.TrimSpace(strVal(f.Data, "sam_account_name"))
			}
			if compName == "" {
				compName = strings.TrimSpace(f.Key)
			}
			if compName == "" {
				continue
			}
			compTID := cleanIDToken(compName)
			hostID := b.ensureHost(compTID, map[string]string{
				"os": cleanLabel(strVal(f.Data, "operating_system"), 64),
			})
			if adID := adDomainByTarget[tid]; adID != "" {
				b.addEdge(Edge{From: adID, To: hostID, Kind: EdgeHosts, Label: "ad_member", Evidence: "ad.computer"})
			}

		case "ad.user":
			adUserCounts[cleanIDToken(f.TargetID)]++

		case "ad.group":
			adGroupCounts[cleanIDToken(f.TargetID)]++

		case "zt04.eastwest_probe":
			src := cleanIDToken(strVal(f.Data, "source_node"))
			if src == "" {
				src = cleanIDToken(f.TargetID)
			}
			dstHost := cleanIDToken(strVal(f.Data, "target_host"))
			dstPort := intVal(f.Data, "target_port")
			reachable, _ := boolVal(f.Data, "reachable")
			svc := strings.TrimSpace(strVal(f.Data, "service"))
			if src == "" || dstHost == "" {
				continue
			}
			srcID := b.ensureHost(src, nil)
			dstHostID := b.ensureHost(dstHost, nil)
			targetNodeID := dstHostID
			if dstPort > 0 {
				pID := fmt.Sprintf("port_service:%s:tcp:%d", dstHost, dstPort)
				lbl := fmt.Sprintf("tcp:%d", dstPort)
				if svc != "" {
					lbl = fmt.Sprintf("%s (%d/tcp)", cleanLabel(svc, 40), dstPort)
				}
				b.upsertNode(Node{
					ID:       pID,
					Kind:     NodePortService,
					Label:    lbl,
					Sublabel: "internal_target",
					TargetID: dstHost,
					Host:     dstHost,
					Address:  fmt.Sprintf("%s:%d", dstHost, dstPort),
					Port:     dstPort,
					Proto:    "tcp",
					Exposure: string(core.ReachInternalOnly),
					Risk:     core.RiskPass,
				})
				b.addEdge(Edge{From: dstHostID, To: pID, Kind: EdgeExposes, Port: dstPort, Proto: "tcp", Label: fmt.Sprintf("%d/tcp", dstPort), Evidence: f.Kind})
				targetNodeID = pID
			}
			if reachable {
				b.addEdge(Edge{
					From:     srcID,
					To:       targetNodeID,
					Kind:     EdgeEastWestReachable,
					Port:     dstPort,
					Proto:    "tcp",
					Risk:     core.RiskHigh,
					Label:    "east_west_open",
					Evidence: f.Kind,
				})
			}
		}
	}

	// Attach AD user/group summary counts onto ad_domain nodes.
	for tid, adID := range adDomainByTarget {
		if n, ok := b.nodes[adID]; ok {
			if c := adUserCounts[tid]; c > 0 {
				setMeta(&n, "users", strconv.Itoa(c))
			}
			if c := adGroupCounts[tid]; c > 0 {
				setMeta(&n, "groups", strconv.Itoa(c))
			}
			b.nodes[adID] = n
		}
	}

	// Pass 3: Canary Traps (NEVER expose raw CallbackURL or secret tokens).
	trapNodeByID := make(map[string]string)
	for _, tr := range in.Traps {
		if strings.TrimSpace(tr.ID) == "" {
			continue
		}
		tid := cleanIDToken(tr.TargetID)
		if tid == "" {
			tid = cleanIDToken(tr.Host)
		}
		if tid == "" {
			tid = "local"
		}
		hostID := b.ensureHost(tid, nil)
		trapNodeID := "canary_trap:" + slugToken(tr.ID)
		trapNodeByID[tr.ID] = trapNodeID

		defanged := tr.DefangedURL
		if defanged == "" && tr.CallbackURL != "" {
			defanged = core.DefangURL(tr.CallbackURL)
		}
		label := cleanLabel(tr.PluginID, 48)
		if loc := cleanLabel(tr.Location, 56); loc != "" {
			label = fmt.Sprintf("%s (%s)", label, loc)
		}
		exposure := string(core.ReachInternalOnly)
		if tr.Tier == core.TrapTierExternal {
			exposure = string(core.ReachPublicInferred)
		}
		meta := map[string]string{
			"plugin_id":    cleanLabel(tr.PluginID, 48),
			"tier":         string(tr.Tier),
			"active":       strconv.FormatBool(tr.Active),
			"location":     cleanLabel(tr.Location, 96),
			"defanged_url": cleanLabel(defanged, 96),
		}
		b.upsertNode(Node{
			ID:       trapNodeID,
			Kind:     NodeCanaryTrap,
			Label:    label,
			Sublabel: fmt.Sprintf("%s trap", tr.Tier),
			TargetID: tid,
			Host:     tid,
			Exposure: exposure,
			Risk:     core.RiskPass,
			Metadata: meta,
		})
		b.addEdge(Edge{
			From:     hostID,
			To:       trapNodeID,
			Kind:     EdgeHosts,
			Label:    string(tr.Tier),
			Evidence: "issued_trap:" + cleanLabel(tr.PluginID, 32),
		})
	}

	// Pass 4: Trap Trigger Events (excluding self-test) & Anomalies -> attacker_ip + attacks edges.
	for _, ev := range in.TrapEvents {
		if ev.SelfTest {
			continue
		}
		srcIP := normalizeIPToken(ev.SourceIP)
		if srcIP == "" {
			continue
		}
		sev := core.RiskRecon
		if ev.Tier == core.TrapTierInternal || ev.Kind == core.TrapEventIntrusion {
			sev = core.RiskIntrusion
		}
		atkID := b.ensureAttacker(srcIP, sev, map[string]string{
			"asn":     cleanLabel(ev.ASN, 48),
			"country": cleanLabel(ev.Country, 16),
			"source":  "canary_trap",
		})
		dstID := trapNodeByID[ev.TrapID]
		if dstID == "" {
			if tid := cleanIDToken(ev.Host); tid != "" {
				dstID = b.ensureHost(tid, nil)
			}
		}
		if dstID != "" {
			if sev == core.RiskIntrusion {
				b.escalateNodeRisk(dstID, core.RiskIntrusion)
			}
			b.addEdge(Edge{
				From:     atkID,
				To:       dstID,
				Kind:     EdgeAttacks,
				Risk:     sev,
				Label:    string(ev.Kind),
				Evidence: cleanLabel(ev.RoutePath, 80),
			})
		}
	}

	for _, an := range in.Anomalies {
		srcIP := normalizeIPToken(an.SourceIP)
		if srcIP == "" && strings.TrimSpace(an.SourceCIDR) != "" {
			srcIP = cleanLabel(an.SourceCIDR, 64)
		}
		if srcIP == "" {
			continue
		}
		sev := an.Severity
		if !sev.Valid() {
			sev = core.RiskHigh
		}
		atkID := b.ensureAttacker(srcIP, sev, map[string]string{
			"category":   string(an.Category),
			"source":     string(an.Source),
			"confidence": strconv.Itoa(an.Confidence),
		})
		var dstID string
		if dom := normalizeDomainToken(an.Hostname); dom != "" {
			if id, ok := b.nodes["domain:"+dom]; ok {
				dstID = id.ID
			}
		}
		if dstID == "" {
			if tid := cleanIDToken(an.TargetID); tid != "" {
				dstID = b.ensureHost(tid, nil)
			}
		}
		if dstID == "" {
			if dom := normalizeDomainToken(an.Hostname); dom != "" {
				dstID = b.ensureDomain(dom, "", string(an.Source))
			}
		}
		if dstID != "" {
			b.addEdge(Edge{
				From:     atkID,
				To:       dstID,
				Kind:     EdgeAttacks,
				Risk:     sev,
				Label:    string(an.Category),
				Evidence: cleanLabel(strings.Join(an.Signals, ","), 96),
			})
		}
	}

	// Pass 5: Enforcement records -> attach ActionIDs + mitigated_by edges.
	for _, rec := range in.Enforcement {
		if strings.TrimSpace(rec.ID) == "" {
			continue
		}
		shortAction := rec.ID
		if len(shortAction) > 12 {
			shortAction = shortAction[:12]
		}
		tid := cleanIDToken(rec.TargetID)
		var hostID string
		if tid != "" && !isControlPlaneTarget(tid) {
			hostID = b.ensureHost(tid, nil)
			b.attachAction(hostID, shortAction, rec.Status)
		}
		subjIP := extractIPOrCIDR(rec.Subject)
		if subjIP != "" && (rec.Kind == "block_source" || rec.Kind == "waf_rule") {
			atkID := b.ensureAttacker(subjIP, rec.Severity, map[string]string{
				"enforcement_status": string(rec.Status),
			})
			b.attachAction(atkID, shortAction, rec.Status)
			mitigatorID := hostID
			if mitigatorID == "" && rec.Kind == "waf_rule" {
				mitigatorID = b.ensureEdgeCDN("cloudflare")
				b.attachAction(mitigatorID, shortAction, rec.Status)
			}
			if mitigatorID != "" {
				b.addEdge(Edge{
					From:     atkID,
					To:       mitigatorID,
					Kind:     EdgeMitigatedBy,
					Risk:     core.RiskPass,
					Label:    fmt.Sprintf("%s (%s)", rec.Kind, rec.Status),
					Evidence: cleanLabel(rec.Summary, 96),
				})
			}
		}
	}

	// Pass 6: Findings -> attach ShortID, escalate Risk on active findings, and bind ZeroTrust laws.
	for _, f := range in.Findings {
		nodeID := b.resolveFindingNode(f, containerByTargetName, portNodeByHostPort)
		if nodeID == "" {
			continue
		}
		b.attachFinding(nodeID, f)
	}

	return b.build()
}

// NodeByID looks up a node by its exact ID.
func (g AssetGraph) NodeByID(id string) (Node, bool) {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return Node{}, false
}

// Neighbors returns incoming and outgoing edges incident to nodeID in deterministic order.
func (g AssetGraph) Neighbors(nodeID string) (incoming []Edge, outgoing []Edge) {
	for _, e := range g.Edges {
		if e.To == nodeID {
			incoming = append(incoming, e)
		}
		if e.From == nodeID {
			outgoing = append(outgoing, e)
		}
	}
	return incoming, outgoing
}

// Subgraph returns the induced neighborhood within maxDepth undirected hops from rootID.
// When rootID is missing, an empty AssetGraph is returned.
func (g AssetGraph) Subgraph(rootID string, maxDepth int) AssetGraph {
	if maxDepth < 0 {
		maxDepth = 0
	}
	if _, ok := g.NodeByID(rootID); !ok {
		return AssetGraph{
			GeneratedAt: g.GeneratedAt,
			Nodes:       []Node{},
			Edges:       []Edge{},
			Stats:       computeStats(nil, nil),
		}
	}

	adj := make(map[string][]string, len(g.Nodes))
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
		adj[e.To] = append(adj[e.To], e.From)
	}

	dist := map[string]int{rootID: 0}
	queue := []string{rootID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if dist[cur] >= maxDepth {
			continue
		}
		for _, nxt := range adj[cur] {
			if _, seen := dist[nxt]; !seen {
				dist[nxt] = dist[cur] + 1
				queue = append(queue, nxt)
			}
		}
	}

	nodes := make([]Node, 0, len(dist))
	for _, n := range g.Nodes {
		if _, ok := dist[n.ID]; ok {
			nodes = append(nodes, n)
		}
	}
	edges := make([]Edge, 0)
	for _, e := range g.Edges {
		if _, okFrom := dist[e.From]; okFrom {
			if _, okTo := dist[e.To]; okTo {
				edges = append(edges, e)
			}
		}
	}
	return AssetGraph{
		GeneratedAt: g.GeneratedAt,
		Nodes:       nodes,
		Edges:       edges,
		Stats:       computeStats(nodes, edges),
	}
}

// Filter returns a new AssetGraph containing only nodes matching opts and edges whose endpoints both survive.
func (g AssetGraph) Filter(opts FilterOptions) AssetGraph {
	kindSet := make(map[NodeKind]bool, len(opts.Kinds))
	for _, k := range opts.Kinds {
		if k != "" {
			kindSet[k] = true
		}
	}
	targetFilter := strings.ToLower(strings.TrimSpace(opts.TargetID))
	hostFilter := strings.ToLower(strings.TrimSpace(opts.Host))
	query := strings.ToLower(strings.TrimSpace(opts.Query))
	minRiskWeight := 0
	if opts.MinRisk != "" {
		minRiskWeight = opts.MinRisk.Weight()
	}

	mitigatedAttackers := make(map[string]bool)
	if opts.IncludeMitigated != nil && !*opts.IncludeMitigated {
		for _, e := range g.Edges {
			if e.Kind == EdgeMitigatedBy {
				mitigatedAttackers[e.From] = true
			}
		}
	}

	kept := make(map[string]bool, len(g.Nodes))
	nodes := make([]Node, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		if len(kindSet) > 0 && !kindSet[n.Kind] {
			continue
		}
		if minRiskWeight > 0 && n.Risk.Weight() < minRiskWeight {
			continue
		}
		if targetFilter != "" && !strings.EqualFold(n.TargetID, targetFilter) && !strings.EqualFold(n.Host, targetFilter) {
			continue
		}
		if hostFilter != "" && !strings.EqualFold(n.Host, hostFilter) && !strings.EqualFold(n.TargetID, hostFilter) && !strings.EqualFold(n.Label, hostFilter) {
			continue
		}
		if opts.IncludeMitigated != nil && !*opts.IncludeMitigated && mitigatedAttackers[n.ID] {
			continue
		}
		if query != "" && !nodeMatchesQuery(n, query) {
			continue
		}
		kept[n.ID] = true
		nodes = append(nodes, n)
	}

	edges := make([]Edge, 0, len(g.Edges))
	for _, e := range g.Edges {
		if !kept[e.From] || !kept[e.To] {
			continue
		}
		if opts.IncludeMitigated != nil && !*opts.IncludeMitigated && e.Kind == EdgeMitigatedBy {
			continue
		}
		edges = append(edges, e)
	}

	return AssetGraph{
		GeneratedAt: g.GeneratedAt,
		Nodes:       nodes,
		Edges:       edges,
		Stats:       computeStats(nodes, edges),
	}
}

func nodeMatchesQuery(n Node, lowerQuery string) bool {
	if strings.Contains(strings.ToLower(n.ID), lowerQuery) ||
		strings.Contains(strings.ToLower(n.Label), lowerQuery) ||
		strings.Contains(strings.ToLower(n.Sublabel), lowerQuery) ||
		strings.Contains(strings.ToLower(n.Host), lowerQuery) ||
		strings.Contains(strings.ToLower(n.Address), lowerQuery) ||
		strings.Contains(strings.ToLower(string(n.Kind)), lowerQuery) {
		return true
	}
	for _, l := range n.ZeroTrustLaws {
		if strings.Contains(strings.ToLower(l), lowerQuery) {
			return true
		}
	}
	for k, v := range n.Metadata {
		if strings.Contains(strings.ToLower(k), lowerQuery) || strings.Contains(strings.ToLower(v), lowerQuery) {
			return true
		}
	}
	return false
}

// --- internal builder ---

type builder struct {
	now   time.Time
	nodes map[string]Node
	edges map[string]Edge
}

func newBuilder(now time.Time) *builder {
	return &builder{
		now:   now,
		nodes: make(map[string]Node),
		edges: make(map[string]Edge),
	}
}

func (b *builder) upsertNode(n Node) string {
	if strings.TrimSpace(n.ID) == "" {
		return ""
	}
	n.Layer = LayerForKind(n.Kind)
	n.Label = cleanLabel(n.Label, 100)
	n.Sublabel = cleanLabel(n.Sublabel, 80)
	n.Host = cleanLabel(n.Host, 128)
	n.Address = cleanLabel(n.Address, 128)
	n.TargetID = cleanIDToken(n.TargetID)
	if !n.Risk.Valid() {
		n.Risk = core.RiskPass
	}
	n.Metadata = sanitizeMetaMap(n.Metadata)

	existing, ok := b.nodes[n.ID]
	if !ok {
		b.nodes[n.ID] = n
		return n.ID
	}
	if existing.Label == "" && n.Label != "" {
		existing.Label = n.Label
	}
	if existing.Sublabel == "" && n.Sublabel != "" {
		existing.Sublabel = n.Sublabel
	}
	if existing.TargetID == "" && n.TargetID != "" {
		existing.TargetID = n.TargetID
	}
	if existing.Host == "" && n.Host != "" {
		existing.Host = n.Host
	}
	if existing.Address == "" && n.Address != "" {
		existing.Address = n.Address
	}
	if existing.Port == 0 && n.Port > 0 {
		existing.Port = n.Port
	}
	if existing.Proto == "" && n.Proto != "" {
		existing.Proto = n.Proto
	}
	if exposureRank(n.Exposure) > exposureRank(existing.Exposure) {
		existing.Exposure = n.Exposure
	}
	if n.Risk.Weight() > existing.Risk.Weight() {
		existing.Risk = n.Risk
	}
	for k, v := range n.Metadata {
		setMeta(&existing, k, v)
	}
	b.nodes[n.ID] = existing
	return n.ID
}

func (b *builder) ensureEdgeCDN(provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		p = "cdn"
	}
	id := "edge_cdn:" + slugToken(p)
	title := strings.ToUpper(p[:1]) + p[1:]
	if p == "cloudflare" {
		title = "Cloudflare Edge"
	}
	return b.upsertNode(Node{
		ID:       id,
		Kind:     NodeEdgeCDN,
		Label:    title,
		Sublabel: "CDN / Edge WAF",
		Exposure: string(core.ReachPublicVerified),
		Risk:     core.RiskPass,
		Metadata: map[string]string{"provider": p},
	})
}

func (b *builder) ensureDomain(domain, targetID, source string) string {
	id := "domain:" + domain
	sub := "DNS / TLS"
	if ai, ok := core.AIServiceForHostname(domain); ok {
		sub = "AI Endpoint (" + ai.Display + ")"
	}
	return b.upsertNode(Node{
		ID:       id,
		Kind:     NodeDomain,
		Label:    domain,
		Sublabel: sub,
		TargetID: targetID,
		Host:     domain,
		Address:  domain,
		Exposure: string(core.ReachPublicInferred),
		Risk:     core.RiskPass,
		Metadata: map[string]string{"source": cleanLabel(source, 48)},
	})
}

func (b *builder) ensureHost(targetID string, meta map[string]string) string {
	tid := cleanIDToken(targetID)
	if tid == "" {
		tid = "local"
	}
	id := "host:" + tid
	sub := ""
	if meta != nil {
		if osID := strings.TrimSpace(meta["os_id"]); osID != "" {
			sub = osID
		} else if osName := strings.TrimSpace(meta["os"]); osName != "" {
			sub = osName
		}
	}
	pubIP := ""
	if meta != nil {
		pubIP = strings.TrimSpace(meta["public_ip"])
	}
	exposure := string(core.ReachInternalOnly)
	if pubIP != "" {
		exposure = string(core.ReachPublicInferred)
	}
	return b.upsertNode(Node{
		ID:       id,
		Kind:     NodeHost,
		Label:    tid,
		Sublabel: sub,
		TargetID: tid,
		Host:     tid,
		Address:  pubIP,
		Exposure: exposure,
		Risk:     core.RiskPass,
		Metadata: meta,
	})
}

func (b *builder) ensureAttacker(ipOrCIDR string, sev core.RiskLevel, meta map[string]string) string {
	if !sev.Valid() || sev == core.RiskPass || sev == core.RiskNA {
		sev = core.RiskHigh
	}
	id := "attacker_ip:" + slugToken(ipOrCIDR)
	sub := "External Source"
	if meta != nil && meta["category"] != "" {
		sub = cleanLabel(meta["category"], 48)
	}
	return b.upsertNode(Node{
		ID:       id,
		Kind:     NodeAttackerIP,
		Label:    cleanLabel(ipOrCIDR, 64),
		Sublabel: sub,
		Address:  cleanLabel(ipOrCIDR, 64),
		Exposure: "external_threat",
		Risk:     sev,
		Metadata: meta,
	})
}

func (b *builder) escalateNodeRisk(nodeID string, sev core.RiskLevel) {
	n, ok := b.nodes[nodeID]
	if !ok || !sev.Valid() {
		return
	}
	if sev.Weight() > n.Risk.Weight() {
		n.Risk = sev
		b.nodes[nodeID] = n
	}
}

func (b *builder) attachAction(nodeID, actionID string, status core.EnforcementStatus) {
	n, ok := b.nodes[nodeID]
	if !ok || actionID == "" {
		return
	}
	if !containsString(n.ActionIDs, actionID) {
		n.ActionIDs = append(n.ActionIDs, actionID)
		sort.Strings(n.ActionIDs)
		switch status {
		case core.EnforcementActive, core.EnforcementApplying:
			n.ActiveActions++
		case core.EnforcementPending:
			n.PendingActions++
		}
	}
	b.nodes[nodeID] = n
}

func (b *builder) attachFinding(nodeID string, f core.Finding) {
	n, ok := b.nodes[nodeID]
	if !ok {
		return
	}
	fid := f.ShortID()
	if fid == "" {
		fid = f.ID
	}
	if fid != "" && !containsString(n.FindingIDs, fid) {
		n.FindingIDs = append(n.FindingIDs, fid)
		sort.Strings(n.FindingIDs)
		n.FindingCount = len(n.FindingIDs)
	}
	if f.Status.IsActive() && f.Severity.Weight() > n.Risk.Weight() {
		n.Risk = f.Severity
	}
	if law := extractZeroTrustLaw(f); law != "" && !containsString(n.ZeroTrustLaws, law) {
		n.ZeroTrustLaws = append(n.ZeroTrustLaws, law)
		sort.Strings(n.ZeroTrustLaws)
	}
	b.nodes[nodeID] = n
}

func (b *builder) resolveFindingNode(
	f core.Finding,
	containerByTargetName map[string]string,
	portNodeByHostPort map[string]string,
) string {
	host := cleanIDToken(f.Asset.Host)
	if host == "" && f.Asset.Type == "host" {
		host = cleanIDToken(f.Asset.Name)
	}

	// 1. Direct container / AI service match.
	if f.Asset.Type == "container" && host != "" {
		if cid, ok := containerByTargetName[host+":"+strings.ToLower(strings.TrimSpace(f.Asset.Name))]; ok {
			return cid
		}
	}

	// 2. Socket / port match.
	if (f.Asset.Type == "socket" || f.Asset.Type == "port" || f.Asset.Type == "service") && host != "" {
		if p := intVal(f.Evidence, "port"); p > 0 {
			if pid, ok := portNodeByHostPort[fmt.Sprintf("%s:%d", host, p)]; ok {
				return pid
			}
		}
	}

	// 3. Domain / CDN match.
	if dom := normalizeDomainToken(f.Asset.Name); dom != "" {
		if _, ok := b.nodes["domain:"+dom]; ok {
			return "domain:" + dom
		}
	}

	// 4. AD domain match (sorted candidate IDs for deterministic selection).
	if strings.HasPrefix(strings.ToLower(f.RuleID), "ad.") {
		var candidates []string
		for id, n := range b.nodes {
			if n.Kind == NodeADDomain && (host == "" || strings.EqualFold(n.TargetID, host) || strings.EqualFold(n.Label, host)) {
				candidates = append(candidates, id)
			}
		}
		if len(candidates) > 0 {
			sort.Strings(candidates)
			return candidates[0]
		}
	}

	// 5. Fallback to host node.
	if host != "" && !isControlPlaneTarget(host) {
		return b.ensureHost(host, nil)
	}
	if f.Asset.Name != "" {
		return b.ensureHost(cleanIDToken(f.Asset.Name), nil)
	}
	return ""
}

func (b *builder) addEdge(e Edge) {
	if e.From == "" || e.To == "" || e.From == e.To {
		return
	}
	if _, ok := b.nodes[e.From]; !ok {
		return
	}
	if _, ok := b.nodes[e.To]; !ok {
		return
	}
	e.Proto = strings.ToLower(strings.TrimSpace(e.Proto))
	e.Label = cleanLabel(e.Label, 64)
	e.Evidence = cleanLabel(e.Evidence, 120)
	key := fmt.Sprintf("%s|%s|%s|%d|%s", e.From, e.To, e.Kind, e.Port, e.Proto)
	e.ID = fmt.Sprintf("edge:%s->%s:%s", slugToken(e.From), slugToken(e.To), e.Kind)
	if e.Port > 0 {
		e.ID += ":" + strconv.Itoa(e.Port)
	}
	if existing, ok := b.edges[key]; ok {
		if e.Risk.Weight() > existing.Risk.Weight() {
			existing.Risk = e.Risk
		}
		if existing.Label == "" && e.Label != "" {
			existing.Label = e.Label
		}
		b.edges[key] = existing
		return
	}
	b.edges[key] = e
}

func (b *builder) build() AssetGraph {
	nodes := make([]Node, 0, len(b.nodes))
	for _, n := range b.nodes {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Layer != nodes[j].Layer {
			return nodes[i].Layer < nodes[j].Layer
		}
		if nodes[i].Kind != nodes[j].Kind {
			return nodes[i].Kind < nodes[j].Kind
		}
		if nodes[i].Risk.Weight() != nodes[j].Risk.Weight() {
			return nodes[i].Risk.Weight() > nodes[j].Risk.Weight()
		}
		return nodes[i].ID < nodes[j].ID
	})

	edges := make([]Edge, 0, len(b.edges))
	for _, e := range b.edges {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		if edges[i].Kind != edges[j].Kind {
			return edges[i].Kind < edges[j].Kind
		}
		if edges[i].Port != edges[j].Port {
			return edges[i].Port < edges[j].Port
		}
		return edges[i].ID < edges[j].ID
	})

	return AssetGraph{
		GeneratedAt: b.now,
		Nodes:       nodes,
		Edges:       edges,
		Stats:       computeStats(nodes, edges),
	}
}

func computeStats(nodes []Node, edges []Edge) GraphStats {
	st := GraphStats{
		NodeCount: len(nodes),
		EdgeCount: len(edges),
		ByKind:    make(map[string]int),
		ByRisk:    make(map[string]int),
	}
	for _, n := range nodes {
		st.ByKind[string(n.Kind)]++
		if n.Risk != "" {
			st.ByRisk[string(n.Risk)]++
		}
		if (n.Kind == NodePortService || n.Kind == NodeProxyRoute || n.Kind == NodeAIService) &&
			(n.Exposure == string(core.ReachPublicVerified) || n.Exposure == string(core.ReachPublicInferred)) {
			st.PublicEndpoints++
		}
		if n.Kind == NodeAttackerIP {
			st.AttackerCount++
		}
	}
	mitigatedSet := make(map[string]bool)
	for _, e := range edges {
		if e.Kind == EdgeEastWestReachable {
			st.LateralPaths++
		}
		if e.Kind == EdgeMitigatedBy {
			mitigatedSet[e.From] = true
		}
	}
	st.MitigatedCount = len(mitigatedSet)
	return st
}

// --- sanitization & extraction helpers ---

func cleanLabel(s string, maxLen int) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	sanitized := core.SanitizeEvidence(map[string]any{"v": s})
	if v, ok := sanitized["v"].(string); ok {
		s = v
	}
	s = core.SanitizeUntrustedText(s, maxLen)
	s = strings.ReplaceAll(s, "!", "")
	return strings.TrimSpace(s)
}

func cleanIDToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = core.SanitizeUntrustedText(s, 128)
	s = strings.ReplaceAll(s, " ", "_")
	return strings.TrimSpace(s)
}

func slugToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == ':':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "unknown"
	}
	if len(out) > 96 {
		out = out[:96]
	}
	return out
}

func sanitizeMetaMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]string)
	for _, k := range keys {
		if len(out) >= maxMetadataEntries {
			break
		}
		ck := cleanLabel(k, 48)
		cv := cleanLabel(in[k], 120)
		if ck == "" || cv == "" {
			continue
		}
		lk := strings.ToLower(ck)
		if strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "password") || strings.Contains(lk, "callback_url") || strings.Contains(lk, "private_key") {
			continue
		}
		out[ck] = cv
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func setMeta(n *Node, k, v string) {
	ck := cleanLabel(k, 48)
	cv := cleanLabel(v, 120)
	if ck == "" || cv == "" {
		return
	}
	if n.Metadata == nil {
		n.Metadata = make(map[string]string)
	}
	if _, exists := n.Metadata[ck]; !exists && len(n.Metadata) >= maxMetadataEntries {
		return
	}
	n.Metadata[ck] = cv
}

func isControlPlaneTarget(tid string) bool {
	lower := strings.ToLower(strings.TrimSpace(tid))
	return strings.HasPrefix(lower, "cf:") || lower == "cloudflare" || strings.HasPrefix(lower, "aws:") || strings.HasPrefix(lower, "gh:")
}

func normalizeDomainToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[] .")
	s = strings.TrimPrefix(s, "*.")
	if s == "" || !strings.Contains(s, ".") || strings.ContainsAny(s, " \t\r\n*?/") {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	if strings.HasSuffix(s, ".local") || strings.HasSuffix(s, ".invalid") || s == "localhost" {
		return ""
	}
	return cleanLabel(s, 128)
}

func normalizeIPToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return addr.Unmap().String()
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked().String()
	}
	return ""
}

func extractIPOrCIDR(subject string) string {
	if ip := normalizeIPToken(subject); ip != "" {
		return ip
	}
	for _, tok := range strings.FieldsFunc(subject, func(r rune) bool {
		return r == ' ' || r == ',' || r == '@' || r == '(' || r == ')'
	}) {
		if ip := normalizeIPToken(tok); ip != "" {
			return ip
		}
	}
	return ""
}

func classifySocketExposure(bind string, fwAllowed, hasFW bool) string {
	b := strings.Trim(strings.ToLower(strings.TrimSpace(bind)), "[]")
	if b == "127.0.0.1" || b == "::1" || b == "localhost" {
		return string(core.ReachLocalOnly)
	}
	if hasFW && !fwAllowed {
		return string(core.ReachInternalOnly)
	}
	if b == "" || b == "0.0.0.0" || b == "::" || b == "*" {
		return string(core.ReachPublicInferred)
	}
	if addr, err := netip.ParseAddr(b); err == nil {
		if addr.IsLoopback() {
			return string(core.ReachLocalOnly)
		}
		if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
			return string(core.ReachInternalOnly)
		}
		return string(core.ReachPublicInferred)
	}
	return string(core.ReachInternalOnly)
}

func exposureRank(exp string) int {
	switch exp {
	case "external_threat":
		return 6
	case string(core.ReachPublicVerified):
		return 5
	case string(core.ReachPublicInferred):
		return 4
	case string(core.ReachInternalOnly):
		return 3
	case string(core.ReachLocalOnly):
		return 2
	default:
		return 1
	}
}

func hasPublicPortSpec(ports []string) bool {
	for _, p := range ports {
		s := strings.TrimSpace(p)
		if s == "" || !strings.Contains(s, "->") {
			continue
		}
		left, _, _ := strings.Cut(s, "->")
		if strings.HasPrefix(left, "127.") || strings.HasPrefix(left, "[::1]") || strings.HasPrefix(left, "localhost") {
			continue
		}
		return true
	}
	return false
}

func parseSimpleUpstream(raw string) (host string, port int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			h := u.Hostname()
			p, _ := strconv.Atoi(u.Port())
			return h, p
		}
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		p, _ := strconv.Atoi(pStr)
		return h, p
	}
	return s, 0
}

func extractZeroTrustLaw(f core.Finding) string {
	if f.Evidence != nil {
		if raw, ok := f.Evidence["zt_law"].(string); ok && strings.TrimSpace(raw) != "" {
			return strings.ToUpper(strings.TrimSpace(raw))
		}
	}
	rid := strings.ToLower(strings.TrimSpace(f.RuleID))
	for _, pair := range []struct {
		prefix string
		law    core.ZeroTrustLawID
	}{
		{"zt01.", core.LawZT01},
		{"zt02.", core.LawZT02},
		{"zt03.", core.LawZT03},
		{"zt04.", core.LawZT04},
		{"zt05.", core.LawZT05},
		{"zt06.", core.LawZT06},
	} {
		if strings.HasPrefix(rid, pair.prefix) {
			return string(pair.law)
		}
	}
	return ""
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

func boolVal(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	v, ok := m[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func intVal(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	default:
		return 0
	}
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func intSliceVal(m map[string]any, key string) []int {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []int:
		return v
	case []any:
		out := make([]int, 0, len(v))
		for _, item := range v {
			switch n := item.(type) {
			case int:
				out = append(out, n)
			case int64:
				out = append(out, int(n))
			case float64:
				out = append(out, int(n))
			}
		}
		return out
	default:
		return nil
	}
}

func containsString(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}
