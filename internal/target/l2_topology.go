package target

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// AssetRole classifies discovered topology nodes so the multi-agent planner can prioritize defense & DFIR expansion.
type AssetRole string

const (
	RoleRootTarget       AssetRole = "root_target"
	RoleEdgeProxy        AssetRole = "edge_proxy"
	RoleUpstreamHost     AssetRole = "upstream_host"
	RoleInternalDatabase AssetRole = "internal_db"
	RoleContainer        AssetRole = "container"
	RoleSubdomain        AssetRole = "subdomain"
	RoleTunnelEndpoint   AssetRole = "tunnel"
)

// EdgeRelation describes the directional relationship between two AssetNodes in AssetGraph.
type EdgeRelation string

const (
	EdgeFronts         EdgeRelation = "fronts"
	EdgeProxiesTo      EdgeRelation = "proxies_to"
	EdgeHostsContainer EdgeRelation = "hosts_container"
	EdgeContainerLink  EdgeRelation = "container_network"
	EdgeConnectsTo     EdgeRelation = "connects_to"
	EdgeResolvesTo     EdgeRelation = "resolves_to"
	EdgeSANSubdomain   EdgeRelation = "san_subdomain"
)

// AssetNode represents one host, reverse proxy, container, internal database, or SAN subdomain in the discovered topology.
type AssetNode struct {
	ID         string            `json:"id" yaml:"id"`
	Kind       Kind              `json:"kind" yaml:"kind"`
	Role       AssetRole         `json:"role" yaml:"role"`
	Address    string            `json:"address" yaml:"address"`
	Host       string            `json:"host,omitempty" yaml:"host,omitempty"`
	Port       int               `json:"port,omitempty" yaml:"port,omitempty"`
	Internal   bool              `json:"internal" yaml:"internal"`
	Expandable bool              `json:"expandable" yaml:"expandable"`
	Source     string            `json:"source" yaml:"source"`
	Metadata   map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

// AssetEdge represents a directional network, routing, runtime, or DNS relationship between two AssetNodes.
type AssetEdge struct {
	From     string       `json:"from" yaml:"from"`
	To       string       `json:"to" yaml:"to"`
	Relation EdgeRelation `json:"relation" yaml:"relation"`
	Port     int          `json:"port,omitempty" yaml:"port,omitempty"`
	Proto    string       `json:"proto,omitempty" yaml:"proto,omitempty"`
	Evidence string       `json:"evidence,omitempty" yaml:"evidence,omitempty"`
}

// AssetGraph holds the deduplicated, deterministically sorted L2 asset topology rooted at RootID.
type AssetGraph struct {
	RootID string      `json:"root_id" yaml:"root_id"`
	Nodes  []AssetNode `json:"nodes" yaml:"nodes"`
	Edges  []AssetEdge `json:"edges" yaml:"edges"`
}

// NodeByID looks up a node in AssetGraph by its ID.
func (g AssetGraph) NodeByID(id string) (AssetNode, bool) {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return AssetNode{}, false
}

// NodesByRole returns all nodes matching role in deterministic ID order.
func (g AssetGraph) NodesByRole(role AssetRole) []AssetNode {
	var out []AssetNode
	for _, n := range g.Nodes {
		if n.Role == role {
			out = append(out, n)
		}
	}
	return out
}

// ExpandableSpecs resolves all non-root Expandable nodes into normalized target Specs for automated Phase 2 agent sweeps.
func (g AssetGraph) ExpandableSpecs() []Spec {
	var out []Spec
	seen := make(map[string]bool)
	for _, n := range g.Nodes {
		if n.ID == g.RootID || !n.Expandable {
			continue
		}
		targetExpr := n.Host
		if targetExpr == "" {
			targetExpr = n.Address
		}
		if targetExpr == "" {
			continue
		}
		if n.Port > 0 && !strings.Contains(targetExpr, ":") {
			targetExpr = net.JoinHostPort(targetExpr, strconv.Itoa(n.Port))
		}
		spec, err := Resolve(targetExpr)
		if err != nil {
			continue
		}
		if !seen[spec.TargetID] {
			seen[spec.TargetID] = true
			out = append(out, spec)
		}
	}
	return out
}

type graphBuilder struct {
	rootID string
	nodes  map[string]AssetNode
	edges  map[string]AssetEdge
}

func newGraphBuilder(rootID string) *graphBuilder {
	return &graphBuilder{
		rootID: rootID,
		nodes:  make(map[string]AssetNode),
		edges:  make(map[string]AssetEdge),
	}
}

func (b *graphBuilder) upsertNode(n AssetNode) string {
	if n.ID == "" {
		return ""
	}
	n.Address = core.SanitizeUntrustedText(n.Address, 253)
	n.Host = core.SanitizeUntrustedText(n.Host, 253)
	n.Source = core.SanitizeUntrustedText(n.Source, 120)
	if len(n.Metadata) > 0 {
		cleanMeta := make(map[string]string, len(n.Metadata))
		for k, v := range n.Metadata {
			cleanMeta[core.SanitizeUntrustedText(k, 64)] = core.SanitizeUntrustedText(v, 200)
		}
		n.Metadata = cleanMeta
	}

	existing, exists := b.nodes[n.ID]
	if !exists {
		b.nodes[n.ID] = n
		return n.ID
	}

	// Preserve RootTarget role on root node; otherwise upgrade generic upstream_host to more specific roles.
	if existing.Role != RoleRootTarget && roleSpecificity(n.Role) > roleSpecificity(existing.Role) {
		existing.Role = n.Role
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
	if n.Expandable {
		existing.Expandable = true
	}
	if len(n.Metadata) > 0 {
		if existing.Metadata == nil {
			existing.Metadata = make(map[string]string, len(n.Metadata))
		}
		for k, v := range n.Metadata {
			if _, ok := existing.Metadata[k]; !ok && v != "" {
				existing.Metadata[k] = v
			}
		}
	}
	b.nodes[n.ID] = existing
	return n.ID
}

func roleSpecificity(r AssetRole) int {
	switch r {
	case RoleRootTarget:
		return 6
	case RoleInternalDatabase:
		return 5
	case RoleEdgeProxy:
		return 4
	case RoleContainer:
		return 3
	case RoleSubdomain, RoleTunnelEndpoint:
		return 2
	case RoleUpstreamHost:
		return 1
	default:
		return 0
	}
}

func (b *graphBuilder) addEdge(e AssetEdge) {
	if e.From == "" || e.To == "" || e.From == e.To {
		return
	}
	e.Proto = strings.ToLower(strings.TrimSpace(e.Proto))
	e.Evidence = core.SanitizeUntrustedText(e.Evidence, 200)
	key := fmt.Sprintf("%s|%s|%s|%d|%s", e.From, e.To, e.Relation, e.Port, e.Proto)
	if _, exists := b.edges[key]; !exists {
		b.edges[key] = e
	}
}

func (b *graphBuilder) build() AssetGraph {
	nodes := make([]AssetNode, 0, len(b.nodes))
	for _, n := range b.nodes {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].ID == b.rootID {
			return true
		}
		if nodes[j].ID == b.rootID {
			return false
		}
		return nodes[i].ID < nodes[j].ID
	})

	edges := make([]AssetEdge, 0, len(b.edges))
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
		if edges[i].Relation != edges[j].Relation {
			return edges[i].Relation < edges[j].Relation
		}
		return edges[i].Port < edges[j].Port
	})

	return AssetGraph{
		RootID: b.rootID,
		Nodes:  nodes,
		Edges:  edges,
	}
}

type containerTopoRecord struct {
	nodeID      string
	targetID    string
	name        string
	image       string
	composePath string
	networkMode string
	networks    []string
	links       []string
	role        AssetRole
}

// DiscoverTopology inspects collected L0/L1 facts (reverse proxy routes, active/listening sockets,
// Docker container networks/links, CDN posture, DNS records, and TLS SAN/CT subdomains) to construct
// an expandable AssetGraph for KYUU's multi-agent defense planner.
func DiscoverTopology(root Spec, facts []core.Fact) AssetGraph {
	rootID := strings.TrimSpace(root.TargetID)
	if rootID == "" {
		rootID = root.Slug()
	}
	gb := newGraphBuilder(rootID)

	rootAddr := root.Host
	if rootAddr == "" {
		rootAddr = root.LocalPath
	}
	if rootAddr == "" {
		rootAddr = root.Raw
	}
	rootKind := root.Kind
	if !rootKind.Valid() {
		rootKind = KindDomain
	}

	gb.upsertNode(AssetNode{
		ID:         rootID,
		Kind:       rootKind,
		Role:       RoleRootTarget,
		Address:    rootAddr,
		Host:       root.Host,
		Port:       root.Port,
		Internal:   root.IsPrivate,
		Expandable: false,
		Source:     "root",
	})

	ownerOrRoot := func(factTargetID string) string {
		tid := strings.TrimSpace(factTargetID)
		if tid == "" || tid == rootID {
			return rootID
		}
		if _, ok := gb.nodes[tid]; !ok {
			// Handle CIDR sub-target IDs like "<slug>:198.51.100.1"
			host := tid
			if _, after, hasColon := strings.Cut(tid, ":"); hasColon {
				if _, err := netip.ParseAddr(after); err == nil {
					host = after
				}
			}
			gb.upsertNode(AssetNode{
				ID:         tid,
				Kind:       inferHostOrIPKind(host),
				Role:       RoleUpstreamHost,
				Address:    host,
				Host:       host,
				Internal:   isInternalHostOrIP(host),
				Expandable: true,
				Source:     "target",
			})
			gb.addEdge(AssetEdge{
				From:     rootID,
				To:       tid,
				Relation: EdgeConnectsTo,
				Evidence: "cidr_member",
			})
		}
		return tid
	}

	// Pass 1: Index Docker containers so proxy upstreams and socket peers referencing container names link accurately.
	containerByTargetAndName := make(map[string]string) // "<targetID>:<lowerName>" -> nodeID
	containerByName := make(map[string]string)          // "<lowerName>" -> nodeID (first/unambiguous)
	var containerRecords []containerTopoRecord

	for _, f := range facts {
		if f.Kind != collectors.FactContainerRuntime {
			continue
		}
		ownerID := ownerOrRoot(f.TargetID)
		cName := strings.TrimSpace(mapStr(f.Data, "name"))
		if cName == "" {
			cName = strings.TrimSpace(f.Key)
		}
		if cName == "" {
			continue
		}
		cleanName := core.SanitizeUntrustedText(cName, 128)
		lowerName := strings.ToLower(cleanName)
		image := strings.TrimSpace(mapStr(f.Data, "image"))
		composePath := strings.TrimSpace(mapStr(f.Data, "compose_path"))
		networkMode := strings.TrimSpace(mapStr(f.Data, "network_mode"))
		ports := mapStringSlice(f.Data, "ports")
		networks := mapStringSlice(f.Data, "networks")
		links := mapStringSlice(f.Data, "links")

		role, portHint, dbEngine := classifyContainerRole(lowerName, image, ports)
		internal := !hasPublicContainerPortBinding(ports)

		meta := map[string]string{
			"runtime":        "docker",
			"container_name": cleanName,
		}
		if image != "" {
			meta["image"] = image
		}
		if composePath != "" {
			meta["compose_path"] = composePath
		}
		if networkMode != "" {
			meta["network_mode"] = networkMode
		}
		if dbEngine != "" {
			meta["db_engine"] = dbEngine
		}

		nodeID := fmt.Sprintf("container:%s:%s", ownerID, lowerName)
		gb.upsertNode(AssetNode{
			ID:         nodeID,
			Kind:       KindDomain,
			Role:       role,
			Address:    cleanName,
			Host:       cleanName,
			Port:       portHint,
			Internal:   internal,
			Expandable: false,
			Source:     collectors.FactContainerRuntime,
			Metadata:   meta,
		})
		gb.addEdge(AssetEdge{
			From:     ownerID,
			To:       nodeID,
			Relation: EdgeHostsContainer,
			Port:     portHint,
			Evidence: "container.runtime:" + cleanName,
		})

		containerByTargetAndName[ownerID+":"+lowerName] = nodeID
		if _, exists := containerByName[lowerName]; !exists {
			containerByName[lowerName] = nodeID
		}
		containerRecords = append(containerRecords, containerTopoRecord{
			nodeID:      nodeID,
			targetID:    ownerID,
			name:        lowerName,
			image:       image,
			composePath: composePath,
			networkMode: networkMode,
			networks:    networks,
			links:       links,
			role:        role,
		})
	}

	// Build container-to-container network and link edges (explicit links, container:<peer> network_mode, shared compose/networks).
	linkContainerPeers(gb, containerRecords, containerByTargetAndName, containerByName)

	// Pass 2: Inspect DNS, CDN, TLS SANs/CT, reverse proxy routes, listening/active sockets, and tunnels.
	for _, f := range facts {
		ownerID := ownerOrRoot(f.TargetID)

		switch f.Kind {
		case FactCDNExposure:
			fronted, _ := mapBool(f.Data, "cdn_fronted")
			provider := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "provider")))
			if fronted && provider != "" && provider != "none" {
				host := strings.TrimSpace(mapStr(f.Data, "host"))
				if host == "" {
					host = root.Host
				}
				cdnID := fmt.Sprintf("proxy:cdn:%s:%s", provider, host)
				gb.upsertNode(AssetNode{
					ID:         cdnID,
					Kind:       KindDomain,
					Role:       RoleEdgeProxy,
					Address:    host,
					Host:       host,
					Internal:   false,
					Expandable: false,
					Source:     FactCDNExposure,
					Metadata:   map[string]string{"provider": provider, "layer": "cdn_edge"},
				})
				gb.addEdge(AssetEdge{
					From:     cdnID,
					To:       ownerID,
					Relation: EdgeFronts,
					Evidence: "cdn:" + provider,
				})
			}

		case "cloudflare.dns_record":
			recType := strings.ToUpper(strings.TrimSpace(mapStr(f.Data, "type")))
			recName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mapStr(f.Data, "name")), "."))
			content := strings.TrimSpace(mapStr(f.Data, "content"))
			proxied, _ := mapBool(f.Data, "proxied")

			fromID := ownerID
			if recName != "" && !strings.EqualFold(recName, root.Host) {
				if validSub, err := normalizeAndValidateDomain(recName); err == nil {
					subID := "subdomain:" + validSub
					gb.upsertNode(AssetNode{
						ID:         subID,
						Kind:       KindDomain,
						Role:       RoleSubdomain,
						Address:    validSub,
						Host:       validSub,
						Internal:   isInternalDomain(validSub),
						Expandable: true,
						Source:     "cloudflare.dns_record",
					})
					gb.addEdge(AssetEdge{
						From:     ownerID,
						To:       subID,
						Relation: EdgeSANSubdomain,
						Evidence: "cloudflare_dns:" + recType,
					})
					fromID = subID
				}
			}
			if (recType == "A" || recType == "AAAA" || recType == "CNAME") && content != "" {
				addResolvedEndpoint(gb, fromID, content, proxied, "cloudflare.dns_record")
			}

		case FactDNSPosture:
			cname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mapStr(f.Data, "cname")), "."))
			if cname != "" && !strings.EqualFold(cname, root.Host) {
				addResolvedEndpoint(gb, ownerID, cname, false, FactDNSPosture)
			}
			for _, ipStr := range append(mapStringSlice(f.Data, "a"), mapStringSlice(f.Data, "aaaa")...) {
				if ipStr != "" && ipStr != root.IP {
					addResolvedEndpoint(gb, ownerID, ipStr, false, FactDNSPosture)
				}
			}

		case FactTLSCertificate:
			for _, san := range mapStringSlice(f.Data, "sans") {
				addDiscoveredSANOrSubdomain(gb, ownerID, root.Host, san, FactTLSCertificate)
			}

		case FactCTSubdomains:
			for _, sub := range mapStringSlice(f.Data, "subdomains") {
				addDiscoveredSANOrSubdomain(gb, ownerID, root.Host, sub, FactCTSubdomains)
			}

		case collectors.FactHostProxyRoute:
			inspectProxyRouteFact(gb, ownerID, root.Host, f, containerByTargetAndName, containerByName)

		case collectors.FactHostSocket:
			inspectHostSocketFact(gb, ownerID, f, containerByTargetAndName, containerByName)

		case "egress.connection", "forensics.socket", "network.socket":
			inspectActivePeerSocketFact(gb, ownerID, f, containerByTargetAndName, containerByName)

		case collectors.FactHostTunnel:
			inspectTunnelFact(gb, ownerID, f)
		}
	}

	return gb.build()
}

func linkContainerPeers(
	gb *graphBuilder,
	records []containerTopoRecord,
	byTargetAndName map[string]string,
	byName map[string]string,
) {
	resolvePeer := func(targetID, rawRef string) string {
		name := strings.ToLower(strings.TrimSpace(rawRef))
		if before, _, hasAlias := strings.Cut(name, ":"); hasAlias {
			name = strings.TrimSpace(before)
		}
		name = strings.TrimPrefix(name, "/")
		if id, ok := byTargetAndName[targetID+":"+name]; ok {
			return id
		}
		return byName[name]
	}

	byCompose := make(map[string][]containerTopoRecord)
	byNetwork := make(map[string][]containerTopoRecord)

	for _, rec := range records {
		// 1. network_mode: "container:<other>"
		if strings.HasPrefix(strings.ToLower(rec.networkMode), "container:") {
			peerName := rec.networkMode[len("container:"):]
			if peerID := resolvePeer(rec.targetID, peerName); peerID != "" {
				gb.addEdge(AssetEdge{
					From:     rec.nodeID,
					To:       peerID,
					Relation: EdgeContainerLink,
					Evidence: "network_mode:container",
				})
			}
		}
		// 2. Explicit Docker links ("postgres:db", "redis")
		for _, link := range rec.links {
			if peerID := resolvePeer(rec.targetID, link); peerID != "" {
				gb.addEdge(AssetEdge{
					From:     rec.nodeID,
					To:       peerID,
					Relation: EdgeContainerLink,
					Evidence: "docker_link",
				})
			}
		}
		if rec.composePath != "" {
			key := rec.targetID + "|" + rec.composePath
			byCompose[key] = append(byCompose[key], rec)
		}
		for _, nw := range rec.networks {
			cleanNW := strings.ToLower(strings.TrimSpace(nw))
			if cleanNW == "" || cleanNW == "none" || cleanNW == "host" {
				continue
			}
			key := rec.targetID + "|" + cleanNW
			byNetwork[key] = append(byNetwork[key], rec)
		}
	}

	// 3. Shared Docker Compose stack peers (connect edge_proxy -> app/db and app -> internal_db, or peers on same stack).
	connectSharedGroup := func(group []containerTopoRecord, evidencePrefix string) {
		if len(group) < 2 {
			return
		}
		for i := 0; i < len(group); i++ {
			for j := i + 1; j < len(group); j++ {
				a, b := group[i], group[j]
				from, to := a.nodeID, b.nodeID
				// Direct edges naturally from proxy -> container -> internal_db when roles differ.
				if b.role == RoleEdgeProxy && a.role != RoleEdgeProxy {
					from, to = b.nodeID, a.nodeID
				} else if a.role == RoleInternalDatabase && b.role != RoleInternalDatabase {
					from, to = b.nodeID, a.nodeID
				}
				gb.addEdge(AssetEdge{
					From:     from,
					To:       to,
					Relation: EdgeContainerLink,
					Evidence: evidencePrefix,
				})
			}
		}
	}

	for k, grp := range byCompose {
		_, path, _ := strings.Cut(k, "|")
		connectSharedGroup(grp, "compose_network:"+path)
	}
	for k, grp := range byNetwork {
		_, nw, _ := strings.Cut(k, "|")
		connectSharedGroup(grp, "docker_network:"+nw)
	}
}

func inspectProxyRouteFact(
	gb *graphBuilder,
	ownerID, rootHost string,
	f core.Fact,
	containerByTargetAndName map[string]string,
	containerByName map[string]string,
) {
	proxyKind := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "proxy_kind")))
	if proxyKind == "" {
		proxyKind = "reverse_proxy"
	}
	configPath := strings.TrimSpace(mapStr(f.Data, "config_path"))
	vhost := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "host")))
	rawUpstream := strings.TrimSpace(mapStr(f.Data, "upstream"))
	isPublic, _ := mapBool(f.Data, "public")

	// Locate or create the edge proxy node on ownerID.
	proxyNodeID := findExistingProxyContainer(ownerID, proxyKind, containerByTargetAndName)
	if proxyNodeID == "" {
		proxyNodeID = fmt.Sprintf("proxy:%s:%s", ownerID, sanitizeSlugToken(proxyKind))
		gb.upsertNode(AssetNode{
			ID:         proxyNodeID,
			Kind:       KindDomain,
			Role:       RoleEdgeProxy,
			Address:    proxyKind,
			Internal:   !isPublic,
			Expandable: false,
			Source:     collectors.FactHostProxyRoute,
			Metadata: map[string]string{
				"proxy_kind":  proxyKind,
				"config_path": configPath,
			},
		})
		gb.addEdge(AssetEdge{
			From:     ownerID,
			To:       proxyNodeID,
			Relation: EdgeFronts,
			Evidence: "proxy_daemon:" + proxyKind,
		})
	}

	// Virtual host header subdomain discovery (e.g. admin.example.com, grafana.example.com).
	if vhost != "" && !strings.Contains(vhost, "*") {
		for _, token := range strings.FieldsFunc(vhost, func(r rune) bool { return r == ',' || r == ' ' }) {
			h, _, _, err := parseHostAndOptionalPort(strings.TrimPrefix(strings.TrimPrefix(token, "https://"), "http://"))
			if err == nil && h != "" && !strings.EqualFold(h, rootHost) {
				addDiscoveredSANOrSubdomain(gb, ownerID, rootHost, h, collectors.FactHostProxyRoute)
			}
		}
	}

	// Parse upstream target(s) (Nginx proxy_pass, Caddy reverse_proxy, Traefik service url).
	for _, upToken := range splitUpstreamTargets(rawUpstream) {
		upHost, upPort, proto, isUnix := parseProxyUpstreamEndpoint(upToken)
		if isUnix {
			sockNodeID := fmt.Sprintf("upstream:%s:unix:%s", ownerID, sanitizeSlugToken(upHost))
			gb.upsertNode(AssetNode{
				ID:         sockNodeID,
				Kind:       KindLocal,
				Role:       RoleUpstreamHost,
				Address:    "unix:" + upHost,
				Internal:   true,
				Expandable: false,
				Source:     collectors.FactHostProxyRoute,
			})
			gb.addEdge(AssetEdge{
				From:     proxyNodeID,
				To:       sockNodeID,
				Relation: EdgeProxiesTo,
				Proto:    "unix",
				Evidence: fmt.Sprintf("%s:%s", proxyKind, configPath),
			})
			continue
		}
		if upHost == "" {
			continue
		}

		lowerHost := strings.ToLower(upHost)
		// 1. Check if upstream maps directly to a discovered Docker container name.
		if cid, ok := containerByTargetAndName[ownerID+":"+lowerHost]; ok {
			gb.addEdge(AssetEdge{
				From:     proxyNodeID,
				To:       cid,
				Relation: EdgeProxiesTo,
				Port:     upPort,
				Proto:    proto,
				Evidence: fmt.Sprintf("%s:%s", proxyKind, configPath),
			})
			continue
		}
		if cid, ok := containerByName[lowerHost]; ok {
			gb.addEdge(AssetEdge{
				From:     proxyNodeID,
				To:       cid,
				Relation: EdgeProxiesTo,
				Port:     upPort,
				Proto:    proto,
				Evidence: fmt.Sprintf("%s:%s", proxyKind, configPath),
			})
			continue
		}

		// 2. Database vs Upstream Host classification.
		if isDB, dbSlug := classifyDatabaseEndpoint(lowerHost, upPort, ""); isDB {
			dbID := fmt.Sprintf("db:%s:%s:%d", sanitizeSlugToken(lowerHost), dbSlug, upPort)
			gb.upsertNode(AssetNode{
				ID:         dbID,
				Kind:       inferHostOrIPKind(upHost),
				Role:       RoleInternalDatabase,
				Address:    formatAddrWithPort(upHost, upPort),
				Host:       upHost,
				Port:       upPort,
				Internal:   isInternalHostOrIP(upHost),
				Expandable: !isLoopbackHost(upHost) && isValidExpandableHost(upHost),
				Source:     collectors.FactHostProxyRoute,
				Metadata:   map[string]string{"db_engine": dbSlug},
			})
			gb.addEdge(AssetEdge{
				From:     proxyNodeID,
				To:       dbID,
				Relation: EdgeProxiesTo,
				Port:     upPort,
				Proto:    proto,
				Evidence: fmt.Sprintf("%s:%s", proxyKind, configPath),
			})
			continue
		}

		upID := fmt.Sprintf("upstream:%s:%d", sanitizeSlugToken(lowerHost), upPort)
		gb.upsertNode(AssetNode{
			ID:         upID,
			Kind:       inferHostOrIPKind(upHost),
			Role:       RoleUpstreamHost,
			Address:    formatAddrWithPort(upHost, upPort),
			Host:       upHost,
			Port:       upPort,
			Internal:   isInternalHostOrIP(upHost),
			Expandable: !isLoopbackHost(upHost) && isValidExpandableHost(upHost),
			Source:     collectors.FactHostProxyRoute,
		})
		gb.addEdge(AssetEdge{
			From:     proxyNodeID,
			To:       upID,
			Relation: EdgeProxiesTo,
			Port:     upPort,
			Proto:    proto,
			Evidence: fmt.Sprintf("%s:%s", proxyKind, configPath),
		})
	}
}

func inspectHostSocketFact(
	gb *graphBuilder,
	ownerID string,
	f core.Fact,
	containerByTargetAndName map[string]string,
	containerByName map[string]string,
) {
	port := mapInt(f.Data, "port")
	proto := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "proto")))
	if proto == "" {
		proto = "tcp"
	}
	bindAddr := strings.TrimSpace(mapStr(f.Data, "bind_address"))
	process := strings.TrimSpace(mapStr(f.Data, "process"))
	service := strings.TrimSpace(mapStr(f.Data, "service"))
	extVerified, _ := mapBool(f.Data, "external_verified")

	// Check if socket fact also carries an active remote peer.
	if peerIP := firstNonEmptyStr(f.Data, "remote_ip", "peer_ip", "dst_ip", "remote_address"); peerIP != "" {
		inspectActivePeerSocketFact(gb, ownerID, f, containerByTargetAndName, containerByName)
	}

	if proxySlug, isProxy := classifyProxyProcess(process, service); isProxy {
		if findExistingProxyContainer(ownerID, proxySlug, containerByTargetAndName) == "" {
			proxyID := fmt.Sprintf("proxy:%s:%s", ownerID, proxySlug)
			gb.upsertNode(AssetNode{
				ID:         proxyID,
				Kind:       KindDomain,
				Role:       RoleEdgeProxy,
				Address:    formatAddrWithPort(bindAddr, port),
				Port:       port,
				Internal:   isInternalBindAddr(bindAddr) && !extVerified,
				Expandable: false,
				Source:     collectors.FactHostSocket,
				Metadata:   map[string]string{"proxy_kind": proxySlug, "process": process},
			})
			gb.addEdge(AssetEdge{
				From:     ownerID,
				To:       proxyID,
				Relation: EdgeFronts,
				Port:     port,
				Proto:    proto,
				Evidence: "listening_proxy_socket",
			})
		}
		return
	}

	if isDB, dbSlug := classifyDatabaseEndpoint(bindAddr, port, service+" "+process); isDB {
		internal := isInternalBindAddr(bindAddr) && !extVerified
		addrHost := bindAddr
		if addrHost == "" || addrHost == "0.0.0.0" || addrHost == "::" || addrHost == "*" {
			addrHost = "127.0.0.1"
			if !internal {
				addrHost = "0.0.0.0"
			}
		}
		dbID := fmt.Sprintf("db:%s:%s:%d", ownerID, dbSlug, port)
		gb.upsertNode(AssetNode{
			ID:         dbID,
			Kind:       inferHostOrIPKind(addrHost),
			Role:       RoleInternalDatabase,
			Address:    formatAddrWithPort(bindAddr, port),
			Host:       addrHost,
			Port:       port,
			Internal:   internal,
			Expandable: false,
			Source:     collectors.FactHostSocket,
			Metadata: map[string]string{
				"db_engine":    dbSlug,
				"bind_address": bindAddr,
				"process":      process,
			},
		})
		gb.addEdge(AssetEdge{
			From:     ownerID,
			To:       dbID,
			Relation: EdgeConnectsTo,
			Port:     port,
			Proto:    proto,
			Evidence: "listening_db_socket",
		})
	}
}

func inspectActivePeerSocketFact(
	gb *graphBuilder,
	ownerID string,
	f core.Fact,
	containerByTargetAndName map[string]string,
	containerByName map[string]string,
) {
	peerRaw := firstNonEmptyStr(f.Data, "dst_ip", "ip", "remote_ip", "peer_ip", "remote_address", "remote_addr")
	if peerRaw == "" {
		return
	}
	peerHost := peerRaw
	peerPort := firstPositiveInt(f.Data, "dst_port", "remote_port", "peer_port", "port")
	if h, p, hasP, err := parseHostAndOptionalPort(peerRaw); err == nil && h != "" {
		peerHost = h
		if hasP && peerPort == 0 {
			peerPort = p
		}
	}
	if peerHost == "" || peerHost == "0.0.0.0" || peerHost == "::" || peerHost == "*" || isLoopbackHost(peerHost) {
		return
	}

	proto := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "proto")))
	if proto == "" {
		proto = "tcp"
	}
	domain := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "domain")))
	process := strings.TrimSpace(mapStr(f.Data, "process"))
	container := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "container")))

	fromID := ownerID
	if container != "" {
		if cid, ok := containerByTargetAndName[ownerID+":"+container]; ok {
			fromID = cid
		} else if cid, ok := containerByName[container]; ok {
			fromID = cid
		}
	}

	displayHost := peerHost
	if domain != "" {
		if validDom, err := normalizeAndValidateDomain(domain); err == nil {
			displayHost = validDom
		}
	}

	if isDB, dbSlug := classifyDatabaseEndpoint(displayHost, peerPort, process); isDB {
		dbID := fmt.Sprintf("db:%s:%s:%d", sanitizeSlugToken(peerHost), dbSlug, peerPort)
		gb.upsertNode(AssetNode{
			ID:         dbID,
			Kind:       inferHostOrIPKind(peerHost),
			Role:       RoleInternalDatabase,
			Address:    formatAddrWithPort(peerHost, peerPort),
			Host:       displayHost,
			Port:       peerPort,
			Internal:   isInternalHostOrIP(peerHost),
			Expandable: isValidExpandableHost(peerHost),
			Source:     f.Kind,
			Metadata:   map[string]string{"db_engine": dbSlug, "peer_ip": peerHost},
		})
		gb.addEdge(AssetEdge{
			From:     fromID,
			To:       dbID,
			Relation: EdgeConnectsTo,
			Port:     peerPort,
			Proto:    proto,
			Evidence: "active_socket_peer",
		})
		return
	}

	peerID := fmt.Sprintf("peer:%s:%d", sanitizeSlugToken(peerHost), peerPort)
	gb.upsertNode(AssetNode{
		ID:         peerID,
		Kind:       inferHostOrIPKind(peerHost),
		Role:       RoleUpstreamHost,
		Address:    formatAddrWithPort(peerHost, peerPort),
		Host:       displayHost,
		Port:       peerPort,
		Internal:   isInternalHostOrIP(peerHost),
		Expandable: isValidExpandableHost(peerHost),
		Source:     f.Kind,
	})
	gb.addEdge(AssetEdge{
		From:     fromID,
		To:       peerID,
		Relation: EdgeConnectsTo,
		Port:     peerPort,
		Proto:    proto,
		Evidence: "active_socket_peer",
	})
}

func inspectTunnelFact(gb *graphBuilder, ownerID string, f core.Fact) {
	kind := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "kind")))
	upstream := strings.TrimSpace(mapStr(f.Data, "upstream"))
	hostname := strings.ToLower(strings.TrimSpace(mapStr(f.Data, "hostname")))
	iface := strings.TrimSpace(mapStr(f.Data, "interface"))

	label := kind
	if label == "" {
		label = "tunnel"
	}
	addr := hostname
	if addr == "" {
		addr = upstream
	}
	if addr == "" {
		addr = iface
	}
	if addr == "" {
		return
	}
	tunID := fmt.Sprintf("tunnel:%s:%s:%s", ownerID, sanitizeSlugToken(label), sanitizeSlugToken(addr))
	gb.upsertNode(AssetNode{
		ID:         tunID,
		Kind:       KindDomain,
		Role:       RoleTunnelEndpoint,
		Address:    addr,
		Host:       hostname,
		Internal:   true,
		Expandable: false,
		Source:     collectors.FactHostTunnel,
		Metadata:   map[string]string{"tunnel_kind": label},
	})
	gb.addEdge(AssetEdge{
		From:     ownerID,
		To:       tunID,
		Relation: EdgeConnectsTo,
		Evidence: "host.tunnel:" + label,
	})
}

func addResolvedEndpoint(gb *graphBuilder, fromID, target string, cfProxied bool, source string) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(target), ".")
	if trimmed == "" {
		return
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		ipStr := addr.Unmap().String()
		prov, isCDN := ClassifyCDNIP(ipStr)
		role := RoleUpstreamHost
		expandable := true
		meta := map[string]string{}
		if isCDN || cfProxied {
			role = RoleEdgeProxy
			expandable = false
			if prov == "" {
				prov = "cloudflare"
			}
			meta["provider"] = prov
		}
		nodeID := "ip:" + sanitizeSlugToken(ipStr)
		gb.upsertNode(AssetNode{
			ID:         nodeID,
			Kind:       KindIP,
			Role:       role,
			Address:    ipStr,
			Host:       ipStr,
			Internal:   isPrivateAddr(addr.Unmap()),
			Expandable: expandable,
			Source:     source,
			Metadata:   meta,
		})
		gb.addEdge(AssetEdge{
			From:     fromID,
			To:       nodeID,
			Relation: EdgeResolvesTo,
			Evidence: source,
		})
		return
	}

	validDom, err := normalizeAndValidateDomain(trimmed)
	if err != nil {
		return
	}
	role := RoleUpstreamHost
	expandable := true
	if isCDNCNAME(validDom) || cfProxied {
		role = RoleEdgeProxy
		expandable = false
	}
	nodeID := "cname:" + validDom
	gb.upsertNode(AssetNode{
		ID:         nodeID,
		Kind:       KindDomain,
		Role:       role,
		Address:    validDom,
		Host:       validDom,
		Internal:   isInternalDomain(validDom),
		Expandable: expandable,
		Source:     source,
	})
	gb.addEdge(AssetEdge{
		From:     fromID,
		To:       nodeID,
		Relation: EdgeResolvesTo,
		Evidence: source,
	})
}

func addDiscoveredSANOrSubdomain(gb *graphBuilder, ownerID, rootHost, rawCandidate, source string) {
	cand := strings.ToLower(strings.TrimSpace(rawCandidate))
	cand = strings.TrimPrefix(cand, "*.")
	cand = strings.TrimSuffix(cand, ".")
	if cand == "" || strings.EqualFold(cand, rootHost) {
		return
	}
	if addr, err := netip.ParseAddr(cand); err == nil {
		ipStr := addr.Unmap().String()
		if ipStr == rootHost {
			return
		}
		nodeID := "ip:" + sanitizeSlugToken(ipStr)
		gb.upsertNode(AssetNode{
			ID:         nodeID,
			Kind:       KindIP,
			Role:       RoleUpstreamHost,
			Address:    ipStr,
			Host:       ipStr,
			Internal:   isPrivateAddr(addr.Unmap()),
			Expandable: !addr.IsLoopback(),
			Source:     source,
		})
		gb.addEdge(AssetEdge{
			From:     ownerID,
			To:       nodeID,
			Relation: EdgeSANSubdomain,
			Evidence: source + ":ip_san",
		})
		return
	}

	validDom, err := normalizeAndValidateDomain(cand)
	if err != nil || validDom == "localhost" || strings.EqualFold(validDom, rootHost) {
		return
	}
	subID := "subdomain:" + validDom
	gb.upsertNode(AssetNode{
		ID:         subID,
		Kind:       KindDomain,
		Role:       RoleSubdomain,
		Address:    validDom,
		Host:       validDom,
		Internal:   isInternalDomain(validDom),
		Expandable: true,
		Source:     source,
	})
	gb.addEdge(AssetEdge{
		From:     ownerID,
		To:       subID,
		Relation: EdgeSANSubdomain,
		Evidence: source,
	})
}

func findExistingProxyContainer(ownerID, proxyKind string, byTargetAndName map[string]string) string {
	pk := strings.ToLower(strings.TrimSpace(proxyKind))
	for key, nodeID := range byTargetAndName {
		if !strings.HasPrefix(key, ownerID+":") {
			continue
		}
		cName := key[len(ownerID)+1:]
		if cName == pk || strings.Contains(cName, pk) || (pk == "traefik" && strings.Contains(cName, "proxy")) {
			return nodeID
		}
	}
	return ""
}

func classifyContainerRole(lowerName, image string, ports []string) (role AssetRole, portHint int, dbEngine string) {
	lowerImg := strings.ToLower(strings.TrimSpace(image))
	combined := lowerName + " " + lowerImg

	for _, proxyTok := range []string{"traefik", "nginx", "caddy", "haproxy", "envoy", "coolify-proxy"} {
		if strings.Contains(combined, proxyTok) {
			return RoleEdgeProxy, extractFirstContainerPort(ports), ""
		}
	}

	pHint := extractFirstContainerPort(ports)
	if isDB, slug := classifyDatabaseEndpoint(lowerName, pHint, lowerImg); isDB {
		return RoleInternalDatabase, pHint, slug
	}
	return RoleContainer, pHint, ""
}

func extractFirstContainerPort(ports []string) int {
	for _, raw := range ports {
		s := strings.TrimSpace(raw)
		// Examples: "0.0.0.0:5432->5432/tcp", "6379/tcp", "127.0.0.1:8080:8080"
		if idx := strings.Index(s, "->"); idx >= 0 {
			rhs := s[idx+2:]
			rhs, _, _ = strings.Cut(rhs, "/")
			if p, err := strconv.Atoi(rhs); err == nil && p > 0 {
				return p
			}
		}
		base, _, _ := strings.Cut(s, "/")
		parts := strings.Split(base, ":")
		if p, err := strconv.Atoi(parts[len(parts)-1]); err == nil && p > 0 {
			return p
		}
	}
	return 0
}

func hasPublicContainerPortBinding(ports []string) bool {
	for _, raw := range ports {
		s := strings.TrimSpace(raw)
		if strings.HasPrefix(s, "0.0.0.0:") || strings.HasPrefix(s, ":::") || strings.HasPrefix(s, "[::]:") {
			return true
		}
		if strings.Contains(s, "->") && !strings.HasPrefix(s, "127.") && !strings.HasPrefix(s, "[::1]") && !strings.HasPrefix(s, "100.") {
			return true
		}
	}
	return false
}

func classifyProxyProcess(process, service string) (string, bool) {
	combined := strings.ToLower(strings.TrimSpace(process + " " + service))
	for _, p := range []string{"traefik", "caddy", "nginx", "haproxy", "envoy"} {
		if strings.Contains(combined, p) {
			return p, true
		}
	}
	return "", false
}

func classifyDatabaseEndpoint(hostOrName string, port int, hint string) (bool, string) {
	combined := strings.ToLower(hostOrName + " " + hint)
	switch {
	case port == 5432 || strings.Contains(combined, "postgres") || strings.Contains(combined, "pgbouncer"):
		return true, "postgresql"
	case port == 3306 || strings.Contains(combined, "mysql") || strings.Contains(combined, "mariadb"):
		return true, "mysql"
	case port == 6379 || strings.Contains(combined, "redis") || strings.Contains(combined, "valkey"):
		return true, "redis"
	case port == 27017 || strings.Contains(combined, "mongo"):
		return true, "mongodb"
	case port == 9200 || strings.Contains(combined, "elasticsearch") || strings.Contains(combined, "opensearch"):
		return true, "elasticsearch"
	case port == 2379 || strings.Contains(combined, "etcd"):
		return true, "etcd"
	default:
		return false, ""
	}
}

func splitUpstreamTargets(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	}) {
		tok := strings.TrimSpace(part)
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func parseProxyUpstreamEndpoint(raw string) (host string, port int, proto string, isUnix bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "", false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "unix:") {
		path := strings.TrimPrefix(s[len("unix:"):], "//")
		path, _, _ = strings.Cut(path, ":")
		return path, 0, "unix", true
	}
	proto = "tcp"
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			proto = strings.ToLower(u.Scheme)
			h, p, hasP, pErr := parseHostAndOptionalPort(u.Host)
			if pErr == nil {
				if !hasP {
					switch proto {
					case "https", "grpcs":
						p = 443
					case "http", "h2c", "ws":
						p = 80
					}
				}
				return h, p, proto, false
			}
		}
	}
	// Strip any trailing path (e.g. 10.0.0.5:8080/api)
	hostPort, _, _ := strings.Cut(s, "/")
	h, p, _, err := parseHostAndOptionalPort(hostPort)
	if err != nil {
		return "", 0, "", false
	}
	return h, p, proto, false
}

func isCDNCNAME(domain string) bool {
	d := strings.ToLower(domain)
	for _, suf := range []string{".cdn.cloudflare.net", ".cloudfront.net", ".fastly.net", ".akamaiedge.net", ".akamai.net", ".vercel-dns.com", ".azureedge.net"} {
		if strings.HasSuffix(d, suf) {
			return true
		}
	}
	return false
}

func inferHostOrIPKind(host string) Kind {
	if _, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return KindIP
	}
	return KindDomain
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func isInternalBindAddr(bindAddr string) bool {
	b := strings.Trim(strings.TrimSpace(bindAddr), "[]")
	if b == "" || b == "0.0.0.0" || b == "::" || b == "*" {
		return false
	}
	return isInternalHostOrIP(b)
}

func isInternalHostOrIP(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return isPrivateAddr(addr.Unmap())
	}
	if !strings.Contains(h, ".") {
		// Single-label Docker/internal service DNS name (e.g. "redis", "postgres", "api-backend").
		return true
	}
	return isInternalDomain(h)
}

func isValidExpandableHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" || isLoopbackHost(h) {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return !addr.IsUnspecified() && !addr.IsLoopback()
	}
	_, err := normalizeAndValidateDomain(h)
	return err == nil
}

func formatAddrWithPort(host string, port int) string {
	if port <= 0 || host == "" {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func mapStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func firstNonEmptyStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := strings.TrimSpace(mapStr(m, k)); s != "" {
			return s
		}
	}
	return ""
}

func mapBool(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	b, ok := m[key].(bool)
	return b, ok
}

func mapInt(m map[string]any, key string) int {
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

func firstPositiveInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if n := mapInt(m, k); n > 0 {
			return n
		}
	}
	return 0
}

func mapStringSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch raw := m[key].(type) {
	case []string:
		out := make([]string, 0, len(raw))
		for _, s := range raw {
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		}
		return out
	default:
		return nil
	}
}
