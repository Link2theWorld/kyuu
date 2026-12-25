package collectors

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ErrDirectDockerSocketForbidden is returned when a target tries to use unix:///var/run/docker.sock directly.
var ErrDirectDockerSocketForbidden = errors.New("collectors: direct docker.sock access prohibited; use read-only HTTP docker-socket-proxy")

const maxDockerProxyResponseBytes = 16 << 20 // 16 MiB bound

// DockerProxyCollector queries a read-only docker-socket-proxy HTTP endpoint (/containers/json, /images/json).
// It never issues mutating HTTP requests or /exec calls (read-only by default).
type DockerProxyCollector struct {
	HTTPClient *http.Client
}

// NewDockerProxyCollector creates a read-only Docker Socket Proxy collector.
func NewDockerProxyCollector(client *http.Client) *DockerProxyCollector {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &DockerProxyCollector{HTTPClient: client}
}

// ID returns the collector plugin identifier.
func (c *DockerProxyCollector) ID() string { return "docker_proxy" }

// Collect queries /containers/json and /images/json from target.DockerProxyURL.
func (c *DockerProxyCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	rawURL := strings.TrimSpace(target.DockerProxyURL)
	if rawURL == "" {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(rawURL), "unix://") || strings.Contains(strings.ToLower(rawURL), "docker.sock") {
		return nil, ErrDirectDockerSocketForbidden
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("collectors: invalid docker_proxy_url %q", rawURL)
	}
	base := strings.TrimRight(rawURL, "/")

	containersBody, err := c.getJSON(ctx, base+"/containers/json")
	if err != nil {
		return nil, err
	}

	// Query /images/json (optional enrichment — tolerated if proxy restricts /images/json).
	imageTagsByID := make(map[string]string)
	if imgBody, imgErr := c.getJSON(ctx, base+"/images/json"); imgErr == nil {
		var imgs []dockerImageSummary
		if json.Unmarshal(imgBody, &imgs) == nil {
			for _, im := range imgs {
				if len(im.RepoTags) > 0 && im.ID != "" {
					imageTagsByID[im.ID] = im.RepoTags[0]
				}
			}
		}
	}

	entries, rawDocs, err := parseDockerContainersPayload(containersBody)
	if err != nil {
		return nil, err
	}

	// If /containers/json returned summary-only items without Config/HostConfig.Privileged,
	// try read-only GET /containers/{id}/json when supported by the proxy.
	for i := range entries {
		if i < len(rawDocs) && !rawDocs[i].hasInspectDetail() && rawDocs[i].ID != "" {
			if detailBody, dErr := c.getJSON(ctx, base+"/containers/"+url.PathEscape(rawDocs[i].ID)+"/json"); dErr == nil {
				if inspected, pErr := parseSingleContainerInspect(detailBody); pErr == nil {
					entries[i] = inspected
				}
			}
		}
		if entries[i].Image == "" && i < len(rawDocs) {
			if tag, ok := imageTagsByID[rawDocs[i].ImageID]; ok {
				entries[i].Image = tag
			}
		}
	}

	now := time.Now().UTC()
	var facts []core.Fact
	for _, entry := range entries {
		facts = append(facts, buildContainerRuntimeFact(c.ID(), target.ID, entry, now))
	}
	facts = append(facts, buildContainerInventoryFact(c.ID(), target.ID, "docker_proxy", len(entries), now))

	// Also emit Traefik label-based proxy routes if Coolify/Dokploy/Traefik container labels expose a router rule.
	var labelRoutes []ProxyRouteEntry
	for _, doc := range rawDocs {
		labelRoutes = append(labelRoutes, extractTraefikRoutesFromLabels(doc.effectiveLabels(), entriesNameForDoc(doc))...)
	}
	for idx, r := range labelRoutes {
		facts = append(facts, buildProxyRouteFact(c.ID(), target.ID, idx, r, now))
	}

	return facts, nil
}

func (c *DockerProxyCollector) getJSON(ctx context.Context, endpoint string) ([]byte, error) {
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("collectors: docker proxy GET %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDockerProxyResponseBytes))
}

type dockerImageSummary struct {
	ID       string   `json:"Id"`
	RepoTags []string `json:"RepoTags"`
}

type dockerContainerDoc struct {
	ID      string            `json:"Id"`
	Name    string            `json:"Name"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Labels  map[string]string `json:"Labels"`
	Ports   []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	Config *struct {
		User   string            `json:"User"`
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
		Env    []string          `json:"Env"`
	} `json:"Config"`
	HostConfig *struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
		CapAdd      []string `json:"CapAdd"`
		Binds       []string `json:"Binds"`
		AutoRemove  bool     `json:"AutoRemove"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings *struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
		Addresses []string `json:"Addresses"` // of the collector, not of Docker
	} `json:"NetworkSettings"`
}

func (d dockerContainerDoc) hasInspectDetail() bool {
	return d.Config != nil && d.HostConfig != nil && (d.Config.User != "" || d.HostConfig.Privileged || len(d.HostConfig.Binds) > 0 || len(d.HostConfig.CapAdd) > 0)
}

func (d dockerContainerDoc) effectiveLabels() map[string]string {
	if d.Config != nil && len(d.Config.Labels) > 0 {
		return d.Config.Labels
	}
	return d.Labels
}

func entriesNameForDoc(d dockerContainerDoc) string {
	if d.Name != "" {
		return strings.TrimPrefix(d.Name, "/")
	}
	if len(d.Names) > 0 {
		return strings.TrimPrefix(d.Names[0], "/")
	}
	if len(d.ID) >= 12 {
		return d.ID[:12]
	}
	return d.ID
}

// ParseContainersInspectJSON parses an array of Docker container inspect objects (such as containers_inspect.json).
func ParseContainersInspectJSON(raw []byte) ([]ContainerRuntimeEntry, error) {
	entries, _, err := parseDockerContainersPayload(raw)
	return entries, err
}

func parseSingleContainerInspect(raw []byte) (ContainerRuntimeEntry, error) {
	var doc dockerContainerDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ContainerRuntimeEntry{}, err
	}
	return convertDockerDocToRuntime(doc), nil
}

func parseDockerContainersPayload(raw []byte) ([]ContainerRuntimeEntry, []dockerContainerDoc, error) {
	var docs []dockerContainerDoc
	if err := json.Unmarshal(raw, &docs); err != nil {
		return nil, nil, fmt.Errorf("collectors: decode containers json: %w", err)
	}
	entries := make([]ContainerRuntimeEntry, 0, len(docs))
	for _, d := range docs {
		entries = append(entries, convertDockerDocToRuntime(d))
	}
	return entries, docs, nil
}

// dataMount matches the places where images keep what they store, and the time zone of the host. Everything else that is
// mounted can hold settings.
var dataMount = regexp.MustCompile(`(^|[/_.-])(data|db|configdb|storage|snapshots|logs?|backups?|dumps?)$|^/var/(lib|log)/[^/]+$|^/etc/(localtime|timezone)$`)

func convertDockerDocToRuntime(d dockerContainerDoc) ContainerRuntimeEntry {
	name := entriesNameForDoc(d)
	img := strings.TrimSpace(d.Image)
	user := ""
	if d.Config != nil {
		// In the answer for one container, the other Image is the ID.
		img = cmp.Or(strings.TrimSpace(d.Config.Image), img)
		user = strings.TrimSpace(d.Config.User)
	}
	privileged := false
	netMode, pidMode := "", ""
	var capAdd []string
	var mounts bindMounts
	// Docker lists them in another order each time.
	sort.Slice(d.Mounts, func(i, j int) bool { return d.Mounts[i].Destination < d.Mounts[j].Destination })

	if d.HostConfig != nil {
		privileged = d.HostConfig.Privileged
		netMode, pidMode = d.HostConfig.NetworkMode, d.HostConfig.PidMode
		capAdd = d.HostConfig.CapAdd
		for _, b := range d.HostConfig.Binds {
			mounts.addSpec(b)
		}
	}
	ownConfig := false
	var points []string
	for _, m := range d.Mounts {
		points = append(points, m.Destination)
		if (m.Type == "" || m.Type == "bind") && strings.HasPrefix(m.Source, "/") {
			mounts.add(m.Source, !m.RW)
		}
		ownConfig = ownConfig || !dataMount.MatchString(m.Destination)
	}

	dockerSock, sensitive := ClassifyHostMounts(mounts.sources)
	caps := FilterDangerousCaps(capAdd)

	var ports []string
	for _, p := range d.Ports {
		if p.PublicPort > 0 {
			ip := p.IP
			if ip == "" {
				ip = "0.0.0.0"
			}
			proto := p.Type
			if proto == "" {
				proto = "tcp"
			}
			ports = appendUniqueString(ports, fmt.Sprintf("%s:%d->%d/%s", ip, p.PublicPort, p.PrivatePort, proto))
		}
	}
	if d.NetworkSettings != nil && len(d.NetworkSettings.Ports) > 0 {
		portKeys := make([]string, 0, len(d.NetworkSettings.Ports))
		for pk := range d.NetworkSettings.Ports {
			portKeys = append(portKeys, pk)
		}
		sort.Strings(portKeys)
		for _, pk := range portKeys {
			for _, binding := range d.NetworkSettings.Ports[pk] {
				if binding.HostPort != "" {
					hip := binding.HostIP
					if hip == "" {
						hip = "0.0.0.0"
					}
					ports = appendUniqueString(ports, fmt.Sprintf("%s:%s->%s", hip, binding.HostPort, pk))
				}
			}
		}
	}

	var addresses []string
	if d.NetworkSettings != nil {
		for _, a := range d.NetworkSettings.Addresses {
			if ip, err := netip.ParseAddr(a); err == nil {
				addresses = append(addresses, ip.String())
			}
		}
	}

	labels := d.effectiveLabels()
	composePath := labels["com.docker.compose.project.config_files"]
	if idx := strings.Index(composePath, ","); idx > 0 {
		composePath = composePath[:idx]
	}
	platform := DetectPaaSPlatform(labels, netMode, composePath)

	var aiConfig map[string]string
	if ai, ok := core.AIServiceForImage(img); ok && d.Config != nil {
		aiConfig = core.AIConfigFromEnv(ai.Slug, d.Config.Env)
	}

	return ContainerRuntimeEntry{
		Name:                name,
		Image:               img,
		ComposePath:         composePath,
		User:                user,
		RunningAsRoot:       IsContainerRunningAsRoot(user, img, privileged),
		Privileged:          privileged,
		DockerSockMounted:   dockerSock,
		SensitiveHostMounts: sensitive,
		ReadOnlyMounts:      mounts.readOnly(sensitive),
		WritableMounts:      mounts.writableSources(),
		MountPoints:         points,
		DangerousCaps:       caps,
		Ports:               ports,
		Platform:            platform,
		NetworkMode:         netMode,
		Addresses:           addresses,
		PIDMode:             pidMode,
		AIConfig:            aiConfig,
		AIEnvComplete:       aiConfig != nil,
		OwnConfig:           ownConfig,
		AutoRemove:          d.HostConfig != nil && d.HostConfig.AutoRemove,
	}
}

func extractTraefikRoutesFromLabels(labels map[string]string, containerName string) []ProxyRouteEntry {
	if len(labels) == 0 || !strings.EqualFold(labels["traefik.enable"], "true") {
		return nil
	}
	type routerSpec struct {
		rule        string
		entrypoints []string
	}
	routers := make(map[string]*routerSpec)
	for k, v := range labels {
		if !strings.HasPrefix(k, "traefik.http.routers.") {
			continue
		}
		rest := strings.TrimPrefix(k, "traefik.http.routers.")
		rName, attr, ok := strings.Cut(rest, ".")
		if !ok || rName == "" {
			continue
		}
		rs := routers[rName]
		if rs == nil {
			rs = &routerSpec{}
			routers[rName] = rs
		}
		switch attr {
		case "rule":
			rs.rule = v
		case "entrypoints":
			for _, ep := range strings.Split(v, ",") {
				if tep := strings.TrimSpace(ep); tep != "" {
					rs.entrypoints = append(rs.entrypoints, tep)
				}
			}
		}
	}
	names := make([]string, 0, len(routers))
	for rn := range routers {
		names = append(names, rn)
	}
	sort.Strings(names)

	var out []ProxyRouteEntry
	for _, rn := range names {
		rs := routers[rn]
		if rs.rule == "" {
			continue
		}
		host, path := parseTraefikRule(rs.rule)
		out = append(out, ProxyRouteEntry{
			ProxyKind:   "traefik",
			ConfigPath:  "docker-labels:" + containerName,
			Host:        host,
			Path:        path,
			Entrypoints: rs.entrypoints,
			Upstream:    containerName,
			Public:      areTraefikEntrypointsPublic(rs.entrypoints, nil),
		})
	}
	return out
}

// buildContainerInventoryFact records that a container inventory was read, including an empty one,
// so ZT-06 can tell "no containers" apart from "containers not inspected".
func buildContainerInventoryFact(collector, targetID, source string, count int, collectedAt time.Time) core.Fact {
	return stampFact(core.NewFact(collector, targetID, core.FactKindContainerInventory, source, map[string]any{
		"source": source,
		"count":  count,
	}), collectedAt)
}
