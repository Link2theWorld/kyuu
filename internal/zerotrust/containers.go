package zerotrust

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// dockerPrograms use the container engine for what they do. True stands for those that run containers for their user:
// to control the host is what they are for, and no fix ends it. The others need little of it, and a proxy in front of
// the socket can let just that through.
var dockerPrograms = map[string]bool{
	"portainer/portainer": true, "portainer/portainer-ce": true, "portainer/portainer-ee": true, "portainer/agent": true,
	"louislam/dockge": true, "moghtech/komodo-core": true, "moghtech/komodo-periphery": true, "getarcaneapp/arcane": true,
	"selfhostedpro/yacht": true, "lazyteam/lazydocker": true,
	"coollabsio/coolify": true, "coollabsio/coolify-helper": true, "coollabsio/sentinel": true, "dokploy/dokploy": true,
	"caprover/caprover": true, "easypanel/easypanel": true, "dokku/dokku": true, "runtipi/runtipi": true, "dockurr/umbrel": true,
	"azukaar/cosmos-server": true, "nextcloud-releases/all-in-one": true, "nextcloud/all-in-one": true,
	"containrrr/watchtower": true, "nickfedor/watchtower": true, "willfarrell/autoheal": true, "mcuadros/ofelia": true,
	"gitlab/gitlab-runner": true, "gitlab-org/gitlab-runner": true, "gitea/act_runner": true, "myoung34/github-runner": true,
	"drone/drone-runner-docker": true, "woodpeckerci/woodpecker-agent": true,
	"docker": true, "moby/buildkit": true, "kindest/node": true, "rancher/k3s": true, "rancher/rancher": true, "podman/stable": true,
	"tecnativa/docker-socket-proxy": true, "linuxserver/socket-proxy": true, "11notes/socket-proxy": true, "wollomatic/socket-proxy": true,

	"traefik": false, "nginxproxy/nginx-proxy": false, "nginxproxy/docker-gen": false, "nginxproxy/acme-companion": false,
	"jwilder/nginx-proxy": false, "jwilder/docker-gen": false, "lucaslorentz/caddy-docker-proxy": false,
	"amir20/dozzle": false, "cadvisor/cadvisor": false, "google/cadvisor": false, "netdata/netdata": false, "nicolargo/glances": false,
	"gethomepage/homepage": false, "homarr-labs/homarr": false, "ajnart/homarr": false, "glanceapp/glance": false,
	"henrygd/beszel-agent": false, "louislam/uptime-kuma": false, "crazymax/diun": false, "crowdsecurity/crowdsec": false,
	"offen/docker-volume-backup": false, "telegraf": false, "grafana/promtail": false, "grafana/alloy": false, "grafana/agent": false,
	"timberio/vector": false, "fluent/fluent-bit": false, "beats/filebeat": false, "beats/metricbeat": false, "datadog/agent": false, "prom/prometheus": false,
}

// platformContainers are the containers of a hosting panel that use the engine under the image of another program.
var platformContainers = []string{"coolify-proxy", "dokploy-traefik", "runtipi-reverse-proxy"}

// dockerProgram looks a container up in dockerPrograms.
func dockerProgram(c remediation.HostContainer) (runs, known bool) {
	parts := strings.Split(core.ImageRepository(c.Image), "/")
	if len(parts) > 1 && strings.ContainsAny(parts[0], ".:") {
		parts = parts[1:] // the registry
	}
	runs, known = dockerPrograms[strings.TrimPrefix(strings.Join(parts[max(0, len(parts)-2):], "/"), "library/")]
	return runs || slices.Contains(platformContainers, c.Name), known
}

// RunsContainers reports whether a container needs control of its host for what it is there for: it runs containers for
// its user.
func RunsContainers(c remediation.HostContainer) bool {
	runs, _ := dockerProgram(c)
	return runs
}

// hostedContainer is a container of a target.
type hostedContainer struct {
	remediation.HostContainer
	targetID    string
	composePath string
	grants      []remediation.Grant // what lets it take over the host, unless that is what it is for
}

func (c hostedContainer) has(kind remediation.GrantKind) bool {
	return slices.ContainsFunc(c.grants, func(g remediation.Grant) bool { return g.Kind == kind })
}

// onlySocket reports whether the container could not take over the host without the engine.
func (c hostedContainer) onlySocket() bool {
	return !slices.ContainsFunc(c.grants, func(g remediation.Grant) bool { return g.Kind != remediation.GrantSocket })
}

func collectContainers(eval core.EvalContext) []hostedContainer {
	var out []hostedContainer
	seen := map[string]bool{}
	for _, f := range eval.FactsOfKind("container.runtime") {
		c := hostedContainer{HostContainer: remediation.ContainerFromFact(f), targetID: f.TargetID, composePath: strings.TrimSpace(strVal(f.Data, "compose_path"))}
		if c.targetID == "" || c.Name == "" || seen[c.targetID+"|"+c.Name] {
			continue
		}
		seen[c.targetID+"|"+c.Name] = true
		if !RunsContainers(c.HostContainer) {
			c.grants = c.Grants()
		}
		out = append(out, c)
	}
	return out
}

// EvaluateContainerCompliance counts the containers in eval and those that cannot take over their host. A container of
// a suppressed (accepted or allowlisted) finding counts as compliant, so that suppression shows in the score.
func EvaluateContainerCompliance(eval core.EvalContext, suppressed []core.Finding) (total, compliant int) {
	containers := collectContainers(eval)
	for _, c := range containers {
		if len(c.grants) == 0 || isContainerSuppressed(c, suppressed) {
			compliant++
		}
	}
	return len(containers), compliant
}

func isContainerSuppressed(c hostedContainer, suppressed []core.Finding) bool {
	for _, sf := range suppressed {
		if sf.RuleID != RuleZT06ContainerPrivilege && !isZT06Finding(sf) {
			continue
		}
		if sf.Asset.ID == c.targetID+":container:"+c.Name || c.composePath != "" && sf.Asset.ID == c.targetID+":compose:"+c.composePath {
			return true
		}
		if sf.Asset.Host != "" && sf.Asset.Host != c.targetID {
			continue
		}
		if c.composePath != "" && sf.Asset.Type == "compose" && sf.Asset.Location == c.composePath {
			return true
		}
		for _, key := range []string{"containers", "privileged_containers", "docker_sock_containers", "root_containers"} {
			if containsStr(strSliceVal(sf.Evidence, key), c.Name) {
				return true
			}
		}
	}
	return false
}

// evaluateContainerLeastPrivilege reports containers that can take over their host, by Compose file. One that needs no
// more than the socket of the engine for it has a finding of its own: its fix is another one.
func evaluateContainerLeastPrivilege(eval core.EvalContext) ([]core.Finding, error) {
	groups := map[core.Asset][]hostedContainer{}
	var order []core.Asset
	for _, c := range collectContainers(eval) {
		if len(c.grants) == 0 {
			continue
		}
		asset := core.Asset{
			Type: "container", ID: c.targetID + ":container:" + c.Name, Name: c.Name, Host: c.targetID, Location: c.Name, Scope: core.AssetScopeHost,
		}
		if c.composePath != "" && !c.onlySocket() {
			asset = core.Asset{
				Type: "compose", ID: c.targetID + ":compose:" + c.composePath, Name: filepath.Base(c.composePath), Host: c.targetID,
				Location: c.composePath, Scope: core.AssetScopeRepo,
			}
		}
		if groups[asset] == nil {
			order = append(order, asset)
		}
		groups[asset] = append(groups[asset], c)
	}
	slices.SortFunc(order, func(a, b core.Asset) int { return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.ID, b.ID)) })

	var findings []core.Finding
	for _, asset := range order {
		var names, privileged, sockets, roots, mounts, caps []string
		severity := core.RiskHigh
		for _, c := range groups[asset] {
			names = append(names, c.Name)
			if c.has(remediation.GrantPrivileged) {
				privileged = append(privileged, c.Name)
			}
			if c.has(remediation.GrantSocket) {
				sockets = append(sockets, c.Name)
			}
			if c.Root {
				roots = append(roots, c.Name)
			}
			for _, g := range c.grants {
				switch {
				case g.Kind == remediation.GrantCapability && !slices.Contains(caps, g.Name):
					caps = append(caps, g.Name)
				case g.Kind != remediation.GrantCapability && g.Name != "" && !slices.Contains(mounts, g.Name):
					mounts = append(mounts, g.Name)
				}
			}
			if _, known := dockerProgram(c.HostContainer); known && c.onlySocket() {
				severity = core.RiskMedium
			}
		}
		now := evalNow(eval)
		f := core.Finding{
			RuleID:       RuleZT06ContainerPrivilege,
			Module:       ModuleID,
			Title:        containersTitle(len(names), privileged, sockets, slices.Concat(mounts, caps)) + " · " + asset.Name,
			Severity:     severity,
			Impact:       core.ImpactRootOrEscape,
			Asset:        asset,
			Reachability: core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"container_runtime"}},
			Remediation:  core.RemediationPlan{TemplateID: remediation.TemplateZT06ContainerLeastPrivilege},
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		ev := map[string]any{
			"zt_law":                 string(core.LawZT06),
			"containers":             names,
			"privileged_containers":  privileged,
			"docker_sock_containers": sockets,
			"root_containers":        roots,
			"sensitive_host_mounts":  mounts,
			"dangerous_caps":         caps,
		}
		if asset.Type == "compose" {
			ev["compose_path"] = asset.Location
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(strings.Join(slices.Concat(privileged, sockets), ","))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}

func containersTitle(count int, privileged, sockets, ways []string) string {
	switch {
	case len(privileged) > 0:
		title := fmt.Sprintf("%d privileged containers", len(privileged))
		if len(privileged) == 1 {
			title = "1 privileged container"
		}
		if len(sockets) > 0 {
			title += " and docker.sock mount"
		}
		return title
	case len(sockets) > 0:
		return "Container docker.sock mount"
	case count == 1:
		return "Container can take over the host through " + strings.Join(ways, ", ")
	default:
		return fmt.Sprintf("%d containers can take over the host through %s", count, strings.Join(ways, ", "))
	}
}
