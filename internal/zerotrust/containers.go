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

// nodeImages run a machine with containers inside a container. That takes full rights, and no fix ends it.
var nodeImages = []string{"docker", "moby/buildkit", "kindest/node", "rancher/k3s", "rancher/rancher", "podman/stable"}

// RunsContainers reports whether a container needs control of its host for what it is there for: it runs containers for
// its user.
func RunsContainers(c remediation.HostContainer) bool {
	runs, _ := c.DockerProgram()
	parts := strings.Split(core.ImageRepository(c.Image), "/")
	return runs || slices.Contains(nodeImages, strings.TrimPrefix(strings.Join(parts[max(0, len(parts)-2):], "/"), "library/"))
}

// hostedContainer is a container of a target.
type hostedContainer struct {
	remediation.HostContainer
	targetID    string
	composePath string
	grants      []remediation.Grant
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
	hosts := remediation.Hosts(eval.Facts)
	for _, f := range eval.FactsOfKind("container.runtime") {
		c := hostedContainer{HostContainer: remediation.ContainerFromFact(f), targetID: f.TargetID, composePath: strings.TrimSpace(strVal(f.Data, "compose_path"))}
		if c.targetID == "" || c.Name == "" || seen[c.targetID+"|"+c.Name] {
			continue
		}
		seen[c.targetID+"|"+c.Name] = true
		if h := hosts[c.targetID]; h != nil {
			if i := slices.IndexFunc(h.Containers, func(on remediation.HostContainer) bool { return on.Name == c.Name }); i >= 0 {
				c.HostContainer = h.Containers[i] // with what the accounts of the host say about it
			}
		}
		c.grants = c.Grants()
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
		var names, privileged, sockets, roots, mounts, caps, others []string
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
				if g.Kind != remediation.GrantPrivileged && g.Kind != remediation.GrantSocket {
					others = append(others, c.Name+":"+g.Name)
				}
				switch {
				case g.Kind == remediation.GrantCapability && !slices.Contains(caps, g.Name):
					caps = append(caps, g.Name)
				case g.Kind != remediation.GrantCapability && g.Name != "" && !slices.Contains(mounts, g.Name):
					mounts = append(mounts, g.Name)
				}
			}
			if _, known := c.DockerProgram(); known && c.onlySocket() {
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
		slices.Sort(others)
		f.EnsureFingerprint(strings.Join(slices.Concat(privileged, sockets, others), ","))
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
