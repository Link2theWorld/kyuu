package k8s

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// workload is what a person changes to change pods: a Deployment, a StatefulSet, a DaemonSet or a CronJob. A pod that
// none of these made stands for itself, or for what else made it. The names are those of the facts and of the evidence.
type workload struct {
	Cluster    string `json:"cluster"`
	Version    string `json:"cluster_version,omitempty"`
	ClusterUID string `json:"cluster_uid,omitempty"`
	Namespace  string `json:"namespace"`
	Kind       string `json:"kind"`
	Name       string `json:"workload"`

	Containers []container `json:"container_rights,omitempty"`
	HostPID    bool        `json:"host_pid,omitempty"`
	HostIPC    bool        `json:"host_ipc,omitempty"`

	InstalledBy     string `json:"installed_by,omitempty"`
	InstalledFrom   string `json:"installed_from,omitempty"`
	ByOperator      bool   `json:"by_operator,omitempty"`
	Pods            int    `json:"replicas,omitempty"`
	MinReadySeconds int    `json:"min_ready_seconds,omitempty"`
	UpdateStrategy  string `json:"update_strategy,omitempty"`

	target string
}

// container is a container that runs as long as its pod, with what it has of its node.
type container struct {
	Name       string   `json:"name"`
	Image      string   `json:"image,omitempty"`
	Sidecar    bool     `json:"sidecar,omitempty"` // it stands in initContainers
	Root       bool     `json:"root,omitempty"`    // or nothing says who it runs as
	Privileged bool     `json:"privileged,omitempty"`
	Caps       []string `json:"caps,omitempty"` // capabilities.add, as it is written
	Mounts     []mount  `json:"mounts,omitempty"`
}

// mount is a file or directory of the node inside a container.
type mount struct {
	Path     string `json:"path"`
	At       string `json:"at"` // in the container
	ReadOnly bool   `json:"read_only,omitempty"`
	Shared   bool   `json:"shared,omitempty"` // what the container mounts below it, the node has too
}

// rights returns the containers that run as long as the pod. What an init container does is over before anybody can
// reach the program.
func (spec k8sPodSpec) rights() []container {
	var out []container
	for i, ctr := range slices.Concat(spec.InitContainers, spec.Containers) {
		sidecar := i < len(spec.InitContainers)
		if sidecar && ctr.RestartPolicy != "Always" {
			continue
		}
		c := container{
			Name: ctr.Name, Image: ctr.Image, Sidecar: sidecar,
			Root: ctr.asRoot(spec.SecurityContext), Privileged: ctr.SecurityContext.Privileged, Caps: ctr.SecurityContext.Capabilities.Add,
		}
		for _, m := range ctr.VolumeMounts {
			for _, v := range spec.Volumes {
				if v.Name == m.Name && v.HostPath != nil && v.HostPath.Path != "" {
					c.Mounts = append(c.Mounts, mount{path.Join(v.HostPath.Path, m.SubPath), m.MountPath, m.ReadOnly, m.MountPropagation == "Bidirectional"})
				}
			}
		}
		out = append(out, c)
	}
	return out
}

// asRoot reports whether the container runs as root as far as anything says. What it says itself goes before what the
// pod says.
func (ctr k8sContainerSpec) asRoot(pod k8sPodSecurityContext) bool {
	for _, sc := range []k8sPodSecurityContext{ctr.SecurityContext.k8sPodSecurityContext, pod} {
		switch {
		case sc.RunAsUser != nil:
			return *sc.RunAsUser == 0
		case sc.RunAsNonRoot != nil && *sc.RunAsNonRoot:
			return false
		}
	}
	return collectors.IsContainerRunningAsRoot("", ctr.Image, false)
}

// grants returns what lets the container take over its node, unless that is what it is for.
func (c container) grants() []remediation.Grant {
	h := remediation.HostContainer{Name: c.Name, Image: c.Image, Privileged: c.Privileged, Root: c.Root}
	for _, name := range c.Caps {
		h.Caps = append(h.Caps, strings.TrimPrefix(strings.ToUpper(name), "CAP_"))
	}
	for _, m := range c.Mounts {
		if !slices.Contains(h.Mounts, m.Path) {
			h.Mounts = append(h.Mounts, m.Path)
		}
		if !slices.ContainsFunc(c.Mounts, func(o mount) bool { return o.Path == m.Path && !o.ReadOnly }) {
			h.ReadOnly = append(h.ReadOnly, m.Path)
		}
	}
	if zerotrust.RunsContainers(h) {
		return nil
	}
	return h.Grants()
}

// decode reads what facts and evidence hold, also after they were stored as JSON.
func decode(data map[string]any) workload {
	var w workload
	_ = convert(data, &w)
	w.Cluster, w.Namespace = cmp.Or(w.Cluster, "k3s-default"), defaultNamespace(w.Namespace)
	return w
}

// convert copies a value into one of another type with the same names in JSON.
func convert(from, to any) error {
	raw, err := json.Marshal(from)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, to)
}

// workloads returns those that do not belong to the cluster itself.
func workloads(eval core.EvalContext) []workload {
	var out []workload
	seen := map[string]bool{}
	add := func(f core.Fact, kind, name string) {
		w := decode(f.Data)
		w.Kind, w.Name, w.target = kind, name, f.TargetID
		if w.Name == "" || IsSystemNamespace(w.Namespace) || seen[w.id()] {
			return
		}
		seen[w.id()] = true
		out = append(out, w)
	}
	for _, f := range eval.FactsOfKind(FactKindK8sWorkload) {
		add(f, strVal(f.Data, "kind"), strVal(f.Data, "name"))
	}
	for _, f := range eval.FactsOfKind(FactKindK8sPod) {
		add(f, cmp.Or(strVal(f.Data, "workload_kind"), "Pod"), cmp.Or(strVal(f.Data, "workload_name"), strVal(f.Data, "name")))
	}
	slices.SortFunc(out, func(a, b workload) int { return strings.Compare(a.id(), b.id()) })
	return out
}

func (w workload) id() string {
	return fmt.Sprintf("k8s:%s:%s:%s:%s", w.Cluster, w.Namespace, strings.ToLower(w.Kind), w.Name)
}

// says is a rule about workloads: what a workload has that it reports, if anything.
type says struct {
	rule, template string
	about          func(w workload) (title string, severity core.RiskLevel, what []string)
}

// workloadRules are the ways a workload takes over its node. sharesNamespace is no such way.
var workloadRules = []says{
	{RuleK8sPrivilegedPod, TemplateK8sPodLeastPrivilege, func(w workload) (string, core.RiskLevel, []string) {
		return "Privileged pod", core.RiskCritical, w.with(func(c container, g remediation.Grant) string {
			if g.Kind == remediation.GrantPrivileged {
				return c.Name
			}
			return ""
		})
	}},
	{RuleK8sSensitiveHostPath, TemplateK8sRemoveHostPath, func(w workload) (string, core.RiskLevel, []string) {
		severity := core.RiskHigh
		paths := w.with(func(_ container, g remediation.Grant) string {
			switch {
			case g.Kind == remediation.GrantPrivileged || g.Kind == remediation.GrantCapability:
				return ""
			case handsOver(g):
				severity = core.RiskCritical
			}
			return g.Name
		})
		return "Pod can take over its node through " + strings.Join(paths, ", "), severity, paths
	}},
	{RuleK8sDangerousCapabilities, TemplateK8sDropCapabilities, func(w workload) (string, core.RiskLevel, []string) {
		caps := w.with(func(_ container, g remediation.Grant) string {
			if g.Kind == remediation.GrantCapability {
				return g.Name
			}
			return ""
		})
		return "Dangerous capabilities " + strings.Join(caps, ", "), core.RiskHigh, caps
	}},
}

// sharesNamespace lets the programs of a workload see those of the node, and not get into them.
var sharesNamespace = says{RuleK8sHostNamespace, TemplateK8sIsolateHostNS, func(w workload) (string, core.RiskLevel, []string) {
	shared := w.shared()
	if w.extendsNodes() || slices.ContainsFunc(w.Containers, func(c container) bool { return Measures(c.Image) }) {
		shared = nil // that is what it is for
	}
	return "Pod shares " + strings.Join(shared, ", ") + " with its node", core.RiskLow, shared
}}

func (w workload) shared() []string {
	var out []string
	if w.HostPID {
		out = append(out, "hostPID")
	}
	if w.HostIPC {
		out = append(out, "hostIPC")
	}
	return out
}

// handsOver reports whether reading is enough to take over the node or the cluster.
func handsOver(g remediation.Grant) bool {
	return g.Kind == remediation.GrantSocket || g.Kind == remediation.GrantCluster || g.Name == "/"
}

// pluginDir matches the directories where a node looks for what gives its pods storage, a network and devices.
var pluginDir = regexp.MustCompile(`^(/var/lib/kubelet/(plugins|plugins_registry|device-plugins)|/etc/cni/net\.d|/opt/cni/bin)(/|$)`)

// ExtendsNodes reports a program that gives each node its storage, network or devices, by the directories of the node that
// it has. It cannot do so without the rights of the node.
func ExtendsNodes(kind string, dirs []string) bool {
	return strings.EqualFold(kind, "DaemonSet") && slices.ContainsFunc(dirs, pluginDir.MatchString)
}

// Measures reports an image that tells how the nodes are doing, which takes a look at their programs.
func Measures(image string) bool {
	svc, ok := core.ServiceForImage(image)
	return ok && svc.Kind == core.ServiceMonitoring
}

func (w workload) extendsNodes() bool {
	var dirs []string
	for _, c := range w.Containers {
		for _, m := range c.Mounts {
			dirs = append(dirs, m.Path)
		}
	}
	return ExtendsNodes(w.Kind, dirs)
}

// with returns what name says about each grant of the containers, without repeating it.
func (w workload) with(name func(c container, g remediation.Grant) string) []string {
	var out []string
	extends := w.extendsNodes()
	for _, c := range w.Containers {
		if extends {
			c.Privileged, c.Root = false, false // what is left is the socket of the engine
		}
		for _, g := range c.grants() {
			if n := name(c, g); n != "" && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// ofNodes reports whether a chart or an operator brought a program that looks after the nodes, such as their storage or
// network. Nobody here can take its rights away.
func (w workload) ofNodes() bool {
	return w.ByOperator || w.InstalledBy != "" && w.Kind == "DaemonSet"
}

func (s says) evaluate(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	for _, w := range workloads(eval) {
		title, severity, what := s.about(w)
		if len(what) == 0 {
			continue
		}
		if w.ofNodes() && severity.Weight() > core.RiskMedium.Weight() {
			severity = core.RiskMedium
		}
		f := core.Finding{
			RuleID:   s.rule,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("%s · %s/%s", title, w.Namespace, w.Name),
			Severity: severity,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "k8s_workload",
				ID:       w.id(),
				Name:     w.Name,
				Host:     w.target,
				Location: w.Namespace + "/" + w.Name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"k8s_api"}},
			Remediation:  core.RemediationPlan{TemplateID: s.template},
			Explanation:  fmt.Sprintf("%s %s/%s in cluster %s: %s.", w.Kind, w.Namespace, w.Name, w.Cluster, strings.Join(what, ", ")),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		var evidence map[string]any
		if err := convert(w, &evidence); err != nil {
			return nil, err
		}
		evidence["zt_law"] = string(core.LawZT06)
		f.SetEvidence(evidence)
		f.EnsureFingerprint(strings.Join(what, ","))
		findings = append(findings, f)
	}
	return findings, nil
}

// EvaluateWorkloadCompliance counts the workloads and those that cannot take over their node. What was accepted counts
// as compliant, so that this shows in the score.
func EvaluateWorkloadCompliance(eval core.EvalContext, suppressed []core.Finding) (total, compliant int) {
	for _, w := range workloads(eval) {
		total++
		if !slices.ContainsFunc(workloadRules, func(s says) bool {
			_, _, what := s.about(w)
			return len(what) > 0 && !slices.ContainsFunc(suppressed, func(f core.Finding) bool { return f.RuleID == s.rule && f.Asset.ID == w.id() })
		}) {
			compliant++
		}
	}
	return total, compliant
}
