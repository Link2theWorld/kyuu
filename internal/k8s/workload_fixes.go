package k8s

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// steady is for how many seconds a new pod has to run before the next one is replaced. A program that does not get what
// it needs often ends after it has started.
const steady = 20

// change is a change to the settings of the pods of a workload, and the same settings as they are now.
type change struct {
	workload
	now, was map[string]any
	words    []string // the change in the words of a manifest
}

func changeTo(f core.Finding) *change {
	return &change{workload: decode(f.Evidence), now: map[string]any{}, was: map[string]any{}}
}

// in changes settings of a container.
func (ch *change) in(c container, now, was map[string]any, words string) {
	list := "containers"
	if c.Sidecar {
		list = "initContainers"
	}
	add := func(pod, settings map[string]any) {
		settings["name"] = c.Name
		containers, _ := pod[list].([]map[string]any)
		pod[list] = append(containers, settings)
	}
	add(ch.now, now)
	add(ch.was, was)
	ch.words = append(ch.words, c.Name+": "+words)
}

func writePrivileged(f core.Finding) core.RemediationPlan {
	ch := changeTo(f)
	var devices, uses []string
	for _, c := range ch.Containers {
		if !slices.ContainsFunc(c.grants(), func(g remediation.Grant) bool { return g.Kind == remediation.GrantPrivileged }) {
			continue
		}
		for _, m := range c.Mounts {
			if strings.HasPrefix(m.Path, "/dev") {
				devices = append(devices, m.Path)
			}
			if m.Shared {
				uses = append(uses, "mountPropagation: Bidirectional")
			}
		}
		privileged := func(on bool) map[string]any {
			return map[string]any{"securityContext": map[string]any{"privileged": on}}
		}
		ch.in(c, privileged(false), privileged(true), "securityContext.privileged: false")
	}
	switch {
	case len(devices) > 0:
		return core.RemediationPlan{Before: []core.PlanNote{remediation.Note("k8s_devices", "name", ch.Name, "devices", strings.Join(devices, ", "))}}
	case len(uses) > 0: // Kubernetes refuses it without full rights
		return core.RemediationPlan{Before: []core.PlanNote{remediation.Note("needs_rights", "name", ch.Name, "uses", uses[0])}}
	}
	return ch.plan()
}

func writeHostPaths(f core.Finding) core.RemediationPlan {
	ch := changeTo(f)
	var paths, handedOver []string
	for _, c := range ch.Containers {
		var now, was []map[string]any
		var changed []string
		for _, g := range c.grants() {
			switch {
			case g.Kind == remediation.GrantPrivileged || g.Kind == remediation.GrantCapability:
				continue
			case handsOver(g):
				handedOver = append(handedOver, g.Name)
				continue
			}
			for _, m := range c.Mounts {
				if m.Path == g.Name && !m.ReadOnly {
					now = append(now, map[string]any{"mountPath": m.At, "readOnly": true})
					was = append(was, map[string]any{"mountPath": m.At, "readOnly": false})
				}
			}
			changed = append(changed, g.Name)
		}
		if len(changed) > 0 {
			ch.in(c, map[string]any{"volumeMounts": now}, map[string]any{"volumeMounts": was}, "volumeMounts "+strings.Join(changed, ", ")+": readOnly: true")
			paths = append(paths, changed...)
		}
	}
	if len(handedOver) > 0 { // nobody but its owner knows which directories it needs
		return core.RemediationPlan{Before: []core.PlanNote{remediation.Note("k8s_hands_over", "name", ch.Name, "paths", strings.Join(handedOver, ", "))}}
	}
	return ch.plan(remediation.Note("read_only", "name", ch.Name, "paths", strings.Join(paths, ", ")))
}

func writeCapabilities(f core.Finding) core.RemediationPlan {
	ch := changeTo(f)
	for _, c := range ch.Containers {
		var drop []string
		for _, g := range c.grants() {
			if g.Kind == remediation.GrantCapability {
				drop = append(drop, g.Name)
			}
		}
		if len(drop) == 0 {
			continue
		}
		var keep []string // nil takes the whole list away
		for _, name := range c.Caps {
			if !slices.Contains(drop, strings.TrimPrefix(strings.ToUpper(name), "CAP_")) {
				keep = append(keep, name)
			}
		}
		added := func(names []string) map[string]any {
			return map[string]any{"securityContext": map[string]any{"capabilities": map[string]any{"add": names}}}
		}
		ch.in(c, added(keep), added(c.Caps), "securityContext.capabilities.add: ["+strings.Join(keep, ", ")+"]")
	}
	return ch.plan()
}

func writeNamespaces(f core.Finding) core.RemediationPlan {
	ch := changeTo(f)
	for _, name := range ch.shared() {
		ch.now[name], ch.was[name] = false, true
		ch.words = append(ch.words, name+": false")
	}
	return ch.plan()
}

// plan makes the change where a person can make it: in what makes the pods, unless that is written by something else.
func (ch *change) plan(notes ...core.PlanNote) core.RemediationPlan {
	byHand := remediation.Note("k8s_change", "name", ch.Name, "options", strings.Join(ch.words, ", "))
	switch {
	case ch.InstalledBy != "":
		notes = append([]core.PlanNote{byHand, remediation.Note("k8s_installed", "name", ch.Name, "tool", ch.InstalledBy, "source", ch.InstalledFrom)}, notes...)
		if ch.ofNodes() {
			notes = append(notes, remediation.Note("k8s_node_program", "name", ch.Name))
		}
		return core.RemediationPlan{Before: notes}
	case ch.Kind == "Pod":
		return core.RemediationPlan{Before: append([]core.PlanNote{byHand, remediation.Note("k8s_pod_alone", "name", ch.Name)}, notes...)}
	case ch.UpdateStrategy != "" && ch.UpdateStrategy != "RollingUpdate":
		return core.RemediationPlan{Before: append([]core.PlanNote{byHand, remediation.Note("k8s_old_pods", "name", ch.Name, "strategy", ch.UpdateStrategy)}, notes...)}
	}
	plan := core.RemediationPlan{
		Before: []core.PlanNote{where(ch.Cluster, ch.ClusterUID)},
		After:  []core.PlanNote{remediation.Note("lost_rights", "names", ch.Name), remediation.Note("k8s_own_file", "name", ch.Name)},
		Undo:   []string{ch.putBack(nil)},
	}
	var steps []string
	if ch.Kind == "CronJob" {
		plan.Variant = "next run"
		plan.After = append([]core.PlanNote{remediation.Note("k8s_next_run", "name", ch.Name, "command", "kubectl -n "+remediation.Quote(ch.Namespace)+" get jobs")}, plan.After...)
		steps = append(steps, ch.patch(ch.now, nil))
	} else {
		plan.Variant = "rollout"
		minutes, seconds := 4+ch.Pods, max(steady, ch.MinReadySeconds)
		runs := ch.kubectl("rollout status", fmt.Sprintf("--timeout=%dm", minutes))
		if ch.Kind == "StatefulSet" { // rollout status does not wait until its last pod has kept running
			runs += fmt.Sprintf(` &&
    kubectl -n %s wait %s --for=jsonpath='{.status.availableReplicas}'="$(%s)" --timeout=%ds`,
				remediation.Quote(ch.Namespace), remediation.Quote("statefulset/"+ch.Name), ch.kubectl("get", "-o jsonpath='{.spec.replicas}'"), 60+seconds)
			minutes += 2 + ch.MinReadySeconds/60
		}
		plan.Before = append(plan.Before, remediation.Note("k8s_new_pods", "name", ch.Name),
			remediation.Note("k8s_put_back", "name", ch.Name, "minutes", strconv.Itoa(minutes)))
		ready := map[string]any{"minReadySeconds": ch.MinReadySeconds}
		steps = append(steps, ch.patch(ch.now, map[string]any{"minReadySeconds": seconds}),
			fmt.Sprintf("{ %s ||\n    { %s; false; }; }", runs, ch.putBack(ready)))
		if ch.MinReadySeconds < steady {
			steps = append(steps, ch.patch(nil, ready))
		}
	}
	plan.Before = append(plan.Before, notes...)
	plan.Commands = inCluster(ch.ClusterUID, steps...)
	return plan
}

// putBack returns the command for the old settings of the pods. A StatefulSet whose new pod is broken waits for that pod
// also when its settings are good again, until somebody deletes it.
func (ch *change) putBack(spec map[string]any) string {
	patch := ch.patch(ch.was, spec)
	if ch.Kind != "StatefulSet" {
		return patch
	}
	return fmt.Sprintf(`( new=$(%s) &&
      %s &&
      kubectl -n %[3]s get pods -l controller-revision-hash="$new" -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' |
      grep -v ' True$' | while read -r pod ready; do kubectl -n %[3]s delete pod "$pod"; done )`,
		ch.kubectl("get", "-o jsonpath='{.status.updateRevision}'"), patch, remediation.Quote(ch.Namespace))
}

func (w workload) kubectl(verb, options string) string {
	return fmt.Sprintf("kubectl -n %s %s %s %s %s", remediation.Quote(w.Namespace), verb, strings.ToLower(w.Kind), remediation.Quote(w.Name), options)
}

// patch returns the command that sets these settings of the pods, and these of the workload itself.
func (w workload) patch(pod, spec map[string]any) string {
	patch := map[string]any{}
	for k, v := range spec {
		patch[k] = v
	}
	if pod != nil {
		template := map[string]any{"template": map[string]any{"spec": pod}}
		if w.Kind == "CronJob" {
			template = map[string]any{"jobTemplate": map[string]any{"spec": template}}
		}
		for k, v := range template {
			patch[k] = v
		}
	}
	raw, _ := json.Marshal(map[string]any{"spec": patch})
	return w.kubectl("patch", "-p "+remediation.Quote(string(raw)))
}

// where says on which computer the commands run. uid is that of the namespace kube-system, and empty when kyuu may not
// read it.
func where(cluster, uid string) core.PlanNote {
	if uid == "" {
		return remediation.Note("k8s_where_unsure", "cluster", cluster, "command", "kubectl config current-context")
	}
	return remediation.Note("k8s_where", "cluster", cluster)
}

// inCluster returns the command for these steps. It stops, and shows the cluster that kubectl is set to, when that is
// another one than the audit read.
func inCluster(uid string, steps ...string) []string {
	if uid != "" {
		check := "kubectl get namespace kube-system -o jsonpath='{.metadata.uid}' | grep -qx " + remediation.Quote(uid) + " || { kubectl config current-context; false; }"
		steps = append([]string{check}, steps...)
	}
	return []string{remediation.Chain(steps...)}
}
