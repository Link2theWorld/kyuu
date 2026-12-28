package k8s_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const helm = `,"annotations":{"meta.helm.sh/release-name":"agent"}`

// owned is the metadata of what an object of this kind made.
func owned(apiVersion, kind string) string {
	return fmt.Sprintf(`,"ownerReferences":[{"apiVersion":%q,"kind":%q,"name":"main"}]`, apiVersion, kind)
}

// object returns a Deployment and the like in the namespace shop, whose pods have this spec.
func object(name, meta, spec string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"shop"%s},"spec":{"template":{"spec":%s}}}`, name, meta, spec)
}

func aPod(name, meta, spec string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"shop"%s},"spec":%s}`, name, meta, spec)
}

// app is the spec of a pod with one container.
func app(container string) string {
	return `{"containers":[{"name":"app","image":"example.com/app:1"` + container + `}]}`
}

// mounts is the spec of a pod whose container has directories of the node: "/etc ro".
func mounts(security string, dirs ...string) string {
	var volumes, list []string
	for i, d := range dirs {
		dir, readOnly := strings.CutSuffix(d, " ro")
		volumes = append(volumes, fmt.Sprintf(`{"name":"v%d","hostPath":{"path":%q}}`, i, dir))
		list = append(list, fmt.Sprintf(`{"name":"v%d","mountPath":"/node%d","readOnly":%v}`, i, i, readOnly))
	}
	return `{"volumes":[` + strings.Join(volumes, ",") + `],"containers":[{"name":"app","image":"example.com/app:1"` + security +
		`,"volumeMounts":[` + strings.Join(list, ",") + `]}]}`
}

const (
	fullRights = `,"securityContext":{"privileged":true}`
	ordinary   = `,"securityContext":{"runAsUser":1000}`
)

func reported(t *testing.T, answers map[string]string) string {
	t.Helper()
	var out []string
	for _, f := range clusterFindings(t, readCluster(t, "opaque", answers)) {
		out = append(out, string(f.Severity)+" "+f.Title)
	}
	return strings.Join(out, "; ")
}

// What counts is whether a program that somebody got into can take over its node. That is judged for what a person can
// change, and not for each of its pods.
func TestWorkloadsThatTakeOverTheirNode(t *testing.T) {
	for name, tc := range map[string]struct {
		answers map[string]string
		want    string
	}{
		"three pods of one Deployment": {map[string]string{"deployments": object("web", "", app(fullRights)),
			"pods": aPod("web-5d9-x1", `,"labels":{"pod-template-hash":"5d9"}`+strings.Replace(owned("apps/v1", "ReplicaSet"), "main", "web-5d9", 1), app(fullRights)) + "," +
				aPod("web-5d9-x2", `,"labels":{"pod-template-hash":"5d9"}`+strings.Replace(owned("apps/v1", "ReplicaSet"), "main", "web-5d9", 1), app(fullRights))},
			"CRITICAL Privileged pod · shop/web"},
		"an ordinary program": {map[string]string{"deployments": object("web", "", app(""))}, ""},
		"root in the network of the node, with a clock and metrics": {map[string]string{"daemonsets": object("web", "",
			strings.Replace(mounts(`,"securityContext":{"runAsUser":0,"capabilities":{"add":["NET_ADMIN"]}}`, "/etc/localtime ro", "/proc ro", "/var/log"), "{", `{"hostNetwork":true,`, 1))}, ""},
		"an init container that sets up the node": {map[string]string{"statefulsets": object("search", "",
			strings.Replace(app(""), "{", `{"initContainers":[{"name":"sysctl","securityContext":{"privileged":true}}],`, 1))}, ""},
		"a sidecar": {map[string]string{"statefulsets": object("search", "",
			strings.Replace(app(""), "{", `{"initContainers":[{"name":"proxy","restartPolicy":"Always","securityContext":{"privileged":true}}],`, 1))},
			"CRITICAL Privileged pod · shop/search"},
		"a pod that has ended": {map[string]string{"pods": strings.Replace(aPod("migrate", "", app(fullRights)), `"spec"`, `"status":{"phase":"Succeeded"},"spec"`, 1)}, ""},
		"a pod of its own":     {map[string]string{"pods": aPod("debug", "", app(fullRights))}, "CRITICAL Privileged pod · shop/debug"},
		"a job":                {map[string]string{"cronjobs": strings.Replace(object("backup", "", app(fullRights)), `"spec":{"template"`, `"spec":{"jobTemplate":{"spec":{"template"`, 1) + "}}"}, "CRITICAL Privileged pod · shop/backup"},
		"a program that runs containers": {map[string]string{"deployments": object("runner", "",
			strings.Replace(app(fullRights), "example.com/app:1", "docker:28-dind", 1))}, ""},

		"settings of the node":               {map[string]string{"deployments": object("web", "", mounts("", "/etc"))}, "HIGH Pod can take over its node through /etc · shop/web"},
		"settings of the node, for reading":  {map[string]string{"deployments": object("web", "", mounts("", "/etc ro"))}, ""},
		"settings of the node, for a user":   {map[string]string{"deployments": object("web", "", mounts(ordinary, "/etc"))}, ""},
		"the socket of the engine":           {map[string]string{"deployments": object("web", "", mounts(ordinary, "/run/k3s/containerd/containerd.sock ro"))}, "CRITICAL Pod can take over its node through /run/k3s/containerd/containerd.sock · shop/web"},
		"the whole disk, for reading":        {map[string]string{"deployments": object("web", "", mounts("", "/ ro"))}, "CRITICAL Pod can take over its node through / · shop/web"},
		"the keys of the cluster":            {map[string]string{"deployments": object("web", "", mounts("", "/etc/rancher/k3s ro"))}, "CRITICAL Pod can take over its node through /etc/rancher/k3s · shop/web"},
		"the files of all pods":              {map[string]string{"deployments": object("web", "", mounts("", "/var/lib/kubelet/pods ro"))}, "CRITICAL Pod can take over its node through /var/lib/kubelet/pods · shop/web"},
		"where devices are announced":        {map[string]string{"daemonsets": object("web", "", mounts("", "/var/lib/kubelet/device-plugins"))}, ""},
		"a volume that no container uses":    {map[string]string{"deployments": object("web", "", strings.Replace(app(""), "{", `{"volumes":[{"name":"v","hostPath":{"path":"/"}}],`, 1))}, ""},
		"an image that does not run as root": {map[string]string{"daemonsets": object("web", "", strings.Replace(mounts("", "/ ro"), "example.com/app:1", "grafana/grafana:12", 1))}, ""},

		"a capability":            {map[string]string{"deployments": object("web", "", app(`,"securityContext":{"capabilities":{"add":["NET_ADMIN","SYS_ADMIN"]}}`))}, "HIGH Dangerous capabilities SYS_ADMIN · shop/web"},
		"a capability for a user": {map[string]string{"deployments": object("web", "", app(`,"securityContext":{"runAsNonRoot":true,"capabilities":{"add":["SYS_ADMIN"]}}`))}, ""},
		"the programs of the node": {map[string]string{"deployments": object("web", "", strings.Replace(app(""), "{", `{"hostPID":true,"hostNetwork":true,`, 1))},
			"LOW Pod shares hostPID with its node · shop/web"},

		"a storage driver": {map[string]string{"daemonsets": object("csi", "",
			strings.Replace(mounts(fullRights, "/var/lib/kubelet/plugins/csi.example.com", "/var/lib/kubelet/pods", "/dev"), "{", `{"hostPID":true,`, 1))}, ""},
		"a network plugin that has the engine too": {map[string]string{"daemonsets": object("cni", "", mounts(fullRights, "/opt/cni/bin", "/run/docker.sock"))},
			"CRITICAL Pod can take over its node through /run/docker.sock · shop/cni"},
		"what measures the nodes": {map[string]string{"daemonsets": object("metrics", "",
			strings.Replace(strings.Replace(app(ordinary), "example.com/app:1", "quay.io/prometheus/node-exporter:v1.9.1", 1), "{", `{"hostPID":true,`, 1))}, ""},
		"a storage driver from a chart":      {map[string]string{"daemonsets": object("csi", helm, app(fullRights))}, "MEDIUM Privileged pod · shop/csi"},
		"a pod that an operator looks after": {map[string]string{"pods": aPod("engine", owned("longhorn.io/v1beta2", "InstanceManager"), app(fullRights))}, "MEDIUM Privileged pod · shop/main"},
		"an application from a chart":        {map[string]string{"deployments": object("web", helm, app(fullRights))}, "CRITICAL Privileged pod · shop/web"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := reported(t, tc.answers); got != tc.want {
				t.Errorf("found %q, want %q", got, tc.want)
			}
		})
	}
}

// A service that only the inside or a named network reaches is not open to everybody.
func TestServicesOpenToEverybody(t *testing.T) {
	service := func(meta, spec, address string) map[string]string {
		return map[string]string{"services": `{"metadata":{"name":"cache","namespace":"shop"` + meta + `},"spec":{"ports":[{"port":6379,"nodePort":31379}],` + spec +
			`},"status":{"loadBalancer":{"ingress":[` + address + `]}}}`}
	}
	const open = "CRITICAL K8s LoadBalancer exposes Redis (6379) · shop/cache"
	for name, tc := range map[string]struct {
		answers map[string]string
		want    string
	}{
		"public address":             {service("", `"type":"LoadBalancer"`, `{"ip":"203.0.113.9"}`), open},
		"name of a public address":   {service("", `"type":"LoadBalancer"`, `{"hostname":"lb.example.com"}`), open},
		"no address yet":             {service("", `"type":"LoadBalancer"`, ""), open},
		"private address":            {service("", `"type":"LoadBalancer"`, `{"ip":"192.168.1.20"}`), ""},
		"address in a tailnet":       {service("", `"type":"LoadBalancer"`, `{"ip":"100.101.102.103"}`), ""},
		"named networks only":        {service("", `"type":"LoadBalancer","loadBalancerSourceRanges":["198.51.100.0/24"]`, `{"ip":"203.0.113.9"}`), ""},
		"everybody by name":          {service("", `"type":"LoadBalancer","loadBalancerSourceRanges":["0.0.0.0/0"]`, `{"ip":"203.0.113.9"}`), open},
		"inside at DigitalOcean":     {service(`,"annotations":{"service.beta.kubernetes.io/do-loadbalancer-network":"INTERNAL"}`, `"type":"LoadBalancer"`, ""), ""},
		"inside at AWS":              {service(`,"annotations":{"service.beta.kubernetes.io/aws-load-balancer-scheme":"internal"}`, `"type":"LoadBalancer"`, `{"hostname":"a.elb.example.com"}`), ""},
		"open at AWS":                {service(`,"annotations":{"service.beta.kubernetes.io/aws-load-balancer-scheme":"internet-facing"}`, `"type":"LoadBalancer"`, `{"hostname":"a.elb.example.com"}`), open},
		"port of every node":         {service("", `"type":"NodePort"`, ""), strings.Replace(open, "LoadBalancer", "NodePort", 1)},
		"public address by hand":     {service("", `"type":"ClusterIP","externalIPs":["203.0.113.9"]`, ""), strings.Replace(open, "LoadBalancer", "ClusterIP", 1)},
		"private address by hand":    {service("", `"type":"ClusterIP","externalIPs":["10.0.0.9"]`, ""), ""},
		"inside at AWS, the old way": {service(`,"annotations":{"service.beta.kubernetes.io/aws-load-balancer-internal":"0.0.0.0/0"}`, `"type":"LoadBalancer"`, ""), ""},
		"no way in at all":           {service("", `"type":"LoadBalancer","allocateLoadBalancerNodePorts":false`, ""), ""},
		"a game on the same number":  {map[string]string{"services": strings.Replace(service("", `"type":"NodePort"`, "")["services"], `"port":6379`, `"port":27017,"protocol":"UDP"`, 1)}, ""},
		"SSH of a program in a pod":  {map[string]string{"services": strings.ReplaceAll(service("", `"type":"NodePort"`, "")["services"], "6379", "22")}, "LOW K8s NodePort exposes SSH (22) · shop/cache"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := reported(t, tc.answers); got != tc.want {
				t.Errorf("found %q, want %q", got, tc.want)
			}
		})
	}
}

// The commands change what makes the pods, wait whether the program runs without the rights, and put them back if not.
// Where something else writes the settings, or the program cannot do without them, there are none.
func TestFixesForWorkloads(t *testing.T) {
	const cluster = `{"metadata":{"name":"kube-system","uid":"0f4c6a1e"}}`
	const guard = "kubectl get namespace kube-system -o jsonpath='{.metadata.uid}' | grep -qx 0f4c6a1e || { kubectl config current-context; false; } &&\n  "
	// A StatefulSet says that it is ready before its last pod has kept running, and does not replace a broken pod when its
	// settings are good again.
	const running = ` &&
    kubectl -n shop wait statefulset/web --for=jsonpath='{.status.availableReplicas}'="$(kubectl -n shop get statefulset web -o jsonpath='{.spec.replicas}')" --timeout=80s`
	const oneByOne = `( new=$(kubectl -n shop get statefulset web -o jsonpath='{.status.updateRevision}') &&
      %s &&
      kubectl -n shop get pods -l controller-revision-hash="$new" -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' |
      grep -v ' True$' | while read -r pod ready; do kubectl -n shop delete pod "$pod"; done )`
	patch := func(kind, spec string) string {
		return "kubectl -n shop patch " + kind + " web -p '{\"spec\":{" + spec + "}}'"
	}
	back := func(kind, spec string) string {
		if kind == "statefulset" {
			return fmt.Sprintf(oneByOne, patch(kind, spec))
		}
		return patch(kind, spec)
	}
	rollout := func(kind, minutes, now, was string) string {
		status := "kubectl -n shop rollout status " + kind + " web --timeout=" + minutes + "m"
		if kind == "statefulset" {
			status += running
		}
		return guard + patch(kind, `"minReadySeconds":20,"template":{"spec":`+now+`}`) + ` &&
  { ` + status + ` ||
    { ` + back(kind, `"minReadySeconds":0,"template":{"spec":`+was+`}`) + `; false; }; } &&
  ` + patch(kind, `"minReadySeconds":0`)
	}
	undo := func(kind, was string) string {
		return back(kind, `"template":{"spec":`+was+`}`)
	}
	privileged := func(on bool) string {
		return fmt.Sprintf(`{"containers":[{"name":"app","securityContext":{"privileged":%v}}]}`, on)
	}
	before, after := []string{"k8s_where", "k8s_new_pods", "k8s_put_back"}, []string{"lost_rights", "k8s_own_file"}
	for name, tc := range map[string]struct {
		answers        map[string]string
		commands, undo string
		before, after  []string
	}{
		"full rights": {map[string]string{"deployments": object("web", "", app(fullRights))},
			rollout("deployment", "5", privileged(false), privileged(true)), undo("deployment", privileged(true)), before, after},
		"full rights on every node": {map[string]string{"daemonsets": strings.Replace(object("web", "", app(fullRights)), `"spec"`, `"status":{"desiredNumberScheduled":3},"spec"`, 1)},
			rollout("daemonset", "7", privileged(false), privileged(true)), undo("daemonset", privileged(true)), before, after},
		"mounts": {map[string]string{"statefulsets": object("web", "", mounts("", "/etc", "/srv/data", "/root ro", "/boot"))},
			rollout("statefulset", "5", `{"containers":[{"name":"app","volumeMounts":[{"mountPath":"/node0","readOnly":true},{"mountPath":"/node3","readOnly":true}]}]}`,
				`{"containers":[{"name":"app","volumeMounts":[{"mountPath":"/node0","readOnly":false},{"mountPath":"/node3","readOnly":false}]}]}`),
			undo("statefulset", `{"containers":[{"name":"app","volumeMounts":[{"mountPath":"/node0","readOnly":false},{"mountPath":"/node3","readOnly":false}]}]}`),
			append(slices.Clone(before), "read_only"), after},
		"capabilities": {map[string]string{"deployments": object("web", "", app(`,"securityContext":{"capabilities":{"add":["NET_ADMIN","SYS_ADMIN"]}}`))},
			rollout("deployment", "5", `{"containers":[{"name":"app","securityContext":{"capabilities":{"add":["NET_ADMIN"]}}}]}`,
				`{"containers":[{"name":"app","securityContext":{"capabilities":{"add":["NET_ADMIN","SYS_ADMIN"]}}}]}`),
			undo("deployment", `{"containers":[{"name":"app","securityContext":{"capabilities":{"add":["NET_ADMIN","SYS_ADMIN"]}}}]}`), before, after},
		"programs of the node": {map[string]string{"deployments": object("web", "", strings.Replace(app(""), "{", `{"hostPID":true,`, 1))},
			rollout("deployment", "5", `{"hostPID":false}`, `{"hostPID":true}`), undo("deployment", `{"hostPID":true}`), before, after},
		"job": {map[string]string{"cronjobs": strings.Replace(object("web", "", app(fullRights)), `"spec":{"template"`, `"spec":{"jobTemplate":{"spec":{"template"`, 1) + "}}"},
			guard + `kubectl -n shop patch cronjob web -p '{"spec":{"jobTemplate":{"spec":{"template":{"spec":` + privileged(false) + `}}}}}'`,
			`kubectl -n shop patch cronjob web -p '{"spec":{"jobTemplate":{"spec":{"template":{"spec":` + privileged(true) + `}}}}}'`,
			[]string{"k8s_where"}, append([]string{"k8s_next_run"}, after...)},

		"device":                    {map[string]string{"deployments": object("web", "", mounts(fullRights, "/dev/ttyUSB0"))}, "", "", []string{"k8s_devices"}, nil},
		"mounts for the whole node": {map[string]string{"deployments": object("web", "", strings.Replace(mounts(fullRights, "/mnt"), `"readOnly":false`, `"mountPropagation":"Bidirectional"`, 1))}, "", "", []string{"needs_rights"}, nil},
		"whole disk":                {map[string]string{"deployments": object("web", "", mounts("", "/ ro", "/etc"))}, "", "", []string{"k8s_hands_over"}, nil},
		"chart":                     {map[string]string{"deployments": object("web", helm, app(fullRights))}, "", "", []string{"k8s_change", "k8s_installed"}, nil},
		"storage driver":            {map[string]string{"daemonsets": object("web", helm, app(fullRights))}, "", "", []string{"k8s_change", "k8s_installed", "k8s_node_program"}, nil},
		"pod of its own":            {map[string]string{"pods": aPod("web", "", app(fullRights))}, "", "", []string{"k8s_change", "k8s_pod_alone"}, nil},
		"pods changed by hand": {map[string]string{"statefulsets": strings.Replace(object("web", "", app(fullRights)), `"spec":{`, `"spec":{"updateStrategy":{"type":"OnDelete"},`, 1)},
			"", "", []string{"k8s_change", "k8s_old_pods"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			tc.answers["namespaces"] = cluster
			found := clusterFindings(t, readCluster(t, "opaque", tc.answers))
			if len(found) != 1 {
				t.Fatalf("%d findings", len(found))
			}
			checkPlan(t, found[0].Remediation, tc.commands, tc.undo, tc.before, tc.after)
		})
	}
}

func checkPlan(t *testing.T, plan core.RemediationPlan, commands, undo string, before, after []string) {
	t.Helper()
	if got := strings.Join(plan.Commands, "\n"); got != commands {
		t.Errorf("commands\n%s\nwant\n%s", got, commands)
	}
	if got := strings.Join(plan.Undo, "\n"); got != undo {
		t.Errorf("undo\n%s\nwant\n%s", got, undo)
	}
	if got := codes(plan.Before); !slices.Equal(got, before) {
		t.Errorf("before: %v, want %v", got, before)
	}
	if got := codes(plan.After); !slices.Equal(got, after) {
		t.Errorf("after: %v, want %v", got, after)
	}
}

// Closing a service to the outside keeps it as it is for the inside, and what the cluster drops with it can come back.
func TestFixForAnOpenService(t *testing.T) {
	const meta = `{"metadata":{"name":"cache","namespace":"shop"`
	for name, tc := range map[string]struct {
		service, commands, undo string
		before, after           []string
	}{
		"load balancer": {meta + `},"spec":{"type":"LoadBalancer","externalTrafficPolicy":"Local","loadBalancerClass":"example.com/lb","allocateLoadBalancerNodePorts":false,` +
			`"healthCheckNodePort":31000,"loadBalancerSourceRanges":["0.0.0.0/0"],"externalIPs":["203.0.113.8"],"ports":[{"port":80},{"port":6379,"nodePort":31379}]},"status":{"loadBalancer":{"ingress":[{"ip":"203.0.113.9"}]}}}`,
			`kubectl -n shop patch service cache -p '{"spec":{"externalIPs":null,"loadBalancerSourceRanges":null,"type":"ClusterIP"}}'`,
			`kubectl -n shop patch service cache --type=json -p '[{"op":"replace","path":"/spec/type","value":"LoadBalancer"},` +
				`{"op":"add","path":"/spec/externalIPs","value":["203.0.113.8"]},{"op":"add","path":"/spec/ports/1/nodePort","value":31379},` +
				`{"op":"add","path":"/spec/externalTrafficPolicy","value":"Local"},{"op":"add","path":"/spec/healthCheckNodePort","value":31000},` +
				`{"op":"add","path":"/spec/loadBalancerSourceRanges","value":["0.0.0.0/0"]},{"op":"add","path":"/spec/loadBalancerClass","value":"example.com/lb"},` +
				`{"op":"add","path":"/spec/allocateLoadBalancerNodePorts","value":false}]'`,
			[]string{"k8s_where_unsure", "k8s_service_closed", "k8s_address_lost"}, []string{"over_ssh", "k8s_own_file"}},
		"chart": {meta + helm + `},"spec":{"type":"NodePort","ports":[{"port":6379,"nodePort":31379}]}}`, "", "", []string{"k8s_change", "k8s_installed"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			found := clusterFindings(t, readCluster(t, "opaque", map[string]string{"services": tc.service}))
			if len(found) != 1 {
				t.Fatalf("%d findings", len(found))
			}
			checkPlan(t, found[0].Remediation, tc.commands, tc.undo, tc.before, tc.after)
		})
	}
}
