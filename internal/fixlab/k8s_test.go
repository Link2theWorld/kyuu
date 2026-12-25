//go:build fixlab

package fixlab

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/k8s"
)

// clusterSetup is one way to run into a problem of a Kubernetes cluster. The setups share a server with k3s, and each
// has a namespace that is called like it.
type clusterSetup struct {
	setup
	// needed says that the program cannot do without what the fix takes away. The commands then have to fail, and to
	// put the old settings back.
	needed bool
	// refused types the commands where they must not work. They have to fail there, and to change nothing.
	refused func(r *run, command string)
}

// Images that a server of the lab holds. The cluster needs the first one for every pod, and the second one for a
// service of the type LoadBalancer.
var clusterImages = []string{"rancher/mirrored-pause:3.10.2", "rancher/klipper-lb:v0.4.18", "nginx:1-alpine", "redis:7-alpine", "alpine:3.20"}

func TestClusterFixes(t *testing.T) {
	for _, sys := range Clusters {
		var h *host
		var started bool
		var release func()
		for _, s := range clusterSetups {
			t.Run(s.template+"/"+s.name+"/"+sys.ID, func(st *testing.T) {
				r := &run{T: st, setup: s.setup, result: Result{Template: s.template, Setup: s.name, About: s.about, System: sys.ID}}
				defer r.finish()
				if h == nil {
					l := openLab(st)
					_, release = lockOneOf("target", targetsAtOnce())
					t.Cleanup(release)
					h = &host{t: st, lab: l, sys: sys}
					h.startCluster(t)
					started = true
				}
				if !started {
					r.fatalf("the cluster did not start")
				}
				r.h, h.t, h.namespace = h, st, s.name
				r.tryInCluster(s)
			})
		}
		if h != nil && (os.Getenv("FIXLAB_KEEP") == "" || !t.Failed()) {
			h.remove()
			release()
		}
	}
}

// startCluster starts a server with k3s, which all setups of t use, and connects kyuu to it with an account that can list
// what it reads.
func (h *host) startCluster(t *testing.T) {
	h.t.Helper()
	h.n = int(hostSeq.Add(1))
	h.name, h.work = fmt.Sprintf("%s-%d", h.lab.id, h.n), fmt.Sprintf("w%d", h.n)
	dir := filepath.Join(h.lab.dir, h.work)
	if err := os.Mkdir(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	args := []string{"run", "-d", "--name", h.name, "--hostname", "node", "--network", wanName, "--privileged", "--cgroupns=private",
		"--security-opt", "seccomp=" + filepath.Join("testdata", "no-sync.json"), "--tmpfs", "/run", "--tmpfs", "/var/run", "--entrypoint", "sh"}
	for _, image := range clusterImages {
		file, err := savedImage(image)
		if err != nil {
			h.t.Fatal(err)
		}
		args = append(args, "-v", file+":/var/lib/rancher/k3s/agent/images/"+filepath.Base(file)+":ro")
	}
	for {
		at, release := lockOneOf("address", 200)
		t.Cleanup(release)
		h.v4 = fmt.Sprintf("203.0.113.%d", 50+at)
		_, err := docker(nil, slices.Concat(args, []string{"--ip", h.v4, h.sys.base, "-c", fmt.Sprintf(`ip route replace default via %s
			exec k3s server --node-ip=%[2]s --tls-san=%[2]s --flannel-iface=eth0 --disable=traefik,metrics-server,coredns,local-storage`, h.lab.via4, h.v4)})...)
		if err == nil {
			break
		}
		h.remove()
		if !strings.Contains(err.Error(), "Address already in use") {
			h.t.Fatal(err)
		}
	}
	h.wait("the cluster to start", 2*time.Minute, func() error {
		_, err := h.tryRoot("kubectl get nodes | grep -qw Ready && kubectl -n default get serviceaccount default")
		return err
	})
	h.docker("cp", "-qL", h.name+":/bin/kubectl", filepath.Join(dir, "kubectl"))
	config := h.root("sed 's|https://127.0.0.1:6443|https://" + h.v4 + ":6443|' /etc/rancher/k3s/k3s.yaml")
	if err := os.WriteFile(filepath.Join(dir, "admin.yaml"), []byte(config), 0o600); err != nil {
		h.t.Fatal(err)
	}
	// The rights are those that a plan of kyuu gives its account.
	h.must(`kubectl create namespace kyuu
		kubectl -n kyuu create serviceaccount kyuu
		kubectl create clusterrole kyuu-list --verb=list --resource=` + k8s.ReadAccess + `
		kubectl create clusterrolebinding kyuu-list --clusterrole=kyuu-list --serviceaccount=kyuu:kyuu
		kubectl -n kyuu create token kyuu --duration=24h > token
		sed -n 's/.*certificate-authority-data: //p' admin.yaml | base64 -d > ca.crt
		cat > kyuu.yaml <<EOF
version: 1
k8s:
  clusters:
    - {id: lab, server_url: 'https://$NODE:6443', service_account_token_path: token, ca_cert_path: ca.crt}
EOF`)
	h.audits = 1 // without kyuu init, which connects servers
}

// must runs a script on the laptop, where kubectl manages the cluster.
func (h *host) must(script string) string {
	h.t.Helper()
	out, err := h.asClusterAdmin(script)
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

// asClusterAdmin runs a script on the laptop. $NS is the namespace of the setup and $NODE the address of the server, and
// "as ACCOUNT …" is kubectl for somebody who holds the token of this service account.
func (h *host) asClusterAdmin(script string) (string, error) {
	return h.tryLaptop(h.clusterShell() + `
		as() {
			token=$(kubectl -n $NS create token $1); shift
			kubectl --kubeconfig=/dev/null --server=https://$NODE:6443 --insecure-skip-tls-verify --token=$token "$@"
		}
		` + script)
}

func (h *host) clusterShell() string {
	return fmt.Sprintf("cd /lab/%[1]s; export PATH=/lab/%[1]s:$PATH KUBECONFIG=/lab/%[1]s/admin.yaml NS=%[2]s NODE=%[3]s", h.work, h.namespace, h.v4)
}

// typeInCluster types a command into a new terminal on the laptop. more is typed before it.
func (h *host) typeInCluster(command string, more ...string) (string, string) {
	h.t.Helper()
	t := h.laptopTerminal()
	for _, c := range append([]string{h.clusterShell()}, more...) {
		if out, status := t.typeCommand(c); status != "0" {
			h.t.Fatalf("exit status %s of\n%s\n%s", status, c, out)
		}
	}
	return t.typeCommand(command)
}

func (r *run) tryInCluster(s clusterSetup) {
	r.at("set up")
	r.h.must("kubectl create namespace $NS")
	defer func() {
		_, _ = r.h.asClusterAdmin("kubectl -n $NS delete -f objects-$NS.yaml --ignore-not-found --wait=false; kubectl delete namespace $NS --wait=false")
	}()
	r.make(r.h)
	r.inCluster(true)

	r.at("find the problem")
	first, ours := r.find()
	plan := ours.Remediation
	if r.withheld != "" {
		i := slices.IndexFunc(plan.Before, func(n core.PlanNote) bool { return n.Code == r.withheld })
		if i < 0 || len(plan.Commands) > 0 {
			r.fatalf("want no commands and the note %s, got %+v", r.withheld, plan)
		}
		r.result.Withheld, r.result.Detail = r.withheld, plan.Before[i].Text
		return
	}
	r.result.Variant, r.result.Commands, r.result.Undo = plan.Variant, plan.Commands, plan.Undo
	if len(plan.Commands) != 1 || plan.Variant != r.variant {
		r.fatalf("want one command of the variant %q, got %+v", r.variant, plan)
	}
	r.result.writtenFor(ours, nil)
	if again := r.result.plan(); !slices.Equal(again.Commands, plan.Commands) {
		r.fatalf("the results do not hold what the commands depend on. They would be\n%s", strings.Join(again.Commands, "\n"))
	}
	r.Logf("commands:\n%s", plan.Commands[0])
	start := r.h.clusterSnapshot()

	if s.refused != nil {
		r.at("run the commands where they must not work")
		s.refused(r, plan.Commands[0])
		r.same(start)
	}

	r.at("run the commands")
	out, status := r.h.typeInCluster(plan.Commands[0])
	r.Logf("exit status %s\n%s", status, out)
	if s.needed {
		if status == "0" {
			r.fatalf("the commands end with success, and the program needs what they take away:\n%s", out)
		}
		r.inCluster(true)
		r.same(start)
		r.result.Detail = "The program needs the right. The commands put it back and fail."
		return
	}
	if status != "0" {
		r.fatalf("exit status %s of\n%s\n%s", status, plan.Commands[0], out)
	}
	r.Logf("changed:\n%s", strings.Join(changes(start, r.h.clusterSnapshot(), nil), "\n"))
	if s.after != nil {
		s.after(r.h, plan)
	}
	r.inCluster(false)
	r.gone(first)

	r.at("restart the server")
	r.h.docker("stop", "-t", "20", r.h.name)
	r.h.docker("start", r.h.name)
	r.h.wait("the cluster after the restart", 2*time.Minute, func() error {
		_, err := r.h.asClusterAdmin("kubectl get --raw /readyz")
		return err
	})
	r.inCluster(false)

	r.at("run the commands again")
	if out, status := r.h.typeInCluster(plan.Commands[0]); status != "0" {
		r.fatalf("exit status %s\n%s", status, out)
	}
	r.inCluster(false)

	r.at("undo")
	for _, c := range plan.Undo {
		if out, status := r.h.typeInCluster(c); status != "0" {
			r.fatalf("exit status %s of\n%s\n%s", status, c, out)
		}
	}
	r.inCluster(true)
	r.same(start)
}

// inCluster waits until the program works, and until the problem is there or gone.
func (r *run) inCluster(problem bool) {
	r.Helper()
	if r.works != nil {
		r.h.wait("the program to work", 2*time.Minute, func() error { return r.works(r.h) })
	}
	if r.attack != nil {
		r.h.wait(fmt.Sprintf("what a stranger can do to be %v", problem), 2*time.Minute, func() error {
			err := r.attack(r.h)
			switch {
			case problem:
				return err
			case err == nil:
				return errors.New("it still does")
			}
			return nil
		})
	}
}

// same checks that the objects in the cluster are those of the start.
func (r *run) same(start []string) {
	r.Helper()
	if diff := changes(start, r.h.clusterSnapshot(), nil); len(diff) > 0 {
		r.fatalf("the objects differ:\n%s", strings.Join(diff, "\n"))
	}
}

func (h *host) clusterSnapshot() []string {
	h.t.Helper()
	return strings.Split(strings.TrimSpace(h.must(`
		kubectl -n $NS get deployments,statefulsets,daemonsets,cronjobs,services -o json | jq -Sc '.items[] | {kind, name: .metadata.name, spec}'
		kubectl get clusterroles,clusterrolebindings -o json | jq -Sc '.items[] | {kind, name: .metadata.name, roleRef, subjects, rules}'`)), "\n")
}

/* ---------- Setups ---------- */

// objects makes what is written in a manifest. $NS and $NODE stand in it as in a script.
func objects(manifest string) func(h *host) {
	return func(h *host) {
		h.must("cat > objects-$NS.yaml <<EOF\n" + manifest + "\nEOF\nkubectl -n $NS apply -f objects-$NS.yaml")
	}
}

// inCluster runs a script of the administrator.
func inCluster(script string) func(h *host) error {
	return func(h *host) error {
		_, err := h.asClusterAdmin(script)
		return err
	}
}

// program is a workload with one container.
func program(kind, container, pod string) string {
	return fmt.Sprintf(`
apiVersion: apps/v1
kind: %s
metadata: {name: app}
spec:
  selector: {matchLabels: {app: app}}
  template:
    metadata: {labels: {app: app}}
    spec: {%scontainers: [{name: app, %s}]}
---
`, kind, pod, container)
}

// clusterService lets the port of the program be reached under a name.
func clusterService(name string, port int, spec string) string {
	return fmt.Sprintf(`
apiVersion: v1
kind: Service
metadata: {name: %s}
spec: {selector: {app: app}, ports: [{port: %d%s}
---
`, name, port, spec)
}

// admins gives accounts the role cluster-admin.
func admins(subjects string) string {
	return `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [` + subjects + `]
---
`
}

func account(name string) string {
	return "\napiVersion: v1\nkind: ServiceAccount\nmetadata: {name: " + name + "}\n---\n"
}

const (
	nginxPod   = "image: nginx:1-alpine"
	redisPod   = "image: redis:7-alpine"
	idlePod    = "image: alpine:3.20, command: [sleep, infinity]"
	privileged = ", securityContext: {privileged: true}"
	// mountingPod ends after five seconds when it may not mount.
	mountingPod = `image: alpine:3.20, command: [sh, -c, "sleep 5; mount -t tmpfs none /mnt || exit 1; touch /mnt/ready; exec sleep infinity"]`

	webAnswers   = "kubectl get --raw /api/v1/namespaces/$NS/services/web:80/proxy/ | grep -q nginx"
	redisAnswers = `kubectl -n $NS exec deployment/app -- sh -c 'timeout 5 redis-cli -h "$CACHE_SERVICE_HOST" ping' | grep -q PONG`
)

// mounts does what only a program with control of its node can do.
func mounts(kind string) func(h *host) error {
	return inCluster("kubectl -n $NS exec " + kind + "/app -- mount -t tmpfs none /tmp")
}

// typedBy lets somebody else type the commands: the holder of the token of a service account.
func typedBy(account string) func(r *run, command string) {
	return func(r *run, command string) {
		r.h.must(`cat > other.yaml <<EOF
apiVersion: v1
kind: Config
clusters: [{name: lab, cluster: {server: 'https://$NODE:6443', insecure-skip-tls-verify: true}}]
users: [{name: other, user: {token: $(kubectl -n $NS create token ` + account + `)}}]
contexts: [{name: lab, context: {cluster: lab, user: other}}]
current-context: lab
EOF`)
		out, status := r.h.typeInCluster(command, "export KUBECONFIG=$PWD/other.yaml")
		r.Logf("exit status %s\n%s", status, out)
		if status == "0" {
			r.fatalf("%s may run the commands:\n%s", account, out)
		}
	}
}

// onAnotherCluster types the commands where kubectl is set to a cluster that is not the audited one.
func onAnotherCluster(r *run, command string) {
	uid := strings.TrimSpace(r.h.must("kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'"))
	if !strings.Contains(command, uid) {
		r.fatalf("the commands do not name the cluster %s", uid)
	}
	out, status := r.h.typeInCluster(strings.ReplaceAll(command, uid, "00000000-0000-0000-0000-000000000000"))
	r.Logf("exit status %s\n%s", status, out)
	if status == "0" {
		r.fatalf("the commands run on another cluster:\n%s", out)
	}
}

var clusterSetups = []clusterSetup{
	{setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "deployment", about: "Deployment, privileged: true", rule: k8s.RuleK8sPrivilegedPod, asset: "deployment:deployment:app", variant: "rollout",
		make:   objects(clusterService("web", 80, "}]") + program("Deployment", nginxPod+privileged, "")),
		attack: mounts("deployment"), works: inCluster(webAnswers),
	}, refused: onAnotherCluster},
	{setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "statefulset", about: "StatefulSet, privileged: true", rule: k8s.RuleK8sPrivilegedPod, asset: "statefulset:statefulset:app", variant: "rollout",
		make:   objects(program("StatefulSet", redisPod+privileged, "")),
		attack: mounts("statefulset"), works: inCluster("kubectl -n $NS exec statefulset/app -- redis-cli ping | grep -q PONG"),
	}},
	{setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "daemonset", about: "DaemonSet, privileged: true", rule: k8s.RuleK8sPrivilegedPod, asset: "daemonset:daemonset:app", variant: "rollout",
		make:   objects(clusterService("web", 80, "}]") + program("DaemonSet", nginxPod+privileged, "")),
		attack: mounts("daemonset"), works: inCluster(webAnswers),
	}},
	{setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "cronjob", about: "CronJob, privileged: true", rule: k8s.RuleK8sPrivilegedPod, asset: "cronjob:cronjob:app", variant: "next run",
		make: objects(`
apiVersion: batch/v1
kind: CronJob
metadata: {name: app}
spec:
  schedule: "0 3 * * *"
  jobTemplate: {spec: {backoffLimit: 0, template: {spec: {restartPolicy: Never, containers: [{name: app, image: "alpine:3.20", command: [sh, -c, "mount -t tmpfs none /mnt"]` + privileged + `}]}}}}
`),
		// Each run of the job by hand has another name.
		attack: inCluster(`job=run-$(date +%s%N)
			kubectl -n $NS create job --from=cronjob/app $job >&2
			until kubectl -n $NS get job $job -o jsonpath='{.status.succeeded}{.status.failed}' | grep -q 1; do sleep 1; done
			kubectl -n $NS get job $job -o jsonpath='{.status.succeeded}' | grep -q 1`),
	}},
	{needed: true, setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "needed", about: "Deployment that cannot do without it", rule: k8s.RuleK8sPrivilegedPod, asset: "needed:deployment:app", variant: "rollout",
		make:  objects(program("Deployment", mountingPod+privileged, "")),
		works: inCluster("kubectl -n $NS exec deployment/app -- test -e /mnt/ready"),
	}},
	{needed: true, setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "needed-statefulset", about: "StatefulSet that cannot do without it", rule: k8s.RuleK8sPrivilegedPod, asset: "needed-statefulset:statefulset:app", variant: "rollout",
		make:  objects(program("StatefulSet", mountingPod+privileged, "")),
		works: inCluster("kubectl -n $NS exec statefulset/app -- test -e /mnt/ready"),
	}},
	{needed: true, setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "needed-daemonset", about: "DaemonSet that cannot do without it", rule: k8s.RuleK8sPrivilegedPod, asset: "needed-daemonset:daemonset:app", variant: "rollout",
		make:  objects(program("DaemonSet", mountingPod+privileged, "")),
		works: inCluster("kubectl -n $NS exec daemonset/app -- test -e /mnt/ready"),
	}},
	{setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "device", about: "Deployment with a device of the node", rule: k8s.RuleK8sPrivilegedPod, asset: "device:deployment:app", withheld: "k8s_devices",
		make: objects(program("Deployment", idlePod+privileged+", volumeMounts: [{name: tun, mountPath: /dev/net/tun}]", "volumes: [{name: tun, hostPath: {path: /dev/net/tun}}], ")),
	}},
	{setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "helm", about: "Deployment with the marks of a Helm release", rule: k8s.RuleK8sPrivilegedPod, asset: "helm:deployment:app", withheld: "k8s_change",
		make: objects(strings.Replace(program("Deployment", nginxPod+privileged, ""), "{name: app}", "{name: app, annotations: {meta.helm.sh/release-name: shop}}", 1)),
	}},
	{setup: setup{
		template: k8s.TemplateK8sPodLeastPrivilege, name: "pod", about: "Pod of its own", rule: k8s.RuleK8sPrivilegedPod, asset: "pod:pod:app", withheld: "k8s_pod_alone",
		make: objects("\napiVersion: v1\nkind: Pod\nmetadata: {name: app}\nspec: {containers: [{name: app, " + nginxPod + privileged + "}]}\n"),
	}},

	{setup: setup{
		template: k8s.TemplateK8sRemoveHostPath, name: "settings", about: "Deployment that can write to /etc of the node", rule: k8s.RuleK8sSensitiveHostPath, asset: "settings:deployment:app", variant: "rollout",
		make:   objects(program("Deployment", idlePod+", volumeMounts: [{name: etc, mountPath: /node}]", "volumes: [{name: etc, hostPath: {path: /etc}}], ")),
		attack: inCluster("kubectl -n $NS exec deployment/app -- touch /node/passwd"), works: inCluster("kubectl -n $NS exec deployment/app -- cat /node/passwd"),
	}},
	{setup: setup{
		template: k8s.TemplateK8sRemoveHostPath, name: "socket", about: "Deployment with the socket of containerd", rule: k8s.RuleK8sSensitiveHostPath, asset: "socket:deployment:app", withheld: "k8s_hands_over",
		make: objects(program("Deployment", idlePod+", volumeMounts: [{name: sock, mountPath: /node.sock}]", "volumes: [{name: sock, hostPath: {path: /run/k3s/containerd/containerd.sock}}], ")),
	}},
	{setup: setup{
		template: k8s.TemplateK8sRemoveHostPath, name: "disk", about: "DaemonSet that reads the whole disk", rule: k8s.RuleK8sSensitiveHostPath, asset: "disk:daemonset:app", withheld: "k8s_hands_over",
		make: objects(program("DaemonSet", idlePod+", volumeMounts: [{name: disk, mountPath: /node, readOnly: true}]", "volumes: [{name: disk, hostPath: {path: /}}], ")),
	}},

	{setup: setup{
		template: k8s.TemplateK8sIsolateHostNS, name: "hostpid", about: "Deployment, hostPID: true", rule: k8s.RuleK8sHostNamespace, asset: "hostpid:deployment:app", variant: "rollout",
		make:   objects(clusterService("web", 80, "}]") + program("Deployment", nginxPod, "hostPID: true, ")),
		attack: inCluster("kubectl -n $NS exec deployment/app -- cat /proc/1/cmdline | grep -qa k3s"), works: inCluster(webAnswers),
	}},

	{setup: setup{
		template: k8s.TemplateK8sDropCapabilities, name: "capabilities", about: "Deployment with NET_ADMIN and SYS_ADMIN", rule: k8s.RuleK8sDangerousCapabilities, asset: "capabilities:deployment:app", variant: "rollout",
		make:   objects(program("Deployment", idlePod+", securityContext: {capabilities: {add: [NET_ADMIN, SYS_ADMIN]}}", "")),
		attack: mounts("deployment"), works: inCluster("kubectl -n $NS exec deployment/app -- ip link set lo mtu 1400"),
	}},

	{refused: typedBy("visitor"), setup: setup{
		template: k8s.TemplateK8sRestrictRBAC, name: "everyone", about: "Everybody who signs in manages the cluster", rule: k8s.RuleK8sClusterOpen, asset: "everyone", variant: "everyone",
		make:   objects(account("visitor") + admins("{kind: User, name: alice@example.com, apiGroup: rbac.authorization.k8s.io}, {kind: Group, name: 'system:authenticated', apiGroup: rbac.authorization.k8s.io}")),
		attack: inCluster("as visitor get secrets -A"),
	}},
	{refused: typedBy("deployer"), setup: setup{
		template: k8s.TemplateK8sRestrictRBAC, name: "account", about: "Account of a program manages the cluster", rule: k8s.RuleK8sClusterAdminBinding, asset: "account", variant: "account",
		make:   objects(account("deployer") + admins("{kind: ServiceAccount, name: deployer, namespace: $NS}") + program("Deployment", idlePod, "serviceAccountName: deployer, ")),
		attack: inCluster("as deployer get secrets -A"),
		after: func(h *host, plan core.RemediationPlan) {
			i := slices.IndexFunc(plan.After, func(n core.PlanNote) bool { return n.Code == "k8s_account_edit" })
			h.must(plan.After[i].Args["command"] + "\nas deployer -n $NS get pods")
		},
	}},
	{setup: setup{
		template: k8s.TemplateK8sRestrictRBAC, name: "own-account", about: "The account that KYUU reads with manages the cluster", rule: k8s.RuleK8sClusterAdminBinding, asset: "own-account", variant: "kyuu",
		make: func(h *host) {
			objects(account("reader") + admins("{kind: ServiceAccount, name: reader, namespace: $NS}"))(h)
			h.must("cp token token.list; kubectl -n $NS create token reader --duration=24h > token")
			h.t.Cleanup(func() { h.must("cp token.list token") })
		},
		attack: inCluster(`test "$(as reader auth can-i '*' '*')" = yes`),
	}},

	{setup: setup{
		template: k8s.TemplateK8sIsolateMgmtService, name: "nodeport", about: "Redis, type: NodePort", rule: k8s.RuleK8sExposedMgmtService, asset: "nodeport:svc:cache", variant: "NodePort",
		make:   objects(clusterService("cache", 6379, ", nodePort: 30379}], type: NodePort") + program("Deployment", redisPod, "")),
		attack: inCluster("timeout 5 redis-cli -h $NODE -p 30379 ping | grep -q PONG"), works: inCluster(redisAnswers), after: forwarded,
	}},
	{setup: setup{
		template: k8s.TemplateK8sIsolateMgmtService, name: "loadbalancer", about: "Redis, type: LoadBalancer", rule: k8s.RuleK8sExposedMgmtService, asset: "loadbalancer:svc:cache", variant: "LoadBalancer",
		make:   objects(clusterService("cache", 6379, "}], type: LoadBalancer, externalTrafficPolicy: Local, loadBalancerSourceRanges: [0.0.0.0/0]") + program("Deployment", redisPod, "")),
		attack: inCluster("timeout 5 redis-cli -h $NODE -p 6379 ping | grep -q PONG"), works: inCluster(redisAnswers), after: forwarded,
	}},
	{setup: setup{
		template: k8s.TemplateK8sIsolateMgmtService, name: "externalip", about: "Redis, externalIPs with a public address", rule: k8s.RuleK8sExposedMgmtService, asset: "externalip:svc:cache", variant: "ClusterIP",
		make:   objects(clusterService("cache", 6379, "}], externalIPs: [$NODE]") + program("Deployment", redisPod, "")),
		attack: inCluster("timeout 5 redis-cli -h $NODE -p 6379 ping | grep -q PONG"), works: inCluster(redisAnswers), after: forwarded,
	}},
}

// forwarded uses the service the way the notes of the plan say.
func forwarded(h *host, plan core.RemediationPlan) {
	i := slices.IndexFunc(plan.After, func(n core.PlanNote) bool { return n.Code == "over_ssh" })
	h.must(plan.After[i].Args["command"] + ` >&2 &
		trap "kill $!" EXIT
		sleep 3
		redis-cli -h 127.0.0.1 -p 6379 ping | grep -q PONG`)
}
