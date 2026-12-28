package k8s_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// readCluster returns the facts of a cluster whose API gives these answers. Items go into a list by themselves.
func readCluster(t *testing.T, token string, answers map[string]string) []core.Fact {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := answers[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]
		if !strings.HasPrefix(body, "{\"gitVersion") {
			body = `{"items":[` + body + `]}`
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	facts, err := k8s.NewCollector(k8s.CollectorConfig{ClusterID: "one", ServerURL: srv.URL, ServiceAccountTokenPath: file}).
		Collect(context.Background(), core.TargetConfig{ID: "one"})
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// clusterFindings returns what the rules say about the facts, with the plans.
func clusterFindings(t *testing.T, facts []core.Fact) []core.Finding {
	t.Helper()
	reg := core.NewRegistry()
	if err := k8s.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	var out []core.Finding
	for _, r := range reg.Rules() {
		found, err := r.Evaluate(context.Background(), core.NewEvalContext(facts, nil, time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, found...)
	}
	return remediation.AttachRemediations(reg, out, facts)
}

func binding(name, meta, subjects string) string {
	return `{"metadata":{"name":"` + name + `"` + meta + `},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[` + subjects + `]}`
}

const (
	everyoneGroup = `{"kind":"Group","name":"system:authenticated"}`
	alice         = `{"kind":"User","name":"alice@example.com"}`
	deployer      = `{"kind":"ServiceAccount","name":"deployer","namespace":"ci"}`
)

// Whoever a binding names as a person or a group is an administrator of the cluster. Accounts of programs, and groups
// that everybody is in, are not.
func TestWhoCanManageTheCluster(t *testing.T) {
	for name, tc := range map[string]struct {
		roles, binding string
		want           string
	}{
		"anonymous, from an answer that many copy": {
			binding: binding("cluster-system-anonymous", "", `{"kind":"User","name":"system:anonymous"}`),
			want:    "CRITICAL k8s.cluster_open_to_everyone Anyone who reaches the cluster can manage the whole cluster · cluster-system-anonymous",
		},
		"everybody who signs in": {
			binding: binding("easy", "", alice+","+everyoneGroup),
			want:    "CRITICAL k8s.cluster_open_to_everyone Every account can manage the whole cluster · easy",
		},
		"all programs of a namespace": {
			binding: binding("apps", "", `{"kind":"Group","name":"system:serviceaccounts:apps"}`),
			want:    "CRITICAL k8s.cluster_open_to_everyone Every program in the namespace apps can manage the whole cluster · apps",
		},
		"the name of a part of Kubernetes, as intruders use it": {
			binding: binding("system:controller:kube-controller", "", `{"kind":"ServiceAccount","name":"kube-controller","namespace":"kube-system"}`),
			want:    "HIGH k8s.cluster_admin_binding Service account kube-system/kube-controller can manage the whole cluster · system:controller:kube-controller",
		},
		"added to the binding that Kubernetes brings": {
			binding: binding("cluster-admin", `,"labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}`, `{"kind":"Group","name":"system:masters"},`+deployer),
			want:    "HIGH k8s.cluster_admin_binding Service account ci/deployer can manage the whole cluster · cluster-admin",
		},
		"an account written as a user": {
			binding: binding("deploy", "", `{"kind":"User","name":"system:serviceaccount:ci:deployer"}`),
			want:    "HIGH k8s.cluster_admin_binding Service account ci/deployer can manage the whole cluster · deploy",
		},
		"the account of what names none": {
			binding: binding("apps-admin", "", `{"kind":"ServiceAccount","name":"default","namespace":"apps"}`),
			want:    "CRITICAL k8s.cluster_admin_binding Service account apps/default can manage the whole cluster · apps-admin",
		},
		"a program from a chart": {
			binding: binding("velero", `,"annotations":{"meta.helm.sh/release-name":"velero"}`, `{"kind":"ServiceAccount","name":"velero-server","namespace":"velero"}`),
			want:    "MEDIUM k8s.cluster_admin_binding Service account velero/velero-server can manage the whole cluster · velero",
		},
		"a person": {binding: binding("alice", "", alice)},
		"a team":   {binding: binding("kubeadm:cluster-admins", "", `{"kind":"Group","name":"kubeadm:cluster-admins"}`)},
		"the program of k3s that installs charts": {
			binding: binding("helm-apps-minio", `,"annotations":{"objectset.rio.cattle.io/owner-gvk":"helm.cattle.io/v1, Kind=HelmChart","objectset.rio.cattle.io/owner-name":"minio"}`,
				`{"kind":"ServiceAccount","name":"helm-minio","namespace":"apps"}`),
		},
		"a part that the cloud provider brings": {
			binding: binding("storage-version-migration", `,"labels":{"addonmanager.kubernetes.io/mode":"Reconcile"}`, `{"kind":"ServiceAccount","name":"migrator","namespace":"kube-system"}`),
		},
		"everything of one kind of object": {
			roles:   `{"metadata":{"name":"rollouts"},"rules":[{"apiGroups":["argoproj.io"],"resources":["*"],"verbs":["*"]}]}`,
			binding: strings.Replace(binding("rollouts", "", deployer), "cluster-admin", "rollouts", 1),
		},
		"everything about one secret": {
			roles:   `{"metadata":{"name":"rotate"},"rules":[{"apiGroups":[""],"resources":["secrets"],"resourceNames":["web-tls"],"verbs":["*"]}]}`,
			binding: strings.Replace(binding("rotate", "", deployer), "cluster-admin", "rotate", 1),
		},
		"another role with all rights": {
			roles:   `{"metadata":{"name":"superuser"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}`,
			binding: strings.Replace(binding("deploy", "", deployer), "cluster-admin", "superuser", 1),
			want:    "HIGH k8s.cluster_admin_binding Service account ci/deployer can manage the whole cluster · deploy",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, f := range clusterFindings(t, readCluster(t, "opaque", map[string]string{"clusterroles": tc.roles, "clusterrolebindings": tc.binding})) {
				got = append(got, string(f.Severity)+" "+f.RuleID+" "+f.Title)
			}
			if strings.Join(got, "; ") != tc.want {
				t.Errorf("found %q, want %q", got, tc.want)
			}
		})
	}
}

// The commands stop before they take the access of whoever runs them, leave the others in the binding alone, and can be
// taken back.
func TestClusterRightsAreTakenBack(t *testing.T) {
	const deployment = `{"metadata":{"name":"runner","namespace":"ci"},"spec":{"template":{"spec":{"serviceAccountName":"deployer"}}}}`
	token := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"system:serviceaccount:ci:deployer"}`)) + ".x"
	for name, tc := range map[string]struct {
		token         string
		answers       map[string]string
		commands      string
		before, after []string
	}{
		"everyone": {
			answers: map[string]string{"clusterrolebindings": binding("easy", "", alice+","+everyoneGroup) + "," +
				binding("team", "", `{"kind":"Group","name":"on call"}`)},
			commands: `kubectl auth whoami -o jsonpath='{.status.userInfo.username}{"\n"}{range .status.userInfo.groups[*]}{@}{"\n"}{end}' | grep -qxF -e system:masters -e alice@example.com -e 'on call' || { kubectl auth whoami; false; } &&
  kubectl patch clusterrolebinding easy --type=merge -p '{"subjects":[{"kind":"User","name":"alice@example.com"}]}'`,
			before: []string{"k8s_everyone", "k8s_where_unsure", "k8s_own_access"},
		},
		"used by nothing in the cluster": {
			answers: map[string]string{"clusterrolebindings": binding("deploy", "", deployer)},
			commands: `kubectl auth whoami -o jsonpath='{.status.userInfo.username}' | grep -qvxF -e system:serviceaccount:ci:deployer || { kubectl auth whoami; false; } &&
  kubectl patch clusterrolebinding deploy --type=merge -p '{"subjects":[]}'`,
			before: []string{"k8s_account_unused", "k8s_where_unsure", "k8s_own_access"},
		},
		"used by a program": {
			answers: map[string]string{"clusterrolebindings": binding("deploy", "", deployer), "deployments": deployment},
			commands: `kubectl auth whoami -o jsonpath='{.status.userInfo.username}' | grep -qvxF -e system:serviceaccount:ci:deployer || { kubectl auth whoami; false; } &&
  kubectl patch clusterrolebinding deploy --type=merge -p '{"subjects":[]}'`,
			before: []string{"k8s_account_used", "k8s_where_unsure", "k8s_own_access"},
			after:  []string{"lost_rights", "k8s_account_edit"},
		},
		"from a chart": {
			answers: map[string]string{"clusterrolebindings": binding("deploy", `,"annotations":{"meta.helm.sh/release-name":"runner"}`, deployer), "deployments": deployment},
			before:  []string{"k8s_account_used", "k8s_installed"},
		},
		"the account of KYUU": {
			token:   token,
			answers: map[string]string{"clusterrolebindings": binding("deploy", "", deployer)},
			commands: `kubectl auth whoami -o jsonpath='{.status.userInfo.username}' | grep -qvxF -e system:serviceaccount:ci:deployer || { kubectl auth whoami; false; } &&
  kubectl create clusterrole kyuu-read --verb=list --resource=… --dry-run=client -o yaml | kubectl apply -f - &&
  kubectl create clusterrolebinding kyuu-read --clusterrole=kyuu-read --serviceaccount=ci:deployer --dry-run=client -o yaml | kubectl apply -f - &&
  kubectl patch clusterrolebinding deploy --type=merge -p '{"subjects":[]}'`,
			before: []string{"k8s_account_unused", "k8s_kyuu_reads", "k8s_where_unsure", "k8s_own_access"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.token == "" {
				tc.token = "opaque"
			}
			plan := clusterFindings(t, readCluster(t, tc.token, tc.answers))[0].Remediation
			commands := regexp.MustCompile(`--resource=\S+`).ReplaceAllString(strings.Join(plan.Commands, "\n"), "--resource=…")
			if commands != tc.commands {
				t.Errorf("commands\n%s\nwant\n%s", commands, tc.commands)
			}
			if got := codes(plan.Before); !slices.Equal(got, tc.before) {
				t.Errorf("before: %v, want %v", got, tc.before)
			}
			if got := codes(plan.After); !slices.Equal(got, tc.after) {
				t.Errorf("after: %v, want %v", got, tc.after)
			}
			if (len(plan.Undo) > 0) != (tc.commands != "") {
				t.Errorf("undo: %q", plan.Undo)
			}
		})
	}
}

func codes(notes []core.PlanNote) []string {
	var out []string
	for _, n := range notes {
		out = append(out, n.Code)
	}
	return out
}

// The right to read that the commands give KYUU, and that the documentation names, covers all that it asks the cluster for.
func TestReadAccessCoversTheCollector(t *testing.T) {
	asked := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]] = true
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("opaque"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := k8s.NewCollector(k8s.CollectorConfig{ServerURL: srv.URL, ServiceAccountTokenPath: file}).Collect(context.Background(), core.TargetConfig{ID: "one"}); err != nil {
		t.Fatal(err)
	}
	delete(asked, "version") // open to every account
	for _, resource := range strings.Split(k8s.ReadAccess, ",") {
		name, _, _ := strings.Cut(resource, ".")
		if !asked[name] {
			t.Errorf("the right to list %s is not needed", name)
		}
		delete(asked, name)
	}
	if len(asked) > 0 {
		t.Errorf("no right to list %v", asked)
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "ARCHITECTURE.md"))
	if err != nil || !strings.Contains(string(doc), "--resource="+k8s.ReadAccess+"\n") {
		t.Errorf("docs/ARCHITECTURE.md does not name these rights (%v)", err)
	}
}
