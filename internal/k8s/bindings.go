package k8s

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// subject is who a role is given to.
type subject struct{ Kind, Namespace, Name string }

func parseSubject(s string) subject {
	kind, name, _ := strings.Cut(s, ":")
	if kind != "ServiceAccount" {
		return subject{Kind: kind, Name: name}
	}
	ns, name, _ := strings.Cut(name, "/")
	return subject{kind, ns, name}
}

func (s subject) String() string {
	if s.Kind == "ServiceAccount" {
		return s.Kind + ":" + s.Namespace + "/" + s.Name
	}
	return s.Kind + ":" + s.Name
}

const accountUser = "system:serviceaccount:"

// signedIn is the name of the user or group behind the subject, as the cluster knows it.
func (s subject) signedIn() string {
	if s.Kind == "ServiceAccount" {
		return accountUser + s.Namespace + ":" + s.Name
	}
	return s.Name
}

// account returns the service account of the subject as "namespace/name", or nothing for people and groups.
func (s subject) account() string {
	name, found := strings.CutPrefix(s.signedIn(), accountUser)
	if !found {
		return ""
	}
	return strings.Replace(name, ":", "/", 1)
}

// everyone says who all belongs to a group that nobody is added to by name, or nothing for the others.
func (s subject) everyone() string {
	switch {
	case s.Kind == "User" && s.Name == "system:anonymous", s.Kind == "Group" && s.Name == "system:unauthenticated":
		return "Anyone who reaches the cluster"
	case s.Kind != "Group":
		return ""
	case s.Name == "system:authenticated":
		return "Every account"
	case s.Name == "system:serviceaccounts":
		return "Every program in the cluster"
	}
	if ns, found := strings.CutPrefix(s.Name, "system:serviceaccounts:"); found && !IsSystemNamespace(ns) {
		return "Every program in the namespace " + ns
	}
	return ""
}

// clusterBinding is a binding that gives everything in the cluster.
type clusterBinding struct {
	fact     core.Fact
	subjects []subject
}

func (b clusterBinding) name() string { return strVal(b.fact.Data, "name") }

func clusterBindings(eval core.EvalContext) []clusterBinding {
	var out []clusterBinding
	for _, f := range eval.FactsOfKind(FactKindK8sClusterRoleBinding) {
		admin, _ := boolVal(f.Data, "is_cluster_admin")
		full, _ := boolVal(f.Data, "has_wildcard_permissions")
		if !admin && !full {
			continue
		}
		b := clusterBinding{fact: f}
		for _, s := range strSliceVal(f.Data, "subjects") {
			b.subjects = append(b.subjects, parseSubject(s))
		}
		out = append(out, b)
	}
	return out
}

// split takes the subjects that take returns true for out of the binding.
func (b clusterBinding) split(take func(subject) bool) (taken, rest []subject) {
	for _, s := range b.subjects {
		if take(s) {
			taken = append(taken, s)
		} else {
			rest = append(rest, s)
		}
	}
	return taken, rest
}

// evaluateOpenCluster reports what lets people or programs that nobody named manage the whole cluster.
func evaluateOpenCluster(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, b := range clusterBindings(eval) {
		open, rest := b.split(func(s subject) bool { return s.everyone() != "" })
		if len(open) == 0 {
			continue
		}
		f := b.finding(eval, open, rest, nil)
		f.RuleID, f.Severity = RuleK8sClusterOpen, core.RiskCritical
		f.Title = fmt.Sprintf("%s can manage the whole cluster · %s", open[0].everyone(), b.name())
		findings = append(findings, f)
	}
	sortFindings(findings)
	return findings, nil
}

// evaluateClusterAdminBindings reports the accounts of programs that can manage the whole cluster: whoever gets into
// one of the programs has the cluster. People and groups that somebody named are its administrators.
func evaluateClusterAdminBindings(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, b := range clusterBindings(eval) {
		if of, _ := boolVal(b.fact.Data, "of_cluster"); of {
			continue
		}
		accounts, rest := b.split(func(s subject) bool { return s.account() != "" })
		if len(accounts) == 0 {
			continue
		}
		names := accountNames(accounts)
		users := accountUsers(eval, strVal(b.fact.Data, "cluster"), names)
		own := strVal(b.fact.Data, "collector_account")
		f := b.finding(eval, accounts, rest, map[string]any{
			"account":      strings.Join(names, ", "),
			"used_by":      users,
			"read_by_kyuu": own != "" && slices.Contains(names, own),
		})
		f.RuleID, f.Severity = RuleK8sClusterAdminBinding, core.RiskHigh
		switch {
		case slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(n, "/default") }):
			f.Severity = core.RiskCritical // whatever runs without an account of its own has it
		case strVal(b.fact.Data, "installed_by") != "":
			f.Severity = core.RiskMedium // the program came with it
		}
		f.Title = fmt.Sprintf("Service account %s can manage the whole cluster · %s", strings.Join(names, ", "), b.name())
		if len(users) > 0 {
			f.Explanation += " These run with the account: " + strings.Join(users, ", ") + "."
		}
		findings = append(findings, f)
	}
	sortFindings(findings)
	return findings, nil
}

// finding describes the binding with the subjects that lose it and those that keep it.
func (b clusterBinding) finding(eval core.EvalContext, taken, rest []subject, more map[string]any) core.Finding {
	cluster, now := strVal(b.fact.Data, "cluster"), evalNow(eval)
	f := core.Finding{
		Module: ModuleK8sIdentity,
		Impact: core.ImpactRootOrEscape,
		Asset: core.Asset{
			Type:     "k8s_rbac",
			ID:       fmt.Sprintf("k8s:%s:clusterrolebinding:%s", cluster, b.name()),
			Name:     b.name(),
			Host:     b.fact.TargetID,
			Location: "clusterrolebinding/" + b.name(),
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"k8s_api"}},
		Remediation:  core.RemediationPlan{TemplateID: TemplateK8sRestrictRBAC},
		Explanation: fmt.Sprintf("ClusterRoleBinding %s gives the role %s to %s.", b.name(), strVal(b.fact.Data, "role_name"),
			strings.Join(subjectNames(taken), ", ")),
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	evidence := map[string]any{
		"cluster":         cluster,
		"cluster_version": b.fact.Data["cluster_version"],
		"cluster_uid":     b.fact.Data["cluster_uid"],
		"binding_name":    b.name(),
		"role_name":       b.fact.Data["role_name"],
		"subjects":        subjectNames(taken),
		"other_subjects":  subjectNames(rest),
		"other_admins":    administrators(eval, cluster, rest),
		"installed_by":    b.fact.Data["installed_by"],
		"installed_from":  b.fact.Data["installed_from"],
	}
	maps.Copy(evidence, more)
	f.SetEvidence(evidence)
	f.EnsureFingerprint(b.name() + ":" + strings.Join(subjectNames(taken), ","))
	return f
}

// administrators returns the users and groups that manage the cluster also when a binding is reduced to rest.
func administrators(eval core.EvalContext, cluster string, rest []subject) []string {
	out := []string{"system:masters"} // whose requests no role decides on
	for _, b := range clusterBindings(eval) {
		if strVal(b.fact.Data, "cluster") != cluster {
			continue
		}
		rest = append(rest, b.subjects...)
	}
	for _, s := range rest {
		if s.account() == "" && s.everyone() == "" && !slices.Contains(out, s.Name) {
			out = append(out, s.Name)
		}
	}
	return out
}

// accountUsers returns what runs with one of the accounts.
func accountUsers(eval core.EvalContext, cluster string, accounts []string) []string {
	var out []string
	uses := func(f core.Fact, kind, name string) {
		account := defaultNamespace(strVal(f.Data, "namespace")) + "/" + strVal(f.Data, "service_account")
		if who := kind + " " + name; strVal(f.Data, "cluster") == cluster && slices.Contains(accounts, account) && !slices.Contains(out, who) {
			out = append(out, who)
		}
	}
	for _, f := range eval.FactsOfKind(FactKindK8sWorkload) {
		uses(f, strVal(f.Data, "kind"), strVal(f.Data, "name"))
	}
	for _, f := range eval.FactsOfKind(FactKindK8sPod) {
		if owner := strVal(f.Data, "workload_name"); owner != "" {
			uses(f, strVal(f.Data, "workload_kind"), owner)
		} else {
			uses(f, "Pod", strVal(f.Data, "name"))
		}
	}
	slices.Sort(out)
	return out
}

func accountNames(subjects []subject) []string {
	names := make([]string, len(subjects))
	for i, s := range subjects {
		names[i] = s.account()
	}
	return names
}

func subjectNames(subjects []subject) []string {
	names := make([]string, len(subjects))
	for i, s := range subjects {
		names[i] = s.String()
	}
	return names
}

// ReadAccess lists what the collector asks the cluster for.
const ReadAccess = "namespaces,pods,services,secrets,deployments.apps,daemonsets.apps,statefulsets.apps,jobs.batch,cronjobs.batch," +
	"ingresses.networking.k8s.io,clusterroles.rbac.authorization.k8s.io,clusterrolebindings.rbac.authorization.k8s.io"

// writeRestrictBinding takes subjects out of a binding. The binding stays, so that they can be put back as they were.
func writeRestrictBinding(f core.Finding) core.RemediationPlan {
	name, accounts := strVal(f.Evidence, "binding_name"), strVal(f.Evidence, "account")
	taken, rest := subjectsOf(f, "subjects"), subjectsOf(f, "other_subjects")
	users := strings.Join(strSliceVal(f.Evidence, "used_by"), ", ")
	uid := strVal(f.Evidence, "cluster_uid")
	var plan core.RemediationPlan
	var steps, back []string
	switch {
	case accounts == "":
		plan.Variant = "everyone"
		plan.Before = append(plan.Before, remediation.Note("k8s_everyone"))
		// Everybody is in the group, so whoever runs this has to be an administrator without it.
		steps = append(steps, whoRuns(`{.status.userInfo.username}{"\n"}{range .status.userInfo.groups[*]}{@}{"\n"}{end}`, "-qxF", strSliceVal(f.Evidence, "other_admins")))
	case users != "":
		plan.Before = append(plan.Before, remediation.Note("k8s_account_used", "account", accounts, "names", users))
	default:
		plan.Before = append(plan.Before, remediation.Note("k8s_account_unused", "account", accounts))
	}
	if tool := strVal(f.Evidence, "installed_by"); tool != "" {
		installed := remediation.Note("k8s_installed", "name", name, "tool", tool, "source", strVal(f.Evidence, "installed_from"))
		if accounts != "" {
			plan.Before = append(plan.Before, installed)
			return plan
		}
		plan.After = append(plan.After, installed)
	}
	if accounts != "" {
		plan.Variant = "account"
		names := make([]string, len(taken))
		for i, s := range taken {
			names[i] = s.signedIn()
		}
		steps = append(steps, whoRuns("{.status.userInfo.username}", "-qvxF", names))
	}
	if own, _ := boolVal(f.Evidence, "read_by_kyuu"); own {
		plan.Variant = "kyuu"
		plan.Before = append(plan.Before, remediation.Note("k8s_kyuu_reads", "account", accounts))
		role := "kubectl create clusterrole kyuu-read --verb=list --resource=" + ReadAccess
		grant := "kubectl create clusterrolebinding kyuu-read --clusterrole=kyuu-read"
		for _, s := range taken {
			grant += " --serviceaccount=" + strings.Replace(s.account(), "/", ":", 1)
		}
		const apply = " --dry-run=client -o yaml | kubectl apply -f -"
		steps = append(steps, role+apply, grant+apply)
		back = []string{"kubectl delete clusterrolebinding,clusterrole kyuu-read --ignore-not-found"}
	}
	plan.Before = append(plan.Before, where(strVal(f.Evidence, "cluster"), uid), remediation.Note("k8s_own_access"))
	plan.Commands = inCluster(uid, append(steps, bindTo(name, rest))...)
	plan.Undo = append([]string{bindTo(name, slices.Concat(rest, taken))}, back...)
	if users != "" {
		plan.After = append(plan.After, remediation.Note("lost_rights", "names", users))
		if ns, account, _ := strings.Cut(accounts, "/"); len(taken) == 1 {
			plan.After = append(plan.After, remediation.Note("k8s_account_edit", "namespace", ns, "command",
				fmt.Sprintf("kubectl -n %s create rolebinding %s-edit --clusterrole=edit --serviceaccount=%[1]s:%[2]s", ns, account)))
		}
	}
	return plan
}

// whoRuns returns a check that stops the commands, and shows who runs them, when grep finds no name that it accepts
// in what the cluster says about that person.
func whoRuns(fields, grep string, names []string) string {
	check := "kubectl auth whoami -o jsonpath='" + fields + "' | grep " + grep
	for _, n := range names {
		check += " -e " + remediation.Quote(n)
	}
	return check + " || { kubectl auth whoami; false; }"
}

func subjectsOf(f core.Finding, key string) []subject {
	var out []subject
	for _, s := range strSliceVal(f.Evidence, key) {
		out = append(out, parseSubject(s))
	}
	return out
}

// bindTo returns the command that leaves a binding with exactly these subjects.
func bindTo(binding string, subjects []subject) string {
	list := make([]map[string]string, len(subjects))
	for i, s := range subjects {
		list[i] = map[string]string{"kind": s.Kind, "name": s.Name}
		if s.Namespace != "" {
			list[i]["namespace"] = s.Namespace
		}
	}
	patch, _ := json.Marshal(map[string]any{"subjects": list})
	return fmt.Sprintf("kubectl patch clusterrolebinding %s --type=merge -p %s", remediation.Quote(binding), remediation.Quote(string(patch)))
}

// kubernetes names the system of a finding for the results of the lab.
func kubernetes(f core.Finding) string {
	version := strings.TrimPrefix(strVal(f.Evidence, "cluster_version"), "v")
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return "Kubernetes"
	}
	return "Kubernetes " + parts[0] + "." + parts[1]
}
