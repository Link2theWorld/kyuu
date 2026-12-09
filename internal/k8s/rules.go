package k8s

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// ModuleK8sZeroTrust is the Module 4 Zero Trust identifier for K8s runtime/exposure rules.
	ModuleK8sZeroTrust = "module-4-zerotrust"
	// ModuleK8sIdentity is the Module 2 Identity/RBAC identifier for K8s cluster-admin rules.
	ModuleK8sIdentity = "module-2-identity"

	// Kubernetes / K3s Rule IDs.
	RuleK8sPrivilegedPod         = "k8s.privileged_pod"
	RuleK8sRootContainer         = "k8s.root_container"
	RuleK8sSensitiveHostPath     = "k8s.sensitive_hostpath"
	RuleK8sHostNamespace         = "k8s.host_namespace_sharing"
	RuleK8sDangerousCapabilities = "k8s.dangerous_capabilities"
	RuleK8sClusterAdminBinding   = "k8s.cluster_admin_binding"
	RuleK8sExposedMgmtService    = "k8s.exposed_management_service"

	// Deterministic Remediation Template IDs for K3s / Kubernetes findings.
	TemplateK8sPodLeastPrivilege  = "K8S-01/pod-least-privilege"
	TemplateK8sRemoveHostPath     = "K8S-02/remove-sensitive-hostpath"
	TemplateK8sIsolateHostNS      = "K8S-03/disable-host-namespace"
	TemplateK8sDropCapabilities   = "K8S-04/drop-dangerous-capabilities"
	TemplateK8sRestrictRBAC       = "K8S-05/restrict-cluster-admin-binding"
	TemplateK8sIsolateMgmtService = "K8S-06/isolate-management-service"
)

// DefaultRules returns all deterministic K3s / Kubernetes security audit rules.
func DefaultRules() []core.Rule {
	return []core.Rule{
		core.RuleFunc{
			RuleID:     RuleK8sPrivilegedPod,
			ModuleName: ModuleK8sZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluatePrivilegedPods(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sRootContainer,
			ModuleName: ModuleK8sZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateRootContainers(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sSensitiveHostPath,
			ModuleName: ModuleK8sZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateSensitiveHostPaths(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sHostNamespace,
			ModuleName: ModuleK8sZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateHostNamespaceSharing(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sDangerousCapabilities,
			ModuleName: ModuleK8sZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateDangerousCapabilities(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sClusterAdminBinding,
			ModuleName: ModuleK8sIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateClusterAdminBindings(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sExposedMgmtService,
			ModuleName: ModuleK8sZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateExposedMgmtServices(eval)
			},
		},
	}
}

// BuiltinTemplates returns deterministic RemediationTemplate plugins for K3s / Kubernetes findings.
func BuiltinTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		core.StaticRemediationTemplate{
			TemplateID: TemplateK8sPodLeastPrivilege,
			CommandPatterns: []string{
				"kubectl -n {{namespace}} get pod {{pod}} -o yaml",
			},
			NotesPattern: "Set securityContext.privileged=false, runAsNonRoot=true, and a non-zero runAsUser on workload {{namespace}}/{{pod}}.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateK8sRemoveHostPath,
			CommandPatterns: []string{
				"kubectl -n {{namespace}} get pod {{pod}} -o yaml",
			},
			NotesPattern: "Remove sensitive hostPath volume mounts ({{host_paths}}) from {{namespace}}/{{pod}} and use scoped PersistentVolumeClaims or read-only APIs.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateK8sIsolateHostNS,
			CommandPatterns: []string{
				"kubectl -n {{namespace}} get pod {{pod}} -o yaml",
			},
			NotesPattern: "Disable hostPID, hostNetwork, and hostIPC on workload {{namespace}}/{{pod}}.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateK8sDropCapabilities,
			CommandPatterns: []string{
				"kubectl -n {{namespace}} get pod {{pod}} -o yaml",
			},
			NotesPattern: "Drop ALL Linux capabilities and remove {{capabilities}} from {{namespace}}/{{pod}}.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateK8sRestrictRBAC,
			CommandPatterns: []string{
				"kubectl delete clusterrolebinding {{binding}}",
			},
			NotesPattern: "Delete broad ClusterRoleBinding {{binding}} ({{role}}) and replace it with a namespace-scoped RoleBinding granting minimal verbs.",
		},
		core.StaticRemediationTemplate{
			TemplateID: TemplateK8sIsolateMgmtService,
			CommandPatterns: []string{
				"kubectl -n {{namespace}} patch svc {{service}} -p '{\"spec\":{\"type\":\"ClusterIP\"}}'",
			},
			NotesPattern: "Convert {{namespace}}/{{service}} to ClusterIP and expose management access only via Tailscale, WireGuard, or Cloudflare Tunnel.",
		},
	}
}

// RegisterAll registers all K3s / Kubernetes rules and remediation templates into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("k8s: nil registry")
	}
	for _, tpl := range BuiltinTemplates() {
		if _, exists := reg.RemediationTemplate(tpl.ID()); !exists {
			if err := reg.RegisterRemediationTemplate(tpl); err != nil {
				return err
			}
		}
	}
	for _, r := range DefaultRules() {
		if _, exists := reg.Rule(r.ID()); !exists {
			if err := reg.RegisterRule(r); err != nil {
				return err
			}
		}
	}
	return nil
}

type k8sRuntimeUnit struct {
	targetID             string
	cluster              string
	namespace            string
	name                 string
	unitType             string // "k8s_pod" or "k8s_workload"
	hostNetwork          bool
	hostPID              bool
	hostIPC              bool
	privilegedContainers []string
	rootContainers       []string
	hostPaths            []string
	sensitiveHostPaths   []string
	dangerousCaps        []string
}

func collectNonSystemRuntimeUnits(eval core.EvalContext) []k8sRuntimeUnit {
	var out []k8sRuntimeUnit
	coveredWorkloads := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindK8sPod) {
		ns := defaultNamespace(strVal(f.Data, "namespace"))
		sysNS, hasSys := boolVal(f.Data, "is_system_namespace")
		if (hasSys && sysNS) || IsSystemNamespace(ns) {
			continue
		}
		name := strings.TrimSpace(strVal(f.Data, "name"))
		if name == "" {
			continue
		}
		cluster := strings.TrimSpace(strVal(f.Data, "cluster"))
		if cluster == "" {
			cluster = "k3s-default"
		}
		if wlName := strings.TrimSpace(strVal(f.Data, "workload_name")); wlName != "" {
			coveredWorkloads[cluster+"|"+ns+"|"+wlName] = true
		}

		hostNet, _ := boolVal(f.Data, "host_network")
		hostPID, _ := boolVal(f.Data, "host_pid")
		hostIPC, _ := boolVal(f.Data, "host_ipc")
		rawPaths := strSliceVal(f.Data, "host_paths")
		sensPaths := strSliceVal(f.Data, "sensitive_host_paths")
		for _, hp := range rawPaths {
			if IsSensitiveK8sHostPath(hp) {
				sensPaths = appendUnique(sensPaths, hp)
			}
		}
		var caps []string
		for _, c := range strSliceVal(f.Data, "dangerous_caps") {
			norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
			if IsDangerousCapability(norm) {
				caps = appendUnique(caps, norm)
			}
		}

		out = append(out, k8sRuntimeUnit{
			targetID:             f.TargetID,
			cluster:              cluster,
			namespace:            ns,
			name:                 name,
			unitType:             "k8s_pod",
			hostNetwork:          hostNet,
			hostPID:              hostPID,
			hostIPC:              hostIPC,
			privilegedContainers: strSliceVal(f.Data, "privileged_containers"),
			rootContainers:       strSliceVal(f.Data, "root_containers"),
			hostPaths:            rawPaths,
			sensitiveHostPaths:   sensPaths,
			dangerousCaps:        caps,
		})
	}

	// Include workload specs that currently have 0 running pod facts so scaled-down unsafe specs are still caught.
	for _, f := range eval.FactsOfKind(FactKindK8sWorkload) {
		ns := defaultNamespace(strVal(f.Data, "namespace"))
		sysNS, hasSys := boolVal(f.Data, "is_system_namespace")
		if (hasSys && sysNS) || IsSystemNamespace(ns) {
			continue
		}
		name := strings.TrimSpace(strVal(f.Data, "name"))
		if name == "" {
			continue
		}
		cluster := strings.TrimSpace(strVal(f.Data, "cluster"))
		if cluster == "" {
			cluster = "k3s-default"
		}
		if coveredWorkloads[cluster+"|"+ns+"|"+name] {
			continue
		}
		hostNet, _ := boolVal(f.Data, "host_network")
		hostPID, _ := boolVal(f.Data, "host_pid")
		hostIPC, _ := boolVal(f.Data, "host_ipc")
		rawPaths := strSliceVal(f.Data, "host_paths")
		sensPaths := strSliceVal(f.Data, "sensitive_host_paths")
		for _, hp := range rawPaths {
			if IsSensitiveK8sHostPath(hp) {
				sensPaths = appendUnique(sensPaths, hp)
			}
		}
		var caps []string
		for _, c := range strSliceVal(f.Data, "dangerous_caps") {
			norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
			if IsDangerousCapability(norm) {
				caps = appendUnique(caps, norm)
			}
		}
		out = append(out, k8sRuntimeUnit{
			targetID:             f.TargetID,
			cluster:              cluster,
			namespace:            ns,
			name:                 name,
			unitType:             "k8s_workload",
			hostNetwork:          hostNet,
			hostPID:              hostPID,
			hostIPC:              hostIPC,
			privilegedContainers: strSliceVal(f.Data, "privileged_containers"),
			rootContainers:       strSliceVal(f.Data, "root_containers"),
			hostPaths:            rawPaths,
			sensitiveHostPaths:   sensPaths,
			dangerousCaps:        caps,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].cluster != out[j].cluster {
			return out[i].cluster < out[j].cluster
		}
		if out[i].namespace != out[j].namespace {
			return out[i].namespace < out[j].namespace
		}
		return out[i].name < out[j].name
	})
	return out
}

func evaluatePrivilegedPods(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	for _, u := range collectNonSystemRuntimeUnits(eval) {
		if len(u.privilegedContainers) == 0 {
			continue
		}
		plan := core.RemediationPlan{
			TemplateID: TemplateK8sPodLeastPrivilege,
			Params: map[string]string{
				"namespace": u.namespace,
				"pod":       u.name,
			},
			Commands: []string{
				fmt.Sprintf("kubectl -n %s get pod %s -o yaml", u.namespace, u.name),
			},
			Notes: fmt.Sprintf("Set securityContext.privileged=false on containers (%s) in %s/%s.", strings.Join(u.privilegedContainers, ", "), u.namespace, u.name),
		}

		assetID := fmt.Sprintf("k8s:%s:%s:pod:%s", u.cluster, u.namespace, u.name)
		f := core.Finding{
			RuleID:   RuleK8sPrivilegedPod,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("Privileged pod · %s/%s", u.namespace, u.name),
			Severity: core.RiskCritical,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     u.unitType,
				ID:       assetID,
				Name:     u.name,
				Host:     u.targetID,
				Location: u.namespace + "/" + u.name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"k8s_api"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Pod %s/%s on cluster %s runs privileged containers (%s), enabling host node escape. %s",
				u.namespace, u.name, u.cluster, strings.Join(u.privilegedContainers, ", "), plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":                string(core.LawZT06),
			"cluster":               u.cluster,
			"namespace":             u.namespace,
			"pod":                   u.name,
			"privileged_containers": u.privilegedContainers,
		})
		f.EnsureFingerprint(strings.Join(u.privilegedContainers, ","))
		findings = append(findings, f)
	}
	return findings, nil
}

func evaluateRootContainers(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	for _, u := range collectNonSystemRuntimeUnits(eval) {
		if len(u.rootContainers) == 0 {
			continue
		}
		plan := core.RemediationPlan{
			TemplateID: TemplateK8sPodLeastPrivilege,
			Params: map[string]string{
				"namespace": u.namespace,
				"pod":       u.name,
			},
			Commands: []string{
				fmt.Sprintf("kubectl -n %s get pod %s -o yaml", u.namespace, u.name),
			},
			Notes: fmt.Sprintf("Configure securityContext.runAsNonRoot=true and a non-zero runAsUser on %s/%s.", u.namespace, u.name),
		}

		assetID := fmt.Sprintf("k8s:%s:%s:pod:%s", u.cluster, u.namespace, u.name)
		f := core.Finding{
			RuleID:   RuleK8sRootContainer,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("Pod container running as root · %s/%s", u.namespace, u.name),
			Severity: core.RiskMedium,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     u.unitType,
				ID:       assetID,
				Name:     u.name,
				Host:     u.targetID,
				Location: u.namespace + "/" + u.name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"k8s_api"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Pod %s/%s on cluster %s runs containers (%s) as uid 0 without runAsNonRoot enforcement. %s",
				u.namespace, u.name, u.cluster, strings.Join(u.rootContainers, ", "), plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":          string(core.LawZT06),
			"cluster":         u.cluster,
			"namespace":       u.namespace,
			"pod":             u.name,
			"root_containers": u.rootContainers,
		})
		f.EnsureFingerprint(strings.Join(u.rootContainers, ","))
		findings = append(findings, f)
	}
	return findings, nil
}

func evaluateSensitiveHostPaths(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	for _, u := range collectNonSystemRuntimeUnits(eval) {
		if len(u.sensitiveHostPaths) == 0 {
			continue
		}
		severity := core.RiskHigh
		for _, hp := range u.sensitiveHostPaths {
			if hp == "/" || strings.Contains(hp, "docker.sock") || strings.Contains(hp, "containerd.sock") || strings.HasPrefix(hp, "/var/lib/rancher/k3s") || strings.HasPrefix(hp, "/etc/rancher/k3s") {
				severity = core.RiskCritical
				break
			}
		}

		pathsJoined := strings.Join(u.sensitiveHostPaths, ", ")
		plan := core.RemediationPlan{
			TemplateID: TemplateK8sRemoveHostPath,
			Params: map[string]string{
				"namespace":  u.namespace,
				"pod":        u.name,
				"host_paths": pathsJoined,
			},
			Commands: []string{
				fmt.Sprintf("kubectl -n %s get pod %s -o yaml", u.namespace, u.name),
			},
			Notes: fmt.Sprintf("Remove sensitive hostPath mounts (%s) from %s/%s.", pathsJoined, u.namespace, u.name),
		}

		assetID := fmt.Sprintf("k8s:%s:%s:pod:%s", u.cluster, u.namespace, u.name)
		f := core.Finding{
			RuleID:   RuleK8sSensitiveHostPath,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("Sensitive hostPath mount (%s) · %s/%s", u.sensitiveHostPaths[0], u.namespace, u.name),
			Severity: severity,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     u.unitType,
				ID:       assetID,
				Name:     u.name,
				Host:     u.targetID,
				Location: u.namespace + "/" + u.name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"k8s_api"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Pod %s/%s on cluster %s mounts sensitive node paths (%s), exposing host or K3s control-plane files. %s",
				u.namespace, u.name, u.cluster, pathsJoined, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":               string(core.LawZT06),
			"cluster":              u.cluster,
			"namespace":            u.namespace,
			"pod":                  u.name,
			"sensitive_host_paths": u.sensitiveHostPaths,
		})
		f.EnsureFingerprint(pathsJoined)
		findings = append(findings, f)
	}
	return findings, nil
}

func evaluateHostNamespaceSharing(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	for _, u := range collectNonSystemRuntimeUnits(eval) {
		if !u.hostPID && !u.hostNetwork && !u.hostIPC {
			continue
		}
		var flags []string
		if u.hostPID {
			flags = append(flags, "hostPID")
		}
		if u.hostNetwork {
			flags = append(flags, "hostNetwork")
		}
		if u.hostIPC {
			flags = append(flags, "hostIPC")
		}
		flagsJoined := strings.Join(flags, ", ")

		plan := core.RemediationPlan{
			TemplateID: TemplateK8sIsolateHostNS,
			Params: map[string]string{
				"namespace": u.namespace,
				"pod":       u.name,
			},
			Commands: []string{
				fmt.Sprintf("kubectl -n %s get pod %s -o yaml", u.namespace, u.name),
			},
			Notes: fmt.Sprintf("Disable %s on %s/%s to isolate pod namespaces from the node.", flagsJoined, u.namespace, u.name),
		}

		assetID := fmt.Sprintf("k8s:%s:%s:pod:%s", u.cluster, u.namespace, u.name)
		f := core.Finding{
			RuleID:   RuleK8sHostNamespace,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("Pod shares node %s · %s/%s", flagsJoined, u.namespace, u.name),
			Severity: core.RiskHigh,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     u.unitType,
				ID:       assetID,
				Name:     u.name,
				Host:     u.targetID,
				Location: u.namespace + "/" + u.name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"k8s_api"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Pod %s/%s on cluster %s enables %s, bypassing container isolation boundaries. %s",
				u.namespace, u.name, u.cluster, flagsJoined, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":       string(core.LawZT06),
			"cluster":      u.cluster,
			"namespace":    u.namespace,
			"pod":          u.name,
			"host_pid":     u.hostPID,
			"host_network": u.hostNetwork,
			"host_ipc":     u.hostIPC,
		})
		f.EnsureFingerprint(flagsJoined)
		findings = append(findings, f)
	}
	return findings, nil
}

func evaluateDangerousCapabilities(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	for _, u := range collectNonSystemRuntimeUnits(eval) {
		if len(u.dangerousCaps) == 0 {
			continue
		}
		capsJoined := strings.Join(u.dangerousCaps, ", ")
		plan := core.RemediationPlan{
			TemplateID: TemplateK8sDropCapabilities,
			Params: map[string]string{
				"namespace":    u.namespace,
				"pod":          u.name,
				"capabilities": capsJoined,
			},
			Commands: []string{
				fmt.Sprintf("kubectl -n %s get pod %s -o yaml", u.namespace, u.name),
			},
			Notes: fmt.Sprintf("Drop ALL capabilities and remove %s from %s/%s.", capsJoined, u.namespace, u.name),
		}

		assetID := fmt.Sprintf("k8s:%s:%s:pod:%s", u.cluster, u.namespace, u.name)
		f := core.Finding{
			RuleID:   RuleK8sDangerousCapabilities,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("Dangerous capabilities (%s) · %s/%s", capsJoined, u.namespace, u.name),
			Severity: core.RiskHigh,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     u.unitType,
				ID:       assetID,
				Name:     u.name,
				Host:     u.targetID,
				Location: u.namespace + "/" + u.name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"k8s_api"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Pod %s/%s on cluster %s adds elevated Linux capabilities (%s). %s",
				u.namespace, u.name, u.cluster, capsJoined, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":         string(core.LawZT06),
			"cluster":        u.cluster,
			"namespace":      u.namespace,
			"pod":            u.name,
			"dangerous_caps": u.dangerousCaps,
		})
		f.EnsureFingerprint(capsJoined)
		findings = append(findings, f)
	}
	return findings, nil
}

func evaluateClusterAdminBindings(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	for _, f := range eval.FactsOfKind(FactKindK8sClusterRoleBinding) {
		bindingName := strings.TrimSpace(strVal(f.Data, "name"))
		if bindingName == "" || isBuiltinSystemBinding(bindingName) {
			continue
		}
		isClusterAdmin, _ := boolVal(f.Data, "is_cluster_admin")
		hasWildcard, _ := boolVal(f.Data, "has_wildcard_permissions")
		roleName := strings.TrimSpace(strVal(f.Data, "role_name"))
		if !isClusterAdmin && !hasWildcard && roleName != "cluster-admin" {
			continue
		}

		subjects := strSliceVal(f.Data, "subjects")
		var riskySubjects []string
		isWildcardOrBroad := false
		for _, subj := range subjects {
			if isBuiltinSystemSubject(subj) {
				continue
			}
			riskySubjects = append(riskySubjects, subj)
			ls := strings.ToLower(subj)
			if strings.Contains(ls, "system:authenticated") ||
				strings.Contains(ls, "system:unauthenticated") ||
				strings.Contains(ls, "system:anonymous") ||
				strings.HasSuffix(ls, "system:serviceaccounts") ||
				strings.Contains(ls, "/default") ||
				strings.HasSuffix(ls, ":*") {
				isWildcardOrBroad = true
			}
		}
		if len(riskySubjects) == 0 {
			continue
		}

		cluster := strings.TrimSpace(strVal(f.Data, "cluster"))
		if cluster == "" {
			cluster = "k3s-default"
		}
		severity := core.RiskHigh
		if isWildcardOrBroad {
			severity = core.RiskCritical
		}

		plan := core.RemediationPlan{
			TemplateID: TemplateK8sRestrictRBAC,
			Params: map[string]string{
				"binding": bindingName,
				"role":    roleName,
			},
			Commands: []string{
				fmt.Sprintf("kubectl delete clusterrolebinding %s", bindingName),
			},
			Notes: fmt.Sprintf("Remove ClusterRoleBinding %s granting %s to (%s) and scope permissions with a namespace RoleBinding.",
				bindingName, roleName, strings.Join(riskySubjects, ", ")),
		}

		title := fmt.Sprintf("ClusterRoleBinding %s grants %s", bindingName, roleName)
		if isWildcardOrBroad {
			title = fmt.Sprintf("Broad cluster-admin binding · %s", bindingName)
		}

		assetID := fmt.Sprintf("k8s:%s:clusterrolebinding:%s", cluster, bindingName)
		finding := core.Finding{
			RuleID:   RuleK8sClusterAdminBinding,
			Module:   ModuleK8sIdentity,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "k8s_rbac",
				ID:       assetID,
				Name:     bindingName,
				Host:     f.TargetID,
				Location: "clusterrolebinding/" + bindingName,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachInternalOnly,
				Sources: []string{"k8s_api"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("ClusterRoleBinding %s on cluster %s grants %s permissions to (%s). %s",
				bindingName, cluster, roleName, strings.Join(riskySubjects, ", "), plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"cluster":                  cluster,
			"binding_name":             bindingName,
			"role_name":                roleName,
			"is_cluster_admin":         isClusterAdmin || roleName == "cluster-admin",
			"has_wildcard_permissions": hasWildcard,
			"broad_or_default_subject": isWildcardOrBroad,
			"subjects":                 riskySubjects,
		})
		finding.EnsureFingerprint(bindingName + ":" + strings.Join(riskySubjects, ","))
		findings = append(findings, finding)
	}

	sortFindings(findings)
	return findings, nil
}

func isBuiltinSystemBinding(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(lower, "system:") || lower == "cluster-admin" || strings.HasPrefix(lower, "kubeadm:") || strings.HasPrefix(lower, "k3s-") {
		return true
	}
	return false
}

func isBuiltinSystemSubject(subj string) bool {
	lower := strings.ToLower(strings.TrimSpace(subj))
	if lower == "group:system:masters" || strings.HasPrefix(lower, "user:system:") {
		return true
	}
	if strings.HasPrefix(lower, "serviceaccount:kube-system/") && !strings.HasSuffix(lower, "/default") {
		return true
	}
	return false
}

func evaluateExposedMgmtServices(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding

	for _, f := range eval.FactsOfKind(FactKindK8sService) {
		svcType := strings.TrimSpace(strVal(f.Data, "service_type"))
		extIPs := strSliceVal(f.Data, "external_ips")
		if svcType != "LoadBalancer" && svcType != "NodePort" && len(extIPs) == 0 {
			continue
		}
		tunnelIsolated, _ := boolVal(f.Data, "tunnel_isolated")
		if tunnelIsolated {
			continue
		}

		cluster := strings.TrimSpace(strVal(f.Data, "cluster"))
		if cluster == "" {
			cluster = "k3s-default"
		}
		ns := defaultNamespace(strVal(f.Data, "namespace"))
		name := strings.TrimSpace(strVal(f.Data, "name"))
		if name == "" {
			continue
		}
		// Skip standard HTTP/HTTPS ingress controller LoadBalancer services (e.g. kube-system/traefik on 80/443).
		ports := intSliceVal(f.Data, "ports")
		nodePorts := intSliceVal(f.Data, "node_ports")

		label, isDBOrAPI, isMgmt := classifyK8sMgmtService(name, ports)
		if !isMgmt {
			continue
		}

		severity := core.RiskHigh
		impact := core.ImpactServiceCompromise
		if isDBOrAPI {
			severity = core.RiskCritical
			impact = core.ImpactDataExposure
		}

		plan := core.RemediationPlan{
			TemplateID: TemplateK8sIsolateMgmtService,
			Params: map[string]string{
				"namespace": ns,
				"service":   name,
			},
			Commands: []string{
				fmt.Sprintf("kubectl -n %s patch svc %s -p '{\"spec\":{\"type\":\"ClusterIP\"}}'", ns, name),
			},
			Notes: fmt.Sprintf("Switch %s/%s from %s to ClusterIP and expose management access only over Tailscale, WireGuard, or Cloudflare Tunnel.", ns, name, svcType),
		}

		assetID := fmt.Sprintf("k8s:%s:%s:svc:%s", cluster, ns, name)
		finding := core.Finding{
			RuleID:   RuleK8sExposedMgmtService,
			Module:   ModuleK8sZeroTrust,
			Title:    fmt.Sprintf("K8s %s exposes %s · %s/%s", svcType, label, ns, name),
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "k8s_service",
				ID:       assetID,
				Name:     name,
				Host:     f.TargetID,
				Location: ns + "/" + name,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"k8s_service"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Kubernetes Service %s/%s (%s) exposes %s outside the cluster network without tunnel isolation. %s",
				ns, name, svcType, label, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":       string(core.LawZT02),
			"cluster":      cluster,
			"namespace":    ns,
			"service":      name,
			"service_type": svcType,
			"ports":        ports,
			"node_ports":   nodePorts,
			"external_ips": extIPs,
		})
		finding.EnsureFingerprint(cluster + ":" + ns + ":" + name + ":" + svcType)
		findings = append(findings, finding)
	}

	sortFindings(findings)
	return findings, nil
}

func classifyK8sMgmtService(svcName string, ports []int) (label string, isDBOrAPI bool, matched bool) {
	lower := strings.ToLower(svcName)
	for _, p := range ports {
		switch p {
		case 6379:
			return "Redis (6379)", true, true
		case 5432:
			return "PostgreSQL (5432)", true, true
		case 3306:
			return "MySQL (3306)", true, true
		case 27017:
			return "MongoDB (27017)", true, true
		case 6443:
			return "Kubernetes API (6443)", true, true
		case 2375, 2376:
			return "Docker API", true, true
		case 22:
			return "SSH (22)", false, true
		case 9000, 9443:
			if strings.Contains(lower, "portainer") {
				return "Portainer", false, true
			}
		}
	}
	switch {
	case strings.Contains(lower, "redis"):
		return "Redis", true, true
	case strings.Contains(lower, "postgres"):
		return "PostgreSQL", true, true
	case strings.Contains(lower, "mysql") || strings.Contains(lower, "mariadb"):
		return "MySQL", true, true
	case strings.Contains(lower, "mongo"):
		return "MongoDB", true, true
	case strings.Contains(lower, "grafana"):
		return "Grafana", false, true
	case strings.Contains(lower, "portainer"):
		return "Portainer", false, true
	case strings.Contains(lower, "kubernetes-dashboard") || strings.Contains(lower, "k8s-dashboard"):
		return "Kubernetes Dashboard", false, true
	case strings.Contains(lower, "argocd-server") || strings.Contains(lower, "rancher"):
		return svcName, false, true
	default:
		return "", false, false
	}
}

func sortFindings(findings []core.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].Asset.ID != findings[j].Asset.ID {
			return findings[i].Asset.ID < findings[j].Asset.ID
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
}

func evalNow(eval core.EvalContext) time.Time {
	if !eval.Now.IsZero() {
		return eval.Now.UTC()
	}
	return time.Now().UTC()
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func boolVal(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	switch v := m[key].(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1":
			return true, true
		case "false", "no", "0":
			return false, true
		}
	}
	return false, false
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func intSliceVal(m map[string]any, key string) []int {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []int:
		out := make([]int, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]int, 0, len(v))
		for _, item := range v {
			if n, ok := anyInt(item); ok {
				out = append(out, n)
			}
		}
		return out
	case []string:
		out := make([]int, 0, len(v))
		for _, s := range v {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				out = append(out, n)
			}
		}
		return out
	default:
		return nil
	}
}
