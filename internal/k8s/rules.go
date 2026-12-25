package k8s

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// ModuleK8sZeroTrust is the Module 4 Zero Trust identifier for K8s runtime/exposure rules.
	ModuleK8sZeroTrust = "module-4-zerotrust"
	// ModuleK8sIdentity is the Module 2 Identity/RBAC identifier for K8s cluster-admin rules.
	ModuleK8sIdentity = "module-2-identity"

	// Kubernetes / K3s Rule IDs.
	RuleK8sPrivilegedPod         = "k8s.privileged_pod"
	RuleK8sSensitiveHostPath     = "k8s.sensitive_hostpath"
	RuleK8sHostNamespace         = "k8s.host_namespace_sharing"
	RuleK8sDangerousCapabilities = "k8s.dangerous_capabilities"
	RuleK8sClusterAdminBinding   = "k8s.cluster_admin_binding"
	RuleK8sClusterOpen           = "k8s.cluster_open_to_everyone"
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
	var rules []core.Rule
	for _, s := range append(slices.Clone(workloadRules), sharesNamespace) {
		rules = append(rules, core.RuleFunc{
			RuleID:     s.rule,
			ModuleName: ModuleK8sZeroTrust,
			Fn:         func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) { return s.evaluate(eval) },
		})
	}
	return append(rules,
		core.RuleFunc{
			RuleID:     RuleK8sClusterAdminBinding,
			ModuleName: ModuleK8sIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateClusterAdminBindings(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sClusterOpen,
			ModuleName: ModuleK8sIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOpenCluster(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleK8sExposedMgmtService,
			ModuleName: ModuleK8sZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateExposedMgmtServices(eval)
			},
		},
	)
}

// BuiltinTemplates returns deterministic RemediationTemplate plugins for K3s / Kubernetes findings.
func BuiltinTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		remediation.Elsewhere{Name: TemplateK8sPodLeastPrivilege, On: kubernetes, Write: writePrivileged},
		remediation.Elsewhere{Name: TemplateK8sRemoveHostPath, On: kubernetes, Write: writeHostPaths},
		remediation.Elsewhere{Name: TemplateK8sIsolateHostNS, On: kubernetes, Write: writeNamespaces},
		remediation.Elsewhere{Name: TemplateK8sDropCapabilities, On: kubernetes, Write: writeCapabilities},
		remediation.Elsewhere{Name: TemplateK8sRestrictRBAC, On: kubernetes, Write: writeRestrictBinding},
		remediation.Elsewhere{Name: TemplateK8sIsolateMgmtService, On: kubernetes, Write: writeCloseService},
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
