package cloud

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// ModuleCloudIdentity is the canonical Module 2 identity & cloud IAM module name.
	ModuleCloudIdentity = "module-2-identity"
	// ModuleCloudZeroTrust is the canonical Module 4 Zero Trust module name.
	ModuleCloudZeroTrust = "module-4-zerotrust"

	// Cloud IAM & Security Group Rule IDs.
	RuleCloudIAMStaleAccessKey       = "cloud.iam_stale_access_key"
	RuleCloudIAMPrivilegedMissingMFA = "cloud.iam_privileged_missing_mfa"
	RuleCloudSGUnrestrictedMgmtPort  = "cloud.sg_unrestricted_mgmt_port"
	RuleCloudSGOpenPort              = "cloud.sg_open_port"

	// Deterministic Remediation Template IDs for Multi-Cloud & Org/IdP findings.
	TemplateCloudRotateIAMKey      = "CLOUD-01/rotate-iam-access-key"
	TemplateCloudRestrictSGIngress = "CLOUD-03/restrict-security-group-ingress"
	TemplateCloudEnforceConsoleMFA = "CLOUD-05/enforce-cloud-console-mfa"

	// StaleIAMKeyDays is the age after which AWS advises to replace a key.
	StaleIAMKeyDays = 90
)

// CloudRules returns the deterministic Multi-Cloud IAM and Security Group audit rules.
func CloudRules() []core.Rule {
	return []core.Rule{
		core.RuleFunc{
			RuleID:     RuleCloudIAMStaleAccessKey,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateStaleIAMAccessKeys(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleCloudIAMPrivilegedMissingMFA,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateCloudUsers(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleCloudSGUnrestrictedMgmtPort,
			ModuleName: ModuleCloudZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateUnrestrictedCloudMgmtPorts(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleCloudSGOpenPort,
			ModuleName: ModuleCloudZeroTrust,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOpenCloudPorts(eval)
			},
		},
	}
}

// DefaultRules returns all Multi-Cloud, GitHub/GitLab Org, and Enterprise IdP Cross-Audit rules.
func DefaultRules() []core.Rule {
	rules := append([]core.Rule{}, CloudRules()...)
	rules = append(rules, CrossAuditRules()...)
	rules = append(rules, SignInRules()...)
	return rules
}

// BuiltinTemplates returns deterministic RemediationTemplate plugins for cloud, org, and IdP findings.
func BuiltinTemplates() []core.RemediationTemplate {
	tpls := []core.RemediationTemplate{
		remediation.Elsewhere{Name: TemplateCloudRotateIAMKey, On: providerName, Write: writeRetireKey},
		remediation.Elsewhere{Name: TemplateCloudRestrictSGIngress, On: providerName, Write: writeCloseCloudPort},
		remediation.Elsewhere{Name: TemplateCloudEnforceConsoleMFA, On: providerName, Write: writeSecondFactor},
	}
	tpls = append(tpls, crossAuditTemplates()...)
	tpls = append(tpls, signInTemplates()...)
	return tpls
}

// RegisterAll registers all Multi-Cloud, Org, and IdP rules and deterministic remediation templates into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("cloud: nil registry")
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

func sortFindingsDeterministically(findings []core.Finding) {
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

func intVal(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n, true
		}
	}
	return 0, false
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
