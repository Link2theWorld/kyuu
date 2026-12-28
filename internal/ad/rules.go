package ad

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ModuleID groups AD findings with the identity module while keeping them apart from host
// identity findings (trap planning keys off "module-2-identity").
const ModuleID = "module-2-identity-ad"

// Rule IDs.
const (
	RulePrivilegedGroupMembers    = "ad.privileged_group_members"
	RuleStalePrivilegedAccount    = "ad.stale_privileged_account"
	RulePrivilegedNeverExpires    = "ad.privileged_password_never_expires"
	RulePrivilegedNotRequired     = "ad.privileged_password_not_required"
	RuleKerberoastable            = "ad.kerberoastable_account"
	RuleASREPRoastable            = "ad.asrep_roastable_account"
	RuleUnconstrainedDelegation   = "ad.unconstrained_delegation"
	RuleKrbtgtPasswordAge         = "ad.krbtgt_password_age"
	RuleMachineAccountQuota       = "ad.machine_account_quota"
	RuleLAPSMissing               = "ad.laps_missing"
	RuleAdminCountOrphan          = "ad.admincount_orphan"
	RuleWeakPasswordPolicy        = "ad.weak_password_policy"
	RuleReversibleEncryption      = "ad.reversible_password_encryption"
	RuleDESOnlyKerberos           = "ad.des_only_kerberos"
	RulePrivilegedNotProtected    = "ad.privileged_not_protected_users"
	RuleDisabledAccountSSHKeyLive = "ad.disabled_account_ssh_key"
)

// Thresholds.
const (
	StalePrivilegedDays = 90
	OldPasswordDays     = 365
	KrbtgtMaxAgeDays    = 180
	BaselineMinLength   = 14
	WeakMinLength       = 8
	BaselineLockoutMax  = 10
	sampleCap           = 25
)

// DefaultRules returns every AD rule.
func DefaultRules() []core.Rule {
	mk := func(id string, fn func(core.EvalContext) []core.Finding) core.Rule {
		return core.RuleFunc{RuleID: id, ModuleName: ModuleID, Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			out := fn(eval)
			sortFindings(out)
			return out, nil
		}}
	}
	return []core.Rule{
		mk(RulePrivilegedGroupMembers, evalPrivilegedGroups),
		mk(RuleStalePrivilegedAccount, evalStalePrivileged),
		mk(RulePrivilegedNeverExpires, evalPrivilegedNeverExpires),
		mk(RulePrivilegedNotRequired, evalPrivilegedNotRequired),
		mk(RuleKerberoastable, evalKerberoastable),
		mk(RuleASREPRoastable, evalASREPRoastable),
		mk(RuleUnconstrainedDelegation, evalUnconstrainedDelegation),
		mk(RuleKrbtgtPasswordAge, evalKrbtgtAge),
		mk(RuleMachineAccountQuota, evalMachineAccountQuota),
		mk(RuleLAPSMissing, evalLAPSMissing),
		mk(RuleAdminCountOrphan, evalAdminCountOrphan),
		mk(RuleWeakPasswordPolicy, evalWeakPasswordPolicy),
		mk(RuleReversibleEncryption, evalReversibleEncryption),
		mk(RuleDESOnlyKerberos, evalDESOnly),
		mk(RulePrivilegedNotProtected, evalNotProtectedUsers),
		mk(RuleDisabledAccountSSHKeyLive, evalDisabledAccountSSHKey),
	}
}

// RegisterAll registers every AD rule and fix that is not registered yet.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("ad: nil registry")
	}
	for _, tpl := range Templates() {
		if _, exists := reg.RemediationTemplate(tpl.ID()); exists {
			continue
		}
		if err := reg.RegisterRemediationTemplate(tpl); err != nil {
			return err
		}
	}
	for _, r := range DefaultRules() {
		if _, exists := reg.Rule(r.ID()); exists {
			continue
		}
		if err := reg.RegisterRule(r); err != nil {
			return err
		}
	}
	return nil
}

func sortFindings(fs []core.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].RuleID != fs[j].RuleID {
			return fs[i].RuleID < fs[j].RuleID
		}
		if fs[i].Asset.ID != fs[j].Asset.ID {
			return fs[i].Asset.ID < fs[j].Asset.ID
		}
		return fs[i].Fingerprint < fs[j].Fingerprint
	})
}

// ---- fact accessors (facts may come from memory or from JSON) ----

func fstr(d map[string]any, k string) string {
	if v, ok := d[k].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func fint(d map[string]any, k string) (int64, bool) {
	switch v := d[k].(type) {
	case int:
		return int64(v), true
	case int64:
		return v, true
	case int32:
		return int64(v), true
	case uint32:
		return int64(v), true
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	}
	return 0, false
}

func fintOr(d map[string]any, k string, def int64) int64 {
	if v, ok := fint(d, k); ok {
		return v
	}
	return def
}

func fbool(d map[string]any, k string) bool {
	b, _ := d[k].(bool)
	return b
}

func fstrs(d map[string]any, k string) []string {
	switch v := d[k].(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ---- views ----

type domainView struct {
	target string
	id     string
	dns    string
	sid    string
	data   map[string]any
}

func (d domainView) label() string {
	if d.dns != "" {
		return d.dns
	}
	return d.id
}

func domainViews(eval core.EvalContext) map[string]domainView {
	out := make(map[string]domainView)
	for _, f := range eval.FactsOfKind(FactKindDomain) {
		out[f.TargetID] = domainView{
			target: f.TargetID,
			id:     fstr(f.Data, "domain_id"),
			dns:    fstr(f.Data, "domain"),
			sid:    fstr(f.Data, "domain_sid"),
			data:   f.Data,
		}
	}
	return out
}

func sortedDomains(m map[string]domainView) []domainView {
	out := make([]domainView, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].target < out[j].target })
	return out
}

func domainOf(doms map[string]domainView, f core.Fact) domainView {
	if d, ok := doms[f.TargetID]; ok {
		return d
	}
	return domainView{target: f.TargetID, id: fstr(f.Data, "domain_id"), dns: fstr(f.Data, "domain")}
}

type userView struct {
	dom              domainView
	name             string
	upn              string
	sid              string
	rid              int64
	enabled          bool
	expired          bool
	uac              int64
	privileged       bool
	groups           []string
	tier0            bool
	protectedMember  bool
	inProtectedUsers bool
	adminCount       int64
	spnCount         int64
	spnServices      []string
	lastLogonDays    int64
	passwordDays     int64
	createdDays      int64
	critical         bool
	encTypes         int64
}

func usersOf(eval core.EvalContext) []userView {
	doms := domainViews(eval)
	var out []userView
	for _, f := range eval.FactsOfKind(FactKindUser) {
		d := f.Data
		u := userView{
			dom:              domainOf(doms, f),
			name:             cleanText(fstr(d, "username"), maxNameLen),
			upn:              strings.ToLower(cleanText(fstr(d, "upn_user"), maxUPNLen)),
			sid:              fstr(d, "sid"),
			rid:              fintOr(d, "rid", 0),
			enabled:          fbool(d, "enabled"),
			expired:          fbool(d, "expired"),
			uac:              fintOr(d, "uac", 0),
			privileged:       fbool(d, "privileged"),
			groups:           fstrs(d, "privileged_groups"),
			tier0:            fbool(d, "tier0"),
			protectedMember:  fbool(d, "protected_group_member"),
			inProtectedUsers: fbool(d, "protected_users_member"),
			adminCount:       fintOr(d, "admin_count", 0),
			spnCount:         fintOr(d, "spn_count", 0),
			spnServices:      fstrs(d, "spn_service"),
			lastLogonDays:    fintOr(d, "last_logon_age_days", -1),
			passwordDays:     fintOr(d, "password_age_days", -1),
			createdDays:      fintOr(d, "created_age_days", -1),
			critical:         fbool(d, "critical_system_object"),
			encTypes:         fintOr(d, "kerberos_enc_types", -1),
		}
		if !validSID(u.sid) {
			continue
		}
		if u.name == "" {
			u.name = u.sid
		}
		sort.Strings(u.groups)
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].dom.target != out[j].dom.target {
			return out[i].dom.target < out[j].dom.target
		}
		return out[i].sid < out[j].sid
	})
	return out
}

// canSignIn reports whether the directory lets an account in: one past its end stays enabled and is refused all the same.
func (u userView) canSignIn() bool { return u.enabled && !u.expired }

// interactiveUser reports whether u is a normal user account (not a trust, computer, or krbtgt).
func (u userView) interactiveUser() bool {
	if u.rid == ridKrbtgt || strings.HasSuffix(u.name, "$") {
		return false
	}
	return !hasUAC(u.uac, UACInterdomainTrustAccount|UACWorkstationTrustAccount|UACServerTrustAccount)
}

func (u userView) asset() core.Asset {
	return core.Asset{
		Type:     "user",
		ID:       u.dom.target + ":user:" + u.sid,
		Name:     u.name,
		Host:     u.dom.target,
		Location: u.dom.dns,
		Scope:    core.AssetScopeHost,
	}
}

func (u userView) evidence() map[string]any {
	ev := map[string]any{
		"domain_id":  u.dom.id,
		"username":   u.name,
		"sid":        u.sid,
		"enabled":    u.enabled,
		"privileged": u.privileged,
	}
	if u.dom.dns != "" {
		ev["domain"] = u.dom.dns
	}
	if len(u.groups) > 0 {
		ev["privileged_groups"] = u.groups
	}
	return ev
}

// groupList renders privileged group keys as labels.
func groupList(keys []string) string {
	labels := make([]string, 0, len(keys))
	for _, k := range keys {
		labels = append(labels, groupLabel(k))
	}
	return strings.Join(labels, ", ")
}

func domainAsset(d domainView) core.Asset {
	return core.Asset{
		Type:     "ad_domain",
		ID:       d.target + ":domain",
		Name:     d.label(),
		Host:     d.target,
		Location: d.dns,
		Scope:    core.AssetScopeHost,
	}
}

func domainEvidence(d domainView) map[string]any {
	ev := map[string]any{"domain_id": d.id}
	if d.dns != "" {
		ev["domain"] = d.dns
	}
	return ev
}

// ---- finding construction ----

type spec struct {
	rule        string
	title       string
	severity    core.RiskLevel
	impact      core.ImpactLevel
	law         core.ZeroTrustLawID
	asset       core.Asset
	evidence    map[string]any
	plan        core.RemediationPlan // names the template, which writes the plan from the evidence
	explanation string
	attackPath  []string
	reach       *core.Reachability
}

const reachDetail = "Requires network access to a domain controller"

func (sp spec) finding(now time.Time) core.Finding {
	ev := sp.evidence
	if ev == nil {
		ev = map[string]any{}
	}
	if sp.law != "" {
		ev["zt_law"] = string(sp.law)
	}
	reach := core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"ldap"}, Detail: reachDetail}
	if sp.reach != nil {
		reach = *sp.reach
	}
	f := core.Finding{
		RuleID:       sp.rule,
		Module:       ModuleID,
		Title:        sp.title,
		Severity:     sp.severity,
		Impact:       sp.impact,
		Asset:        sp.asset,
		Reachability: reach,
		AttackPath:   sp.attackPath,
		Remediation:  sp.plan,
		Explanation:  sp.explanation,
		Status:       core.StatusNew,
		FirstSeenAt:  now,
		LastSeenAt:   now,
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint("")
	return f
}

func evalNow(eval core.EvalContext) time.Time {
	if eval.Now.IsZero() {
		return time.Now().UTC()
	}
	return eval.Now.UTC()
}

func capList(v []string, n int) []string {
	if len(v) <= n {
		return v
	}
	return v[:n]
}
