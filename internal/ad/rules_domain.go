package ad

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// evalPrivilegedGroups reports every non-empty privileged group with its effective (nested and
// primary-group) membership. A plain inventory entry is PASS (listed, never pushed); severity rises
// when a group that should stay empty has members or a group covering every user or computer is nested.
func evalPrivilegedGroups(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	doms := domainViews(eval)
	var out []core.Finding
	for _, f := range eval.FactsOfKind(FactKindGroup) {
		d := f.Data
		key := fstr(d, "group_key")
		sid := fstr(d, "group_sid")
		if key == "" || !validSID(sid) {
			continue
		}
		count := fintOr(d, "member_count", 0)
		broad := fstrs(d, "broad_principal")
		if count <= 0 && len(broad) == 0 {
			continue
		}
		dom := domainOf(doms, f)
		label := groupLabel(key)
		nonDefault := fintOr(d, "non_default_member_count", 0)
		members := fstrs(d, "member_user")
		for i := range members {
			members[i] = cleanText(members[i], maxNameLen)
		}
		for i := range broad {
			broad[i] = cleanText(broad[i], maxNameLen)
		}

		sev, impact := core.RiskPass, core.ImpactLow
		title := fmt.Sprintf("Privileged group %s: %d members", label, count)
		expl := fmt.Sprintf("%s has %d effective members, including nested groups and primary-group membership.", label, count)
		switch {
		case len(broad) > 0:
			sev, impact = core.RiskCritical, core.ImpactRootOrEscape
			title = fmt.Sprintf("%s nested in %s", strings.Join(broad, ", "), label)
			expl = fmt.Sprintf("%s is a member of %s, so every account it covers holds that group's privileges.", strings.Join(broad, ", "), label)
		case fbool(d, "default_empty") && nonDefault > 0:
			sev, impact = core.RiskMedium, core.ImpactRootOrEscape
			title = fmt.Sprintf("%s has %d members", label, nonDefault)
			expl = fmt.Sprintf("%s should be empty. Its members can take over domain controllers or the domain.", label)
		}
		if fbool(d, "member_truncated") {
			expl += fmt.Sprintf(" The member list shows the first %d.", len(members))
		}

		ev := domainEvidence(dom)
		ev["group"] = label
		ev["group_sid"] = sid
		ev["member_count"] = count
		ev["enabled_member_count"] = fintOr(d, "enabled_member_count", 0)
		ev["member_user"] = members
		ev["nested_group_count"] = fintOr(d, "nested_group_count", 0)
		if nested := fstrs(d, "nested_group_name"); len(nested) > 0 {
			for i := range nested {
				nested[i] = cleanText(nested[i], maxNameLen)
			}
			ev["nested_group_name"] = nested
		}
		if n := fintOr(d, "foreign_member_count", 0); n > 0 {
			ev["foreign_member_count"] = n
		}
		if n := fintOr(d, "unresolved_member_count", 0); n > 0 {
			ev["unresolved_member_count"] = n
		}
		if len(broad) > 0 {
			ev["broad_principal"] = broad
		}
		out = append(out, spec{
			rule:     RulePrivilegedGroupMembers,
			title:    title,
			severity: sev,
			impact:   impact,
			asset: core.Asset{
				Type:     "ad_group",
				ID:       dom.target + ":group:" + sid,
				Name:     label,
				Host:     dom.target,
				Location: dom.dns,
				Scope:    core.AssetScopeHost,
			},
			evidence:    ev,
			plan:        planGroupReview(label, sid, len(broad) > 0),
			explanation: expl,
		}.finding(now))
	}
	return out
}

func evalKrbtgtAge(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, dom := range sortedDomains(domainViews(eval)) {
		if !fbool(dom.data, "krbtgt_found") {
			continue
		}
		age := fintOr(dom.data, "krbtgt_age_days", -1)
		if age <= KrbtgtMaxAgeDays {
			continue
		}
		ev := domainEvidence(dom)
		ev["krbtgt_password_age_days"] = age
		ev["threshold_days"] = KrbtgtMaxAgeDays
		out = append(out, spec{
			rule:        RuleKrbtgtPasswordAge,
			title:       fmt.Sprintf("krbtgt password unchanged for %d d", age),
			severity:    core.RiskMedium,
			impact:      core.ImpactRootOrEscape,
			law:         core.LawZT01,
			asset:       domainAsset(dom),
			evidence:    ev,
			plan:        planKrbtgt(fstr(dom.data, "krbtgt_sid")),
			explanation: fmt.Sprintf("The krbtgt key of %s is %d days old. Tickets forged with a stolen key stay valid until it is reset twice.", dom.label(), age),
		}.finding(now))
	}
	return out
}

func evalMachineAccountQuota(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, dom := range sortedDomains(domainViews(eval)) {
		if !fbool(dom.data, "maq_known") {
			continue
		}
		maq := fintOr(dom.data, "machine_account_quota", 0)
		if maq <= 0 {
			continue
		}
		ev := domainEvidence(dom)
		ev["machine_account_quota"] = maq
		out = append(out, spec{
			rule:        RuleMachineAccountQuota,
			title:       fmt.Sprintf("Any domain user can create %d computer accounts", maq),
			severity:    core.RiskMedium,
			impact:      core.ImpactServiceCompromise,
			law:         core.LawZT05,
			asset:       domainAsset(dom),
			evidence:    ev,
			plan:        planMAQ(dom.sid),
			explanation: fmt.Sprintf("ms-DS-MachineAccountQuota is %d in %s. Attacker-created computer accounts are a common step in delegation abuse.", maq, dom.label()),
		}.finding(now))
	}
	return out
}

func evalLAPSMissing(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, dom := range sortedDomains(domainViews(eval)) {
		eligible := fintOr(dom.data, "laps_eligible_count", 0)
		missing := fintOr(dom.data, "laps_missing_count", 0)
		if eligible <= 0 || missing <= 0 {
			continue
		}
		hosts := fstrs(dom.data, "laps_missing_host")
		for i := range hosts {
			hosts[i] = cleanText(hosts[i], maxHostLen)
		}
		ev := domainEvidence(dom)
		ev["laps_eligible_count"] = eligible
		ev["laps_missing_count"] = missing
		ev["laps_missing_host"] = hosts
		expl := fmt.Sprintf("%d of %d enabled Windows computers in %s have no LAPS password expiry, so their local administrator passwords are not rotated by LAPS.", missing, eligible, dom.label())
		if missing == eligible {
			expl += " If LAPS is deployed, check that the audit account can read the expiry attributes."
		}
		out = append(out, spec{
			rule:        RuleLAPSMissing,
			title:       fmt.Sprintf("LAPS missing on %d of %d Windows computers", missing, eligible),
			severity:    core.RiskMedium,
			impact:      core.ImpactServiceCompromise,
			law:         core.LawZT01,
			asset:       domainAsset(dom),
			evidence:    ev,
			plan:        planLAPS(),
			explanation: expl,
		}.finding(now))
	}
	return out
}

func evalWeakPasswordPolicy(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, dom := range sortedDomains(domainViews(eval)) {
		if !fbool(dom.data, "policy_known") {
			continue
		}
		minLen := fintOr(dom.data, "policy_min_length", 0)
		lockout := fintOr(dom.data, "policy_lockout_threshold", 0)
		reversible := fbool(dom.data, "policy_reversible")
		var reasons []string
		high := false
		if minLen < BaselineMinLength {
			reasons = append(reasons, fmt.Sprintf("minimum length %d", minLen))
			if minLen < WeakMinLength {
				high = true
			}
		}
		switch {
		case lockout == 0:
			reasons = append(reasons, "no account lockout")
			high = true
		case lockout > BaselineLockoutMax:
			reasons = append(reasons, fmt.Sprintf("lockout after %d attempts", lockout))
		}
		if reversible {
			reasons = append(reasons, "reversible encryption enabled")
			high = true
		}
		if len(reasons) == 0 {
			continue
		}
		sev := core.RiskMedium
		if high {
			sev = core.RiskHigh
		}
		ev := domainEvidence(dom)
		ev["policy_min_length"] = minLen
		ev["policy_lockout_threshold"] = lockout
		ev["policy_complexity"] = fbool(dom.data, "policy_complexity")
		ev["policy_reversible"] = reversible
		ev["policy_issue"] = reasons
		out = append(out, spec{
			rule:        RuleWeakPasswordPolicy,
			title:       fmt.Sprintf("Weak domain password policy (%s)", strings.Join(reasons, ", ")),
			severity:    sev,
			impact:      core.ImpactDataExposure,
			law:         core.LawZT01,
			asset:       domainAsset(dom),
			evidence:    ev,
			plan:        planPolicy(dom.dns, minLen, lockout, reversible),
			explanation: fmt.Sprintf("The default password policy of %s has %s. Baseline: length %d or more, lockout after at most %d attempts, no reversible encryption. Fine-grained policies are not read.", dom.label(), strings.Join(reasons, ", "), BaselineMinLength, BaselineLockoutMax),
		}.finding(now))
	}
	return out
}

// evalNotProtectedUsers aggregates privileged accounts outside Protected Users per domain. Service
// accounts (with SPNs) and the built-in Administrator are left out: Microsoft advises against adding
// service accounts, and one break-glass account usually stays outside.
func evalNotProtectedUsers(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	doms := domainViews(eval)
	type bucket struct {
		names []string
		sids  []string
	}
	byDomain := make(map[string]*bucket)
	for _, u := range usersOf(eval) {
		if !u.enabled || !u.privileged || u.inProtectedUsers || u.spnCount > 0 || u.rid == ridAdministrator || !u.interactiveUser() {
			continue
		}
		if !fbool(doms[u.dom.target].data, "protected_users_found") {
			continue
		}
		b := byDomain[u.dom.target]
		if b == nil {
			b = &bucket{}
			byDomain[u.dom.target] = b
		}
		b.names = append(b.names, u.name)
		b.sids = append(b.sids, u.sid)
	}
	targets := make([]string, 0, len(byDomain))
	for t := range byDomain {
		targets = append(targets, t)
	}
	sort.Strings(targets)
	var out []core.Finding
	for _, t := range targets {
		b := byDomain[t]
		dom := doms[t]
		names := append([]string(nil), b.names...)
		sortFold(names)
		ev := domainEvidence(dom)
		ev["account_count"] = len(b.names)
		ev["sample_user"] = capList(names, sampleCap)
		out = append(out, spec{
			rule:        RulePrivilegedNotProtected,
			title:       fmt.Sprintf("%d privileged accounts outside Protected Users", len(b.names)),
			severity:    core.RiskMedium,
			impact:      core.ImpactRootOrEscape,
			law:         core.LawZT05,
			asset:       domainAsset(dom),
			evidence:    ev,
			plan:        planProtectedUsers(dom.sid, b.sids),
			explanation: fmt.Sprintf("%d privileged accounts in %s are not in Protected Users, so their credentials can be cached, delegated, and used with NTLM or RC4.", len(b.names), dom.label()),
		}.finding(now))
	}
	return out
}
