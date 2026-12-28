package ad

import (
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// evalStalePrivileged flags enabled privileged accounts with no logon for StalePrivilegedDays.
// lastLogonTimestamp replicates with up to 14 days of lag, which the threshold absorbs. The built-in Administrator is
// left out: Microsoft keeps it for setting the domain up and for emergencies.
func evalStalePrivileged(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	users := usersOf(eval)
	var out []core.Finding
	for _, u := range users {
		if !u.canSignIn() || !u.privileged || !u.interactiveUser() || u.rid == ridAdministrator {
			continue
		}
		never := u.lastLogonDays < 0
		if never {
			if u.createdDays >= 0 && u.createdDays <= StalePrivilegedDays {
				continue
			}
		} else if u.lastLogonDays <= StalePrivilegedDays {
			continue
		}
		sev := core.RiskMedium
		if u.tier0 {
			sev = core.RiskHigh
		}
		title := fmt.Sprintf("Privileged account %s unused for %d d", titleName(u.name), u.lastLogonDays)
		expl := fmt.Sprintf("%s is enabled, belongs to %s, and has not logged on for %d days.", u.name, groupList(u.groups), u.lastLogonDays)
		if never {
			title = fmt.Sprintf("Privileged account %s never logged on", titleName(u.name))
			expl = fmt.Sprintf("%s is enabled, belongs to %s, and has never logged on.", u.name, groupList(u.groups))
		}
		ev := u.evidence()
		ev["last_logon_age_days"] = u.lastLogonDays
		ev["threshold_days"] = StalePrivilegedDays
		if len(u.spnServices) > 0 {
			ev["spn_service"] = u.spnServices
		}
		if others := activeAdmins(users, u); len(others) > 0 {
			ev["other_admins"] = others
		}
		out = append(out, spec{
			rule:        RuleStalePrivilegedAccount,
			title:       title,
			severity:    sev,
			impact:      core.ImpactRootOrEscape,
			law:         core.LawZT01,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateDisableAccount},
			explanation: expl,
		}.finding(now))
	}
	return out
}

// activeAdmins names the domain administrators besides u that signed in lately.
func activeAdmins(users []userView, u userView) []string {
	var names []string
	for _, o := range users {
		if o.dom.target == u.dom.target && o.sid != u.sid && o.canSignIn() && o.tier0 && o.interactiveUser() &&
			o.lastLogonDays >= 0 && o.lastLogonDays <= StalePrivilegedDays {
			names = append(names, o.name)
		}
	}
	sortFold(names)
	return capList(names, sampleCap)
}

// evalPrivilegedNeverExpires flags privileged accounts whose password is old and that nothing makes anyone change.
// That a password never expires is no problem by itself: Microsoft and NIST advise against passwords that expire.
func evalPrivilegedNeverExpires(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	doms := domainViews(eval)
	var out []core.Finding
	for _, u := range usersOf(eval) {
		if !u.canSignIn() || !u.privileged || !u.interactiveUser() || u.passwordDays <= OldPasswordDays {
			continue
		}
		ev := u.evidence()
		if hasUAC(u.uac, UACDontExpirePassword) {
			ev["uac_flags"] = []string{"DONT_EXPIRE_PASSWORD"}
		} else if limit, known := fint(doms[u.dom.target].data, "policy_max_age_days"); !known || limit != 0 {
			continue
		}
		ev["password_age_days"] = u.passwordDays
		ev["threshold_days"] = OldPasswordDays
		out = append(out, spec{
			rule:        RulePrivilegedNeverExpires,
			title:       fmt.Sprintf("Password of privileged account %s unchanged for %d d", titleName(u.name), u.passwordDays),
			severity:    core.RiskMedium,
			impact:      core.ImpactRootOrEscape,
			law:         core.LawZT01,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateRenewPassword},
			explanation: fmt.Sprintf("%s belongs to %s. Its password is %d days old and never expires.", u.name, groupList(u.groups), u.passwordDays),
		}.finding(now))
	}
	return out
}

func evalPrivilegedNotRequired(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, u := range usersOf(eval) {
		if !u.canSignIn() || !u.privileged || !u.interactiveUser() || !hasUAC(u.uac, UACPasswdNotRequired) {
			continue
		}
		ev := u.evidence()
		ev["uac_flags"] = []string{"PASSWD_NOTREQD"}
		out = append(out, spec{
			rule:        RulePrivilegedNotRequired,
			title:       fmt.Sprintf("Password not required on privileged account %s", titleName(u.name)),
			severity:    core.RiskHigh,
			impact:      core.ImpactRootOrEscape,
			law:         core.LawZT01,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplatePasswordRequired},
			explanation: fmt.Sprintf("%s belongs to %s and has PASSWD_NOTREQD set, so its password may be empty.", u.name, groupList(u.groups)),
		}.finding(now))
	}
	return out
}

// strongKeys reports whether tickets for the account are made with AES only, from a password that somebody set within
// a year. An older one can be from before the change to AES.
func (u userView) strongKeys() bool {
	return u.encTypes >= 0 && u.encTypes&encMask != 0 && u.encTypes&(encDESCRC|encDESMD5|encRC4) == 0 &&
		u.passwordDays >= 0 && u.passwordDays <= OldPasswordDays
}

func evalKerberoastable(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, u := range usersOf(eval) {
		if !u.enabled || u.spnCount <= 0 || !u.interactiveUser() || u.strongKeys() {
			continue
		}
		sev, impact := core.RiskMedium, core.ImpactDataExposure
		title := fmt.Sprintf("Kerberoastable account %s", titleName(u.name))
		expl := fmt.Sprintf("Any domain user can request a service ticket for %s and crack its password offline.", u.name)
		if u.privileged {
			sev, impact = core.RiskCritical, core.ImpactRootOrEscape
			title = fmt.Sprintf("Kerberoastable privileged account %s", titleName(u.name))
			expl += fmt.Sprintf(" The account belongs to %s.", groupList(u.groups))
		}
		ev := u.evidence()
		ev["spn_count"] = u.spnCount
		if len(u.spnServices) > 0 {
			ev["spn_service"] = u.spnServices
		}
		ev["password_age_days"] = u.passwordDays
		if u.encTypes >= 0 {
			ev["kerberos_enc_types"] = u.encTypes
		}
		out = append(out, spec{
			rule:        RuleKerberoastable,
			title:       title,
			severity:    sev,
			impact:      impact,
			law:         core.LawZT01,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateKerberoast},
			explanation: expl,
			attackPath:  []string{"any domain account", "TGS request for SPN of " + u.name, "offline password cracking"},
		}.finding(now))
	}
	return out
}

func evalASREPRoastable(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, u := range usersOf(eval) {
		if !u.canSignIn() || !hasUAC(u.uac, UACDontRequirePreauth) || !u.interactiveUser() {
			continue
		}
		sev, impact := core.RiskHigh, core.ImpactDataExposure
		title := fmt.Sprintf("AS-REP roastable account %s", titleName(u.name))
		expl := fmt.Sprintf("%s does not require Kerberos pre-authentication, so anyone who can reach a domain controller can get material to crack its password offline.", u.name)
		if u.privileged {
			sev, impact = core.RiskCritical, core.ImpactRootOrEscape
			title = fmt.Sprintf("AS-REP roastable privileged account %s", titleName(u.name))
			expl += fmt.Sprintf(" The account belongs to %s.", groupList(u.groups))
		}
		ev := u.evidence()
		ev["uac_flags"] = []string{"DONT_REQ_PREAUTH"}
		ev["password_age_days"] = u.passwordDays
		reach := core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"ldap"}, Detail: "Requires network access to a domain controller; no account needed"}
		out = append(out, spec{
			rule:        RuleASREPRoastable,
			title:       title,
			severity:    sev,
			impact:      impact,
			law:         core.LawZT01,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplatePreauth},
			explanation: expl,
			attackPath:  []string{"network access to a domain controller", "AS-REQ for " + u.name + " without pre-authentication", "offline password cracking"},
			reach:       &reach,
		}.finding(now))
	}
	return out
}

func evalUnconstrainedDelegation(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	doms := domainViews(eval)
	var out []core.Finding
	for _, f := range eval.FactsOfKind(FactKindComputer) {
		d := f.Data
		sid := fstr(d, "sid")
		if !validSID(sid) || !fbool(d, "enabled") || fbool(d, "domain_controller") {
			continue
		}
		uac := fintOr(d, "uac", 0)
		if !hasUAC(uac, UACTrustedForDelegation) {
			continue
		}
		dom := domainOf(doms, f)
		host := cleanText(fstr(d, "hostname"), maxHostLen)
		if host == "" {
			host = sid
		}
		ev := map[string]any{
			"domain_id": dom.id,
			"hostname":  host,
			"sid":       sid,
			"uac_flags": []string{"TRUSTED_FOR_DELEGATION"},
		}
		if dom.dns != "" {
			ev["domain"] = dom.dns
		}
		if os := cleanText(fstr(d, "os"), maxOSLen); os != "" {
			ev["os"] = os
		}
		out = append(out, spec{
			rule:     RuleUnconstrainedDelegation,
			title:    fmt.Sprintf("Unconstrained delegation on %s", cleanText(host, maxTitleName)),
			severity: core.RiskHigh,
			impact:   core.ImpactRootOrEscape,
			law:      core.LawZT05,
			asset: core.Asset{
				Type:     "computer",
				ID:       dom.target + ":computer:" + sid,
				Name:     host,
				Host:     dom.target,
				Location: dom.dns,
				Scope:    core.AssetScopeHost,
			},
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateDelegation},
			explanation: fmt.Sprintf("%s is trusted for unconstrained delegation. Every account that authenticates to it leaves a reusable ticket there, including domain controllers that can be coerced to connect.", host),
			attackPath:  []string{"compromise of " + host, "coerced authentication from a domain controller", "reuse of the cached ticket"},
		}.finding(now))
	}
	for _, u := range usersOf(eval) {
		if !u.enabled || !hasUAC(u.uac, UACTrustedForDelegation) || !u.interactiveUser() {
			continue
		}
		ev := u.evidence()
		ev["uac_flags"] = []string{"TRUSTED_FOR_DELEGATION"}
		out = append(out, spec{
			rule:        RuleUnconstrainedDelegation,
			title:       fmt.Sprintf("Unconstrained delegation on account %s", titleName(u.name)),
			severity:    core.RiskHigh,
			impact:      core.ImpactRootOrEscape,
			law:         core.LawZT05,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateDelegation},
			explanation: fmt.Sprintf("%s is trusted for unconstrained delegation. Services running as it receive reusable tickets of every user that authenticates to them.", u.name),
		}.finding(now))
	}
	return out
}

func evalAdminCountOrphan(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	doms := domainViews(eval)
	var out []core.Finding
	for _, u := range usersOf(eval) {
		if !u.enabled || u.adminCount != 1 || u.protectedMember || u.rid == ridAdministrator || u.rid == ridKrbtgt || !u.interactiveUser() {
			continue
		}
		expl := fmt.Sprintf("%s has adminCount=1 but is no longer in any AdminSDHolder-protected group. Permission inheritance stays disabled on the account.", u.name)
		if missing := forestGroupsMissing(doms[u.dom.target]); missing != "" {
			expl += " " + missing
		}
		ev := u.evidence()
		ev["admin_count"] = u.adminCount
		out = append(out, spec{
			rule:        RuleAdminCountOrphan,
			title:       fmt.Sprintf("Orphaned adminCount on %s", titleName(u.name)),
			severity:    core.RiskLow,
			impact:      core.ImpactLow,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateAdminCount},
			explanation: expl,
		}.finding(now))
	}
	return out
}

// forestGroupsMissing explains when forest-root groups could not be checked from this domain.
func forestGroupsMissing(d domainView) string {
	var missing []string
	for _, k := range fstrs(d.data, "unresolved_groups") {
		if k == GroupEnterpriseAdmins || k == GroupSchemaAdmins {
			missing = append(missing, groupLabel(k))
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return strings.Join(missing, " and ") + " were not found in this domain, so membership in them was not checked."
}

func evalReversibleEncryption(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, u := range usersOf(eval) {
		if !u.enabled || !hasUAC(u.uac, UACEncryptedTextPwdAllowed) || !u.interactiveUser() {
			continue
		}
		impact := core.ImpactDataExposure
		if u.privileged {
			impact = core.ImpactRootOrEscape
		}
		ev := u.evidence()
		ev["uac_flags"] = []string{"ENCRYPTED_TEXT_PWD_ALLOWED"}
		out = append(out, spec{
			rule:        RuleReversibleEncryption,
			title:       fmt.Sprintf("Reversible password encryption on %s", titleName(u.name)),
			severity:    core.RiskHigh,
			impact:      impact,
			law:         core.LawZT01,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateReversible},
			explanation: fmt.Sprintf("%s stores its password with reversible encryption. Anyone who reads the directory database recovers the password itself.", u.name),
		}.finding(now))
	}
	return out
}

func evalDESOnly(eval core.EvalContext) []core.Finding {
	now := evalNow(eval)
	var out []core.Finding
	for _, u := range usersOf(eval) {
		if !u.enabled || !u.interactiveUser() {
			continue
		}
		useDES := hasUAC(u.uac, UACUseDESKeyOnly)
		desTypes := u.encTypes >= 0 && desOnlyEncTypes(u.encTypes)
		if !useDES && !desTypes {
			continue
		}
		sev, impact := core.RiskMedium, core.ImpactDataExposure
		if u.privileged {
			sev, impact = core.RiskHigh, core.ImpactRootOrEscape
		}
		ev := u.evidence()
		if useDES {
			ev["uac_flags"] = []string{"USE_DES_KEY_ONLY"}
		}
		if u.encTypes >= 0 {
			ev["kerberos_enc_types"] = u.encTypes
		}
		out = append(out, spec{
			rule:        RuleDESOnlyKerberos,
			title:       fmt.Sprintf("DES-only Kerberos on %s", titleName(u.name)),
			severity:    sev,
			impact:      impact,
			law:         core.LawZT01,
			asset:       u.asset(),
			evidence:    ev,
			plan:        core.RemediationPlan{TemplateID: TemplateDES},
			explanation: fmt.Sprintf("%s is limited to DES Kerberos keys, which can be broken quickly.", u.name),
		}.finding(now))
	}
	return out
}
