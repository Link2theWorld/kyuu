package ad

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Plans use the ActiveDirectory module of PowerShell. KYUU never runs them. Objects are addressed by SID (validated),
// so names from the directory never reach a command line. A change that can lock administrators out or stop a service
// comes as a sentence that says what to look at first, with the command in it.

// Remediation template IDs.
const (
	TemplateDisableAccount   = "AD/disable-stale-privileged"
	TemplateRenewPassword    = "AD/renew-old-password"
	TemplatePasswordRequired = "AD/password-required"
	TemplateKerberoast       = "AD/kerberoast-hardening"
	TemplatePreauth          = "AD/require-preauth"
	TemplateDelegation       = "AD/remove-unconstrained-delegation"
	TemplateKrbtgt           = "AD/rotate-krbtgt"
	TemplateMAQ              = "AD/machine-account-quota"
	TemplateLAPS             = "AD/deploy-laps"
	TemplateAdminCount       = "AD/clear-admincount"
	TemplatePolicy           = "AD/password-policy"
	TemplateReversible       = "AD/disable-reversible-encryption"
	TemplateDES              = "AD/disable-des"
	TemplateProtectedUsers   = "AD/protected-users"
	TemplateGroupReview      = "AD/privileged-group-review"
)

// Templates returns the fixes for a domain.
func Templates() []core.RemediationTemplate {
	var out []core.RemediationTemplate
	for _, t := range []struct {
		id    string
		write func(core.Finding) core.RemediationPlan
	}{
		{TemplateDisableAccount, writeDisableAccount},
		{TemplateRenewPassword, func(f core.Finding) core.RemediationPlan {
			return core.RemediationPlan{Before: renew(f)}
		}},
		{TemplatePasswordRequired, func(f core.Finding) core.RemediationPlan {
			p := change(f, "Set-ADAccountControl", "-PasswordNotRequired $false", "-PasswordNotRequired $true")
			p.Before = append(renew(f), p.Before...)
			return p
		}},
		{TemplateKerberoast, writeKerberoast},
		{TemplatePreauth, func(f core.Finding) core.RemediationPlan {
			p := change(f, "Set-ADAccountControl", "-DoesNotRequirePreAuth $false", "-DoesNotRequirePreAuth $true")
			p.After = renew(f)
			return p
		}},
		{TemplateDelegation, writeDelegation},
		{TemplateKrbtgt, writeKrbtgt},
		{TemplateMAQ, writeMAQ},
		{TemplateLAPS, writeLAPS},
		{TemplateAdminCount, func(f core.Finding) core.RemediationPlan {
			p := change(f, "Set-ADUser", "-Clear adminCount", "-Replace @{adminCount=1}")
			p.After = append(p.After, remediation.Note("ad_inherit", "name", f.Asset.Name))
			return p
		}},
		{TemplatePolicy, writePolicy},
		{TemplateReversible, func(f core.Finding) core.RemediationPlan {
			p := change(f, "Set-ADUser", "-AllowReversiblePasswordEncryption $false", "-AllowReversiblePasswordEncryption $true")
			p.Before = append(p.Before, remediation.Note("ad_readable", "name", f.Asset.Name))
			p.After = renew(f)
			return p
		}},
		{TemplateDES, writeDES},
		{TemplateProtectedUsers, writeProtectedUsers},
		{TemplateGroupReview, writeGroupReview},
	} {
		out = append(out, remediation.Elsewhere{
			Name: t.id, On: func(core.Finding) string { return "Active Directory" }, Write: t.write,
		})
	}
	return out
}

// set returns the command that changes the object of a finding, or nothing without a valid SID.
func set(f core.Finding, cmdlet, change string) string {
	id := psIdentity(fstr(f.Evidence, "sid"))
	if id == "" {
		return ""
	}
	return strings.TrimSpace(cmdlet + " -Identity " + id + " " + change)
}

// change returns the plan that changes one thing of an account, which back turns around.
func change(f core.Finding, cmdlet, there, back string) core.RemediationPlan {
	do := set(f, cmdlet, there)
	if do == "" {
		return core.RemediationPlan{}
	}
	return core.RemediationPlan{
		Before:   []core.PlanNote{remediation.Note("ad_where")},
		Commands: []string{do},
		Undo:     []string{set(f, cmdlet, back)},
	}
}

func takeBack(command string) core.PlanNote {
	return remediation.Note("ad_take_back", "command", command)
}

// renew says how to give the account a new password. The old one cannot be brought back, and whatever has it stored
// stops, so this is no command.
func renew(f core.Finding) []core.PlanNote {
	return []core.PlanNote{
		remediation.Note("ad_renew", "name", f.Asset.Name),
		remediation.Note("ad_renew_users", "name", f.Asset.Name),
	}
}

// services names what runs as the account, from its service principal names.
func services(f core.Finding) string {
	return strings.Join(fstrs(f.Evidence, "spn_service"), ", ")
}

func writeDisableAccount(f core.Finding) core.RemediationPlan {
	off, on := set(f, "Disable-ADAccount", ""), set(f, "Enable-ADAccount", "")
	others := fstrs(f.Evidence, "other_admins")
	switch {
	case off == "":
		return core.RemediationPlan{}
	case services(f) != "":
		return core.RemediationPlan{Before: []core.PlanNote{
			remediation.Note("ad_service_look", "name", f.Asset.Name, "services", services(f), "command", off), takeBack(on),
		}}
	case len(others) == 0:
		return core.RemediationPlan{Before: []core.PlanNote{
			remediation.Note("ad_only_admin", "days", strconv.Itoa(StalePrivilegedDays), "name", f.Asset.Name, "command", off), takeBack(on),
		}}
	}
	return core.RemediationPlan{
		Before: []core.PlanNote{
			remediation.Note("ad_where"),
			remediation.Note("ad_account_off", "name", f.Asset.Name),
			remediation.Note("ad_admins_left", "names", strings.Join(others, ", ")),
		},
		Commands: []string{off},
		Undo:     []string{on},
	}
}

// encTypes returns the change that gives an account back the encryption types it had.
func encTypes(value int64) string {
	if value < 0 {
		return "-Clear 'msDS-SupportedEncryptionTypes'"
	}
	return fmt.Sprintf("-Replace @{'msDS-SupportedEncryptionTypes'=%d}", value)
}

func writeKerberoast(f core.Finding) core.RemediationPlan {
	name := f.Asset.Name
	var p core.RemediationPlan
	if groups := fstrs(f.Evidence, "privileged_groups"); len(groups) > 0 {
		p.Before = append(p.Before, remediation.Note("ad_leave_groups", "name", name, "groups", groupList(groups)))
	}
	p.Before = append(p.Before,
		remediation.Note("ad_managed_account", "name", name, "services", services(f)),
		remediation.Note("ad_long_random", "name", name))
	if only := set(f, "Set-ADUser", "-KerberosEncryptionType AES128,AES256"); only != "" {
		p.Before = append(p.Before, remediation.Note("ad_aes_only", "name", name, "command", only),
			takeBack(set(f, "Set-ADUser", encTypes(fintOr(f.Evidence, "kerberos_enc_types", -1)))))
	}
	return p
}

func writeDelegation(f core.Finding) core.RemediationPlan {
	cmdlet := "Set-ADUser"
	if f.Asset.Type == "computer" {
		cmdlet = "Set-ADComputer"
	}
	off := set(f, cmdlet, "-TrustedForDelegation $false")
	if off == "" {
		return core.RemediationPlan{}
	}
	return core.RemediationPlan{Before: []core.PlanNote{
		remediation.Note("ad_delegation_look", "name", f.Asset.Name, "command", off),
		takeBack(set(f, cmdlet, "-TrustedForDelegation $true")),
		remediation.Note("ad_delegation_limit", "name", f.Asset.Name),
	}}
}

func writeKrbtgt(core.Finding) core.RemediationPlan {
	return core.RemediationPlan{Before: []core.PlanNote{
		remediation.Note("ad_in_step", "command", "repadmin /replsummary"),
		remediation.Note("ad_krbtgt_reset"),
		remediation.Note("ad_krbtgt_again"),
	}}
}

func writeMAQ(f core.Finding) core.RemediationPlan {
	quota := func(n int64) string { return fmt.Sprintf("-Replace @{'ms-DS-MachineAccountQuota'=%d}", n) }
	p := change(f, "Set-ADDomain", quota(0), quota(fintOr(f.Evidence, "machine_account_quota", 10)))
	p.Before = append(p.Before, remediation.Note("ad_joining"))
	p.After = append(p.After, remediation.Note("ad_join_right"))
	return p
}

func writeLAPS(core.Finding) core.RemediationPlan {
	return core.RemediationPlan{Before: []core.PlanNote{
		remediation.Note("ad_laps_prepare", "command", "Update-LapsADSchema"),
		remediation.Note("ad_laps_right", "command", "Set-LapsADComputerSelfPermission -Identity <OU>"),
		remediation.Note("ad_laps_policy"),
		remediation.Note("ad_laps_read", "command", "Get-LapsADPassword -Identity <COMPUTER> -AsPlainText"),
	}}
}

// writePolicy names the settings of the group policy: domain controllers write them over what a command sets.
func writePolicy(f core.Finding) core.RemediationPlan {
	p := core.RemediationPlan{Before: []core.PlanNote{remediation.Note("ad_policy_page")}}
	if n := fintOr(f.Evidence, "policy_min_length", BaselineMinLength); n < BaselineMinLength {
		p.Before = append(p.Before, remediation.Note("ad_policy_length", "new", strconv.Itoa(BaselineMinLength), "old", strconv.FormatInt(n, 10)))
	}
	if n := fintOr(f.Evidence, "policy_lockout_threshold", BaselineLockoutMax); n == 0 || n > BaselineLockoutMax {
		p.Before = append(p.Before, remediation.Note("ad_policy_lockout", "new", strconv.Itoa(BaselineLockoutMax), "old", strconv.FormatInt(n, 10)))
	}
	if fbool(f.Evidence, "policy_reversible") {
		p.Before = append(p.Before, remediation.Note("ad_policy_readable"))
	}
	return p
}

func writeDES(f core.Finding) core.RemediationPlan {
	var p core.RemediationPlan
	if slices.Contains(fstrs(f.Evidence, "uac_flags"), "USE_DES_KEY_ONLY") {
		p = change(f, "Set-ADAccountControl", "-UseDESKeyOnly $false", "-UseDESKeyOnly $true")
	}
	if types := fintOr(f.Evidence, "kerberos_enc_types", -1); types >= 0 && desOnlyEncTypes(types) {
		q := change(f, "Set-ADUser", encTypes(-1), encTypes(types))
		p.Before, p.Commands, p.Undo = q.Before, append(p.Commands, q.Commands...), append(p.Undo, q.Undo...)
	}
	p.After = append([]core.PlanNote{remediation.Note("ad_strong_keys", "name", f.Asset.Name)}, renew(f)...)
	return p
}

func writeProtectedUsers(f core.Finding) core.RemediationPlan {
	group := psIdentity(fstr(f.Evidence, "group_sid"))
	names, ids := fstrs(f.Evidence, "sample_user"), fstrs(f.Evidence, "sample_sid")
	if group == "" || len(names) == 0 || len(ids) == 0 || psIdentity(ids[0]) == "" {
		return core.RemediationPlan{}
	}
	member := " -Identity " + group + " -Members " + psIdentity(ids[0])
	return core.RemediationPlan{Before: []core.PlanNote{
		remediation.Note("ad_protected_try", "name", names[0], "command", "Add-ADGroupMember"+member),
		takeBack("Remove-ADGroupMember" + member + " -Confirm:$false"),
		remediation.Note("ad_protected_effect"),
		remediation.Note("ad_protected_rest"),
	}}
}

// writeGroupReview names the page and no command: whoever takes a group out can lose their own rights with it.
func writeGroupReview(f core.Finding) core.RemediationPlan {
	if f.Severity == core.RiskPass {
		return core.RemediationPlan{}
	}
	if broad := fstrs(f.Evidence, "broad_principal"); len(broad) > 0 {
		return core.RemediationPlan{Before: []core.PlanNote{
			remediation.Note("ad_own_name"),
			remediation.Note("ad_broad_members", "group", f.Asset.Name, "names", strings.Join(broad, ", ")),
		}}
	}
	return core.RemediationPlan{Before: []core.PlanNote{remediation.Note("ad_members", "group", f.Asset.Name)}}
}
