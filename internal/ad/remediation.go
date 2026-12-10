package ad

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Remediation plans use the ActiveDirectory PowerShell module. KYUU never runs them. Objects are
// addressed by SID (validated), so directory-supplied names never reach a command line.

// Remediation template IDs.
const (
	TemplateDisableAccount   = "AD/disable-stale-privileged"
	TemplatePasswordExpires  = "AD/password-expires"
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

func withName(cmd, name string) string {
	if n := commentName(name); n != "" {
		return cmd + "  # " + n
	}
	return cmd
}

func userPlan(template string, u userView, notes string, cmds ...string) core.RemediationPlan {
	id := psIdentity(u.sid)
	plan := core.RemediationPlan{TemplateID: template, Notes: notes, Params: map[string]string{"sid": u.sid}}
	if id == "" {
		return plan
	}
	for _, c := range cmds {
		plan.Commands = append(plan.Commands, withName(fmt.Sprintf(c, id), u.name))
	}
	return plan
}

func planDisableAccount(u userView) core.RemediationPlan {
	return userPlan(TemplateDisableAccount, u,
		"Confirm the owner. Disable the account, or remove it from privileged groups if it is still needed.",
		"Get-ADUser -Identity %s -Properties lastLogonTimestamp,memberOf",
		"Disable-ADAccount -Identity %s")
}

func planPasswordExpires(u userView) core.RemediationPlan {
	return userPlan(TemplatePasswordExpires, u,
		"Let the password expire, or move the account to a fine-grained policy with a long password.",
		"Set-ADUser -Identity %s -PasswordNeverExpires $false")
}

func planPasswordRequired(u userView) core.RemediationPlan {
	return userPlan(TemplatePasswordRequired, u,
		"Require a password, then set a new long password for the account.",
		"Set-ADAccountControl -Identity %s -PasswordNotRequired $false",
		"Set-ADUser -Identity %s -ChangePasswordAtLogon $true")
}

func planKerberoast(u userView) core.RemediationPlan {
	notes := "Move the service to a group Managed Service Account, or give it a random password of 25+ characters and allow only AES."
	if u.privileged {
		notes = "Remove the account from privileged groups or remove its SPN. " + notes
	}
	return userPlan(TemplateKerberoast, u, notes,
		"Get-ADUser -Identity %s -Properties servicePrincipalName,msDS-SupportedEncryptionTypes",
		"Set-ADUser -Identity %s -KerberosEncryptionType AES128,AES256")
}

func planPreauth(u userView) core.RemediationPlan {
	return userPlan(TemplatePreauth, u,
		"Require Kerberos pre-authentication, then reset the account password.",
		"Set-ADAccountControl -Identity %s -DoesNotRequirePreAuth $false")
}

func planDelegation(cmdlet, sid, name string) core.RemediationPlan {
	plan := core.RemediationPlan{
		TemplateID: TemplateDelegation,
		Notes:      "Remove unconstrained delegation. If the service needs delegation, use constrained or resource-based constrained delegation.",
		Params:     map[string]string{"sid": sid},
	}
	if id := psIdentity(sid); id != "" {
		plan.Commands = []string{withName(fmt.Sprintf("%s -Identity %s -TrustedForDelegation $false", cmdlet, id), name)}
	}
	return plan
}

func planKrbtgt(sid string) core.RemediationPlan {
	plan := core.RemediationPlan{
		TemplateID: TemplateKrbtgt,
		Notes:      "Reset the krbtgt password twice, letting replication finish between the resets (Microsoft New-KrbtgtKeys.ps1).",
	}
	if id := psIdentity(sid); id != "" {
		plan.Params = map[string]string{"sid": sid}
		plan.Commands = []string{fmt.Sprintf("Get-ADUser -Identity %s -Properties PasswordLastSet", id)}
	} else {
		plan.Commands = []string{"Get-ADUser -Identity krbtgt -Properties PasswordLastSet"}
	}
	return plan
}

func planMAQ(domainSID string) core.RemediationPlan {
	plan := core.RemediationPlan{
		TemplateID: TemplateMAQ,
		Notes:      "Set ms-DS-MachineAccountQuota to 0 and delegate computer joins to a dedicated group.",
	}
	if id := psIdentity(domainSID); id != "" {
		plan.Params = map[string]string{"domain_sid": domainSID}
		plan.Commands = []string{fmt.Sprintf("Set-ADDomain -Identity %s -Replace @{'ms-DS-MachineAccountQuota'=0}", id)}
	} else {
		plan.Commands = []string{"Get-ADDomain | Set-ADDomain -Replace @{'ms-DS-MachineAccountQuota'=0}"}
	}
	return plan
}

func planLAPS() core.RemediationPlan {
	return core.RemediationPlan{
		TemplateID: TemplateLAPS,
		Notes:      "Deploy Windows LAPS to the listed computers and confirm the expiry attribute is set.",
		Commands: []string{
			"Get-ADComputer -Filter 'Enabled -eq $true' -Properties msLAPS-PasswordExpirationTime,ms-Mcs-AdmPwdExpirationTime,operatingSystem",
		},
	}
}

func planAdminCount(u userView) core.RemediationPlan {
	return userPlan(TemplateAdminCount, u,
		"Clear adminCount, then re-enable permission inheritance on the account.",
		"Set-ADUser -Identity %s -Clear adminCount")
}

func planPolicy(domainDNS string, minLen, lockout int64, reversible bool) core.RemediationPlan {
	var args []string
	if minLen < BaselineMinLength {
		args = append(args, fmt.Sprintf("-MinPasswordLength %d", BaselineMinLength))
	}
	if lockout == 0 || lockout > BaselineLockoutMax {
		args = append(args, fmt.Sprintf("-LockoutThreshold %d", BaselineLockoutMax))
	}
	if reversible {
		args = append(args, "-ReversibleEncryptionEnabled $false")
	}
	identity := ""
	if domainDNS != "" && dnsNamePattern.MatchString(domainDNS) {
		identity = " -Identity " + psQuote(domainDNS)
	}
	return core.RemediationPlan{
		TemplateID: TemplatePolicy,
		Notes:      "Raise the default domain password policy to the baseline.",
		Commands:   []string{"Set-ADDefaultDomainPasswordPolicy" + identity + " " + strings.Join(args, " ")},
	}
}

func planReversible(u userView) core.RemediationPlan {
	return userPlan(TemplateReversible, u,
		"Turn off reversible encryption, then reset the password so the reversible copy is replaced.",
		"Set-ADUser -Identity %s -AllowReversiblePasswordEncryption $false",
		"Set-ADUser -Identity %s -ChangePasswordAtLogon $true")
}

func planDES(u userView) core.RemediationPlan {
	return userPlan(TemplateDES, u,
		"Allow AES only, then reset the password so AES keys are created.",
		"Set-ADAccountControl -Identity %s -UseDESKeyOnly $false",
		"Set-ADUser -Identity %s -KerberosEncryptionType AES128,AES256")
}

func planProtectedUsers(domainSID string, sids []string) core.RemediationPlan {
	plan := core.RemediationPlan{
		TemplateID: TemplateProtectedUsers,
		Notes:      "Add the accounts to Protected Users after testing: members cannot use NTLM, DES, RC4, or delegation.",
	}
	group := psIdentity(domainSID + "-525")
	if group == "" {
		return plan
	}
	sorted := append([]string(nil), sids...)
	sort.Strings(sorted)
	var members []string
	for _, s := range capList(sorted, 10) {
		if id := psIdentity(s); id != "" {
			members = append(members, id)
		}
	}
	if len(members) > 0 {
		plan.Commands = []string{fmt.Sprintf("Add-ADGroupMember -Identity %s -Members %s", group, strings.Join(members, ","))}
	}
	return plan
}

func planGroupReview(label, sid string, broad bool) core.RemediationPlan {
	notes := fmt.Sprintf("Review %s and remove accounts that do not need standing privilege.", label)
	if broad {
		notes = fmt.Sprintf("Remove the broad group from %s.", label)
	}
	plan := core.RemediationPlan{TemplateID: TemplateGroupReview, Notes: notes}
	if id := psIdentity(sid); id != "" {
		plan.Params = map[string]string{"group_sid": sid}
		plan.Commands = []string{fmt.Sprintf("Get-ADGroupMember -Identity %s -Recursive | Select-Object SamAccountName,objectClass", id)}
	}
	return plan
}
