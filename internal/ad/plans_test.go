package ad

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func planned(t *testing.T, dir *fakeDir) map[string][]core.Finding {
	t.Helper()
	return runRules(t, mustCollect(t, dir))
}

func codes(notes []core.PlanNote) string {
	var out []string
	for _, n := range notes {
		out = append(out, n.Code)
	}
	return strings.Join(out, " ")
}

// told joins all sentences of a plan.
func told(p core.RemediationPlan) string {
	var out []string
	for _, n := range slices.Concat(p.Before, p.After) {
		out = append(out, n.Text)
	}
	return strings.Join(out, "\n")
}

// admins adds accounts to the domain administrators of the directory.
func admins(dir *fakeDir, users ...Entry) *fakeDir {
	dir.users = append(dir.users, users...)
	for i := range dir.groups {
		if dir.groups[i].dn == dnDomainAdmins {
			for _, u := range users {
				dir.groups[i].members = append(dir.groups[i].members, u.DN)
			}
		}
	}
	return dir
}

func TestUnusedAdministrators(t *testing.T) {
	unused := func(extra map[string]any) Entry {
		attrs := map[string]any{"lastLogonTimestamp": daysAgo(200)}
		for k, v := range extra {
			attrs[k] = v
		}
		return testUser("old.adm", 1201, uacNormal, attrs)
	}
	disable, enable := "Disable-ADAccount -Identity '"+domSID(1201)+"'", "Enable-ADAccount -Identity '"+domSID(1201)+"'"

	dir := admins(hardenedDir(), unused(nil))
	f := one(t, planned(t, dir)[RuleStalePrivilegedAccount])
	if p := f.Remediation; codes(p.Before) != "ad_where ad_account_off ad_admins_left" ||
		!reflect.DeepEqual(p.Commands, []string{disable}) || !reflect.DeepEqual(p.Undo, []string{enable}) ||
		!strings.Contains(told(p), "Administrator, alice.adm") {
		t.Errorf("with other administrators: %+v", p)
	}

	// Nobody else signed in lately, so this may be the account that the domain is managed with.
	dir = admins(hardenedDir(), unused(nil))
	for i := range dir.users[:3] {
		dir.users[i].Attrs["lastlogontimestamp"] = [][]byte{[]byte(daysAgo(200))}
	}
	for _, f := range planned(t, dir)[RuleStalePrivilegedAccount] {
		if p := f.Remediation; len(p.Commands) != 0 || !strings.HasPrefix(codes(p.Before), "ad_only_admin") {
			t.Errorf("last administrator %s: %+v", f.Asset.Name, p)
		}
	}

	dir = admins(hardenedDir(), unused(map[string]any{"servicePrincipalName": "MSSQLSvc/sql01.example.com"}))
	f = one(t, planned(t, dir)[RuleStalePrivilegedAccount])
	if p := f.Remediation; len(p.Commands) != 0 || codes(p.Before) != "ad_service_look ad_take_back" ||
		!strings.Contains(told(p), "MSSQLSvc") || !strings.Contains(told(p), disable) || !strings.Contains(told(p), enable) {
		t.Errorf("account of a service: %+v", p)
	}

	// The built-in Administrator is for emergencies. Unused is how it should be.
	dir = hardenedDir()
	dir.users[0].Attrs["lastlogontimestamp"] = [][]byte{[]byte(daysAgo(900))}
	if fs := planned(t, dir)[RuleStalePrivilegedAccount]; len(fs) != 0 {
		t.Errorf("built-in Administrator: %v", brief(fs))
	}
}

func one(t *testing.T, fs []core.Finding) core.Finding {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("findings: %v", brief(fs))
	}
	return fs[0]
}

// A password that never expires is what Microsoft and NIST recommend by now. One that nobody changed for years is not.
func TestOldPasswordsOfAdministrators(t *testing.T) {
	cases := []struct {
		name  string
		uac   int64
		age   int
		limit string // maxPwdAge of the domain
		want  []string
	}{
		{"young", UACDontExpirePassword, 200, "", []string{}},
		{"old", UACDontExpirePassword, 400, "", []string{"old.adm/MEDIUM"}},
		{"old in a domain without a limit", 0, 400, "0", []string{"old.adm/MEDIUM"}},
		{"old in a domain without a limit, written the other way", 0, 400, "-9223372036854775808", []string{"old.adm/MEDIUM"}},
		{"expired", 0, 400, "-77760000000000", []string{}},
		{"limit unknown", 0, 400, "", []string{}},
	}
	for _, tc := range cases {
		dir := admins(hardenedDir(), testUser("old.adm", 1201, uacNormal|tc.uac, map[string]any{"pwdLastSet": daysAgo(tc.age)}))
		if tc.limit != "" {
			dir.domain.Attrs["maxpwdage"] = [][]byte{[]byte(tc.limit)}
		}
		got := planned(t, dir)[RulePrivilegedNeverExpires]
		if b := brief(got); !reflect.DeepEqual(b, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, b, tc.want)
			continue
		}
		for _, f := range got {
			// An old password that starts to expire is expired at once.
			if p := f.Remediation; len(p.Commands) != 0 || codes(p.Before) != "ad_renew ad_renew_users" {
				t.Errorf("%s: %+v", tc.name, p)
			}
		}
	}
}

func TestServiceAccountsWithStrongKeys(t *testing.T) {
	account := func(types, age int, groups ...string) map[string][]core.Finding {
		dir := hardenedDir()
		u := testUser("svc_sql", 1202, uacNormal, map[string]any{
			"servicePrincipalName": "MSSQLSvc/sql01.example.com", "msDS-SupportedEncryptionTypes": types, "pwdLastSet": daysAgo(age),
		})
		if len(groups) > 0 {
			return planned(t, admins(dir, u))
		}
		dir.users = append(dir.users, u)
		return planned(t, dir)
	}
	for _, tc := range []struct {
		types, age int
		want       []string
	}{
		{24, 30, []string{}},
		{24, 400, []string{"svc_sql/MEDIUM"}}, // the password may be from before the change to AES
		{28, 30, []string{"svc_sql/MEDIUM"}},  // RC4 is allowed as well
		{0, 30, []string{"svc_sql/MEDIUM"}},
	} {
		if b := brief(account(tc.types, tc.age)[RuleKerberoastable]); !reflect.DeepEqual(b, tc.want) {
			t.Errorf("types %d, password %d days old: %v, want %v", tc.types, tc.age, b, tc.want)
		}
	}

	p := one(t, account(4, 400)[RuleKerberoastable]).Remediation
	if len(p.Commands) != 0 || codes(p.Before) != "ad_managed_account ad_long_random ad_aes_only ad_take_back" ||
		!strings.Contains(told(p), "Set-ADUser -Identity '"+domSID(1202)+"' -KerberosEncryptionType AES128,AES256") ||
		!strings.Contains(told(p), "Set-ADUser -Identity '"+domSID(1202)+"' -Replace @{'msDS-SupportedEncryptionTypes'=4}") {
		t.Errorf("service account: %+v", p)
	}
	p = one(t, account(4, 400, "admin")[RuleKerberoastable]).Remediation
	if !strings.HasPrefix(codes(p.Before), "ad_leave_groups ad_managed_account") || !strings.Contains(told(p), "Domain Admins") {
		t.Errorf("service account of an administrator: %+v", p)
	}
}

func TestPlansOfADomain(t *testing.T) {
	id := func(rid uint32) string { return " -Identity '" + domSID(rid) + "' " }
	dir := insecureDir()
	type plan struct{ before, commands, after, undo string }
	want := map[string]map[string]plan{
		RulePrivilegedNotRequired: {"bob.adm": {
			"ad_renew ad_renew_users ad_where", "Set-ADAccountControl" + id(1106) + "-PasswordNotRequired $false",
			"", "Set-ADAccountControl" + id(1106) + "-PasswordNotRequired $true",
		}},
		RuleASREPRoastable: {"legacy_app": {
			"ad_where", "Set-ADAccountControl" + id(1110) + "-DoesNotRequirePreAuth $false",
			"ad_renew ad_renew_users", "Set-ADAccountControl" + id(1110) + "-DoesNotRequirePreAuth $true",
		}},
		RuleMachineAccountQuota: {"example.com": {
			"ad_where ad_joining", "Set-ADDomain -Identity '" + testDomainSID + "' -Replace @{'ms-DS-MachineAccountQuota'=0}",
			"ad_join_right", "Set-ADDomain -Identity '" + testDomainSID + "' -Replace @{'ms-DS-MachineAccountQuota'=10}",
		}},
		RuleAdminCountOrphan: {"henry.old": {
			"ad_where", "Set-ADUser" + id(1114) + "-Clear adminCount",
			"ad_inherit", "Set-ADUser" + id(1114) + "-Replace @{adminCount=1}",
		}},
		RuleReversibleEncryption: {"erin": {
			"ad_where ad_readable", "Set-ADUser" + id(1111) + "-AllowReversiblePasswordEncryption $false",
			"ad_renew ad_renew_users", "Set-ADUser" + id(1111) + "-AllowReversiblePasswordEncryption $true",
		}},
		RuleDESOnlyKerberos: {
			"frank": {
				"ad_where", "Set-ADAccountControl" + id(1112) + "-UseDESKeyOnly $false",
				"ad_strong_keys ad_renew ad_renew_users", "Set-ADAccountControl" + id(1112) + "-UseDESKeyOnly $true",
			},
			"grace": {
				"ad_where", "Set-ADUser" + id(1113) + "-Clear 'msDS-SupportedEncryptionTypes'",
				"ad_strong_keys ad_renew ad_renew_users", "Set-ADUser" + id(1113) + "-Replace @{'msDS-SupportedEncryptionTypes'=3}",
			},
		},
		RuleUnconstrainedDelegation: {
			"app01.example.com": {before: "ad_delegation_look ad_take_back ad_delegation_limit"},
			"kate.svc":          {before: "ad_delegation_look ad_take_back ad_delegation_limit"},
		},
		RuleKrbtgtPasswordAge:  {"example.com": {before: "ad_in_step ad_krbtgt_reset ad_krbtgt_again"}},
		RuleLAPSMissing:        {"example.com": {before: "ad_laps_prepare ad_laps_right ad_laps_policy ad_laps_read"}},
		RuleWeakPasswordPolicy: {"example.com": {before: "ad_policy_page ad_policy_length ad_policy_lockout"}},
		RulePrivilegedNotProtected: {
			"example.com": {before: "ad_protected_try ad_take_back ad_protected_effect ad_protected_rest"},
		},
		RulePrivilegedGroupMembers: {
			"Print Operators":   {before: "ad_own_name ad_broad_members"},
			"Account Operators": {before: "ad_members"},
		},
	}
	got := planned(t, dir)
	for rule, plans := range want {
		for name, w := range plans {
			var found bool
			for _, f := range got[rule] {
				if f.Asset.Name != name {
					continue
				}
				found = true
				p := f.Remediation
				have := plan{codes(p.Before), strings.Join(p.Commands, "\n"), codes(p.After), strings.Join(p.Undo, "\n")}
				if have != w {
					t.Errorf("%s of %s:\n got  %+v\n want %+v", rule, name, have, w)
				}
			}
			if !found {
				t.Errorf("%s: no finding for %s", rule, name)
			}
		}
	}

	reading := regexp.MustCompile(`(^|\W)Get-`)
	for rule, fs := range got {
		for _, f := range fs {
			p := f.Remediation
			text := strings.Join(p.Commands, "\n")
			switch {
			case f.Severity == core.RiskPass:
				if codes(p.Before)+text != "" {
					t.Errorf("%s: a plan for what is no problem: %+v", rule, p)
				}
			case len(p.Before) == 0:
				t.Errorf("%s of %s says nothing", rule, f.Asset.Name)
			case len(p.Commands) > 0 && (len(p.Undo) == 0 || !strings.Contains(codes(p.Before), "ad_where")):
				t.Errorf("%s of %s: no way back or no place to run it: %+v", rule, f.Asset.Name, p)
			case len(p.Commands) > 0 && (len(p.Tried) != 1 || p.Tried[0].Code != "not_tried"):
				t.Errorf("%s of %s claims to be tried: %+v", rule, f.Asset.Name, p.Tried)
			}
			if strings.Contains(text, "#") || strings.Contains(text, "ChangePasswordAtLogon") || reading.MatchString(text) {
				t.Errorf("%s of %s: %s", rule, f.Asset.Name, text)
			}
		}
	}
}

// Nobody can be sure that every administrator gets along without NTLM, so none is added in one go.
func TestProtectedUsersStartWithOne(t *testing.T) {
	f := one(t, planned(t, insecureDir())[RulePrivilegedNotProtected])
	text := told(f.Remediation)
	add := "Add-ADGroupMember -Identity '" + testDomainSID + "-525' -Members '" + domSID(1106) + "'"
	if f.Severity != core.RiskLow || !strings.Contains(text, "for example bob.adm: "+add) || strings.Contains(text, "','") {
		t.Errorf("%s: %s", f.Severity, text)
	}
}
