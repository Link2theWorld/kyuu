package ad

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func factsByKind(facts []core.Fact) map[string][]core.Fact {
	out := make(map[string][]core.Fact)
	for _, f := range facts {
		out[f.Kind] = append(out[f.Kind], f)
	}
	return out
}

func userFact(t *testing.T, facts []core.Fact, name string) (core.Fact, bool) {
	t.Helper()
	for _, f := range facts {
		if f.Kind == FactKindUser && f.Data["username"] == name {
			return f, true
		}
	}
	return core.Fact{}, false
}

func groupFact(t *testing.T, facts []core.Fact, key string) core.Fact {
	t.Helper()
	for _, f := range facts {
		if f.Kind == FactKindGroup && f.Key == key {
			return f
		}
	}
	t.Fatalf("no ad.group fact for %s", key)
	return core.Fact{}
}

func TestCollectDomainFact(t *testing.T) {
	facts, err := collectFixture(insecureDir())
	if err != nil {
		t.Fatal(err)
	}
	byKind := factsByKind(facts)
	if len(byKind[FactKindDomain]) != 1 {
		t.Fatalf("want 1 domain fact, got %d", len(byKind[FactKindDomain]))
	}
	d := byKind[FactKindDomain][0]
	if d.TargetID != testTarget || d.Collector != CollectorID {
		t.Fatalf("unexpected target/collector %s/%s", d.TargetID, d.Collector)
	}
	want := map[string]any{
		"domain":                   "example.com",
		"domain_id":                "corp",
		"domain_sid":               testDomainSID,
		"policy_known":             true,
		"policy_min_length":        7,
		"policy_lockout_threshold": 0,
		"policy_complexity":        true,
		"policy_reversible":        false,
		"maq_known":                true,
		"machine_account_quota":    10,
		"krbtgt_found":             true,
		"krbtgt_age_days":          900,
		"protected_users_found":    true,
		"laps_eligible_count":      3,
		"laps_missing_count":       1,
	}
	for k, v := range want {
		if !reflect.DeepEqual(d.Data[k], v) {
			t.Errorf("domain fact %s = %#v, want %#v", k, d.Data[k], v)
		}
	}
	if got := d.Data["laps_missing_host"]; !reflect.DeepEqual(got, []string{"ws01.example.com"}) {
		t.Errorf("laps_missing_host = %#v", got)
	}
	if got := d.Data["unresolved_groups"]; !reflect.DeepEqual(got, []string{}) {
		t.Errorf("unresolved_groups = %#v", got)
	}
	if got := d.Data["degraded_checks"]; !reflect.DeepEqual(got, []string{}) {
		t.Errorf("degraded_checks = %#v", got)
	}
	if d.CollectedAt != testNow {
		t.Errorf("CollectedAt = %v, want injected clock", d.CollectedAt)
	}
}

func TestCollectNestedAndPrimaryGroupMembership(t *testing.T) {
	facts, err := collectFixture(insecureDir())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"Administrator": {GroupAdministrators, GroupDomainAdmins, GroupEnterpriseAdmins, GroupGPCreatorOwners, GroupSchemaAdmins},
		"alice.adm":     {GroupAdministrators, GroupDomainAdmins},
		"bob.adm":       {GroupAdministrators, GroupDomainAdmins}, // via nested Tier0 Ops (which cycles back)
		"dave":          {GroupAdministrators, GroupDomainAdmins}, // via primaryGroupID 512 only
		"mallory.adm":   {GroupAccountOperators},
		"svc_backup":    {GroupBackupOperators},
		"carol":         {GroupDnsAdmins},
		"svc_sql":       {},
		"henry.old":     {},
	}
	for name, want := range cases {
		f, ok := userFact(t, facts, name)
		if !ok {
			t.Fatalf("missing ad.user fact for %s", name)
		}
		got := f.Data["privileged_groups"].([]string)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s privileged_groups = %v, want %v", name, got, want)
		}
		if priv := f.Data["privileged"].(bool); priv != (len(want) > 0) {
			t.Errorf("%s privileged = %v", name, priv)
		}
	}
	alice, _ := userFact(t, facts, "alice.adm")
	if alice.Data["protected_users_member"] != true || alice.Data["tier0"] != true {
		t.Errorf("alice.adm flags: %v", alice.Data)
	}
	dave, _ := userFact(t, facts, "dave")
	if dave.Data["protected_group_member"] != true || dave.Data["last_logon_age_days"] != -1 {
		t.Errorf("dave flags: %v", dave.Data)
	}

	da := groupFact(t, facts, GroupDomainAdmins)
	if da.Data["member_count"] != 4 || da.Data["nested_group_count"] != 1 {
		t.Errorf("Domain Admins summary: %v", da.Data)
	}
	if got := da.Data["member_user"]; !reflect.DeepEqual(got, []string{"Administrator", "alice.adm", "bob.adm", "dave"}) {
		t.Errorf("Domain Admins members = %v", got)
	}
	printOps := groupFact(t, facts, GroupPrintOperators)
	if got := printOps.Data["broad_principal"]; !reflect.DeepEqual(got, []string{"Authenticated Users"}) || printOps.Data["foreign_member_count"] != 1 {
		t.Errorf("Print Operators summary: %v", printOps.Data)
	}
	if server := groupFact(t, facts, GroupServerOperators); server.Data["member_count"] != 0 {
		t.Errorf("Server Operators should be empty: %v", server.Data)
	}
}

func TestCollectEmitsOnlyRelevantObjects(t *testing.T) {
	facts, err := collectFixture(insecureDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"judy", "Guest", "krbtgt"} {
		if _, ok := userFact(t, facts, name); ok {
			t.Errorf("%s should not produce an ad.user fact", name)
		}
	}
	ivan, ok := userFact(t, facts, "ivan")
	if !ok || ivan.Data["enabled"] != false || ivan.Data["upn_user"] != "ivan@example.org" {
		t.Errorf("disabled account ivan should be kept for correlation: %v", ivan.Data)
	}
	comps := factsByKind(facts)[FactKindComputer]
	if len(comps) != 1 || comps[0].Data["hostname"] != "app01.example.com" {
		t.Fatalf("want only APP01 as computer fact, got %v", comps)
	}
	for _, f := range facts {
		for k := range f.Data {
			if strings.Contains(k, "dn") && k != "domain" {
				t.Errorf("fact %s carries a DN-like key %q", f.Kind, k)
			}
		}
	}
}

func TestCollectUsesPagingAndOnlySafeAttributes(t *testing.T) {
	dir := insecureDir()
	if _, err := collectFixture(dir); err != nil {
		t.Fatal(err)
	}
	userPages := 0
	forbidden := []string{"unicodepwd", "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword",
		"mslaps-encrypteddsrmpassword", "supplementalcredentials", "dbcspwd", "ntpwdhistory", "lmpwdhistory", "userpassword"}
	for _, c := range dir.calls {
		if c.Filter == userFilter {
			userPages++
			if c.PageSize != 2 {
				t.Errorf("user search page size = %d, want 2", c.PageSize)
			}
		}
		for _, a := range c.Attributes {
			for _, bad := range forbidden {
				if strings.EqualFold(a, bad) {
					t.Errorf("collector requested secret attribute %q", a)
				}
			}
		}
	}
	if want := (len(dir.users) + 1) / 2; userPages != want {
		t.Errorf("user search used %d pages, want %d", userPages, want)
	}
}

func TestCollectReadsEachGroupOnce(t *testing.T) {
	dir := insecureDir()
	if _, err := collectFixture(dir); err != nil {
		t.Fatal(err)
	}
	reads := make(map[string]int)
	for _, c := range dir.calls {
		if c.Scope == ScopeBase && len(c.Attributes) == 1 && c.Attributes[0] == "member" {
			reads[strings.ToLower(c.BaseDN)]++
		}
	}
	for dn, n := range reads {
		if n != 1 {
			t.Errorf("group %s read %d times", dn, n)
		}
	}
	if reads[strings.ToLower(dnTier0Ops)] != 1 {
		t.Errorf("nested group Tier0 Ops was not expanded")
	}
}

func TestCollectRangeRetrievalMatchesPlainRead(t *testing.T) {
	plain, err := collectFixture(insecureDir())
	if err != nil {
		t.Fatal(err)
	}
	ranged := insecureDir()
	ranged.rangeSize = 1
	got, err := collectFixture(ranged)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plain, got) {
		t.Fatal("facts differ when member is returned in ranges")
	}
	sawRange := false
	for _, c := range ranged.calls {
		if len(c.Attributes) == 1 && strings.HasPrefix(c.Attributes[0], "member;range=") {
			sawRange = true
		}
	}
	if !sawRange {
		t.Fatal("range continuation was never requested")
	}
}

func TestCollectDegradesWhenDomainObjectUnreadable(t *testing.T) {
	dir := insecureDir()
	dir.domainErr = &ResultError{Code: ResultInsufficientAccessRights, Message: "denied"}
	facts, err := collectFixture(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := factsByKind(facts)[FactKindDomain][0]
	if d.Data["policy_known"] != false || d.Data["maq_known"] != false {
		t.Errorf("policy should be unknown: %v", d.Data)
	}
	if d.Data["domain_sid"] != testDomainSID {
		t.Errorf("domain SID should be inferred from accounts, got %v", d.Data["domain_sid"])
	}
	if got := d.Data["degraded_checks"]; !reflect.DeepEqual(got, []string{"domain_object_unreadable"}) {
		t.Errorf("degraded_checks = %v", got)
	}
	if dave, ok := userFact(t, facts, "dave"); !ok || dave.Data["privileged"] != true {
		t.Error("membership should still resolve with an inferred domain SID")
	}
}

func TestCollectDegradesWhenPolicyAttributesHidden(t *testing.T) {
	dir := insecureDir()
	limited := mkEntry(testBase, map[string]any{"objectSid": encodeSID(testDomainSID)})
	dir.domain = &limited
	facts, err := collectFixture(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := factsByKind(facts)[FactKindDomain][0]
	want := []string{"machine_account_quota_unreadable", "password_policy_unreadable"}
	if got := d.Data["degraded_checks"]; !reflect.DeepEqual(got, want) {
		t.Errorf("degraded_checks = %v, want %v", got, want)
	}
}

func TestCollectDegradesWhenGroupUnreadable(t *testing.T) {
	dir := insecureDir()
	dir.memberErr = map[string]error{strings.ToLower(dnBackupOps): &ResultError{Code: ResultInsufficientAccessRights}}
	facts, err := collectFixture(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := factsByKind(facts)[FactKindDomain][0]
	if got := d.Data["degraded_checks"]; !reflect.DeepEqual(got, []string{"membership_unreadable"}) {
		t.Errorf("degraded_checks = %v", got)
	}
}

func TestCollectFailsOnSearchError(t *testing.T) {
	dir := insecureDir()
	dir.memberErr = map[string]error{strings.ToLower(dnDomainAdmins): errors.New("connection reset")}
	if _, err := collectFixture(dir); err == nil {
		t.Fatal("want error for a failed member read")
	}
	dir = insecureDir()
	dir.domainErr = errors.New("connection reset")
	if _, err := collectFixture(dir); err == nil {
		t.Fatal("want error for a failed domain read")
	}
}

func TestCollectChildDomainReportsUnresolvedForestGroups(t *testing.T) {
	dir := insecureDir()
	var kept []testGroup
	for _, g := range dir.groups {
		if g.dn != dnEnterprise && g.dn != dnSchema {
			kept = append(kept, g)
		}
	}
	dir.groups = kept
	for i := range dir.groups {
		if dir.groups[i].dn == dnAdmins {
			dir.groups[i].members = []string{dnDomainAdmins, userDN("Administrator")}
		}
	}
	facts, err := collectFixture(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := factsByKind(facts)[FactKindDomain][0]
	if got := d.Data["unresolved_groups"]; !reflect.DeepEqual(got, []string{GroupEnterpriseAdmins, GroupSchemaAdmins}) {
		t.Errorf("unresolved_groups = %v", got)
	}
}

func TestCollectSanitizesUntrustedNames(t *testing.T) {
	dir := insecureDir()
	hostile := "evil\u202e\n\x1b[31m`x`" + string([]byte{0xff, 0xfe}) + strings.Repeat("A", 500)
	longDN := "CN=" + strings.Repeat("x", 20000) + ",OU=Deep," + testBase
	evil := testUser("placeholder", 1300, uacNormal|UACDontRequirePreauth, map[string]any{
		"sAMAccountName":       hostile,
		"userPrincipalName":    "a\u200bb@example.com",
		"servicePrincipalName": "HTTP\x00/web",
	})
	evil.DN = longDN
	dir.users = append(dir.users, evil)
	dir.computers = append(dir.computers, testComputer("BAD$", 2100, UACWorkstationTrustAccount|UACTrustedForDelegation, "Windows\u2028Server", map[string]any{
		"dNSHostName": "bad\u202ehost.example.com",
	}))
	for i := range dir.groups {
		if dir.groups[i].dn == dnDomainAdmins {
			dir.groups[i].members = append(dir.groups[i].members, longDN)
		}
	}
	facts, err := collectFixture(dir)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range facts {
		for k, v := range f.Data {
			for _, s := range stringsOf(v) {
				assertClean(t, f.Kind+"."+k, s)
			}
		}
		if f.Kind == FactKindUser && f.Key == domSID(1300) {
			found = true
			name := f.Data["username"].(string)
			if len([]rune(name)) > maxNameLen+3 || !strings.HasPrefix(name, "evil\\u202e\\x0a\\x1b[31m\\x60x\\x60??") {
				t.Errorf("unexpected cleaned name %q", name)
			}
			if f.Data["privileged"] != true {
				t.Error("member reached through a 20k-character DN should still resolve")
			}
		}
	}
	if !found {
		t.Fatal("hostile account fact missing")
	}
}

func stringsOf(v any) []string {
	switch tv := v.(type) {
	case string:
		return []string{tv}
	case []string:
		return tv
	}
	return nil
}

func assertClean(t *testing.T, field, s string) {
	t.Helper()
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 || r == '`' || r == '\uFFFD' {
			t.Errorf("%s contains raw %U: %q", field, r, s)
			return
		}
	}
	if len([]rune(s)) > 300 {
		t.Errorf("%s is %d runes long", field, len([]rune(s)))
	}
}

func TestCollectRespectsContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &Collector{Domain: testDomainConfig(), Searcher: insecureDir()}
	if _, err := c.Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestFactsAreSortedAndStable(t *testing.T) {
	facts, err := collectFixture(insecureDir())
	if err != nil {
		t.Fatal(err)
	}
	var userKeys []string
	for _, f := range facts {
		if f.Kind == FactKindUser {
			userKeys = append(userKeys, f.Key)
		}
	}
	if !sort.StringsAreSorted(userKeys) {
		t.Errorf("user facts not sorted by SID: %v", userKeys)
	}
}
