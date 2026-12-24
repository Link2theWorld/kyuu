package ad

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func runRules(t *testing.T, facts []core.Fact) map[string][]core.Finding {
	t.Helper()
	eval := core.NewEvalContext(facts, nil, testNow)
	out := make(map[string][]core.Finding)
	for _, r := range DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("%s: %v", r.ID(), err)
		}
		for _, f := range fs {
			if f.RuleID != r.ID() || f.Module != ModuleID {
				t.Fatalf("%s emitted finding with rule %s module %s", r.ID(), f.RuleID, f.Module)
			}
		}
		out[r.ID()] = fs
	}
	return out
}

// brief renders findings as sorted "asset name/severity" strings.
func brief(fs []core.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Asset.Name+"/"+string(f.Severity))
	}
	sort.Strings(out)
	return out
}

func mustCollect(t *testing.T, dir *fakeDir) []core.Fact {
	t.Helper()
	facts, err := collectFixture(dir)
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

func TestRulesHitInsecureDomain(t *testing.T) {
	got := runRules(t, mustCollect(t, insecureDir()))
	want := map[string][]string{
		RulePrivilegedGroupMembers: {
			"Account Operators/MEDIUM", "Administrators/PASS", "Backup Operators/MEDIUM", "DnsAdmins/MEDIUM",
			"Domain Admins/PASS", "Enterprise Admins/PASS", "Group Policy Creator Owners/PASS",
			"Print Operators/CRITICAL", "Schema Admins/PASS",
		},
		RuleStalePrivilegedAccount:    {"Administrator/HIGH", "dave/HIGH", "mallory.adm/MEDIUM"},
		RulePrivilegedNeverExpires:    {"Administrator/MEDIUM", "svc_backup/MEDIUM"},
		RulePrivilegedNotRequired:     {"bob.adm/HIGH"},
		RuleKerberoastable:            {"svc_backup/CRITICAL", "svc_sql/MEDIUM"},
		RuleASREPRoastable:            {"legacy_app/HIGH", "mallory.adm/CRITICAL"},
		RuleUnconstrainedDelegation:   {"app01.example.com/HIGH", "kate.svc/HIGH"},
		RuleKrbtgtPasswordAge:         {"example.com/MEDIUM"},
		RuleMachineAccountQuota:       {"example.com/MEDIUM"},
		RuleLAPSMissing:               {"example.com/MEDIUM"},
		RuleAdminCountOrphan:          {"henry.old/LOW"},
		RuleWeakPasswordPolicy:        {"example.com/HIGH"},
		RuleReversibleEncryption:      {"erin/HIGH"},
		RuleDESOnlyKerberos:           {"frank/MEDIUM", "grace/MEDIUM"},
		RulePrivilegedNotProtected:    {"example.com/MEDIUM"},
		RuleDisabledAccountSSHKeyLive: {},
	}
	if len(got) != len(want) {
		t.Fatalf("ran %d rules, want %d", len(got), len(want))
	}
	for rule, w := range want {
		if b := brief(got[rule]); !reflect.DeepEqual(b, w) {
			t.Errorf("%s:\n got  %v\n want %v", rule, b, w)
		}
	}

	np := got[RulePrivilegedNotProtected][0]
	if np.Evidence["account_count"] != 4 || !reflect.DeepEqual(np.Evidence["sample_user"], []string{"bob.adm", "carol", "dave", "mallory.adm"}) {
		t.Errorf("not-protected evidence: %v", np.Evidence)
	}
	weak := got[RuleWeakPasswordPolicy][0]
	if !reflect.DeepEqual(weak.Evidence["policy_issue"], []string{"minimum length 7", "no account lockout"}) {
		t.Errorf("policy_issue = %v", weak.Evidence["policy_issue"])
	}
	krb := got[RuleKrbtgtPasswordAge][0]
	if krb.Evidence["krbtgt_password_age_days"] != int64(900) {
		t.Errorf("krbtgt evidence: %v", krb.Evidence)
	}
	laps := got[RuleLAPSMissing][0]
	if !reflect.DeepEqual(laps.Evidence["laps_missing_host"], []string{"ws01.example.com"}) {
		t.Errorf("laps evidence: %v", laps.Evidence)
	}
	for _, f := range got[RulePrivilegedGroupMembers] {
		if f.Asset.Name == "Print Operators" && !reflect.DeepEqual(f.Evidence["broad_principal"], []string{"Authenticated Users"}) {
			t.Errorf("Print Operators evidence: %v", f.Evidence)
		}
	}
}

func TestRulesMissHardenedDomain(t *testing.T) {
	got := runRules(t, mustCollect(t, hardenedDir()))
	for rule, fs := range got {
		if rule == RulePrivilegedGroupMembers {
			if b := brief(fs); !reflect.DeepEqual(b, []string{"Administrators/PASS", "Domain Admins/PASS"}) {
				t.Errorf("inventory = %v", b)
			}
			continue
		}
		if len(fs) != 0 {
			t.Errorf("%s should not fire on the hardened domain: %v", rule, brief(fs))
		}
	}
}

func TestRuleLawsAndReachability(t *testing.T) {
	laws := map[string]string{
		RulePrivilegedGroupMembers:    "",
		RuleStalePrivilegedAccount:    "ZT-01",
		RulePrivilegedNeverExpires:    "ZT-01",
		RulePrivilegedNotRequired:     "ZT-01",
		RuleKerberoastable:            "ZT-01",
		RuleASREPRoastable:            "ZT-01",
		RuleUnconstrainedDelegation:   "ZT-05",
		RuleKrbtgtPasswordAge:         "ZT-01",
		RuleMachineAccountQuota:       "ZT-05",
		RuleLAPSMissing:               "ZT-01",
		RuleAdminCountOrphan:          "",
		RuleWeakPasswordPolicy:        "ZT-01",
		RuleReversibleEncryption:      "ZT-01",
		RuleDESOnlyKerberos:           "ZT-01",
		RulePrivilegedNotProtected:    "ZT-05",
		RuleDisabledAccountSSHKeyLive: "ZT-01",
	}
	facts := append(mustCollect(t, insecureDir()), hostKeyFacts()...)
	got := runRules(t, facts)
	for rule, fs := range got {
		want, ok := laws[rule]
		if !ok {
			t.Errorf("rule %s has no expected law", rule)
			continue
		}
		if len(fs) == 0 {
			t.Errorf("rule %s produced no finding to check", rule)
		}
		for _, f := range fs {
			law, _ := f.Evidence["zt_law"].(string)
			if law != want {
				t.Errorf("%s zt_law = %q, want %q", rule, law, want)
			}
			if f.Reachability.Level != core.ReachInternalOnly {
				t.Errorf("%s reachability = %s", rule, f.Reachability.Level)
			}
			if f.Fingerprint == "" || f.ID == "" || f.Status != core.StatusNew || !f.FirstSeenAt.Equal(testNow) {
				t.Errorf("%s finding metadata incomplete: %+v", rule, f)
			}
			if f.Remediation.TemplateID == "" {
				t.Errorf("%s has no remediation template", rule)
			}
		}
	}
}

var safeCommand = regexp.MustCompile(`^[A-Za-z0-9 '@{}=$|,.;:()_#*/-]+$`)

func TestEvidenceSurvivesSanitizerAndHoldsNoDN(t *testing.T) {
	facts := append(mustCollect(t, insecureDir()), hostKeyFacts()...)
	for _, f := range facts {
		if strings.HasPrefix(f.Kind, "ad.") {
			checkNoRedactionOrDN(t, f.Kind, f.Data)
		}
	}
	for rule, fs := range runRules(t, facts) {
		for _, f := range fs {
			checkNoRedactionOrDN(t, rule, f.Evidence)
			for _, c := range f.Remediation.Commands {
				if !safeCommand.MatchString(c) {
					t.Errorf("%s command has unexpected characters: %q", rule, c)
				}
			}
		}
	}
}

func checkNoRedactionOrDN(t *testing.T, where string, m map[string]any) {
	t.Helper()
	for k, v := range m {
		for _, s := range stringsOf(v) {
			if strings.HasPrefix(s, "[REDACTED") {
				t.Errorf("%s.%s was redacted by the evidence sanitizer", where, k)
			}
			if strings.Contains(strings.ToUpper(s), ",DC=") {
				t.Errorf("%s.%s holds a DN: %q", where, k, s)
			}
		}
	}
}

func TestStaleRuleSkipsNewAccounts(t *testing.T) {
	dir := hardenedDir()
	recent := testNow.Add(-10*24*time.Hour).Format("20060102150405") + ".0Z"
	dir.users = append(dir.users,
		testUser("new.adm", 1201, uacNormal, map[string]any{"lastLogonTimestamp": nil, "whenCreated": recent, "primaryGroupID": ridDomainAdmins}),
		testUser("old.adm", 1202, uacNormal, map[string]any{"lastLogonTimestamp": nil, "primaryGroupID": ridDomainAdmins}),
		testUser("off.adm", 1203, uacNormal|UACAccountDisable, map[string]any{"lastLogonTimestamp": daysAgo(300), "primaryGroupID": ridDomainAdmins}),
		testUser("edge.adm", 1204, uacNormal, map[string]any{"lastLogonTimestamp": daysAgo(StalePrivilegedDays), "primaryGroupID": ridDomainAdmins}),
	)
	got := runRules(t, mustCollect(t, dir))[RuleStalePrivilegedAccount]
	if b := brief(got); !reflect.DeepEqual(b, []string{"old.adm/HIGH"}) {
		t.Fatalf("stale = %v", b)
	}
	if !strings.Contains(got[0].Title, "never logged on") {
		t.Errorf("title = %q", got[0].Title)
	}
}

func TestPasswordPolicySeverity(t *testing.T) {
	cases := []struct {
		minLen, lockout, props int
		want                   []string
		issues                 []string
	}{
		{14, 5, 1, nil, nil},
		{14, 10, 0, nil, nil},
		{12, 5, 1, []string{"example.com/MEDIUM"}, []string{"minimum length 12"}},
		{14, 50, 1, []string{"example.com/MEDIUM"}, []string{"lockout after 50 attempts"}},
		{14, 5, 0x11, []string{"example.com/HIGH"}, []string{"reversible encryption enabled"}},
		{8, 0, 1, []string{"example.com/HIGH"}, []string{"minimum length 8", "no account lockout"}},
	}
	for _, tc := range cases {
		dir := hardenedDir()
		dom := mkEntry(testBase, map[string]any{
			"objectSid": encodeSID(testDomainSID), "minPwdLength": tc.minLen, "lockoutThreshold": tc.lockout,
			"pwdProperties": tc.props, "ms-DS-MachineAccountQuota": 0,
		})
		dir.domain = &dom
		got := runRules(t, mustCollect(t, dir))[RuleWeakPasswordPolicy]
		if b := brief(got); !reflect.DeepEqual(b, append([]string{}, tc.want...)) {
			t.Errorf("policy %d/%d/%#x = %v, want %v", tc.minLen, tc.lockout, tc.props, b, tc.want)
			continue
		}
		if len(got) == 1 && !reflect.DeepEqual(got[0].Evidence["policy_issue"], tc.issues) {
			t.Errorf("policy %d/%d/%#x issues = %v", tc.minLen, tc.lockout, tc.props, got[0].Evidence["policy_issue"])
		}
	}
}

func TestDomainRulesSkipUnknownValues(t *testing.T) {
	dir := insecureDir()
	dir.domainErr = &ResultError{Code: ResultInsufficientAccessRights}
	got := runRules(t, mustCollect(t, dir))
	for _, rule := range []string{RuleWeakPasswordPolicy, RuleMachineAccountQuota} {
		if len(got[rule]) != 0 {
			t.Errorf("%s fired without readable data: %v", rule, brief(got[rule]))
		}
	}
	if len(got[RuleKrbtgtPasswordAge]) != 1 {
		t.Error("krbtgt age should still be checked with an inferred domain SID")
	}

	dir = insecureDir()
	var users []Entry
	for _, u := range dir.users {
		if u.str("samaccountname") != "krbtgt" {
			users = append(users, u)
		}
	}
	dir.users = users
	if fs := runRules(t, mustCollect(t, dir))[RuleKrbtgtPasswordAge]; len(fs) != 0 {
		t.Errorf("krbtgt rule fired without a krbtgt account: %v", brief(fs))
	}
}

func TestLAPSRuleExplainsTotalMiss(t *testing.T) {
	dir := insecureDir()
	for i := range dir.computers {
		delete(dir.computers[i].Attrs, "mslaps-passwordexpirationtime")
		delete(dir.computers[i].Attrs, "ms-mcs-admpwdexpirationtime")
	}
	got := runRules(t, mustCollect(t, dir))[RuleLAPSMissing]
	if len(got) != 1 || got[0].Evidence["laps_missing_count"] != int64(3) {
		t.Fatalf("laps = %v", got)
	}
	if !strings.Contains(got[0].Explanation, "can read the expiry attributes") {
		t.Errorf("explanation should point at read access: %q", got[0].Explanation)
	}

	dir = hardenedDir()
	dir.computers = dir.computers[:1] // only the DC
	if fs := runRules(t, mustCollect(t, dir))[RuleLAPSMissing]; len(fs) != 0 {
		t.Errorf("laps fired without eligible computers: %v", brief(fs))
	}
}

func TestAdminCountOrphanMentionsUncheckedForestGroups(t *testing.T) {
	dir := hardenedDir()
	dir.users = append(dir.users, testUser("henry.old", 1114, uacNormal, map[string]any{"adminCount": 1}))
	got := runRules(t, mustCollect(t, dir))[RuleAdminCountOrphan]
	if len(got) != 1 {
		t.Fatalf("orphan = %v", brief(got))
	}
	if !strings.Contains(got[0].Explanation, "Enterprise Admins and Schema Admins were not found") {
		t.Errorf("explanation = %q", got[0].Explanation)
	}
}

func TestRemediationUsesValidatedIdentities(t *testing.T) {
	got := runRules(t, mustCollect(t, insecureDir()))
	bob := got[RulePrivilegedNotRequired][0]
	wantCmd := []string{
		"Set-ADAccountControl -Identity '" + domSID(1106) + "' -PasswordNotRequired $false  # bob.adm",
		"Set-ADUser -Identity '" + domSID(1106) + "' -ChangePasswordAtLogon $true  # bob.adm",
	}
	if !reflect.DeepEqual(bob.Remediation.Commands, wantCmd) || bob.Remediation.TemplateID != TemplatePasswordRequired {
		t.Errorf("remediation = %+v", bob.Remediation)
	}
	np := got[RulePrivilegedNotProtected][0]
	want := fmt.Sprintf("Add-ADGroupMember -Identity '%s-525' -Members '%s','%s','%s','%s'", testDomainSID, domSID(1106), domSID(1107), domSID(1118), domSID(1119))
	if len(np.Remediation.Commands) != 1 || np.Remediation.Commands[0] != want {
		t.Errorf("protected users command = %v", np.Remediation.Commands)
	}
	maq := got[RuleMachineAccountQuota][0]
	if maq.Remediation.Commands[0] != "Set-ADDomain -Identity '"+testDomainSID+"' -Replace @{'ms-DS-MachineAccountQuota'=0}" {
		t.Errorf("maq command = %v", maq.Remediation.Commands)
	}
	weak := got[RuleWeakPasswordPolicy][0]
	if weak.Remediation.Commands[0] != "Set-ADDefaultDomainPasswordPolicy -Identity 'example.com' -MinPasswordLength 14 -LockoutThreshold 10" {
		t.Errorf("policy command = %v", weak.Remediation.Commands)
	}
}

func TestRulesHandleTamperedFacts(t *testing.T) {
	mk := func(sid, name string) core.Fact {
		f := core.NewFact(CollectorID, testTarget, FactKindUser, sid, map[string]any{
			"username": name, "sid": sid, "rid": 1400, "enabled": true, "uac": int64(uacNormal | UACDontRequirePreauth),
			"privileged": true, "privileged_groups": []string{GroupDomainAdmins}, "domain_id": "corp", "domain": "example.com",
		})
		return f
	}
	hostile := "x'; Remove-ADUser -Identity *; '\u202e\n" + strings.Repeat("B", 300)
	facts := []core.Fact{
		mk(domSID(1400), hostile),
		mk("S-1-5-21-1'; Remove-ADUser *", "fake"),
		mk("not-a-sid", "fake2"),
	}
	got := runRules(t, facts)[RuleASREPRoastable]
	if len(got) != 1 {
		t.Fatalf("want one finding for the valid SID only, got %v", brief(got))
	}
	f := got[0]
	assertClean(t, "asset.name", f.Asset.Name)
	assertClean(t, "title", f.Title)
	if len([]rune(f.Title)) > 120 {
		t.Errorf("title too long: %d runes", len([]rune(f.Title)))
	}
	for _, c := range f.Remediation.Commands {
		if strings.Contains(c, "Remove-ADUser") || strings.Contains(c, "#") {
			t.Errorf("hostile name reached a command: %q", c)
		}
		if !strings.Contains(c, "'"+domSID(1400)+"'") {
			t.Errorf("command does not address the SID: %q", c)
		}
	}
}

// hostKeyFacts are synthetic Linux host facts for the offboarding correlation.
func hostKeyFacts() []core.Fact {
	mk := func(target, user, fp, comment, path string) core.Fact {
		f := core.NewFact("ssh", target, hostAuthorizedKeyKind, user+":"+path+":"+fp, map[string]any{
			"username": user, "path": path, "fingerprint": fp, "comment": comment, "key_type": "ssh-ed25519", "public_key": "ssh-ed25519 AAAA" + user,
		})
		f.CollectedAt = testNow
		return f
	}
	return []core.Fact{
		mk("web01", "ivan", "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "", "/home/ivan/.ssh/authorized_keys"),
		mk("web02", "root", "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "laptop <ivan@example.org>", "/root/.ssh/authorized_keys"),
		mk("web03", "judy", "SHA256:ccccccccccccccccccccccccccccccccccccccccccc", "judy@example.com", "/home/judy/.ssh/authorized_keys"),
		mk("web03", "deploy", "SHA256:ddddddddddddddddddddddddddddddddddddddddddd", "ci@example.net", "/home/deploy/.ssh/authorized_keys"),
	}
}

func TestDisabledAccountSSHKeyCorrelation(t *testing.T) {
	facts := append(mustCollect(t, insecureDir()), hostKeyFacts()...)
	got := runRules(t, facts)[RuleDisabledAccountSSHKeyLive]
	if b := brief(got); !reflect.DeepEqual(b, []string{"ivan/CRITICAL", "ivan/HIGH"}) {
		t.Fatalf("correlation = %v", b)
	}
	for _, f := range got {
		switch f.Asset.Host {
		case "web01":
			if f.Evidence["match"] != "account_name" || f.Severity != core.RiskHigh {
				t.Errorf("web01 finding: %+v", f.Evidence)
			}
		case "web02":
			if f.Evidence["match"] != "key_comment" || f.Severity != core.RiskCritical || f.Impact != core.ImpactRootOrEscape {
				t.Errorf("web02 finding: %+v", f.Evidence)
			}
		default:
			t.Errorf("unexpected host %s", f.Asset.Host)
		}
	}

	// Duplicate host facts produce one finding each.
	again := runRules(t, append(facts, hostKeyFacts()...))[RuleDisabledAccountSSHKeyLive]
	if len(again) != 2 {
		t.Errorf("duplicates not merged: %v", brief(again))
	}

	// The template for unknown keys removes the key on the host.
	host := []core.Fact{
		core.NewFact("ssh", "web01", "host.services", "web01", map[string]any{"init": "systemd"}),
		core.NewFact("ssh", "web01", "host.sshd", "web01", map[string]any{"ports": []int{22}, "pubkey_auth": true, "root_login": "prohibit-password"}),
		core.NewFact("ssh", "web01", "host.user", "ivan", map[string]any{"username": "ivan", "uid": 1001, "interactive_shell": true}),
		core.NewFact("ssh", "web01", "host.user", "root", map[string]any{"username": "root", "uid": 0, "interactive_shell": true}),
		core.NewFact("ssh", "web01", hostAuthorizedKeyKind, "root", map[string]any{"username": "root", "path": "/root/.ssh/authorized_keys", "fingerprint": "SHA256:root"}),
	}
	for _, f := range remediation.AttachRemediations(nil, got, append(host, hostKeyFacts()...)) {
		p, codes := f.Remediation, ""
		for _, n := range p.Before {
			codes += n.Code + " "
		}
		if f.Asset.Host == "web01" && (p.TemplateID != remediation.TemplateID01RemoveOrphanSSHKey || codes != "keys_stay loses_login " ||
			!strings.Contains(strings.Join(p.Undo, "\n"), "'/home/ivan/.ssh/authorized_keys'")) {
			t.Errorf("plan for web01: %+v", p)
		}
	}
}

func TestDisabledAccountSSHKeyIgnoresSharedAndBuiltinNames(t *testing.T) {
	dir := hardenedDir()
	dir.users = append(dir.users,
		testUser("deploy", 1301, uacNormal|UACAccountDisable, nil),
		testUser("al", 1302, uacNormal|UACAccountDisable, nil),
		testUser("Guest", 501, uacNormal|UACAccountDisable, nil),
		testUser("zoe", 1303, uacNormal, nil),
	)
	mk := func(user string) core.Fact {
		return core.NewFact("ssh", "web09", hostAuthorizedKeyKind, user, map[string]any{
			"username": user, "fingerprint": "SHA256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "comment": user + "@laptop",
		})
	}
	facts := append(mustCollect(t, dir), mk("deploy"), mk("al"), mk("guest"), mk("zoe"))
	if got := runRules(t, facts)[RuleDisabledAccountSSHKeyLive]; len(got) != 0 {
		t.Errorf("unexpected correlation: %v", brief(got))
	}
}

func TestDisabledAccountSSHKeyParsesPublicKey(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	sshPub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " ivan@example.org"
	key := core.NewFact("ssh", "web05", hostAuthorizedKeyKind, "k", map[string]any{
		"username": "svc", "public_key": pub,
	})
	got := runRules(t, append(mustCollect(t, insecureDir()), key))[RuleDisabledAccountSSHKeyLive]
	if len(got) != 1 {
		t.Fatalf("want one finding from the parsed key comment, got %v", brief(got))
	}
	fp, _ := got[0].Evidence["key_fingerprint"].(string)
	if fp != ssh.FingerprintSHA256(sshPub) || got[0].Evidence["authorized_keys_path"] != "/home/svc/.ssh/authorized_keys" {
		t.Errorf("parsed key evidence: %+v", got[0].Evidence)
	}
}

func TestDeterministicFindings(t *testing.T) {
	facts1 := append(mustCollect(t, insecureDir()), hostKeyFacts()...)
	facts2 := append(mustCollect(t, insecureDir()), hostKeyFacts()...)
	if !reflect.DeepEqual(facts1, facts2) {
		t.Fatal("two collections of the same directory differ")
	}
	base := findingsJSON(t, runRules(t, facts1))

	reversed := append([]core.Fact(nil), facts1...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	if got := findingsJSON(t, runRules(t, reversed)); got != base {
		t.Error("findings depend on fact order")
	}

	raw, err := json.Marshal(facts1)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []core.Fact
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if got := findingsJSON(t, runRules(t, decoded)); got != base {
		t.Error("findings change after a JSON round trip of the facts (as stored in SQLite)")
	}
}

func findingsJSON(t *testing.T, m map[string][]core.Finding) string {
	t.Helper()
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var all []core.Finding
	for _, id := range ids {
		all = append(all, m[id]...)
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRegisterAll(t *testing.T) {
	reg := core.NewRegistry()
	if err := RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	if err := RegisterAll(reg); err != nil {
		t.Fatalf("second registration: %v", err)
	}
	seen := make(map[string]bool)
	for _, r := range DefaultRules() {
		if seen[r.ID()] {
			t.Errorf("duplicate rule id %s", r.ID())
		}
		seen[r.ID()] = true
		if _, ok := reg.Rule(r.ID()); !ok {
			t.Errorf("rule %s not registered", r.ID())
		}
		if !strings.HasPrefix(r.ID(), "ad.") || r.Module() != ModuleID {
			t.Errorf("rule %s/%s naming", r.ID(), r.Module())
		}
	}
	if len(seen) != 16 {
		t.Errorf("want 16 rules, got %d", len(seen))
	}
	if err := RegisterAll(nil); err == nil {
		t.Error("nil registry should fail")
	}
}
