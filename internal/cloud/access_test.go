package cloud_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// iamAnswers are what AWS says about an account with one user, "backup", who has one access key.
var iamAnswers = map[string]string{
	"ListUsers":            `<ListUsersResponse><ListUsersResult><Users><member><UserName>backup</UserName><PasswordLastUsed>2025-01-01T00:00:00Z</PasswordLastUsed></member></Users></ListUsersResult></ListUsersResponse>`,
	"ListAccessKeys":       `<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><UserName>backup</UserName><AccessKeyId>{key}</AccessKeyId><Status>Active</Status><CreateDate>2025-06-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`,
	"GetAccessKeyLastUsed": `<GetAccessKeyLastUsedResponse><GetAccessKeyLastUsedResult><UserName>backup</UserName><AccessKeyLastUsed><Region>eu-central-1</Region><LastUsedDate>{used}</LastUsedDate><ServiceName>s3</ServiceName></AccessKeyLastUsed></GetAccessKeyLastUsedResult></GetAccessKeyLastUsedResponse>`,
	"GetLoginProfile":      "404",
}

const (
	backupKey   = "AKIAIOSFODNN7EXAMPLE"
	keyLookup   = `"$(aws iam list-access-keys --user-name backup --query "AccessKeyMetadata[?ends_with(AccessKeyId, 'MPLE')].AccessKeyId" --output text)"`
	keyOff      = `aws iam update-access-key --user-name backup --access-key-id ` + keyLookup + ` --status Inactive`
	keyOn       = `aws iam update-access-key --user-name backup --access-key-id ` + keyLookup + ` --status Active`
	googleOff   = `gcloud iam service-accounts keys disable "$(gcloud iam service-accounts keys list --iam-account=backup@shop.iam.gserviceaccount.com --project=shop --managed-by=user --filter='name~01ab$' --format='value(name.basename())')" --iam-account=backup@shop.iam.gserviceaccount.com --project=shop`
	googleKey   = "projects/shop/serviceAccounts/backup@shop.iam.gserviceaccount.com/keys/90c48f61c65cd56224a12ab18e6ee9ca9c3a01ab"
	neverUsed   = `<LastUsedDate>{used}</LastUsedDate><ServiceName>s3</ServiceName>`
	neverUsedBy = `<ServiceName>N/A</ServiceName>`
)

// theFinding returns the one finding of a rule.
func theFinding(t *testing.T, findings []core.Finding, rule string) core.Finding {
	t.Helper()
	var found []core.Finding
	for _, f := range findings {
		if f.RuleID == rule {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d findings of %s: %+v", len(found), rule, findings)
	}
	return found[0]
}

func noteCodes(notes []core.PlanNote) string {
	var codes []string
	for _, n := range notes {
		codes = append(codes, n.Code)
	}
	return strings.Join(codes, ",")
}

// The audit keeps the two ends of the ID of a key, so the command has to look the rest up. It switches a key off only
// when nothing uses it.
func TestOldCloudKey(t *testing.T) {
	inFile := core.NewFact("ssh", "web-1", "secret.credential_file", "/root/.aws/credentials", map[string]any{
		"path": "/root/.aws/credentials", "entries": []map[string]any{{"key_name": "default.aws_access_key_id", "fingerprint": "sha256:" + cloud.KeyIDFingerprint(backupKey)[:16]}},
	})
	for name, tc := range map[string]struct {
		key, used string
		answers   map[string]string
		facts     []core.Fact
		before    string
		command   string
		inNote    string
	}{
		"nothing uses it": {used: "2026-09-01T10:00:00Z", before: "cloud_key_last_used,cloud_shell", command: keyOff},
		"nothing ever did": {
			answers: map[string]string{"GetAccessKeyLastUsed": strings.Replace(iamAnswers["GetAccessKeyLastUsed"], neverUsed, neverUsedBy, 1)},
			before:  "cloud_key_never_used,cloud_shell", command: keyOff,
		},
		"it is in a file and nothing uses it": {
			used: "2026-09-01T10:00:00Z", facts: []core.Fact{inFile}, before: "cloud_key_last_used,cloud_key_in_files,cloud_shell", command: keyOff,
		},
		"a program uses it": {used: "2026-12-20T10:00:00Z", before: "cloud_key_last_used,cloud_key_replace,cloud_key_on_again", inNote: keyOff},
		"a program on a server uses it": {
			used: "2026-12-20T10:00:00Z", facts: []core.Fact{inFile}, before: "cloud_key_last_used,cloud_key_in_files,cloud_key_replace,cloud_key_on_again", inNote: keyOff,
		},
		"AWS does not say": {answers: map[string]string{"GetAccessKeyLastUsed": "404"}, before: "cloud_key_look,cloud_key_on_again", inNote: keyOff},
		"kyuu signs in with it": {
			key: "token", used: "2026-12-20T10:00:00Z", before: "cloud_key_of_kyuu", inNote: "kyuu vault set t",
		},
	} {
		t.Run(name, func(t *testing.T) {
			answers := map[string]string{}
			for _, m := range []map[string]string{firewallAnswers["aws"], iamAnswers, tc.answers} {
				for action, body := range m {
					answers[action] = body
				}
			}
			key := backupKey
			if tc.key != "" {
				key = tc.key
			}
			facts := append(readCloud(t, "aws", answers, "{key}", key, "{used}", tc.used, "{port}", "443", "{from}", "0.0.0.0/0"), tc.facts...)
			f := theFinding(t, cloudFindings(t, facts), cloud.RuleCloudIAMStaleAccessKey)
			plan := f.Remediation
			if got := noteCodes(plan.Before); got != tc.before {
				t.Errorf("notes %s, want %s", got, tc.before)
			}
			if got := strings.Join(plan.Commands, "\n"); got != tc.command {
				t.Errorf("command %s\nwant %s", got, tc.command)
			}
			if tc.command != "" && strings.Join(plan.Undo, "\n") != keyOn {
				t.Errorf("undo %s", plan.Undo)
			}
			var said []string
			for _, n := range plan.Before {
				said = append(said, n.Text)
			}
			if tc.inNote != "" && !strings.Contains(strings.Join(said, "\n"), tc.inNote) {
				t.Errorf("no note has %s: %s", tc.inNote, strings.Join(said, "\n"))
			}
			if len(tc.facts) > 0 && !strings.Contains(strings.Join(said, "\n"), "web-1:/root/.aws/credentials") {
				t.Errorf("no note names the file: %s", strings.Join(said, "\n"))
			}
			if f.Severity != core.RiskMedium {
				t.Errorf("an old key is %s", f.Severity)
			}
			assertCopyRulesAndNoSecrets(t, []core.Finding{f}, backupKey)
		})
	}
}

// The console of Google Cloud cannot switch a key off, and nothing tells the audit whether something uses it.
func TestOldGoogleKey(t *testing.T) {
	answers := map[string]string{
		"/projects/shop/serviceAccounts":                                          `{"accounts":[{"email":"backup@shop.iam.gserviceaccount.com"}]}`,
		"/projects/shop/serviceAccounts/backup@shop.iam.gserviceaccount.com/keys": `{"keys":[{"name":"` + googleKey + `","validAfterTime":"2025-06-01T00:00:00Z","keyType":"USER_MANAGED"}]}`,
	}
	f := theFinding(t, cloudFindings(t, readCloud(t, "gcp", answers)), cloud.RuleCloudIAMStaleAccessKey)
	plan := f.Remediation
	if len(plan.Commands) > 0 || noteCodes(plan.Before) != "cloud_key_look,cloud_key_on_again" || plan.Before[0].Args["command"] != googleOff ||
		plan.Before[0].Args["page"] != "IAM & Admin → Service Accounts → backup@shop.iam.gserviceaccount.com → Metrics" ||
		plan.Before[1].Args["command"] != strings.Replace(googleOff, "keys disable", "keys enable", 1) {
		t.Errorf("%+v", plan)
	}
}

// A key of somebody who has left is switched off, whatever uses it. The note says what that can stop.
func TestAccessOfPeopleWhoLeft(t *testing.T) {
	left := core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "backup", map[string]any{
		"provider": "okta", "email": "backup@example.com", "username": "backup", "status": "deprovisioned", "offboarded": true,
	})
	facts := func(answers map[string]string) []core.Fact {
		all := map[string]string{}
		for _, m := range []map[string]string{firewallAnswers["aws"], iamAnswers, answers} {
			for action, body := range m {
				all[action] = body
			}
		}
		return append(readCloud(t, "aws", all, "{key}", backupKey, "{used}", "2026-12-20T10:00:00Z", "{port}", "443", "{from}", "0.0.0.0/0"), left)
	}
	audit := func(answers map[string]string) []core.Finding {
		return ruleFindings(t, cloud.CrossAuditRules(), facts(answers))
	}

	found := audit(nil)
	key := theFinding(t, found, cloud.RuleOffboardedUserActiveCred) // the user has no password, though one was used in 2025
	if got := strings.Join(key.Remediation.Commands, "\n"); got != keyOff || strings.Join(key.Remediation.Undo, "\n") != keyOn {
		t.Errorf("command %s, undo %s", got, key.Remediation.Undo)
	}
	if got := noteCodes(key.Remediation.Before); got != "cloud_key_last_used,cloud_key_stops,cloud_shell" {
		t.Errorf("notes %s", got)
	}

	// A key that is off leaves the password.
	found = audit(map[string]string{
		"ListAccessKeys":  strings.Replace(iamAnswers["ListAccessKeys"], ">Active<", ">Inactive<", 1),
		"GetLoginProfile": `<GetLoginProfileResponse><GetLoginProfileResult><LoginProfile><UserName>backup</UserName></LoginProfile></GetLoginProfileResult></GetLoginProfileResponse>`,
	})
	login := theFinding(t, found, cloud.RuleOffboardedUserActiveCred)
	if got := strings.Join(login.Remediation.Commands, "\n"); got != "aws iam delete-login-profile --user-name backup" || len(login.Remediation.Undo) > 0 {
		t.Errorf("command %s, undo %s", got, login.Remediation.Undo)
	}
	if got := noteCodes(login.Remediation.Before); got != "cloud_login_deleted,cloud_shell" {
		t.Errorf("notes %s", got)
	}

	// Both are reported at once.
	found = audit(map[string]string{"GetLoginProfile": `<GetLoginProfileResponse/>`})
	if len(found) != 2 {
		t.Errorf("%d findings for a key and a password", len(found))
	}
	assertCopyRulesAndNoSecrets(t, found, backupKey)
}
