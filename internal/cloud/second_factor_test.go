package cloud_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// peopleAnswers are what each service says about ann, an administrator, and bo, who is none. Both sign in with a password
// and nothing else.
var peopleAnswers = map[string]map[string]string{
	"github": {
		"/orgs/shop":                                    `{"login":"shop","two_factor_requirement_enabled":false}`,
		"/orgs/shop/members?all":                        `[{"login":"ann"},{"login":"bo"}]`,
		"/orgs/shop/members?admin":                      `[{"login":"ann"}]`,
		"/orgs/shop/members?2fa_disabled":               `[{"login":"ann"},{"login":"bo"}]`,
		"/orgs/shop/outside_collaborators":              `[{"login":"eve"},{"login":"kim"}]`,
		"/orgs/shop/outside_collaborators?2fa_disabled": `[{"login":"eve"}]`,
	},
	"gitlab": {
		"/groups/shop/web":             `{"require_two_factor_authentication":false,"two_factor_grace_period":48}`,
		"/groups/shop/web/members/all": `[{"id":1,"username":"ann","access_level":50,"state":"active","two_factor_enabled":false},{"id":2,"username":"bo","access_level":30,"state":"active","two_factor_enabled":false}]`,
	},
	"google_workspace": {
		"/admin/directory/v1/users": `{"kind":"admin#directory#users","users":[{"id":"1","primaryEmail":"ann@example.com","isAdmin":true,"isEnrolledIn2Sv":false},{"id":"2","primaryEmail":"bo@example.com","isAdmin":false,"isEnrolledIn2Sv":false}]}`,
	},
	"entra_id": {
		"/users":                    `{"value":[{"id":"1","userPrincipalName":"ann@example.com","accountEnabled":true},{"id":"2","userPrincipalName":"bo@example.com","accountEnabled":true}]}`,
		"/directoryRoles":           `{"value":[{"id":"r","displayName":"Global Administrator"}]}`,
		"/directoryRoles/r/members": `{"value":[{"@odata.type":"#microsoft.graph.user","id":"1"}]}`,
		"/reports/authenticationMethods/userRegistrationDetails": `{"value":[{"id":"1","isMfaRegistered":false},{"id":"2","isMfaRegistered":false}]}`,
	},
	"okta": {
		"/api/v1/users":                           `[{"id":"1","status":"ACTIVE","profile":{"login":"ann@example.com"}},{"id":"2","status":"ACTIVE","profile":{"login":"bo@example.com"}}]`,
		"/api/v1/iam/assignees/users":             `{"value":[{"id":"1","orn":"orn:okta:directory:00o1:users:1"}],"_links":{}}`,
		"/api/v1/users/2/roles":                   `[]`,
		`/api/v1/users?status eq "DEPROVISIONED"`: `[]`,
		"/api/v1/users/1/factors":                 `[{"id":"f1","factorType":"question","provider":"OKTA","status":"ACTIVE"}]`,
		"/api/v1/users/2/factors":                 `[]`,
	},
	"aws": {
		"ListUsers":      `<ListUsersResponse><ListUsersResult><Users><member><UserName>ann</UserName></member><member><UserName>bo-admin</UserName></member></Users></ListUsersResult></ListUsersResponse>`,
		"ListMFADevices": `<ListMFADevicesResponse/>`,
		"GetAccountAuthorizationDetails": `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated>
			<UserDetailList><member><UserName>ann</UserName><GroupList><member>ops</member></GroupList></member><member><UserName>bo-admin</UserName><AttachedManagedPolicies><member><PolicyArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PolicyArn></member></AttachedManagedPolicies></member></UserDetailList>
			<GroupDetailList><member><GroupName>ops</GroupName><AttachedManagedPolicies><member><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedManagedPolicies></member></GroupDetailList>
		</GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`,
	},
}

// Whoever has the password of ann gets in. When a service does not say whether somebody has a second factor, nobody may
// conclude that it is missing, nor that it is there.
func TestSignInWithoutSecondFactor(t *testing.T) {
	const admin, member = "CRITICAL Org admin 2FA disabled · shop", "MEDIUM Org member 2FA disabled · shop"
	for name, tc := range map[string]struct {
		provider string
		answers  map[string]string
		want     []string
	}{
		"github": {provider: "github", want: []string{admin + "/ann", member + "/bo", "MEDIUM Outside collaborator without 2FA · shop/eve"}},
		"github requires it": {
			provider: "github", answers: map[string]string{"/orgs/shop": `{"two_factor_requirement_enabled":true}`},
		},
		"github does not say": {
			provider: "github", answers: map[string]string{"/orgs/shop": "{}", "/orgs/shop/members?2fa_disabled": "403", "/orgs/shop/outside_collaborators?2fa_disabled": "403"},
		},
		"github, accounts of a company": {
			provider: "github", answers: map[string]string{"/orgs/shop/members?all": `[{"login":"ann_shop"}]`, "/orgs/shop/members?admin": `[{"login":"ann_shop"}]`,
				"/orgs/shop/members?2fa_disabled": `[{"login":"ann_shop"}]`, "/orgs/shop/outside_collaborators?2fa_disabled": `[]`},
		},
		"gitlab": {provider: "gitlab", want: []string{admin + "/web/ann", member + "/web/bo"}},
		"gitlab requires it": {
			provider: "gitlab", answers: map[string]string{"/groups/shop/web": `{"require_two_factor_authentication":true}`},
		},
		"the group above requires it": {
			provider: "gitlab", answers: map[string]string{"/groups/shop/web": `{"require_two_factor_authentication":false,"require_two_factor_authentication_from_ancestor":true}`},
		},
		"gitlab does not say": {
			provider: "gitlab", answers: map[string]string{"/groups/shop/web/members/all": `[{"id":1,"username":"ann","access_level":50,"state":"active"},{"id":2,"username":"bo","access_level":30,"state":"active"}]`},
		},
		"gitlab, tokens of projects and groups": {
			provider: "gitlab", answers: map[string]string{
				"/groups/shop/web/members/all": `[{"id":3,"username":"group_7_bot_0a1b2c3d","access_level":50,"state":"active","two_factor_enabled":false},{"id":4,"username":"deployer","access_level":40,"state":"active"}]`,
				"/users/4":                     `{"id":4,"username":"deployer","bot":true,"two_factor_enabled":false}`,
			},
		},
		"google": {provider: "google_workspace", want: []string{"CRITICAL Privileged IdP admin missing MFA · ann@example.com"}},
		"entra":  {provider: "entra_id", want: []string{"CRITICAL Privileged IdP admin missing MFA · ann@example.com"}},
		"entra does not say": {
			provider: "entra_id", answers: map[string]string{"/reports/authenticationMethods/userRegistrationDetails": "403"},
		},
		"entra leaves ann out": {
			provider: "entra_id", answers: map[string]string{"/reports/authenticationMethods/userRegistrationDetails": `{"value":[{"id":"2","isMfaRegistered":true}]}`},
		},
		"okta": {provider: "okta", want: []string{"CRITICAL Privileged IdP admin missing MFA · ann@example.com"}},
		"okta does not say": {
			provider: "okta", answers: map[string]string{"/api/v1/users/1/factors": "403"},
		},
		"aws": {provider: "aws", want: []string{"HIGH AWS administrator without MFA · ann", "MEDIUM AWS console user without MFA · bo-admin"}},
		"aws, an administrator by a policy of their own": {
			provider: "aws", answers: map[string]string{"GetAccountAuthorizationDetails": `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><UserDetailList><member><UserName>ann</UserName>
				<UserPolicyList><member><PolicyDocument>%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%5B%22iam%3A%2A%22%5D%2C%22Resource%22%3A%22%2A%22%7D%7D</PolicyDocument></member></UserPolicyList>
			</member></UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`},
			want: []string{"HIGH AWS administrator without MFA · ann", "MEDIUM AWS console user without MFA · bo-admin"},
		},
		"aws does not say who is an administrator": {
			provider: "aws", answers: map[string]string{"GetAccountAuthorizationDetails": "403"},
			want: []string{"MEDIUM AWS console user without MFA · ann", "MEDIUM AWS console user without MFA · bo-admin"},
		},
		"aws does not say":             {provider: "aws", answers: map[string]string{"ListMFADevices": "403"}},
		"aws, nobody signs in by hand": {provider: "aws", answers: map[string]string{"GetLoginProfile": "404"}},
	} {
		t.Run(name, func(t *testing.T) {
			answers := maps.Clone(peopleAnswers[tc.provider])
			maps.Copy(answers, tc.answers)
			var got []string
			for _, f := range ruleFindings(t, cloud.DefaultRules(), readCloud(t, tc.provider, answers)) {
				got = append(got, string(f.Severity)+" "+f.Title)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// typed returns the commands of a plan, with {server} in place of the test server they are for.
func typed(f core.Finding, commands []string) string {
	server, _ := f.Evidence["server"].(string)
	return strings.ReplaceAll(strings.Join(commands, "\n"), "--hostname "+server, "--hostname {server}")
}

// The person sets up a second factor. Then the administrator requires it, knowing whom that shuts out.
func TestSecondFactorPlans(t *testing.T) {
	const gitlab = "glab api --hostname {server} --method PUT groups/shop%2Fweb -F require_two_factor_authentication="
	for provider, tc := range map[string]struct{ rule, before, names, do, undo string }{
		"github":           {rule: cloud.RuleOrgAdmin2FADisabled, before: "mfa_set_up,mfa_require,mfa_shuts_out,mfa_takes_out", names: "bo"},
		"gitlab":           {rule: cloud.RuleOrgAdmin2FADisabled, before: "mfa_set_up,mfa_days_left,signed_in_program", names: "bo", do: gitlab + "true", undo: gitlab + "false"},
		"google_workspace": {rule: cloud.RuleIdPPrivilegedMFADisabled, before: "mfa_set_up,mfa_require,mfa_shuts_out", names: "bo@example.com"},
		"entra_id":         {rule: cloud.RuleIdPPrivilegedMFADisabled, before: "mfa_set_up,mfa_require,mfa_old_programs,mfa_shuts_out", names: "bo@example.com"},
		"okta":             {rule: cloud.RuleIdPPrivilegedMFADisabled, before: "mfa_set_up,mfa_require"},
	} {
		t.Run(provider, func(t *testing.T) {
			f := theFinding(t, ruleFindings(t, cloud.DefaultRules(), readCloud(t, provider, peopleAnswers[provider])), tc.rule)
			if got := noteCodes(f.Remediation.Before); got != tc.before {
				t.Errorf("notes %s, want %s", got, tc.before)
			}
			for _, n := range f.Remediation.Before {
				if names, ok := n.Args["names"]; ok && names != tc.names && n.Code != "mfa_takes_out" {
					t.Errorf("%s: %s, want %s", n.Code, names, tc.names)
				}
			}
			if do, undo := typed(f, f.Remediation.Commands), typed(f, f.Remediation.Undo); do != tc.do || undo != tc.undo {
				t.Errorf("commands %q, undo %q", do, undo)
			}
		})
	}

	t.Run("a member", func(t *testing.T) {
		f := theFinding(t, ruleFindings(t, cloud.DefaultRules(), readCloud(t, "gitlab", peopleAnswers["gitlab"])), cloud.RuleOrgMember2FADisabled)
		if got := typed(f, f.Remediation.Commands); got != gitlab+"true" {
			t.Errorf("%s", got)
		}
	})
	t.Run("somebody from outside", func(t *testing.T) {
		f := theFinding(t, ruleFindings(t, cloud.DefaultRules(), readCloud(t, "github", peopleAnswers["github"])), cloud.RuleOrgOutsideCollaborator)
		if got := noteCodes(f.Remediation.Before); got != "mfa_set_up,org_take_out" || len(f.Remediation.Commands) > 0 {
			t.Errorf("notes %s, commands %q", got, f.Remediation.Commands)
		}
	})
	t.Run("aws", func(t *testing.T) {
		f := ruleFindings(t, cloud.DefaultRules(), readCloud(t, "aws", peopleAnswers["aws"]))[0]
		if got := noteCodes(f.Remediation.Before); got != "mfa_set_up" || len(f.Remediation.Commands) > 0 {
			t.Errorf("notes %s, commands %q", got, f.Remediation.Commands)
		}
	})
}

// A key that may only read is a new key for GitHub, with the same two halves. The command also works when the first try
// stopped in the middle.
func TestDeployKeyThatCanWrite(t *testing.T) {
	const line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuReadWriteDeployKey0000000000000000004"
	const github = `id="$(gh api --hostname {server} --paginate repos/shop/api/keys --jq '.[] | select(.key == "` + line + `") | .id')" &&
  if [ -n "$id" ]; then gh api --hostname {server} --method DELETE "repos/shop/api/keys/$id"; fi &&
  gh api --hostname {server} --method POST repos/shop/api/keys -f title='web server' -f key='` + line + `' -F read_only=`
	const gitlab = "glab api --hostname {server} --method PUT projects/shop%2Fapi/deploy_keys/7 -F can_push="
	for name, tc := range map[string]struct {
		provider           string
		answers            map[string]string
		before, do, undo   string
		readOnly, writable string
	}{
		"github": {
			provider: "github", before: "deploy_key_used,deploy_key_pushes,signed_in_program", do: github, undo: github, readOnly: "true --silent", writable: "false --silent",
			answers: map[string]string{
				"/orgs/shop/members?all": `[]`, "/orgs/shop/repos": `[{"name":"api","full_name":"shop/api"}]`,
				"/repos/shop/api/keys": `[{"id":7,"title":"web server","key":"` + line + `","read_only":false,"last_used":"2026-12-01T08:00:00Z"},{"id":8,"title":"mirror","key":"` + line + `","read_only":true}]`,
			},
		},
		"gitlab": {
			provider: "gitlab", before: "deploy_key_pushes,signed_in_program", do: gitlab, undo: gitlab, readOnly: "false", writable: "true",
			answers: map[string]string{
				"/groups/shop/web/members/all": `[]`, "/groups/shop/web/projects": `[{"id":3,"path_with_namespace":"shop/api"}]`,
				"/projects/3/deploy_keys": `[{"id":7,"title":"web server","key":"` + line + `","can_push":true}]`,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := theFinding(t, ruleFindings(t, cloud.DefaultRules(), readCloud(t, tc.provider, tc.answers)), cloud.RuleOrgDeployKeyReadWrite)
			if f.Severity != core.RiskMedium {
				t.Errorf("severity %s", f.Severity)
			}
			if got := noteCodes(f.Remediation.Before); got != tc.before {
				t.Errorf("notes %s, want %s", got, tc.before)
			}
			if got := typed(f, f.Remediation.Commands); got != tc.do+tc.readOnly {
				t.Errorf("command\n%s\nwant\n%s", got, tc.do+tc.readOnly)
			}
			if got := typed(f, f.Remediation.Undo); got != tc.undo+tc.writable {
				t.Errorf("undo\n%s\nwant\n%s", got, tc.undo+tc.writable)
			}
		})
	}
}
