package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// CollectorIDGitHubOrg is the plugin ID for the v0.2 read-only GitHub Organization collector.
	CollectorIDGitHubOrg = "cloud.github_org"
	// CollectorIDGitLabGroup is the plugin ID for the v0.2 read-only GitLab Group collector.
	CollectorIDGitLabGroup = "cloud.gitlab_group"
	// CollectorIDGoogleWorkspace is the plugin ID for the v0.3 read-only Google Workspace collector.
	CollectorIDGoogleWorkspace = "idp.google_workspace"
	// CollectorIDEntraID is the plugin ID for the v0.3 read-only Microsoft Entra ID collector.
	CollectorIDEntraID = "idp.entra_id"
	// CollectorIDOkta is the plugin ID for the v0.3 read-only Okta collector.
	CollectorIDOkta = "idp.okta"

	// FactKindOrgMember represents a GitHub Organization or GitLab Group member and their 2FA/role state.
	FactKindOrgMember = "org.member"
	// FactKindOrgOutsideCollaborator represents an external collaborator with access to org repositories.
	FactKindOrgOutsideCollaborator = "org.outside_collaborator"
	// FactKindOrgDeployKey represents a repository deploy key and whether it grants write access.
	FactKindOrgDeployKey = "org.deploy_key"
	// FactKindOrgMemberSSHKey records SSH public keys associated with an org member (active or suspended).
	FactKindOrgMemberSSHKey = "org.member_ssh_key"
	// FactKindIdPUser represents an enterprise IdP account (Workspace, Entra ID, Okta) lifecycle and MFA state.
	FactKindIdPUser = "idp.user"
)

func doAuthJSONGet(ctx context.Context, client *http.Client, authHeader, endpoint string, extraHeaders map[string]string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kyuu-readonly-collector/0.3")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("cloud: GET %s failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudResponseBytes))
	if err != nil {
		return fmt.Errorf("cloud: read %s response: %w", endpoint, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cloud: GET %s returned status %d", endpoint, resp.StatusCode)
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("cloud: decode %s json: %w", endpoint, err)
	}
	return nil
}

// withSecondFactor adds to the data of a member whether they sign in with a second factor. What the service does not say
// stays out, so that no rule takes it for a no.
func withSecondFactor(data map[string]any, has, known bool) map[string]any {
	if known {
		data["mfa_enabled"], data["two_factor_disabled"] = has, !has
	}
	return data
}

// ============================================================================
// 1. GitHub Organization Read-Only Collector (v0.2)
// ============================================================================

// GitHubOrgCollectorConfig configures the read-only GitHub Org audit and active SSH key sync collector.
type GitHubOrgCollectorConfig struct {
	Org               string
	APIBaseURL        string
	Vault             *security.Vault
	TokenVaultRef     string
	HTTPClient        *http.Client
	PullMemberSSHKeys *bool // defaults to true so active org member keys feed orphan SSH key correlation
}

// GitHubOrgCollector collects GitHub Org members, admin/member 2FA status, outside collaborators,
// repository deploy keys, and active members' SSH public keys.
type GitHubOrgCollector struct {
	cfg GitHubOrgCollectorConfig
}

// NewGitHubOrgCollector constructs a read-only GitHubOrgCollector.
func NewGitHubOrgCollector(cfg GitHubOrgCollectorConfig) *GitHubOrgCollector {
	if strings.TrimSpace(cfg.APIBaseURL) == "" {
		cfg.APIBaseURL = "https://api.github.com"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &GitHubOrgCollector{cfg: cfg}
}

func (c *GitHubOrgCollector) ID() string { return CollectorIDGitHubOrg }

func (c *GitHubOrgCollector) pullSSHKeysEnabled() bool {
	if c.cfg.PullMemberSSHKeys == nil {
		return true
	}
	return *c.cfg.PullMemberSSHKeys
}

type githubUserItem struct {
	Login       string `json:"login"`
	Email       string `json:"email,omitempty"`
	Role        string `json:"role,omitempty"`
	State       string `json:"state,omitempty"`
	SuspendedAt string `json:"suspended_at,omitempty"`
}

type githubRepoItem struct {
	Name     string `json:"name"`
	FullName string `json:"full_name"`
	Archived bool   `json:"archived"`
}

type githubDeployKeyItem struct {
	ID        int64  `json:"id"`
	Title     string `json:"title"`
	Key       string `json:"key"`
	ReadOnly  bool   `json:"read_only"`
	CreatedAt string `json:"created_at"`
	LastUsed  string `json:"last_used"`
}

// withoutSecondFactor returns the logins that a list of GitHub with the filter 2fa_disabled holds. known is false when
// GitHub does not say, as it does for everybody but the owners of an organization. One that requires a second factor
// lets nobody in without it.
func (c *GitHubOrgCollector) withoutSecondFactor(ctx context.Context, authHeader, list string, headers map[string]string, required bool) (without map[string]bool, known bool) {
	var people []githubUserItem
	if !required && doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, list+"?per_page=100&filter=2fa_disabled", headers, &people) != nil {
		return nil, false
	}
	without = make(map[string]bool, len(people))
	for _, p := range people {
		without[strings.ToLower(strings.TrimSpace(p.Login))] = true
	}
	return without, true
}

// managedByCompany reports an account of GitHub that a company runs. It has no password at GitHub: its owner signs in at the
// company, and the second factor is asked for there. Only such a name has an underscore.
func managedByCompany(login string) bool { return strings.Contains(login, "_") }

type githubUserKeyItem struct {
	ID  int64  `json:"id"`
	Key string `json:"key"`
}

// Collect queries GitHub Org REST endpoints using a read-only token from Vault.
func (c *GitHubOrgCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}
	org := strings.TrimSpace(c.cfg.Org)
	if org == "" {
		return nil, fmt.Errorf("cloud: github org name is required")
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "github:" + org
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.APIBaseURL), "/")
	authHeader := "Bearer " + token
	ghHeaders := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}

	// 1. Fetch all org members, admins, and 2fa_disabled members.
	var allMembers []githubUserItem
	membersURL := fmt.Sprintf("%s/orgs/%s/members?per_page=100&role=all", base, url.PathEscape(org))
	if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, membersURL, ghHeaders, &allMembers); err != nil {
		return nil, err
	}

	adminSet := make(map[string]bool)
	var adminMembers []githubUserItem
	adminsURL := fmt.Sprintf("%s/orgs/%s/members?per_page=100&role=admin", base, url.PathEscape(org))
	if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, adminsURL, ghHeaders, &adminMembers); err == nil {
		for _, a := range adminMembers {
			adminSet[strings.ToLower(strings.TrimSpace(a.Login))] = true
		}
	}

	var settings struct {
		TwoFactorRequired bool `json:"two_factor_requirement_enabled"`
	}
	_ = doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, fmt.Sprintf("%s/orgs/%s", base, url.PathEscape(org)), ghHeaders, &settings)
	without, known := c.withoutSecondFactor(ctx, authHeader, fmt.Sprintf("%s/orgs/%s/members", base, url.PathEscape(org)), ghHeaders, settings.TwoFactorRequired)
	server := ownServer(base)

	var facts []core.Fact
	seenTrustedKeys := make(map[string]bool)

	for _, m := range allMembers {
		login := strings.TrimSpace(m.Login)
		if login == "" {
			continue
		}
		lowerLogin := strings.ToLower(login)
		role := "member"
		if adminSet[lowerLogin] || strings.EqualFold(m.Role, "admin") || strings.EqualFold(m.Role, "owner") {
			role = "admin"
		}
		suspended := strings.TrimSpace(m.SuspendedAt) != "" ||
			strings.EqualFold(m.State, "suspended") ||
			strings.EqualFold(m.State, "disabled") ||
			strings.EqualFold(m.State, "offboarded")
		active := !suspended

		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgMember, fmt.Sprintf("github:%s:%s", org, login), withSecondFactor(map[string]any{
			"provider":   "github",
			"org":        org,
			"username":   login,
			"email":      strings.TrimSpace(m.Email),
			"role":       role,
			"privileged": role == "admin",
			"active":     active,
			"suspended":  suspended,
			"offboarded": suspended,
			"server":     server,
		}, !without[lowerLogin], known && !managedByCompany(login))))

		// Automatic pull of org members' SSH public keys:
		// - Active members emit BOTH trust.github_key (feeding orphan SSH key detection) and org.member_ssh_key.
		// - Suspended/offboarded members emit ONLY org.member_ssh_key (never trusted, enabling offboarded key correlation).
		if c.pullSSHKeysEnabled() {
			var userKeys []githubUserKeyItem
			keysURL := fmt.Sprintf("%s/users/%s/keys?per_page=100", base, url.PathEscape(login))
			if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, keysURL, ghHeaders, &userKeys); err == nil {
				for _, uk := range userKeys {
					rawLine := strings.TrimSpace(uk.Key)
					if rawLine == "" {
						continue
					}
					parsed, parseErr := identity.ParseSSHPublicKey(rawLine)
					if parseErr != nil {
						continue
					}
					facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgMemberSSHKey,
						fmt.Sprintf("github:%s:%s:%s", org, login, parsed.Fingerprint), map[string]any{
							"provider":    "github",
							"org":         org,
							"username":    login,
							"email":       strings.TrimSpace(m.Email),
							"active":      active,
							"offboarded":  suspended,
							"key_type":    parsed.KeyType,
							"public_key":  rawLine,
							"fingerprint": parsed.Fingerprint,
						}))
					if active {
						dedup := login + "|" + parsed.Fingerprint
						if !seenTrustedKeys[dedup] {
							seenTrustedKeys[dedup] = true
							facts = append(facts, core.NewFact(c.ID(), targetID, identity.FactKindTrustedGitHubKey,
								login+":"+parsed.Fingerprint, map[string]any{
									"github_user": login,
									"org":         org,
									"key_type":    parsed.KeyType,
									"public_key":  rawLine,
									"fingerprint": parsed.Fingerprint,
								}))
						}
					}
				}
			}
		}
	}

	// 2. Outside collaborators.
	outsideWithout, outsideKnown := c.withoutSecondFactor(ctx, authHeader, fmt.Sprintf("%s/orgs/%s/outside_collaborators", base, url.PathEscape(org)), ghHeaders, settings.TwoFactorRequired)
	var outsideCollabs []githubUserItem
	outsideURL := fmt.Sprintf("%s/orgs/%s/outside_collaborators?per_page=100", base, url.PathEscape(org))
	if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, outsideURL, ghHeaders, &outsideCollabs); err == nil {
		for _, oc := range outsideCollabs {
			login := strings.TrimSpace(oc.Login)
			if login == "" {
				continue
			}
			facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgOutsideCollaborator, fmt.Sprintf("github:%s:%s", org, login), withSecondFactor(map[string]any{
				"provider": "github",
				"org":      org,
				"username": login,
				"server":   server,
			}, !outsideWithout[strings.ToLower(login)], outsideKnown && !managedByCompany(login))))
		}
	}

	// 3. Repositories & Deploy Keys (flagging read-write deploy keys where read_only == false).
	var repos []githubRepoItem
	reposURL := fmt.Sprintf("%s/orgs/%s/repos?per_page=100", base, url.PathEscape(org))
	if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, reposURL, ghHeaders, &repos); err == nil {
		for _, repo := range repos {
			if repo.Archived || strings.TrimSpace(repo.Name) == "" {
				continue
			}
			var dkeys []githubDeployKeyItem
			dkURL := fmt.Sprintf("%s/repos/%s/%s/keys?per_page=100", base, url.PathEscape(org), url.PathEscape(repo.Name))
			if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, dkURL, ghHeaders, &dkeys); err != nil {
				continue
			}
			for _, dk := range dkeys {
				fp := ""
				keyType := ""
				if parsed, parseErr := identity.ParseSSHPublicKey(dk.Key); parseErr == nil {
					fp = parsed.Fingerprint
					keyType = parsed.KeyType
				}
				dkID := strconv.FormatInt(dk.ID, 10)
				repoFull := repo.FullName
				if repoFull == "" {
					repoFull = org + "/" + repo.Name
				}
				facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgDeployKey,
					fmt.Sprintf("github:%s:%s", repoFull, dkID), map[string]any{
						"provider":     "github",
						"org":          org,
						"repo":         repoFull,
						"key_id":       dkID,
						"title":        strings.TrimSpace(dk.Title),
						"key_type":     keyType,
						"public_key":   strings.TrimSpace(dk.Key),
						"fingerprint":  fp,
						"read_only":    dk.ReadOnly,
						"read_write":   !dk.ReadOnly,
						"created_at":   strings.TrimSpace(dk.CreatedAt),
						"last_used_at": strings.TrimSpace(dk.LastUsed),
						"server":       server,
					}))
			}
		}
	}

	return facts, nil
}

// ============================================================================
// 2. GitLab Group Read-Only Collector (v0.2)
// ============================================================================

// GitLabGroupCollectorConfig configures the read-only GitLab Group collector.
type GitLabGroupCollectorConfig struct {
	Group             string
	APIBaseURL        string
	Vault             *security.Vault
	TokenVaultRef     string
	HTTPClient        *http.Client
	PullMemberSSHKeys *bool
}

// GitLabGroupCollector collects GitLab Group members, 2FA posture, external collaborators,
// project deploy keys, and active members' SSH public keys.
type GitLabGroupCollector struct {
	cfg GitLabGroupCollectorConfig
}

// NewGitLabGroupCollector constructs a read-only GitLabGroupCollector.
func NewGitLabGroupCollector(cfg GitLabGroupCollectorConfig) *GitLabGroupCollector {
	if strings.TrimSpace(cfg.APIBaseURL) == "" {
		cfg.APIBaseURL = "https://gitlab.com/api/v4"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &GitLabGroupCollector{cfg: cfg}
}

func (c *GitLabGroupCollector) ID() string { return CollectorIDGitLabGroup }

func (c *GitLabGroupCollector) pullSSHKeysEnabled() bool {
	if c.cfg.PullMemberSSHKeys == nil {
		return true
	}
	return *c.cfg.PullMemberSSHKeys
}

type gitlabMemberItem struct {
	ID               int64  `json:"id"`
	Username         string `json:"username"`
	Email            string `json:"email,omitempty"`
	State            string `json:"state"`
	AccessLevel      int    `json:"access_level"`
	External         bool   `json:"external,omitempty"`
	TwoFactorEnabled *bool  `json:"two_factor_enabled,omitempty"`
}

type gitlabUserDetail struct {
	ID               int64  `json:"id"`
	Username         string `json:"username"`
	Email            string `json:"email"`
	State            string `json:"state"`
	External         bool   `json:"external"`
	Bot              bool   `json:"bot"`
	TwoFactorEnabled *bool  `json:"two_factor_enabled"`
}

// gitlabTokenUser matches the member that GitLab makes for the access token of a project or group:
// https://docs.gitlab.com/user/project/settings/project_access_tokens/
var gitlabTokenUser = regexp.MustCompile(`^(project|group)_\d+_bot(_?[0-9a-f]+)?$`)

type gitlabProjectItem struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	PathWithNamespace string `json:"path_with_namespace"`
	Archived          bool   `json:"archived"`
}

type gitlabDeployKeyItem struct {
	ID        int64  `json:"id"`
	Title     string `json:"title"`
	Key       string `json:"key"`
	CanPush   bool   `json:"can_push"`
	CreatedAt string `json:"created_at"`
}

type gitlabSSHKeyItem struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
	Key   string `json:"key"`
}

// Collect reads GitLab Group members, SSH keys, and project deploy keys using a read-only token.
func (c *GitLabGroupCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}
	group := strings.TrimSpace(c.cfg.Group)
	if group == "" {
		return nil, fmt.Errorf("cloud: gitlab group path or ID is required")
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "gitlab:" + group
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.APIBaseURL), "/")
	authHeader := "Bearer " + token

	var members []gitlabMemberItem
	membersURL := fmt.Sprintf("%s/groups/%s/members/all?per_page=100", base, url.PathEscape(group))
	if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, membersURL, nil, &members); err != nil {
		return nil, err
	}

	var settings struct {
		Required      bool `json:"require_two_factor_authentication"`
		RequiredAbove bool `json:"require_two_factor_authentication_from_ancestor"`
		GraceHours    int  `json:"two_factor_grace_period"`
	}
	_ = doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, fmt.Sprintf("%s/groups/%s", base, url.PathEscape(group)), nil, &settings)
	required := settings.Required || settings.RequiredAbove
	server := ownServer(base)

	var facts []core.Fact
	seenTrustedKeys := make(map[string]bool)

	for _, m := range members {
		username := strings.TrimSpace(m.Username)
		if username == "" {
			continue
		}
		email := strings.TrimSpace(m.Email)
		state := strings.ToLower(strings.TrimSpace(m.State))
		external := m.External
		twoFA := m.TwoFactorEnabled
		bot := gitlabTokenUser.MatchString(username)

		// Optionally enrich 2FA and external flag via /users/{id} when available to auditor token.
		if twoFA == nil && m.ID > 0 {
			var detail gitlabUserDetail
			uURL := fmt.Sprintf("%s/users/%d", base, m.ID)
			if doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, uURL, nil, &detail) == nil {
				twoFA = detail.TwoFactorEnabled
				bot = bot || detail.Bot
				if email == "" {
					email = strings.TrimSpace(detail.Email)
				}
				if state == "" {
					state = strings.ToLower(strings.TrimSpace(detail.State))
				}
				if detail.External {
					external = true
				}
			}
		}

		if state == "blocked_pending_approval" || state == "awaiting" { // nobody has let them in yet
			continue
		}
		suspended := state != "" && state != "active"
		active := !suspended
		role := "member"
		if m.AccessLevel >= 40 { // 40 = Maintainer, 50 = Owner
			role = "admin"
		}

		// A bot has a token and no password, so there is no second factor to ask for.
		with, known := required || twoFA != nil && *twoFA, required || twoFA != nil && !bot
		if external {
			facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgOutsideCollaborator,
				fmt.Sprintf("gitlab:%s:%s", group, username), withSecondFactor(map[string]any{
					"provider": "gitlab",
					"org":      group,
					"username": username,
					"email":    email,
					"server":   server,
				}, with, known)))
		} else {
			facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgMember,
				fmt.Sprintf("gitlab:%s:%s", group, username), withSecondFactor(map[string]any{
					"provider":    "gitlab",
					"org":         group,
					"username":    username,
					"email":       email,
					"role":        role,
					"privileged":  role == "admin",
					"active":      active,
					"suspended":   suspended,
					"offboarded":  suspended,
					"server":      server,
					"grace_hours": settings.GraceHours,
				}, with, known)))
		}

		if c.pullSSHKeysEnabled() && m.ID > 0 && !external {
			var sshKeys []gitlabSSHKeyItem
			kURL := fmt.Sprintf("%s/users/%d/keys", base, m.ID)
			if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, kURL, nil, &sshKeys); err == nil {
				for _, sk := range sshKeys {
					rawLine := strings.TrimSpace(sk.Key)
					if rawLine == "" {
						continue
					}
					parsed, parseErr := identity.ParseSSHPublicKey(rawLine)
					if parseErr != nil {
						continue
					}
					facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgMemberSSHKey,
						fmt.Sprintf("gitlab:%s:%s:%s", group, username, parsed.Fingerprint), map[string]any{
							"provider":    "gitlab",
							"org":         group,
							"username":    username,
							"email":       email,
							"active":      active,
							"offboarded":  suspended,
							"key_type":    parsed.KeyType,
							"public_key":  rawLine,
							"fingerprint": parsed.Fingerprint,
						}))
					if active {
						dedup := username + "|" + parsed.Fingerprint
						if !seenTrustedKeys[dedup] {
							seenTrustedKeys[dedup] = true
							facts = append(facts, core.NewFact(c.ID(), targetID, identity.FactKindTrustedGitHubKey,
								username+":"+parsed.Fingerprint, map[string]any{
									"github_user": username,
									"org":         group,
									"key_type":    parsed.KeyType,
									"public_key":  rawLine,
									"fingerprint": parsed.Fingerprint,
								}))
						}
					}
				}
			}
		}
	}

	// Group projects & deploy keys.
	var projects []gitlabProjectItem
	projURL := fmt.Sprintf("%s/groups/%s/projects?per_page=100", base, url.PathEscape(group))
	if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, projURL, nil, &projects); err == nil {
		for _, proj := range projects {
			if proj.Archived || proj.ID <= 0 {
				continue
			}
			var dkeys []gitlabDeployKeyItem
			dkURL := fmt.Sprintf("%s/projects/%d/deploy_keys?per_page=100", base, proj.ID)
			if err := doAuthJSONGet(ctx, c.cfg.HTTPClient, authHeader, dkURL, nil, &dkeys); err != nil {
				continue
			}
			repoPath := proj.PathWithNamespace
			if repoPath == "" {
				repoPath = group + "/" + proj.Name
			}
			for _, dk := range dkeys {
				fp := ""
				keyType := ""
				if parsed, parseErr := identity.ParseSSHPublicKey(dk.Key); parseErr == nil {
					fp = parsed.Fingerprint
					keyType = parsed.KeyType
				}
				dkID := strconv.FormatInt(dk.ID, 10)
				facts = append(facts, core.NewFact(c.ID(), targetID, FactKindOrgDeployKey,
					fmt.Sprintf("gitlab:%s:%s", repoPath, dkID), map[string]any{
						"provider":    "gitlab",
						"org":         group,
						"repo":        repoPath,
						"key_id":      dkID,
						"title":       strings.TrimSpace(dk.Title),
						"key_type":    keyType,
						"fingerprint": fp,
						"read_only":   !dk.CanPush,
						"read_write":  dk.CanPush,
						"created_at":  strings.TrimSpace(dk.CreatedAt),
						"server":      server,
					}))
			}
		}
	}

	return facts, nil
}

// ============================================================================
// 3. Google Workspace Directory Read-Only Collector (v0.3)
// ============================================================================

// GoogleWorkspaceCollectorConfig configures the read-only Google Workspace Admin Directory collector.
type GoogleWorkspaceCollectorConfig struct {
	Customer      string
	Domain        string
	BaseURL       string
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
}

// GoogleWorkspaceCollector collects Workspace user lifecycle (suspended/archived) and 2SV/admin status.
type GoogleWorkspaceCollector struct {
	cfg GoogleWorkspaceCollectorConfig
}

// NewGoogleWorkspaceCollector constructs a read-only GoogleWorkspaceCollector.
func NewGoogleWorkspaceCollector(cfg GoogleWorkspaceCollectorConfig) *GoogleWorkspaceCollector {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://admin.googleapis.com"
	}
	if strings.TrimSpace(cfg.Customer) == "" && strings.TrimSpace(cfg.Domain) == "" {
		cfg.Customer = "my_customer"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &GoogleWorkspaceCollector{cfg: cfg}
}

func (c *GoogleWorkspaceCollector) ID() string { return CollectorIDGoogleWorkspace }

type workspaceUsersResponse struct {
	Users []struct {
		ID               string   `json:"id"`
		PrimaryEmail     string   `json:"primaryEmail"`
		Aliases          []string `json:"aliases"`
		Suspended        bool     `json:"suspended"`
		Archived         bool     `json:"archived"`
		IsAdmin          bool     `json:"isAdmin"`
		IsDelegatedAdmin bool     `json:"isDelegatedAdmin"`
		IsEnrolledIn2Sv  bool     `json:"isEnrolledIn2Sv"`
		IsEnforcedIn2Sv  bool     `json:"isEnforcedIn2Sv"`
		SSHPublicKeys    []struct {
			Key string `json:"key"`
		} `json:"sshPublicKeys"`
	} `json:"users"`
	NextPageToken string `json:"nextPageToken"`
}

// maxIdPInventoryTime ends the reading of a list of people. Part of a list says nothing about who is not in it.
const maxIdPInventoryTime = 10 * time.Minute

// idpSession returns what reads the lists of people of a service, with the waits that the service asks for.
func idpSession(client *http.Client, provider, auth string) *signInSession {
	return &signInSession{client: withoutRedirects(client), provider: provider, auth: auth, sleep: sleepContext}
}

// Collect reads all users of the directory, 500 at a time, with a token for the scope admin.directory.user.readonly:
// https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/list
func (c *GoogleWorkspaceCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")
	q := url.Values{"maxResults": {"500"}}
	if strings.TrimSpace(c.cfg.Domain) != "" {
		q.Set("domain", strings.TrimSpace(c.cfg.Domain))
	} else {
		q.Set("customer", strings.TrimSpace(c.cfg.Customer))
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "idp:google_workspace"
	}

	ctx, cancel := context.WithTimeout(ctx, maxIdPInventoryTime)
	defer cancel()
	var resp workspaceUsersResponse
	endpoint := base + "/admin/directory/v1/users?"
	err = idpSession(c.cfg.HTTPClient, "google_workspace", "Bearer "+token).each(ctx, endpoint+q.Encode(), "admin.directory.user.readonly",
		func(body []byte, _ http.Header) (string, error) {
			var page workspaceUsersResponse
			if err := json.Unmarshal(body, &page); err != nil {
				return "", errors.New("malformed JSON in response")
			}
			if resp.Users = append(resp.Users, page.Users...); page.NextPageToken == "" {
				return "", nil
			}
			q.Set("pageToken", page.NextPageToken)
			return endpoint + q.Encode(), nil
		})
	if err != nil {
		return nil, fmt.Errorf("cloud: google_workspace users: %w", err)
	}

	var facts []core.Fact
	for _, u := range resp.Users {
		email := strings.ToLower(strings.TrimSpace(u.PrimaryEmail))
		if email == "" {
			continue
		}
		username := emailLocalPart(email)
		status := "active"
		offboarded := false
		if u.Suspended {
			status = "suspended"
			offboarded = true
		} else if u.Archived {
			status = "archived"
			offboarded = true
		}
		privileged := u.IsAdmin || u.IsDelegatedAdmin

		var sshFPs []string
		for _, sk := range u.SSHPublicKeys {
			if parsed, parseErr := identity.ParseSSHPublicKey(sk.Key); parseErr == nil && parsed.Fingerprint != "" {
				sshFPs = mergeUniqueStrings(sshFPs, []string{parsed.Fingerprint})
			}
		}

		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindIdPUser, "google_workspace:"+email, map[string]any{
			"provider":         "google_workspace",
			"user_id":          u.ID,
			"username":         username,
			"email":            email,
			"aliases":          u.Aliases,
			"status":           status,
			"offboarded":       offboarded,
			"privileged":       privileged,
			"mfa_enabled":      u.IsEnrolledIn2Sv,
			"mfa_enforced":     u.IsEnforcedIn2Sv,
			"ssh_fingerprints": sshFPs,
		}))
	}

	return facts, nil
}

// ============================================================================
// 4. Microsoft Entra ID (Graph v1.0) Read-Only Collector (v0.3)
// ============================================================================

// EntraIDCollectorConfig configures the read-only Microsoft Graph Entra ID collector.
type EntraIDCollectorConfig struct {
	TenantID      string
	BaseURL       string
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
}

// EntraIDCollector collects Entra ID accounts (disabled/deleted/offboarded), directory roles, and MFA status.
type EntraIDCollector struct {
	cfg EntraIDCollectorConfig
}

// NewEntraIDCollector constructs a read-only EntraIDCollector.
func NewEntraIDCollector(cfg EntraIDCollectorConfig) *EntraIDCollector {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://graph.microsoft.com/v1.0"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &EntraIDCollector{cfg: cfg}
}

func (c *EntraIDCollector) ID() string { return CollectorIDEntraID }

type entraUser struct {
	ID                string `json:"id"`
	UserPrincipalName string `json:"userPrincipalName"`
	Mail              string `json:"mail"`
	MailNickname      string `json:"mailNickname"`
	AccountEnabled    *bool  `json:"accountEnabled"`
	deleted           bool
}

type entraDirectoryRole struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type entraAuthReg struct {
	ID                string `json:"id"`
	UserPrincipalName string `json:"userPrincipalName"`
	IsMfaRegistered   bool   `json:"isMfaRegistered"`
	IsMfaCapable      bool   `json:"isMfaCapable"`
}

// graphAll reads all pages of a Graph collection.
func graphAll[T any](ctx context.Context, s *signInSession, endpoint, needs string) (all []T, err error) {
	err = s.each(ctx, endpoint, needs, func(body []byte, _ http.Header) (string, error) {
		items, next, err := graphList[T](body)
		all = append(all, items...)
		return next, err
	})
	return all, err
}

// Collect reads the users, the members of the administrator roles, and who registered a second factor. Graph returns
// accountEnabled and mailNickname only when $select names them, lists deleted users elsewhere, and cuts an expanded
// list of members after 20: https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0,
// https://learn.microsoft.com/en-us/graph/api/directory-deleteditems-list?view=graph-rest-1.0,
// https://learn.microsoft.com/en-us/graph/known-issues
//
// The permissions are User.Read.All, RoleManagement.Read.Directory, and AuditLog.Read.All with a Microsoft Entra ID P1
// license. Without one of the last two it is not known who is an administrator, or who has a second factor.
func (c *EntraIDCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		if strings.TrimSpace(c.cfg.TenantID) != "" {
			targetID = "idp:entra_id:" + strings.TrimSpace(c.cfg.TenantID)
		} else {
			targetID = "idp:entra_id"
		}
	}

	ctx, cancel := context.WithTimeout(ctx, maxIdPInventoryTime)
	defer cancel()
	s := idpSession(c.cfg.HTTPClient, "entra_id", "Bearer "+token)
	const fields = "$top=999&$select=id,userPrincipalName,mail,mailNickname"
	users, err := graphAll[entraUser](ctx, s, base+"/users?"+fields+",accountEnabled", "User.Read.All")
	if err != nil {
		return nil, fmt.Errorf("cloud: entra_id users: %w", err)
	}
	if gone, err := graphAll[entraUser](ctx, s, base+"/directory/deletedItems/microsoft.graph.user?"+fields, "User.Read.All"); err == nil {
		taken := make(map[string]bool)
		names := func(u entraUser) []string {
			return []string{emailLocalPart(u.UserPrincipalName), emailLocalPart(u.Mail), emailLocalPart(u.MailNickname)}
		}
		for _, u := range users {
			for _, name := range names(u) {
				taken[name] = name != ""
			}
		}
		for _, u := range gone {
			// The name of a deleted user can begin with the ID. Somebody else who has the name now is not the one who left.
			u.UserPrincipalName, u.deleted = strings.TrimPrefix(u.UserPrincipalName, strings.ReplaceAll(u.ID, "-", "")), true
			if !slices.ContainsFunc(names(u), func(name string) bool { return taken[name] }) {
				users = append(users, u)
			}
		}
	}

	privByID := make(map[string]bool)
	privByUPN := make(map[string]bool)
	if roles, err := graphAll[entraDirectoryRole](ctx, s, base+"/directoryRoles", "RoleManagement.Read.Directory"); err == nil {
		for _, role := range roles {
			if !isPrivilegedEntraRole(role.DisplayName) {
				continue
			}
			members, _ := graphAll[entraUser](ctx, s, base+"/directoryRoles/"+url.PathEscape(role.ID)+"/members", "RoleManagement.Read.Directory")
			for _, mem := range members {
				if mem.ID != "" {
					privByID[mem.ID] = true
				}
				if upn := strings.ToLower(strings.TrimSpace(mem.UserPrincipalName)); upn != "" {
					privByUPN[upn] = true
				}
			}
		}
	}

	mfaByID := make(map[string]bool)
	mfaByUPN := make(map[string]bool)
	if regs, err := graphAll[entraAuthReg](ctx, s, base+"/reports/authenticationMethods/userRegistrationDetails", permissionEntraAuditLog); err == nil {
		for _, reg := range regs {
			ok := reg.IsMfaRegistered || reg.IsMfaCapable
			if reg.ID != "" {
				mfaByID[reg.ID] = ok
			}
			if upn := strings.ToLower(strings.TrimSpace(reg.UserPrincipalName)); upn != "" {
				mfaByUPN[upn] = ok
			}
		}
	}

	var facts []core.Fact
	for _, u := range users {
		upn := strings.ToLower(strings.TrimSpace(u.UserPrincipalName))
		email := strings.ToLower(strings.TrimSpace(u.Mail))
		if email == "" {
			email = upn
		}
		if email == "" && strings.TrimSpace(u.MailNickname) == "" {
			continue
		}
		username := strings.ToLower(strings.TrimSpace(u.MailNickname))
		if username == "" {
			username = emailLocalPart(email)
		}

		enabled := true
		if u.AccountEnabled != nil {
			enabled = *u.AccountEnabled
		}
		status := "active"
		offboarded := false
		if u.deleted {
			status = "deprovisioned"
			offboarded = true
		} else if !enabled {
			status = "suspended"
			offboarded = true
		}

		privileged := privByID[u.ID] || privByUPN[upn]

		mfa, known := mfaByID[u.ID]
		if !known {
			mfa, known = mfaByUPN[upn]
		}

		var aliases []string
		if upn != "" && upn != email {
			aliases = append(aliases, upn)
		}

		factKey := "entra_id:" + email
		if email == "" {
			factKey = "entra_id:" + username
		}
		data := map[string]any{
			"provider":   "entra_id",
			"tenant_id":  strings.TrimSpace(c.cfg.TenantID),
			"user_id":    u.ID,
			"username":   username,
			"email":      email,
			"aliases":    aliases,
			"status":     status,
			"offboarded": offboarded,
			"privileged": privileged,
		}
		if known {
			data["mfa_enabled"] = mfa
		}
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindIdPUser, factKey, data))
	}

	return facts, nil
}

func isPrivilegedEntraRole(displayName string) bool {
	lower := strings.ToLower(strings.TrimSpace(displayName))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "administrator") || strings.Contains(lower, "admin")
}

// ============================================================================
// 5. Okta System API Read-Only Collector (v0.3)
// ============================================================================

// OktaCollectorConfig configures the read-only Okta System API v1 collector.
type OktaCollectorConfig struct {
	OrgName       string
	BaseURL       string
	AuthScheme    string // "SSWS" (default) or "Bearer"
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
}

// OktaCollector collects Okta users (ACTIVE, SUSPENDED, DEPROVISIONED), admin roles, and active MFA factors.
type OktaCollector struct {
	cfg OktaCollectorConfig
}

// NewOktaCollector constructs a read-only OktaCollector.
func NewOktaCollector(cfg OktaCollectorConfig) *OktaCollector {
	if strings.TrimSpace(cfg.AuthScheme) == "" {
		cfg.AuthScheme = "SSWS"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &OktaCollector{cfg: cfg}
}

func (c *OktaCollector) ID() string { return CollectorIDOkta }

type oktaUserItem struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Profile struct {
		Login       string `json:"login"`
		Email       string `json:"email"`
		SecondEmail string `json:"secondEmail,omitempty"`
	} `json:"profile"`
}

type oktaFactorItem struct {
	ID         string `json:"id"`
	FactorType string `json:"factorType"`
	Status     string `json:"status"`
}

type oktaRoleItem struct {
	Type   string `json:"type"`
	Status string `json:"status"`
}

// maxOktaAsked is of how many users KYUU asks for the roles and the factors, one by one. Beyond that it asks for the
// factors of the administrators only, whom Okta lists together. The reference does not say whether that list has those who
// are administrators through a group.
const maxOktaAsked = 200

// oktaAll reads all pages of a list.
func oktaAll[T any](ctx context.Context, s *signInSession, endpoint, needs string) (all []T, err error) {
	err = s.each(ctx, endpoint, needs, func(body []byte, h http.Header) (string, error) {
		var items []T
		if err := json.Unmarshal(body, &items); err != nil || items == nil {
			return "", errors.New("malformed JSON in response")
		}
		all = append(all, items...)
		return nextFromLinkHeader(h), nil
	})
	return all, err
}

// oktaAdministrators returns the IDs of the users with a role:
// https://developer.okta.com/docs/api/openapi/okta-management/management/tags/roleassignmentauser/other/listuserswithroleassignments
func oktaAdministrators(ctx context.Context, s *signInSession, base string) (map[string]bool, error) {
	ids := make(map[string]bool)
	err := s.each(ctx, base+"/api/v1/iam/assignees/users", "okta.roles.read", func(body []byte, _ http.Header) (string, error) {
		var page struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			Links struct {
				Next struct {
					Href string `json:"href"`
				} `json:"next"`
			} `json:"_links"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return "", errors.New("malformed JSON in response")
		}
		for _, u := range page.Value {
			ids[u.ID] = true
		}
		return page.Links.Next.Href, nil
	})
	return ids, err
}

// Collect reads all users, the roles, and the factors. The scopes are okta.users.read and okta.roles.read:
// https://developer.okta.com/docs/api/openapi/okta-management/management/tags/user/other/listusers
func (c *OktaCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")
	if base == "" {
		if strings.TrimSpace(c.cfg.OrgName) == "" {
			return nil, fmt.Errorf("cloud: okta base_url or org_name is required")
		}
		base = fmt.Sprintf("https://%s.okta.com", strings.TrimSpace(c.cfg.OrgName))
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "idp:okta"
	}
	authHeader := strings.TrimSpace(c.cfg.AuthScheme) + " " + token

	ctx, cancel := context.WithTimeout(ctx, maxIdPInventoryTime)
	defer cancel()
	s := idpSession(c.cfg.HTTPClient, "okta", authHeader)
	users, err := oktaAll[oktaUserItem](ctx, s, base+"/api/v1/users?limit=200", "okta.users.read")
	if err != nil {
		return nil, fmt.Errorf("cloud: okta users: %w", err)
	}

	// Okta omits DEPROVISIONED users from default /api/v1/users unless explicitly queried via filter.
	deprovURL := base + "/api/v1/users?limit=200&filter=" + url.QueryEscape(`status eq "DEPROVISIONED"`)
	if deprovUsers, err := oktaAll[oktaUserItem](ctx, s, deprovURL, "okta.users.read"); err == nil {
		seenIDs := make(map[string]bool, len(users))
		for _, u := range users {
			seenIDs[u.ID] = true
		}
		for _, du := range deprovUsers {
			if !seenIDs[du.ID] {
				users = append(users, du)
			}
		}
	}

	admins, _ := oktaAdministrators(ctx, s, base)

	var facts []core.Fact
	for i, u := range users {
		email := strings.ToLower(strings.TrimSpace(u.Profile.Email))
		login := strings.ToLower(strings.TrimSpace(u.Profile.Login))
		if email == "" {
			email = login
		}
		if email == "" {
			continue
		}
		username := emailLocalPart(login)
		if username == "" {
			username = emailLocalPart(email)
		}

		rawStatus := strings.ToUpper(strings.TrimSpace(u.Status))
		status := "active"
		offboarded := false
		switch rawStatus {
		case "DEPROVISIONED":
			status = "deprovisioned"
			offboarded = true
		case "SUSPENDED":
			status = "suspended"
			offboarded = true
		}

		one := fmt.Sprintf("%s/api/v1/users/%s", base, url.PathEscape(u.ID))
		privileged := admins[u.ID]
		if !privileged && !offboarded && u.ID != "" && i < maxOktaAsked {
			roles, _ := oktaAll[oktaRoleItem](ctx, s, one+"/roles", "okta.roles.read")
			privileged = slices.ContainsFunc(roles, func(r oktaRoleItem) bool {
				kind := strings.ToUpper(r.Type)
				return (r.Status == "" || strings.EqualFold(r.Status, "ACTIVE")) && (kind == "CUSTOM" || strings.Contains(kind, "ADMIN"))
			})
		}

		// Whoever has not set up the account yet has no password to sign in with.
		var factors []oktaFactorItem
		known := !offboarded && u.ID != "" && rawStatus != "STAGED" && rawStatus != "PROVISIONED" && (privileged || i < maxOktaAsked)
		if known {
			factors, err = oktaAll[oktaFactorItem](ctx, s, one+"/factors", "okta.users.read")
			known = err == nil
		}
		mfa := slices.ContainsFunc(factors, func(f oktaFactorItem) bool {
			// The answer to a security question is something to know, like the password.
			return strings.EqualFold(f.Status, "ACTIVE") && !strings.EqualFold(f.FactorType, "question")
		})

		var aliases []string
		if login != "" && login != email {
			aliases = append(aliases, login)
		}
		if sec := strings.ToLower(strings.TrimSpace(u.Profile.SecondEmail)); sec != "" && sec != email {
			aliases = append(aliases, sec)
		}

		data := map[string]any{
			"provider":   "okta",
			"user_id":    u.ID,
			"username":   username,
			"email":      email,
			"aliases":    aliases,
			"status":     status,
			"offboarded": offboarded,
			"privileged": privileged,
		}
		if known {
			data["mfa_enabled"] = mfa
		}
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindIdPUser, "okta:"+email, data))
	}

	return facts, nil
}

func emailLocalPart(s string) string {
	trimmed := strings.ToLower(strings.TrimSpace(s))
	if trimmed == "" {
		return ""
	}
	if at := strings.IndexByte(trimmed, '@'); at > 0 {
		return trimmed[:at]
	}
	return trimmed
}
