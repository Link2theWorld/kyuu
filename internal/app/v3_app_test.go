package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

type mockBudgetLLMClient struct {
	calls atomic.Int32
}

func (m *mockBudgetLLMClient) Provider() string { return "mock" }
func (m *mockBudgetLLMClient) Model() string    { return "mock-budget" }

func (m *mockBudgetLLMClient) Complete(_ context.Context, _ llm.CompletionRequest) (llm.CompletionResponse, error) {
	m.calls.Add(1)
	return llm.CompletionResponse{
		Content:          `{"status":"queued","next_cursor":"kyuu_pg_dyn_1"}`,
		PromptTokens:     400,
		CompletionTokens: 200,
		Model:            "mock-budget",
	}, nil
}

func TestV3_TeamDemo_SixOfSixZeroTrust_EgressAllowlist_AndRestrainedCopy(t *testing.T) {
	workDir := t.TempDir()
	var out, errBuf bytes.Buffer
	g := GlobalOptions{
		NoLLM:   true,
		NoColor: true,
		Stdout:  &out,
		Stderr:  &errBuf,
	}

	res, err := RunDemo(context.Background(), g, DemoOptions{
		WorkDir: workDir,
		Team:    true,
	})
	if err != nil {
		t.Fatalf("RunDemo(Team:true) failed: %v\nstderr=%s", err, errBuf.String())
	}
	rendered := out.String()
	if err := ui.ValidateCopy(rendered); err != nil {
		t.Fatalf("copy violation in team demo: %v\n%s", err, rendered)
	}
	if strings.Contains(rendered, "\x1b[") {
		t.Fatalf("NoColor emitted ANSI sequence in team demo output")
	}

	if res.Report == nil || res.Report.ZeroTrust.AssessedCount != 6 || res.Report.ZeroTrust.TotalLaws != 6 {
		t.Fatalf("expected 6/6 Zero Trust laws assessed, got %+v", res.Report)
	}
	if res.Report.ZeroTrust.Summary() != "77/100 · 6/6" {
		t.Fatalf("unexpected team demo Zero Trust summary %q, want 77/100 · 6/6", res.Report.ZeroTrust.Summary())
	}

	wantSubstrings := []string{
		"Zero trust 77/100 · 6/6",
		"Unrotated AWS IAM key (214 d)",
		"Org admin 2FA disabled",
		"Offboarded user SSH key active · dave@acme-saas.example",
		"Privileged pod · prod/metrics-collector",
		"Direct bare-IP egress from saas-billing",
		"Outbound session to suspicious port 198.51.100.214:4444",
		"ufw_allowlist.sh · nftables_allowlist.sh · rollback.sh",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(rendered, want) {
			t.Errorf("team demo output missing %q:\n%s", want, rendered)
		}
	}
	sawFullBareIPFinding := false
	for _, f := range res.Report.Findings {
		if strings.Contains(f.Title, "Direct bare-IP egress from saas-billing to 198.51.100.214") {
			sawFullBareIPFinding = true
			break
		}
	}
	if !sawFullBareIPFinding {
		t.Fatalf("expected full bare-IP finding title in report.Findings")
	}

	scriptsDir := filepath.Join(workDir, "egress-allowlists", "saas-coolify-01")
	for _, scriptName := range []string{"ufw_allowlist.sh", "nftables_allowlist.sh", "rollback.sh"} {
		p := filepath.Join(scriptsDir, scriptName)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("missing generated egress script %s: %v", p, err)
		}
		if strings.Contains(string(raw), "198.51.100.214") {
			t.Fatalf("anomalous bare IP 198.51.100.214 leaked into allowlist script %s", scriptName)
		}
		if shBin, lookErr := exec.LookPath("sh"); lookErr == nil {
			if outBytes, shErr := exec.Command(shBin, "-n", p).CombinedOutput(); shErr != nil {
				t.Fatalf("sh -n %s failed: %v\n%s", scriptName, shErr, string(outBytes))
			}
		}
	}
}

func TestV3_Audit_AllNotifiers_LinearAutoClose_GitLab_Jira_AndMitigationDraft(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "kyuu.yaml")
	teamFixtures, cleanupTeam, err := ResolveTeamFixturesDir()
	if err != nil {
		t.Fatalf("ResolveTeamFixturesDir: %v", err)
	}
	defer cleanupTeam()

	var webhookHits, teamsHits, pdHits, linearCreates, linearUpdates, gitlabHits, jiraHits atomic.Int32
	var linMu sync.Mutex
	createdLinearFPs := make(map[string]string)

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/webhook":
			if strings.TrimSpace(r.Header.Get("X-Kyuu-Signature")) == "" {
				t.Errorf("webhook missing X-Kyuu-Signature header")
			}
			webhookHits.Add(1)
			w.WriteHeader(http.StatusOK)

		case r.URL.Path == "/teams":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "AdaptiveCard") {
				t.Errorf("teams payload missing AdaptiveCard: %s", string(body))
			}
			teamsHits.Add(1)
			w.WriteHeader(http.StatusAccepted)

		case strings.HasPrefix(r.URL.Path, "/pagerduty"):
			pdHits.Add(1)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"success","dedup_key":"k1"}`))

		case r.URL.Path == "/linear/graphql":
			var gqlReq struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			_ = json.NewDecoder(r.Body).Decode(&gqlReq)
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(gqlReq.Query, "TeamMetadata"):
				_, _ = w.Write([]byte(`{"data":{"team":{"states":{"nodes":[{"id":"st_done","name":"Done","type":"completed"}]},"labels":{"nodes":[{"id":"lbl_1","name":"security"},{"id":"lbl_2","name":"zero-trust"}]}}}}`))
			case strings.Contains(gqlReq.Query, "IssueLabelCreate"):
				_, _ = w.Write([]byte(`{"data":{"issueLabelCreate":{"success":true,"issueLabel":{"id":"lbl_new","name":"security"}}}}`))
			case strings.Contains(gqlReq.Query, "IssueCreate"):
				n := linearCreates.Add(1)
				idStr := "lin_" + strconv.Itoa(int(n))
				if inMap, ok := gqlReq.Variables["input"].(map[string]any); ok {
					desc, _ := inMap["description"].(string)
					if idx := strings.Index(desc, "kyuu-fingerprint:"); idx >= 0 {
						rem := desc[idx+len("kyuu-fingerprint:"):]
						if end := strings.IndexAny(rem, " `\n\r>"); end > 0 {
							rem = rem[:end]
						}
						fp := strings.TrimSpace(rem)
						if fp != "" {
							linMu.Lock()
							createdLinearFPs[fp] = idStr
							linMu.Unlock()
						}
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"issueCreate": map[string]any{
							"success": true,
							"issue": map[string]any{
								"id":         idStr,
								"identifier": "SEC-" + strconv.Itoa(int(n)),
								"title":      "KYUU remediation",
								"url":        "https://linear.app/acme/issue/SEC-" + strconv.Itoa(int(n)),
								"priority":   1,
							},
						},
					},
				})
			case strings.Contains(gqlReq.Query, "IssueUpdate"):
				linearUpdates.Add(1)
				_, _ = w.Write([]byte(`{"data":{"issueUpdate":{"success":true,"issue":{"id":"lin_1","identifier":"SEC-1","title":"KYUU remediation","url":"https://linear.app/acme/issue/SEC-1","state":{"id":"st_done","name":"Done","type":"completed"}}}}}`))
			case strings.Contains(gqlReq.Query, "IssuesByFingerprint"):
				marker, _ := gqlReq.Variables["marker"].(string)
				fp := strings.TrimPrefix(strings.TrimSpace(marker), "kyuu-fingerprint:")
				linMu.Lock()
				matchedID := createdLinearFPs[fp]
				linMu.Unlock()
				if matchedID != "" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{
							"issues": map[string]any{
								"nodes": []map[string]any{{
									"id":          matchedID,
									"identifier":  "SEC-1",
									"title":       "KYUU remediation",
									"url":         "https://linear.app/acme/issue/SEC-1",
									"description": "kyuu-fingerprint:" + fp,
									"state":       map[string]any{"id": "st_open", "name": "Todo", "type": "unstarted"},
								}},
							},
						},
					})
				} else {
					_, _ = w.Write([]byte(`{"data":{"issues":{"nodes":[]}}}`))
				}
			default:
				_, _ = w.Write([]byte(`{"data":{}}`))
			}

		case strings.Contains(r.URL.Path, "/api/v4/projects/") && strings.HasSuffix(r.URL.Path, "/issues"):
			gitlabHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":91,"iid":7,"title":"KYUU finding","web_url":"https://gitlab.example/acme/sec/-/issues/7","state":"opened","labels":["kyuu:critical"]}`))

		case r.URL.Path == "/rest/api/3/issue":
			jiraHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"10001","key":"SEC-42","self":"https://acme.atlassian.net/rest/api/3/issue/10001"}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer mockSrv.Close()

	cfg := core.DefaultConfig()
	anchorStoragePaths(&cfg, cfgPath)
	cfg.Egress.Enabled = true
	cfg.Targets = []core.TargetConfig{{
		ID:          "saas-coolify-01",
		Type:        core.TargetTypeFixture,
		PublicIP:    "203.0.113.50",
		FixturePath: filepath.Join(teamFixtures, "saas-coolify-01"),
	}}
	cfg.OfflineFacts.Paths = []string{filepath.Join(teamFixtures, "snapshots")}
	cfg.Notifiers.Channels = []core.NotifierChannelConfig{
		{
			ID:             "wh-1",
			Type:           "webhook",
			Enabled:        true,
			Endpoint:       mockSrv.URL + "/webhook",
			SecretVaultRef: "wh_url",
			Options:        map[string]string{"hmac_vault_ref": "wh_hmac"},
		},
		{
			ID:             "teams-1",
			Type:           "teams",
			Enabled:        true,
			SecretVaultRef: "teams_url",
		},
		{
			ID:             "pd-1",
			Type:           "pagerduty",
			Enabled:        true,
			Endpoint:       mockSrv.URL + "/pagerduty",
			SecretVaultRef: "pd_routing_key",
		},
	}
	cfg.Ticketing.Linear = core.LinearConfig{
		TeamID:         "team_sec",
		APIKeyVaultRef: "linear_api_key",
		Endpoint:       mockSrv.URL + "/linear/graphql",
		DoneStateID:    "st_done",
	}
	cfg.Ticketing.GitLab = core.GitLabConfig{
		BaseURL:       mockSrv.URL,
		ProjectID:     "acme/sec",
		TokenVaultRef: "gitlab_token",
	}
	cfg.Ticketing.Jira = core.JiraConfig{
		BaseURL:       mockSrv.URL,
		ProjectKey:    "SEC",
		Email:         "ops@acme.example",
		TokenVaultRef: "jira_token",
	}

	var out bytes.Buffer
	g := GlobalOptions{
		ConfigPath: cfgPath,
		Passphrase: "v3-audit-test-pass",
		NoLLM:      true,
		NoColor:    true,
		Stdout:     &out,
		Stderr:     io.Discard,
		Now:        func() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) },
	}
	vault, err := OpenVaultIfNeeded(g, &cfg, true)
	if err != nil {
		t.Fatalf("OpenVaultIfNeeded: %v", err)
	}
	for k, v := range map[string]string{
		"wh_url":         mockSrv.URL + "/webhook",
		"wh_hmac":        "hmac-signing-key-001",
		"teams_url":      mockSrv.URL + "/teams",
		"pd_routing_key": "pd-routing-key-xyz",
		"linear_api_key": "lin-test-token",
		"gitlab_token":   "gl-test-token",
		"jira_token":     "jira-test-token",
	} {
		if err := vault.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// First audit: dispatches webhook + teams (0 PagerDuty calls!) and syncs Urgent/High push findings to Linear.
	rep, err := RunAudit(context.Background(), g, AuditOptions{
		SyncLinear: true,
	})
	if err != nil {
		t.Fatalf("RunAudit(--sync-linear): %v", err)
	}
	if webhookHits.Load() != 1 || teamsHits.Load() != 1 {
		t.Fatalf("expected 1 webhook and 1 teams hit, got wh=%d teams=%d", webhookHits.Load(), teamsHits.Load())
	}
	if pdHits.Load() != 0 {
		t.Fatalf("PagerDuty MUST NOT fire on audit summaries, got %d hits", pdHits.Load())
	}
	if linearCreates.Load() == 0 {
		t.Fatalf("expected Linear issues created for Urgent/High push findings")
	}

	targetShortID := rep.Findings[0].ShortID()
	badHTMLDir := filepath.Join(tmpDir, "html-export-target-is-directory")
	if err := os.Mkdir(badHTMLDir, 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	_, err = RunAudit(context.Background(), g, AuditOptions{
		NoNotify:            true,
		CreateGitLabIssueID: targetShortID,
		GitLabProject:       "acme/sec",
		CreateJiraIssueID:   targetShortID,
		JiraProject:         "SEC",
		ExportHTMLPath:      badHTMLDir,
	})
	if err == nil {
		t.Fatal("RunAudit with a directory as --export-html target unexpectedly succeeded")
	}
	if gitlabHits.Load() != 0 || jiraHits.Load() != 0 {
		t.Fatalf("HTML export preflight failure happened after ticket creation: gitlab=%d jira=%d", gitlabHits.Load(), jiraHits.Load())
	}

	missingDirectoryTarget := filepath.Join(tmpDir, "html-export-new-directory") + string(os.PathSeparator)
	out.Reset()
	_, err = RunAudit(context.Background(), g, AuditOptions{
		NoNotify:            true,
		CreateGitLabIssueID: targetShortID,
		GitLabProject:       "acme/sec",
		CreateJiraIssueID:   targetShortID,
		JiraProject:         "SEC",
		ExportHTMLPath:      missingDirectoryTarget,
	})
	if err == nil {
		t.Fatal("RunAudit with a missing trailing-slash --export-html target unexpectedly succeeded")
	}
	if gitlabHits.Load() != 0 || jiraHits.Load() != 0 {
		t.Fatalf("trailing-slash HTML preflight failure happened after ticket creation: gitlab=%d jira=%d", gitlabHits.Load(), jiraHits.Load())
	}

	htmlPath := filepath.Join(tmpDir, "audit-ticketed.html")
	out.Reset()
	_, err = RunAudit(context.Background(), g, AuditOptions{
		NoNotify:            true,
		CreateGitLabIssueID: targetShortID,
		GitLabProject:       "acme/sec",
		CreateJiraIssueID:   targetShortID,
		JiraProject:         "SEC",
		MitigationDraftID:   targetShortID,
		ExportHTMLPath:      htmlPath,
	})
	if err != nil {
		t.Fatalf("RunAudit(gitlab+jira+mitigation-draft): %v", err)
	}
	if gitlabHits.Load() != 1 || jiraHits.Load() != 1 {
		t.Fatalf("expected 1 GitLab and 1 Jira issue creation, got gl=%d jira=%d", gitlabHits.Load(), jiraHits.Load())
	}
	if !strings.Contains(out.String(), "Temporary mitigation draft") || !strings.Contains(out.String(), "Cloudflare WAF expression") {
		t.Fatalf("missing mitigation draft output:\n%s", out.String())
	}
	if err := ui.ValidateCopy(out.String()); err != nil {
		t.Fatalf("copy violation: %v\n%s", err, out.String())
	}
	rawHTML, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("read ticketed HTML report: %v", err)
	}
	htmlText := string(rawHTML)
	if !strings.Contains(htmlText, "ticketed") || !strings.Contains(htmlText, mockSrv.URL+"/browse/SEC-42") {
		t.Fatalf("HTML report does not reflect ticketed status and Jira URL after ticketing actions")
	}

	// Second audit with offline snapshots cleared -> previously active cloud findings transition to fixed -> SyncFixedToDone closes Linear ticket!
	cfg.OfflineFacts.Paths = nil
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := RunAudit(context.Background(), g, AuditOptions{
		NoNotify:   true,
		SyncLinear: true,
	}); err != nil {
		t.Fatalf("RunAudit(second pass SyncFixedToDone): %v", err)
	}
	if linearUpdates.Load() == 0 {
		t.Fatalf("expected SyncFixedToDone to auto-close resolved Linear issue")
	}
}

func TestV3_Approve_SeparateToken_CrossProcessRevoke_CrowdSec_AndChatOps(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "kyuu.yaml")

	var cfPostHits, cfDeleteHits, csSignalHits, ghIssueHits atomic.Int32
	var cfDown atomic.Bool
	var cfRule atomic.Value // the custom rules of the zone, as JSON
	cfRule.Store(`[]`)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case cfDown.Load() && strings.HasPrefix(r.URL.Path, "/zones/"):
			w.WriteHeader(http.StatusBadGateway)
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone_acme_1/rulesets/phases/http_request_firewall_custom/entrypoint":
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"id":"rs_custom_1","rules":%s}}`, cfRule.Load())
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone_acme_1/rulesets/rs_custom_1/rules":
			cfPostHits.Add(1)
			rule := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&rule)
			rule["id"] = "cf_rule_77"
			rules, _ := json.Marshal([]any{rule})
			cfRule.Store(string(rules))
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"id":"rs_custom_1","rules":%s}}`, rules)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/rulesets/rs_custom_1/rules/cf_rule_77"):
			cfDeleteHits.Add(1)
			cfRule.Store(`[]`)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
		case r.URL.Path == "/v1/signals":
			csSignalHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"OK"}`))
		case strings.Contains(r.URL.Path, "/labels"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"kyuu:critical","color":"8B5000"}`))
		case strings.HasSuffix(r.URL.Path, "/issues"):
			ghIssueHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":12,"html_url":"https://github.com/acme/sec/issues/12","url":"https://api.github.com/repos/acme/sec/issues/12","title":"KYUU"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockSrv.Close()

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	baseNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cfg := core.DefaultConfig()
	anchorStoragePaths(&cfg, cfgPath)
	cfg.Cloudflare = core.CloudflareConfig{
		APIBaseURL:            mockSrv.URL,
		ReadOnlyTokenVaultRef: "cf_ro_tok",
		WAF: core.CloudflareWAF{
			Enabled:          false,
			ZoneID:           "zone_acme_1",
			WAFTokenVaultRef: "cf_waf_tok",
			AllowedApprovers: []string{"alice", "U_SEC_LEAD"},
		},
		CrowdSec: core.CrowdSecSettings{
			Enabled:       true,
			LAPIURL:       mockSrv.URL,
			MachineID:     "kyuu-node-1",
			TokenVaultRef: "cs_tok",
		},
	}
	cfg.ChatOps = core.ChatOpsConfig{
		AllowedApprovers: []string{"U_SEC_LEAD"},
		GitHubRepo:       "acme/sec",
		Slack: core.SlackAppConfig{
			SigningSecretVaultRef: "slack_signing",
		},
		Discord: core.DiscordConfig{
			PublicKeyHex: hex.EncodeToString(pubKey),
		},
	}

	var out bytes.Buffer
	g := GlobalOptions{
		ConfigPath:       cfgPath,
		Passphrase:       "v3-approve-pass",
		NoLLM:            true,
		NoColor:          true,
		Stdout:           &out,
		Stderr:           io.Discard,
		GitHubAPIBaseURL: mockSrv.URL,
		Now:              func() time.Time { return baseNow },
	}
	vault, err := OpenVaultIfNeeded(g, &cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"cf_ro_tok":     "cf-readonly-token-aaa",
		"cf_waf_tok":    "cf-readonly-token-aaa", // initially identical to verify ErrSeparateWAFTokenRequired!
		"cs_tok":        "crowdsec-bearer-tok",
		"slack_signing": "slack-hmac-secret-999",
		"github_token":  "gh-pat-test-123",
	} {
		if err := vault.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	// 1. Disabled by default -> ErrWAFActionDisabled.
	if _, err := RunApprove(context.Background(), g, ApproveOptions{
		IP:       "198.51.100.88",
		Approver: "alice",
	}); !errors.Is(err, cloudflare.ErrWAFActionDisabled) {
		t.Fatalf("expected ErrWAFActionDisabled when disabled, got %v", err)
	}

	// 2. Enable WAF gate with identical token value -> ErrSeparateWAFTokenRequired.
	cfg.Cloudflare.WAF.Enabled = true
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := RunApprove(context.Background(), g, ApproveOptions{
		IP:       "198.51.100.88",
		Approver: "alice",
	}); !errors.Is(err, cloudflare.ErrSeparateWAFTokenRequired) {
		t.Fatalf("expected ErrSeparateWAFTokenRequired when WAF token matches read-only token, got %v", err)
	}

	// 3. Set distinct minimal-privilege WAF token, verify unauthorized approver is rejected.
	if err := vault.Set("cf_waf_tok", "cf-distinct-minimal-waf-token-bbb"); err != nil {
		t.Fatal(err)
	}
	if _, err := RunApprove(context.Background(), g, ApproveOptions{
		IP:       "198.51.100.88",
		Approver: "mallory",
	}); !errors.Is(err, cloudflare.ErrUnauthorizedApprover) {
		t.Fatalf("expected ErrUnauthorizedApprover, got %v", err)
	}
	own := cfg
	own.Enforcement.AllowCIDRs = []string{"198.51.100.0/28"}
	if err := core.SaveConfig(cfgPath, &own); err != nil {
		t.Fatal(err)
	}
	if _, err := RunApprove(context.Background(), g, ApproveOptions{IP: "198.51.100.9", Approver: "alice"}); !errors.Is(err, containment.ErrProtectedIP) {
		t.Fatalf("the address of the owner: %v", err)
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	// Seed an internal canary intrusion event + a finding in SQLite for CrowdSec and ChatOps tests.
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrapEvent(context.Background(), core.TrapTriggerEvent{
		ID:          "ev_intr_88",
		TrapID:      "trap_1",
		TokenID:     "tok_1",
		Tier:        core.TrapTierInternal,
		Kind:        core.TrapEventIntrusion,
		Host:        "host-01",
		SourceIP:    "198.51.100.88",
		TriggeredAt: baseNow,
	}); err != nil {
		t.Fatal(err)
	}
	seedFinding := core.Finding{
		RuleID:   "cloud.iam_stale_access_key",
		Module:   "module-2-identity",
		Title:    "Unrotated AWS IAM key (214 d) · s3-backup-legacy",
		Severity: core.RiskCritical,
		Status:   core.StatusNew,
		Asset:    core.Asset{Host: "aws:1", Scope: core.AssetScopeHost, Name: "s3-backup-legacy"},
	}
	seedFinding.EnsureFingerprint("")
	reconciled, err := st.UpsertScanFindings(context.Background(), []core.Finding{seedFinding}, baseNow)
	if err != nil || len(reconciled) != 1 {
		t.Fatalf("UpsertScanFindings: %v", err)
	}
	_ = st.Close()

	// 4. Authorized `kyuu approve --submit-crowdsec` succeeds, persists rule, and submits CrowdSec signal.
	appRes, err := RunApprove(context.Background(), g, ApproveOptions{
		IP:             "198.51.100.88",
		Approver:       "alice",
		SubmitCrowdSec: true,
	})
	if err != nil {
		t.Fatalf("RunApprove failed: %v", err)
	}
	if appRes.Applied.Action != cloudflare.WAFActionManagedChallenge || cfPostHits.Load() != 1 || csSignalHits.Load() != 1 {
		t.Fatalf("unexpected approve result: %+v post=%d cs=%d", appRes, cfPostHits.Load(), csSignalHits.Load())
	}

	// 5. Advance clock +8 days and run `kyuu serve --once` -> automatically revokes expired rule across runs!
	gLater := g
	gLater.Now = func() time.Time { return baseNow.Add(8 * 24 * time.Hour) }
	// Without Cloudflare, serve still starts, reports the rule and keeps its record.
	cfDown.Store(true)
	var logged bytes.Buffer
	gDown := gLater
	gDown.Stderr = &logged
	if err := RunServe(context.Background(), gDown, ServeOptions{ListenAddr: "127.0.0.1:0", Once: true}); err != nil {
		t.Fatalf("RunServe without Cloudflare: %v", err)
	}
	if saved, err := loadWAFRuleRecords(&cfg); err != nil || len(saved) != 1 || !strings.Contains(logged.String(), "Cloudflare expiry:") {
		t.Fatalf("without Cloudflare: records %+v (%v), log %q", saved, err, logged.String())
	}
	cfDown.Store(false)
	if err := RunServe(context.Background(), gLater, ServeOptions{
		ListenAddr: "127.0.0.1:0",
		Once:       true,
	}); err != nil {
		t.Fatalf("RunServe(Once:true) failed: %v", err)
	}
	if cfDeleteHits.Load() != 1 {
		t.Fatalf("expected expired WAF rule revoked by RunServe, got deleteHits=%d", cfDeleteHits.Load())
	}

	// 6. Live `RunChatOps` signed Slack action + signed Discord `/kyuu status` interaction.
	chatCtx, cancelChat := context.WithCancel(context.Background())
	defer cancelChat()
	readyCh := make(chan string, 1)
	chatErrCh := make(chan error, 1)
	go func() {
		chatErrCh <- RunChatOps(chatCtx, g, ChatOpsOptions{
			ListenAddr: "127.0.0.1:0",
			ReadyCh:    readyCh,
		})
	}()
	var chatAddr string
	select {
	case chatAddr = <-readyCh:
	case cErr := <-chatErrCh:
		t.Fatalf("RunChatOps exited early: %v", cErr)
	}

	// Signed Slack `Create GitHub Issue` action.
	slackPayload, _ := json.Marshal(map[string]any{
		"type": "block_actions",
		"user": map[string]any{"id": "U_SEC_LEAD", "username": "alice"},
		"actions": []map[string]any{{
			"action_id": chatops.SlackActionCreateGitHubIssue,
			"value":     "github:" + reconciled[0].ShortID(),
		}},
	})
	formBody := []byte("payload=" + url.QueryEscape(string(slackPayload)))
	tsStr := strconv.FormatInt(baseNow.Unix(), 10)
	slackReq, _ := http.NewRequest(http.MethodPost, "http://"+chatAddr+"/slack/interactions", bytes.NewReader(formBody))
	slackReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	slackReq.Header.Set("X-Slack-Request-Timestamp", tsStr)
	slackReq.Header.Set("X-Slack-Signature", chatops.ComputeSlackSignature("slack-hmac-secret-999", tsStr, formBody))
	slackResp, err := http.DefaultClient.Do(slackReq)
	if err != nil {
		t.Fatalf("POST /slack/interactions: %v", err)
	}
	_ = slackResp.Body.Close()
	if slackResp.StatusCode != http.StatusOK || ghIssueHits.Load() != 1 {
		t.Fatalf("expected Slack issue creation 200 & 1 GH hit, got status=%d hits=%d", slackResp.StatusCode, ghIssueHits.Load())
	}

	// Signed Discord `/kyuu status` slash command. Discord verification uses wall-clock
	// replay protection, so this timestamp intentionally differs from the fixed Slack test clock.
	discordTS := strconv.FormatInt(time.Now().Unix(), 10)
	discordBody := []byte(`{"id":"1","type":2,"data":{"name":"kyuu","options":[{"name":"status","type":1}]}}`)
	sig := ed25519.Sign(privKey, append([]byte(discordTS), discordBody...))
	discReq, _ := http.NewRequest(http.MethodPost, "http://"+chatAddr+"/discord/interactions", bytes.NewReader(discordBody))
	discReq.Header.Set("Content-Type", "application/json")
	discReq.Header.Set("X-Signature-Timestamp", discordTS)
	discReq.Header.Set("X-Signature-Ed25519", hex.EncodeToString(sig))
	discResp, err := http.DefaultClient.Do(discReq)
	if err != nil {
		t.Fatalf("POST /discord/interactions: %v", err)
	}
	discBytes, _ := io.ReadAll(discResp.Body)
	_ = discResp.Body.Close()
	if discResp.StatusCode != http.StatusOK || !strings.Contains(string(discBytes), "Zero trust") {
		t.Fatalf("unexpected Discord /kyuu status response (%d): %s", discResp.StatusCode, string(discBytes))
	}

	cancelChat()
	if cErr := <-chatErrCh; cErr != nil {
		t.Fatalf("RunChatOps shutdown error: %v", cErr)
	}

	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger verify failed: %v", err)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify: %v", err)
	}
}

func TestV3_ServeDashboard_ReadOnlyMCP_CI_AndTarpitIsolationAndBudget(t *testing.T) {
	workDir := t.TempDir()
	g := GlobalOptions{
		ConfigPath: filepath.Join(workDir, "kyuu.yaml"),
		Passphrase: "v3-dash-mcp-pass",
		NoLLM:      true,
		NoColor:    true,
		Stdout:     io.Discard,
		Stderr:     io.Discard,
	}

	// Seed realistic multi-cloud team findings into workDir via RunDemo(Team:true).
	demoRes, err := RunDemo(context.Background(), g, DemoOptions{
		WorkDir: workDir,
		Team:    true,
	})
	if err != nil || len(demoRes.Report.Findings) == 0 {
		t.Fatalf("seed team demo failed: %v", err)
	}
	sampleFinding := demoRes.Report.Findings[0]

	// 1. Live `kyuu serve --dashboard` verification (editorial palette, strict CSP, folded plain-text AI without copy button).
	serveCtx, cancelServe := context.WithCancel(context.Background())
	defer cancelServe()
	dashReady := make(chan string, 1)
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- RunServe(serveCtx, g, ServeOptions{
			ListenAddr:       "127.0.0.1:0",
			Dashboard:        true,
			DashboardReadyCh: dashReady,
		})
	}()
	var dashAddr string
	select {
	case dashAddr = <-dashReady:
	case sErr := <-serveErrCh:
		t.Fatalf("RunServe exited early: %v", sErr)
	}

	respRoot, err := http.Get("http://" + dashAddr + "/")
	if err != nil {
		t.Fatalf("GET dashboard /: %v", err)
	}
	rootHTMLBytes, _ := io.ReadAll(respRoot.Body)
	_ = respRoot.Body.Close()
	if !strings.Contains(respRoot.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("missing strict CSP header: %q", respRoot.Header.Get("Content-Security-Policy"))
	}
	visibleHTML := strings.ReplaceAll(string(rootHTMLBytes), "<!DOCTYPE html>", "")
	if err := ui.ValidateCopy(visibleHTML); err != nil {
		t.Fatalf("dashboard / HTML violated copy: %v", err)
	}

	respCSS, err := http.Get("http://" + dashAddr + "/assets/styles.css")
	if err != nil {
		t.Fatalf("GET /assets/styles.css: %v", err)
	}
	cssBytes, _ := io.ReadAll(respCSS.Body)
	_ = respCSS.Body.Close()
	for _, token := range []string{"#B83A73", "#F5ECED", "#161213"} {
		if !strings.Contains(strings.ToUpper(string(cssBytes)), token) {
			t.Errorf("styles.css missing dashboard color token %s", token)
		}
	}

	respDetail, err := http.Get("http://" + dashAddr + "/findings/" + sampleFinding.ShortID())
	if err != nil {
		t.Fatalf("GET /findings/%s: %v", sampleFinding.ShortID(), err)
	}
	detailBytes, _ := io.ReadAll(respDetail.Body)
	_ = respDetail.Body.Close()
	if respDetail.StatusCode != http.StatusOK || !strings.Contains(string(detailBytes), sampleFinding.ShortID()) {
		t.Fatalf("unexpected /findings/%s status=%d", sampleFinding.ShortID(), respDetail.StatusCode)
	}

	// Read-only enforcement on dashboard: POST must be rejected.
	postResp, err := http.Post("http://"+dashAddr+"/api/v1/findings", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed on dashboard POST, got %d", postResp.StatusCode)
	}
	cancelServe()
	if sErr := <-serveErrCh; sErr != nil {
		t.Fatalf("RunServe shutdown: %v", sErr)
	}

	// 2. `kyuu mcp`: reject non-loopback HTTP bind, and verify stdio JSON-RPC 2.0 read-only tools + semantic redaction!
	if err := RunMCP(context.Background(), g, MCPOptions{ListenAddr: "0.0.0.0:19090"}); err == nil {
		t.Fatal("expected RunMCP to reject wildcard 0.0.0.0 listen address")
	}

	rpcInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kyuu_list_findings","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kyuu_zero_trust_score","arguments":{}}}`,
	}, "\n") + "\n"
	var mcpOut bytes.Buffer
	gMCP := g
	gMCP.Stdin = strings.NewReader(rpcInput)
	gMCP.Stdout = &mcpOut
	if err := RunMCP(context.Background(), gMCP, MCPOptions{}); err != nil {
		t.Fatalf("RunMCP(stdio): %v", err)
	}
	mcpLines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(mcpLines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses, got %d:\n%s", len(mcpLines), mcpOut.String())
	}
	if strings.Contains(mcpLines[1], "approve") || strings.Contains(mcpLines[1], "write") || strings.Contains(mcpLines[1], "delete") {
		t.Fatalf("tools/list exposed forbidden mutation tool: %s", mcpLines[1])
	}
	// Confirm real hostname `saas-coolify-01` and bare IP `198.51.100.214` are placeholder-redacted in MCP tool output!
	if strings.Contains(mcpLines[2], "198.51.100.214") || strings.Contains(mcpLines[2], "dave@acme-saas.example") {
		t.Fatalf("raw IP or email leaked across MCP boundary without semantic placeholder redaction:\n%s", mcpLines[2])
	}
	if !strings.Contains(mcpLines[2], "HOST_") && !strings.Contains(mcpLines[2], "IP_") {
		t.Fatalf("expected semantic placeholders (HOST_XX / IP_*_XX) in MCP findings output:\n%s", mcpLines[2])
	}
	if !strings.Contains(mcpLines[3], "77/100 · 6/6") {
		t.Fatalf("expected 6-law Zero Trust 77/100 · 6/6 in MCP kyuu_zero_trust_score:\n%s", mcpLines[3])
	}

	// 3. `kyuu tarpit`: unisolated invocation MUST fail closed; isolated dev-test invocation enforces hard daily token budget + SQLite telemetry.
	tarpitDB := filepath.Join(t.TempDir(), "tarpit.db")
	if err := RunTarpit(context.Background(), g, TarpitOptions{
		ListenAddr: "127.0.0.1:0",
		DBPath:     tarpitDB,
	}); err == nil {
		t.Fatal("expected unisolated RunTarpit to refuse startup")
	}
	if _, statErr := os.Stat(tarpitDB); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("unisolated RunTarpit must fail preflight before creating SQLite file")
	}

	budgetLLM := &mockBudgetLLMClient{}
	tpCtx, cancelTP := context.WithCancel(context.Background())
	defer cancelTP()
	tpReady := make(chan string, 1)
	tpErrCh := make(chan error, 1)
	gTP := g
	gTP.NoLLM = false
	go func() {
		tpErrCh <- RunTarpit(tpCtx, gTP, TarpitOptions{
			ListenAddr:             "127.0.0.1:0",
			DBPath:                 tarpitDB,
			DailyTokenBudget:       700, // allows at most 1 LLM call (600 tokens); 2nd novel route must fall back to $0 static template!
			PerIPRPM:               30,
			AllowUnisolatedDevTest: true,
			LLMClient:              budgetLLM,
			ReadyCh:                tpReady,
		})
	}()
	var tpAddr string
	select {
	case tpAddr = <-tpReady:
	case tpErr := <-tpErrCh:
		t.Fatalf("RunTarpit exited early: %v", tpErr)
	}

	// Deterministic template route ($0 LLM tokens).
	r1, err := http.Get("http://" + tpAddr + "/.env")
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if budgetLLM.calls.Load() != 0 {
		t.Fatalf("template route /.env should consume 0 LLM calls, got %d", budgetLLM.calls.Load())
	}

	// Novel unmapped routes testing hard daily token budget ceiling -> static fallback!
	for _, novel := range []string{"/v9/novel-alpha", "/v9/novel-beta", "/v9/novel-gamma"} {
		resp, err := http.Get("http://" + tpAddr + novel)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if budgetLLM.calls.Load() > 1 {
		t.Fatalf("daily token budget cap breached: expected <= 1 LLM call, got %d", budgetLLM.calls.Load())
	}

	cancelTP()
	if tpErr := <-tpErrCh; tpErr != nil {
		t.Fatalf("RunTarpit shutdown: %v", tpErr)
	}

	tpStore, err := tarpit.OpenSQLiteTelemetryStore(tarpitDB)
	if err != nil {
		t.Fatal(err)
	}
	defer tpStore.Close()
	cnt, err := tpStore.Count(context.Background())
	if err != nil || cnt < 4 {
		t.Fatalf("expected >= 4 persisted tarpit telemetry rows, got %d (err=%v)", cnt, err)
	}
}

func TestTarpitRejectsCodingCLIs(t *testing.T) {
	t.Setenv("KYUU_TARPIT_NO_LLM", "0")
	t.Setenv("KYUU_TARPIT_LLM_PROVIDER", "agy")
	t.Setenv("KYUU_TARPIT_DB_PATH", "")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := RunTarpit(ctx, GlobalOptions{}, TarpitOptions{
		ListenAddr:             "127.0.0.1:0",
		AllowUnisolatedDevTest: true,
	})
	if err == nil || !strings.Contains(err.Error(), "does not run local coding CLIs") {
		t.Fatalf("unexpected CLI provider result: %v", err)
	}
}
