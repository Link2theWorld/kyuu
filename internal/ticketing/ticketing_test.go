package ticketing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const fakeStripeKey = "sk_live_" + "1234567890abcdefghijklmnop"

func openFastVault(t *testing.T, kv map[string]string) *security.Vault {
	t.Helper()
	v, err := security.OpenVault(
		filepath.Join(t.TempDir(), "vault.enc"),
		"ticketing-test-pass",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}),
	)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for k, val := range kv {
		if err := v.Set(k, val); err != nil {
			t.Fatalf("Vault.Set: %v", err)
		}
	}
	return v
}

func sampleDirtySecretFinding() core.Finding {
	ts := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	return core.Finding{
		Fingerprint: "7f3e2a9100000000000000000000000000000000000000000000000000000099",
		ID:          "7f3e2a9100000000000000000000000000000000000000000000000000000099",
		RuleID:      "secrets.plaintext_compose_credential",
		Module:      "module-2-secrets",
		Title:       "100% guaranteed Plaintext DB password · compose.yml!",
		Severity:    core.RiskHigh,
		Asset: core.Asset{
			ID:       "host-03:repo:/srv/apps/web/compose.yml:14",
			Name:     "compose.yml",
			Host:     "host-03",
			Location: "/srv/apps/web/compose.yml",
			Scope:    core.AssetScopeRepo,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
		},
		Evidence: map[string]any{
			"secret_type": "database_password",
			"password":    "SuperSecretDBPass_9921!",
			"aws_key":     "AKIAIOSFODNN7EXAMPLE",
			"gh_token":    "ghp_1234567890abcdefghijklmnopqrstuvwx",
			"conn_uri":    "postgres://admin:PlaintextUriPass88@10.0.0.5:5432/prod",
		},
		Explanation:   "Found https://canary.acme.dev/decoy and ghp_1234567890abcdefghijklmnopqrstuvwx in compose.yml!",
		AIExplanation: "100% guaranteed leaked postgres://admin:PlaintextUriPass88@10.0.0.5:5432/prod!",
		AttackPath: []string{
			"Read compose.yml containing AKIAIOSFODNN7EXAMPLE!",
			"Pivot to database",
		},
		Remediation: core.RemediationPlan{
			TemplateID: "ZT-01/compose-secret-rotate",
			Params: map[string]string{
				"compose_path": "/srv/apps/web/compose.yml",
				"api_key":      fakeStripeKey,
			},
			Commands: []string{
				"docker compose -f /srv/apps/web/compose.yml up -d",
			},
			Notes: "Rotate credential " + fakeStripeKey + " immediately!",
		},
		Status:      core.StatusNew,
		FirstSeenAt: ts,
		LastSeenAt:  ts,
	}
}

func assertZeroRawSecrets(t *testing.T, payload string) {
	t.Helper()
	rawSecrets := []string{
		"SuperSecretDBPass_9921",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghijklmnopqrstuvwx",
		"PlaintextUriPass88",
		fakeStripeKey,
		"https://canary.acme.dev",
	}
	for _, s := range rawSecrets {
		if strings.Contains(payload, s) {
			t.Fatalf("RAW SECRET OR UNDEFANGED URL LEAKED (%q) in payload:\n%s", s, payload)
		}
	}
}

func assertZeroRawSecretsOrBadCopy(t *testing.T, payload string) {
	t.Helper()
	assertZeroRawSecrets(t, payload)
	lower := strings.ToLower(payload)
	if strings.Contains(payload, "!") || strings.Contains(lower, "100%") || strings.Contains(lower, "guaranteed") {
		t.Fatalf("PRD 11.9 copy violation in payload:\n%s", payload)
	}
}

func TestLinearCreateDeduplicateAndAutoSyncFixedToDone(t *testing.T) {
	type storedLinearIssue struct {
		ID          string
		Identifier  string
		Title       string
		Description string
		Priority    int
		StateID     string
		StateName   string
		StateType   string
		LabelIDs    []string
	}

	var mu sync.Mutex
	var capturedBodies []string
	issuesByID := make(map[string]*storedLinearIssue)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "lin_api_test_vault_key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		capturedBodies = append(capturedBodies, string(raw))
		mu.Unlock()

		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.Unmarshal(raw, &req)

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(req.Query, "TeamMetadata"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"team": map[string]any{
						"states": map[string]any{
							"nodes": []map[string]any{
								{"id": "st-triage", "name": "Triage", "type": "triage"},
								{"id": "st-todo", "name": "Todo", "type": "unstarted"},
								{"id": "st-done", "name": "Done", "type": "completed"},
							},
						},
						"labels": map[string]any{
							"nodes": []map[string]any{
								{"id": "lbl-sec", "name": "security"},
								{"id": "lbl-zt", "name": "zero-trust"},
							},
						},
					},
				},
			})

		case strings.Contains(req.Query, "IssuesByFingerprint"):
			marker, _ := req.Variables["marker"].(string)
			mu.Lock()
			var matches []map[string]any
			for _, iss := range issuesByID {
				if strings.Contains(iss.Description, marker) {
					matches = append(matches, map[string]any{
						"id":          iss.ID,
						"identifier":  iss.Identifier,
						"title":       iss.Title,
						"url":         "https://linear.app/acme/issue/" + iss.Identifier,
						"priority":    iss.Priority,
						"description": iss.Description,
						"state":       map[string]any{"id": iss.StateID, "name": iss.StateName, "type": iss.StateType},
						"labels": map[string]any{
							"nodes": []map[string]any{
								{"id": "lbl-sec", "name": "security"},
								{"id": "lbl-zt", "name": "zero-trust"},
							},
						},
					})
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"issues": map[string]any{"nodes": matches}},
			})

		case strings.Contains(req.Query, "IssueCreate"):
			input, _ := req.Variables["input"].(map[string]any)
			title, _ := input["title"].(string)
			desc, _ := input["description"].(string)
			prioFloat, _ := input["priority"].(float64)
			var lblIDs []string
			if rawLbls, ok := input["labelIds"].([]any); ok {
				for _, l := range rawLbls {
					if s, ok := l.(string); ok {
						lblIDs = append(lblIDs, s)
					}
				}
			}
			mu.Lock()
			id := "lin-iss-1"
			if len(issuesByID) > 0 {
				id = "lin-iss-2"
			}
			ident := "SEC-101"
			if id == "lin-iss-2" {
				ident = "SEC-102"
			}
			stored := &storedLinearIssue{
				ID:          id,
				Identifier:  ident,
				Title:       title,
				Description: desc,
				Priority:    int(prioFloat),
				StateID:     "st-todo",
				StateName:   "Todo",
				StateType:   "unstarted",
				LabelIDs:    lblIDs,
			}
			issuesByID[id] = stored
			mu.Unlock()

			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"issueCreate": map[string]any{
						"success": true,
						"issue": map[string]any{
							"id":         stored.ID,
							"identifier": stored.Identifier,
							"title":      stored.Title,
							"url":        "https://linear.app/acme/issue/" + stored.Identifier,
							"priority":   stored.Priority,
							"state":      map[string]any{"id": stored.StateID, "name": stored.StateName, "type": stored.StateType},
							"labels": map[string]any{
								"nodes": []map[string]any{
									{"id": "lbl-sec", "name": "security"},
									{"id": "lbl-zt", "name": "zero-trust"},
								},
							},
						},
					},
				},
			})

		case strings.Contains(req.Query, "IssueUpdate"):
			id, _ := req.Variables["id"].(string)
			input, _ := req.Variables["input"].(map[string]any)
			newStateID, _ := input["stateId"].(string)

			mu.Lock()
			stored := issuesByID[id]
			if stored != nil && newStateID == "st-done" {
				stored.StateID = "st-done"
				stored.StateName = "Done"
				stored.StateType = "completed"
			}
			mu.Unlock()

			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"issueUpdate": map[string]any{
						"success": true,
						"issue": map[string]any{
							"id":         stored.ID,
							"identifier": stored.Identifier,
							"title":      stored.Title,
							"url":        "https://linear.app/acme/issue/" + stored.Identifier,
							"priority":   stored.Priority,
							"state":      map[string]any{"id": stored.StateID, "name": stored.StateName, "type": stored.StateType},
						},
					},
				},
			})
		}
	}))
	defer srv.Close()

	vault := openFastVault(t, map[string]string{"linear_key": "lin_api_test_vault_key"})
	client := NewLinearClient("team-sec", "linear_key", vault, srv.Client())
	client.Endpoint = srv.URL

	// Verify priority mapping: Urgent(1) for CRITICAL/INTRUSION/KEV, High(2) for HIGH.
	if got := LinearPriorityForFinding(core.Finding{Severity: core.RiskCritical}); got != LinearPriorityUrgent {
		t.Fatalf("CRITICAL priority = %d, want 1", got)
	}
	if got := LinearPriorityForFinding(core.Finding{Severity: core.RiskIntrusion}); got != LinearPriorityUrgent {
		t.Fatalf("INTRUSION priority = %d, want 1", got)
	}
	if got := LinearPriorityForFinding(core.Finding{Severity: core.RiskMedium, Vuln: &core.VulnIntel{KEV: true}}); got != LinearPriorityUrgent {
		t.Fatalf("KEV priority = %d, want 1", got)
	}
	if got := LinearPriorityForFinding(core.Finding{Severity: core.RiskHigh}); got != LinearPriorityHigh {
		t.Fatalf("HIGH priority = %d, want 2", got)
	}

	// 1. Create HIGH remediation issue with dirty secret evidence.
	f := sampleDirtySecretFinding()
	created, err := client.CreateIssueAndAttach(context.Background(), &f)
	if err != nil {
		t.Fatalf("CreateIssueAndAttach: %v", err)
	}
	if created.Identifier != "SEC-101" || created.Priority != LinearPriorityHigh {
		t.Fatalf("unexpected created Linear issue: %+v", created)
	}
	if f.Status != core.StatusTicketed || f.TicketURL != "https://linear.app/acme/issue/SEC-101" {
		t.Fatalf("finding not updated with TicketURL/StatusTicketed: %+v", f)
	}

	mu.Lock()
	stored := issuesByID["lin-iss-1"]
	allGraphQLPayloads := strings.Join(capturedBodies, "\n")
	mu.Unlock()

	if len(stored.LabelIDs) != 2 || stored.LabelIDs[0] != "lbl-sec" || stored.LabelIDs[1] != "lbl-zt" {
		t.Fatalf("expected security & zero-trust label IDs, got %v", stored.LabelIDs)
	}
	if !strings.Contains(stored.Description, f.Fingerprint) || !strings.Contains(stored.Description, "docker compose -f /srv/apps/web/compose.yml up -d") {
		t.Fatalf("Linear description missing fingerprint or remediation command:\n%s", stored.Description)
	}
	assertZeroRawSecrets(t, allGraphQLPayloads)
	assertZeroRawSecretsOrBadCopy(t, stored.Title+"\n"+stored.Description)

	// 2. Duplicate call while open returns existing SEC-101 instead of creating SEC-102.
	dup, err := client.CreateRemediationIssue(context.Background(), f)
	if err != nil {
		t.Fatalf("duplicate CreateRemediationIssue: %v", err)
	}
	if dup.ID != "lin-iss-1" {
		t.Fatalf("expected deduplicated open issue lin-iss-1, got %q", dup.ID)
	}

	// 3. Subsequent audit marks finding StatusFixed -> SyncFixedToDone transitions SEC-101 to Done!
	activeOther := core.Finding{
		Fingerprint: "aaaa111100000000000000000000000000000000000000000000000000000000",
		Status:      core.StatusTicketed,
	}
	fixedFinding := f
	fixedFinding.Status = core.StatusFixed

	closed, err := client.SyncFixedToDone(context.Background(), []core.Finding{activeOther, fixedFinding})
	if err != nil {
		t.Fatalf("SyncFixedToDone: %v", err)
	}
	if len(closed) != 1 || closed[0].ID != "lin-iss-1" || closed[0].StateType != "completed" || closed[0].StateName != "Done" {
		t.Fatalf("expected SEC-101 transitioned to Done/completed, got %+v", closed)
	}

	// Verify FindIssueByFingerprint now returns nil (no open issue remains).
	openAfter, err := client.FindIssueByFingerprint(context.Background(), f.Fingerprint)
	if err != nil {
		t.Fatalf("FindIssueByFingerprint: %v", err)
	}
	if openAfter != nil {
		t.Fatalf("expected nil open issue after transition to Done, got %+v", openAfter)
	}
}

func TestGitLabIssuesV4SanitizationAndLabels(t *testing.T) {
	var gotPath, gotToken, gotBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		gotToken = r.Header.Get("PRIVATE-TOKEN")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":901,"iid":17,"web_url":"https://gitlab.example.com/sec/infra/-/issues/17","state":"opened"}`))
	}))
	defer srv.Close()

	vault := openFastVault(t, map[string]string{"gl_pat": "glpat-vault-token-123"})
	gl := NewGitLabIssuesClient("sec/infra", "gl_pat", vault, srv.Client())
	gl.BaseURL = srv.URL
	gl.ExtraLabels = []string{"security", "zero-trust"}

	f := sampleDirtySecretFinding()
	f.Severity = core.RiskCritical

	iss, err := gl.CreateIssueAndAttach(context.Background(), &f)
	if err != nil {
		t.Fatalf("GitLab CreateIssueAndAttach: %v", err)
	}
	if gotPath != "/api/v4/projects/sec%2Finfra/issues" {
		t.Fatalf("escaped path = %q, want /api/v4/projects/sec%%2Finfra/issues", gotPath)
	}
	if gotToken != "glpat-vault-token-123" {
		t.Fatalf("PRIVATE-TOKEN = %q", gotToken)
	}
	if iss.IID != 17 || f.Status != core.StatusTicketed {
		t.Fatalf("unexpected GitLab issue result: %+v", iss)
	}
	if !strings.Contains(gotBody, "kyuu:critical,security,zero-trust") {
		t.Fatalf("expected kyuu:critical label in GitLab payload:\n%s", gotBody)
	}
	assertZeroRawSecretsOrBadCopy(t, gotBody)
}

func TestJiraCloudV3ADFSanitizationAuthAndTransitions(t *testing.T) {
	var gotAuth, gotCreateBody, gotTransitionBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue":
			b, _ := io.ReadAll(r.Body)
			gotCreateBody = string(b)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"10042","key":"SEC-42","self":"https://acme.atlassian.net/rest/api/3/issue/10042"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/issue/SEC-42/transitions":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"transitions":[{"id":"11","name":"In Progress","to":{"name":"In Progress","statusCategory":{"key":"indeterminate"}}},{"id":"31","name":"Resolve","to":{"name":"Done","statusCategory":{"key":"done"}}}]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue/SEC-42/transitions":
			b, _ := io.ReadAll(r.Body)
			gotTransitionBody = string(b)
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	vault := openFastVault(t, map[string]string{
		"jira_api_tok":   "jira_cloud_secret_99",
		"jira_oauth_tok": "oauth_bearer_tok_77",
	})

	// 1. Basic Auth + ADF v1 creation + deep secret sanitization.
	jc := NewJiraClient(srv.URL, "SEC", "ops@acme.dev", "jira_api_tok", vault, srv.Client())
	f := sampleDirtySecretFinding()
	created, err := jc.CreateIssueAndAttach(context.Background(), &f)
	if err != nil {
		t.Fatalf("Jira CreateIssueAndAttach: %v", err)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ops@acme.dev:jira_cloud_secret_99"))
	if gotAuth != wantBasic {
		t.Fatalf("Jira Basic Authorization = %q, want %q", gotAuth, wantBasic)
	}
	if created.Key != "SEC-42" || f.TicketURL != srv.URL+"/browse/SEC-42" {
		t.Fatalf("unexpected Jira issue: %+v", created)
	}

	var parsed struct {
		Fields struct {
			Summary     string         `json:"summary"`
			Description map[string]any `json:"description"`
			Priority    map[string]any `json:"priority"`
			Labels      []string       `json:"labels"`
		} `json:"fields"`
	}
	if err := json.Unmarshal([]byte(gotCreateBody), &parsed); err != nil {
		t.Fatalf("decode Jira payload: %v", err)
	}
	if parsed.Fields.Description["type"] != "doc" || parsed.Fields.Description["version"] != float64(1) {
		t.Fatalf("expected ADF v1 doc description, got %+v", parsed.Fields.Description)
	}
	if parsed.Fields.Priority["name"] != "High" {
		t.Fatalf("expected Jira priority High, got %+v", parsed.Fields.Priority)
	}
	assertZeroRawSecretsOrBadCopy(t, gotCreateBody)

	// 2. Bearer Auth + workflow transition to Done.
	jcBearer := NewJiraClient(srv.URL, "SEC", "", "jira_oauth_tok", vault, srv.Client())
	if err := jcBearer.TransitionIssue(context.Background(), "SEC-42", "Done"); err != nil {
		t.Fatalf("Jira TransitionIssue(Done): %v", err)
	}
	if gotAuth != "Bearer oauth_bearer_tok_77" {
		t.Fatalf("Jira Bearer Authorization = %q", gotAuth)
	}
	if !strings.Contains(gotTransitionBody, `"id":"31"`) {
		t.Fatalf("expected transition id 31, got %s", gotTransitionBody)
	}
}
