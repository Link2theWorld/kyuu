package exporters

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func newExporterTestVault(t *testing.T, entries map[string]string) *security.Vault {
	t.Helper()
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	params := security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	v, err := security.OpenVault(vaultPath, "exporter-passphrase", security.WithArgon2Params(params))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for k, val := range entries {
		if err := v.Set(k, val); err != nil {
			t.Fatalf("Vault.Set: %v", err)
		}
	}
	return v
}

func TestGitHubLabelMappingMatchesPRD11_10(t *testing.T) {
	want := map[core.RiskLevel]GitHubLabel{
		core.RiskIntrusion: {Name: "kyuu:intrusion", Color: "BA1A1A"},
		core.RiskCritical:  {Name: "kyuu:critical", Color: "8B5000"},
		core.RiskHigh:      {Name: "kyuu:high", Color: "8B5000"},
		core.RiskMedium:    {Name: "kyuu:medium", Color: "564148"},
		core.RiskLow:       {Name: "kyuu:low", Color: "564148"},
	}
	for risk, expected := range want {
		got := LabelForRisk(risk)
		if got.Name != expected.Name || got.Color != expected.Color {
			t.Fatalf("LabelForRisk(%s) = %+v, want name=%q color=%q", risk, got, expected.Name, expected.Color)
		}
	}
	all := AllKyuuLabels()
	if len(all) != 5 {
		t.Fatalf("AllKyuuLabels() len = %d, want 5", len(all))
	}
}

func TestGitHubIssuesCreateLabelSyncAndSecretSanitization(t *testing.T) {
	var mu sync.Mutex
	var labelPosts []GitHubLabel
	var labelPatches []string
	var createdIssues []map[string]any
	var authHeaders []string

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()

		if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			t.Errorf("missing X-GitHub-Api-Version header")
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/infra/labels":
			var lbl GitHubLabel
			_ = json.NewDecoder(r.Body).Decode(&lbl)
			mu.Lock()
			labelPosts = append(labelPosts, lbl)
			mu.Unlock()
			// Simulate kyuu:high already existing (422) to exercise PATCH sync path.
			if lbl.Name == "kyuu:high" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"message":"Validation Failed","errors":[{"code":"already_exists"}]}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(lbl)

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/acme/infra/labels/"):
			mu.Lock()
			labelPatches = append(labelPatches, r.URL.EscapedPath())
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"kyuu:high","color":"8B5000"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/infra/issues":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			createdIssues = append(createdIssues, req)
			num := len(createdIssues)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   num,
				"html_url": "https://github.com/acme/infra/issues/101",
				"url":      "https://api.github.com/repos/acme/infra/issues/101",
				"title":    req["title"],
			})

		default:
			t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	vault := newExporterTestVault(t, map[string]string{
		"gh_token": "gh_pat_vault_only_token",
		"slack_wh": "", // updated below
	})

	client, err := NewGitHubIssuesClientFromSlug("acme/infra", "gh_token", vault, ghSrv.Client())
	if err != nil {
		t.Fatalf("NewGitHubIssuesClientFromSlug: %v", err)
	}
	client.BaseURL = ghSrv.URL

	hist12 := 12
	rawAWSKey := "AKIAIOSFODNN7EXAMPLE"
	rawDBURI := "postgres://acme_admin:SuperSecretPass99@10.0.0.12:5432/prod"

	finding := core.Finding{
		RuleID:   "identity.orphan_ssh_key_privileged",
		Module:   "module-2-identity",
		Title:    "100% guaranteed Orphan SSH key · deploy_old!",
		Severity: core.RiskHigh,
		Asset: core.Asset{
			ID:       "host-01:user:deploy_old",
			Name:     "deploy_old",
			Host:     "host-01",
			Location: "/home/deploy_old/.ssh/authorized_keys",
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
			Sources:  []string{"ss", "external_probe"},
		},
		HistoryDays: &hist12,
		// Deliberately assign unsanitized map directly to verify exporter-side defense-in-depth!
		Evidence: map[string]any{
			"username":        "deploy_old",
			"key_fingerprint": "SHA256:KyuuOrphanDeployOldKeyFingerprint9999999999",
			"password":        "PlaintextLeakAttempt123",
			"aws_leak":        rawAWSKey,
			"conn_uri":        rawDBURI,
		},
		AttackPath: []string{
			"host-01 SSH 0.0.0.0:22 (public_verified)",
			"orphan authorized_keys entry (ex-contractor@laptop)",
			"account deploy_old (inactive 98 d)",
			"group docker (root-equivalent)",
			"root compromise on host-01",
		},
		Remediation: core.RemediationPlan{
			TemplateID: "ID-01/remove-orphan-ssh-key",
			Commands: []string{
				"sudo sed -i '/ex-contractor@laptop/d' /home/deploy_old/.ssh/authorized_keys",
				"sudo gpasswd -d deploy_old docker",
			},
		},
		Explanation:   "Orphan SSH key grants docker group access on public SSH host!",
		AIExplanation: "Removing the key and docker membership closes direct root escalation.",
		FirstSeenAt:   time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
	}

	created, err := client.CreateIssueAndAttach(context.Background(), &finding)
	if err != nil {
		t.Fatalf("CreateIssueAndAttach: %v", err)
	}
	if created.Number != 1 || created.HTMLURL != "https://github.com/acme/infra/issues/101" {
		t.Fatalf("unexpected CreatedIssue: %+v", created)
	}
	if finding.TicketURL != "https://github.com/acme/infra/issues/101" || finding.Status != core.StatusTicketed {
		t.Fatalf("finding not updated: TicketURL=%q Status=%q", finding.TicketURL, finding.Status)
	}

	// Second call with same severity should reuse cached synced label without re-POSTing /labels.
	if _, err := client.CreateFindingIssue(context.Background(), finding); err != nil {
		t.Fatalf("second CreateFindingIssue: %v", err)
	}

	mu.Lock()
	if len(labelPosts) != 1 || labelPosts[0].Name != "kyuu:high" || labelPosts[0].Color != "8B5000" {
		mu.Unlock()
		t.Fatalf("unexpected labelPosts: %+v", labelPosts)
	}
	if len(labelPatches) != 1 || !strings.HasSuffix(labelPatches[0], "/labels/kyuu:high") && !strings.HasSuffix(labelPatches[0], "/labels/kyuu%3Ahigh") {
		mu.Unlock()
		t.Fatalf("expected 1 PATCH fallback for existing kyuu:high label, got %v", labelPatches)
	}
	for _, ah := range authHeaders {
		if ah != "Bearer gh_pat_vault_only_token" {
			mu.Unlock()
			t.Fatalf("unexpected auth header %q", ah)
		}
	}
	issueReq := createdIssues[0]
	mu.Unlock()
	title, _ := issueReq["title"].(string)
	body, _ := issueReq["body"].(string)
	if title != "[HIGH] Orphan SSH key · deploy_old" {
		t.Fatalf("issue title = %q", title)
	}
	for _, rawSecret := range []string{"PlaintextLeakAttempt123", rawAWSKey, "SuperSecretPass99"} {
		if strings.Contains(body, rawSecret) || strings.Contains(title, rawSecret) {
			t.Fatalf("raw secret %q leaked into GitHub Issue body:\n%s", rawSecret, body)
		}
	}
	for _, mustHave := range []string{
		"ID-01/remove-orphan-ssh-key",
		"sudo gpasswd -d deploy_old docker",
		"group docker (root-equivalent)",
		"Last login: unknown · history 12 d",
		finding.Fingerprint,
		finding.ShortID(),
		"[REDACTED:sha256:",
	} {
		if !strings.Contains(body, mustHave) {
			t.Fatalf("GitHub Issue body missing %q:\n%s", mustHave, body)
		}
	}

	// Also verify CreateIntrusionIssue applies kyuu:intrusion (BA1A1A) and defangs canary URLs.
	intrIssue, err := client.CreateIntrusionIssue(context.Background(), core.IntrusionAlert{
		ID:       "intr-01",
		Severity: core.RiskIntrusion,
		Trap: core.IssuedTrap{
			Host:        "host-01",
			PluginID:    "trap.fake_env",
			CallbackURL: "https://canary.acme.dev/hit/secret123",
		},
		Event: core.TrapTriggerEvent{
			SourceIP:  "198.51.100.44",
			UserAgent: "python-requests/2.31",
		},
	})
	if err != nil {
		t.Fatalf("CreateIntrusionIssue: %v", err)
	}
	if len(intrIssue.Labels) == 0 || intrIssue.Labels[0] != "kyuu:intrusion" {
		t.Fatalf("intrusion issue labels = %v, want kyuu:intrusion", intrIssue.Labels)
	}
	mu.Lock()
	intrBody, _ := createdIssues[2]["body"].(string)
	mu.Unlock()
	if strings.Contains(intrBody, "https://canary.acme.dev") || !strings.Contains(intrBody, "hxxps[://]canary[.]acme[.]dev") {
		t.Fatalf("intrusion issue failed to defang decoy URL:\n%s", intrBody)
	}

	// Verify end-to-end ticketed Finding -> Slack Block Kit GitHub Issue link integration!
	var slackPayload string
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		slackPayload = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()
	_ = vault.Set("slack_wh", slackSrv.URL+"/services/T/B/X")
	slack := &notifiers.SlackNotifier{SecretVaultRef: "slack_wh", Vault: vault, Client: slackSrv.Client()}
	if err := slack.Notify(context.Background(), core.NotificationEvent{
		Kind: core.NotifyAuditSummary,
		Report: &core.AuditReport{
			TargetsScanned: 1,
			PushFindings:   []core.Finding{finding},
		},
	}); err != nil {
		t.Fatalf("Slack notify after GitHub ticket creation: %v", err)
	}
	if !strings.Contains(slackPayload, "<https://github.com/acme/infra/issues/101|GitHub Issue>") {
		t.Fatalf("expected created GitHub Issue link in Slack payload:\n%s", slackPayload)
	}
}

func TestSARIFStrictRepoOnlyFilteringOnGoldenManifest(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "demo", "fixtures", "manifest.json")
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read golden manifest.json: %v", err)
	}

	var manifest struct {
		ExpectedFindings []struct {
			GoldenID        string  `json:"golden_id"`
			Module          string  `json:"module"`
			RuleID          string  `json:"rule_id"`
			Severity        string  `json:"severity"`
			Host            string  `json:"host"`
			AssetID         string  `json:"asset_id"`
			AssetScope      string  `json:"asset_scope"`
			SARIFExportable *bool   `json:"sarif_exportable"`
			Title           string  `json:"title"`
			CVE             string  `json:"cve"`
			KEV             bool    `json:"kev"`
			Reachability    string  `json:"reachability"`
			EPSS            float64 `json:"epss"`
			CVSS            float64 `json:"cvss"`
		} `json:"expected_findings"`
	}
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if len(manifest.ExpectedFindings) != 14 {
		t.Fatalf("expected 14 golden findings in manifest, got %d", len(manifest.ExpectedFindings))
	}

	findings := make([]core.Finding, 0, len(manifest.ExpectedFindings)+1)
	wantRepoTitles := make(map[string]bool)
	hostTitles := make(map[string]bool)

	for _, ef := range manifest.ExpectedFindings {
		f := core.Finding{
			RuleID:       ef.RuleID,
			Module:       ef.Module,
			Title:        ef.Title,
			Severity:     core.RiskLevel(ef.Severity),
			Asset:        core.Asset{ID: ef.AssetID, Host: ef.Host, Scope: core.AssetScope(ef.AssetScope)},
			Reachability: core.Reachability{Level: core.ReachabilityLevel(ef.Reachability)},
		}
		if ef.CVE != "" {
			f.Vuln = &core.VulnIntel{CVE: ef.CVE, KEV: ef.KEV, EPSS: ef.EPSS, CVSS: ef.CVSS}
		}
		if ef.GoldenID == "golden-04-plaintext-db-compose" {
			f.Evidence = map[string]any{
				"path":     "/data/coolify/applications/acme-saas/compose.yml",
				"line":     26,
				"key_name": "POSTGRES_PASSWORD",
				"password": "ShouldNeverAppearInSARIF999",
			}
		}
		f.EnsureFingerprint(ef.GoldenID)
		findings = append(findings, f)

		if ef.AssetScope == string(core.AssetScopeRepo) {
			wantRepoTitles[ef.Title] = true
		} else {
			hostTitles[ef.Title] = true
		}
	}

	// Also add a finding with unset Scope ("") to verify it is excluded as well.
	findings = append(findings, core.Finding{
		RuleID:   "host.unset_scope",
		Title:    "Unset scope host finding",
		Severity: core.RiskHigh,
		Asset:    core.Asset{ID: "host-01:unknown", Scope: ""},
	})
	hostTitles["Unset scope host finding"] = true

	outPath := filepath.Join(t.TempDir(), "kyuu.sarif.json")
	if err := ExportSARIFFile(outPath, findings, WithSARIFToolVersion("0.1.0")); err != nil {
		t.Fatalf("ExportSARIFFile: %v", err)
	}
	rawSARIF, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read SARIF output: %v", err)
	}
	sarifText := string(rawSARIF)

	if strings.Contains(sarifText, "ShouldNeverAppearInSARIF999") {
		t.Fatalf("plaintext secret leaked in SARIF output:\n%s", sarifText)
	}

	var doc SARIFLog
	if err := json.Unmarshal(rawSARIF, &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}

	if doc.Schema != SARIFSchemaURI {
		t.Fatalf("$schema = %q, want %q", doc.Schema, SARIFSchemaURI)
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "KYUU" {
		t.Fatalf("unexpected SARIF driver: %+v", doc.Runs)
	}

	results := doc.Runs[0].Results
	if len(results) != 5 {
		t.Fatalf("SARIF results count = %d, want strictly 5 AssetScopeRepo findings", len(results))
	}
	if len(doc.Runs[0].Tool.Driver.Rules) != 3 {
		t.Fatalf("SARIF deduplicated rules count = %d, want 3 (nday.vuln_dependency, zt06..., secrets.plaintext_compose_credential)", len(doc.Runs[0].Tool.Driver.Rules))
	}

	foundCompose26 := false
	foundPackageJSONClean := false
	for _, res := range results {
		if res.Properties["assetScope"] != "repo" {
			t.Fatalf("non-repo finding exported to SARIF: %+v", res)
		}
		for hostTitle := range hostTitles {
			if strings.Contains(res.Message.Text, hostTitle) {
				t.Fatalf("AssetScopeHost finding %q leaked into SARIF result: %+v", hostTitle, res)
			}
		}
		if res.PartialFingerprints["primaryLocationLineHash"] == "" {
			t.Fatalf("missing partialFingerprints on SARIF result: %+v", res)
		}
		if len(res.Locations) != 1 {
			t.Fatalf("expected 1 physical location on SARIF result: %+v", res)
		}
		loc := res.Locations[0].PhysicalLocation
		if strings.HasPrefix(loc.ArtifactLocation.URI, "/") {
			t.Fatalf("SARIF artifactLocation.uri must be relative (no leading '/'), got %q", loc.ArtifactLocation.URI)
		}
		if loc.ArtifactLocation.URI == "data/coolify/applications/acme-saas/compose.yml" && loc.Region != nil && loc.Region.StartLine == 26 {
			foundCompose26 = true
		}
		if loc.ArtifactLocation.URI == "srv/apps/web/package.json" {
			foundPackageJSONClean = true
		}
	}
	if !foundCompose26 {
		t.Fatalf("expected compose.yml:26 location in SARIF results")
	}
	if !foundPackageJSONClean {
		t.Fatalf("expected package.json URI stripped of ':semver'/':axios' suffix in SARIF results")
	}

	// Verify empty host-only input produces valid SARIF with non-null [] rules and [] results.
	var emptyBuf bytes.Buffer
	hostOnly := []core.Finding{{
		RuleID:   "zt02.public_database",
		Title:    "Redis 6379 open to the internet",
		Severity: core.RiskCritical,
		Asset:    core.Asset{ID: "host-02:tcp:6379", Scope: core.AssetScopeHost},
	}}
	if err := WriteSARIF(&emptyBuf, hostOnly); err != nil {
		t.Fatalf("WriteSARIF(hostOnly): %v", err)
	}
	if !strings.Contains(emptyBuf.String(), `"rules": []`) || !strings.Contains(emptyBuf.String(), `"results": []`) {
		t.Fatalf("expected non-null empty arrays in SARIF when all findings are host-scoped:\n%s", emptyBuf.String())
	}
}

func TestJSONLWriteFileAndRoundTripSanitization(t *testing.T) {
	findings := []core.Finding{
		{
			RuleID:   "secrets.plaintext_compose_credential",
			Module:   "module-2-secrets",
			Title:    "Plaintext DB password · compose.yml!",
			Severity: core.RiskHigh,
			Asset: core.Asset{
				ID:       "host-03:repo:/data/coolify/applications/acme-saas/compose.yml:26",
				Host:     "host-03",
				Location: "/data/coolify/applications/acme-saas/compose.yml",
				Scope:    core.AssetScopeRepo,
			},
			// Deliberately pass raw secret key & raw GitHub PAT to test sanitization
			Evidence: map[string]any{
				"key_name":  "POSTGRES_PASSWORD",
				"line":      26,
				"api_key":   "SuperRawSecretValue12345",
				"gh_sample": "ghp_abcdefghijklmnopqrstuvwxyz123456",
			},
		},
		{
			RuleID:   "zt02.public_database",
			Module:   "module-4-zerotrust",
			Title:    "Redis 6379 open to the internet",
			Severity: core.RiskCritical,
			Asset: core.Asset{
				ID:    "host-02:tcp:6379",
				Host:  "host-02",
				Scope: core.AssetScopeHost,
			},
		},
	}

	outFile := filepath.Join(t.TempDir(), "exports", "findings.jsonl")
	if err := ExportAuditJSONLFile(outFile, &core.AuditReport{Findings: findings}); err != nil {
		t.Fatalf("ExportAuditJSONLFile: %v", err)
	}

	info, err := os.Stat(outFile)
	if err != nil {
		t.Fatalf("stat jsonl: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("jsonl file permissions = %o, want 0600", info.Mode().Perm())
	}

	rawBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	rawText := string(rawBytes)
	if strings.Contains(rawText, "SuperRawSecretValue12345") || strings.Contains(rawText, "ghp_abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("raw secret value leaked into JSONL output:\n%s", rawText)
	}

	lines := strings.Split(strings.TrimSpace(rawText), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSONL line count = %d, want 2", len(lines))
	}

	parsed, err := ReadFindingsJSONL(bytes.NewReader(rawBytes))
	if err != nil {
		t.Fatalf("ReadFindingsJSONL: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("parsed JSONL count = %d, want 2", len(parsed))
	}
	for i, f := range parsed {
		if len(f.Fingerprint) != 64 || f.ID == "" {
			t.Fatalf("record %d missing deterministic fingerprint: %+v", i, f)
		}
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Fatalf("record %d evidence failed ValidateEvidence: %v", i, err)
		}
	}
}
