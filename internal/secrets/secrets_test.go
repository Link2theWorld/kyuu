package secrets_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
)

func TestGoldenHost03SecretsAndZeroPlaintextGuarantee(t *testing.T) {
	fixtureDir := filepath.Join("..", "..", "demo", "fixtures", "host-03")
	if _, err := os.Stat(fixtureDir); err != nil {
		t.Fatalf("missing host-03 fixture directory: %v", err)
	}

	collector := secrets.NewScannerCollector()
	collector.Now = func() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) }

	facts, err := collector.Collect(context.Background(), core.TargetConfig{
		ID:          "host-03",
		Type:        core.TargetTypeFixture,
		FixturePath: fixtureDir,
	})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(facts) == 0 {
		t.Fatal("expected secret.metadata facts from host-03 fixture")
	}

	// Raw synthetic demo secrets from compose.yml and .env that MUST NEVER appear in any Fact or Finding.
	forbiddenRawValues := []string{
		"kyuu_synth_pg_pw_DO_NOT_USE_9f8a7b6c5d4e",
		"kyuu_synth_jwt_longlived_secret_0123456789abcdef0123456789abcdef",
		"kyuu_synth_admin_longlived_tok_feedfacecafebeef0011223344556677",
	}

	factsJSON, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	for _, rawSecret := range forbiddenRawValues {
		if strings.Contains(string(factsJSON), rawSecret) {
			t.Fatalf("Red Line 4 violation: raw secret %q leaked into emitted Fact JSON", rawSecret)
		}
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

	var findings []core.Finding
	for _, r := range secrets.DefaultRules() {
		fs, evalErr := r.Evaluate(context.Background(), eval)
		if evalErr != nil {
			t.Fatalf("rule %s failed: %v", r.ID(), evalErr)
		}
		findings = append(findings, fs...)
	}

	if len(findings) != 2 {
		t.Fatalf("len(findings) = %d, want 2 (golden-04 and golden-08): %+v", len(findings), findings)
	}

	findingsJSON, err := json.Marshal(findings)
	if err != nil {
		t.Fatalf("marshal findings: %v", err)
	}
	for _, rawSecret := range forbiddenRawValues {
		if strings.Contains(string(findingsJSON), rawSecret) {
			t.Fatalf("Red Line 4 violation: raw secret %q leaked into Finding JSON", rawSecret)
		}
	}

	byRule := make(map[string]core.Finding)
	for _, f := range findings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence(%s) failed: %v", f.RuleID, err)
		}
		byRule[f.RuleID] = f
	}

	// Verify golden-04-plaintext-db-compose.
	g04, ok := byRule[secrets.RulePlaintextComposeCredential]
	if !ok {
		t.Fatal("missing golden-04 secrets.plaintext_compose_credential")
	}
	if g04.Asset.ID != "host-03:repo:/data/coolify/applications/acme-saas/compose.yml:26" {
		t.Errorf("golden-04 Asset.ID = %q", g04.Asset.ID)
	}
	if g04.Asset.Scope != core.AssetScopeRepo {
		t.Errorf("golden-04 Asset.Scope = %q, want repo", g04.Asset.Scope)
	}
	if g04.Title != "Plaintext DB password · compose.yml" {
		t.Errorf("golden-04 Title = %q", g04.Title)
	}
	if g04.Evidence["value_sha256"] != "8d2818d172c29415172f8238affc5b7f2f1b32891e7410445fab9464503cf54d" {
		t.Errorf("golden-04 value_sha256 = %v", g04.Evidence["value_sha256"])
	}

	// Verify golden-08-env-longlived-tokens.
	g08, ok := byRule[secrets.RuleStaticEnvToken]
	if !ok {
		t.Fatal("missing golden-08 secrets.static_env_token")
	}
	if g08.Asset.ID != "host-03:file:/data/coolify/applications/acme-saas/.env" {
		t.Errorf("golden-08 Asset.ID = %q", g08.Asset.ID)
	}
	if g08.Asset.Scope != core.AssetScopeHost {
		t.Errorf("golden-08 Asset.Scope = %q, want host (non-SARIF)", g08.Asset.Scope)
	}
	if g08.Title != "Long-lived static tokens · .env" {
		t.Errorf("golden-08 Title = %q", g08.Title)
	}
	gotKeys, _ := g08.Evidence["keys"].([]string)
	if len(gotKeys) != 2 || gotKeys[0] != "JWT_SIGNING_SECRET" || gotKeys[1] != "INTERNAL_ADMIN_API_TOKEN" {
		t.Errorf("golden-08 keys = %v, want [JWT_SIGNING_SECRET INTERNAL_ADMIN_API_TOKEN]", g08.Evidence["keys"])
	}
}

func TestGitleaksVendorPatternsAndSafeInterpolations(t *testing.T) {
	awsKey := "AKIA" + "1234567890ABCDEF"
	ghToken := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	slackTok := "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
	stripeKey := "sk_live_" + "51NabcDEFGHIJKLMNOPQRSTUV"
	pemBlock := strings.Join([]string{
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
		"-----END OPENSSH PRIVATE KEY-----",
	}, "\n")

	ciYAML := strings.Join([]string{
		"name: deploy",
		"env:",
		"  SAFE_GHA_SECRET: ${{ secrets.DEPLOY_TOKEN }}",
		"  SAFE_COMPOSE_REF: \"${POSTGRES_PASSWORD}\"",
		"  AWS_ACCESS_KEY_ID: " + awsKey,
		"  GH_PAT: " + ghToken,
		"  SLACK_BOT_TOKEN: " + slackTok,
		"  STRIPE_API_KEY: " + stripeKey,
		"  REDIS_URI: redis://default:my_super_secret_redis_pw@10.0.0.5:6379/0",
	}, "\n")

	tmpDir := t.TempDir()
	wfDir := filepath.Join(tmpDir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "deploy.yml"), []byte(ciYAML), 0o600); err != nil {
		t.Fatalf("WriteFile deploy.yml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "id_ed25519.pem"), []byte(pemBlock), 0o600); err != nil {
		t.Fatalf("WriteFile pem: %v", err)
	}

	collector := secrets.NewScannerCollector()
	facts, err := collector.Collect(context.Background(), core.TargetConfig{
		ID:        "repo-target",
		Type:      core.TargetTypeLocal,
		RepoPaths: []string{tmpDir},
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	// Expect 6 hits (AWS, GH, Slack, Stripe, Redis URI, PEM); SAFE_GHA_SECRET and SAFE_COMPOSE_REF skipped.
	if len(facts) != 6 {
		t.Fatalf("len(facts) = %d, want 6: %+v", len(facts), facts)
	}

	eval := core.NewEvalContext(facts, nil, time.Now().UTC())
	var findings []core.Finding
	for _, r := range secrets.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		findings = append(findings, fs...)
	}
	if len(findings) != 6 {
		t.Fatalf("len(findings) = %d, want 6", len(findings))
	}

	serialized, _ := json.Marshal(findings)
	for _, raw := range []string{awsKey, ghToken, slackTok, stripeKey, "b3BlbnNzaC1rZXktdjE", "my_super_secret_redis_pw"} {
		if strings.Contains(string(serialized), raw) {
			t.Fatalf("raw secret %q leaked into findings JSON", raw)
		}
	}
	for _, f := range findings {
		if f.Asset.Scope != core.AssetScopeRepo {
			t.Errorf("expected AssetScopeRepo for %s, got %s", f.Asset.ID, f.Asset.Scope)
		}
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence failed: %v", err)
		}
	}
}
