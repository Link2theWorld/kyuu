package identity_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func generateTestEd25519PubKey(t *testing.T, comment string) (line string, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	marshaled := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		marshaled += " " + comment
	}
	return marshaled, ssh.FingerprintSHA256(sshPub)
}

func TestGitHubKeysCollectorHTTPAndOfflineFallback(t *testing.T) {
	aliceKeyLine, aliceFP := generateTestEd25519PubKey(t, "alice@laptop")
	bobFallbackLine, bobFP := generateTestEd25519PubKey(t, "bob@workstation")

	// 1. Live HTTP via injectable RoundTripper.
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/alice.keys" {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader("not found")),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(aliceKeyLine + "\n")),
		}, nil
	})

	collector := identity.NewGitHubKeysCollector(core.TrustConfig{
		GitHubUsers: []string{"alice"},
	}, rt)

	facts, err := collector.Collect(context.Background(), core.TargetConfig{ID: "global"})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(facts) != 1 {
		t.Fatalf("len(facts) = %d, want 1", len(facts))
	}
	if facts[0].Kind != identity.FactKindTrustedGitHubKey {
		t.Errorf("Kind = %q, want %q", facts[0].Kind, identity.FactKindTrustedGitHubKey)
	}
	if gotFP := facts[0].Data["fingerprint"]; gotFP != aliceFP {
		t.Errorf("fingerprint = %v, want %q", gotFP, aliceFP)
	}

	// 2. Offline skips the fetch and keeps TrustedSSHPublicKeys + explicit fixture fingerprints.
	failingRT := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("offline collector fetched GitHub keys")
		return nil, errors.New("network unreachable")
	})
	offlineCollector := identity.NewGitHubKeysCollector(core.TrustConfig{
		GitHubUsers:               []string{"alice"},
		TrustedSSHPublicKeys:      []string{bobFallbackLine},
		TrustedSSHKeyFingerprints: []string{"SHA256:ExplicitFixtureFingerprint001"},
	}, failingRT)
	offlineCollector.Offline = true

	fallbackFacts, err := offlineCollector.Collect(context.Background(), core.TargetConfig{ID: "global"})
	if err != nil {
		t.Fatalf("offline collect: %v", err)
	}
	foundExplicit := false
	foundComputed := false
	for _, f := range fallbackFacts {
		if f.Data["fingerprint"] == "SHA256:ExplicitFixtureFingerprint001" {
			foundExplicit = true
		}
		if f.Data["fingerprint"] == bobFP {
			foundComputed = true
		}
	}
	if !foundExplicit || !foundComputed {
		t.Fatalf("expected both explicit fixture fingerprint and computed SHA256 fingerprint in fallback facts: %+v", fallbackFacts)
	}
}

func TestIdentityRulesGoldenAndNegativeAssertions(t *testing.T) {
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	facts := []core.Fact{
		// Trusted key for alice (neg-04).
		core.NewFact("identity.github_keys", "global", "trust.github_key", "alice", map[string]any{
			"github_user": "alice",
			"key_type":    "ssh-ed25519",
			"public_key":  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuTrustedAdminAliceKey0000000000000000001 alice@workstation",
			"fingerprint": "SHA256:KyuuTrustedAliceEd25519KeyFingerprint000001",
		}),

		// host-01: public SSH 22, alice (trusted), deploy_old (orphan + docker + 98d), dev_temp (nopasswd), kyuu-ro (collector).
		core.NewFact("test", "host-01", "host.meta", "host-01", map[string]any{
			"host_id":            "host-01",
			"login_history_days": 120,
		}),
		core.NewFact("test", "host-01", "host.socket", "tcp:0.0.0.0:22", map[string]any{
			"proto":             "tcp",
			"bind_address":      "0.0.0.0",
			"port":              22,
			"process":           "sshd",
			"firewall_allowed":  true,
			"external_verified": true,
		}),
		core.NewFact("test", "host-01", "host.user", "alice", map[string]any{
			"username":          "alice",
			"uid":               1000,
			"home":              "/home/alice",
			"shell":             "/bin/bash",
			"groups":            []string{"alice", "sudo"},
			"interactive_shell": true,
			"last_login_at":     "2026-12-08T08:10:00Z",
			"inactive_days":     0,
		}),
		core.NewFact("test", "host-01", "host.user", "deploy_old", map[string]any{
			"username":          "deploy_old",
			"uid":               1001,
			"home":              "/home/deploy_old",
			"shell":             "/bin/bash",
			"groups":            []string{"deploy_old", "docker"},
			"interactive_shell": true,
			"last_login_at":     "2026-09-01T09:15:00Z",
			"inactive_days":     98,
		}),
		core.NewFact("test", "host-01", "host.user", "dev_temp", map[string]any{
			"username":          "dev_temp",
			"uid":               1002,
			"home":              "/home/dev_temp",
			"shell":             "/bin/bash",
			"groups":            []string{"dev_temp"},
			"interactive_shell": true,
			"nopasswd":          false,
		}),
		core.NewFact("test", "host-01", "host.sudoer", "90-dev-temp", map[string]any{
			"file":      "/etc/sudoers.d/90-dev-temp",
			"principal": "dev_temp",
			"nopasswd":  true,
			"commands":  []string{"ALL"},
		}),
		core.NewFact("test", "host-01", "host.user", "kyuu-ro", map[string]any{
			"username":            "kyuu-ro",
			"uid":                 1099,
			"home":                "/home/kyuu-ro",
			"shell":               "/bin/sh",
			"groups":              []string{"kyuu-ro"},
			"interactive_shell":   false,
			"forced_command_only": true,
			"inactive_days":       0,
		}),
		core.NewFact("test", "host-01", "host.authorized_key", "alice-key", map[string]any{
			"username":    "alice",
			"path":        "/home/alice/.ssh/authorized_keys",
			"key_type":    "ssh-ed25519",
			"public_key":  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuTrustedAdminAliceKey0000000000000000001 alice@workstation",
			"fingerprint": "SHA256:KyuuTrustedAliceEd25519KeyFingerprint000001",
			"comment":     "alice@workstation",
		}),
		core.NewFact("test", "host-01", "host.authorized_key", "deploy_old-key", map[string]any{
			"username":    "deploy_old",
			"path":        "/home/deploy_old/.ssh/authorized_keys",
			"key_type":    "ssh-ed25519",
			"public_key":  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuOrphanDeployOldKey999999999999999999999 ex-contractor@laptop",
			"fingerprint": "SHA256:KyuuOrphanDeployOldKeyFingerprint9999999999",
			"comment":     "ex-contractor@laptop",
		}),
		core.NewFact("test", "host-01", "host.authorized_key", "kyuu-ro-key", map[string]any{
			"username":       "kyuu-ro",
			"path":           "/home/kyuu-ro/.ssh/authorized_keys",
			"key_type":       "ssh-ed25519",
			"public_key":     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuCollectorReadOnlyKey0000000000000000001 kyuu-collector@control",
			"fingerprint":    "SHA256:KyuuCollectorReadOnlyKeyFingerprint00000001",
			"comment":        "kyuu-collector@control",
			"forced_command": "/usr/local/bin/kyuu-readonly-collect.sh",
		}),

		// host-02: Tailscale SSH, backup_test legacy account with 12-day login history.
		core.NewFact("test", "host-02", "host.meta", "host-02", map[string]any{
			"host_id":            "host-02",
			"login_history_days": 12,
		}),
		core.NewFact("test", "host-02", "host.socket", "tcp:100.64.0.2:22", map[string]any{
			"proto":        "tcp",
			"bind_address": "100.64.0.2",
			"interface":    "tailscale0",
			"port":         22,
			"process":      "sshd",
			"tunnel":       "tailscale",
		}),
		core.NewFact("test", "host-02", "host.user", "backup_test", map[string]any{
			"username":          "backup_test",
			"uid":               1003,
			"home":              "/home/backup_test",
			"shell":             "/bin/bash",
			"groups":            []string{"backup_test"},
			"interactive_shell": true,
			"history_days":      12,
		}),
	}

	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	eval := core.NewEvalContext(facts, &cfg, refNow)

	var all []core.Finding
	for _, r := range identity.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("rule %s failed: %v", r.ID(), err)
		}
		all = append(all, fs...)
	}

	if len(all) != 3 {
		t.Fatalf("got %d findings, want 3 (golden-03, golden-06, golden-09): %+v", len(all), all)
	}

	byAsset := make(map[string]core.Finding)
	for _, f := range all {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence failed for %s: %v", f.RuleID, err)
		}
		if f.Asset.Name == "alice" || f.Asset.Name == "kyuu-ro" {
			t.Fatalf("negative assertion violated: unexpected finding for %s (%s)", f.Asset.Name, f.RuleID)
		}
		byAsset[f.Asset.ID] = f
	}

	// Verify golden-03-orphan-key-deploy-old.
	g03, ok := byAsset["host-01:user:deploy_old"]
	if !ok {
		t.Fatalf("missing golden-03 host-01:user:deploy_old")
	}
	if g03.RuleID != identity.RuleOrphanSSHKeyPrivileged || g03.Title != "Orphan SSH key · deploy_old" {
		t.Errorf("golden-03 mismatch: rule=%s title=%q", g03.RuleID, g03.Title)
	}
	wantPath := []string{
		"host-01 SSH 0.0.0.0:22 (public_verified)",
		"orphan authorized_keys entry (ex-contractor@laptop)",
		"account deploy_old (inactive 98 d)",
		"group docker (root-equivalent)",
		"root compromise on host-01",
	}
	if len(g03.AttackPath) != len(wantPath) {
		t.Fatalf("AttackPath = %v, want %v", g03.AttackPath, wantPath)
	}
	for i := range wantPath {
		if g03.AttackPath[i] != wantPath[i] {
			t.Errorf("AttackPath[%d] = %q, want %q", i, g03.AttackPath[i], wantPath[i])
		}
	}

	// Verify golden-06-nopasswd-sudo-dev-temp.
	g06, ok := byAsset["host-01:user:dev_temp"]
	if !ok {
		t.Fatalf("missing golden-06 host-01:user:dev_temp")
	}
	if g06.RuleID != identity.RuleNopasswdSudoLegacyAccount || g06.Reachability.Level != core.ReachLocalOnly {
		t.Errorf("golden-06 mismatch: %+v", g06)
	}

	// Verify golden-09-legacy-account-history-12d.
	g09, ok := byAsset["host-02:user:backup_test"]
	if !ok {
		t.Fatalf("missing golden-09 host-02:user:backup_test")
	}
	if g09.HistoryDays == nil || *g09.HistoryDays != 12 {
		t.Fatalf("golden-09 HistoryDays = %v, want 12", g09.HistoryDays)
	}
	if gotLbl := g09.Evidence["history_label"]; gotLbl != "Last login: unknown · history 12 d" {
		t.Errorf("history_label = %v, want 'Last login: unknown · history 12 d'", gotLbl)
	}
	if !strings.Contains(g09.Explanation, "Last login: unknown · history 12 d") {
		t.Errorf("Explanation %q missing history label", g09.Explanation)
	}

	// Verify ExternalViewNone downgrades public_verified -> public_inferred.
	cfgNoExt := core.DefaultConfig()
	cfgNoExt.ExternalView.Mode = core.ExternalViewNone
	evalNoExt := core.NewEvalContext(facts, &cfgNoExt, refNow)
	noExtFindings, err := identity.DefaultRules()[0].Evaluate(context.Background(), evalNoExt)
	if err != nil || len(noExtFindings) != 1 {
		t.Fatalf("ExternalViewNone eval failed: %v (%+v)", err, noExtFindings)
	}
	if noExtFindings[0].Reachability.Level != core.ReachPublicInferred {
		t.Errorf("ExternalViewNone reachability = %s, want public_inferred", noExtFindings[0].Reachability.Level)
	}
}

func TestStaleAndUnprivilegedOrphanKeyRules(t *testing.T) {
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	orphanLine, _ := generateTestEd25519PubKey(t, "forgotten@laptop")

	facts := []core.Fact{
		core.NewFact("test", "host-04", "host.user", "contractor_bob", map[string]any{
			"username":          "contractor_bob",
			"uid":               1010,
			"home":              "/home/contractor_bob",
			"shell":             "/bin/bash",
			"groups":            []string{"contractor_bob"},
			"interactive_shell": true,
			"inactive_days":     75,
		}),
		core.NewFact("test", "host-04", "host.user", "guest_reader", map[string]any{
			"username":          "guest_reader",
			"uid":               1011,
			"home":              "/home/guest_reader",
			"shell":             "/bin/bash",
			"groups":            []string{"guest_reader"},
			"interactive_shell": true,
			"inactive_days":     10,
		}),
		core.NewFact("test", "host-04", "host.authorized_key", "guest-key", map[string]any{
			"username":   "guest_reader",
			"public_key": orphanLine,
		}),
	}

	_, operatorFP := generateTestEd25519PubKey(t, "operator@laptop")
	cfg := core.DefaultConfig()
	cfg.Trust.TrustedSSHKeyFingerprints = []string{operatorFP}
	eval := core.NewEvalContext(facts, &cfg, refNow)

	var gotIDs []string
	for _, r := range identity.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		for _, f := range fs {
			gotIDs = append(gotIDs, f.RuleID+":"+f.Asset.Name)
		}
	}

	joined := strings.Join(gotIDs, ",")
	if !strings.Contains(joined, "identity.orphan_ssh_key:guest_reader") {
		t.Errorf("expected unprivileged orphan_ssh_key for guest_reader, got %s", joined)
	}
	if !strings.Contains(joined, "identity.stale_account:contractor_bob") {
		t.Errorf("expected stale_account for 75-day inactive contractor_bob, got %s", joined)
	}
}

func TestNoTrustBaselineDoesNotJudgeKeys(t *testing.T) {
	refNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	opLine, opFP := generateTestEd25519PubKey(t, "operator@laptop")
	facts := []core.Fact{
		core.NewFact("test", "vps-01", "host.user", "deploy", map[string]any{
			"username": "deploy", "uid": 1000, "home": "/home/deploy", "shell": "/bin/bash",
			"groups": []string{"deploy", "sudo", "docker"}, "interactive_shell": true,
		}),
		core.NewFact("test", "vps-01", "host.authorized_key", "op-key", map[string]any{
			"username": "deploy", "public_key": opLine,
		}),
	}
	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, refNow)

	var got []core.Finding
	for _, r := range identity.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		got = append(got, fs...)
	}
	var baseline *core.Finding
	for i := range got {
		switch got[i].RuleID {
		case identity.RuleOrphanSSHKey, identity.RuleOrphanSSHKeyPrivileged:
			t.Fatalf("judged a key as orphaned without a trust baseline: %+v", got[i])
		case identity.RuleNoTrustBaseline:
			baseline = &got[i]
		}
	}
	if baseline == nil {
		t.Fatalf("missing %s finding, got %d findings", identity.RuleNoTrustBaseline, len(got))
	}
	if baseline.Severity != core.RiskLow || len(baseline.Remediation.Commands) != 0 || !strings.Contains(baseline.Title, "1 keys unverified") {
		t.Fatalf("unexpected baseline marker: %+v", *baseline)
	}
	fps, _ := baseline.Evidence["unverified_fingerprints"].([]string)
	if len(fps) != 1 || fps[0] != opFP {
		t.Fatalf("unverified fingerprints = %v, want [%s]", baseline.Evidence["unverified_fingerprints"], opFP)
	}

	// The plan says how to register an owner, and which file to look into.
	plan := baseline.Remediation.Markdown()
	for _, want := range []string{"kyuu init --non-interactive --github-user ", "sudo ssh-keygen -lf '/home/deploy/.ssh/authorized_keys'", "kyuu init --non-interactive --trusted-key ", "kyuu audit"} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan lacks %q:\n%s", want, plan)
		}
	}

	// Once the operator key is trusted, the marker disappears and nothing is orphaned.
	cfg.Trust.TrustedSSHKeyFingerprints = []string{opFP}
	eval = core.NewEvalContext(facts, &cfg, refNow)
	for _, r := range identity.DefaultRules() {
		fs, _ := r.Evaluate(context.Background(), eval)
		for _, f := range fs {
			if f.RuleID == identity.RuleNoTrustBaseline || f.RuleID == identity.RuleOrphanSSHKey || f.RuleID == identity.RuleOrphanSSHKeyPrivileged {
				t.Fatalf("unexpected %s with a trust baseline", f.RuleID)
			}
		}
	}
}
