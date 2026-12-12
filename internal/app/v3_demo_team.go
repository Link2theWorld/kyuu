package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// ResolveTeamFixturesDir locates the v0.2 / v0.3 15-person SaaS team fixture bundle (demo/team_fixtures),
// falling back to embedded seed data when run from a standalone binary outside the repository.
func ResolveTeamFixturesDir() (string, func(), error) {
	noop := func() {}
	check := func(dir string) bool {
		if strings.TrimSpace(dir) == "" {
			return false
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		_, err = os.Stat(filepath.Join(dir, "manifest.json"))
		return err == nil
	}

	if envDir := strings.TrimSpace(os.Getenv("KYUU_DEMO_TEAM_FIXTURES_DIR")); check(envDir) {
		return envDir, noop, nil
	}
	for _, root := range candidateRepoRoots() {
		cand := filepath.Join(root, "demo", "team_fixtures")
		if check(cand) {
			return cand, noop, nil
		}
	}
	return unpackEmbeddedTeamFixturesToTemp()
}

func unpackEmbeddedTeamFixturesToDir(destDir string) error {
	raw, err := base64.StdEncoding.DecodeString(embeddedTeamFixturesTarGzBase64)
	if err != nil {
		return fmt.Errorf("app: decode embedded team fixtures: %w", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("app: gunzip embedded team fixtures: %w", err)
	}
	defer gz.Close()

	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		cleanRel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			continue
		}
		dest := filepath.Join(destDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		content, err := io.ReadAll(io.LimitReader(tr, 4<<20))
		if err != nil {
			return err
		}
		if err := os.WriteFile(dest, content, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func unpackEmbeddedTeamFixturesToTemp() (string, func(), error) {
	tmpDir, err := os.MkdirTemp("", "kyuu-team-assets-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	if err := unpackEmbeddedTeamFixturesToDir(tmpDir); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return tmpDir, cleanup, nil
}

func runTeamDemo(ctx context.Context, g GlobalOptions, opts DemoOptions) (*DemoResult, error) {
	out := g.stdout()
	renderer := NewRenderer(g, false)

	workDir := strings.TrimSpace(opts.WorkDir)
	cleanupWork := func() {}
	if workDir == "" {
		tmp, err := os.MkdirTemp("", "kyuu-team-demo-*")
		if err != nil {
			return nil, err
		}
		workDir = tmp
		cleanupWork = func() { _ = os.RemoveAll(tmp) }
	} else {
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			return nil, err
		}
	}
	defer cleanupWork()

	fixturesDir, cleanupFixtures, err := ResolveTeamFixturesDir()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.WorkDir) != "" && strings.Contains(filepath.Base(fixturesDir), "kyuu-team-assets-") {
		retainedFixtures := filepath.Join(workDir, "team_fixtures")
		if err := unpackEmbeddedTeamFixturesToDir(retainedFixtures); err != nil {
			cleanupFixtures()
			return nil, err
		}
		cleanupFixtures()
		fixturesDir = retainedFixtures
		cleanupFixtures = func() {}
	}
	defer cleanupFixtures()

	intelDir, cleanupIntel, err := resolveIntelDir(nil, strings.TrimSpace(opts.WorkDir))
	if err != nil {
		return nil, err
	}
	defer cleanupIntel()

	rawMF, err := os.ReadFile(filepath.Join(fixturesDir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("app: read team demo manifest.json: %w", err)
	}
	var mf struct {
		ReferenceTime string `json:"reference_time"`
		SnapshotsDir  string `json:"snapshots_dir"`
		TrustedConfig struct {
			GitHubUsers    []string `json:"github_users"`
			TrustedSSHKeys []struct {
				PublicKey   string `json:"public_key"`
				Fingerprint string `json:"fingerprint"`
			} `json:"trusted_ssh_keys"`
		} `json:"trusted_config"`
		Hosts []struct {
			ID         string `json:"id"`
			PublicIP   string `json:"public_ip"`
			FixtureDir string `json:"fixture_dir"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rawMF, &mf); err != nil {
		return nil, fmt.Errorf("app: parse team demo manifest.json: %w", err)
	}

	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if ts, err := time.Parse(time.RFC3339, mf.ReferenceTime); err == nil {
		refNow = ts.UTC()
	}

	demoGlobal := g
	demoGlobal.ConfigPath = filepath.Join(workDir, "kyuu.yaml")
	if strings.TrimSpace(demoGlobal.Passphrase) == "" && strings.TrimSpace(os.Getenv("KYUU_PASSPHRASE")) == "" {
		demoGlobal.Passphrase = "kyuu-team-demo-ephemeral-passphrase"
	}
	demoGlobal.Now = func() time.Time { return refNow }

	cfg := core.DefaultConfig()
	anchorStoragePaths(&cfg, demoGlobal.ConfigPath)
	cfg.Storage.IntelDir = intelDir
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	cfg.Egress.Enabled = true
	cfg.Egress.Window = "24h"
	cfg.ZeroTrust.StaticAuth.Enabled = true
	cfg.Trust.GitHubUsers = mf.TrustedConfig.GitHubUsers
	for _, tk := range mf.TrustedConfig.TrustedSSHKeys {
		cfg.Trust.TrustedSSHPublicKeys = append(cfg.Trust.TrustedSSHPublicKeys, tk.PublicKey)
		cfg.Trust.TrustedSSHKeyFingerprints = append(cfg.Trust.TrustedSSHKeyFingerprints, tk.Fingerprint)
	}
	for _, h := range mf.Hosts {
		cfg.Targets = append(cfg.Targets, core.TargetConfig{
			ID:          h.ID,
			Name:        h.ID,
			Type:        core.TargetTypeFixture,
			PublicIP:    h.PublicIP,
			FixturePath: filepath.Join(fixturesDir, h.FixtureDir),
		})
	}
	if strings.TrimSpace(mf.SnapshotsDir) != "" {
		cfg.OfflineFacts.Paths = []string{filepath.Join(fixturesDir, mf.SnapshotsDir)}
	}

	vault, err := OpenVaultIfNeeded(demoGlobal, &cfg, true)
	if err != nil {
		return nil, err
	}
	hmacHex, err := randomHexBytes(32)
	if err != nil {
		return nil, err
	}
	if err := vault.Set("canary_hmac_secret", hmacHex); err != nil {
		return nil, err
	}
	cfg.Serve.CanaryHMACVaultRef = "canary_hmac_secret"
	if err := core.SaveConfig(demoGlobal.ConfigPath, &cfg); err != nil {
		return nil, err
	}

	origExtra := demoGlobal.ExtraPlugins
	demoGlobal.ExtraPlugins = func(reg *core.Registry) error {
		if col, ok := reg.Collector(identity.CollectorIDGitHubKeys); ok {
			if ghc, ok := col.(*identity.GitHubKeysCollector); ok {
				ghc.Offline = true
			}
		}
		if origExtra != nil {
			return origExtra(reg)
		}
		return nil
	}

	report, err := RunAuditWithConfig(ctx, demoGlobal, &cfg, AuditOptions{
		NoNotify: true,
		Quiet:    true,
	})
	if err != nil {
		return nil, err
	}

	egressOutDir := filepath.Join(workDir, "egress-allowlists")
	egressRes, err := RunEgressWithConfig(ctx, demoGlobal, &cfg, EgressOptions{
		OutputDir: egressOutDir,
		Window:    "24h",
		Quiet:     true,
	})
	if err != nil {
		return nil, err
	}

	_, _ = fmt.Fprintln(out, " KYUU team demo · Hetzner + AWS IAM + Cloudflare + Coolify + K3s + GitHub Org + Workspace")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, renderer.RenderAuditSummary(*report))

	_, _ = fmt.Fprintf(out, "\n Zero trust laws · %s\n", report.ZeroTrust.Summary())
	for _, law := range report.ZeroTrust.Laws {
		if law.Score != nil {
			_, _ = fmt.Fprintf(out, "   %-6s  %-8s  %3d/100  %s\n", law.ID, law.Status, *law.Score, ui.SanitizeCopy(law.Name))
		} else {
			_, _ = fmt.Fprintf(out, "   %-6s  %-8s    --     %s\n", law.ID, law.Status, ui.SanitizeCopy(law.Name))
		}
	}

	_, _ = fmt.Fprintf(out, "\n Findings · %d detected\n", len(report.Findings))
	for i, f := range report.Findings {
		_, _ = fmt.Fprintf(out, " %2d. %s  %-8s  %-56s  %-18s  %s\n",
			i+1, f.ShortID(), f.Severity, ui.TruncateTitle(f.Title, 56), f.Asset.Host, f.Asset.Scope)
	}

	for _, t := range egressRes.Targets {
		_, _ = fmt.Fprintf(out, "\n Outbound allowlist · %s · %d allowed endpoints · %d anomalous excluded\n",
			t.TargetID, len(t.Bundle.Entries), t.Bundle.ExcludedAnomalousCount)
		_, _ = fmt.Fprintf(out, "   Scripts       %s\n", t.OutputDir)
		_, _ = fmt.Fprintln(out, "   Files         ufw_allowlist.sh · nftables_allowlist.sh · rollback.sh")
	}

	return &DemoResult{
		WorkDir: workDir,
		Report:  report,
		Egress:  egressRes,
	}, nil
}
