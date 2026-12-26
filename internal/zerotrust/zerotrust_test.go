package zerotrust_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

type fixtureManifest struct {
	ReferenceTime string `json:"reference_time"`
	TrustedConfig struct {
		GitHubUsers    []string `json:"github_users"`
		TrustedSSHKeys []struct {
			Owner       string `json:"owner"`
			KeyType     string `json:"key_type"`
			PublicKey   string `json:"public_key"`
			Fingerprint string `json:"fingerprint"`
		} `json:"trusted_ssh_keys"`
	} `json:"trusted_config"`
	Hosts []struct {
		ID           string `json:"id"`
		PublicIP     string `json:"public_ip"`
		FixtureDir   string `json:"fixture_dir"`
		SnapshotFile string `json:"snapshot_file"`
	} `json:"hosts"`
	ZeroTrustExpected struct {
		Score        int    `json:"score"`
		AssessedLaws int    `json:"assessed_laws"`
		TotalLaws    int    `json:"total_laws"`
		Display      string `json:"display"`
		Laws         []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Score  *int   `json:"score"`
			Reason string `json:"reason"`
		} `json:"laws"`
	} `json:"zero_trust_expected"`
	TopPushPolicy struct {
		ExpectedPushedIDs []string `json:"expected_pushed_ids"`
	} `json:"top_push_policy"`
	ExpectedFindings []struct {
		GoldenID     string  `json:"golden_id"`
		Rank         int     `json:"rank"`
		PushedInTop5 bool    `json:"pushed_in_top5"`
		Module       string  `json:"module"`
		RuleID       string  `json:"rule_id"`
		Severity     string  `json:"severity"`
		Host         string  `json:"host"`
		AssetID      string  `json:"asset_id"`
		AssetScope   string  `json:"asset_scope"`
		Title        string  `json:"title"`
		CVE          string  `json:"cve"`
		KEV          bool    `json:"kev"`
		Reachability string  `json:"reachability"`
		EPSS         float64 `json:"epss"`
		Impact       string  `json:"impact"`
		CVSS         float64 `json:"cvss"`
		Package      string  `json:"package"`
		InstalledVer string  `json:"installed_version"`
		FixedVer     string  `json:"fixed_version"`
	} `json:"expected_findings"`
}

type hostSnapshot struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname"`
	PublicIP string `json:"public_ip"`
	OS       struct {
		ID        string `json:"id"`
		VersionID string `json:"version_id"`
		Ecosystem string `json:"ecosystem"`
	} `json:"os"`
	LoginHistoryWindow struct {
		EarliestObservedAt string `json:"earliest_observed_at"`
		HistoryDays        int    `json:"history_days"`
	} `json:"login_history_window"`
	Users []struct {
		Username          string   `json:"username"`
		UID               int      `json:"uid"`
		GID               int      `json:"gid"`
		Home              string   `json:"home"`
		Shell             string   `json:"shell"`
		Groups            []string `json:"groups"`
		InteractiveShell  bool     `json:"interactive_shell"`
		ForcedCommandOnly bool     `json:"forced_command_only"`
		NopasswdSudo      bool     `json:"nopasswd_sudo"`
		LastLoginAt       *string  `json:"last_login_at"`
		InactiveDays      *int     `json:"inactive_days"`
		HistoryDays       *int     `json:"history_days"`
	} `json:"users"`
	AuthorizedKeys []struct {
		Username      string `json:"username"`
		Path          string `json:"path"`
		KeyType       string `json:"key_type"`
		PublicKey     string `json:"public_key"`
		Fingerprint   string `json:"fingerprint"`
		Comment       string `json:"comment"`
		ForcedCommand string `json:"forced_command"`
	} `json:"authorized_keys"`
	Sudoers []struct {
		File      string   `json:"file"`
		Principal string   `json:"principal"`
		Nopasswd  bool     `json:"nopasswd"`
		Commands  []string `json:"commands"`
	} `json:"sudoers"`
	StaticSecretMetadata []struct {
		Location         string `json:"location"`
		Line             int    `json:"line"`
		KeyName          string `json:"key_name"`
		SecretKind       string `json:"secret_kind"`
		Scope            string `json:"scope"`
		ValueSHA256      string `json:"value_sha256"`
		EstimatedAgeDays int    `json:"estimated_age_days"`
	} `json:"static_secret_metadata"`
	ListeningSockets []struct {
		Proto            string `json:"proto"`
		BindAddress      string `json:"bind_address"`
		Interface        string `json:"interface"`
		Port             int    `json:"port"`
		Process          string `json:"process"`
		Service          string `json:"service"`
		Package          string `json:"package"`
		Version          string `json:"version"`
		AuthEnabled      *bool  `json:"auth_enabled"`
		Tunnel           string `json:"tunnel"`
		FirewallAllowed  bool   `json:"firewall_allowed"`
		ExternalVerified bool   `json:"external_verified"`
	} `json:"listening_sockets"`
	Tunnels []struct {
		Kind      string   `json:"kind"`
		Interface string   `json:"interface"`
		Addresses []string `json:"addresses"`
		Process   string   `json:"process"`
		Upstream  string   `json:"upstream"`
		Hostname  string   `json:"hostname"`
		Active    bool     `json:"active"`
	} `json:"tunnels"`
	ReverseProxies []struct {
		Kind       string `json:"kind"`
		ConfigPath string `json:"config_path"`
		Routes     []struct {
			Host        string   `json:"host"`
			Listen      string   `json:"listen"`
			Path        string   `json:"path"`
			Entrypoints []string `json:"entrypoints"`
			Upstream    string   `json:"upstream"`
			Public      bool     `json:"public"`
		} `json:"routes"`
	} `json:"reverse_proxies"`
	Containers []struct {
		Name                string   `json:"name"`
		Image               string   `json:"image"`
		ComposePath         string   `json:"compose_path"`
		User                string   `json:"user"`
		Privileged          bool     `json:"privileged"`
		DockerSockMounted   bool     `json:"docker_sock_mounted"`
		SensitiveHostMounts []string `json:"sensitive_host_mounts"`
		DangerousCaps       []string `json:"dangerous_caps"`
	} `json:"containers"`
}

func loadGoldenEvalContext(t *testing.T) (fixtureManifest, core.EvalContext) {
	t.Helper()
	fixturesRoot := filepath.Join("..", "..", "demo", "fixtures")
	rawManifest, err := os.ReadFile(filepath.Join(fixturesRoot, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var mf fixtureManifest
	if err := json.Unmarshal(rawManifest, &mf); err != nil {
		t.Fatalf("parse manifest.json: %v", err)
	}

	refNow, err := time.Parse(time.RFC3339, mf.ReferenceTime)
	if err != nil {
		t.Fatalf("parse reference_time: %v", err)
	}

	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	cfg.Trust.GitHubUsers = mf.TrustedConfig.GitHubUsers
	for _, tk := range mf.TrustedConfig.TrustedSSHKeys {
		cfg.Trust.TrustedSSHPublicKeys = append(cfg.Trust.TrustedSSHPublicKeys, tk.PublicKey)
		cfg.Trust.TrustedSSHKeyFingerprints = append(cfg.Trust.TrustedSSHKeyFingerprints, tk.Fingerprint)
	}

	var facts []core.Fact
	ghCollector := identity.NewGitHubKeysCollector(cfg.Trust, nil)
	ghCollector.Offline = true
	ghFacts, err := ghCollector.Collect(context.Background(), core.TargetConfig{ID: "global"})
	if err != nil {
		t.Fatalf("ghCollector: %v", err)
	}
	facts = append(facts, ghFacts...)

	for _, h := range mf.Hosts {
		hostDir := filepath.Join(fixturesRoot, h.FixtureDir)
		cfg.Targets = append(cfg.Targets, core.TargetConfig{
			ID:          h.ID,
			Type:        core.TargetTypeFixture,
			PublicIP:    h.PublicIP,
			FixturePath: hostDir,
		})

		rawSnap, err := os.ReadFile(filepath.Join(fixturesRoot, h.SnapshotFile))
		if err != nil {
			t.Fatalf("read %s: %v", h.SnapshotFile, err)
		}
		var snap hostSnapshot
		if err := json.Unmarshal(rawSnap, &snap); err != nil {
			t.Fatalf("parse %s: %v", h.SnapshotFile, err)
		}

		facts = append(facts, core.NewFact("fixture", snap.HostID, "host.meta", snap.HostID, map[string]any{
			"host_id":              snap.HostID,
			"hostname":             snap.Hostname,
			"public_ip":            snap.PublicIP,
			"os_id":                snap.OS.ID,
			"os_version":           snap.OS.VersionID,
			"ecosystem":            snap.OS.Ecosystem,
			"login_history_days":   snap.LoginHistoryWindow.HistoryDays,
			"earliest_observed_at": snap.LoginHistoryWindow.EarliestObservedAt,
		}))

		for _, u := range snap.Users {
			data := map[string]any{
				"username":            u.Username,
				"uid":                 u.UID,
				"gid":                 u.GID,
				"home":                u.Home,
				"shell":               u.Shell,
				"groups":              u.Groups,
				"interactive_shell":   u.InteractiveShell,
				"forced_command_only": u.ForcedCommandOnly,
				"nopasswd":            u.NopasswdSudo,
			}
			if u.LastLoginAt != nil {
				data["last_login_at"] = *u.LastLoginAt
			}
			if u.InactiveDays != nil {
				data["inactive_days"] = *u.InactiveDays
			}
			if u.HistoryDays != nil {
				data["history_days"] = *u.HistoryDays
			}
			facts = append(facts, core.NewFact("fixture", snap.HostID, "host.user", u.Username, data))
		}

		for _, ak := range snap.AuthorizedKeys {
			facts = append(facts, core.NewFact("fixture", snap.HostID, "host.authorized_key", ak.Username+":"+ak.Fingerprint, map[string]any{
				"username":       ak.Username,
				"path":           ak.Path,
				"key_type":       ak.KeyType,
				"public_key":     ak.PublicKey,
				"fingerprint":    ak.Fingerprint,
				"comment":        ak.Comment,
				"forced_command": ak.ForcedCommand,
			}))
		}

		for i, s := range snap.Sudoers {
			facts = append(facts, core.NewFact("fixture", snap.HostID, "host.sudoer", s.File+":"+s.Principal, map[string]any{
				"file":      s.File,
				"principal": s.Principal,
				"nopasswd":  s.Nopasswd,
				"commands":  s.Commands,
				"index":     i,
			}))
		}

		for i, sk := range snap.ListeningSockets {
			data := map[string]any{
				"proto":             sk.Proto,
				"bind_address":      sk.BindAddress,
				"interface":         sk.Interface,
				"port":              sk.Port,
				"process":           sk.Process,
				"service":           sk.Service,
				"package":           sk.Package,
				"version":           sk.Version,
				"tunnel":            sk.Tunnel,
				"firewall_allowed":  sk.FirewallAllowed,
				"external_verified": sk.ExternalVerified,
			}
			if sk.AuthEnabled != nil {
				data["auth_enabled"] = *sk.AuthEnabled
				data["has_auth_info"] = true
			}
			facts = append(facts, core.NewFact("fixture", snap.HostID, "host.socket", snap.HostID+":"+string(rune('a'+i)), data))
		}

		for i, tn := range snap.Tunnels {
			facts = append(facts, core.NewFact("fixture", snap.HostID, "host.tunnel", tn.Kind+":"+string(rune('a'+i)), map[string]any{
				"kind":      tn.Kind,
				"interface": tn.Interface,
				"addresses": tn.Addresses,
				"process":   tn.Process,
				"upstream":  tn.Upstream,
				"hostname":  tn.Hostname,
				"active":    tn.Active,
			}))
		}

		for _, rp := range snap.ReverseProxies {
			for i, rt := range rp.Routes {
				facts = append(facts, core.NewFact("fixture", snap.HostID, "host.proxy_route", rp.Kind+":"+string(rune('a'+i)), map[string]any{
					"proxy_kind":  rp.Kind,
					"config_path": rp.ConfigPath,
					"host":        rt.Host,
					"listen":      rt.Listen,
					"path":        rt.Path,
					"entrypoints": rt.Entrypoints,
					"upstream":    rt.Upstream,
					"public":      rt.Public,
				}))
			}
		}

		for _, c := range snap.Containers {
			facts = append(facts, core.NewFact("fixture", snap.HostID, "container.runtime", c.Name, map[string]any{
				"name":                  c.Name,
				"image":                 c.Image,
				"compose_path":          c.ComposePath,
				"user":                  c.User,
				"privileged":            c.Privileged,
				"docker_sock_mounted":   c.DockerSockMounted,
				"sensitive_host_mounts": c.SensitiveHostMounts,
				"dangerous_caps":        c.DangerousCaps,
			}))
		}

		// Also run live secrets.ScannerCollector on the fixture directory to prove raw file scanning + snapshot dedup parity!
		secCollector := secrets.NewScannerCollector()
		secCollector.Now = func() time.Time { return refNow }
		secFacts, err := secCollector.Collect(context.Background(), core.TargetConfig{
			ID:          snap.HostID,
			Type:        core.TargetTypeFixture,
			FixturePath: hostDir,
		})
		if err != nil {
			t.Fatalf("secrets.ScannerCollector(%s): %v", snap.HostID, err)
		}
		facts = append(facts, secFacts...)
	}

	return mf, core.NewEvalContext(facts, &cfg, refNow)
}

func TestGoldenSetParityScoreAndFullRanking(t *testing.T) {
	mf, eval := loadGoldenEvalContext(t)

	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("remediation.RegisterAll: %v", err)
	}
	if err := identity.RegisterAll(reg, eval.Config.Trust, nil); err != nil {
		t.Fatalf("identity.RegisterAll: %v", err)
	}
	if err := secrets.RegisterAll(reg); err != nil {
		t.Fatalf("secrets.RegisterAll: %v", err)
	}
	if err := zerotrust.RegisterAll(reg); err != nil {
		t.Fatalf("zerotrust.RegisterAll: %v", err)
	}

	var ourFindings []core.Finding
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("rule %s failed: %v", r.ID(), err)
		}
		ourFindings = append(ourFindings, fs...)
	}
	remediation.AttachRemediations(reg, ourFindings, eval.Facts)

	// We own 9 of the 15 golden findings (Module 2 identity + secrets, Module 4 Zero Trust).
	if len(ourFindings) != 9 {
		t.Fatalf("len(ourFindings) = %d, want 9: %+v", len(ourFindings), ourFindings)
	}

	// Verify negative assertions neg-01 (Grafana on tailscale0), neg-04 (alice), neg-05 (Coolify behind cloudflared).
	for _, f := range ourFindings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence(%s) failed: %v", f.RuleID, err)
		}
		if f.RuleID == zerotrust.RuleZT02PublicManagementPanel && f.Asset.Name != "Jenkins" {
			t.Fatalf("neg-01 / neg-05 violated: unexpected management panel finding %+v", f)
		}
		if f.Asset.Name == "alice" || f.Asset.Name == "kyuu-ro" {
			t.Fatalf("neg-04 / collector skip violated: unexpected finding %+v", f)
		}
		if f.Remediation.TemplateID == "" || len(f.Remediation.Parts()) == 0 {
			t.Errorf("missing RemediationPlan on %s (%s)", f.RuleID, f.Asset.ID)
		}
	}

	// Verify Zero Trust score matches 47/100 · 3/6 and ZT-03..05 strictly say "Not assessed".
	zt := zerotrust.EvaluateZeroTrust(eval, ourFindings)
	if zt.Summary() != mf.ZeroTrustExpected.Display {
		t.Fatalf("ZeroTrust Summary() = %q, want %q (laws: %+v)", zt.Summary(), mf.ZeroTrustExpected.Display, zt.Laws)
	}
	if zt.Score != 47 || zt.AssessedCount != 3 || zt.TotalLaws != 6 {
		t.Fatalf("ZeroTrust = %+v, want Score=47 AssessedCount=3 TotalLaws=6", zt)
	}

	expectedByLaw := map[core.ZeroTrustLawID]struct {
		status core.ZeroTrustStatus
		score  int
	}{
		core.LawZT01: {status: core.ZTPartial, score: 65},
		core.LawZT02: {status: core.ZTPartial, score: 25},
		core.LawZT03: {status: core.ZTNotAssessed, score: 0},
		core.LawZT04: {status: core.ZTNotAssessed, score: 0},
		core.LawZT05: {status: core.ZTNotAssessed, score: 0},
		core.LawZT06: {status: core.ZTPartial, score: 50},
	}
	for _, law := range zt.Laws {
		exp := expectedByLaw[law.ID]
		if law.Status != exp.status {
			t.Errorf("%s status = %s, want %s", law.ID, law.Status, exp.status)
		}
		if law.Status == core.ZTNotAssessed {
			if law.Score != nil {
				t.Errorf("%s score = %v, want nil", law.ID, *law.Score)
			}
			if law.Summary != "Not assessed" {
				t.Errorf("violation: %s summary = %q, want exact 'Not assessed'", law.ID, law.Summary)
			}
		} else if law.ResolvedScore() != exp.score {
			t.Errorf("%s score = %d, want %d", law.ID, law.ResolvedScore(), exp.score)
		}
	}

	// Combine our 9 findings with the 6 Module-1 N-day expected findings from manifest.json
	// and verify exact ranks 1..15 and Top-5 push selection!
	combined := append([]core.Finding{}, ourFindings...)
	for _, ef := range mf.ExpectedFindings {
		if ef.Module != "module-1-nday" {
			continue
		}
		f := core.Finding{
			RuleID:   ef.RuleID,
			Module:   ef.Module,
			Title:    ef.Title,
			Severity: core.RiskLevel(ef.Severity),
			Impact:   core.ImpactLevel(ef.Impact),
			Asset: core.Asset{
				Type:  "package",
				ID:    ef.AssetID,
				Name:  ef.Package,
				Host:  ef.Host,
				Scope: core.AssetScope(ef.AssetScope),
			},
			Reachability: core.Reachability{
				Level:    core.ReachabilityLevel(ef.Reachability),
				Verified: ef.Reachability == string(core.ReachPublicVerified),
			},
			Vuln: &core.VulnIntel{
				ID:               ef.CVE,
				CVE:              ef.CVE,
				KEV:              ef.KEV,
				EPSS:             ef.EPSS,
				CVSS:             ef.CVSS,
				Impact:           core.ImpactLevel(ef.Impact),
				Package:          ef.Package,
				InstalledVersion: ef.InstalledVer,
				FixedVersion:     ef.FixedVer,
			},
			Status: core.StatusNew,
		}
		f.EnsureFingerprint(ef.CVE)
		combined = append(combined, f)
	}
	remediation.AttachRemediations(reg, combined, eval.Facts)

	ranked := core.RankFindings(combined)
	if len(ranked) != len(mf.ExpectedFindings) {
		t.Fatalf("len(ranked) = %d, want %d", len(ranked), len(mf.ExpectedFindings))
	}
	for i, exp := range mf.ExpectedFindings {
		got := ranked[i]
		if got.RuleID != exp.RuleID || got.Asset.ID != exp.AssetID {
			t.Errorf("rank %d (%s): got (%s, %s), want (%s, %s)",
				i+1, exp.GoldenID, got.RuleID, got.Asset.ID, exp.RuleID, exp.AssetID)
		}
		if string(got.Severity) != exp.Severity {
			t.Errorf("rank %d (%s): severity = %s, want %s", i+1, exp.GoldenID, got.Severity, exp.Severity)
		}
		if string(got.Asset.Scope) != exp.AssetScope {
			t.Errorf("rank %d (%s): scope = %s, want %s", i+1, exp.GoldenID, got.Asset.Scope, exp.AssetScope)
		}
		if got.Title != exp.Title {
			t.Errorf("rank %d (%s): title = %q, want %q", i+1, exp.GoldenID, got.Title, exp.Title)
		}
		if string(got.Reachability.Level) != exp.Reachability {
			t.Errorf("rank %d (%s): reachability = %s, want %s", i+1, exp.GoldenID, got.Reachability.Level, exp.Reachability)
		}
	}

	topPush := core.SelectTopPushFindings(combined)
	if len(topPush) != 5 {
		t.Fatalf("len(topPush) = %d, want 5", len(topPush))
	}
	wantTopAssets := []string{
		"host-02:pkg:jenkins",
		"host-01:user:deploy_old",
		"host-02:tcp:8080",
		"host-02:tcp:6379",
		"host-01:tcp:22",
	}
	for i, wantAsset := range wantTopAssets {
		if topPush[i].Asset.ID != wantAsset {
			t.Errorf("topPush[%d].Asset.ID = %q, want %q", i, topPush[i].Asset.ID, wantAsset)
		}
	}
}

func TestManagementPanelAndDatabaseTunnelSuppression(t *testing.T) {
	facts := []core.Fact{
		// WireGuard-isolated Portainer -> MUST NOT trigger.
		core.NewFact("test", "host-wg", "host.tunnel", "wg0", map[string]any{
			"kind":      "wireguard",
			"interface": "wg0",
			"addresses": []string{"10.99.0.1/24"},
			"active":    true,
		}),
		core.NewFact("test", "host-wg", "host.socket", "portainer-wg", map[string]any{
			"proto":        "tcp",
			"bind_address": "10.99.0.1",
			"interface":    "wg0",
			"port":         9000,
			"process":      "portainer",
			"tunnel":       "wireguard",
		}),
		// Publicly exposed Portainer on 0.0.0.0:9443 -> MUST trigger.
		core.NewFact("test", "host-pub", "host.socket", "portainer-pub", map[string]any{
			"proto":            "tcp",
			"bind_address":     "0.0.0.0",
			"port":             9443,
			"process":          "portainer",
			"firewall_allowed": true,
		}),
		// Dual-stack IPv4 + IPv6 SSH on host-pub -> MUST deduplicate to 1 finding.
		core.NewFact("test", "host-pub", "host.socket", "ssh-v4", map[string]any{
			"proto":            "tcp",
			"bind_address":     "0.0.0.0",
			"port":             22,
			"process":          "sshd",
			"firewall_allowed": true,
		}),
		core.NewFact("test", "host-pub", "host.socket", "ssh-v6", map[string]any{
			"proto":            "tcp",
			"bind_address":     "::",
			"port":             22,
			"process":          "sshd",
			"firewall_allowed": true,
		}),
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Now().UTC())

	var findings []core.Finding
	for _, r := range zerotrust.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}

	if len(findings) != 2 {
		t.Fatalf("len(findings) = %d, want 2 (1 public Portainer + 1 deduplicated public SSH): %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Asset.Host == "host-wg" {
			t.Fatalf("WireGuard-isolated Portainer triggered false positive: %+v", f)
		}
		if f.Reachability.Level != core.ReachPublicInferred {
			t.Errorf("with default ExternalView=none, expected public_inferred, got %s", f.Reachability.Level)
		}
	}
}

func TestIntegrationWithLiveFixtureCollectorAndTrapRecommender(t *testing.T) {
	fixturesRoot := filepath.Join("..", "..", "demo", "fixtures")
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	cfg.Trust = core.TrustConfig{
		GitHubUsers: []string{"alice"},
		TrustedSSHPublicKeys: []string{
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuTrustedAdminAliceKey0000000000000000001 alice@workstation",
		},
		TrustedSSHKeyFingerprints: []string{
			"SHA256:KyuuTrustedAliceEd25519KeyFingerprint000001",
		},
	}

	fc := collectors.NewFixtureCollector(&cfg)
	var facts []core.Fact

	ghCol := identity.NewGitHubKeysCollector(cfg.Trust, nil)
	ghCol.Offline = true
	ghFacts, err := ghCol.Collect(context.Background(), core.TargetConfig{ID: "global"})
	if err != nil {
		t.Fatalf("ghCol.Collect: %v", err)
	}
	facts = append(facts, ghFacts...)

	for _, hostID := range []string{"host-01", "host-02", "host-03"} {
		target := core.TargetConfig{
			ID:          hostID,
			Type:        core.TargetTypeFixture,
			FixturePath: filepath.Join(fixturesRoot, hostID),
		}
		cfg.Targets = append(cfg.Targets, target)
		hostFacts, err := fc.Collect(context.Background(), target)
		if err != nil {
			t.Fatalf("FixtureCollector(%s): %v", hostID, err)
		}
		facts = append(facts, hostFacts...)
	}

	reg := core.NewRegistry()
	_ = remediation.RegisterAll(reg)
	_ = identity.RegisterRules(reg)
	_ = secrets.RegisterRules(reg)
	_ = zerotrust.RegisterAll(reg)

	eval := core.NewEvalContext(facts, &cfg, refNow)
	var findings []core.Finding
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}
	remediation.AttachRemediations(reg, findings, facts)

	if len(findings) != 9 {
		t.Fatalf("expected 9 findings from live FixtureCollector facts, got %d: %+v", len(findings), findings)
	}

	zt := zerotrust.EvaluateZeroTrust(eval, findings)
	if zt.Summary() != "47/100 · 3/6" {
		t.Fatalf("ZeroTrust summary = %q, want 47/100 · 3/6", zt.Summary())
	}

	candidates := traps.RecommendTraps(findings, facts)
	if len(candidates) != 3 {
		t.Fatalf("RecommendTraps len = %d, want 3: %+v", len(candidates), candidates)
	}
	if candidates[0].Location != "/home/deploy_old/.env.prod.bak" || candidates[0].Host != "host-01" {
		t.Errorf("candidate[0] = %+v", candidates[0])
	}
	if candidates[1].Location != "/data/coolify/applications/acme-saas/OPS-DB-RECOVERY.md" || candidates[1].Host != "host-03" {
		t.Errorf("candidate[1] = %+v", candidates[1])
	}
	if candidates[2].Tier != core.TrapTierExternal || candidates[2].Host != "host-03" {
		t.Errorf("candidate[2] = %+v", candidates[2])
	}
}
