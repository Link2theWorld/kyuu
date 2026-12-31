package nday_test

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

type goldenManifest struct {
	ReferenceTime string `json:"reference_time"`
	Hosts         []struct {
		ID         string `json:"id"`
		PublicIP   string `json:"public_ip"`
		FixtureDir string `json:"fixture_dir"`
	} `json:"hosts"`
	ExpectedFindings []struct {
		GoldenID         string  `json:"golden_id"`
		Rank             int     `json:"rank"`
		PushedInTop5     bool    `json:"pushed_in_top5"`
		Module           string  `json:"module"`
		RuleID           string  `json:"rule_id"`
		Severity         string  `json:"severity"`
		Host             string  `json:"host"`
		AssetID          string  `json:"asset_id"`
		AssetScope       string  `json:"asset_scope"`
		Title            string  `json:"title"`
		CVE              string  `json:"cve"`
		KEV              bool    `json:"kev"`
		Reachability     string  `json:"reachability"`
		EPSS             float64 `json:"epss"`
		Impact           string  `json:"impact"`
		CVSS             float64 `json:"cvss"`
		Package          string  `json:"package"`
		InstalledVersion string  `json:"installed_version"`
		FixedVersion     string  `json:"fixed_version"`
	} `json:"expected_findings"`
	NegativeAssertions []struct {
		ID                   string   `json:"id"`
		Host                 string   `json:"host"`
		Target               string   `json:"target"`
		MustNotTrigger       []string `json:"must_not_trigger"`
		ExpectedReachability string   `json:"expected_reachability"`
	} `json:"negative_assertions"`
}

func loadGoldenManifest(t *testing.T) goldenManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "demo", "fixtures", "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var m goldenManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode manifest.json: %v", err)
	}
	return m
}

func collectThreeHostFixtures(t *testing.T, cfg *core.Config) []core.Fact {
	t.Helper()
	root := repoRoot(t)
	reg := core.NewRegistry()
	if err := collectors.RegisterAll(reg, collectors.WithConfig(cfg)); err != nil {
		t.Fatalf("collectors.RegisterAll: %v", err)
	}

	var allFacts []core.Fact
	for _, hostID := range []string{"host-01", "host-02", "host-03"} {
		facts, err := collectors.CollectTarget(context.Background(), reg, core.TargetConfig{
			ID:          hostID,
			Type:        core.TargetTypeFixture,
			FixturePath: filepath.Join(root, "demo", "fixtures", hostID),
		})
		if err != nil {
			t.Fatalf("collect %s: %v", hostID, err)
		}
		allFacts = append(allFacts, facts...)
	}
	return allFacts
}

func TestNday_GoldenManifestParityAndNegativeAssertions(t *testing.T) {
	root := repoRoot(t)
	manifest := loadGoldenManifest(t)
	refTime, err := time.Parse(time.RFC3339, manifest.ReferenceTime)
	if err != nil {
		t.Fatalf("parse reference_time: %v", err)
	}

	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	cfg.Storage.IntelDir = filepath.Join(root, "demo", "intel")

	facts := collectThreeHostFixtures(t, &cfg)
	eval := core.NewEvalContext(facts, &cfg, refTime)

	db, err := nday.LoadIntelDB(cfg.Storage.IntelDir)
	if err != nil {
		t.Fatalf("LoadIntelDB: %v", err)
	}

	reg := core.NewRegistry()
	if err := nday.RegisterAll(reg, db); err != nil {
		t.Fatalf("nday.RegisterAll: %v", err)
	}

	var gotFindings []core.Finding
	for _, rule := range reg.Rules() {
		f, rErr := rule.Evaluate(context.Background(), eval)
		if rErr != nil {
			t.Fatalf("rule %s failed: %v", rule.ID(), rErr)
		}
		gotFindings = append(gotFindings, f...)
	}
	ranked := core.RankFindings(gotFindings)

	// Extract expected module-1-nday golden findings in manifest priority order.
	var wantNday []struct {
		GoldenID         string
		RuleID           string
		Severity         string
		Host             string
		AssetID          string
		AssetScope       string
		Title            string
		CVE              string
		KEV              bool
		Reachability     string
		EPSS             float64
		Impact           string
		CVSS             float64
		Package          string
		InstalledVersion string
		FixedVersion     string
	}
	for _, exp := range manifest.ExpectedFindings {
		if exp.Module == nday.ModuleName {
			wantNday = append(wantNday, struct {
				GoldenID         string
				RuleID           string
				Severity         string
				Host             string
				AssetID          string
				AssetScope       string
				Title            string
				CVE              string
				KEV              bool
				Reachability     string
				EPSS             float64
				Impact           string
				CVSS             float64
				Package          string
				InstalledVersion string
				FixedVersion     string
			}{
				GoldenID:         exp.GoldenID,
				RuleID:           exp.RuleID,
				Severity:         exp.Severity,
				Host:             exp.Host,
				AssetID:          exp.AssetID,
				AssetScope:       exp.AssetScope,
				Title:            exp.Title,
				CVE:              exp.CVE,
				KEV:              exp.KEV,
				Reachability:     exp.Reachability,
				EPSS:             exp.EPSS,
				Impact:           exp.Impact,
				CVSS:             exp.CVSS,
				Package:          exp.Package,
				InstalledVersion: exp.InstalledVersion,
				FixedVersion:     exp.FixedVersion,
			})
		}
	}

	if len(ranked) != len(wantNday) {
		t.Fatalf("expected exactly %d module-1-nday findings, got %d: %+v", len(wantNday), len(ranked), ranked)
	}

	for i, want := range wantNday {
		got := ranked[i]
		if got.Module != nday.ModuleName {
			t.Errorf("[%s] module = %q, want %q", want.GoldenID, got.Module, nday.ModuleName)
		}
		if got.RuleID != want.RuleID {
			t.Errorf("[%s] rule_id = %q, want %q", want.GoldenID, got.RuleID, want.RuleID)
		}
		if string(got.Severity) != want.Severity {
			t.Errorf("[%s] severity = %q, want %q", want.GoldenID, got.Severity, want.Severity)
		}
		if got.Asset.Host != want.Host {
			t.Errorf("[%s] host = %q, want %q", want.GoldenID, got.Asset.Host, want.Host)
		}
		if got.Asset.ID != want.AssetID {
			t.Errorf("[%s] asset_id = %q, want %q", want.GoldenID, got.Asset.ID, want.AssetID)
		}
		if string(got.Asset.Scope) != want.AssetScope {
			t.Errorf("[%s] asset_scope = %q, want %q", want.GoldenID, got.Asset.Scope, want.AssetScope)
		}
		if got.Title != want.Title {
			t.Errorf("[%s] title = %q, want %q", want.GoldenID, got.Title, want.Title)
		}
		if got.Vuln == nil {
			t.Fatalf("[%s] Vuln is nil", want.GoldenID)
		}
		if got.Vuln.CVE != want.CVE {
			t.Errorf("[%s] cve = %q, want %q", want.GoldenID, got.Vuln.CVE, want.CVE)
		}
		if got.IsKEV() != want.KEV {
			t.Errorf("[%s] kev = %v, want %v", want.GoldenID, got.IsKEV(), want.KEV)
		}
		if string(got.Reachability.Level) != want.Reachability {
			t.Errorf("[%s] reachability = %q, want %q", want.GoldenID, got.Reachability.Level, want.Reachability)
		}
		if math.Abs(got.EPSSScore()-want.EPSS) > 1e-6 {
			t.Errorf("[%s] epss = %.4f, want %.4f", want.GoldenID, got.EPSSScore(), want.EPSS)
		}
		if string(got.EffectiveImpact()) != want.Impact {
			t.Errorf("[%s] impact = %q, want %q", want.GoldenID, got.EffectiveImpact(), want.Impact)
		}
		if math.Abs(got.CVSSScore()-want.CVSS) > 1e-6 {
			t.Errorf("[%s] cvss = %.1f, want %.1f", want.GoldenID, got.CVSSScore(), want.CVSS)
		}
		if want.Package != "" && got.Vuln.Package != want.Package {
			t.Errorf("[%s] package = %q, want %q", want.GoldenID, got.Vuln.Package, want.Package)
		}
		if want.InstalledVersion != "" && got.Vuln.InstalledVersion != want.InstalledVersion {
			t.Errorf("[%s] installed_version = %q, want %q", want.GoldenID, got.Vuln.InstalledVersion, want.InstalledVersion)
		}
		if want.FixedVersion != "" && got.Vuln.FixedVersion != want.FixedVersion {
			t.Errorf("[%s] fixed_version = %q, want %q", want.GoldenID, got.Vuln.FixedVersion, want.FixedVersion)
		}

		// Component, copy, and evidence validation checks
		if len([]rune(got.Title)) > 72 {
			t.Errorf("[%s] title exceeds 72 chars: %q", want.GoldenID, got.Title)
		}
		if strings.Contains(got.Title, "!") || strings.Contains(got.Explanation, "!") || strings.Contains(got.Remediation.Notes, "!") {
			t.Errorf("[%s] violation: exclamation mark found in finding text", want.GoldenID)
		}
		if err := core.ValidateEvidence(got.Evidence); err != nil {
			t.Errorf("[%s] ValidateEvidence failed: %v", want.GoldenID, err)
		}
		if got.Remediation.TemplateID == "" || got.Remediation.Params["fixed_version"] != got.Vuln.FixedVersion {
			t.Errorf("[%s] missing RemediationPlan: %+v", want.GoldenID, got.Remediation)
		}
		if len(got.ShortID()) != 8 {
			t.Errorf("[%s] expected 8-char ShortID, got %q", want.GoldenID, got.ShortID())
		}
	}

	// Verify Negative Assertions neg-02 & neg-03 (zero false positives on Debian/Ubuntu backports).
	for _, f := range ranked {
		if f.Vuln != nil && (f.Vuln.CVE == "CVE-2024-6387" || f.Vuln.CVE == "CVE-2023-44487") {
			t.Fatalf("backport false positive triggered: %s (%s)", f.Title, f.Vuln.CVE)
		}
	}

	// Directly confirm InspectPackage marks neg-02 and neg-03 as DistroBackported=true, while older revisions trigger!
	activeSSH, suppressedSSH := db.InspectPackage(nday.Package{Ecosystem: "Debian:12", Name: "openssh-server", Source: "openssh", Version: "1:9.2p1-2+deb12u3"})
	if len(activeSSH) != 0 || len(suppressedSSH) != 1 || !suppressedSSH[0].DistroBackported || suppressedSSH[0].CVE != "CVE-2024-6387" {
		t.Fatalf("expected CVE-2024-6387 to be suppressed by Debian:12 backport, got active=%+v suppressed=%+v", activeSSH, suppressedSSH)
	}
	unpatchedSSH := db.MatchPackage(nday.Package{Ecosystem: "Debian:12", Name: "openssh-server", Source: "openssh", Version: "1:9.2p1-2+deb12u2"})
	if len(unpatchedSSH) != 1 || unpatchedSSH[0].CVE != "CVE-2024-6387" {
		t.Fatalf("expected unpatched 1:9.2p1-2+deb12u2 to trigger CVE-2024-6387, got %+v", unpatchedSSH)
	}

	activeNginx, suppressedNginx := db.InspectPackage(nday.Package{Ecosystem: "Debian:12", Name: "nginx", Source: "nginx", Version: "1.22.1-9+deb12u1"})
	if len(activeNginx) != 0 || len(suppressedNginx) != 1 || !suppressedNginx[0].DistroBackported || suppressedNginx[0].CVE != "CVE-2023-44487" {
		t.Fatalf("expected CVE-2023-44487 to be suppressed by Debian:12 backport, got active=%+v suppressed=%+v", activeNginx, suppressedNginx)
	}
	unpatchedNginx := db.MatchPackage(nday.Package{Ecosystem: "Debian:12", Name: "nginx", Source: "nginx", Version: "1.22.1-9"})
	if len(unpatchedNginx) != 1 || unpatchedNginx[0].CVE != "CVE-2023-44487" || !unpatchedNginx[0].KEV {
		t.Fatalf("expected unpatched nginx 1.22.1-9 to trigger KEV CVE-2023-44487, got %+v", unpatchedNginx)
	}

	// Verify neg-01 (Grafana on tailscale0 -> internal_only) and neg-05 (Coolify on 127.0.0.1:8000 behind cloudflared -> local_only).
	for _, sf := range eval.TargetFacts("host-02", collectors.FactHostSocket) {
		if sf.Data["port"] == 3000 {
			r := nday.ClassifySocketReachability("host-02", sf, eval)
			if r.Level != core.ReachInternalOnly {
				t.Errorf("neg-01 failed: Grafana on tailscale0 classified as %q, want internal_only", r.Level)
			}
		}
	}
	for _, sf := range eval.TargetFacts("host-03", collectors.FactHostSocket) {
		if sf.Data["port"] == 8000 {
			r := nday.ClassifySocketReachability("host-03", sf, eval)
			if r.Level != core.ReachLocalOnly {
				t.Errorf("neg-05 failed: Coolify behind cloudflared classified as %q, want local_only", r.Level)
			}
		}
	}
}

func TestNday_ExternalViewDisabledDowngradesToPublicInferred(t *testing.T) {
	defaultCfg := core.DefaultConfig() // ExternalViewNone
	facts := collectThreeHostFixtures(t, &defaultCfg)
	eval := core.NewEvalContext(facts, &defaultCfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

	reg := core.NewRegistry()
	if err := nday.RegisterAll(reg, nil); err != nil {
		t.Fatalf("nday.RegisterAll: %v", err)
	}

	var findings []core.Finding
	for _, r := range reg.Rules() {
		f, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("evaluate %s: %v", r.ID(), err)
		}
		findings = append(findings, f...)
	}
	ranked := core.RankFindings(findings)
	if len(ranked) != 6 {
		t.Fatalf("expected 6 findings, got %d", len(ranked))
	}
	if ranked[0].RuleID != nday.RuleKEVReachableID {
		t.Fatalf("expected KEV Jenkins finding at rank 1, got %s", ranked[0].RuleID)
	}
	if ranked[0].Reachability.Level != core.ReachPublicInferred || ranked[0].Reachability.Verified {
		t.Fatalf("expected public_inferred (Verified=false) when ExternalView=none, got %+v", ranked[0].Reachability)
	}
	pushed := core.SelectTopPushFindingsWithLimit(ranked, 1)
	if len(pushed) == 0 || !pushed[0].IsPublicKEV() {
		t.Fatalf("expected KEV + public_inferred to remain push-eligible")
	}
}

func TestVersionComparators(t *testing.T) {
	dpkgCases := []struct {
		a, b string
		want int
	}{
		{"1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3", 0},
		{"1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", -1},
		{"1:9.2p1-2+deb12u4", "1:9.2p1-2+deb12u3", 1},
		{"1:9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu13.3", 1},
		{"1.22.1-9+deb12u1", "1.22.1-9+deb12u1", 0},
		{"15.5-0+deb12u1", "15.6-0+deb12u1", -1},
		{"7.88.1-10+deb12u4", "7.88.1-10+deb12u6", -1},
		{"5:27.3.1-1~ubuntu.24.04~noble", "5:27.3.1-1", -1},
		{"2:1.0-1", "1:9.9-9", 1},
	}
	for _, tc := range dpkgCases {
		if got := nday.CompareDpkgVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareDpkgVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	semverCases := []struct {
		a, b string
		want int
	}{
		{"v0.17.0", "0.23.0", -1},
		{"v0.23.0", "0.23.0", 0},
		{"7.3.8", "7.5.2", -1},
		{"1.5.1", "1.6.0", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"2.441", "2.442", -1},
	}
	for _, tc := range semverCases {
		if got := nday.CompareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// Each is newer than the one before it.
	composer := []string{"2.4.8-alpha1", "2.4.8-beta2", "2.4.8-RC1", "v2.4.8", "2.4.8-p1", "2.4.8-p5", "2.4.8-p10", "2.4.9", "2.4.10"}
	for i, a := range composer {
		for j, b := range composer {
			if got := nday.CompareEcosystemVersions("Packagist", "ECOSYSTEM", a, b); got != cmp.Compare(i, j) {
				t.Errorf("Composer: %s and %s = %d", a, b, got)
			}
		}
	}
	if nday.CompareEcosystemVersions("Packagist", "ECOSYSTEM", "8.1.0", "8.1.0.0") != 0 {
		t.Error("Composer: 8.1.0 is not 8.1.0.0")
	}

	apkCases := []struct {
		a, b string
		want int
	}{
		{"1.36.1_rc1-r0", "1.36.1-r0", -1},
		{"1.36.1-r1", "1.36.1-r2", -1},
		{"1.36.1_p1-r0", "1.36.1-r0", 1},
	}
	for _, tc := range apkCases {
		if got := nday.CompareApkVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareApkVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestReachability_ProxyFirewallAndDockerCombinations(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe

	// Loopback backend service fronted by a public reverse proxy on verified port 443 -> public_verified.
	facts := []core.Fact{
		core.NewFact("test", "host-x", collectors.FactHostSocket, "tcp:127.0.0.1:9000:app", map[string]any{
			"proto":        "tcp",
			"bind_address": "127.0.0.1",
			"port":         9000,
			"process":      "app",
			"package":      "app",
		}),
		core.NewFact("test", "host-x", collectors.FactHostProxyRoute, "caddy:1", map[string]any{
			"proxy_kind": "caddy",
			"host":       "app.example.com",
			"path":       "/*",
			"upstream":   "http://127.0.0.1:9000",
			"public":     true,
		}),
		core.NewFact("test", "host-x", collectors.FactExternalExposure, "probe:host-x", map[string]any{
			"public_ip":  "203.0.113.99",
			"source":     "external_probe",
			"open_ports": []int{443},
		}),
		core.NewFact("test", "host-x", collectors.FactHostSocket, "tcp:0.0.0.0:9090:metrics", map[string]any{
			"proto":            "tcp",
			"bind_address":     "0.0.0.0",
			"port":             9090,
			"process":          "metrics",
			"firewall_allowed": false,
		}),
		core.NewFact("test", "host-x", collectors.FactContainerRuntime, "web-container", map[string]any{
			"name":  "web-container",
			"image": "web-container:1.0",
			"ports": []string{"0.0.0.0:443->8443/tcp"},
		}),
		core.NewFact("test", "host-x", collectors.FactHostPackage, "dpkg:web-container:1.0", map[string]any{
			"name":    "web-container",
			"version": "1.0",
			"running": true,
		}),
	}

	eval := core.NewEvalContext(facts, &cfg, time.Now().UTC())
	rLoopProxy := nday.ClassifySocketReachability("host-x", facts[0], eval)
	if rLoopProxy.Level != core.ReachPublicVerified {
		t.Errorf("expected loopback behind verified public proxy to be public_verified, got %+v", rLoopProxy)
	}

	rBlockedFW := nday.ClassifySocketReachability("host-x", facts[3], eval)
	if rBlockedFW.Level != core.ReachInternalOnly {
		t.Errorf("expected wildcard blocked by host firewall to be internal_only, got %+v", rBlockedFW)
	}

	rDockerPkg, _ := nday.ClassifyPackageReachability("host-x", facts[5], eval)
	if rDockerPkg.Level != core.ReachPublicVerified {
		t.Errorf("expected docker-mapped package on verified 443 to be public_verified, got %+v", rDockerPkg)
	}
}

func TestIntelDB_IncrementalHTTPSyncWithETag(t *testing.T) {
	root := repoRoot(t)
	tmpIntel := t.TempDir()
	for _, fn := range []string{"osv_seed.json", "kev_seed.json", "epss_seed.json"} {
		src, err := os.ReadFile(filepath.Join(root, "demo", "intel", fn))
		if err != nil {
			t.Fatalf("read %s: %v", fn, err)
		}
		if err := os.WriteFile(filepath.Join(tmpIntel, fn), src, 0o600); err != nil {
			t.Fatalf("write %s: %v", fn, err)
		}
	}

	db, err := nday.LoadIntelDB(tmpIntel)
	if err != nil {
		t.Fatalf("LoadIntelDB: %v", err)
	}

	var notModifiedHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v2-etag"` {
			atomic.AddInt32(&notModifiedHits, 1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v2-etag"`)
		_, _ = io.WriteString(w, `{
			"schema_version":"1.6.0",
			"vulnerabilities":[{
				"id":"PYSEC-2024-9999",
				"aliases":["CVE-2024-99999"],
				"affected":[{
					"package":{"ecosystem":"PyPI","name":"demo-pkg"},
					"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]
				}],
				"database_specific":{"cve":"CVE-2024-99999","cvss_score":8.8,"impact":"service_compromise"}
			}]
		}`)
	}))
	defer srv.Close()

	if err := db.SyncHTTP(context.Background(), nday.SyncOptions{OSVURL: srv.URL}); err != nil {
		t.Fatalf("first SyncHTTP: %v", err)
	}
	matches := db.MatchPackage(nday.Package{Ecosystem: "PyPI", Name: "demo_pkg", Version: "1.4.0"})
	if len(matches) != 1 || matches[0].CVE != "CVE-2024-99999" {
		t.Fatalf("expected synced PyPI vulnerability match, got %+v", matches)
	}

	// Second sync must send If-None-Match and short-circuit on 304 Not Modified.
	if err := db.SyncHTTP(context.Background(), nday.SyncOptions{OSVURL: srv.URL}); err != nil {
		t.Fatalf("second SyncHTTP: %v", err)
	}
	if atomic.LoadInt32(&notModifiedHits) != 1 {
		t.Fatalf("expected 304 Not Modified hit using cached ETag, got %d", atomic.LoadInt32(&notModifiedHits))
	}
}

func TestCrossModule_AllGoldenFindingsParity(t *testing.T) {
	root := repoRoot(t)
	manifest := loadGoldenManifest(t)
	refTime, err := time.Parse(time.RFC3339, manifest.ReferenceTime)
	if err != nil {
		t.Fatalf("parse reference_time: %v", err)
	}

	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	cfg.Storage.IntelDir = filepath.Join(root, "demo", "intel")
	cfg.Trust = core.TrustConfig{
		GitHubUsers:               []string{"alice"},
		TrustedSSHKeyFingerprints: []string{"SHA256:KyuuTrustedAliceEd25519KeyFingerprint000001"},
		TrustedSSHPublicKeys:      []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuTrustedAdminAliceKey0000000000000000001 alice@workstation"},
	}

	facts := collectThreeHostFixtures(t, &cfg)
	ghCol := identity.NewGitHubKeysCollector(cfg.Trust, nil)
	ghCol.Offline = true
	trustFacts, err := ghCol.Collect(context.Background(), core.TargetConfig{ID: "global"})
	if err != nil {
		t.Fatalf("GitHubKeysCollector: %v", err)
	}
	facts = append(facts, trustFacts...)

	reg := core.NewRegistry()
	if err := nday.RegisterAll(reg, nil); err != nil {
		t.Fatalf("nday.RegisterAll: %v", err)
	}
	if err := identity.RegisterRules(reg); err != nil {
		t.Fatalf("identity.RegisterRules: %v", err)
	}
	if err := secrets.RegisterRules(reg); err != nil {
		t.Fatalf("secrets.RegisterRules: %v", err)
	}
	if err := zerotrust.RegisterAll(reg); err != nil {
		t.Fatalf("zerotrust.RegisterAll: %v", err)
	}
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("remediation.RegisterAll: %v", err)
	}

	eval := core.NewEvalContext(facts, &cfg, refTime)
	var allFindings []core.Finding
	for _, r := range reg.Rules() {
		f, rErr := r.Evaluate(context.Background(), eval)
		if rErr != nil {
			t.Fatalf("rule %s failed: %v", r.ID(), rErr)
		}
		allFindings = append(allFindings, f...)
	}
	allFindings = remediation.AttachRemediations(reg, allFindings, nil)
	ranked := core.RankFindings(allFindings)

	if len(ranked) != len(manifest.ExpectedFindings) {
		for i, f := range ranked {
			t.Logf("got[%d]: rule=%s asset=%s title=%q reach=%s", i+1, f.RuleID, f.Asset.ID, f.Title, f.Reachability.Level)
		}
		t.Fatalf("expected %d total golden findings, got %d", len(manifest.ExpectedFindings), len(ranked))
	}

	for i, exp := range manifest.ExpectedFindings {
		got := ranked[i]
		if exp.Rank != i+1 {
			t.Fatalf("manifest rank mismatch at index %d: %d", i, exp.Rank)
		}
		if got.RuleID != exp.RuleID || got.Asset.ID != exp.AssetID || got.Title != exp.Title || string(got.Severity) != exp.Severity || string(got.Reachability.Level) != exp.Reachability {
			t.Errorf("rank %d (%s) mismatch:\n  got:  rule=%s sev=%s reach=%s asset=%s title=%q\n  want: rule=%s sev=%s reach=%s asset=%s title=%q",
				exp.Rank, exp.GoldenID,
				got.RuleID, got.Severity, got.Reachability.Level, got.Asset.ID, got.Title,
				exp.RuleID, exp.Severity, exp.Reachability, exp.AssetID, exp.Title,
			)
		}
		if err := core.ValidateEvidence(got.Evidence); err != nil {
			t.Errorf("rank %d (%s) ValidateEvidence failed: %v", exp.Rank, exp.GoldenID, err)
		}
	}

	pushed := core.SelectTopPushFindings(ranked)
	if len(pushed) != 5 {
		t.Fatalf("expected 5 pushed findings, got %d", len(pushed))
	}
	for i := 0; i < 5; i++ {
		if pushed[i].Asset.ID != manifest.ExpectedFindings[i].AssetID {
			t.Errorf("pushed[%d] asset = %s, want %s", i, pushed[i].Asset.ID, manifest.ExpectedFindings[i].AssetID)
		}
	}

	zt := zerotrust.EvaluateZeroTrust(eval, ranked)
	if zt.Summary() != "47/100 · 3/6" {
		t.Errorf("ZeroTrustScore.Summary() = %q, want %q", zt.Summary(), "47/100 · 3/6")
	}
}
