package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// linuxFixtureHost writes a Linux fixture host whose only finding is Redis open to the internet,
// so trap plan places its fallback .env at /srv/app/.env.prod.bak on it.
func linuxFixtureHost(t *testing.T, id string) core.TargetConfig {
	t.Helper()
	dir := filepath.Join(t.TempDir(), id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	out := strings.Join([]string{
		"===KYUU_META===",
		"host=" + id,
		"collected_at=2026-05-30T12:00:00Z",
		"os_id=debian",
		"os_version=12",
		"===KYUU_SECTION:passwd===",
		"root:x:0:0:root:/root:/bin/bash",
		"redis:x:112:118::/var/lib/redis:/usr/sbin/nologin",
		"===KYUU_SECTION:group===",
		"root:x:0:",
		"redis:x:118:",
		"===KYUU_SECTION:listening_sockets===",
		"tcp\tLISTEN\t0.0.0.0:6379\tredis-server\tpid=1288\tauth=none\tprotected_mode=no",
		"===KYUU_SECTION:firewall===",
		"backend=ufw status=inactive",
		"===KYUU_END===",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "collector_output.txt"), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	return core.TargetConfig{ID: id, Type: core.TargetTypeFixture, FixturePath: dir}
}

func windowsFixtureTarget(t *testing.T) core.TargetConfig {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "demo", "windows_fixtures", "win-01"))
	if err != nil {
		t.Fatal(err)
	}
	return core.TargetConfig{ID: "win-01", Type: core.TargetTypeFixture, FixturePath: dir}
}

// auditedTrapPlanConfig audits targets into a fresh config and returns it with globals writing to out.
func auditedTrapPlanConfig(t *testing.T, out io.Writer, targets ...core.TargetConfig) (core.Config, GlobalOptions) {
	t.Helper()
	cfgPath, cfg := newPartialAuditConfig(t, targets...)
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, out)
	if _, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true}); err != nil {
		t.Fatalf("audit: %v", err)
	}
	return cfg, g
}

func dirNames(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func ledgerActions(t *testing.T, path, action string) int {
	t.Helper()
	ledger, err := security.OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == action {
			n++
		}
	}
	return n
}

func storedTrapCount(t *testing.T, dbPath string) int {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	list, err := st.ListTraps(context.Background(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

// shOutsideHeredocs is a deploy.sh without the decoy content of its heredocs.
func shOutsideHeredocs(script string) string {
	var b strings.Builder
	delim := ""
	for _, line := range strings.Split(script, "\n") {
		switch {
		case delim != "":
			if line == delim {
				delim = ""
			}
		case strings.HasPrefix(line, "cat <<'"):
			delim = line[len("cat <<'"):strings.Index(line, "' > ")]
		default:
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

var networkCommandRe = regexp.MustCompile(`\b(curl|wget|nc|ncat|nmap|ssh|scp|ftp|telnet|iptables|ufw)\b`)

// Two Linux fixture hosts that are each recommended a decoy at the same path.
func TestTrapPlanOverTwoFixtureHostsWritesOneSubdirectoryPerHost(t *testing.T) {
	var out bytes.Buffer
	cfg, g := auditedTrapPlanConfig(t, &out, linuxFixtureHost(t, "web-a"), linuxFixtureHost(t, "web-b"))
	out.Reset()
	outDir := filepath.Join(t.TempDir(), "bundle")

	res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"})
	if err != nil {
		t.Fatalf("trap plan over two fixture hosts: %v\n%s", err, out.String())
	}
	bundle := res.Bundle
	if len(bundle.Hosts) != 2 || bundle.Hosts[0].ID != "web-a" || bundle.Hosts[1].ID != "web-b" {
		t.Fatalf("expected decoys on web-a and web-b, got %+v", bundle.Hosts)
	}
	text := out.String()
	if err := ui.ValidateCopy(text); err != nil {
		t.Fatalf("trap plan output: %v\n%s", err, text)
	}
	if header := fmt.Sprintf(" Trap plan · %s · 2 placements · 2 hosts\n", bundle.ID); !strings.Contains(text, header) {
		t.Fatalf("trap plan output lacks %q:\n%s", header, text)
	}

	trapsByID := make(map[string]core.IssuedTrap, len(bundle.Traps))
	for _, tr := range bundle.Traps {
		trapsByID[tr.ID] = tr
	}
	for _, h := range bundle.Hosts {
		dir := filepath.Join(outDir, h.ID)
		for _, line := range []string{
			"\n Host · " + h.ID + " · " + dir + "\n",
			"   Deploy script    " + filepath.Join(dir, "deploy.sh") + "\n",
			"\n Diff preview · " + h.ID + "\n",
		} {
			if !strings.Contains(text, line) {
				t.Fatalf("trap plan output lacks %q:\n%s", line, text)
			}
		}
		if got := dirNames(t, dir); got != "deploy.sh,diff.patch,files,rollback.sh" {
			t.Fatalf("%s holds %s", h.ID, got)
		}
		for _, name := range []string{"deploy.sh", "rollback.sh"} {
			if msg, err := exec.Command("sh", "-n", filepath.Join(dir, name)).CombinedOutput(); err != nil {
				t.Fatalf("sh -n %s/%s: %v\n%s", h.ID, name, err, msg)
			}
		}
		if m := networkCommandRe.FindString(shOutsideHeredocs(h.DeployScript) + h.RollbackScript); m != "" {
			t.Fatalf("%s scripts run %q", h.ID, m)
		}
		if len(h.TrapIDs) != 1 || len(h.Files) != 1 || h.Files[0].Path != "/srv/app/.env.prod.bak" {
			t.Fatalf("%s: %d traps, files %+v", h.ID, len(h.TrapIDs), h.Files)
		}
		if tr, ok := trapsByID[h.TrapIDs[0]]; !ok || traps.BundleHostID(tr) != h.ID || tr.TargetID != h.ID {
			t.Fatalf("trap %s listed under host %s: %+v", h.TrapIDs[0], h.ID, tr)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "files", "srv", "app", ".env.prod.bak")); err != nil || string(got) != h.Files[0].Content {
			t.Fatalf("%s/files: %v", h.ID, err)
		}
	}
	if bundle.Hosts[0].Files[0].Content == bundle.Hosts[1].Files[0].Content {
		t.Fatal("both hosts got the same decoy")
	}
	if got := dirNames(t, outDir); got != "manifest.json,web-a,web-b" {
		t.Fatalf("bundle top level holds %s", got)
	}
	if n := ledgerActions(t, cfg.Storage.LedgerPath, "trap.bundle.plan"); n != 1 {
		t.Fatalf("expected 1 trap.bundle.plan ledger entry, got %d", n)
	}
}

// The team snapshots hold findings on an AWS account, a GitHub org, a Cloudflare zone, a cluster, an IdP,
// and an east-west probe; of these targets only the Coolify fixture is a host KYUU inspected.
func TestTrapPlanPlacesDecoysOnInspectedHostsOnly(t *testing.T) {
	teamHost, err := filepath.Abs(filepath.Join("..", "..", "demo", "team_fixtures", "saas-coolify-01"))
	if err != nil {
		t.Fatal(err)
	}
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "saas-coolify-01", Type: core.TargetTypeFixture, FixturePath: teamHost})
	cfg.OfflineFacts.Paths = []string{teamSnapshotsDir(t)}
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	offHost := map[string]bool{}
	for _, f := range rep.Findings {
		if f.Asset.Host != "saas-coolify-01" {
			offHost[f.Asset.Host] = true
		}
	}
	for _, id := range []string{"aws:491028374650", "github:acme-saas", "cloudflare:acme-saas", "k3s-eu-01", "edge-01"} {
		if !offHost[id] {
			t.Fatalf("the team snapshots produced no finding on %s: %v", id, offHost)
		}
	}

	out.Reset()
	outDir := filepath.Join(t.TempDir(), "bundle")
	res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"})
	if err != nil {
		t.Fatalf("trap plan: %v\n%s", err, out.String())
	}
	if len(res.Bundle.Traps) == 0 || len(res.Bundle.Hosts) != 0 {
		t.Fatalf("expected a single-host bundle, got %d traps on %d hosts", len(res.Bundle.Traps), len(res.Bundle.Hosts))
	}
	for _, tr := range res.Bundle.Traps {
		if tr.TargetID != "saas-coolify-01" || tr.Host != "saas-coolify-01" {
			t.Fatalf("decoy placed on %s/%s", tr.TargetID, tr.Host)
		}
	}
	for _, c := range res.Candidates {
		if c.TargetID != "saas-coolify-01" {
			t.Fatalf("decoy recommended on %s", c.TargetID)
		}
	}

	// Without the fixture host the snapshots name no host, and trap plan writes nothing.
	cfgPath, cfg = newPartialAuditConfig(t)
	cfg.OfflineFacts.Paths = []string{teamSnapshotsDir(t)}
	savePartialAuditConfig(t, cfgPath, &cfg)
	out.Reset()
	g = partialAuditGlobals(cfgPath, &out)
	outDir = filepath.Join(t.TempDir(), "bundle")
	if _, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"}); err == nil ||
		err.Error() != "app: no active findings on host targets available for trap placement" {
		t.Fatalf("trap plan over cloud and org findings only: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(outDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("trap plan wrote %s: %v", outDir, err)
	}
	if n := storedTrapCount(t, cfg.Storage.DBPath); n != 0 {
		t.Fatalf("trap plan stored %d traps", n)
	}
}

func TestTrapPlanWindowsFixtureWritesPowerShellScripts(t *testing.T) {
	var out bytes.Buffer
	cfg, g := auditedTrapPlanConfig(t, &out, windowsFixtureTarget(t))
	out.Reset()
	outDir := filepath.Join(t.TempDir(), "bundle")
	res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"})
	if err != nil {
		t.Fatalf("trap plan on the Windows fixture: %v\n%s", err, out.String())
	}
	bundle := res.Bundle
	if bundle.Platform != core.PlatformWindows || len(bundle.Hosts) != 0 || len(bundle.Traps) == 0 {
		t.Fatalf("expected a single-host Windows bundle, got platform %q, %d hosts, %d traps", bundle.Platform, len(bundle.Hosts), len(bundle.Traps))
	}
	text := out.String()
	if err := ui.ValidateCopy(text); err != nil {
		t.Fatalf("trap plan output: %v\n%s", err, text)
	}
	for _, line := range []string{
		fmt.Sprintf(" Trap plan · %s · %d placements\n", bundle.ID, len(bundle.Traps)),
		"   Deploy script    " + filepath.Join(outDir, "deploy.ps1") + "\n",
		"   Rollback script  " + filepath.Join(outDir, "rollback.ps1") + "\n",
		"+++ b/C/Users/",
	} {
		if !strings.Contains(text, line) {
			t.Fatalf("trap plan output lacks %q:\n%s", line, text)
		}
	}
	if got := dirNames(t, outDir); got != "deploy.ps1,diff.patch,files,manifest.json,rollback.ps1" {
		t.Fatalf("bundle top level holds %s", got)
	}
	for name, want := range map[string]string{"deploy.ps1": bundle.DeployScript, "rollback.ps1": bundle.RollbackScript, "diff.patch": bundle.DiffPreview} {
		if got, err := os.ReadFile(filepath.Join(outDir, name)); err != nil || string(got) != want {
			t.Fatalf("%s does not match the bundle (err=%v)", name, err)
		}
	}
	if !strings.HasPrefix(bundle.DeployScript, "#Requires -Version 5.1\n") || !strings.Contains(bundle.DeployScript, "icacls $Path /inheritance:r /grant:r $Grant") {
		t.Fatalf("deploy.ps1:\n%s", bundle.DeployScript)
	}
	owners := map[string]bool{}
	for _, f := range bundle.Files {
		if !strings.HasPrefix(f.Path, `C:\`) || strings.Contains(f.Path, "/") {
			t.Fatalf("decoy at %q", f.Path)
		}
		if f.OwnerSID != "" {
			owners[f.OwnerSID] = true
			if !strings.Contains(bundle.DeployScript, "'*"+f.OwnerSID+":(R,W)'") {
				t.Fatalf("deploy.ps1 does not grant %s", f.OwnerSID)
			}
		}
		rel, err := traps.BundleFileRelPath(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(outDir, "files", filepath.FromSlash(rel))); err != nil || string(got) != f.Content {
			t.Fatalf("files/%s: %v", rel, err)
		}
	}
	// svc-backup's .env and alice's runbook: each decoy is granted to the account whose profile holds it.
	if !owners["S-1-5-21-3623811015-3361044348-30300820-1003"] || !owners["S-1-5-21-3623811015-3361044348-30300820-1001"] {
		t.Fatalf("decoy owners: %v", owners)
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	stored, err := st.ListTraps(context.Background(), "", true)
	if err != nil || len(stored) != len(bundle.Traps) {
		t.Fatalf("stored traps: %d (err=%v)", len(stored), err)
	}
	for _, tr := range stored {
		if tr.TargetID != "win-01" || tr.Host != "win-01" {
			t.Fatalf("stored trap attributed to %s/%s", tr.TargetID, tr.Host)
		}
	}
}

func TestTrapPlanLinuxAndWindowsHostsGetTheirOwnScripts(t *testing.T) {
	var out bytes.Buffer
	_, g := auditedTrapPlanConfig(t, &out, demoFixtureTarget(t, "host-01"), windowsFixtureTarget(t))
	out.Reset()
	outDir := filepath.Join(t.TempDir(), "bundle")
	res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"})
	if err != nil {
		t.Fatalf("trap plan: %v\n%s", err, out.String())
	}
	if len(res.Bundle.Hosts) != 2 {
		t.Fatalf("expected two hosts, got %+v", res.Bundle.Hosts)
	}
	if got := dirNames(t, outDir); got != "host-01,manifest.json,win-01" {
		t.Fatalf("bundle top level holds %s", got)
	}
	if got := dirNames(t, filepath.Join(outDir, "host-01")); got != "deploy.sh,diff.patch,files,rollback.sh" {
		t.Fatalf("host-01 holds %s", got)
	}
	if got := dirNames(t, filepath.Join(outDir, "win-01")); got != "deploy.ps1,diff.patch,files,rollback.ps1" {
		t.Fatalf("win-01 holds %s", got)
	}
	for _, name := range []string{"deploy.sh", "rollback.sh"} {
		if msg, err := exec.Command("sh", "-n", filepath.Join(outDir, "host-01", name)).CombinedOutput(); err != nil {
			t.Fatalf("sh -n host-01/%s: %v\n%s", name, err, msg)
		}
	}
	text := out.String()
	for _, line := range []string{
		"   Deploy script    " + filepath.Join(outDir, "host-01", "deploy.sh") + "\n",
		"   Deploy script    " + filepath.Join(outDir, "win-01", "deploy.ps1") + "\n",
	} {
		if !strings.Contains(text, line) {
			t.Fatalf("trap plan output lacks %q:\n%s", line, text)
		}
	}
	for _, h := range res.Bundle.Hosts {
		for _, f := range h.Files {
			if strings.HasPrefix(f.Path, "/") == (h.ID == "win-01") {
				t.Fatalf("%s has a decoy at %s", h.ID, f.Path)
			}
		}
	}
}

func TestTrapPlanReusesOutputDirWithoutLeftovers(t *testing.T) {
	var out bytes.Buffer
	_, twoHosts := auditedTrapPlanConfig(t, &out, linuxFixtureHost(t, "web-a"), linuxFixtureHost(t, "web-b"))
	oneCfg, oneHost := auditedTrapPlanConfig(t, &out, windowsFixtureTarget(t))
	outDir := filepath.Join(t.TempDir(), "bundle")
	plan := func(g GlobalOptions) {
		t.Helper()
		if _, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"}); err != nil {
			t.Fatalf("trap plan: %v", err)
		}
	}

	plan(oneHost)
	if err := os.WriteFile(filepath.Join(outDir, "NOTES.txt"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan(twoHosts)
	if got := dirNames(t, outDir); got != "NOTES.txt,manifest.json,web-a,web-b" {
		t.Fatalf("after a two-host plan over a single-host bundle: %s", got)
	}
	plan(oneHost)
	if got := dirNames(t, outDir); got != "NOTES.txt,deploy.ps1,diff.patch,files,manifest.json,rollback.ps1" {
		t.Fatalf("after a single-host plan over a two-host bundle: %s", got)
	}
	if got, err := os.ReadFile(filepath.Join(outDir, "NOTES.txt")); err != nil || string(got) != "mine\n" {
		t.Fatalf("NOTES.txt: %q %v", got, err)
	}

	// A directory KYUU cannot account for is refused before anything is stored.
	trapsBefore := storedTrapCount(t, oneCfg.Storage.DBPath)
	plansBefore := ledgerActions(t, oneCfg.Storage.LedgerPath, "trap.bundle.plan")
	userDir := filepath.Join(t.TempDir(), "mine")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "deploy.ps1"), []byte("Write-Output mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := RunTrapPlan(context.Background(), oneHost, TrapPlanOptions{OutputDir: userDir, CallbackURL: "https://canary.example.com"})
	if err == nil || !strings.Contains(err.Error(), "holds deploy.ps1 without a KYUU manifest.json") {
		t.Fatalf("trap plan into a user directory: %v", err)
	}
	if got := dirNames(t, userDir); got != "deploy.ps1" {
		t.Fatalf("the user directory holds %s", got)
	}
	if got, _ := os.ReadFile(filepath.Join(userDir, "deploy.ps1")); string(got) != "Write-Output mine\n" {
		t.Fatalf("deploy.ps1 changed: %q", got)
	}
	if n := storedTrapCount(t, oneCfg.Storage.DBPath); n != trapsBefore {
		t.Fatalf("a refused plan stored %d traps", n-trapsBefore)
	}
	if n := ledgerActions(t, oneCfg.Storage.LedgerPath, "trap.bundle.plan"); n != plansBefore {
		t.Fatalf("a refused plan appended %d ledger entries", n-plansBefore)
	}
}

func TestTrapPlanCountsOnePlacement(t *testing.T) {
	for n, want := range map[int]string{0: "0 placements", 1: "1 placement", 2: "2 placements"} {
		if got := placementCount(n); got != want {
			t.Errorf("placementCount(%d) = %q, want %q", n, got, want)
		}
	}
	var out bytes.Buffer
	_, g := auditedTrapPlanConfig(t, &out, linuxFixtureHost(t, "web-a"))
	out.Reset()
	res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: filepath.Join(t.TempDir(), "bundle"), CallbackURL: "https://canary.example.com"})
	if err != nil {
		t.Fatalf("trap plan: %v", err)
	}
	if len(res.Bundle.Traps) != 1 {
		t.Fatalf("expected one placement, got %d", len(res.Bundle.Traps))
	}
	if header := fmt.Sprintf(" Trap plan · %s · 1 placement\n\n", res.Bundle.ID); !strings.Contains(out.String(), header) {
		t.Fatalf("trap plan output lacks %q:\n%s", header, out.String())
	}
}

func TestTrapPlacementLineSanitizesHost(t *testing.T) {
	var out bytes.Buffer
	printTrapPlacement(&out, 1, core.IssuedTrap{
		Tier: core.TrapTierInternal, PluginID: traps.PluginIDFakeEnv, Host: "web-a!!", Location: "/srv/app/.env.prod.bak",
		DefangedURL: "hxxps[://]canary[.]example[.]com/canary/internal/tok",
	})
	if err := ui.ValidateCopy(out.String()); err != nil {
		t.Fatalf("placement line: %v\n%s", err, out.String())
	}
	if !strings.HasPrefix(out.String(), " 1. internal  trap.fake_env       web-a     /srv/app/.env.prod.bak\n") {
		t.Fatalf("placement line:\n%s", out.String())
	}
}
