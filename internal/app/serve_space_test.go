package app

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func there(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// spaceData is a KYUU with a temp folder of its own.
func spaceData(t *testing.T) (dir string, g GlobalOptions, cfg core.Config) {
	dir = t.TempDir()
	t.Setenv("TMPDIR", filepath.Join(dir, "tmp"))
	g = GlobalOptions{ConfigPath: filepath.Join(dir, "kyuu.yaml"), Passphrase: "a passphrase", NonInteractive: true, NoLLM: true, NoColor: true, Version: "0.15.0"}
	cfg = core.DefaultConfig()
	cfg.Storage = core.StorageConfig{DBPath: filepath.Join(dir, "state", "kyuu.db"), VaultPath: filepath.Join(dir, "state", "vault.enc"), LedgerPath: filepath.Join(dir, "state", "audit_ledger.jsonl"), RetentionDays: 90}
	if err := errors.Join(core.SaveConfig(g.ConfigPath, &cfg), os.MkdirAll(filepath.Join(dir, "tmp"), 0o700), os.MkdirAll(filepath.Join(dir, "state"), 0o700)); err != nil {
		t.Fatal(err)
	}
	return dir, g, cfg
}

// A cleaning deletes what KYUU knows as left over. The keys, the ledger, a draft, the originals that Undo needs, the data from
// before a restore, the evidence and everything of somebody else stay.
func TestCleaningKeepsWhatCounts(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("another variable names the temp folder")
	}
	dir, g, cfg := spaceData(t)
	now := time.Now()
	stamp := func(days int) string { return now.UTC().AddDate(0, 0, -days).Format("20060102-150405") }
	write := func(name string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, make([]byte, 5000), 0o600)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	needed, unknown := "state/sites/shop.example/undo-"+stamp(90), "state/sites/shop.example/undo-"+stamp(60)
	goes := []string{
		write("kyuu-previous.log"), write(unknown + "/0001"), write("tmp/kyuu-inference-1/out"), write("tmp/kyuu-ai-db-2/history.db"),
	}
	stays := []string{
		write("kyuu.log"), write(needed + "/0001"), write("state/sites/shop.example/undo-" + stamp(3) + "/0001"), write("state/sites/shop.example/" + stamp(60) + "/index.html"),
		write("state/sites/shop.example/draft/page.html"), write("state/sites/shop.example/notes/0001"), write("state/sites/mine/undo-" + stamp(60) + "/0001"),
		write("state/upkeep/before-restore/20261220-101500/vault.enc"), write("state/forensics/case-1/log"), write("state/abuse/report.txt"),
		write("state/holiday.jpg"), write("tmp/kyuu-inference-new/out"), write("tmp/kyuu-demo-work-3/x"), write("tmp/other-app-4/x"),
		cfg.Storage.VaultPath, cfg.Storage.LedgerPath, cfg.Storage.DBPath, g.ConfigPath,
	}
	link := filepath.Join(dir, "tmp", "kyuu-bridge-5")
	if err := os.Symlink(filepath.Join(dir, "state"), link); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-48 * time.Hour)
	for _, name := range []string{"kyuu-inference-1/out", "kyuu-inference-1", "kyuu-ai-db-2/history.db", "kyuu-ai-db-2", "kyuu-demo-work-3/x", "kyuu-demo-work-3", "other-app-4/x", "other-app-4"} {
		if err := os.Chtimes(filepath.Join(dir, "tmp", name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	vault, err := security.OpenVault(cfg.Storage.VaultPath, g.Passphrase)
	if err == nil {
		err = vault.Set("key", "value")
	}
	st, openErr := store.Open(cfg.Storage.DBPath)
	if err := errors.Join(err, openErr); err != nil {
		t.Fatal(err)
	}
	applied, _ := json.Marshal(siteApplied{Folder: dir, Keep: filepath.Join(dir, needed), At: now})
	if err := errors.Join(st.UpdateSiteCheck(t.Context(), "shop.example", func(c *store.SiteCheck) { c.Applied = string(applied) }), st.Close()); err != nil {
		t.Fatal(err)
	}

	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})
	var use dashboard.SpaceUse
	s.get("/api/v1/upkeep/space", &use)
	if len(use.Clean) != 3 || len(use.Before) != 1 {
		t.Errorf("can be cleaned: %+v, from before a restore: %+v", use.Clean, use.Before)
	}
	if code, _, why := s.upkeep("clean", "application/json", strings.NewReader("{}")); code != http.StatusOK {
		t.Fatalf("clean = %d %s", code, why)
	}
	for _, path := range goes {
		if there(path) {
			t.Errorf("%s is still there", path)
		}
	}
	for _, path := range append(stays, link) {
		if !there(path) {
			t.Errorf("%s is gone", path)
		}
	}

	for _, id := range []string{"..", "../../sites", "20261220-101500/..", "20260101-000000"} {
		if code, _, _ := s.upkeep("clean", "application/json", jsonBody(t, map[string]string{"before": id})); code != http.StatusBadRequest {
			t.Errorf("clean %q = %d", id, code)
		}
	}
	if code, _, why := s.upkeep("clean", "application/json", strings.NewReader(`{"before":"20261220-101500"}`)); code != http.StatusOK || there(filepath.Join(dir, "state/upkeep/before-restore/20261220-101500")) || !there(stays[1]) {
		t.Errorf("the data from before a restore: %d %s", code, why)
	}
}

// Older records go only after a yes, and what the page chose holds when serve begins again with its old config.
func TestShorterRetentionAsksFirst(t *testing.T) {
	_, g, cfg := spaceData(t)
	now := time.Now().UTC()
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	facts := []core.Fact{
		{Collector: "ssh", TargetID: "web-1", Kind: "host.package", Key: "old", CollectedAt: now.AddDate(0, 0, -60)},
		{Collector: "ssh", TargetID: "web-1", Kind: "host.package", Key: "new", CollectedAt: now},
	}
	if _, err := st.UpsertFacts(t.Context(), facts); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	left := func() int {
		facts, err := st.ListFacts(t.Context(), "", "")
		if err != nil {
			t.Fatal(err)
		}
		return len(facts)
	}
	days := func() int {
		saved, err := core.LoadConfig(g.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		return saved.Storage.RetentionDays
	}
	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})
	if code, _, why := s.upkeep("retention", "application/json", strings.NewReader(`{"days":30}`)); code != http.StatusOK || left() != 2 || days() != 90 || s.upkeepNow().RetentionDays != 90 {
		t.Errorf("before the yes: %d %s, %d records, %d days", code, why, left(), days())
	}
	if code, _, _ := s.upkeep("retention", "application/json", strings.NewReader(`{"days":1,"sure":true}`)); code != http.StatusBadRequest || left() != 2 {
		t.Errorf("one day = %d, %d records", code, left())
	}
	if code, up, why := s.upkeep("retention", "application/json", strings.NewReader(`{"days":180}`)); code != http.StatusOK || up.RetentionDays != 180 || days() != 180 || left() != 2 {
		t.Errorf("longer: %d %s, %d records, %d days", code, why, left(), days())
	}
	if code, up, why := s.upkeep("retention", "application/json", strings.NewReader(`{"days":30,"sure":true}`)); code != http.StatusOK || up.RetentionDays != 30 || days() != 30 || left() != 1 {
		t.Errorf("after the yes: %d %s, %d records, %d days", code, why, left(), days())
	}

	if code, _, why := s.upkeep("retention", "application/json", strings.NewReader(`{"days":365}`)); code != http.StatusOK {
		t.Fatalf("longer = %d %s", code, why)
	}
	broken := cfg
	broken.Targets = []core.TargetConfig{demoFixtureTarget(t, "host-02")}
	broken.Storage.DBPath = filepath.Join(g.ConfigPath, "kyuu.db")
	if err := core.SaveConfig(g.ConfigPath, &broken); err != nil {
		t.Fatal(err)
	}
	s.openedAgain(2)
	if got := s.upkeepNow().RetentionDays; got != 365 {
		t.Errorf("with its old config, serve keeps records for %d days", got)
	}
}
