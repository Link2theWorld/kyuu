package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// partialConfig writes a config with the readable host-01 and the missing host-02 and returns its path.
func partialConfig(t *testing.T, change func(*core.Config)) string {
	t.Helper()
	dir := t.TempDir()
	fixture, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures", "host-01"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, ".kyuu", "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, ".kyuu", "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, ".kyuu", "audit_ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "host-01", Type: core.TargetTypeFixture, FixturePath: fixture},
		{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: filepath.Join(dir, "missing")},
	}
	if change != nil {
		change(&cfg)
	}
	path := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	return path
}

// storeHost records that an audit has read the host.
func storeHost(t *testing.T, dbPath, id string) {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFacts(context.Background(), []core.Fact{core.NewFact("ssh", id, "host.meta", "meta", nil)}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

// requirePartialJSON checks that a command wrote its result to stdout, a partial_failure envelope
// to stderr, and exited 1.
func requirePartialJSON[T any](t *testing.T, code int, out, errOut, wantErr string) T {
	t.Helper()
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(errOut), &env); err != nil || env.Error.Code != "partial_failure" || !strings.Contains(env.Error.Message, wantErr) {
		t.Errorf("error output %q (%v), want partial_failure with %q", errOut, err, wantErr)
	}
	var res T
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("stdout is not a JSON result: %v\n%s", err, out)
	}
	return res
}

func TestCLI_JSONKeepsTheResultOfAPartialRun(t *testing.T) {
	config := partialConfig(t, nil)
	for _, tc := range []struct {
		args   []string
		failed []string
	}{
		{[]string{"audit", "--no-notify"}, []string{"host-02"}},
		{[]string{"egress", "--output-dir", t.TempDir()}, []string{"host-01", "host-02"}},
		{[]string{"trap", "plan", "--output-dir", t.TempDir(), "--callback-url", "https://sync.example.com"}, []string{"host-02"}},
		{[]string{"ask", "critical findings"}, []string{"host-02"}},
		{[]string{"tui"}, []string{"host-02"}},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			code, out, errOut := runCLI(t, append([]string{"--config", config, "--no-llm", "--json"}, tc.args...)...)
			res := requirePartialJSON[struct {
				FailedSources []core.SourceFailure `json:"failed_sources"`
			}](t, code, out, errOut, "target host-02: ")
			var failed []string
			for _, f := range res.FailedSources {
				failed = append(failed, f.ID)
			}
			slices.Sort(failed)
			if !slices.Equal(failed, tc.failed) {
				t.Errorf("failed_sources %q, want %q", failed, tc.failed)
			}
		})
	}
}

func TestCLI_TrapTestJSONSaysWhatWasNotTested(t *testing.T) {
	var db string
	config := partialConfig(t, func(cfg *core.Config) { db = cfg.Storage.DBPath })
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTrap(context.Background(), core.IssuedTrap{
		ID: "trap-1", TokenID: "tok-1", PluginID: traps.PluginIDFakeEnv, Tier: core.TrapTierInternal, TargetID: "host-01", Host: "host-01",
		CallbackURL: "https://canary.example.com/canary/internal/tok-1", Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "--config", config, "--json", "trap", "test")
	res := requirePartialJSON[[]traps.SelfTestResult](t, code, out, errOut, "self-test incomplete: callback hxxps[://]canary[.]example[.]com: ")
	if len(res) != 1 || res[0].NotTested == "" || res[0].DefangedURL != "hxxps[://]canary[.]example[.]com/canary/internal/tok-1" {
		t.Errorf("results: %+v", res)
	}
}

func TestCLI_WakeJSONNamesLogsThatWereNotRead(t *testing.T) {
	access, missing := filepath.Join(t.TempDir(), "access.log"), filepath.Join(t.TempDir(), "auth.log")
	line := `203.0.113.7 - - [20/Apr/2026:15:01:00 +0000] "GET /.git/config HTTP/1.1" 404 10 "-" "nuclei"` + "\n"
	if err := os.WriteFile(access, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "--config", partialConfig(t, nil), "--no-llm", "--json", "wake", "host-01", "--from-access-log", access, "--from-ssh-log", missing)
	res := requirePartialJSON[app.WakeCommandResult](t, code, out, errOut, "wake incomplete: log "+missing+": ")
	if len(res.FailedSources) != 1 || res.FailedSources[0].ID != missing || len(res.Record.Bundle.SourceIPs) != 1 {
		t.Errorf("result: %+v", res)
	}
}

func TestCLI_CINamesPathsItCouldNotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files without permission")
	}
	repo := t.TempDir()
	env := filepath.Join(repo, "prod.env")
	for _, path := range []string{env, filepath.Join(repo, "notes.txt")} {
		if err := os.WriteFile(path, []byte("text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(env, 0); err != nil {
		t.Fatal(err)
	}
	const wantErr = "ci incomplete: path prod.env: permission denied"

	code, out, errOut := runCLI(t, "--json", "ci", "--repo", repo, "--fail-on", "CRITICAL")
	res := requirePartialJSON[app.CIResult](t, code, out, errOut, wantErr)
	if g := res.Gate; g == nil || g.Passed || g.ExitCode != 1 || g.FilesScanned != 1 || len(g.FailedSources) != 1 {
		t.Errorf("result: %+v", res.Gate)
	}

	code, out, errOut = runCLI(t, "ci", "--repo", repo)
	if code != 1 || strings.Contains(out, "PASS") || !strings.Contains(out, "Source failed · path prod.env · permission denied") || !strings.Contains(errOut, wantErr) {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestCLI_IntelJSONKeepsTheFeedsThatWork(t *testing.T) {
	var cfg core.Config
	config := partialConfig(t, func(c *core.Config) { cfg = *c })
	feeds := app.StateIntelDir(&cfg)
	if err := os.MkdirAll(feeds, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(feeds, "kev_sync.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "--config", config, "--json", "intel", "status")
	status := requirePartialJSON[nday.Freshness](t, code, out, errOut, "intel status incomplete: vulnerability intelligence kev: ")
	if len(status.FailedSources) != 1 || status.Vulns == 0 {
		t.Errorf("status: %+v", status)
	}

	closed := closedURL(t)
	code, out, errOut = runCLI(t, "--config", config, "--json", "intel", "sync", "--osv-api", closed, "--kev-url", closed, "--epss-api", closed)
	report := requirePartialJSON[nday.SyncReport](t, code, out, errOut, "intel sync incomplete: vulnerability intelligence epss: ")
	if len(report.FeedErrors) != 3 || report.TotalVulns == 0 {
		t.Errorf("report: %+v", report)
	}

	// Nothing was synced or read when the directory cannot be made.
	if err := os.RemoveAll(feeds); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(feeds, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t, "--config", config, "intel", "sync", "--osv-api", closed, "--kev-url", closed, "--epss-api", closed)
	if code != 1 || out != "" || !strings.Contains(errOut, feeds) {
		t.Errorf("exit %d, output %q, error %q", code, out, errOut)
	}
}

// closedURL returns the address of a local port that nothing listens on.
func closedURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return "http://" + ln.Addr().String()
}

func TestCLI_ADCheckJSONNamesTheStageThatFailed(t *testing.T) {
	const passphrase = "ad-check-test-pass"
	closed := strings.TrimPrefix(closedURL(t), "http://")
	config := partialConfig(t, func(cfg *core.Config) {
		cfg.AD.Domains = []core.ADDomainConfig{{
			ID: "corp", LDAPURL: "ldap://" + closed, StartTLS: true, BaseDN: "DC=example,DC=com", BindDN: "svc@example.com", PasswordVaultRef: "ad_bind",
		}}
		vault, err := app.OpenVaultIfNeeded(app.GlobalOptions{Passphrase: passphrase, NoLLM: true}, cfg, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := vault.Set("ad_bind", "test-bind-value"); err != nil {
			t.Fatal(err)
		}
	})
	code, out, errOut := runCLI(t, "--config", config, "--passphrase", passphrase, "--json", "ad", "check")
	res := requirePartialJSON[[]app.ADCheckResult](t, code, out, errOut, "ad check incomplete: ad domain corp: connect: ")
	if len(res) != 1 || res[0].Bound || res[0].Endpoint != closed || res[0].Stage != "connect" || res[0].Error == "" {
		t.Errorf("results: %+v", res)
	}
}
