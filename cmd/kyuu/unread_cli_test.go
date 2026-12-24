package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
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
func requirePartialJSON(t *testing.T, code int, out, errOut, wantErr string) map[string]any {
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
	var res map[string]any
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
		{[]string{"trap", "plan", "--output-dir", t.TempDir()}, []string{"host-02"}},
		{[]string{"ask", "critical findings"}, []string{"host-02"}},
		{[]string{"tui"}, []string{"host-02"}},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			code, out, errOut := runCLI(t, append([]string{"--config", config, "--no-llm", "--json"}, tc.args...)...)
			res := requirePartialJSON(t, code, out, errOut, "target host-02: ")
			var failed []string
			sources, _ := res["failed_sources"].([]any)
			for _, src := range sources {
				failed = append(failed, src.(map[string]any)["id"].(string))
			}
			slices.Sort(failed)
			if !slices.Equal(failed, tc.failed) {
				t.Errorf("failed_sources %q, want %q", failed, tc.failed)
			}
		})
	}
}
