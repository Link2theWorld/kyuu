package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTarpitFakeConsoleConfig(t *testing.T) {
	both := []string{TarpitAcceptDecoyCredentials, TarpitAcceptWeakLogins}
	cases := []struct {
		name string
		cfg  TarpitFakeConsoleConfig
		want string // field the error names; empty for valid
	}{
		{"default", TarpitFakeConsoleConfig{}, ""},
		{"enabled without accept", TarpitFakeConsoleConfig{Enabled: true}, "tarpit.fake_console.accept"},
		{"unknown value", TarpitFakeConsoleConfig{Enabled: true, Accept: []string{"any"}}, "tarpit.fake_console.accept"},
		{"unknown value while disabled", TarpitFakeConsoleConfig{Accept: []string{"any"}}, "tarpit.fake_console.accept"},
		{"decoys without file", TarpitFakeConsoleConfig{Enabled: true, Accept: both}, "tarpit.fake_console.decoy_credentials_file"},
		{"weak only", TarpitFakeConsoleConfig{Enabled: true, Accept: both[1:]}, ""},
		{"both", TarpitFakeConsoleConfig{Enabled: true, Accept: both, DecoyCredentialsFile: "hashes"}, ""},
	}
	for _, tc := range cases {
		cfg := DefaultConfig()
		cfg.ApplyDefaults()
		cfg.Tarpit.FakeConsole = tc.cfg
		err := cfg.Validate()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if cfg := DefaultConfig(); cfg.Tarpit.FakeConsole.Enabled {
		t.Error("the fake console must be off by default")
	}

	path := filepath.Join(t.TempDir(), "kyuu.yaml")
	if err := os.WriteFile(path, []byte("llm:\n  provider: none\ntarpit:\n  fake_console:\n    enabled: true\n    accept: [weak_passwords]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadTarpitFakeConsole(path)
	if err != nil || !got.Enabled || !got.Accepts(TarpitAcceptWeakLogins) || got.Accepts(TarpitAcceptDecoyCredentials) {
		t.Errorf("loaded %+v %v", got, err)
	}
}
