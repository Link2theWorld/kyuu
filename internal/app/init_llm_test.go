package app_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestInit_LLMAPIKeyOnlyDetectsProvider(t *testing.T) {
	const claudeKey = "sk-ant-api03-InitAutoDetectTestKeyOnly0123456789abcdef"
	cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
	var stdout bytes.Buffer
	g := app.GlobalOptions{
		ConfigPath: cfgPath,
		NoColor:    true,
		Passphrase: "llm-auto-detect-pass",
		Stdout:     &stdout,
		Stderr:     &stdout,
	}
	if _, err := app.RunInit(context.Background(), g, app.InitOptions{
		NonInteractive: true,
		FixtureDirs:    []string{repoFixturesDir(t)},
		LLMAPIKey:      claudeKey,
	}); err != nil {
		t.Fatalf("RunInit with only --llm-api-key: %v", err)
	}

	cfg, err := core.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.LLM.Provider != "auto" || cfg.LLM.NoLLM || cfg.LLM.APIKeyVaultRef != "llm_api_key" {
		t.Errorf("llm config = %+v, want provider auto with the key in the vault", cfg.LLM)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read kyuu.yaml: %v", err)
	}
	if strings.Contains(string(raw), claudeKey) {
		t.Error("kyuu.yaml contains the plaintext LLM API key")
	}
}

func TestInit_LLMAPIKeyUnrecognizedFormatFails(t *testing.T) {
	g := app.GlobalOptions{
		ConfigPath: filepath.Join(t.TempDir(), "kyuu.yaml"),
		NoColor:    true,
		Passphrase: "llm-auto-detect-pass",
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
	}
	_, err := app.RunInit(context.Background(), g, app.InitOptions{
		NonInteractive: true,
		FixtureDirs:    []string{repoFixturesDir(t)},
		LLMAPIKey:      "gsk_unrecognizedProviderKey0123456789",
	})
	if err == nil || !strings.Contains(err.Error(), "cannot detect the provider") {
		t.Fatalf("RunInit err = %v, want provider detection error", err)
	}
}
