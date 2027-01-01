package llm

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The command that npm installs starts the real program, which lives on without it and keeps the output open.
func TestAHangingCLIHoldsUpNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	path := filepath.Join(t.TempDir(), "cli")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nsleep 30 &\nwait\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, ask := range map[string]func(context.Context) error{
		"agy models":     func(ctx context.Context) error { _, err := agyModels(ctx, path); return err },
		"codex features": func(ctx context.Context) error { _, err := codexLimits(ctx, path); return err },
		"claude": func(ctx context.Context) error {
			_, err := (&cliClient{provider: ProviderClaudeCode, path: path}).Complete(ctx, CompletionRequest{UserPrompt: "Hello"})
			return err
		},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second) // enough for the script to start the other one
		began := time.Now()
		if err := ask(ctx); err == nil || time.Since(began) > 10*time.Second {
			t.Errorf("%s: %v after %v", name, err, time.Since(began))
		}
		cancel()
	}
}
