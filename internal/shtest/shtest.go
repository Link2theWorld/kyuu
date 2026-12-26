// Package shtest runs parts of the collector in tests.
package shtest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Command runs a script from a file. Linux takes no more than 128 KiB in one argument, and the collector is longer.
func Command(ctx context.Context, t testing.TB, shell, script string) *exec.Cmd {
	t.Helper()
	file := filepath.Join(t.TempDir(), "script.sh")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return exec.CommandContext(ctx, shell, file)
}
