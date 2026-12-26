//go:build race

package containment

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

// With the race detector a program takes long to start, and a script starts the fake tools hundreds of times. They have
// one thread, so they are built without it.
func init() {
	fakeProgram = sync.OnceValues(func() (string, error) {
		dir, err := os.MkdirTemp("", "kyuu-fake-tools-")
		if err != nil {
			return "", err
		}
		forgetProgram = func() { _ = os.RemoveAll(dir) }
		path := filepath.Join(dir, "fake")
		if out, err := exec.Command("go", "test", "-c", "-o", path, ".").CombinedOutput(); err != nil {
			return "", fmt.Errorf("build the fake tools: %w: %s", err, out)
		}
		return path, nil
	})
}
