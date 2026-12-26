package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// readGoMod finds the modules of a go.mod and the version of Go it asks for.
func readGoMod(text string, add func(dependency, string)) error {
	dir, err := os.MkdirTemp("", "release-age")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		return err
	}
	out, err := exec.Command("go", "mod", "edit", "-json", file).Output()
	if err != nil {
		return fmt.Errorf("go mod edit: %w", err)
	}
	type module struct{ Path, Version string }
	var mod struct {
		Go, Toolchain string
		Require       []module
		Replace       []struct{ New module }
	}
	if err := json.Unmarshal(out, &mod); err != nil {
		return err
	}
	for _, m := range mod.Require {
		add(dependency{goModule, m.Path, m.Version}, "")
	}
	for _, r := range mod.Replace {
		// A replacement without a version is a folder of the repository.
		if r.New.Version != "" {
			add(dependency{goModule, r.New.Path, r.New.Version}, "")
		}
	}
	for _, version := range []string{mod.Go, strings.TrimPrefix(mod.Toolchain, "go")} {
		if version != "" {
			add(dependency{goModule, "golang.org/toolchain", "v0.0.1-go" + version + ".linux-amd64"}, "")
		}
	}
	return nil
}
