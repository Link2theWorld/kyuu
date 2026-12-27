package app

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	// targetInitScriptName sets up the read-only account on Linux hosts, with the collector script
	// next to it.
	targetInitScriptName = "kyuu-target-init.sh"
	collectScriptName    = "kyuu-readonly-collect.sh"
	// lookScriptName is installed next to the collector and runs one look on its own.
	lookScriptName = "kyuu-look.sh"
	// enforceScriptName is the enforcement helper installed by `kyuu-target-init.sh --enforce`.
	enforceScriptName = "kyuu-enforce.sh"
	// windowsInitScriptName sets up the read-only account on Windows hosts.
	windowsInitScriptName = "kyuu-target-init.ps1"
	// windowsCollectScriptName is the Windows collector that kyuu-target-init.ps1 installs for ForceCommand.
	windowsCollectScriptName = "kyuu-windows-collect.ps1"
)

// loadEnforceScript loads scripts/kyuu-enforce.sh from KYUU_SCRIPTS_DIR, a repo checkout, or the embedded seed.
func loadEnforceScript() ([]byte, bool) { return loadScriptAsset(enforceScriptName) }

// loadScriptAsset loads scripts/<name> from KYUU_SCRIPTS_DIR, a repo checkout, or the embedded seed.
func loadScriptAsset(name string) ([]byte, bool) {
	try := func(dir string) ([]byte, bool) {
		if strings.TrimSpace(dir) == "" {
			return nil, false
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(b) == 0 {
			return nil, false
		}
		return b, true
	}
	if envDir := strings.TrimSpace(os.Getenv("KYUU_SCRIPTS_DIR")); envDir != "" {
		if b, ok := try(envDir); ok {
			return b, true
		}
	}
	for _, root := range candidateRepoRoots() {
		if b, ok := try(filepath.Join(root, "scripts")); ok {
			return b, true
		}
	}
	embedded, err := readEmbeddedFiles()
	if err != nil {
		return nil, false
	}
	b := embedded["scripts/"+name]
	return b, len(b) > 0
}
