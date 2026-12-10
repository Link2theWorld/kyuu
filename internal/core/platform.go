package core

import (
	"fmt"
	"strings"
)

// Target platforms (TargetConfig.Platform). An empty value lets SSH collectors pick the
// collection script from the server identification string.
const (
	PlatformAuto    = ""
	PlatformLinux   = "linux"
	PlatformWindows = "windows"
)

// NormalizePlatform validates a target platform value and returns its canonical form.
func NormalizePlatform(raw string) (string, error) {
	switch p := strings.ToLower(strings.TrimSpace(raw)); p {
	case PlatformAuto, PlatformLinux, PlatformWindows:
		return p, nil
	default:
		return "", fmt.Errorf("core: unsupported target platform %q (use linux or windows)", SanitizeUntrustedText(raw, 40))
	}
}

// TargetPlatform returns PlatformWindows when the target's host.meta fact comes from the Windows
// collector, otherwise "".
func (e EvalContext) TargetPlatform(targetID string) string {
	for _, f := range e.TargetFacts(targetID, "host.meta") {
		if p, _ := f.Data["platform"].(string); p == PlatformWindows {
			return PlatformWindows
		}
	}
	return ""
}

// IsWindowsSSHServer reports whether an SSH server identification string comes from the
// OpenSSH server that ships with Windows (e.g. "SSH-2.0-OpenSSH_for_Windows_9.5").
func IsWindowsSSHServer(serverVersion string) bool {
	return strings.Contains(strings.ToLower(serverVersion), "openssh_for_windows")
}

// UseWindowsCollector decides whether a target is collected with the Windows script: an
// explicit platform wins, otherwise the SSH server identification string decides.
func UseWindowsCollector(platform, serverVersion string) (bool, error) {
	p, err := NormalizePlatform(platform)
	if err != nil {
		return false, err
	}
	switch p {
	case PlatformWindows:
		return true, nil
	case PlatformLinux:
		return false, nil
	}
	return IsWindowsSSHServer(serverVersion), nil
}
