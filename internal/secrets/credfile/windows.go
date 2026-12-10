package credfile

// windowsHomeExtras are Windows-only locations relative to a user profile directory,
// checked after the shared catalog by scripts/kyuu-windows-collect.ps1.
var windowsHomeExtras = []homeSpec{
	{ClassMCPConfig, ModeJSON, "AppData/Roaming/Claude/claude_desktop_config.json"},
	{ClassMCPConfig, ModeJSON, "AppData/Roaming/Code/User/mcp.json"},
	{ClassGcloudADC, ModeJSON, "AppData/Roaming/gcloud/application_default_credentials.json"},
}

// WindowsHomeCatalog returns the profile-relative catalog (class, mode, relative path) of
// the Windows collector: the shared home catalog followed by Windows-only locations.
func WindowsHomeCatalog() [][3]string {
	out := HomeCatalog()
	for _, s := range windowsHomeExtras {
		out = append(out, [3]string{s.Class, s.Mode, s.Rel})
	}
	return out
}

// GatewayFileNames returns the LLM gateway config names checked in candidate directories.
func GatewayFileNames() []string {
	return append([]string(nil), gatewayFileNames...)
}

// ParseEntry validates the fields of one "entry" record received from a host: line,
// status, value kind, key name and fingerprint.
func ParseEntry(fields []string) (Entry, bool) {
	return parseEntryFields(fields)
}

// SafeDisplay reports whether s is printable ASCII without "|" (the display filter used
// for paths and user names in collector output).
func SafeDisplay(s string) bool {
	return safeDisplay(s)
}
