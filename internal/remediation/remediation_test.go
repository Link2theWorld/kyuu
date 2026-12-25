package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func TestRegisterAll(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll failed: %v", err)
	}
	// Idempotent registration check.
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("second RegisterAll failed: %v", err)
	}

	for _, tpl := range remediation.BuiltinTemplates() {
		if _, ok := reg.RemediationTemplate(tpl.ID()); !ok {
			t.Errorf("template %q is not registered", tpl.ID())
		}
	}
}

func TestUntrustedPackageName(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	malicious := core.Finding{
		RuleID: "nday.vuln_package",
		Asset:  core.Asset{Type: "package", Host: "host-01"},
		Vuln:   &core.VulnIntel{Package: "bad; rm -rf / $(whoami) `id`", FixedVersion: "2", Ecosystem: "Debian:12"},
	}
	rendered := remediation.AttachRemediations(reg, []core.Finding{malicious}, nil)[0]
	for _, cmd := range rendered.Remediation.Commands {
		if strings.ContainsAny(cmd, ";|`") || strings.Contains(cmd, "$(") {
			t.Fatalf("shell metacharacter escaped sanitization in command: %q", cmd)
		}
	}
}
