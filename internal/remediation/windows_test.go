package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func TestWindowsFindingsGetPowerShellCommands(t *testing.T) {
	render := func(rule string, asset core.Asset, ev map[string]any) core.RemediationPlan {
		t.Helper()
		f := core.Finding{RuleID: rule, Asset: asset}
		if rule == "secrets.credential_file" {
			f.Remediation.TemplateID = remediation.TemplateZT01EnvTokenRotate
		}
		f.SetEvidence(ev)
		return remediation.AttachRemediations(nil, []core.Finding{f}, nil)[0].Remediation
	}

	cred := render("secrets.credential_file", core.Asset{Type: "file", Location: "C:/Users/alice/.aws/credentials"},
		map[string]any{"path": "C:/Users/alice/.aws/credentials", "home_user": "alice", "platform": "windows"})
	cmds := strings.Join(cred.Commands, "\n")
	if !strings.Contains(cmds, `icacls 'C:\Users\alice\.aws\credentials' /inheritance:r /grant:r 'alice:(R,W)'`) ||
		!strings.Contains(cmds, "RandomNumberGenerator") || strings.Contains(cmds, "chmod") || strings.Contains(cmds, "openssl") {
		t.Fatalf("windows credential file: %+v", cred)
	}

	unsafe := render("secrets.credential_file", core.Asset{Type: "file", Location: "C:/Users/o'brien/.aws/credentials"},
		map[string]any{"path": "C:/Users/o'brien/.aws/credentials", "home_user": "o'brien", "platform": "windows"})
	if strings.Contains(strings.Join(unsafe.Commands, "\n"), "icacls") || unsafe.Notes == "" {
		t.Fatalf("a path that is unsafe in PowerShell must leave only the notes: %+v", unsafe)
	}

	acct := render("identity.legacy_account_naming", core.Asset{Type: "user", Name: "svc-backup"},
		map[string]any{"username": "svc-backup", "platform": "windows"})
	if len(acct.Commands) != 1 || acct.Commands[0] != "Disable-LocalUser -Name 'svc-backup'" {
		t.Fatalf("windows legacy account: %+v", acct)
	}

	linux := render("identity.legacy_account_naming", core.Asset{Type: "user", Name: "svc-backup"}, map[string]any{"username": "svc-backup"})
	if len(linux.Commands) == 0 || !strings.Contains(linux.Commands[0], "usermod") {
		t.Fatalf("linux legacy account: %+v", linux)
	}
}
