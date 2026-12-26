package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func TestWindowsFindingsGetPowerShellCommands(t *testing.T) {
	facts := []core.Fact{core.NewFact("ssh", "pc", "host.meta", "pc", map[string]any{"platform": "windows", "os_id": "windows"})}
	render := func(rule string, asset core.Asset, ev map[string]any) core.RemediationPlan {
		t.Helper()
		f := core.Finding{RuleID: rule, Asset: asset}
		f.Asset.Host = "pc"
		f.SetEvidence(ev)
		return remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
	}

	cred := render("secrets.credential_file", core.Asset{Type: "file", Location: "C:/Users/alice/.aws/credentials"},
		map[string]any{"path": "C:/Users/alice/.aws/credentials", "home_user": "alice", "platform": "windows"})
	cmds := strings.Join(cred.Commands, "\n")
	if !strings.Contains(cmds, `icacls 'C:\Users\alice\.aws\credentials' /inheritance:r /grant:r 'alice:(R,W)'`) || strings.Contains(cmds, "chmod") ||
		strings.Join(cred.Undo, "\n") != `icacls 'C:\Users\alice\.aws\credentials' /reset` || afterCodes(cred) != "undo_inherits" {
		t.Fatalf("windows credential file: %+v", cred)
	}

	unsafe := render("secrets.credential_file", core.Asset{Type: "file", Location: "C:/Users/o'brien/.aws/credentials"},
		map[string]any{"path": "C:/Users/o'brien/.aws/credentials", "home_user": "o'brien", "platform": "windows"})
	if len(unsafe.Commands) > 0 || noteCodes(unsafe) != "windows_by_hand" {
		t.Fatalf("a path that is unsafe in PowerShell must leave only the note: %+v", unsafe)
	}

	acct := remediation.AttachRemediations(nil,
		[]core.Finding{{RuleID: "identity.legacy_account_naming", Asset: core.Asset{Type: "user", Host: "web", Name: "svc-backup"}}},
		[]core.Fact{hostFact("host.meta", "web", map[string]any{"os_id": core.PlatformWindows})})[0].Remediation
	if strings.Join(acct.Commands, "\n") != "Disable-LocalUser -Name 'svc-backup'" || strings.Join(acct.Undo, "\n") != "Enable-LocalUser -Name 'svc-backup'" {
		t.Fatalf("windows legacy account: %+v", acct)
	}
}
