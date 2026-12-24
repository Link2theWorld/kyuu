package zerotrust

import (
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// RuleZT02SSHPasswordLogin reports an SSH server on the internet that lets somebody in who knows a password only.
const RuleZT02SSHPasswordLogin = "zt02.ssh_password_login"

func evaluateSSHPasswordLogin(eval core.EvalContext) ([]core.Finding, error) {
	hosts := remediation.Hosts(eval.Facts)
	now := evalNow(eval)
	var findings []core.Finding
	reported := map[string]bool{}
	for _, s := range collectClassifiedSockets(eval) {
		h := hosts[s.targetID]
		if h == nil || h.SSHD == nil || !isSSHSocket(s) || !s.reachability.IsPublic() || reported[s.targetID] {
			continue
		}
		accounts, known := h.PasswordLogins()
		if known && len(accounts) == 0 || !h.SSHD.AcceptsPasswords() {
			continue
		}
		reported[s.targetID] = true // sshd has the same settings on all its ports
		var names, empty []string
		for _, a := range accounts {
			names = append(names, a.Name)
			if a.EmptyPassword {
				empty = append(empty, a.Name)
			}
		}
		title, severity := fmt.Sprintf("SSH %d accepts passwords from the internet · %s", s.port, s.targetID), core.RiskHigh
		if len(empty) > 0 {
			title, severity = fmt.Sprintf("SSH %d lets %s in without a password · %s", s.port, strings.Join(empty, ", "), s.targetID), core.RiskCritical
		}
		f := core.Finding{
			RuleID:   RuleZT02SSHPasswordLogin,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "socket",
				ID:       fmt.Sprintf("%s:%s:%d", s.targetID, s.proto, s.port),
				Name:     "ssh",
				Host:     s.targetID,
				Location: fmt.Sprintf("%s:%d", s.bindAddress, s.port),
				Scope:    core.AssetScopeHost,
			},
			Reachability: s.reachability,
			Remediation:  core.RemediationPlan{TemplateID: remediation.TemplateZT02SSHKeysOnly},
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		f.SetEvidence(map[string]any{
			"zt_law": string(core.LawZT02), "service": "ssh", "port": s.port, "proto": s.proto,
			"accounts": names, "root_login": h.SSHD.RootLogin, "match_blocks": h.SSHD.MatchBlocks,
		})
		f.EnsureFingerprint(fmt.Sprintf("ssh-password:%d", s.port))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}
