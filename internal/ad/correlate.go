package ad

import (
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Host fact kinds read by the correlation rule (emitted by the host collectors).
const (
	hostAuthorizedKeyKind = "host.authorized_key"
)

// genericHostAccounts are shared local account names that never identify one person.
var genericHostAccounts = map[string]bool{
	"root": true, "admin": true, "administrator": true, "ubuntu": true, "debian": true, "centos": true,
	"ec2-user": true, "azureuser": true, "deploy": true, "deployer": true, "git": true, "www-data": true,
	"nobody": true, "kyuu-ro": true, "user": true, "test": true, "guest": true, "backup": true,
	"ansible": true, "jenkins": true, "postgres": true, "mysql": true, "oracle": true, "docker": true,
	"service": true, "svc": true, "ops": true, "dev": true,
}

type disabledMatch struct {
	user   userView
	reason string
}

// evalDisabledAccountSSHKey links disabled AD accounts to SSH keys still authorized on Linux hosts.
// A key matches when the local account name equals the sAMAccountName, or when a whitespace-separated
// token of the key comment equals the UPN or name@domain. Built-in, critical, and shared names are
// ignored.
func evalDisabledAccountSSHKey(eval core.EvalContext) []core.Finding {
	byName := make(map[string][]userView)
	byEmail := make(map[string][]userView)
	for _, u := range usersOf(eval) {
		if u.enabled || u.critical || u.rid < firstNonBuiltinAccountRID || !u.interactiveUser() {
			continue
		}
		name := strings.ToLower(u.name)
		if len(name) >= 3 && !genericHostAccounts[name] && safeNamePattern.MatchString(name) {
			byName[name] = append(byName[name], u)
		}
		if u.upn != "" && strings.Contains(u.upn, "@") {
			byEmail[u.upn] = append(byEmail[u.upn], u)
		}
		if u.dom.dns != "" && safeNamePattern.MatchString(name) {
			alias := name + "@" + u.dom.dns
			if alias != u.upn {
				byEmail[alias] = append(byEmail[alias], u)
			}
		}
	}
	if len(byName) == 0 && len(byEmail) == 0 {
		return nil
	}

	now := evalNow(eval)
	seen := make(map[string]bool)
	var out []core.Finding
	for _, ak := range eval.FactsOfKind(hostAuthorizedKeyKind) {
		if ak.TargetID == "" {
			continue
		}
		hostUser := cleanText(fstr(ak.Data, "username"), maxNameLen)
		fp := cleanText(fstr(ak.Data, "fingerprint"), 128)
		comment := fstr(ak.Data, "comment")
		if pub := fstr(ak.Data, "public_key"); pub != "" && (fp == "" || comment == "") {
			if parsed, err := identity.ParseSSHPublicKey(pub); err == nil {
				if fp == "" {
					fp = cleanText(parsed.Fingerprint, 128)
				}
				if comment == "" {
					comment = parsed.Comment
				}
			}
		}
		var matches []disabledMatch
		for _, u := range byName[strings.ToLower(hostUser)] {
			matches = append(matches, disabledMatch{user: u, reason: "account_name"})
		}
		for _, tok := range strings.Fields(strings.ToLower(comment)) {
			for _, u := range byEmail[strings.Trim(tok, "<>()[],;\"'")] {
				matches = append(matches, disabledMatch{user: u, reason: "key_comment"})
			}
		}
		for _, m := range matches {
			dedup := ak.TargetID + "|" + hostUser + "|" + fp + "|" + m.user.sid
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			out = append(out, disabledKeyFinding(m, ak, hostUser, fp, now))
		}
	}
	return out
}

func disabledKeyFinding(m disabledMatch, ak core.Fact, hostUser, fp string, now time.Time) core.Finding {
	u := m.user
	host := ak.TargetID
	path := cleanText(fstr(ak.Data, "path"), 256)
	if path == "" {
		if hostUser == "root" {
			path = "/root/.ssh/authorized_keys"
		} else {
			path = "/home/" + hostUser + "/.ssh/authorized_keys"
		}
	}
	sev, impact := core.RiskHigh, core.ImpactServiceCompromise
	if hostUser == "root" {
		sev, impact = core.RiskCritical, core.ImpactRootOrEscape
	}
	ev := u.evidence()
	ev["host"] = host
	ev["host_user"] = hostUser
	ev["authorized_keys_path"] = path
	ev["match"] = m.reason
	if fp != "" {
		ev["key_fingerprint"] = fp
	}
	assetID := host + ":" + hostUser + ":ad_disabled:" + u.sid
	if fp != "" {
		assetID += ":" + fp
	}
	return spec{
		rule:     RuleDisabledAccountSSHKeyLive,
		title:    fmt.Sprintf("Disabled AD account %s still has an SSH key on %s", titleName(u.name), cleanText(host, maxTitleName)),
		severity: sev,
		impact:   impact,
		law:      core.LawZT01,
		asset: core.Asset{
			Type:     "user",
			ID:       assetID,
			Name:     u.name,
			Host:     host,
			Location: path,
			Scope:    core.AssetScopeHost,
		},
		evidence: ev,
		plan: core.RemediationPlan{
			TemplateID: remediation.TemplateID01RemoveOrphanSSHKey,
			Params: map[string]string{
				"username":             hostUser,
				"authorized_keys_path": path,
				"key_fingerprints":     fp,
			},
		},
		explanation: fmt.Sprintf("AD account %s (%s) is disabled, but %s still authorizes an SSH key for local account %s. Disabling the directory account does not revoke this key.", u.name, u.dom.label(), host, hostUser),
		attackPath:  []string{"disabled AD account " + u.name, "SSH key still authorized for " + hostUser + " on " + host},
		reach: &core.Reachability{
			Level:   core.ReachInternalOnly,
			Sources: []string{"ldap", "host"},
			Detail:  "SSH exposure of the host is not evaluated here",
		},
	}.finding(now)
}
