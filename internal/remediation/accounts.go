package remediation

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// RegisterSSHKeys says how to register whose keys are in files. Until one key is known, none can be judged.
func RegisterSSHKeys(files []string, windows bool) core.RemediationPlan {
	sudo := "sudo "
	if windows {
		sudo = ""
	}
	var list []string
	for _, file := range files {
		list = append(list, sudo+"ssh-keygen -lf "+shellQuote(sanitizeParam(file)))
	}
	return core.RemediationPlan{
		Before: []core.PlanNote{note("trust_github"), note("trust_list", "command", strings.Join(list, "; ")), note("trust_key")},
		After:  []core.PlanNote{note("trust_rest")},
	}
}

// renderRemoveSSHKey removes SSH keys that belong to nobody known.
func renderRemoveSSHKey(finding core.Finding, params map[string]string) (core.RemediationPlan, error) {
	username := paramOrDefault(params, "username", "user")
	authKeysPath := paramOrDefault(params, "authorized_keys_path", fmt.Sprintf("/home/%s/.ssh/authorized_keys", username))
	fps := sshFingerprintList(params["key_fingerprints"])
	copied := map[string]string{
		"username":             username,
		"authorized_keys_path": authKeysPath,
		"key_fingerprints":     strings.Join(fps, ","),
	}
	// Keys are removed by fingerprint only: comments are free text an attacker controls.
	notes := fmt.Sprintf("Remove unregistered SSH key from %s and review %s account privilege.", authKeysPath, username)
	var before []core.PlanNote
	var cmds []string
	if len(fps) == 0 {
		cmds = []string{"sudo ssh-keygen -lf " + shellQuote(authKeysPath)}
		notes = fmt.Sprintf("Key fingerprint unknown: compare the keys listed for %s and remove the unregistered entry by hand.", authKeysPath)
	} else {
		// A key counts as unknown until somebody registers it, also the one the reader logs in with.
		before = []core.PlanNote{note("own_key"), note("own_key_named")}
		quotedFPs := make([]string, 0, len(fps))
		for _, fp := range fps {
			quotedFPs = append(quotedFPs, shellQuote(fp))
		}
		cmds = []string{
			fmt.Sprintf("sudo cp -p %s %s", shellQuote(authKeysPath), shellQuote(authKeysPath+".bak")),
			removeKeysByFingerprintScript + " _ " + shellQuote(authKeysPath) + " " + strings.Join(quotedFPs, " "),
			"sudo ssh-keygen -lf " + shellQuote(authKeysPath),
		}
	}
	if finding.RuleID == "identity.orphan_ssh_key_privileged" || params["remove_docker_group"] == "true" {
		if hasGroupInEvidence(finding.Evidence, "docker") || params["remove_docker_group"] == "true" {
			cmds = append(cmds, fmt.Sprintf("sudo gpasswd -d %s docker", username))
		}
	}
	return core.RemediationPlan{
		TemplateID: TemplateID01RemoveOrphanSSHKey,
		Params:     copied,
		Before:     before,
		Commands:   cmds,
		Notes:      notes,
	}, nil
}

// renderRevokeNopasswdSudo makes sudo ask an account for its password.
func renderRevokeNopasswdSudo(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	username := paramOrDefault(params, "username", "user")
	sudoersFile := paramOrDefault(params, "sudoers_file", "/etc/sudoers")
	copied := map[string]string{
		"username":     username,
		"sudoers_file": sudoersFile,
	}
	var cmds []string
	if strings.HasPrefix(sudoersFile, "/etc/sudoers.d/") {
		cmds = []string{
			fmt.Sprintf("sudo rm -f %s", sudoersFile),
			"sudo visudo -c",
			fmt.Sprintf("sudo usermod -L %s", username),
		}
	} else {
		cmds = []string{
			fmt.Sprintf("sudo sed -i '/^%s[[:space:]].*NOPASSWD/d' %s", escapeSedPattern(username), sudoersFile),
			"sudo visudo -c",
			fmt.Sprintf("sudo usermod -L %s", username),
		}
	}
	return core.RemediationPlan{
		TemplateID: TemplateID02RevokeNopasswdSudo,
		Params:     copied,
		Commands:   cmds,
		Notes:      fmt.Sprintf("Revoke passwordless sudo grant for %s and lock unused account credentials.", username),
	}, nil
}

// renderDisableAccount disables an account that nobody uses.
func renderDisableAccount(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	username := paramOrDefault(params, "username", "user")
	copied := map[string]string{
		"username": username,
	}
	if isWindowsParams(params) {
		copied["platform"] = core.PlatformWindows
		var cmds []string
		if winNameParam.MatchString(username) {
			cmds = append(cmds, fmt.Sprintf("Disable-LocalUser -Name '%s'", username))
		}
		return core.RemediationPlan{
			TemplateID: TemplateID03DisableLegacyAccount,
			Params:     copied,
			Commands:   cmds,
			Notes:      fmt.Sprintf("Disable the local account %s.", username),
		}, nil
	}
	return core.RemediationPlan{
		TemplateID: TemplateID03DisableLegacyAccount,
		Params:     copied,
		Commands: []string{
			fmt.Sprintf("sudo usermod -L -s /usr/sbin/nologin %s", username),
			fmt.Sprintf("sudo chage -E 0 %s", username),
		},
		Notes: fmt.Sprintf("Lock %s and set login shell to /usr/sbin/nologin.", username),
	}, nil
}

// removeKeysByFingerprintScript rewrites an authorized_keys file in place (keeping owner and mode),
// dropping only lines whose ssh-keygen SHA-256 fingerprint equals one of the trailing arguments.
const removeKeysByFingerprintScript = `sudo sh -c 'f=$1; shift; t=$(mktemp) || exit 1; ` +
	`while IFS= read -r l || [ -n "$l" ]; do ` +
	`k=$(printf "%s\n" "$l" | ssh-keygen -lf /dev/stdin 2>/dev/null | cut -d" " -f2); ` +
	`for x in "$@"; do [ -n "$k" ] && [ "$k" = "$x" ] && continue 2; done; ` +
	`printf "%s\n" "$l"; done < "$f" > "$t" && cat "$t" > "$f"; rm -f "$t"'`

var sshSHA256Fingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=?$`)

// sshFingerprintList keeps well-formed, de-duplicated OpenSSH SHA-256 fingerprints from a comma-separated list.
func sshFingerprintList(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		fp := strings.TrimSpace(part)
		if !sshSHA256Fingerprint.MatchString(fp) || seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, fp)
	}
	return out
}

func escapeSedPattern(s string) string {
	replacer := strings.NewReplacer("/", `\/`, "'", "", `\`, `\\`, "&", `\&`)
	return replacer.Replace(s)
}

func hasGroupInEvidence(ev map[string]any, target string) bool {
	if len(ev) == 0 {
		return false
	}
	check := func(raw any) bool {
		switch tv := raw.(type) {
		case []string:
			for _, g := range tv {
				if g == target {
					return true
				}
			}
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok && s == target {
					return true
				}
			}
		}
		return false
	}
	return check(ev["groups"]) || check(ev["privileged_groups"])
}
