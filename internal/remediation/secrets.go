package remediation

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// renderComposeSecret moves a secret out of a Compose file.
func renderComposeSecret(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	path := paramOrDefault(params, "path", "compose.yml")
	keyName := paramOrDefault(params, "key_name", "SECRET_KEY")
	copied := map[string]string{
		"path":     path,
		"key_name": keyName,
	}
	return core.RemediationPlan{
		TemplateID: TemplateZT01ComposeSecretRotate,
		Params:     copied,
		Commands: []string{
			fmt.Sprintf("sed -i 's/%s:.*/%s: \"${%s}\"/' %s", keyName, keyName, keyName, path),
			fmt.Sprintf("docker compose -f %s up -d", path),
		},
		Notes: fmt.Sprintf("Rotate %s, replace plaintext value in %s with an environment reference or runtime secret mount, and redeploy.", keyName, filepath.Base(path)),
	}, nil
}

// renderEnvToken protects the tokens of an environment file.
func renderEnvToken(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	path := paramOrDefault(params, "path", ".env")
	keys := paramOrDefault(params, "keys", "API_TOKEN")
	copied := map[string]string{
		"path": path,
		"keys": keys,
	}
	if isWindowsParams(params) {
		copied["platform"] = core.PlatformWindows
		winPath := strings.ReplaceAll(path, "/", `\`)
		var cmds []string
		if winPathParam.MatchString(winPath) {
			grants := "'*S-1-5-18:(F)' '*S-1-5-32-544:(F)'"
			if user := strings.TrimSpace(params["home_user"]); winNameParam.MatchString(user) {
				grants = "'" + user + ":(R,W)' " + grants
			}
			cmds = append(cmds, fmt.Sprintf("icacls '%s' /inheritance:r /grant:r %s", winPath, grants))
		}
		cmds = append(cmds, windowsTokenCommand)
		return core.RemediationPlan{
			TemplateID: TemplateZT01EnvTokenRotate,
			Params:     copied,
			Commands:   cmds,
			Notes:      fmt.Sprintf("Rotate static tokens (%s) in %s, enforce finite token lifetime, and limit the file to its owner, SYSTEM, and Administrators.", keys, winPath),
		}, nil
	}
	return core.RemediationPlan{
		TemplateID: TemplateZT01EnvTokenRotate,
		Params:     copied,
		Commands: []string{
			fmt.Sprintf("chmod 600 %s", path),
			"openssl rand -hex 32",
		},
		Notes: fmt.Sprintf("Rotate static tokens (%s) in %s, enforce finite token lifetime, and restrict file permissions to 0600.", keys, path),
	}, nil
}
