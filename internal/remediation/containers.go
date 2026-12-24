package remediation

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// renderAIServiceSettings changes the settings of a container that runs an AI service.
func renderAIServiceSettings(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	fix := paramOrDefault(params, "fix", "Change the reported settings in the container environment.")
	copied := map[string]string{"fix": fix}
	var commands []string
	notes := fix
	if p := strings.TrimSpace(params["compose_path"]); composePathParam.MatchString(p) && !strings.Contains(p, "..") {
		copied["compose_path"] = p
		commands = append(commands, fmt.Sprintf("docker compose -f %s up -d", p))
		notes += fmt.Sprintf(" Edit the service in %s and recreate it.", filepath.Base(p))
	} else {
		notes += " Recreate the container with the new settings."
	}
	var keys []string
	for _, k := range strings.Split(params["keys"], ",") {
		if k = strings.TrimSpace(k); envKeyParam.MatchString(k) {
			keys = append(keys, k)
		}
	}
	if c := strings.TrimSpace(params["container"]); containerNameParam.MatchString(c) && len(keys) > 0 {
		copied["container"] = c
		copied["keys"] = strings.Join(keys, ",")
		// Prints only the listed settings, which hold no secret values.
		commands = append(commands, fmt.Sprintf("docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' %s | grep -E '^(%s)='", c, strings.Join(keys, "|")))
	}
	return core.RemediationPlan{
		TemplateID: TemplateZT02AIServiceSettings,
		Params:     copied,
		Commands:   commands,
		Notes:      notes,
	}, nil
}

// renderContainerLeastPrivilege takes away what lets a container control its host.
func renderContainerLeastPrivilege(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	composePath := paramOrDefault(params, "compose_path", "compose.yml")
	copied := map[string]string{
		"compose_path": composePath,
	}
	return core.RemediationPlan{
		TemplateID: TemplateZT06ContainerLeastPrivilege,
		Params:     copied,
		Commands: []string{
			fmt.Sprintf("sed -i 's/privileged: true/privileged: false/g' %s", composePath),
			fmt.Sprintf("docker compose -f %s up -d", composePath),
		},
		Notes: "Disable privileged mode, set a non-root user, drop SYS_ADMIN and NET_ADMIN capabilities, and replace direct /var/run/docker.sock mounts with a read-only docker-socket-proxy.",
	}, nil
}
