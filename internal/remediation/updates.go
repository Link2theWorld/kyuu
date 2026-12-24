package remediation

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// renderUpgradePackage installs the fixed version of a system package.
func renderUpgradePackage(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	pkg := paramOrDefault(params, "package", "package")
	fixed := params["fixed_version"]
	manager := strings.ToLower(paramOrDefault(params, "manager", "dpkg"))
	copied := map[string]string{
		"package": pkg,
		"manager": manager,
	}
	if fixed != "" {
		copied["fixed_version"] = fixed
	}
	var cmd string
	switch manager {
	case "apk", "alpine":
		cmd = fmt.Sprintf("sudo apk update && sudo apk add --upgrade %s", pkg)
	case "rpm", "dnf", "yum", "rocky":
		cmd = fmt.Sprintf("sudo dnf upgrade -y %s", pkg)
	default:
		cmd = fmt.Sprintf("sudo apt-get update && sudo apt-get install --only-upgrade -y %s", pkg)
	}
	note := fmt.Sprintf("Upgrade %s using system package manager and restart affected service.", pkg)
	if fixed != "" {
		note = fmt.Sprintf("Upgrade %s to %s or later and restart affected service.", pkg, fixed)
	}
	return core.RemediationPlan{
		TemplateID: TemplateNDAY01UpgradePackage,
		Params:     copied,
		Commands:   []string{cmd},
		Notes:      note,
	}, nil
}

// renderUpgradeDependency installs the fixed version of a dependency of a repository.
func renderUpgradeDependency(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	pkg := paramOrDefault(params, "package", "dependency")
	fixed := params["fixed_version"]
	ecosystem := strings.ToLower(paramOrDefault(params, "ecosystem", "npm"))
	manifestPath := paramOrDefault(params, "manifest_path", "package.json")
	manifestDir := filepath.Dir(manifestPath)
	if manifestDir == "" || manifestDir == "." {
		manifestDir = "."
	}
	targetVer := "latest"
	if fixed != "" {
		targetVer = fixed
		if ecosystem == "go" && !strings.HasPrefix(targetVer, "v") {
			targetVer = "v" + targetVer
		}
	}
	copied := map[string]string{
		"package":       pkg,
		"ecosystem":     ecosystem,
		"manifest_path": manifestPath,
	}
	if fixed != "" {
		copied["fixed_version"] = fixed
	}

	var cmds []string
	switch ecosystem {
	case "go", "golang":
		if manifestDir != "." {
			cmds = []string{
				fmt.Sprintf("cd %s && go get %s@%s && go mod tidy", manifestDir, pkg, targetVer),
			}
		} else {
			cmds = []string{
				fmt.Sprintf("go get %s@%s && go mod tidy", pkg, targetVer),
			}
		}
	case "pypi", "pip", "python":
		if fixed != "" {
			cmds = []string{fmt.Sprintf("pip install --upgrade '%s>=%s'", pkg, fixed)}
		} else {
			cmds = []string{fmt.Sprintf("pip install --upgrade '%s'", pkg)}
		}
	default:
		if manifestDir != "." {
			cmds = []string{
				fmt.Sprintf("cd %s && npm install %s@%s", manifestDir, pkg, targetVer),
			}
		} else {
			cmds = []string{
				fmt.Sprintf("npm install %s@%s", pkg, targetVer),
			}
		}
	}
	note := fmt.Sprintf("Update %s in %s and rebuild the application artifact.", pkg, manifestPath)
	if fixed != "" {
		note = fmt.Sprintf("Update %s to %s or later in %s and rebuild the application artifact.", pkg, fixed, manifestPath)
	}
	return core.RemediationPlan{
		TemplateID: TemplateNDAY02UpgradeDependency,
		Params:     copied,
		Commands:   cmds,
		Notes:      note,
	}, nil
}
