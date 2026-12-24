package remediation

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// renderUpgradePackage installs the fixed version of a program of the system. The packages that were built with it come
// along, and what still runs the old version starts again.
func renderUpgradePackage(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	fixed, pkg := params["fixed_version"], params["package"]
	pkgs := sliceFromEvidence(f.Evidence, "packages")
	plan := core.RemediationPlan{Params: map[string]string{"package": pkg, "fixed_version": fixed}}
	if n := h.whyNoUpdate(f, pkg, pkgs, fixed); n.Code != "" {
		plan.Before = []core.PlanNote{n}
		return plan
	}

	services, later := []string{}, []string{}
	for _, unit := range sliceFromEvidence(f.Evidence, "services") {
		switch {
		case !unitParam.MatchString(unit):
		case keepsRunning.MatchString(unit):
			later = append(later, strings.TrimSuffix(unit, ".service"))
		default:
			services = append(services, unit)
		}
	}
	_, servicesKnown := f.Evidence["services"]
	kernel := f.Evidence["kernel"] == true
	// Every program has loaded the C library, the first process too.
	wholeSystem := kernel || slices.ContainsFunc(pkgs, func(p string) bool { return p == "libc6" || p == "glibc" })
	if wholeSystem {
		services = nil
	}

	var change []step
	// The update restarts its services, also with settings that were changed since they started.
	if slices.Contains(pkgs, "openssh-server") || slices.Contains(services, h.sshUnit()+".service") {
		change = append(change, run("sshd -t"))
	}
	if slices.Contains(services, "nginx.service") {
		change = append(change, run("nginx -t -q"))
	}
	switch h.Family() {
	case "debian":
		plan.Variant = "apt"
		change = append(change, aptUpgrade(pkg, pkgs, fixed, kernel)...)
	case "rhel":
		plan.Variant = "dnf"
		change = append(change, dnfUpgrade(pkgs, sliceFromEvidence(f.Evidence, "versioned_apart"), fixed))
	}
	if kernel {
		plan.Variant += "-kernel"
	}
	plan.Before = []core.PlanNote{note("no_undo")}
	if containers := h.stoppedWith(pkgs); len(containers) > 0 {
		plan.Variant += "-containers"
		plan.Before = append(plan.Before, note("containers_stop", "containers", strings.Join(containers, ", ")))
		later = slices.DeleteFunc(later, func(s string) bool { return s == "docker" || s == "containerd" })
		start := h.command([]step{run("docker start %s", strings.Join(containers, " "))})
		plan.After = append(plan.After, note("containers_start", "command", start))
	}
	if len(services) > 0 {
		change = append(change, run("systemctl try-restart %s", strings.Join(services, " ")))
		names := strings.ReplaceAll(strings.Join(services, ", "), ".service", "")
		plan.Before = append(plan.Before, note("services_restart", "services", names))
	}
	switch {
	case wholeSystem || !servicesKnown:
		plan.After = append(plan.After, note("restart_server"))
	case len(later) > 0:
		plan.After = append(plan.After, note("restart_for", "services", strings.Join(later, ", ")))
	}
	if slices.Contains(pkgs, "openssh-server") {
		plan.After = append(plan.After, note("second_login", "login", h.sshCommand()))
	}
	h.apply(&plan, change, nil)
	return plan
}

// stoppedWith returns the containers that stop when the packages are updated: Docker takes them down with itself.
func (h *Host) stoppedWith(pkgs []string) []string {
	engine := []string{"docker.io", "docker-ce", "moby-engine", "containerd", "containerd.io"}
	var out []string
	if slices.ContainsFunc(pkgs, func(p string) bool { return slices.Contains(engine, p) }) {
		for _, c := range h.Containers {
			if c.Engine != "podman" && containerNameParam.MatchString(c.Name) {
				out = append(out, c.Name)
			}
		}
	}
	return out
}

// whyNoUpdate returns the note for a package that no command of this host can update, or an empty one.
func (h *Host) whyNoUpdate(f core.Finding, pkg string, pkgs []string, fixed string) core.PlanNote {
	str := func(key string) string { return sanitizeParam(stringFromEvidence(f.Evidence, key)) }
	switch held := sliceFromEvidence(f.Evidence, "held"); {
	case fixed == "":
		return note("no_fix_yet", "package", pkg, "port", str("port"))
	case str("manager") == "container_image":
		name := str("container")
		return note("image_update", "name", name, "package", pkg, "fixed", fixed)
	case str("waits_for_restart") != "":
		return note("kernel_waits", "version", str("waits_for_restart"))
	case h.Family() != "debian" && h.Family() != "rhel" || str("manager") != "dpkg" && str("manager") != "rpm" ||
		len(pkgs) == 0 || slices.ContainsFunc(pkgs, func(p string) bool { return !packageParam.MatchString(p) }) || !versionParam.MatchString(fixed):
		return note("update_by_hand", "package", pkg, "fixed", fixed)
	case len(held) > 0 && h.Family() == "debian":
		return note("held_apt", "packages", strings.Join(held, ", "), "command", h.command([]step{run("apt-mark unhold %s", strings.Join(held, " "))}))
	case len(held) > 0:
		return note("held_dnf", "packages", strings.Join(held, ", "))
	case str("newest_offered") != "":
		return note("not_offered", "package", pkg, "fixed", fixed, "offered", str("newest_offered"))
	case h.SSHDError != "" && slices.Contains(pkgs, "openssh-server"):
		return note("sshd_broken", "error", sanitizeParam(h.SSHDError))
	}
	return core.PlanNote{}
}

var (
	packageParam = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]*$`)
	versionParam = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~^:_-]*$`)
	unitParam    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]*\.service$`)
	// keepsRunning matches the services that go on until the server restarts. Without them it loses its network, its
	// containers, or the logins that are open.
	keepsRunning = regexp.MustCompile(`^(systemd-|dbus|polkit|getty@|serial-getty@|display-manager|gdm|lightdm|sddm|network|NetworkManager|ModemManager|` +
		`wpa_supplicant|dhc|tailscaled|wg-|openvpn|strongswan|ipsec|zerotier|cloudflared|firewalld|ufw|nftables|docker|containerd|crio|podman|lxc|libvirt|virt|k3s|kubelet|rc-local)`)
)

// aptUpgrade installs the newest version of the packages, and fails when it is older than the fixed one. A source that
// does not answer must not stop it, and nor must a question: changed settings stay as they are.
func aptUpgrade(pkg string, pkgs []string, fixed string, kernel bool) []step {
	// Advisories count the version of the source package. An image of a kernel has it in its own version.
	have := `dpkg-query -W -f "\${source:Version}\n" ` + pkg + ` | head -n 1`
	if kernel {
		have = `dpkg-query -W -f "\${Version}\n" "linux-image-[0-9]*" | sort -V | tail -n 1`
	}
	return []step{
		run("sh -c 'apt-get update || true'"),
		// needrestart would ask, or restart more than this plan names. Without --mark-auto, apt of Debian 12 takes the
		// packages for ones that somebody chose, and keeps them for good.
		run("env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y --only-upgrade --mark-auto"+
			" -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 %s", strings.Join(pkgs, " ")),
		run(`sh -c 'v=$(%s); dpkg --compare-versions "$v" ge %[2]s || { echo "%[3]s $v < %[2]s"; exit 1; }'`, have, fixed, pkg),
	}
}

// dnfUpgrade installs the newest version of the packages. dnf fails when it has none that is new enough. Packages with
// a version of their own follow the others.
func dnfUpgrade(pkgs, versionedApart []string, fixed string) step {
	var specs []string
	for _, p := range pkgs {
		if slices.Contains(versionedApart, p) {
			specs = append(specs, p)
		} else {
			specs = append(specs, shellQuote(p+" >= "+fixed))
		}
	}
	return run("dnf upgrade -y --setopt='*.skip_if_unavailable=1' %s", strings.Join(specs, " "))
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
