package remediation

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// renderUpgradePackage installs the fixed version of a program of the system. The packages that were built with it come
// along, and what still runs the old version starts again.
func renderUpgradePackage(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	fixed, pkg := params["fixed_version"], params["package"]
	pkgs, units := sliceFromEvidence(f.Evidence, "packages"), sliceFromEvidence(f.Evidence, "services")
	plan := core.RemediationPlan{Params: map[string]string{"package": pkg, "fixed_version": fixed}}
	if fixed == "" {
		plan.Before = append([]core.PlanNote{note("no_fix_yet", "package", pkg)}, h.untilFixed(f.Evidence)...)
		return plan
	}

	services, later := []string{}, []string{}
	for _, unit := range units {
		switch {
		case !unitParam.MatchString(unit):
		case keepsRunning.MatchString(unit) && !slices.ContainsFunc(containerEngines[unit], func(p string) bool { return slices.Contains(pkgs, p) }),
			unit == "auditd.service" && h.Family() == "rhel": // systemctl may not stop it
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
	restart := wholeSystem || !servicesKnown || len(later) > 0 // of the server

	// first is an sshd that does not start with what the update may bring along.
	first := stringFromEvidence(f.Evidence, "first")
	// sshd loads its files anew for every login, and starts with the server. dnf brings along what the new version needs,
	// such as OpenSSL and an sshd that fits it.
	sshd := first != "" || slices.Contains(pkgs, "openssh-server") || slices.Contains(units, h.sshUnit()+".service") ||
		(restart || h.Family() == "rhel") && (h.SSHD != nil || h.SSHDError != "")
	if n := h.whyNoUpdate(f, pkg, pkgs, fixed, sshd); n.Code != "" {
		plan.Before = []core.PlanNote{n}
		return plan
	}

	// What starts again reads settings that may have changed since it started. The checks come first, and once more with
	// the new files.
	var checks []step
	if sshd {
		if h.Family() == "debian" {
			checks = append(checks, sshdRunDir)
		}
		checks = append(checks, run("sshd -t"))
		plan.After = append(plan.After, note("second_login", "login", h.sshCommand()))
	}
	if slices.Contains(services, "nginx.service") {
		checks = append(checks, run("nginx -t -q"))
	}
	change := slices.Clone(checks)
	switch h.Family() {
	case "debian":
		plan.Variant = "apt"
		change = append(change, aptUpgrade(pkg, pkgs, fixed, kernel)...)
	case "rhel":
		plan.Variant = "dnf"
		if first != "" {
			change = append(change, run(dnfUpdate, shellQuote(first)))
		}
		change = append(change, dnfUpgrade(versioned(f.Evidence), sliceFromEvidence(f.Evidence, "versioned_apart"), fixed)...)
	}
	change = append(change, checks...)
	if kernel {
		plan.Variant += "-kernel"
	}
	plan.Before = []core.PlanNote{note("no_undo")}
	if first != "" {
		plan.Before = append(plan.Before, note("sshd_first"))
	}
	if slices.Contains(services, "docker.service") {
		change = append(change, run("systemctl daemon-reload")) // the package leaves it to the administrator
	}
	if len(services) > 0 {
		change = append(change, run("systemctl try-restart %s", strings.Join(services, " ")))
	}
	if containers := h.dockerContainers(); slices.Contains(services, "docker.service") && len(containers) > 0 {
		plan.Variant += "-containers"
		plan.Before = append(plan.Before, note("containers_stop", "containers", strings.Join(containers, ", ")))
		start := h.command([]step{run("docker start %s", strings.Join(containers, " "))})
		plan.After = append(plan.After, note("containers_start", "command", start))
		services = slices.DeleteFunc(services, func(s string) bool { return s == "docker.service" })
	}
	if len(services) > 0 {
		names := strings.ReplaceAll(strings.Join(services, ", "), ".service", "")
		plan.Before = append(plan.Before, note("services_restart", "services", names))
	}
	switch {
	case wholeSystem || !servicesKnown:
		plan.After = append(plan.After, note("restart_server"))
	case restart:
		plan.After = append(plan.After, note("restart_for", "services", strings.Join(later, ", ")))
	}
	if open := sliceFromEvidence(f.Evidence, "open_holes"); len(open) > 0 {
		plan.Before = append(plan.Before, note("rest_unfixed", "holes", strings.Join(open, ", ")))
		plan.Before = append(plan.Before, h.untilFixed(f.Evidence)...)
	}
	h.apply(&plan, change, nil)
	return plan
}

// versioned returns the packages of a program that have its version.
func versioned(evidence map[string]any) []string {
	apart := sliceFromEvidence(evidence, "versioned_apart")
	return slices.DeleteFunc(slices.Clone(sliceFromEvidence(evidence, "packages")), func(p string) bool { return slices.Contains(apart, p) })
}

// dockerContainers returns the containers that stop when Docker does.
func (h *Host) dockerContainers() []string {
	var out []string
	for _, c := range h.Containers {
		if c.Engine != "podman" && containerNameParam.MatchString(c.Name) {
			out = append(out, c.Name)
		}
	}
	return out
}

// untilFixed returns what keeps attackers away from a hole that has no fixed version. The port through which the
// administrators log in stays open: they need it for the update.
func (h *Host) untilFixed(evidence map[string]any) []core.PlanNote {
	port, _ := toInt(evidence["port"])
	reach := core.Reachability{Level: core.ReachabilityLevel(stringFromEvidence(evidence, "reachability"))}
	if port == 0 || !reach.IsPublic() || evidence["loaded_by"] != nil { // nobody knows whether the port leads to the hole of a library
		return nil
	}
	// sshd keeps the port that it started with when its settings name another one.
	if !slices.Contains(h.sshPorts(), port) && !slices.Contains(sliceFromEvidence(evidence, "packages"), "openssh-server") {
		return []core.PlanNote{note("close_until_fixed", "port", strconv.Itoa(port))}
	}
	if accounts, known := h.PasswordLogins(); h.SSHD != nil && h.SSHD.AcceptsPasswords() && (len(accounts) > 0 || !known) {
		return []core.PlanNote{note("tighten_login")}
	}
	return nil
}

// whyNoUpdate returns the note for a package that no command of this host can update, or an empty one. startsSSHD tells
// whether sshd starts again with the update.
func (h *Host) whyNoUpdate(f core.Finding, pkg string, pkgs []string, fixed string, startsSSHD bool) core.PlanNote {
	str := func(key string) string { return sanitizeParam(stringFromEvidence(f.Evidence, key)) }
	switch held := sliceFromEvidence(f.Evidence, "held"); {
	case str("container") != "":
		return note("image_update", "name", str("container"), "package", pkg, "fixed", fixed)
	case h.SSHDError != "" && startsSSHD:
		return note("sshd_broken", "error", sanitizeParam(h.SSHDError))
	case str("waits_for_restart") != "":
		return note("kernel_waits", "version", str("waits_for_restart"))
	case h.Family() != "debian" && h.Family() != "rhel" || str("manager") != "dpkg" && str("manager") != "rpm" ||
		len(pkgs) == 0 || h.Family() == "rhel" && len(versioned(f.Evidence)) == 0 || slices.ContainsFunc(pkgs, func(p string) bool { return !packageParam.MatchString(p) }) || !versionParam.MatchString(fixed):
		return note("update_by_hand", "package", pkg, "fixed", fixed)
	case len(held) > 0 && h.Family() == "debian":
		return note("held_apt", "packages", strings.Join(held, ", "), "command", h.command([]step{run("apt-mark unhold %s", strings.Join(held, " "))}))
	case len(held) > 0:
		return note("held_dnf", "packages", strings.Join(held, ", "))
	case str("newest_offered") != "":
		return note("not_offered", "package", pkg, "fixed", fixed, "offered", str("newest_offered"))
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
	// containerEngines are the packages whose own update restarts such a service all the same. The docker command of the
	// new version does not speak with an old Docker.
	containerEngines = map[string][]string{"docker.service": {"docker.io", "moby-engine"}, "containerd.service": {"containerd"}} // moby-engine is that of Fedora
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

// dnfUpdate installs the newest version of installed packages.
const dnfUpdate = "dnf upgrade -y --setopt='*.skip_if_unavailable=1' %s"

// dnfUpgrade updates packages, and those that follow them with a version of their own. It fails when one stays older than
// the fixed version: dnf is content when one of its arguments leads to something.
func dnfUpgrade(pkgs, follow []string, fixed string) []step {
	var specs []string
	for _, p := range pkgs {
		specs = append(specs, shellQuote(p+" >= "+fixed))
	}
	return []step{
		run(dnfUpdate, strings.Join(append(specs, follow...), " ")),
		run(`sh -c 'for p in %s; do [ -n "$(dnf -q -C repoquery --installed --whatprovides "$p >= %[2]s")" ] || { echo "$p < %[2]s"; exit 1; }; done'`, strings.Join(pkgs, " "), fixed),
	}
}

// renderUpgradeDependency installs the fixed version of a package that a program brings along, the way it was installed:
// with the package manager of the program, as the account that owns it.
func renderUpgradeDependency(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	d := dependency(f.Evidence)
	uid, known := toInt(f.Evidence["owner_uid"])
	owner := slices.IndexFunc(h.Accounts, func(a HostAccount) bool { return known && a.UID == uid && accountParam.MatchString(a.Name) })
	installed, fixed, dir := d.str("installed_version"), d.str("fixed_version"), path.Dir(d.str("manifest_path"))
	change, back := d.install(fixed), d.install(installed)
	if owner < 0 || back == "" || !d.is("installed") && d.str("tool") != "go" || d.str("tool_path") == "" && d.str("tool") != "pip" {
		change = ""
	}
	plan := d.plan(change)
	if len(plan.Commands) == 0 {
		return plan
	}

	plan.Before = append(plan.Before, note("undo_dependency", "package", d.str("package"), "installed", installed, "manifest", d.str("manifest_path")))
	if d.str("tool") == "pip" {
		plan.Before = append(plan.Before, note("pip_conflict", "manifest", d.str("manifest_path")))
	}
	enter := "cd " + dir + " && "
	if !d.is("own_home") {
		enter += "export HOME=$(mktemp -d) && " // package managers keep files there
	}
	name := h.Accounts[owner].Name
	h.apply(&plan, []step{runAs(name, enter+change)}, []step{runAs(name, enter+back)})
	if d.is("builds") {
		plan.After = append(plan.After, note("rebuild_app", "dir", dir))
	}
	services := slices.DeleteFunc(slices.Clone(sliceFromEvidence(f.Evidence, "services")), func(s string) bool { return !unitParam.MatchString(s) })
	if len(services) > 0 {
		restart := h.command([]step{run("systemctl try-restart %s", strings.Join(services, " "))})
		plan.After = append(plan.After, note("restart_app_services", "dir", dir, "command", restart))
	} else {
		plan.After = append(plan.After, note("restart_app", "dir", dir))
	}
	plan.After = append(plan.After, note("source_too", "dir", dir))
	return plan
}

// InRepository returns the fix for a dependency of a repository, for the computer where the program is developed.
func InRepository(f core.Finding) core.RemediationPlan {
	d := dependency(maps.Clone(f.Evidence))
	delete(d, "without_dev") // a server leaves them out, a developer does not
	command := d.install(d.str("fixed_version"))
	if dir := path.Dir(d.str("manifest_path")); d.str("tool") == "pip" {
		command = "" // the environment of the developer is not in the repository
	} else if command != "" && dir != "." {
		command = "cd " + dir + " && " + command
	}
	plan := d.plan(command)
	plan.TemplateID = TemplateNDAY02UpgradeDependency
	return plan
}

// dependency is the evidence of a finding about a package that a program brings along.
type dependency map[string]any

func (d dependency) str(key string) string { return sanitizeParam(stringFromEvidence(d, key)) }
func (d dependency) is(key string) bool    { return d[key] == true }

// plan returns the plan with the command that installs the fixed version, or with the reason why there is none.
func (d dependency) plan(change string) core.RemediationPlan {
	pkg, installed, fixed, manifest := d.str("package"), d.str("installed_version"), d.str("fixed_version"), d.str("manifest_path")
	plan := core.RemediationPlan{Params: map[string]string{"package": pkg, "fixed_version": fixed, "manifest_path": manifest}}
	switch id := d.str("osv_id"); {
	case strings.HasPrefix(id, "MAL-"):
		plan.Before = []core.PlanNote{note("malicious_package", "package", pkg, "installed", installed, "manifest", manifest)}
	case fixed == "" && d.str("patches_from") != "": // see below
	case fixed == "":
		plan.Before = []core.PlanNote{note("no_fixed_dependency", "package", pkg, "manifest", manifest)}
	case change == "" && d.str("program") != "":
		plan.Before = []core.PlanNote{note("update_shop", "package", d.str("program"), "fixed", fixed, "dir", strings.TrimSuffix(path.Dir(manifest), "/src/Core"))}
	case change == "" || !pathParam.MatchString(path.Dir(manifest)):
		plan.Before = []core.PlanNote{note("dependency_by_hand", "package", pkg, "fixed", fixed, "manifest", manifest)}
	default:
		plan.Variant, plan.Commands = d.str("tool"), []string{change}
		if newMajor(installed, fixed, d.str("tool") != "go" && d.str("tool") != "pip") {
			plan.Before = []core.PlanNote{note("major_change", "package", pkg, "installed", installed, "fixed", fixed)}
		}
	}
	switch open, from := strings.Join(sliceFromEvidence(d, "open_holes"), ", "), d.str("patches_from"); {
	case open == "":
	case from != "":
		plan.Before = append(plan.Before, note("vendor_patches", "holes", open, "vendor", from, "package", cmp.Or(d.str("program"), pkg)))
	case fixed != "":
		plan.Before = append(plan.Before, note("rest_unfixed", "holes", open))
	}
	return plan
}

var (
	accountParam    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	pathParam       = regexp.MustCompile(`^[A-Za-z0-9._/@+-]+$`)
	dependencyParam = regexp.MustCompile(`^@?[A-Za-z0-9][A-Za-z0-9._/~-]*$`)
	// requirementParam matches a line of requirements.txt up to its version.
	requirementParam = regexp.MustCompile(`^[A-Za-z0-9._-]+ *(\[[A-Za-z0-9., _-]*\])? *===? *$`)
)

// install returns the command that replaces the dependency by another version of it, for the directory of the manifest.
// It returns "" when that takes more than a command.
func (d dependency) install(version string) string {
	pkg, spec, pinned, tool := d.str("package"), d.str("spec"), d.str("pinned"), d.str("tool")
	switch {
	case !versionParam.MatchString(version), !dependencyParam.MatchString(pkg), d.is("replaced"), d.is("generated"), d.is("split"), d.is("workspace"):
		return ""
	case pinned != "" && pinned != d.str("installed_version"): // the manifest may be ahead
		return ""
	}
	env := ""
	if dir := path.Dir(d.str("tool_path")); dir != "." && dir != "/usr/bin" && pathParam.MatchString(dir) {
		env = "PATH=" + dir + ":$PATH "
	}
	// The manifest goes on to allow what it allowed: one version, its patches, or everything before the next major one.
	form := "^"
	if pinned != "" {
		form = ""
	} else if strings.HasPrefix(spec, "~") {
		form = "~"
	}
	switch tool {
	case "npm", "pnpm":
		options := map[string]string{"": " --save-exact", "~": " --save-prefix=~", "^": " --save-prefix=^"}[form] +
			map[string]string{"devDependencies": " --save-dev", "optionalDependencies": " --save-optional"}[d.str("section")]
		if tool == "pnpm" {
			if d.is("without_dev") {
				options += " --prod"
			}
			return env + "pnpm add" + options + " " + pkg + "@" + version
		}
		if d.is("without_dev") {
			env += "NODE_ENV=production " // npm before version 7 does not know --omit
		}
		if d.str("lock_file") == "" {
			options += " --no-package-lock"
		}
		return env + "npm install --no-audit --no-fund" + options + " " + pkg + "@" + version
	case "yarn":
		if d.is("without_dev") {
			env += "NODE_ENV=production "
		}
		switch {
		case form == "~":
			return env + "yarn upgrade --tilde " + pkg + "@" + version
		case form == "^" && version == d.str("fixed_version"):
			return env + "yarn upgrade " + pkg + "@^" + version // yarn ignores --caret beside a version
		}
		return env + "yarn upgrade --exact " + pkg + "@" + version
	case "go":
		command := env + "go get " + pkg + "@v" + strings.TrimPrefix(version, "v")
		if d.is("vendored") {
			command += " && " + env + "go mod vendor"
		}
		return command
	case "pip":
		return d.pipInstall(version)
	}
	return ""
}

// pipInstall installs what requirements.txt asks for, with another version of the dependency. pip compares the needs of
// all packages in the file. When they exclude each other, it stops and nothing has changed.
func (d dependency) pipInstall(version string) string {
	venv := path.Base(d.str("venv_path"))
	var major, minor int
	_, _ = fmt.Sscanf(d.str("tool_version"), "%d.%d", &major, &minor)
	if !pathParam.MatchString(venv) || venv == "." || major < 20 || major == 20 && minor < 3 {
		return "" // before 20.3, pip installs what does not fit together
	}
	pip := venv + "/bin/pip install --disable-pip-version-check -r requirements."
	from, to := d.str("pinned"), version
	if from == "" {
		return pip + "txt '" + d.str("package") + "==" + version + "'"
	}
	line := strings.TrimSuffix(d.str("spec"), from)
	if !requirementParam.MatchString(line) || !versionParam.MatchString(from) {
		return ""
	}
	if version == from {
		from = d.str("fixed_version")
	}
	pattern := func(version string) string {
		return fmt.Sprintf(`^([[:space:]]*%s)%s([^0-9A-Za-z.]|\$)`, regexp.QuoteMeta(line), regexp.QuoteMeta(version))
	}
	return fmt.Sprintf(`sed -E "s/%s/\1%s\2/" requirements.txt > requirements.new && { if grep -Eq "%s" requirements.new; then %snew && cp requirements.new requirements.txt; `+
		`else echo "requirements.txt: %s%s not found"; false; fi; s=$?; rm requirements.new; exit $s; }`, pattern(from), to, pattern(to), pip, line, from)
}

// newMajor reports whether the numbers of two versions announce changes that a program has to follow. Below 1.0 the
// second number does so where the package manager counts it as the first.
func newMajor(from, to string, zeroCounts bool) bool {
	a, b := strings.Split(strings.TrimPrefix(from, "v"), "."), strings.Split(strings.TrimPrefix(to, "v"), ".")
	return a[0] != b[0] || zeroCounts && a[0] == "0" && len(a) > 1 && len(b) > 1 && a[1] != b[1]
}
