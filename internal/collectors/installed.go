package collectors

import (
	"cmp"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// InstalledDependencies returns the packages of a manifest whose version is known, see Dependencies.
func InstalledDependencies(root, file, manifestPath, content string) []DependencyEntry {
	return slices.DeleteFunc(Dependencies(root, file, manifestPath, content), func(d DependencyEntry) bool { return d.Version == "" })
}

// Dependencies returns the packages that a manifest asks for, in the versions that are in use: installed beside it, or
// named by its lock file. The manifest alone tells the version only when it allows no other, so a package of which
// nothing else is known has none. Nothing above root belongs to the manifest.
func Dependencies(root, file, manifestPath, content string) []DependencyEntry {
	dir := filepath.Dir(file)
	switch base := filepath.Base(file); {
	case base == "package.json":
		return installedNodePackages(root, dir, manifestPath, content)
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return installedPythonPackages(dir, manifestPath, content)
	case base == "go.mod" || base == "go.mod.txt":
		deps := ParseGoMod(manifestPath, content)
		for i := range deps {
			deps[i].Tool, deps[i].Builds, deps[i].Vendored = "go", true, exists(filepath.Join(dir, "vendor", "modules.txt"))
		}
		return deps
	case base == "Dockerfile":
		return ParseDockerfile(manifestPath, content)
	}
	return nil
}

var (
	afterOperator = regexp.MustCompile(`([<>=~^!])\s+`)
	// allowed matches a term of a range that allows the version in it.
	allowed = regexp.MustCompile(`^(?:\^|~>?|~=|[<>]=|={1,3})?v?([0-9][0-9A-Za-z.+-]*?)(?:\.[xX*])*$`)
)

// Allowed returns the first version that the manifest names among those it allows, such as 1.5.0 for "^1.5.0". It
// returns "" when it names none, or when a lock file decides.
func (d DependencyEntry) Allowed() string {
	if d.LockFile != "" {
		return ""
	}
	spec := d.Spec
	if m := reRequirement.FindStringSubmatch(spec); d.Ecosystem == "PyPI" && m != nil {
		spec = m[2]
	}
	for _, term := range strings.FieldsFunc(afterOperator.ReplaceAllString(spec, "$1"), func(r rune) bool { return strings.ContainsRune(" ,|", r) }) {
		if m := allowed.FindStringSubmatch(term); m != nil {
			return m[1]
		}
	}
	return ""
}

// Installation says how the package was installed, as far as that is known. A fix needs it.
func (d DependencyEntry) Installation() map[string]any {
	out := map[string]any{}
	for name, value := range map[string]string{
		"spec": d.Spec, "pinned": d.Pinned, "section": d.Section, "tool": d.Tool, "tool_version": d.ToolVersion, "tool_path": d.ToolPath,
		"lock_file": d.LockFile, "venv_path": d.Venv,
	} {
		if value != "" {
			out[name] = value
		}
	}
	for name, value := range map[string]bool{
		"workspace": d.Workspace, "installed": d.Installed, "without_dev": d.WithoutDev, "builds": d.Builds,
		"vendored": d.Vendored, "replaced": d.Replaced, "generated": d.Generated, "split": d.Split,
	} {
		if value {
			out[name] = true
		}
	}
	if d.OwnerUID != nil {
		out["owner_uid"], out["own_home"], out["services"] = *d.OwnerUID, d.OwnHome, d.Services
	}
	return out
}

func exists(file string) bool {
	_, err := os.Stat(file)
	return err == nil
}

// upwards calls visit with dir and the directories above it up to root, until it returns true.
func upwards(root, dir string, visit func(dir string) bool) {
	for !visit(dir) && dir != filepath.Clean(root) && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
	}
}

// nodeTools are the package managers of Node.js, with their lock files and what they leave in node_modules.
var nodeTools = []struct{ name, lock, mark string }{
	{"pnpm", "pnpm-lock.yaml", ".modules.yaml"},
	{"yarn", "yarn.lock", ".yarn-integrity"},
	{"bun", "bun.lock", ".bun"},
	{"bun", "bun.lockb", ".bun"},
	{"npm", "npm-shrinkwrap.json", ".package-lock.json"},
	{"npm", "package-lock.json", ".package-lock.json"},
}

func installedNodePackages(root, dir, manifestPath, content string) []DependencyEntry {
	deps := ParsePackageJSON(manifestPath, content)
	// Programs of a workspace share the lock file and the packages of a directory above them.
	tool, lockDir, lockFile := "npm", "", ""
	upwards(root, dir, func(d string) bool {
		for _, t := range nodeTools {
			marked := exists(filepath.Join(d, "node_modules", t.mark))
			if exists(filepath.Join(d, t.lock)) && (lockFile == "" || marked) {
				tool, lockDir, lockFile = t.name, d, t.lock
			} else if marked && lockFile == "" {
				tool = t.name
			}
		}
		return lockFile != ""
	})
	locked := func(string, string) string { return "" }
	if lockFile != "" {
		if raw, err := os.ReadFile(filepath.Join(lockDir, lockFile)); err == nil {
			rel, _ := filepath.Rel(lockDir, dir)
			locked = lockedNodeVersions(tool, string(raw), filepath.ToSlash(rel))
			if tool == "yarn" && strings.Contains(string(raw), "__metadata:") {
				tool = "yarn-berry" // from version 2 on, with other commands
			}
		}
	}
	installed := func(name string) (version string) {
		upwards(root, dir, func(d string) bool {
			raw, err := os.ReadFile(filepath.Join(d, "node_modules", filepath.FromSlash(name), "package.json"))
			var pkg struct{ Version string }
			if err == nil && json.Unmarshal(raw, &pkg) == nil {
				version = pkg.Version
			}
			return version != ""
		})
		return version
	}

	var manifest packageJSONDoc
	_ = json.Unmarshal([]byte(content), &manifest)
	var pnpm struct{ Packages []string }
	raw, _ := os.ReadFile(filepath.Join(dir, "pnpm-workspace.yaml"))
	_ = yaml.Unmarshal(raw, &pnpm)
	workspace := lockFile != "" && lockDir != dir || len(manifest.Workspaces) > 0 || len(pnpm.Packages) > 0
	withoutDev := false
	for name := range manifest.DevDependencies {
		withoutDev = withoutDev || installed(name) == ""
	}
	for i := range deps {
		d := &deps[i]
		d.Tool, d.LockFile, d.Workspace, d.Builds = tool, lockFile, workspace, manifest.Scripts["build"] != ""
		if v := installed(d.Package); v != "" {
			d.Version, d.Installed, d.WithoutDev = v, true, withoutDev
		} else if v := locked(d.Package, d.Spec); v != "" {
			d.Version = v
		}
	}
	return deps
}

var reBunPackage = regexp.MustCompile(`(?m)^\s*"([^"]+)": \["(?:@[^@"]+/)?[^@"]+@([^"]+)"`)

// lockedNodeVersions returns the function that looks a package up in a lock file. dir is the directory of the program,
// seen from the lock file.
func lockedNodeVersions(tool, raw, dir string) func(name, spec string) string {
	versions := map[string]string{}
	byName := func(name, _ string) string { return versions[name] }
	switch tool {
	case "npm":
		var lock struct {
			Packages, Dependencies map[string]struct{ Version string }
		}
		_ = json.Unmarshal([]byte(raw), &lock)
		return func(name, _ string) string {
			for d := dir; ; d = path.Dir(d) {
				if p, ok := lock.Packages[path.Join(d, "node_modules", name)]; ok {
					return p.Version
				}
				if d == "." || d == "/" {
					return lock.Dependencies[name].Version // of npm before version 7
				}
			}
		}
	case "pnpm":
		type program struct {
			Dependencies         map[string]any
			OptionalDependencies map[string]any `yaml:"optionalDependencies"`
			DevDependencies      map[string]any `yaml:"devDependencies"`
		}
		var lock struct {
			program   `yaml:",inline"`
			Importers map[string]program
		}
		_ = yaml.Unmarshal([]byte(raw), &lock)
		p, ok := lock.Importers[dir]
		if !ok && dir == "." {
			p = lock.program
		}
		for _, group := range []map[string]any{p.DevDependencies, p.OptionalDependencies, p.Dependencies} {
			for name, v := range group {
				if m, ok := v.(map[string]any); ok {
					v = m["version"]
				}
				if s, ok := v.(string); ok {
					// The packages it was installed with follow the version.
					versions[name], _, _ = strings.Cut(strings.ReplaceAll(s, "_", "("), "(")
				}
			}
		}
	case "yarn":
		var wanted []string
		for _, line := range strings.Split(raw, "\n") {
			switch {
			case line != "" && !strings.ContainsAny(line[:1], " #\r") && strings.HasSuffix(strings.TrimSpace(line), ":"):
				wanted = strings.Split(strings.NewReplacer(`"`, "", "@npm:", "@").Replace(strings.TrimSuffix(strings.TrimSpace(line), ":")), ", ")
			case strings.HasPrefix(line, "  version"):
				for _, w := range wanted {
					versions[w] = strings.Trim(strings.TrimPrefix(line, "  version"), `: "`+"\r")
				}
			}
		}
		return func(name, spec string) string { return versions[name+"@"+spec] }
	case "bun":
		for _, m := range reBunPackage.FindAllStringSubmatch(raw, -1) {
			versions[m[1]] = m[2]
		}
	}
	return byName
}

func installedPythonPackages(dir, manifestPath, content string) []DependencyEntry {
	deps := ParseRequirementsTxt(manifestPath, content)
	venv := pythonEnvironment(dir)
	installed := map[string]string{}
	if venv != "" {
		packages, _ := filepath.Glob(filepath.Join(dir, venv, "lib", "python3*", "site-packages", "*.dist-info"))
		for _, p := range packages {
			name, version, _ := strings.Cut(strings.TrimSuffix(filepath.Base(p), ".dist-info"), "-")
			installed[pythonName(name)] = version
		}
	}
	for i := range deps {
		d := &deps[i]
		d.Tool = "pip"
		if venv != "" {
			d.Venv, d.Version, d.Installed, d.ToolVersion = path.Join(path.Dir(manifestPath), venv), installed[pythonName(d.Package)], true, installed["pip"]
		}
	}
	return deps
}

// pythonEnvironment returns the name of the virtual environment in dir, or "".
func pythonEnvironment(dir string) string {
	entries, _ := os.ReadDir(dir)
	var found []string
	for _, e := range entries {
		if exists(filepath.Join(dir, e.Name(), "pyvenv.cfg")) && exists(filepath.Join(dir, e.Name(), "bin", "pip")) {
			found = append(found, e.Name())
		}
	}
	for _, usual := range []string{".venv", "venv"} {
		if slices.Contains(found, usual) {
			return usual
		}
	}
	return strings.Join(found[:min(len(found), 1)], "")
}

var rePythonSeparators = regexp.MustCompile(`[-_.]+`)

// pythonName is the form in which Python compares the names of packages.
func pythonName(name string) string {
	return strings.ToLower(rePythonSeparators.ReplaceAllString(name, "-"))
}

var reUnitPaths = regexp.MustCompile(`(?m)^\s*(?:WorkingDirectory|Exec\w+)\s*=(.*)$`)

// DescribeInstallations adds what a change to the programs has to know about their host: who owns them, where their
// package manager is, and which services run them.
func DescribeInstallations(root string, deps []DependencyEntry, users []PasswdEntry) {
	units := map[string]string{}
	files, _ := filepath.Glob(filepath.Join(root, "etc", "systemd", "system", "*.service"))
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, m := range reUnitPaths.FindAllStringSubmatch(string(raw), -1) {
			units[filepath.Base(f)] += m[1] + "\n"
		}
	}
	for i := range deps {
		d := &deps[i]
		dir := path.Dir(d.ManifestPath)
		uid, known := -1, true
		for _, file := range []string{dir, d.ManifestPath, path.Join(dir, d.LockFile), path.Join(dir, "node_modules"), path.Join(dir, "go.sum"), path.Join(dir, "vendor"), cmp.Or(d.Venv, dir)} {
			info, err := os.Stat(filepath.Join(root, file))
			if err != nil {
				continue
			}
			owner, _ := credfile.OwnerOf(info)
			known = known && owner >= 0 && (uid < 0 || uid == owner)
			uid = owner
		}
		if uid < 0 || !known {
			continue // no account can change all of it
		}
		d.OwnerUID = &uid
		home := ""
		if j := slices.IndexFunc(users, func(u PasswdEntry) bool { return u.UID == uid }); j >= 0 {
			home = users[j].Home
			if info, err := os.Stat(filepath.Join(root, home)); err == nil {
				owner, _ := credfile.OwnerOf(info)
				d.OwnHome = owner == uid
			}
		}
		d.ToolPath = toolPath(root, home, strings.TrimSuffix(d.Tool, "-berry"))
		d.Services = []string{}
		for _, f := range files {
			if name := filepath.Base(f); namesDir(units[name], dir) {
				d.Services = append(d.Services, name)
			}
		}
	}
}

var rePathCharacter = regexp.MustCompile(`[\w./]`)

// namesDir reports whether text names the directory or something in it. The name can hold bytes that are no UTF-8, so
// it cannot be part of a regular expression.
func namesDir(text, dir string) bool {
	for from := 0; ; from++ {
		at := strings.Index(text[from:], dir)
		if at < 0 {
			return false
		}
		from += at
		after := text[from+len(dir):]
		if (from == 0 || !rePathCharacter.MatchString(text[from-1:from])) && (after == "" || strings.ContainsAny(after[:1], "/\" \t\n")) {
			return true
		}
	}
}

// toolPath returns the program an account finds under a name: in its home first, where version managers put theirs.
func toolPath(root, home, tool string) string {
	var dirs []string
	if home != "" {
		dirs, _ = filepath.Glob(filepath.Join(root, home, ".nvm", "versions", "node", "v*", "bin"))
		slices.SortFunc(dirs, func(a, b string) int { return cmp.Compare(nodeMajor(b), nodeMajor(a)) })
		for _, own := range []string{".volta/bin", ".local/share/pnpm", ".local/bin"} {
			dirs = append(dirs, filepath.Join(root, home, own))
		}
	}
	for _, d := range []string{"/usr/local/bin", "/usr/bin", "/usr/local/go/bin", "/snap/bin"} {
		dirs = append(dirs, filepath.Join(root, d))
	}
	for _, d := range dirs {
		if file := filepath.Join(d, tool); tool != "" && exists(file) {
			return "/" + strings.TrimPrefix(strings.TrimPrefix(file, filepath.Clean(root)), "/")
		}
	}
	return ""
}

func nodeMajor(dir string) int {
	major, _, _ := strings.Cut(strings.TrimPrefix(filepath.Base(filepath.Dir(dir)), "v"), ".")
	n, _ := strconv.Atoi(major)
	return n
}
