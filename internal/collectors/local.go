package collectors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// CommandRunner executes fixed read-only local diagnostic commands when inspecting live "/" without snapshot files.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// LocalCollector inspects a local filesystem root (or chroot snapshot) in strictly read-only mode.
type LocalCollector struct {
	Now           func() time.Time
	CommandRunner CommandRunner // nil: files only
	DockerClient  *DockerProxyCollector
}

// NewLocalCollector creates a read-only LocalCollector.
func NewLocalCollector() *LocalCollector {
	return &LocalCollector{
		Now:           func() time.Time { return time.Now().UTC() },
		CommandRunner: systemRunner.run,
		DockerClient:  NewDockerProxyCollector(nil),
	}
}

// ID returns the collector plugin identifier.
func (c *LocalCollector) ID() string { return "local" }

// Collect reads OS, account, package, network, reverse-proxy, Compose, and dependency facts from target.LocalRoot.
func (c *LocalCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root := strings.TrimSpace(target.LocalRoot)
	if root == "" {
		root = "/"
	}
	if err := checkDir("local_root", root); err != nil {
		return nil, err
	}
	files := &hostFiles{root: root}

	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}

	targetID := target.ID
	if targetID == "" {
		targetID = filepath.Base(root)
	}
	hostname := target.Name
	if hostname == "" {
		if hRaw, err := files.read("system", filepath.Join(root, "etc", "hostname")); err == nil && strings.TrimSpace(hRaw) != "" {
			hostname = strings.TrimSpace(hRaw)
		} else {
			hostname = targetID
		}
	}

	osRelRaw, _ := files.read("system", filepath.Join(root, "etc", "os-release"))
	osRel := ParseOSRelease(osRelRaw)

	passwdRaw, _ := files.read("accounts", filepath.Join(root, "etc", "passwd"))
	passwdEntries := ParsePasswd(passwdRaw)

	groupRaw, _ := files.read("accounts", filepath.Join(root, "etc", "group"))
	groupInfo := ParseGroups(groupRaw)

	lastlogRaw, _ := files.read("accounts", filepath.Join(root, "var", "log", "lastlog.txt"))
	if lastlogRaw == "" && root == "/" && c.CommandRunner != nil {
		if out, rErr := c.CommandRunner(ctx, lastlogCommand[0], lastlogCommand[1:]...); rErr == nil {
			lastlogRaw = string(out)
		}
	}
	authLogRaw, _ := files.read("accounts", filepath.Join(root, "var", "log", "auth.log"))
	earliest := ParseAuthLogEarliest(authLogRaw)
	if earliest != "" && !strings.Contains(lastlogRaw, "auth_log_earliest=") && !strings.Contains(lastlogRaw, "history_earliest=") {
		lastlogRaw = "auth_log_earliest=" + earliest + "\n" + lastlogRaw
	}
	lastlog := ParseLastlog(lastlogRaw, now)
	if lastlog.EarliestObservedAt == "" && earliest != "" {
		lastlog.EarliestObservedAt = earliest
	}

	packages := readLocalPackages(ctx, files, osRel.Ecosystem, c.CommandRunner)

	sections := readRecordedSections(files)
	liveRoot := root == "/" && c.CommandRunner != nil && len(sections) == 0
	if liveRoot {
		if out, odd, rErr := readRunningSystem(ctx, c.CommandRunner); rErr == nil {
			sections = out
			files.unread = append(files.unread, odd...)
		} else if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	live := parseLiveSections(sections, daysSinceEpoch(now))
	live.Network.NAT = live.natAddress(target)
	live.addLogins(&lastlog)
	var sudoers []SudoerEntry
	if raw, ok := sections["sudoers"]; ok {
		sudoers = ParseSudoersSection(raw, "/etc/sudoers")
	} else {
		sudoers = readLocalSudoers(files)
	}
	var authKeys []AuthorizedKeyEntry
	if raw, ok := sections["authorized_keys"]; ok {
		authKeys = ParseAuthorizedKeysSection(raw)
	} else {
		authKeys = readLocalAuthorizedKeys(files, passwdEntries)
	}
	tunnels := live.Tunnels

	ifacesRaw, _ := files.read("network", filepath.Join(root, "network", "interfaces.txt"))
	ipToIface := ParseInterfaces(ifacesRaw)
	if len(tunnels) == 0 && len(ipToIface) > 0 {
		for ip, iface := range ipToIface {
			if strings.HasPrefix(iface, "tailscale") || IsTailscaleIP(ip) {
				tunnels = append(tunnels, TunnelEntry{
					Kind:      "tailscale",
					Interface: iface,
					Addresses: []string{ip + "/32"},
					Process:   "tailscaled",
					Active:    true,
				})
			} else if strings.HasPrefix(iface, "wg") {
				tunnels = append(tunnels, TunnelEntry{
					Kind:      "wireguard",
					Interface: iface,
					Addresses: []string{ip + "/32"},
					Process:   "wireguard",
					Active:    true,
				})
			}
		}
	}

	live.Sockets = enrichSocketsWithLocalServiceConfigs(files, live.Sockets)
	var sockets []SocketEntry
	sockets, packages = live.enrich(packages, tunnels, ipToIface)

	proxyRoutes := scanLocalProxyConfigs(files, target.ProxyConfigPaths)
	containers := scanLocalContainers(files, target.ComposePaths)
	deps := scanLocalDependencyManifests(ctx, files, target.RepoPaths, c.CommandRunner)
	if root == "/" {
		DescribeInstallations(root, deps, passwdEntries)
	}
	live.Unread = append(live.Unread, files.unread...)

	var histPtr *int
	if lastlog.HasHistoryDays {
		v := lastlog.HistoryDays
		histPtr = &v
	}

	var facts []core.Fact
	meta := buildHostMetaFact(
		c.ID(), targetID, hostname, target.PublicIP, osRel.ID, osRel.VersionID, osRel.Ecosystem,
		histPtr, lastlog.EarliestObservedAt, now,
	)
	// A snapshot root may leave the file out; on the live root the sockets always belong to the result.
	if !live.SocketsRead && (root == "/" || sections["listening_sockets"] != "") {
		meta.Data[core.HostMetaSocketsUncollected] = true
	}
	if _, read := sections[credfile.AppSectionName]; !read && root == "/" {
		meta.Data[core.HostMetaFilesUncollected] = true
	}
	liveFacts := buildLiveFacts(c.ID(), targetID, &live, &meta, now)
	facts = append(facts, meta)
	facts = append(facts, liveFacts...)

	keysByUser := make(map[string][]AuthorizedKeyEntry)
	for _, k := range authKeys {
		keysByUser[k.Username] = append(keysByUser[k.Username], k)
	}

	for _, u := range passwdEntries {
		groups := ResolveUserGroups(u, groupInfo)
		interactive := IsInteractiveShell(u.Shell)
		forcedOnly := isForcedCommandOnlyUser(u.Username, keysByUser[u.Username])
		if forcedOnly {
			interactive = false
		}

		var lastLoginVal any
		var inactivePtr *int
		if ts, ok := lastlog.LastLoginByUser[u.Username]; ok {
			lastLoginVal = ts.UTC().Format(time.RFC3339)
			days := int(now.Sub(ts).Hours() / 24)
			if days < 0 {
				days = 0
			}
			inactivePtr = &days
		}

		userFact := buildHostUserFact(
			c.ID(), targetID, u.Username, u.UID, u.GID, u.Home, u.Shell, groups,
			interactive, forcedOnly, lastLoginVal, inactivePtr, histPtr, now,
		)
		live.describeAccount(&userFact, u.Username, groups, sudoers)
		facts = append(facts, userFact)
	}

	for _, k := range authKeys {
		facts = append(facts, buildAuthorizedKeyFact(c.ID(), targetID, k, now))
	}
	for i, s := range sudoers {
		facts = append(facts, buildSudoerFact(c.ID(), targetID, i, s, now))
	}
	for _, p := range packages {
		facts = append(facts, buildPackageFact(c.ID(), targetID, p, now))
	}
	for _, s := range sockets {
		facts = append(facts, buildSocketFact(c.ID(), targetID, s, now))
	}
	for _, t := range tunnels {
		facts = append(facts, buildTunnelFact(c.ID(), targetID, t, now))
	}
	for i, r := range proxyRoutes {
		facts = append(facts, buildProxyRouteFact(c.ID(), targetID, i, r, now))
	}
	for _, cnt := range containers {
		facts = append(facts, buildContainerRuntimeFact(c.ID(), targetID, cnt, now))
	}
	var running []core.Fact
	for _, cnt := range live.Containers {
		running = append(running, buildContainerRuntimeFact(c.ID(), targetID, cnt, now))
	}
	facts = mergeContainerFacts(facts, running)
	facts = append(facts, live.appFileFacts(c.ID(), targetID, passwdEntries, groupInfo, now)...)
	if root == "/" && runtime.GOOS == "linux" {
		credFiles := credfile.Discover(ctx, root).Files
		live.addReaders(credFiles, passwdEntries, groupInfo)
		facts = append(facts, credfile.BuildFacts(c.ID(), targetID, "local", credFiles, now)...)
	}
	if live.ContainersRead {
		facts = append(facts, buildContainerInventoryFact(c.ID(), targetID, "collector", len(live.Containers), now))
	}
	for _, dep := range deps {
		facts = append(facts, buildRepoDependencyFact(c.ID(), targetID, dep, now))
	}

	if strings.TrimSpace(target.DockerProxyURL) != "" {
		dc := c.DockerClient
		if dc == nil {
			dc = NewDockerProxyCollector(nil)
		}
		dFacts, err := dc.Collect(ctx, target)
		if err != nil {
			return nil, err
		}
		facts = mergeContainerFacts(facts, dFacts)
	}

	return facts, nil
}

// checkDir returns an error when dir, the value of a target setting, is not a directory that KYUU may enter.
func checkDir(setting, dir string) error {
	info, err := os.Stat(strings.TrimSuffix(dir, "/") + "/.") // the dot needs permission to enter the directory
	if err != nil {
		return fmt.Errorf("collectors: stat %s %q: %w", setting, dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("collectors: %s %q is not a directory", setting, dir)
	}
	return nil
}

// hostFiles reads the files of a host below root. It lists in unread what it had no permission for.
type hostFiles struct {
	root   string
	unread []UnreadItem
}

// read returns the text of the file at path, which belongs to a section of the host.
func (h *hostFiles) read(section, path string) (string, error) {
	b, err := os.ReadFile(path)
	h.note(section, path, err)
	return string(b), err
}

func (h *hostFiles) note(section, path string, err error) {
	if errors.Is(err, fs.ErrPermission) {
		h.unread = append(h.unread, UnreadItem{Section: section, What: virtualManifestPath(h.root, path), Reason: "permission denied"})
	}
}

// markUnread adds unread to the unread parts of the host.meta fact in facts.
func (h *hostFiles) markUnread(facts []core.Fact) {
	if len(h.unread) == 0 {
		return
	}
	for i, f := range facts {
		if f.Kind == FactHostMeta {
			parts, _ := f.Data[core.HostMetaUnread].([]string)
			f.Data[core.HostMetaUnread] = append(parts, summarizeUnread(h.unread)...)
			facts[i].ContentHash = core.ComputeContentHash(f.Kind, f.Key, f.Data)
		}
	}
}

func readLocalSudoers(files *hostFiles) []SudoerEntry {
	var out []SudoerEntry
	if mainRaw, err := files.read("sudoers", filepath.Join(files.root, "etc", "sudoers")); err == nil {
		out = append(out, ParseSudoersSection(mainRaw, "/etc/sudoers")...)
	}
	sudoDir := filepath.Join(files.root, "etc", "sudoers.d")
	entries, err := os.ReadDir(sudoDir)
	files.note("sudoers", sudoDir, err)
	if err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			// sudo ignores the other names too.
			n := e.Name()
			if n == "README" || strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
				continue
			}
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if raw, rErr := files.read("sudoers", filepath.Join(sudoDir, n)); rErr == nil {
				out = append(out, ParseSudoersSection(raw, "/etc/sudoers.d/"+n)...)
			}
		}
	}
	return out
}

func readLocalAuthorizedKeys(files *hostFiles, users []PasswdEntry) []AuthorizedKeyEntry {
	var out []AuthorizedKeyEntry
	for _, u := range users {
		if u.Home == "" {
			continue
		}
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			file := filepath.ToSlash(filepath.Join(u.Home, ".ssh", name))
			if raw, err := files.read("accounts", filepath.Join(files.root, strings.TrimPrefix(file, "/"))); err == nil {
				out = append(out, ParseAuthorizedKeysFile(u.Username, file, raw)...)
			}
		}
	}
	return out
}

func readLocalPackages(ctx context.Context, files *hostFiles, ecosystem string, runner CommandRunner) []PackageEntry {
	if dpkgRaw, err := files.read("packages", filepath.Join(files.root, "var", "lib", "dpkg", "status")); err == nil && dpkgRaw != "" {
		return ParseDpkgStatus(dpkgRaw, ecosystem)
	}
	if apkRaw, err := files.read("packages", filepath.Join(files.root, "lib", "apk", "db", "installed")); err == nil && apkRaw != "" {
		return ParseApkInstalled(apkRaw, ecosystem)
	}
	if rpmRaw, err := files.read("packages", filepath.Join(files.root, "var", "lib", "rpm", "packages.txt")); err == nil && rpmRaw != "" {
		return ParsePackagesSection("manager=rpm\n"+rpmRaw, ecosystem)
	}
	if files.root != "/" || runner == nil {
		return nil
	}
	for _, argv := range [][]string{rpmCommand, rpmCommandOld} {
		if out, err := runner(ctx, argv[0], argv[1:]...); err == nil && len(out) > 0 {
			return ParsePackagesSection("manager=rpm\n"+string(out), ecosystem)
		}
	}
	return nil
}

func enrichSocketsWithLocalServiceConfigs(files *hostFiles, sockets []SocketEntry) []SocketEntry {
	redisRaw, err := files.read("redis", filepath.Join(files.root, "etc", "redis", "redis.conf"))
	if err != nil {
		return sockets
	}
	hasRequirePass := false
	for _, rawLine := range strings.Split(redisRaw, "\n") {
		line := stripHashComment(rawLine)
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "requirepass") && fields[1] != `""` {
			hasRequirePass = true
			break
		}
	}
	for i := range sockets {
		if sockets[i].Service == "redis" && !sockets[i].HasAuthInfo {
			sockets[i].HasAuthInfo = true
			sockets[i].AuthEnabled = hasRequirePass
		}
	}
	return sockets
}

func scanLocalProxyConfigs(files *hostFiles, extraPaths []string) []ProxyRouteEntry {
	candidates := []string{
		"/etc/caddy/Caddyfile",
		"/etc/nginx/nginx.conf",
		"/etc/traefik/traefik.yml",
		"/data/coolify/proxy/traefik.yml",
		"/data/coolify/proxy/dynamic/routes.yml",
	}
	candidates = append(candidates, extraPaths...)

	// Also discover dynamic Traefik YAML or NPM proxy_host configs if directories exist.
	for _, relDir := range []string{"etc/traefik/dynamic", "data/coolify/proxy/dynamic", "data/nginx/proxy_host"} {
		fullDir := filepath.Join(files.root, relDir)
		entries, err := os.ReadDir(fullDir)
		files.note("proxy", fullDir, err)
		for _, e := range entries {
			if !e.IsDir() {
				candidates = appendUniqueString(candidates, "/"+filepath.ToSlash(filepath.Join(relDir, e.Name())))
			}
		}
	}

	var sectionBuf strings.Builder
	seen := make(map[string]bool)
	for _, rel := range candidates {
		dispPath, realPath := resolveVirtualAndRealPath(files.root, rel)
		if seen[dispPath] {
			continue
		}
		raw, err := files.read("proxy", realPath)
		if err != nil || strings.TrimSpace(raw) == "" {
			continue
		}
		seen[dispPath] = true
		sectionBuf.WriteString("[" + dispPath + "]\n")
		sectionBuf.WriteString(raw)
		if !strings.HasSuffix(raw, "\n") {
			sectionBuf.WriteByte('\n')
		}
	}
	if sectionBuf.Len() == 0 {
		return nil
	}
	return ParseProxyConfigsSection(sectionBuf.String())
}

func scanLocalContainers(files *hostFiles, extraComposePaths []string) []ContainerRuntimeEntry {
	composeFiles := discoverComposeFiles(files, extraComposePaths)
	composeByName := make(map[string]ContainerRuntimeEntry)
	var composeOrder []string

	for _, cf := range composeFiles {
		dispPath, realPath := resolveVirtualAndRealPath(files.root, cf)
		raw, err := files.read("containers", realPath)
		if err != nil {
			continue
		}
		entries, err := ParseComposeFile(dispPath, raw)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if _, exists := composeByName[entry.Name]; !exists {
				composeOrder = append(composeOrder, entry.Name)
			}
			composeByName[entry.Name] = entry
		}
	}

	// Merge with docker/containers_inspect.json if present in snapshot root
	inspectPath := filepath.Join(files.root, "docker", "containers_inspect.json")
	if inspectRaw, err := files.read("containers", inspectPath); err == nil && inspectRaw != "" {
		if inspected, pErr := ParseContainersInspectJSON([]byte(inspectRaw)); pErr == nil && len(inspected) > 0 {
			for i := range inspected {
				if comp, ok := composeByName[inspected[i].Name]; ok {
					if inspected[i].ComposePath == "" {
						inspected[i].ComposePath = comp.ComposePath
					}
					if inspected[i].Platform == "" {
						inspected[i].Platform = comp.Platform
					}
				}
			}
			return inspected
		}
	}

	out := make([]ContainerRuntimeEntry, 0, len(composeOrder))
	for _, name := range composeOrder {
		out = append(out, composeByName[name])
	}
	return out
}

func discoverComposeFiles(files *hostFiles, extra []string) []string {
	var found []string
	found = append(found, extra...)

	searchDirs := []string{
		filepath.Join(files.root, "data", "coolify", "applications"),
		filepath.Join(files.root, "etc", "dokploy"),
		filepath.Join(files.root, "srv"),
		filepath.Join(files.root, "opt"),
	}
	for _, dir := range searchDirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			files.note("containers", path, err)
			if err != nil || d.IsDir() {
				return nil
			}
			base := strings.ToLower(d.Name())
			if base == "compose.yml" || base == "compose.yaml" || base == "docker-compose.yml" || base == "docker-compose.yaml" {
				rel, rErr := filepath.Rel(files.root, path)
				if rErr == nil {
					found = appendUniqueString(found, "/"+filepath.ToSlash(rel))
				}
			}
			return nil
		})
	}
	sort.Strings(found)
	return found
}

// scanLocalDependencyManifests finds the programs that bring packages of their own along. The runner is nil when the
// files are not those of the running system.
func scanLocalDependencyManifests(ctx context.Context, files *hostFiles, repoPaths []string, runner CommandRunner) []DependencyEntry {
	var searchRoots []string
	for _, rp := range repoPaths {
		_, realPath := resolveVirtualAndRealPath(files.root, rp)
		searchRoots = appendUniqueString(searchRoots, realPath)
	}
	for _, rel := range []string{"srv/apps", "apps", "opt", "srv"} {
		searchRoots = appendUniqueString(searchRoots, filepath.Join(files.root, rel))
	}

	var manifests []string
	for _, sr := range searchRoots {
		_ = filepath.WalkDir(sr, func(path string, d fs.DirEntry, err error) error {
			files.note("dependencies", path, err)
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if holdsInstalledPackages(path) {
					return filepath.SkipDir
				}
				return nil
			}
			switch d.Name() {
			case "package.json", "go.mod", "go.mod.txt", "requirements.txt", "Dockerfile":
				manifests = append(manifests, path)
			}
			return nil
		})
	}
	slices.Sort(manifests)
	manifests = withoutSystemPackages(ctx, files.root, slices.Compact(manifests), runner)

	// Skip embed-safe mirror `worker-go-manifest/go.mod.txt` if canonical `go.mod` exists.
	hasCanonicalGoMod := slices.ContainsFunc(manifests, func(f string) bool { return filepath.Base(f) == "go.mod" })

	var out []DependencyEntry
	for _, realPath := range manifests {
		virtPath := virtualManifestPath(files.root, realPath)
		if filepath.Base(realPath) == "go.mod.txt" {
			if hasCanonicalGoMod && strings.Contains(realPath, "-manifest") {
				continue
			}
			virtPath = strings.TrimSuffix(virtPath, ".txt")
		}
		if raw, err := files.read("dependencies", realPath); err == nil {
			out = append(out, InstalledDependencies(files.root, realPath, virtPath, raw)...)
		}
	}
	return out
}

// holdsInstalledPackages reports whether a package manager filled the directory. The manifests in it are those of
// other people's programs.
func holdsInstalledPackages(dir string) bool {
	switch filepath.Base(dir) {
	case "node_modules", ".git", "vendor", "site-packages", "dist-packages":
		return true
	case "mod":
		return filepath.Base(filepath.Dir(dir)) == "pkg" // of Go
	}
	return exists(filepath.Join(dir, "pyvenv.cfg")) || exists(filepath.Join(dir, "conda-meta"))
}

// withoutSystemPackages leaves out the files that came with a package of the system, which updates them too.
func withoutSystemPackages(ctx context.Context, root string, files []string, runner CommandRunner) []string {
	if len(files) == 0 {
		return nil
	}
	packaged := map[string]bool{}
	lists, _ := filepath.Glob(filepath.Join(root, "var", "lib", "dpkg", "info", "*.list"))
	for _, list := range lists {
		raw, _ := os.ReadFile(list)
		for line := range strings.Lines(string(raw)) {
			packaged[filepath.Join(root, strings.TrimSuffix(line, "\n"))] = true
		}
	}
	if len(lists) == 0 && root == "/" && runner != nil {
		// rpm names the directories of its files. The two that everybody shares say nothing.
		if out, err := runner(ctx, rpmDirsCommand[0], rpmDirsCommand[1:]...); err == nil {
			dirs := strings.Split(string(out), "\n")
			for _, f := range files {
				dir := filepath.Dir(f) + "/"
				packaged[f] = dir != "/opt/" && dir != "/srv/" && slices.Contains(dirs, dir)
			}
		}
	}
	return slices.DeleteFunc(files, func(f string) bool { return packaged[f] })
}

func virtualManifestPath(root, realPath string) string {
	if root == "/" {
		return filepath.ToSlash(realPath)
	}
	rel, err := filepath.Rel(root, realPath)
	if err != nil {
		return filepath.ToSlash(realPath)
	}
	slashRel := filepath.ToSlash(rel)
	// Map top-level fixture `apps/...` to `/srv/apps/...` when `/srv/apps` is not separately present.
	if strings.HasPrefix(slashRel, "apps/") {
		if _, err := os.Stat(filepath.Join(root, "srv", "apps")); err != nil {
			return "/srv/" + slashRel
		}
	}
	return "/" + strings.TrimPrefix(slashRel, "/")
}

func resolveVirtualAndRealPath(root, pathSpec string) (dispPath, realPath string) {
	if filepath.IsAbs(pathSpec) {
		if root != "/" && strings.HasPrefix(pathSpec, filepath.Clean(root)+string(filepath.Separator)) {
			rel, _ := filepath.Rel(root, pathSpec)
			return "/" + filepath.ToSlash(rel), pathSpec
		}
		if root == "/" {
			return filepath.ToSlash(pathSpec), pathSpec
		}
		return filepath.ToSlash(pathSpec), filepath.Join(root, strings.TrimPrefix(pathSpec, "/"))
	}
	cleanRel := filepath.ToSlash(strings.TrimPrefix(pathSpec, "./"))
	return "/" + cleanRel, filepath.Join(root, pathSpec)
}

func mergeContainerFacts(existing, incoming []core.Fact) []core.Fact {
	if len(incoming) == 0 {
		return existing
	}
	idxByKey := make(map[string]int)
	for i, f := range existing {
		if f.Kind == FactContainerRuntime {
			idxByKey[f.Key] = i
		}
	}
	for _, f := range incoming {
		if f.Kind == FactContainerRuntime {
			if idx, ok := idxByKey[f.Key]; ok {
				// Preserve compose_path if existing Compose parse discovered it
				if f.Data["compose_path"] == "" && existing[idx].Data["compose_path"] != "" {
					f.Data["compose_path"] = existing[idx].Data["compose_path"]
					f.ContentHash = core.ComputeContentHash(f.Kind, f.Key, f.Data)
				}
				existing[idx] = f
				continue
			}
		}
		existing = append(existing, f)
	}
	return existing
}
