package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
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
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("collectors: stat local_root %q: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("collectors: local_root %q is not a directory", root)
	}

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
		if hRaw, err := readOptionalFile(filepath.Join(root, "etc", "hostname")); err == nil && strings.TrimSpace(hRaw) != "" {
			hostname = strings.TrimSpace(hRaw)
		} else {
			hostname = targetID
		}
	}

	osRelRaw, _ := readOptionalFile(filepath.Join(root, "etc", "os-release"))
	osRel := ParseOSRelease(osRelRaw)

	passwdRaw, _ := readOptionalFile(filepath.Join(root, "etc", "passwd"))
	passwdEntries := ParsePasswd(passwdRaw)

	groupRaw, _ := readOptionalFile(filepath.Join(root, "etc", "group"))
	groupInfo := ParseGroups(groupRaw)

	sudoers := readLocalSudoers(root)
	authKeys := readLocalAuthorizedKeys(root, passwdEntries)

	lastlogRaw, _ := readOptionalFile(filepath.Join(root, "var", "log", "lastlog.txt"))
	if lastlogRaw == "" && root == "/" && c.CommandRunner != nil {
		if out, rErr := c.CommandRunner(ctx, lastlogCommand[0], lastlogCommand[1:]...); rErr == nil {
			lastlogRaw = string(out)
		}
	}
	authLogRaw, _ := readOptionalFile(filepath.Join(root, "var", "log", "auth.log"))
	earliest := ParseAuthLogEarliest(authLogRaw)
	if earliest != "" && !strings.Contains(lastlogRaw, "auth_log_earliest=") && !strings.Contains(lastlogRaw, "history_earliest=") {
		lastlogRaw = "auth_log_earliest=" + earliest + "\n" + lastlogRaw
	}
	lastlog := ParseLastlog(lastlogRaw, now)
	if lastlog.EarliestObservedAt == "" && earliest != "" {
		lastlog.EarliestObservedAt = earliest
	}

	packages := readLocalPackages(ctx, root, osRel.Ecosystem, c.CommandRunner)

	sections := readRecordedSections(root)
	liveRoot := root == "/" && c.CommandRunner != nil && len(sections) == 0
	if liveRoot {
		if out, rErr := readRunningSystem(ctx, c.CommandRunner); rErr == nil {
			sections = out
		} else if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	live := parseLiveSections(sections, daysSinceEpoch(now))
	tunnels := live.Tunnels

	ifacesRaw, _ := readOptionalFile(filepath.Join(root, "network", "interfaces.txt"))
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

	live.Sockets = enrichSocketsWithLocalServiceConfigs(root, live.Sockets)
	var sockets []SocketEntry
	sockets, packages = live.enrich(packages, tunnels, ipToIface)

	proxyRoutes := scanLocalProxyConfigs(root, target.ProxyConfigPaths)
	containers := scanLocalContainers(root, target.ComposePaths)
	deps := scanLocalDependencyManifests(ctx, root, target.RepoPaths, c.CommandRunner)
	if root == "/" {
		DescribeInstallations(root, deps, passwdEntries)
	}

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
		nopasswd := UserHasNoPasswdSudo(u.Username, groups, sudoers)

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
			interactive, forcedOnly, nopasswd, lastLoginVal, inactivePtr, histPtr, now,
		)
		live.describeAccount(&userFact, u.Username)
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

func readOptionalFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func readLocalSudoers(root string) []SudoerEntry {
	var out []SudoerEntry
	if mainRaw, err := readOptionalFile(filepath.Join(root, "etc", "sudoers")); err == nil {
		out = append(out, ParseSudoersSection(mainRaw, "/etc/sudoers")...)
	}
	sudoDir := filepath.Join(root, "etc", "sudoers.d")
	entries, err := os.ReadDir(sudoDir)
	if err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if n == "README" || strings.HasSuffix(n, ".bak") || strings.HasSuffix(n, "~") {
				continue
			}
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if raw, rErr := readOptionalFile(filepath.Join(sudoDir, n)); rErr == nil {
				out = append(out, ParseSudoersSection(raw, "/etc/sudoers.d/"+n)...)
			}
		}
	}
	return out
}

func readLocalAuthorizedKeys(root string, users []PasswdEntry) []AuthorizedKeyEntry {
	var out []AuthorizedKeyEntry
	for _, u := range users {
		if u.Home == "" {
			continue
		}
		dispPath := filepath.ToSlash(filepath.Join(u.Home, ".ssh", "authorized_keys"))
		realPath := filepath.Join(root, strings.TrimPrefix(u.Home, "/"), ".ssh", "authorized_keys")
		if raw, err := readOptionalFile(realPath); err == nil && strings.TrimSpace(raw) != "" {
			out = append(out, ParseAuthorizedKeysFile(u.Username, dispPath, raw)...)
		}
	}
	return out
}

func readLocalPackages(ctx context.Context, root, ecosystem string, runner CommandRunner) []PackageEntry {
	if dpkgRaw, err := readOptionalFile(filepath.Join(root, "var", "lib", "dpkg", "status")); err == nil && dpkgRaw != "" {
		return ParseDpkgStatus(dpkgRaw, ecosystem)
	}
	if apkRaw, err := readOptionalFile(filepath.Join(root, "lib", "apk", "db", "installed")); err == nil && apkRaw != "" {
		return ParseApkInstalled(apkRaw, ecosystem)
	}
	if rpmRaw, err := readOptionalFile(filepath.Join(root, "var", "lib", "rpm", "packages.txt")); err == nil && rpmRaw != "" {
		return ParsePackagesSection("manager=rpm\n"+rpmRaw, ecosystem)
	}
	if root != "/" || runner == nil {
		return nil
	}
	for _, argv := range [][]string{rpmCommand, rpmCommandOld} {
		if out, err := runner(ctx, argv[0], argv[1:]...); err == nil && len(out) > 0 {
			return ParsePackagesSection("manager=rpm\n"+string(out), ecosystem)
		}
	}
	return nil
}

func enrichSocketsWithLocalServiceConfigs(root string, sockets []SocketEntry) []SocketEntry {
	redisRaw, err := readOptionalFile(filepath.Join(root, "etc", "redis", "redis.conf"))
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
		if sockets[i].Process == "redis-server" || sockets[i].Service == "redis" || sockets[i].Port == 6379 {
			if !sockets[i].HasAuthInfo {
				sockets[i].HasAuthInfo = true
				sockets[i].AuthEnabled = hasRequirePass
			}
		}
	}
	return sockets
}

func scanLocalProxyConfigs(root string, extraPaths []string) []ProxyRouteEntry {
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
		fullDir := filepath.Join(root, relDir)
		if entries, err := os.ReadDir(fullDir); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					candidates = appendUniqueString(candidates, "/"+filepath.ToSlash(filepath.Join(relDir, e.Name())))
				}
			}
		}
	}

	var sectionBuf strings.Builder
	seen := make(map[string]bool)
	for _, rel := range candidates {
		dispPath, realPath := resolveVirtualAndRealPath(root, rel)
		if seen[dispPath] {
			continue
		}
		raw, err := readOptionalFile(realPath)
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

func scanLocalContainers(root string, extraComposePaths []string) []ContainerRuntimeEntry {
	composeFiles := discoverComposeFiles(root, extraComposePaths)
	composeByName := make(map[string]ContainerRuntimeEntry)
	var composeOrder []string

	for _, cf := range composeFiles {
		dispPath, realPath := resolveVirtualAndRealPath(root, cf)
		raw, err := readOptionalFile(realPath)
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
	inspectPath := filepath.Join(root, "docker", "containers_inspect.json")
	if inspectBytes, err := os.ReadFile(inspectPath); err == nil && len(inspectBytes) > 0 {
		if inspected, pErr := ParseContainersInspectJSON(inspectBytes); pErr == nil && len(inspected) > 0 {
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

func discoverComposeFiles(root string, extra []string) []string {
	var found []string
	found = append(found, extra...)

	searchDirs := []string{
		filepath.Join(root, "data", "coolify", "applications"),
		filepath.Join(root, "etc", "dokploy"),
		filepath.Join(root, "srv"),
		filepath.Join(root, "opt"),
	}
	for _, dir := range searchDirs {
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			base := strings.ToLower(d.Name())
			if base == "compose.yml" || base == "compose.yaml" || base == "docker-compose.yml" || base == "docker-compose.yaml" {
				rel, rErr := filepath.Rel(root, path)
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

// scanLocalDependencyManifests finds the programs that bring packages of their own along. The runner is nil when root is
// not the running system.
func scanLocalDependencyManifests(ctx context.Context, root string, repoPaths []string, runner CommandRunner) []DependencyEntry {
	var searchRoots []string
	for _, rp := range repoPaths {
		_, realPath := resolveVirtualAndRealPath(root, rp)
		if _, err := os.Stat(realPath); err == nil {
			searchRoots = appendUniqueString(searchRoots, realPath)
		}
	}
	for _, rel := range []string{"srv/apps", "apps", "opt", "srv"} {
		cand := filepath.Join(root, rel)
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			searchRoots = appendUniqueString(searchRoots, cand)
		}
	}

	var files []string
	for _, sr := range searchRoots {
		_ = filepath.WalkDir(sr, func(path string, d fs.DirEntry, err error) error {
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
				files = append(files, path)
			}
			return nil
		})
	}
	slices.Sort(files)
	files = withoutSystemPackages(ctx, root, slices.Compact(files), runner)

	// Skip embed-safe mirror `worker-go-manifest/go.mod.txt` if canonical `go.mod` exists.
	hasCanonicalGoMod := slices.ContainsFunc(files, func(f string) bool { return filepath.Base(f) == "go.mod" })

	var out []DependencyEntry
	for _, realPath := range files {
		virtPath := virtualManifestPath(root, realPath)
		if filepath.Base(realPath) == "go.mod.txt" {
			if hasCanonicalGoMod && strings.Contains(realPath, "-manifest") {
				continue
			}
			virtPath = strings.TrimSuffix(virtPath, ".txt")
		}
		if raw, err := readOptionalFile(realPath); err == nil {
			out = append(out, InstalledDependencies(root, realPath, virtPath, raw)...)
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
		raw, _ := readOptionalFile(list)
		for line := range strings.Lines(raw) {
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
