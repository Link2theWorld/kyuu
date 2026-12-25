package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

type externalViewCtxKey struct{}

// WithExternalView returns a child context overriding the ExternalViewConfig used during fixture collection.
func WithExternalView(ctx context.Context, cfg core.ExternalViewConfig) context.Context {
	return context.WithValue(ctx, externalViewCtxKey{}, cfg)
}

// FixtureCollector reads TargetTypeFixture directories (host_snapshot.json, collector_output.txt,
// external_view.json, and raw Compose/proxy/manifest files in demo/fixtures/host-0X).
// It strictly respects ExternalView configuration: external_view.json is skipped and ports are NOT
// marked externally verified when ExternalView is disabled (ExternalViewNone).
type FixtureCollector struct {
	Config *core.Config
}

// NewFixtureCollector creates a FixtureCollector governed by cfg (defaults to ExternalViewNone when cfg is nil).
func NewFixtureCollector(cfg *core.Config) *FixtureCollector {
	return &FixtureCollector{Config: cfg}
}

// ID returns the collector plugin identifier.
func (c *FixtureCollector) ID() string { return "fixture" }

func (c *FixtureCollector) effectiveExternalView(ctx context.Context) core.ExternalViewConfig {
	if ctx != nil {
		if ov, ok := ctx.Value(externalViewCtxKey{}).(core.ExternalViewConfig); ok {
			return ov
		}
	}
	if c.Config != nil {
		return c.Config.ExternalView
	}
	return core.ExternalViewConfig{Mode: core.ExternalViewNone}
}

// Collect reads deterministic fixture facts for target.
func (c *FixtureCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := strings.TrimSpace(target.FixturePath)
	if dir == "" {
		dir = strings.TrimSpace(target.LocalRoot)
	}
	if dir == "" {
		return nil, fmt.Errorf("collectors: target %q missing fixture_path", target.ID)
	}
	if err := checkDir("fixture_path", dir); err != nil {
		return nil, err
	}

	extCfg := c.effectiveExternalView(ctx)
	extEnabled := IsExternalViewEnabled(extCfg)

	var extView *fixtureExternalViewDoc
	openExtPorts := make(map[int]bool)
	if extEnabled {
		raw, err := readFixtureFile(dir, "external_view.json")
		if err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			extView = &fixtureExternalViewDoc{}
			if err := json.Unmarshal(raw, extView); err != nil {
				return nil, fmt.Errorf("collectors: parse external_view.json: %w", err)
			}
			for _, p := range extView.OpenTCPPorts {
				openExtPorts[p] = true
			}
		}
	}

	snapBytes, err := readFixtureFile(dir, "host_snapshot.json")
	if err != nil {
		return nil, err
	}
	if len(snapBytes) > 0 {
		return c.collectFromSnapshot(target, dir, snapBytes, extEnabled, extView, openExtPorts)
	}

	outBytes, err := readFixtureFile(dir, "collector_output.txt")
	if err != nil {
		return nil, err
	}
	if len(outBytes) > 0 {
		return c.collectFromCollectorOutput(target, dir, string(outBytes), extEnabled, extView, openExtPorts)
	}

	// Fallback: raw rootfs tree inside fixture directory
	lc := NewLocalCollector()
	lc.CommandRunner = nil
	localTarget := target
	localTarget.LocalRoot = dir
	facts, err := lc.Collect(ctx, localTarget)
	if err != nil {
		return nil, err
	}
	return c.finalizeFallbackFacts(target, facts, extEnabled, extView, openExtPorts), nil
}

// readFixtureFile returns nil for a file that is not there.
func readFixtureFile(dir, name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("collectors: read %s: %w", name, err)
	}
	return b, nil
}

type fixtureExternalViewDoc struct {
	Host         string `json:"host"`
	PublicIP     string `json:"public_ip"`
	Source       string `json:"source"`
	CheckedAt    string `json:"checked_at"`
	OpenTCPPorts []int  `json:"open_tcp_ports"`
}

type hostSnapshotDoc struct {
	HostID      string `json:"host_id"`
	Hostname    string `json:"hostname"`
	PublicIP    string `json:"public_ip"`
	CollectedAt string `json:"collected_at"`
	OS          struct {
		ID        string `json:"id"`
		VersionID string `json:"version_id"`
		Codename  string `json:"codename"`
		Ecosystem string `json:"ecosystem"`
	} `json:"os"`
	LoginHistoryWindow struct {
		EarliestObservedAt string `json:"earliest_observed_at"`
		HistoryDays        *int   `json:"history_days"`
	} `json:"login_history_window"`
	Users []struct {
		Username          string   `json:"username"`
		UID               int      `json:"uid"`
		GID               int      `json:"gid"`
		Home              string   `json:"home"`
		Shell             string   `json:"shell"`
		Groups            []string `json:"groups"`
		InteractiveShell  bool     `json:"interactive_shell"`
		ForcedCommandOnly bool     `json:"forced_command_only"`
		NopasswdSudo      bool     `json:"nopasswd_sudo"`
		Nopasswd          bool     `json:"nopasswd"`
		LastLoginAt       *string  `json:"last_login_at"`
		InactiveDays      *int     `json:"inactive_days"`
		HistoryDays       *int     `json:"history_days"`
	} `json:"users"`
	AuthorizedKeys []struct {
		Username      string `json:"username"`
		Path          string `json:"path"`
		KeyType       string `json:"key_type"`
		PublicKey     string `json:"public_key"`
		Fingerprint   string `json:"fingerprint"`
		Comment       string `json:"comment"`
		ForcedCommand string `json:"forced_command"`
	} `json:"authorized_keys"`
	Sudoers []struct {
		File      string   `json:"file"`
		Principal string   `json:"principal"`
		Nopasswd  bool     `json:"nopasswd"`
		Commands  []string `json:"commands"`
	} `json:"sudoers"`
	Packages []struct {
		Name          string `json:"name"`
		Source        string `json:"source"`
		Version       string `json:"version"`
		Ecosystem     string `json:"ecosystem"`
		Manager       string `json:"manager"`
		Running       bool   `json:"running"`
		ListeningPort *int   `json:"listening_port"`
	} `json:"packages"`
	DependencyManifests []struct {
		Path             string `json:"path"`
		FixtureRelPath   string `json:"fixture_rel_path"`
		EmbedSafeRelPath string `json:"embed_safe_rel_path"`
		Ecosystem        string `json:"ecosystem"`
		Scope            string `json:"scope"`
		Dependencies     []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"dependencies"`
	} `json:"dependency_manifests"`
	StaticSecretMetadata []struct {
		Location         string `json:"location"`
		FixtureRelPath   string `json:"fixture_rel_path"`
		Line             int    `json:"line"`
		KeyName          string `json:"key_name"`
		SecretKind       string `json:"secret_kind"`
		Scope            string `json:"scope"`
		ValueSHA256      string `json:"value_sha256"`
		EstimatedAgeDays int    `json:"estimated_age_days"`
	} `json:"static_secret_metadata"`
	ListeningSockets []struct {
		Proto            string `json:"proto"`
		BindAddress      string `json:"bind_address"`
		Interface        string `json:"interface"`
		Port             int    `json:"port"`
		Process          string `json:"process"`
		Service          string `json:"service"`
		Package          string `json:"package"`
		Version          string `json:"version"`
		AuthEnabled      *bool  `json:"auth_enabled"`
		ProtectedMode    *bool  `json:"protected_mode"`
		Tunnel           string `json:"tunnel"`
		FirewallAllowed  bool   `json:"firewall_allowed"`
		ExternalVerified bool   `json:"external_verified"`
	} `json:"listening_sockets"`
	Tunnels []struct {
		Kind      string   `json:"kind"`
		Interface string   `json:"interface"`
		Addresses []string `json:"addresses"`
		Process   string   `json:"process"`
		Upstream  string   `json:"upstream"`
		Hostname  string   `json:"hostname"`
		Active    bool     `json:"active"`
	} `json:"tunnels"`
	ReverseProxies []struct {
		Kind       string `json:"kind"`
		ConfigPath string `json:"config_path"`
		Routes     []struct {
			Host        string   `json:"host"`
			Listen      string   `json:"listen"`
			Path        string   `json:"path"`
			Entrypoints []string `json:"entrypoints"`
			Upstream    string   `json:"upstream"`
			Public      bool     `json:"public"`
		} `json:"routes"`
	} `json:"reverse_proxies"`
	Containers []struct {
		Name                string   `json:"name"`
		Image               string   `json:"image"`
		ComposePath         string   `json:"compose_path"`
		User                string   `json:"user"`
		Privileged          bool     `json:"privileged"`
		DockerSockMounted   bool     `json:"docker_sock_mounted"`
		SensitiveHostMounts []string `json:"sensitive_host_mounts"`
		DangerousCaps       []string `json:"dangerous_caps"`
		Ports               []string `json:"ports"`
	} `json:"containers"`
	// Facts holds facts about the running system the way the collector reports them, such as host.services.
	Facts []struct {
		Kind string         `json:"kind"`
		Data map[string]any `json:"data"`
	} `json:"facts"`
}

func (c *FixtureCollector) collectFromSnapshot(
	target core.TargetConfig,
	dir string,
	snapBytes []byte,
	extEnabled bool,
	extView *fixtureExternalViewDoc,
	openExtPorts map[int]bool,
) ([]core.Fact, error) {
	var snap hostSnapshotDoc
	if err := json.Unmarshal(snapBytes, &snap); err != nil {
		return nil, fmt.Errorf("collectors: parse host_snapshot.json in %q: %w", dir, err)
	}

	targetID := target.ID
	if targetID == "" {
		targetID = snap.HostID
	}
	hostname := snap.Hostname
	if hostname == "" {
		hostname = targetID
	}
	pubIP := target.PublicIP
	if pubIP == "" {
		pubIP = snap.PublicIP
	}

	collectedAt := time.Now().UTC()
	if ts, ok := parseFlexibleTimestamp(snap.CollectedAt); ok {
		collectedAt = ts
	}

	ecosystem := snap.OS.Ecosystem
	if ecosystem == "" {
		ecosystem = CanonicalEcosystem(snap.OS.ID, snap.OS.VersionID)
	}

	var facts []core.Fact
	facts = append(facts, buildHostMetaFact(
		c.ID(), targetID, hostname, pubIP, snap.OS.ID, snap.OS.VersionID, ecosystem,
		snap.LoginHistoryWindow.HistoryDays, snap.LoginHistoryWindow.EarliestObservedAt, collectedAt,
	))

	sudoEntries := make([]SudoerEntry, 0, len(snap.Sudoers))
	for _, s := range snap.Sudoers {
		sudoEntries = append(sudoEntries, SudoerEntry{
			File:      s.File,
			Principal: s.Principal,
			AsRoot:    true,
			NoPasswd:  s.Nopasswd,
			Commands:  s.Commands,
		})
	}

	for _, u := range snap.Users {
		rules := sudoEntries
		if u.NopasswdSudo || u.Nopasswd {
			rules = append([]SudoerEntry{{Principal: u.Username, AsRoot: true, NoPasswd: true, Commands: []string{"ALL"}}}, rules...)
		}
		var lastLoginVal any
		if u.LastLoginAt != nil && *u.LastLoginAt != "" {
			lastLoginVal = *u.LastLoginAt
		}
		histDays := u.HistoryDays
		if histDays == nil {
			histDays = snap.LoginHistoryWindow.HistoryDays
		}
		userFact := buildHostUserFact(
			c.ID(), targetID, u.Username, u.UID, u.GID, u.Home, u.Shell, u.Groups,
			u.InteractiveShell, u.ForcedCommandOnly, lastLoginVal, u.InactiveDays, histDays, collectedAt,
		)
		(&liveSections{}).describeAccount(&userFact, u.Username, u.Groups, rules)
		facts = append(facts, userFact)
	}

	for _, ak := range snap.AuthorizedKeys {
		fp := ak.Fingerprint
		if fp == "" {
			if parsed, ok := ParseAuthorizedKeyLine(ak.Username, ak.Path, ak.PublicKey); ok {
				fp = parsed.Fingerprint
			}
		}
		facts = append(facts, buildAuthorizedKeyFact(c.ID(), targetID, AuthorizedKeyEntry{
			Username:      ak.Username,
			Path:          ak.Path,
			KeyType:       ak.KeyType,
			PublicKey:     ak.PublicKey,
			Fingerprint:   fp,
			Comment:       ak.Comment,
			ForcedCommand: ak.ForcedCommand,
		}, collectedAt))
	}

	for i, s := range sudoEntries {
		facts = append(facts, buildSudoerFact(c.ID(), targetID, i, s, collectedAt))
	}

	// Build port -> running lookup from listening_sockets so host.package running/listening_port are always consistent.
	portByPkg := make(map[string]int)
	for _, ls := range snap.ListeningSockets {
		if ls.Package != "" {
			if portByPkg[ls.Package] == 0 || IsWildcardBind(ls.BindAddress) {
				portByPkg[ls.Package] = ls.Port
			}
		}
	}

	for _, p := range snap.Packages {
		eco := p.Ecosystem
		if eco == "" {
			eco = ecosystem
		}
		mgr := p.Manager
		if mgr == "" {
			mgr = "dpkg"
		}
		port := 0
		if p.ListeningPort != nil {
			port = *p.ListeningPort
		} else if sp, ok := portByPkg[p.Name]; ok {
			port = sp
		}
		running := p.Running || port > 0
		facts = append(facts, buildPackageFact(c.ID(), targetID, PackageEntry{
			Name:          p.Name,
			Source:        p.Source,
			Version:       p.Version,
			Ecosystem:     eco,
			Manager:       mgr,
			Running:       running,
			ListeningPort: port,
		}, collectedAt))
	}

	for _, ls := range snap.ListeningSockets {
		hasAuth := ls.AuthEnabled != nil
		authEnabled := false
		if ls.AuthEnabled != nil {
			authEnabled = *ls.AuthEnabled
		}
		extVerified := false
		if extEnabled {
			extVerified = ls.ExternalVerified || openExtPorts[ls.Port]
		}
		sockFact := buildSocketFact(c.ID(), targetID, SocketEntry{
			Proto:            ls.Proto,
			BindAddress:      ls.BindAddress,
			Interface:        ls.Interface,
			Port:             ls.Port,
			Process:          ls.Process,
			Service:          ls.Service,
			Package:          ls.Package,
			Version:          ls.Version,
			AuthEnabled:      authEnabled,
			HasAuthInfo:      hasAuth,
			Tunnel:           normalizeTunnelKind(ls.Tunnel),
			FirewallAllowed:  ls.FirewallAllowed,
			ExternalVerified: extVerified,
		}, collectedAt)
		if ls.ProtectedMode != nil {
			sockFact.Data["protected_mode"] = *ls.ProtectedMode
			sockFact.ContentHash = core.ComputeContentHash(sockFact.Kind, sockFact.Key, sockFact.Data)
		}
		facts = append(facts, sockFact)
	}

	for _, t := range snap.Tunnels {
		facts = append(facts, buildTunnelFact(c.ID(), targetID, TunnelEntry{
			Kind:      normalizeTunnelKind(t.Kind),
			Interface: t.Interface,
			Addresses: t.Addresses,
			Process:   t.Process,
			Upstream:  t.Upstream,
			Hostname:  t.Hostname,
			Active:    t.Active,
		}, collectedAt))
	}

	// Reverse proxies: load from snapshot, falling back to raw config files in fixture dir.
	files := &hostFiles{root: dir}
	if len(snap.ReverseProxies) > 0 {
		routeIdx := 0
		for _, rp := range snap.ReverseProxies {
			for _, r := range rp.Routes {
				facts = append(facts, buildProxyRouteFact(c.ID(), targetID, routeIdx, ProxyRouteEntry{
					ProxyKind:   rp.Kind,
					ConfigPath:  rp.ConfigPath,
					Host:        r.Host,
					Listen:      r.Listen,
					Path:        r.Path,
					Entrypoints: r.Entrypoints,
					Upstream:    r.Upstream,
					Public:      r.Public,
				}, collectedAt))
				routeIdx++
			}
		}
	} else {
		for i, r := range scanLocalProxyConfigs(files, target.ProxyConfigPaths) {
			facts = append(facts, buildProxyRouteFact(c.ID(), targetID, i, r, collectedAt))
		}
	}

	// Containers: correlate snapshot containers with raw Compose files & containers_inspect.json in fixture dir.
	localContainers := scanLocalContainers(files, target.ComposePaths)
	localByName := make(map[string]ContainerRuntimeEntry, len(localContainers))
	for _, lc := range localContainers {
		localByName[lc.Name] = lc
	}
	if len(snap.Containers) > 0 {
		for _, cnt := range snap.Containers {
			compPath := cnt.ComposePath
			platform := ""
			netMode := ""
			ports := cnt.Ports
			var aiConfig map[string]string
			aiEnvComplete := false
			if lc, ok := localByName[cnt.Name]; ok {
				if compPath == "" {
					compPath = lc.ComposePath
				}
				platform = lc.Platform
				netMode = lc.NetworkMode
				aiConfig, aiEnvComplete = lc.AIConfig, lc.AIEnvComplete
				if len(ports) == 0 {
					ports = lc.Ports
				}
			}
			facts = append(facts, buildContainerRuntimeFact(c.ID(), targetID, ContainerRuntimeEntry{
				Name:                cnt.Name,
				Image:               cnt.Image,
				ComposePath:         compPath,
				User:                cnt.User,
				RunningAsRoot:       IsContainerRunningAsRoot(cnt.User, cnt.Image, cnt.Privileged),
				Privileged:          cnt.Privileged,
				DockerSockMounted:   cnt.DockerSockMounted,
				SensitiveHostMounts: cnt.SensitiveHostMounts,
				DangerousCaps:       cnt.DangerousCaps,
				Ports:               ports,
				Platform:            platform,
				NetworkMode:         netMode,
				AIConfig:            aiConfig,
				AIEnvComplete:       aiEnvComplete,
			}, collectedAt))
		}
	} else {
		for _, lc := range localContainers {
			facts = append(facts, buildContainerRuntimeFact(c.ID(), targetID, lc, collectedAt))
		}
	}
	if len(snap.Containers) == 0 && len(localContainers) == 0 {
		if _, statErr := os.Stat(filepath.Join(dir, "docker", "containers_inspect.json")); statErr == nil {
			facts = append(facts, buildContainerInventoryFact(c.ID(), targetID, "containers_inspect", 0, collectedAt))
		}
	}

	// Dependency manifests: load from snapshot (verifying/supplementing with raw manifest files if absent).
	if len(snap.DependencyManifests) > 0 {
		for _, dm := range snap.DependencyManifests {
			if len(dm.Dependencies) > 0 {
				for _, dep := range dm.Dependencies {
					facts = append(facts, buildRepoDependencyFact(c.ID(), targetID, DependencyEntry{
						ManifestPath: dm.Path,
						Ecosystem:    dm.Ecosystem,
						Scope:        dm.Scope,
						Package:      dep.Name,
						Version:      dep.Version,
					}, collectedAt))
				}
				continue
			}
			// Parse referenced raw manifest file in fixture directory if dependencies array omitted.
			relPath := dm.FixtureRelPath
			if relPath == "" {
				relPath = dm.EmbedSafeRelPath
			}
			if relPath != "" {
				if raw, err := files.read("dependencies", filepath.Join(dir, relPath)); err == nil {
					for _, dep := range parseRawManifestByEcosystem(dm.Path, dm.Ecosystem, raw) {
						facts = append(facts, buildRepoDependencyFact(c.ID(), targetID, dep, collectedAt))
					}
				}
			}
		}
	} else {
		for _, dep := range scanLocalDependencyManifests(files, target.RepoPaths) {
			facts = append(facts, buildRepoDependencyFact(c.ID(), targetID, dep, collectedAt))
		}
	}
	files.markUnread(facts)

	// Static secret metadata (SHA-256 digests only — never plaintext values).
	apps := map[string]*credfile.FileRecord{}
	var appOrder []string
	for _, sm := range snap.StaticSecretMetadata {
		class := credfile.AppFileClass(sm.Location)
		if class == "" {
			facts = append(facts, buildSecretMetadataFact(
				c.ID(), targetID, sm.Location, sm.Line, sm.KeyName, sm.SecretKind, sm.Scope, sm.ValueSHA256, sm.EstimatedAgeDays, collectedAt,
			))
			continue
		}
		f := apps[sm.Location]
		if f == nil {
			f = &credfile.FileRecord{
				Path: sm.Location, Class: class, Mode: "0644",
				MTimeUnix: collectedAt.AddDate(0, 0, -sm.EstimatedAgeDays).Unix(),
			}
			apps[sm.Location] = f
			appOrder = append(appOrder, sm.Location)
		}
		f.Entries = append(f.Entries, credfile.Entry{KeyName: sm.KeyName, Line: sm.Line, Status: credfile.StatusInline, ValueKind: credfile.ValueKindOf(sm.SecretKind)})
	}
	for _, location := range appOrder {
		facts = append(facts, core.NewFact(c.ID(), targetID, credfile.FactKindAppFile, location, credfile.AppFileData(*apps[location], collectedAt)))
	}

	for _, f := range snap.Facts {
		facts = append(facts, stampFact(core.NewFact(c.ID(), targetID, f.Kind, targetID, f.Data), collectedAt))
	}

	if extEnabled && extView != nil {
		evIP := extView.PublicIP
		if evIP == "" {
			evIP = pubIP
		}
		facts = append(facts, buildExternalExposureFact(
			c.ID(), targetID, evIP, extView.Source, extView.OpenTCPPorts, extView.CheckedAt, collectedAt,
		))
	}

	return facts, nil
}

func parseRawManifestByEcosystem(manifestPath, ecosystem, raw string) []DependencyEntry {
	switch strings.ToLower(ecosystem) {
	case "npm":
		return ParsePackageJSON(manifestPath, raw)
	case "go", "golang":
		return ParseGoMod(manifestPath, raw)
	case "pypi", "python":
		return ParseRequirementsTxt(manifestPath, raw)
	case "docker":
		return ParseDockerfile(manifestPath, raw)
	default:
		return nil
	}
}

func (c *FixtureCollector) collectFromCollectorOutput(
	target core.TargetConfig,
	dir string,
	rawOutput string,
	extEnabled bool,
	extView *fixtureExternalViewDoc,
	openExtPorts map[int]bool,
) ([]core.Fact, error) {
	facts, err := ParseCollectorOutput(c.ID(), target, rawOutput)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if len(facts) > 0 {
		now = facts[0].CollectedAt
	}
	targetID := target.ID
	if targetID == "" && len(facts) > 0 {
		targetID = facts[0].TargetID
	}

	files := &hostFiles{root: dir}
	for _, cnt := range scanLocalContainers(files, target.ComposePaths) {
		facts = append(facts, buildContainerRuntimeFact(c.ID(), targetID, cnt, now))
	}
	for _, dep := range scanLocalDependencyManifests(files, target.RepoPaths) {
		facts = append(facts, buildRepoDependencyFact(c.ID(), targetID, dep, now))
	}
	files.markUnread(facts)

	return c.finalizeFallbackFacts(target, facts, extEnabled, extView, openExtPorts), nil
}

func (c *FixtureCollector) finalizeFallbackFacts(
	target core.TargetConfig,
	facts []core.Fact,
	extEnabled bool,
	extView *fixtureExternalViewDoc,
	openExtPorts map[int]bool,
) []core.Fact {
	var collectedAt time.Time
	targetID := target.ID
	for i := range facts {
		facts[i].Collector = c.ID()
		if targetID == "" {
			targetID = facts[i].TargetID
		}
		if collectedAt.IsZero() {
			collectedAt = facts[i].CollectedAt
		}
		if facts[i].Kind == FactHostSocket {
			port, _ := facts[i].Data["port"].(int)
			bindAddr, _ := facts[i].Data["bind_address"].(string)
			verified := false
			if extEnabled && openExtPorts[port] && !IsLoopbackBind(bindAddr) && !IsTailscaleIP(bindAddr) {
				verified = true
			}
			facts[i].Data["external_verified"] = verified
			facts[i].ContentHash = core.ComputeContentHash(facts[i].Kind, facts[i].Key, facts[i].Data)
		}
	}
	if extEnabled && extView != nil {
		pubIP := extView.PublicIP
		if pubIP == "" {
			pubIP = target.PublicIP
		}
		facts = append(facts, buildExternalExposureFact(
			c.ID(), targetID, pubIP, extView.Source, extView.OpenTCPPorts, extView.CheckedAt, collectedAt,
		))
	}
	return facts
}
