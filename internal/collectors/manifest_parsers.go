package collectors

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// DependencyEntry represents a parsed package dependency from a repository manifest.
type DependencyEntry struct {
	ManifestPath string
	Ecosystem    string
	Scope        string
	Package      string
	Version      string // in use, or "" when only a range is known

	Spec        string // what the manifest asks for: ^7.0.0, requests[socks]==2.30.0
	Pinned      string // the version in Spec, when it allows no other
	Section     string // of package.json that names it: dependencies, optionalDependencies, devDependencies
	Tool        string // that installs it: npm, pnpm, yarn, yarn-berry, bun, go, pip
	ToolVersion string // of pip
	ToolPath    string // the program of Tool that the owner can start, on a running host
	LockFile    string // its name, or "" without one
	Workspace   bool   // several programs share the lock file
	Venv        string // virtual environment of Python beside the manifest
	Installed   bool   // beside the manifest: in node_modules or in the virtual environment
	WithoutDev  bool   // the packages for development were left out of node_modules
	Builds      bool   // the program has to be built after a change
	Vendored    bool   // go.mod has a vendor directory beside it
	Replaced    bool   // go.mod puts it in the place of another module
	Generated   bool   // requirements.txt holds checksums, or was written by a program
	Split       bool   // what requirements.txt asks for goes on in the next line

	OwnerUID *int     // of the directory, on a running host
	OwnHome  bool     // the owner has a home that belongs to it
	Services []string // systemd units that run the program
}

type packageJSONDoc struct {
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	Scripts              map[string]string `json:"scripts"`
	Workspaces           json.RawMessage   `json:"workspaces"`
}

// ParsePackageJSON parses npm dependencies from package.json. Development dependencies are skipped, except
// self-hosted AI services from core.Services (MCP Inspector is usually a dev dependency started with npx).
func ParsePackageJSON(manifestPath, content string) []DependencyEntry {
	var doc packageJSONDoc
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil
	}
	type wish struct{ spec, section string }
	merged := map[string]wish{}
	for k, v := range doc.DevDependencies {
		if core.IsAIServicePackage("npm", k) {
			merged[k] = wish{v, "devDependencies"}
		}
	}
	for k, v := range doc.OptionalDependencies {
		merged[k] = wish{v, "optionalDependencies"}
	}
	for k, v := range doc.Dependencies {
		merged[k] = wish{v, "dependencies"}
	}
	var out []DependencyEntry
	for _, name := range slices.Sorted(maps.Keys(merged)) {
		spec := strings.TrimSpace(merged[name].spec)
		// Addresses, directories and other names (npm:, file:, git+https:, owner/repository) are not in the registry.
		if name == "" || strings.ContainsAny(spec, ":/") {
			continue
		}
		d := DependencyEntry{
			ManifestPath: manifestPath, Ecosystem: "npm", Scope: "repo", Package: name, Spec: spec, Section: merged[name].section,
		}
		if m := reNpmExact.FindStringSubmatch(spec); m != nil {
			d.Version, d.Pinned = m[1], m[1]
		}
		out = append(out, d)
	}
	return out
}

var reNpmExact = regexp.MustCompile(`^[=v ]*([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?)$`)

// ParseGoMod parses required Go modules from go.mod / go.mod.txt (respecting replace directives).
func ParseGoMod(manifestPath, content string) []DependencyEntry {
	requires := make(map[string]string)
	var order []string
	replaces := make(map[string][2]string)

	inRequire := false
	inReplace := false

	for _, rawLine := range strings.Split(content, "\n") {
		line := rawLine
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == ")" {
			inRequire = false
			inReplace = false
			continue
		}
		if line == "module std" || line == "module cmd" {
			return nil // the source code of Go
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequire = true
			continue
		}
		if strings.HasPrefix(line, "replace (") || line == "replace(" {
			inReplace = true
			continue
		}

		if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 {
				if _, exists := requires[fields[0]]; !exists {
					order = append(order, fields[0])
				}
				requires[fields[0]] = fields[1]
			}
			continue
		}
		if strings.HasPrefix(line, "replace ") {
			parseGoModReplaceLine(strings.TrimPrefix(line, "replace "), replaces)
			continue
		}
		if inRequire {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if _, exists := requires[fields[0]]; !exists {
					order = append(order, fields[0])
				}
				requires[fields[0]] = fields[1]
			}
		} else if inReplace {
			parseGoModReplaceLine(line, replaces)
		}
	}

	sort.Strings(order)
	var out []DependencyEntry
	for _, mod := range order {
		ver := requires[mod]
		pkg := mod
		rep, replaced := replaces[mod]
		if replaced {
			if rep[1] == "" {
				// Local directory replacement
				continue
			}
			pkg = rep[0]
			ver = rep[1]
		}
		out = append(out, DependencyEntry{
			ManifestPath: manifestPath,
			Ecosystem:    "Go",
			Scope:        "repo",
			Package:      pkg,
			Version:      ver,
			Replaced:     replaced,
		})
	}
	return out
}

func parseGoModReplaceLine(line string, replaces map[string][2]string) {
	lhs, rhs, ok := strings.Cut(line, "=>")
	if !ok {
		return
	}
	lhsFields := strings.Fields(lhs)
	rhsFields := strings.Fields(rhs)
	if len(lhsFields) == 0 || len(rhsFields) == 0 {
		return
	}
	srcMod := lhsFields[0]
	if len(rhsFields) >= 2 {
		replaces[srcMod] = [2]string{rhsFields[0], rhsFields[1]}
	} else {
		replaces[srcMod] = [2]string{rhsFields[0], ""}
	}
}

var (
	reRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*((?:[=~!<>][^@]*)?)$`)
	rePinned      = regexp.MustCompile(`^===?\s*([^\s,*]+)$`)
	// reGenerated matches the first lines that pip-compile and uv write.
	reGenerated = regexp.MustCompile(`(?m)^#.*(autogenerated by|was autogenerated)`)
)

// ParseRequirementsTxt parses Python PyPI dependencies from requirements.txt.
func ParseRequirementsTxt(manifestPath, content string) []DependencyEntry {
	var out []DependencyEntry
	generated := reGenerated.MatchString(content) || strings.Contains(content, "--hash=")
	joined := strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(content)
	for _, rawLine := range strings.Split(joined, "\n") {
		line, _, _ := strings.Cut(stripHashComment(rawLine), " --")
		line, _, _ = strings.Cut(line, ";")
		line = strings.TrimSpace(line)
		m := reRequirement.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		d := DependencyEntry{
			ManifestPath: manifestPath,
			Ecosystem:    "PyPI",
			Scope:        "repo",
			Package:      strings.ToLower(strings.ReplaceAll(m[1], "_", "-")),
			Spec:         line,
			Generated:    generated,
			Split:        !strings.Contains(content, line),
		}
		if pin := rePinned.FindStringSubmatch(m[2]); pin != nil {
			d.Version, d.Pinned = pin[1], pin[1]
		}
		out = append(out, d)
	}
	return out
}

// ParseDockerfile parses base container images from Dockerfile FROM instructions.
func ParseDockerfile(manifestPath, content string) []DependencyEntry {
	stages := make(map[string]bool)
	var out []DependencyEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := stripHashComment(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		idx := 1
		for idx < len(fields) && strings.HasPrefix(fields[idx], "--") {
			idx++
		}
		if idx >= len(fields) {
			continue
		}
		ref := fields[idx]
		if len(fields) >= idx+3 && strings.EqualFold(fields[idx+1], "AS") {
			stages[strings.ToLower(fields[idx+2])] = true
		}
		if strings.EqualFold(ref, "scratch") || stages[strings.ToLower(ref)] || strings.Contains(ref, "$") {
			continue
		}
		imgName, tag, hasTag := strings.Cut(ref, ":")
		if !hasTag {
			tag = "latest"
		}
		if at := strings.Index(tag, "@"); at >= 0 {
			tag = tag[:at]
		}
		if imgName != "" && tag != "" {
			out = append(out, DependencyEntry{
				ManifestPath: manifestPath,
				Ecosystem:    "Docker",
				Scope:        "repo",
				Package:      imgName,
				Version:      tag,
			})
		}
	}
	return out
}

// ContainerRuntimeEntry holds normalized container security & runtime facts.
type ContainerRuntimeEntry struct {
	Name                string
	Image               string
	ComposePath         string
	User                string
	RunningAsRoot       bool
	Built               bool `json:"-" yaml:"-"` // from a Dockerfile, which names the user
	Privileged          bool
	PrivilegedLine      int `json:"-" yaml:"-"`
	DockerSockMounted   bool
	SensitiveHostMounts []string
	ReadOnlyMounts      []string // those of SensitiveHostMounts that the container cannot write to
	WritableMounts      []string // all files and directories of the host that it can write to
	MountPoints         []string // where the container has them and its volumes
	DangerousCaps       []string
	Ports               []string
	Platform            string
	NetworkMode         string
	Addresses           []string // that it has in the networks of its engine
	PIDMode             string
	Confined            bool // AppArmor or SELinux keeps it from the processes of the host, when it has no full rights
	// AIConfig holds whitelisted settings of a self-hosted AI service image (core.AIConfigFromEnv), never raw values.
	AIConfig map[string]string
	// AIEnvComplete is true when AIConfig was read from the full container environment, false when part of it
	// may come from files KYUU did not read (compose env_file).
	AIEnvComplete  bool
	AISettingsFile string // the file on the host with the example key of LiteLLM
	// AutoRemove is set for "docker run --rm": the container is gone once it stops, and its data with it.
	AutoRemove bool

	ID             string
	Engine         string // docker or podman
	ComposeProject string
	ComposeService string
	ComposeDir     string
	ComposeFiles   []string
	EnvFiles       []string // files named with --env-file, or nil for .env
	ServiceUnit    string   // the systemd unit that makes a container of Podman
	ServiceFile    string
	// ComposeLines are the lines in its Compose files that set ports, rights and variables: those of the service, of
	// templates, and of services that share settings with others.
	ComposeLines []ComposeLine
	// ComposeUnset are variables in the Compose files that .env does not set, and that give the container something
	// else than it has when it is made again.
	ComposeUnset []string
	// Uses holds the devices that programs of the container have open, "net:" with the interfaces they made,
	// and "containers" when they run containers.
	Uses      []string
	EnvNames  []string // names of the environment variables, without values
	Settings  []string // NAME=value of settings that are empty or hold no secret
	Flags     []string // options of the command line about a login, and "..." for something that can bring one unseen
	UIDKnown  bool     // RunningAsRoot is the user the main process runs as now
	OwnConfig bool     // it can have settings that the audit does not see
	// Programs are the processes in the container that do not run as root.
	Programs []Program
	// UIDs are the accounts other than root that its programs run as.
	UIDs []int
	// Mounts are the files and directories of the host the container has.
	Mounts []ContainerMount
	// Clients holds the addresses connected to each TCP port the container listens on.
	Clients map[int][]string
	// KnownValues names the variables that hold a password that images, guides and sample files use.
	KnownValues []string
	// Routed is set when the labels tell Traefik to send visitors there.
	Routed bool
}

// ContainerMount is a file or directory of the host inside a container.
type ContainerMount struct {
	Source, Destination string
	Real                string // Source without links, when it has some
}

// YAMLBool preserves the source line of a boolean value for CI annotations.
// Decode into a bool so YAML's existing type checks still apply.
type YAMLBool struct {
	Value bool
	Line  int
}

func (b *YAMLBool) UnmarshalYAML(node *yaml.Node) error {
	b.Line = node.Line
	return node.Decode(&b.Value)
}

type composeDoc struct {
	Services map[string]composeService `yaml:"services"`
}

type composeService struct {
	Image         string   `yaml:"image"`
	Build         any      `yaml:"build"`
	ContainerName string   `yaml:"container_name"`
	User          string   `yaml:"user"`
	Privileged    YAMLBool `yaml:"privileged"`
	NetworkMode   string   `yaml:"network_mode"`
	CapAdd        []string `yaml:"cap_add"`
	Volumes       []any    `yaml:"volumes"`
	Ports         []any    `yaml:"ports"`
	Labels        any      `yaml:"labels"`
	Environment   any      `yaml:"environment"`
	EnvFile       any      `yaml:"env_file"`
}

var dangerousCapabilities = map[string]bool{
	"ALL":             true,
	"SYS_ADMIN":       true,
	"NET_ADMIN":       true,
	"SYS_PTRACE":      true,
	"SYS_MODULE":      true,
	"DAC_READ_SEARCH": true,
	"DAC_OVERRIDE":    true,
	"SYS_RAWIO":       true,
	"BPF":             true,
}

// nonRootImages run their program as an ordinary user when nobody says otherwise: the image names one, or its entrypoint
// leaves root behind. A name with an account counts under that account, and "bitnami/" stands for all that is in it.
var nonRootImages = strings.Fields(`postgres postgis/postgis pgvector/pgvector timescale/timescaledb redis valkey memcached rabbitmq mysql mariadb mongo
	mssql/server cassandra couchdb neo4j clickhouse-server zookeeper apache/kafka confluentinc/cp-kafka elasticsearch kibana logstash
	opensearchproject/opensearch opensearchproject/opensearch-dashboards solr varnish haproxy nginx-unprivileged cloudflare/cloudflared
	grafana/grafana grafana/grafana-oss grafana/grafana-enterprise grafana/grafana-image-renderer grafana/loki prom/prometheus prom/alertmanager
	prom/node-exporter prometheus/prometheus prometheus/alertmanager prometheus/node-exporter keycloak/keycloak jenkins/jenkins sonarqube
	n8nio/n8n ghost adminer dpage/pgadmin4 metabase/metabase hashicorp/vault hashicorp/consul apache/airflow apache/superset
	chainguard/static chainguard/node chainguard/python chainguard/nginx chainguard/jre bitnami/ bitnamilegacy/ selenium/`)

// ParseComposeFile parses a Docker Compose YAML file into ContainerRuntimeEntry items. When a field has
// another type than Compose gives it, the entries are returned without it, together with the error.
// Note: never retains environment secret values (Red Line 4).
func ParseComposeFile(composePath, content string) ([]ContainerRuntimeEntry, error) {
	var doc composeDoc
	err := yaml.Unmarshal([]byte(content), &doc)

	svcNames := make([]string, 0, len(doc.Services))
	for k := range doc.Services {
		svcNames = append(svcNames, k)
	}
	sort.Strings(svcNames)

	var out []ContainerRuntimeEntry
	for _, svcKey := range svcNames {
		svc := doc.Services[svcKey]
		name := strings.TrimSpace(svc.ContainerName)
		if name == "" {
			name = svcKey
		}
		user := strings.TrimSpace(svc.User)
		asRoot := IsContainerRunningAsRoot(user, svc.Image, svc.Privileged.Value)

		var mounts bindMounts
		var points []string
		for _, v := range svc.Volumes {
			switch tv := v.(type) {
			case string:
				mounts.addSpec(tv)
				parts := strings.Split(tv, ":")
				points = append(points, parts[min(1, len(parts)-1)])
			case map[string]any:
				if target, _ := tv["target"].(string); target != "" {
					points = append(points, target)
				}
				if t, _ := tv["type"].(string); t == "" || t == "bind" {
					if src, _ := tv["source"].(string); strings.HasPrefix(src, "/") {
						readOnly, _ := tv["read_only"].(bool)
						mounts.add(src, readOnly)
					}
				}
			}
		}
		dockerSock, sensitive := ClassifyHostMounts(mounts.sources)
		caps := FilterDangerousCaps(svc.CapAdd)

		var ports []string
		for _, p := range svc.Ports {
			switch tp := p.(type) {
			case string:
				if strings.TrimSpace(tp) != "" {
					ports = append(ports, strings.TrimSpace(tp))
				}
			case map[string]any:
				pub, _ := tp["published"]
				tgt, _ := tp["target"]
				if pub != nil && tgt != nil {
					ports = append(ports, toString(pub)+":"+toString(tgt))
				}
			}
		}

		labels := normalizeComposeLabels(svc.Labels)
		platform := DetectPaaSPlatform(labels, svc.NetworkMode, composePath)

		var aiConfig map[string]string
		if ai, ok := core.AIServiceForImage(svc.Image); ok {
			aiConfig = core.AIConfigFromEnv(ai.Slug, composeEnvPairs(svc.Environment))
		}

		out = append(out, ContainerRuntimeEntry{
			Name:                name,
			Image:               strings.TrimSpace(svc.Image),
			ComposePath:         composePath,
			User:                user,
			RunningAsRoot:       asRoot,
			Built:               svc.Build != nil,
			Privileged:          svc.Privileged.Value,
			PrivilegedLine:      svc.Privileged.Line,
			DockerSockMounted:   dockerSock,
			SensitiveHostMounts: sensitive,
			ReadOnlyMounts:      mounts.readOnly(sensitive),
			WritableMounts:      mounts.writableSources(),
			MountPoints:         points,
			DangerousCaps:       caps,
			Ports:               ports,
			Platform:            platform,
			NetworkMode:         svc.NetworkMode,
			AIConfig:            aiConfig,
			AIEnvComplete:       aiConfig != nil && svc.EnvFile == nil,
		})
	}
	return out, err
}

// composeEnvPairs flattens a Compose environment block (list or map form) into KEY=VALUE pairs.
// Entries without a value are passed through from the shell and are skipped.
func composeEnvPairs(raw any) []string {
	var out []string
	switch env := raw.(type) {
	case []any:
		for _, item := range env {
			if s, ok := item.(string); ok && strings.Contains(s, "=") {
				out = append(out, s)
			}
		}
	case map[string]any:
		for k, v := range env {
			if v != nil {
				out = append(out, k+"="+toString(v))
			}
		}
	}
	return out
}

// IsContainerRunningAsRoot evaluates whether user spec denotes UID 0 / root.
func IsContainerRunningAsRoot(userSpec, image string, privileged bool) bool {
	u := strings.TrimSpace(userSpec)
	if u != "" {
		uidPart := strings.SplitN(u, ":", 2)[0]
		return uidPart == "0" || strings.EqualFold(uidPart, "root")
	}
	if privileged {
		return true
	}
	parts := strings.Split(core.ImageRepository(image), "/")
	name := parts[len(parts)-1]
	account := strings.Join(parts[max(0, len(parts)-2):len(parts)-1], "") + "/"
	says := func(word string) bool { return strings.Contains(strings.ToLower(image), word) }
	return !slices.Contains(nonRootImages, name) && !slices.Contains(nonRootImages, account) && !slices.Contains(nonRootImages, account+name) &&
		!says("nonroot") && !says("rootless") && !says("chiseled") && !says("nanoserver")
}

// bindMounts are the directories and files of the host that a container sees.
type bindMounts struct {
	sources  []string
	writable map[string]bool
}

func (b *bindMounts) add(source string, readOnly bool) {
	b.sources = append(b.sources, source)
	if b.writable == nil {
		b.writable = map[string]bool{}
	}
	b.writable[source] = b.writable[source] || !readOnly
}

// addSpec adds "source:target:options" when the source is on the host.
func (b *bindMounts) addSpec(spec string) {
	parts := strings.SplitN(strings.TrimSpace(spec), ":", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "/") {
		return
	}
	readOnly := len(parts) == 3 && slices.Contains(strings.Split(parts[2], ","), "ro")
	b.add(filepath.Clean(strings.TrimSpace(parts[0])), readOnly)
}

// readOnly returns those of sources that the container cannot write to.
func (b *bindMounts) readOnly(sources []string) []string {
	var out []string
	for _, s := range sources {
		if !b.writable[s] {
			out = append(out, s)
		}
	}
	return out
}

func (b *bindMounts) writableSources() []string {
	var out []string
	for _, s := range b.sources {
		if b.writable[s] {
			out = appendUniqueString(out, s)
		}
	}
	return out
}

// ClassifyHostMounts identifies docker.sock mounts and sensitive host paths.
func ClassifyHostMounts(sources []string) (dockerSock bool, sensitive []string) {
	for _, rawSrc := range sources {
		src := filepath.Clean(strings.TrimSpace(rawSrc))
		if src == "" || !strings.HasPrefix(src, "/") {
			continue
		}
		if strings.HasSuffix(src, "/docker.sock") || src == "/var/run/docker.sock" || src == "/run/docker.sock" {
			dockerSock = true
			sensitive = appendUniqueString(sensitive, rawSrc)
			continue
		}
		if isSensitiveHostPath(src) {
			sensitive = appendUniqueString(sensitive, rawSrc)
		}
	}
	if sensitive == nil {
		sensitive = []string{}
	}
	return dockerSock, sensitive
}

func isSensitiveHostPath(cleanPath string) bool {
	if cleanPath == "/" {
		return true
	}
	sensitivePrefixes := []string{
		"/etc",
		"/root",
		"/proc",
		"/sys",
		"/boot",
		"/dev",
		"/var/run",
		"/run",
		"/var/lib/docker",
		"/home",
	}
	for _, p := range sensitivePrefixes {
		if cleanPath == p || strings.HasPrefix(cleanPath, p+"/") {
			return true
		}
	}
	return false
}

// FilterDangerousCaps returns normalized dangerous Linux capabilities from cap_add.
func FilterDangerousCaps(capAdd []string) []string {
	out := []string{}
	for _, c := range capAdd {
		norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
		if dangerousCapabilities[norm] {
			out = appendUniqueString(out, norm)
		}
	}
	return out
}

func normalizeComposeLabels(raw any) map[string]string {
	out := make(map[string]string)
	switch tv := raw.(type) {
	case map[string]any:
		for k, v := range tv {
			out[k] = toString(v)
		}
	case []any:
		for _, item := range tv {
			s := toString(item)
			if k, v, ok := strings.Cut(s, "="); ok {
				out[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return out
}

// DetectPaaSPlatform identifies Coolify, Dokploy, or Portainer managed containers to prevent false positives.
func DetectPaaSPlatform(labels map[string]string, networkMode, composePath string) string {
	lowerNet := strings.ToLower(networkMode)
	lowerPath := strings.ToLower(composePath)

	for k, v := range labels {
		lk := strings.ToLower(k)
		lv := strings.ToLower(v)
		switch {
		case strings.HasPrefix(lk, "coolify."):
			return "coolify"
		case strings.HasPrefix(lk, "dokploy."):
			return "dokploy"
		case strings.Contains(lk, "portainer") || (lk == "com.docker.compose.project" && lv == "portainer"):
			return "portainer"
		}
	}
	switch {
	case strings.Contains(lowerNet, "coolify") || strings.Contains(lowerPath, "/coolify/"):
		return "coolify"
	case strings.Contains(lowerNet, "dokploy") || strings.Contains(lowerPath, "/dokploy/"):
		return "dokploy"
	case strings.Contains(lowerNet, "portainer") || strings.Contains(lowerPath, "/portainer/"):
		return "portainer"
	default:
		return ""
	}
}

func toString(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case nil:
		return ""
	default:
		b, _ := json.Marshal(tv)
		return strings.Trim(string(b), `"`)
	}
}
