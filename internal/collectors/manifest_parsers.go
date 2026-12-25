package collectors

import (
	"encoding/json"
	"path/filepath"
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
	Version      string
}

type packageJSONDoc struct {
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
}

// ParsePackageJSON parses npm dependencies from package.json. Development dependencies are skipped, except
// self-hosted AI services from core.Services (MCP Inspector is usually a dev dependency started with npx).
func ParsePackageJSON(manifestPath, content string) []DependencyEntry {
	var doc packageJSONDoc
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil
	}
	merged := make(map[string]string, len(doc.Dependencies)+len(doc.OptionalDependencies))
	for k, v := range doc.DevDependencies {
		if core.IsAIServicePackage("npm", k) {
			merged[k] = v
		}
	}
	for k, v := range doc.OptionalDependencies {
		merged[k] = v
	}
	for k, v := range doc.Dependencies {
		merged[k] = v
	}
	names := make([]string, 0, len(merged))
	for k := range merged {
		names = append(names, k)
	}
	sort.Strings(names)

	var out []DependencyEntry
	for _, name := range names {
		ver := cleanNpmVersionSpec(merged[name])
		if name == "" || ver == "" {
			continue
		}
		out = append(out, DependencyEntry{
			ManifestPath: manifestPath,
			Ecosystem:    "npm",
			Scope:        "repo",
			Package:      name,
			Version:      ver,
		})
	}
	return out
}

func cleanNpmVersionSpec(spec string) string {
	s := strings.TrimSpace(spec)
	if s == "" || s == "*" || s == "latest" || strings.HasPrefix(s, "workspace:") || strings.HasPrefix(s, "file:") || strings.HasPrefix(s, "git+") {
		return ""
	}
	// Take first clause before "||" or space range if simple caret/tilde pin
	if idx := strings.Index(s, "||"); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.TrimLeft(s, "^~=>vV ")
	if fields := strings.Fields(s); len(fields) > 0 {
		s = fields[0]
	}
	return s
}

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
		if rep, ok := replaces[mod]; ok {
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

// ParseRequirementsTxt parses Python PyPI dependencies from requirements.txt.
func ParseRequirementsTxt(manifestPath, content string) []DependencyEntry {
	var out []DependencyEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := stripHashComment(rawLine)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		if semi := strings.Index(line, ";"); semi >= 0 {
			line = strings.TrimSpace(line[:semi])
		}
		var name, ver string
		for _, sep := range []string{"===", "==", "~=", ">=", "<="} {
			if idx := strings.Index(line, sep); idx > 0 {
				name = strings.TrimSpace(line[:idx])
				ver = strings.TrimSpace(strings.SplitN(line[idx+len(sep):], ",", 2)[0])
				break
			}
		}
		if bracket := strings.Index(name, "["); bracket > 0 {
			name = strings.TrimSpace(name[:bracket])
		}
		name = strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		if name != "" && ver != "" {
			out = append(out, DependencyEntry{
				ManifestPath: manifestPath,
				Ecosystem:    "PyPI",
				Scope:        "repo",
				Package:      name,
				Version:      ver,
			})
		}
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
	Privileged          bool
	PrivilegedLine      int `json:"-" yaml:"-"`
	DockerSockMounted   bool
	SensitiveHostMounts []string
	DangerousCaps       []string
	Ports               []string
	Platform            string
	NetworkMode         string
	// AIConfig holds whitelisted settings of a self-hosted AI service image (core.AIConfigFromEnv), never raw values.
	AIConfig map[string]string
	// AIEnvComplete is true when AIConfig was read from the full container environment, false when part of it
	// may come from files KYUU did not read (compose env_file).
	AIEnvComplete bool
	// AutoRemove is set for "docker run --rm": the container is gone once it stops, and its data with it.
	AutoRemove bool

	ID             string
	Engine         string // docker or podman
	ComposeProject string
	ComposeService string
	ComposeDir     string
	ComposeEnvFile string // named with --env-file
	ComposeFiles   []string
	// ComposeLines are the port mappings, privileged switches and docker.sock mounts of the service in
	// its Compose files.
	ComposeLines []ComposeLine
	EnvNames     []string // names of the environment variables, without values
	Settings     []string // NAME=value of settings that hold no secret
	Flags        []string // option names of the command line, without values
	UIDKnown     bool     // RunningAsRoot is the user the main process runs as now
	OwnConfig    bool     // a file or directory of settings is mounted
	// Programs are the processes in the container that do not run as root.
	Programs []Program
	// Mounts are the files and directories of the host the container has.
	Mounts []ContainerMount
	// KnownValues names the variables that hold a password that images, guides and sample files use.
	KnownValues []string
}

// ContainerMount is a file or directory of the host inside a container.
type ContainerMount struct{ Source, Destination string }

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

var knownDefaultNonRootImages = []string{
	"postgres:",
	"redis:",
	"grafana/grafana",
	"memcached:",
	"rabbitmq:",
}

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

		var hostSources []string
		for _, v := range svc.Volumes {
			switch tv := v.(type) {
			case string:
				if src := extractBindMountSource(tv); src != "" {
					hostSources = append(hostSources, src)
				}
			case map[string]any:
				if t, _ := tv["type"].(string); t == "" || t == "bind" {
					if src, _ := tv["source"].(string); strings.HasPrefix(src, "/") {
						hostSources = append(hostSources, src)
					}
				}
			}
		}
		dockerSock, sensitive := ClassifyHostMounts(hostSources)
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
			Privileged:          svc.Privileged.Value,
			PrivilegedLine:      svc.Privileged.Line,
			DockerSockMounted:   dockerSock,
			SensitiveHostMounts: sensitive,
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
	lowerImg := strings.ToLower(strings.TrimSpace(image))
	baseImg := filepath.Base(lowerImg)
	for _, prefix := range knownDefaultNonRootImages {
		if strings.HasPrefix(lowerImg, prefix) || strings.HasPrefix(baseImg, prefix) {
			return false
		}
	}
	return true
}

func extractBindMountSource(spec string) string {
	parts := strings.Split(strings.TrimSpace(spec), ":")
	if len(parts) < 2 {
		return ""
	}
	src := strings.TrimSpace(parts[0])
	if strings.HasPrefix(src, "/") {
		return filepath.Clean(src)
	}
	return ""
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
