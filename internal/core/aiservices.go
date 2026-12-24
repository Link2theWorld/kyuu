package core

import (
	"regexp"
	"strconv"
	"strings"
)

// AIService describes a self-hosted AI infrastructure service that KYUU fingerprints and treats as management plane.
type AIService struct {
	Slug    string
	Display string
	// Processes are process names (ss -p comm) that identify the service on their own.
	Processes []string
	// Ports are default listening ports. UniquePorts identify the service even behind a generic process.
	Ports       []int
	UniquePorts []int
	// Ecosystem and Package name the upstream package in OSV, for N-day matching.
	Ecosystem string
	Package   string
	// Images are container image repositories (registry prefix optional).
	Images []string
	// Hostnames are DNS labels commonly used to publish the service.
	Hostnames []string
	// Critical marks services whose exposure hands out provider keys, accounts, or command execution.
	Critical bool
	Impact   ImpactLevel
}

// AIServices is the catalog of self-hosted AI infrastructure services seen under attack in the wild.
var AIServices = []AIService{
	{
		Slug: "litellm", Display: "LiteLLM", Processes: []string{"litellm"}, Ports: []int{4000},
		Ecosystem: "PyPI", Package: "litellm",
		Images: []string{"ghcr.io/berriai/litellm", "berriai/litellm", "ghcr.io/berriai/litellm-database", "litellm/litellm",
			"docker.litellm.ai/berriai/litellm", "docker.litellm.ai/berriai/litellm-database"},
		Hostnames: []string{"litellm", "llm-gateway", "llm-proxy"},
		Critical:  true, Impact: ImpactDataExposure,
	},
	{
		Slug: "open-webui", Display: "Open WebUI", Processes: []string{"open-webui"}, Ports: []int{3000, 8080},
		Ecosystem: "PyPI", Package: "open-webui",
		Images:    []string{"ghcr.io/open-webui/open-webui", "openwebui/open-webui"},
		Hostnames: []string{"open-webui", "openwebui"},
		Critical:  true, Impact: ImpactServiceCompromise,
	},
	{
		Slug: "mcp-inspector", Display: "MCP Inspector", Ports: []int{6274, 6277}, UniquePorts: []int{6274, 6277},
		Ecosystem: "npm", Package: "@modelcontextprotocol/inspector",
		Images:    []string{"ghcr.io/modelcontextprotocol/inspector"},
		Hostnames: []string{"mcp-inspector"},
		Critical:  true, Impact: ImpactRootOrEscape,
	},
	{
		Slug: "ollama", Display: "Ollama", Processes: []string{"ollama"}, Ports: []int{11434}, UniquePorts: []int{11434},
		Ecosystem: "Go", Package: "github.com/ollama/ollama",
		Images:    []string{"ollama/ollama"},
		Hostnames: []string{"ollama"},
		Impact:    ImpactServiceCompromise,
	},
	{
		Slug: "vllm", Display: "vLLM", Processes: []string{"vllm"}, Ports: []int{8000},
		Ecosystem: "PyPI", Package: "vllm",
		Images:    []string{"vllm/vllm-openai"},
		Hostnames: []string{"vllm"},
		Impact:    ImpactServiceCompromise,
	},
	{
		Slug: "lm-studio", Display: "LM Studio", Processes: []string{"lms", "lm-studio", "lm studio", "llmster"}, Ports: []int{1234},
		Hostnames: []string{"lmstudio", "lm-studio"},
		Impact:    ImpactServiceCompromise,
	},
	{
		Slug: "llama-server", Display: "llama.cpp server", Processes: []string{"llama-server"}, Ports: []int{8080},
		Images:    []string{"ghcr.io/ggml-org/llama.cpp", "ghcr.io/ggerganov/llama.cpp"},
		Hostnames: []string{"llama-server", "llamacpp"},
		Impact:    ImpactServiceCompromise,
	},
}

// AIServiceBySlug returns the catalog entry for slug (case-insensitive).
func AIServiceBySlug(slug string) (AIService, bool) {
	s := strings.ToLower(strings.TrimSpace(slug))
	for _, svc := range AIServices {
		if svc.Slug == s {
			return svc, true
		}
	}
	return AIService{}, false
}

// IsAIServicePackage reports whether ecosystem/name is the upstream package of a cataloged AI service. PyPI names
// compare in normalized form (case-insensitive, "_" and "." equal to "-").
func IsAIServicePackage(ecosystem, name string) bool {
	n := strings.TrimSpace(name)
	if strings.EqualFold(ecosystem, "PyPI") {
		n = strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(n))
	}
	for _, svc := range AIServices {
		if svc.Package != "" && strings.EqualFold(svc.Ecosystem, ecosystem) && svc.Package == n {
			return true
		}
	}
	return false
}

// AIServiceForProcess identifies an AI service from a process name, falling back to a unique default port
// when the process is a generic runtime (python, node, docker-proxy, ...).
func AIServiceForProcess(process string, port int) (AIService, bool) {
	p := strings.ToLower(strings.TrimSpace(process))
	if p != "" {
		for _, svc := range AIServices {
			for _, name := range svc.Processes {
				if p == name {
					return svc, true
				}
			}
		}
	}
	if p != "" && !isGenericRuntimeProcess(p) {
		return AIService{}, false
	}
	for _, svc := range AIServices {
		for _, up := range svc.UniquePorts {
			if port == up {
				return svc, true
			}
		}
	}
	return AIService{}, false
}

func isGenericRuntimeProcess(p string) bool {
	switch {
	case strings.HasPrefix(p, "python"), strings.HasPrefix(p, "node"), strings.HasPrefix(p, "docker-proxy"),
		p == "uvicorn", p == "gunicorn", p == "bun", p == "deno", p == "npm", p == "npx", p == "rootlessport",
		p == "containerd-shim", p == "conmon", p == "unknown", p == "http-alt":
		return true
	}
	return false
}

// AIServiceForImage identifies an AI service from a container image reference.
func AIServiceForImage(image string) (AIService, bool) {
	repo := ImageRepository(image)
	if repo == "" {
		return AIService{}, false
	}
	for _, svc := range AIServices {
		for _, im := range svc.Images {
			if repo == im || strings.TrimPrefix(repo, "docker.io/") == im || strings.TrimPrefix(repo, "docker.io/library/") == im {
				return svc, true
			}
		}
	}
	return AIService{}, false
}

// AIServiceForHostname identifies an AI service from the first DNS label of a hostname.
func AIServiceForHostname(hostname string) (AIService, bool) {
	h := strings.ToLower(strings.TrimSpace(hostname))
	label := h
	if i := strings.IndexByte(h, '.'); i > 0 {
		label = h[:i]
	}
	for _, svc := range AIServices {
		for _, name := range svc.Hostnames {
			if label == name {
				return svc, true
			}
		}
	}
	return AIService{}, false
}

var imageVersionTag = regexp.MustCompile(`^(?:main-|release-)?v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-]?(?:post|rc|a|b|dev)[0-9]*)?)(?:-[a-z0-9.]+)?$`)

// AIPackageFromImage returns the upstream package and version encoded in an AI service image tag,
// e.g. ghcr.io/berriai/litellm:main-v1.55.3 -> PyPI litellm 1.55.3. Moving tags (latest, main) yield no version.
func AIPackageFromImage(image string) (svc AIService, version string, ok bool) {
	svc, ok = AIServiceForImage(image)
	if !ok || svc.Package == "" {
		return AIService{}, "", false
	}
	tag := imageTag(image)
	m := imageVersionTag.FindStringSubmatch(strings.ToLower(tag))
	if len(m) != 2 {
		return svc, "", true
	}
	v := m[1]
	if svc.Ecosystem == "Go" && !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return svc, v, true
}

// ImageRepository is a container image reference without its tag and digest, in lower case.
func ImageRepository(image string) string {
	ref := strings.ToLower(strings.TrimSpace(image))
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	return ref
}

func imageTag(image string) string {
	ref := strings.TrimSpace(image)
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		return ref[i+1:]
	}
	return ""
}

// PublishedHostPorts extracts host-side ports from container port bindings in Docker ("0.0.0.0:3000->8080/tcp")
// or Compose ("127.0.0.1:3000:8080", "3000:8080/tcp") form. Container-only entries ("8080") publish nothing.
func PublishedHostPorts(bindings []string) []int {
	var out []int
	for _, raw := range bindings {
		b := strings.TrimSpace(raw)
		if b == "" {
			continue
		}
		var host string
		if i := strings.Index(b, "->"); i >= 0 {
			left := b[:i]
			host = left[strings.LastIndexByte(left, ':')+1:]
		} else {
			if j := strings.IndexByte(b, '/'); j >= 0 {
				b = b[:j]
			}
			parts := strings.Split(b, ":")
			switch len(parts) {
			case 2:
				host = parts[0]
			case 3:
				host = parts[1]
			default:
				continue
			}
		}
		if k := strings.IndexByte(host, '-'); k >= 0 {
			host = host[:k]
		}
		n := 0
		for _, ch := range host {
			if ch < '0' || ch > '9' {
				n = -1
				break
			}
			n = n*10 + int(ch-'0')
			if n > 65535 {
				n = -1
				break
			}
		}
		if n > 0 {
			out = append(out, n)
		}
	}
	return out
}

// AIConfigFromEnv keeps only the settings KYUU checks for a self-hosted AI service, reduced to fixed values, from
// KEY=VALUE pairs. It never keeps a raw value: a switch becomes what the program reads in it, a role a fixed word, and
// the key of LiteLLM "default", the example that everybody knows, or "set". It returns an empty map, not nil, for a known
// service so callers can tell "read, nothing set" from "not read".
func AIConfigFromEnv(slug string, env []string) map[string]string {
	out := map[string]string{}
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.Contains(v, "$") {
			continue
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		v = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
		switch slug + "|" + k {
		case "open-webui|ENABLE_SIGNUP", "open-webui|WEBUI_AUTH", "open-webui|ENABLE_PERSISTENT_CONFIG":
			out[k] = strconv.FormatBool(v == "true")
		case "open-webui|DEFAULT_USER_ROLE":
			switch v {
			case "pending", "user", "admin":
				out[k] = v
			default:
				out[k] = "other"
			}
		case "litellm|LITELLM_MASTER_KEY":
			switch v {
			case "":
			case "sk-1234", "default": // kyuu-readonly-collect.sh prints the second for the first
				out["MASTER_KEY"] = "default"
			default:
				out["MASTER_KEY"] = "set"
			}
		case "mcp-inspector|DANGEROUSLY_OMIT_AUTH":
			if v == "true" || v == "1" {
				out[k] = "true"
			}
		}
	}
	return out
}
