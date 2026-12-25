package core

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// AIServiceBySlug returns the self-hosted AI service with that slug or name.
func AIServiceBySlug(slug string) (Service, bool) {
	svc, _ := ServiceNamed(slug)
	return svc, svc.AI
}

// IsAIServicePackage reports whether ecosystem/name is the upstream package of a cataloged AI service. PyPI names
// compare in normalized form (case-insensitive, "_" and "." equal to "-").
func IsAIServicePackage(ecosystem, name string) bool {
	n := strings.TrimSpace(name)
	if strings.EqualFold(ecosystem, "PyPI") {
		n = strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(n))
	}
	for _, svc := range Services {
		if svc.Package != "" && strings.EqualFold(svc.Ecosystem, ecosystem) && svc.Package == n {
			return true
		}
	}
	return false
}

// AIServiceForProcess identifies an AI service from a process name, or from a port that only it uses when the process
// says nothing.
func AIServiceForProcess(process string, port int) (Service, bool) {
	svc, _, _ := FindService(Listener{Process: process, Port: port})
	return svc, svc.AI
}

// AIServiceForImage identifies an AI service from a container image reference.
func AIServiceForImage(image string) (Service, bool) {
	svc, _ := ServiceForImage(image)
	return svc, svc.AI
}

// AIServiceForHostname identifies an AI service from the first DNS label of a hostname.
func AIServiceForHostname(hostname string) (Service, bool) {
	label, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(hostname)), ".")
	for _, svc := range Services {
		if svc.AI && slices.Contains(svc.Hostnames, label) {
			return svc, true
		}
	}
	return Service{}, false
}

var imageVersionTag = regexp.MustCompile(`^(?:main-|release-)?v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[.-]?(?:post|rc|a|b|dev)[0-9]*)?)(?:-[a-z0-9.]+)?$`)

// AIPackageFromImage returns the upstream package and version encoded in an AI service image tag,
// e.g. ghcr.io/berriai/litellm:main-v1.55.3 -> PyPI litellm 1.55.3. Moving tags (latest, main) yield no version.
func AIPackageFromImage(image string) (svc Service, version string, ok bool) {
	svc, ok = AIServiceForImage(image)
	if !ok || svc.Package == "" {
		return Service{}, "", false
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

// PublishedPort is a port of a container and the one of the host that leads to it.
type PublishedPort struct{ Host, Container int }

var portBinding = regexp.MustCompile(`^(?:.*:)?([0-9]{1,5})(?:-([0-9]{1,5}))?(?:->|:)([0-9]{1,5})(?:-[0-9]{1,5})?(?:/[a-z]+)?$`)

// PublishedPorts reads container port bindings in Docker ("0.0.0.0:3000->8080/tcp") or Compose ("127.0.0.1:3000:8080",
// "3000:8080/tcp") form. Container-only entries ("8080") publish nothing.
func PublishedPorts(bindings []string) []PublishedPort {
	var out []PublishedPort
	for _, b := range bindings {
		m := portBinding.FindStringSubmatch(strings.TrimSpace(b))
		if m == nil {
			continue
		}
		first, _ := strconv.Atoi(m[1])
		last, _ := strconv.Atoi(cmp.Or(m[2], m[1]))
		inner, _ := strconv.Atoi(m[3])
		for port := first; port > 0 && port <= min(last, 65535); port++ {
			out = append(out, PublishedPort{port, inner + port - first})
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
