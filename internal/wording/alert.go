package wording

import (
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Alert returns the plain title of a finding and what to do about it, as the console words them. A finding that the console
// has no title for keeps its own, and the second text is empty.
func (l Lang) Alert(f core.Finding) (title, do string) {
	vars := AlertVars(f)
	rule, ok := table("alerts.js", "KINDS")[vars["kind"]].([]any)
	if !ok {
		rule, ok = table("alerts.js", "RULES")[f.RuleID].([]any)
	}
	if !ok || len(rule) != 2 {
		return f.Title, ""
	}
	if strings.HasPrefix(vars["p"], "p:") {
		vars["p"] = l.Console(vars["p"], nil)
	}
	value := func(name string) string {
		if v, ok := vars[name]; ok {
			return v
		}
		return column(table("alerts.js", "FALLBACK")[name], l)
	}
	act, _ := rule[1].(string)
	if act == "upTo" && vars["v"] == "" {
		act = "wait"
	}
	pattern := column(rule[0], l)
	title = fill(pattern, value)
	name, _, _ := strings.Cut(strings.TrimPrefix(pattern, "{"), "}")
	if !strings.HasPrefix(pattern, "{") || vars[name] == "" { // an account name at the start keeps its own case
		first, size := utf8.DecodeRuneInString(title)
		title = string(unicode.ToUpper(first)) + title[size:]
	}
	return title, fill(column(table("alerts.js", "DO")[act], l), value)
}

// clean makes a value from a server safe to show.
func clean(raw string, most int) string {
	if s, ok := core.SanitizeEvidence(map[string]any{"value": raw})["value"].(string); ok {
		raw = s
	}
	return strings.ReplaceAll(core.SanitizeUntrustedText(raw, most), "!", `\x21`)
}

// AlertVars picks the names that the plain title of a finding may mention.
func AlertVars(f core.Finding) map[string]string {
	ev := core.SanitizeEvidence(f.Evidence)
	first := func(keys ...string) string {
		for _, k := range keys {
			switch val := ev[k].(type) {
			case string:
				if strings.TrimSpace(val) != "" {
					return val
				}
			case float64:
				return strconv.FormatInt(int64(val), 10)
			case int:
				return strconv.Itoa(val)
			}
		}
		return ""
	}
	vars := make(map[string]string)
	put := func(key, val string) {
		if val = clean(val, 60); val != "" {
			vars[key] = val
		}
	}
	if f.Live() {
		put("ip", first("client"))
		put("f", first("file"))
		put("n", first("requests_per_minute", "clients", "count"))
		if ev["ssh"] == true {
			put("kind", "own_server_ssh")
		}
		return vars
	}
	put("u", firstNonEmpty(first("username", "principal", "user", "account"), f.Asset.Name))
	if f.Vuln != nil && f.Vuln.Package != "" {
		name := f.Vuln.Package
		if svc, ok := core.ServiceNamed(name); ok {
			name = svc.Display
		}
		put("p", name)
		put("v", f.Vuln.FixedVersion)
	} else {
		put("p", firstNonEmpty(
			ServiceName(first("service"), first("process"), first("package"), portOf(first("port"))),
			first("container", "workload", "package", "tool", "parent_comm", "process_name", "comm"), f.Asset.Name))
	}
	put("port", first("port"))
	kind := exposureKind(ev)
	if f.Vuln != nil && f.IsKEV() && (!f.Reachability.IsPublic() || f.Vuln.Local || ev["loaded_by"] != nil) {
		kind = "used" // strangers are not known to reach it
	}
	put("kind", kind)
	if file := first("location", "path", "compose_path", "manifest_path", "file"); file != "" {
		put("f", path.Base(strings.ReplaceAll(file, `\`, "/")))
	} else if f.Asset.Location != "" {
		put("f", path.Base(strings.ReplaceAll(f.Asset.Location, `\`, "/")))
	}
	put("n", strconv.Itoa(max(1, listLen(ev["containers"]), listLen(ev["privileged_containers"]), listLen(ev["docker_sock_containers"]))))
	return vars
}

func listLen(v any) int {
	switch list := v.(type) {
	case []any:
		return len(list)
	case []string:
		return len(list)
	default:
		return 0
	}
}

func portOf(raw string) int {
	n, _ := strconv.Atoi(raw)
	return n
}

// localNames are the copy keys of products whose Chinese name differs.
var localNames = map[string]string{"bt-panel": "p:bt", "qinglong": "p:qinglong", "safeline": "p:safeline", "xunlei": "p:xunlei"}

// ServiceName names a port. A "p:" prefix is a copy key of the console; anything else is a product name.
func ServiceName(service, process, pkg string, port int) string {
	for _, raw := range []string{service, process, pkg} {
		switch svc, ok := core.ServiceNamed(raw); {
		case !ok:
		case svc.Kind == core.ServiceSSH:
			return "p:ssh"
		case svc.Kind == core.ServiceWeb:
			return "p:web"
		case localNames[svc.Slug] != "":
			return localNames[svc.Slug]
		default:
			return svc.Display
		}
	}
	id := strings.ToLower(strings.TrimSpace(service + " " + process))
	switch {
	case port == 22 || strings.Contains(id, "ssh"):
		return "p:ssh"
	case port == 80 || port == 443 || strings.Contains(id, "haproxy") || strings.Contains(id, "envoy"):
		return "p:web"
	case port == 3389:
		return "p:rdp"
	case port == 445 || port == 139:
		return "p:share"
	case port == 5985 || port == 5986:
		return "p:winrm"
	case port == 25 || port == 465 || port == 587:
		return "p:mail"
	case port == 53:
		return "p:dns"
	case process == "docker-proxy" || process == "rootlesskit":
		return firstNonEmpty(service, "Docker")
	case core.ContainerProcess(process):
		return firstNonEmpty(service, "Podman")
	}
	return firstNonEmpty(service, process)
}

// exposureKind says what strangers reach, for the title of the alert: the kind of the service, "_open" added when it asks
// for no login, or "guess" when only the number of the port speaks for the service.
func exposureKind(ev map[string]any) string {
	if guess, _ := ev["service_guess"].(bool); guess {
		return "guess"
	}
	kind, _ := ev["service_kind"].(string)
	if asks, known := ev["auth_enabled"].(bool); known && !asks && kind != "" {
		kind += "_open"
	}
	return kind
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
