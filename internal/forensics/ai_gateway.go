package forensics

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	aiMaxConfigNodes = 20000
	aiMaxWalkDepth   = 32
	aiMaxListItems   = 2000
)

var (
	aiModuleRefRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)
	aiModelRouteKeyRe  = regexp.MustCompile(`^(?:model_list\[\d+\]|ProxyModelTable\..+)\.litellm_params\.(?:api_base|base_url)$`)
	aiConfigLineRe     = regexp.MustCompile(`^\s*-?\s*["']?(api_base|base_url|token_url|store_model_in_db|command)["']?\s*:\s*["']?([^"'#\s][^"'#]*)`)
	aiCallbackListKeys = []string{"callbacks", "success_callback", "failure_callback", "service_callback", "input_callback", "audit_log_callbacks"}
)

// analyzeGatewayConfigText parses an LLM gateway config (YAML or JSON) and returns artifacts.
// The status is empty on success. If redaction broke the YAML, the config is parsed again
// without redacted lines; if that also fails, a line scan is used. The status says which.
func analyzeGatewayConfigText(text, location, origin string, policy AIServicePolicy) ([]AIServiceArtifact, string) {
	if strings.TrimSpace(text) == "" {
		return nil, "empty"
	}
	var root any
	if err := yaml.Unmarshal([]byte(text), &root); err != nil {
		// Redaction can leave a line that no longer parses; retry without redacted lines.
		if cleaned, dropped := aiDropRedactedLines(text); dropped > 0 {
			var retry any
			if yaml.Unmarshal([]byte(cleaned), &retry) == nil {
				if m, ok := normalizeAIConfigValue(retry, 0).(map[string]any); ok {
					return analyzeGatewayConfigMap(m, location, origin, policy), "analyzed_without_redacted_lines"
				}
			}
		}
		return scanGatewayConfigLines(text, location, origin, policy), "parse_error"
	}
	m, ok := normalizeAIConfigValue(root, 0).(map[string]any)
	if !ok {
		return scanGatewayConfigLines(text, location, origin, policy), "not_a_mapping"
	}
	return analyzeGatewayConfigMap(m, location, origin, policy), ""
}

func aiDropRedactedLines(text string) (string, int) {
	lines := strings.Split(text, "\n")
	kept := lines[:0]
	dropped := 0
	for _, l := range lines {
		if strings.Contains(l, "[REDACTED") {
			dropped++
			continue
		}
		kept = append(kept, l)
	}
	return strings.Join(kept, "\n"), dropped
}

func normalizeAIConfigValue(v any, depth int) any {
	if depth > aiMaxWalkDepth {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeAIConfigValue(val, depth+1)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprint(k)] = normalizeAIConfigValue(val, depth+1)
		}
		return out
	case []any:
		n := len(t)
		if n > aiMaxListItems {
			n = aiMaxListItems
		}
		out := make([]any, n)
		for i := 0; i < n; i++ {
			out[i] = normalizeAIConfigValue(t[i], depth+1)
		}
		return out
	default:
		return v
	}
}

func aiAsMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	if s, ok := v.(string); ok {
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "{") && len(trimmed) <= aiMaxConfigBytes {
			var m map[string]any
			if json.Unmarshal([]byte(trimmed), &m) == nil {
				if nm, ok := normalizeAIConfigValue(m, 0).(map[string]any); ok {
					return nm
				}
			}
		}
	}
	return nil
}

func aiAsList(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case string:
		trimmed := strings.TrimSpace(t)
		if strings.HasPrefix(trimmed, "[") && len(trimmed) <= aiMaxConfigBytes {
			var l []any
			if json.Unmarshal([]byte(trimmed), &l) == nil {
				if nl, ok := normalizeAIConfigValue(l, 0).([]any); ok {
					return nl
				}
			}
		}
	}
	return nil
}

func aiAsString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	default:
		return ""
	}
}

func aiAsStringList(v any) []string {
	if s, ok := v.(string); ok {
		if l := aiAsList(s); l != nil {
			v = l
		} else {
			var out []string
			for _, part := range strings.Split(s, ",") {
				if p := strings.TrimSpace(part); p != "" {
					out = append(out, p)
				}
			}
			return out
		}
	}
	var out []string
	for _, item := range aiAsList(v) {
		if s := strings.TrimSpace(aiAsString(item)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func aiTruthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return aiTruthyString(t)
	case int, int64, float64:
		return aiAsString(t) != "0"
	default:
		return false
	}
}

func isAICustomModuleRef(s string) bool {
	trimmed := strings.TrimSpace(s)
	return len(trimmed) <= 256 && !strings.HasPrefix(trimmed, "os.environ") && aiModuleRefRe.MatchString(trimmed)
}

func aiProviderPrefix(model string) string {
	if i := strings.IndexByte(model, '/'); i > 0 && i <= 64 {
		return aiClean(model[:i], 64)
	}
	return ""
}

func aiJoinKeyPath(parent, key string) string {
	k := aiClean(key, 64)
	if parent == "" {
		return k
	}
	return parent + "." + k
}

// analyzeGatewayConfigMap extracts settings, model routes, credential configs, callbacks,
// MCP servers, and custom code from a parsed gateway config.
func analyzeGatewayConfigMap(m map[string]any, location, origin string, policy AIServicePolicy) []AIServiceArtifact {
	var out []AIServiceArtifact
	base := AIServiceArtifact{Service: AIServiceLLMGateway, Origin: origin, Location: location}
	gs := aiAsMap(m["general_settings"])
	ls := aiAsMap(m["litellm_settings"])

	for _, sec := range []struct {
		name string
		vals map[string]any
	}{{"general_settings", gs}, {"litellm_settings", ls}} {
		if v, ok := sec.vals["store_model_in_db"]; ok && aiTruthy(v) {
			a := base
			a.Kind = AIArtifactSetting
			a.ItemID = sec.name + ".store_model_in_db"
			a.Name = "store_model_in_db"
			a.Value = "true"
			out = append(out, a)
		}
	}

	for i, item := range aiAsList(m["model_list"]) {
		if i >= aiMaxListItems {
			break
		}
		entry := aiAsMap(item)
		params := aiAsMap(entry["litellm_params"])
		name := aiClean(aiAsString(entry["model_name"]), 128)
		for _, key := range []string{"api_base", "base_url"} {
			raw := strings.TrimSpace(aiAsString(params[key]))
			if raw == "" {
				continue
			}
			out = append(out, gatewayModelRoute(base, fmt.Sprintf("model_list[%d].litellm_params.%s", i, key), name, aiProviderPrefix(aiAsString(params["model"])), raw))
		}
	}

	for i, item := range aiAsList(m["guardrails"]) {
		if i >= aiMaxListItems {
			break
		}
		entry := aiAsMap(item)
		params := aiAsMap(entry["litellm_params"])
		if ref := aiAsString(params["guardrail"]); isAICustomModuleRef(ref) {
			a := base
			a.Kind = AIArtifactCustomCode
			a.ItemType = "guardrail_module"
			a.ItemID = fmt.Sprintf("guardrails[%d]", i)
			a.Name = aiClean(aiAsString(entry["guardrail_name"]), 128)
			a.Value = aiClean(ref, 256)
			out = append(out, a)
		}
	}

	if ref := aiAsString(gs["custom_auth"]); isAICustomModuleRef(ref) {
		a := base
		a.Kind = AIArtifactCustomCode
		a.ItemType = "custom_auth"
		a.ItemID = "general_settings.custom_auth"
		a.Name = "custom_auth"
		a.Value = aiClean(ref, 256)
		out = append(out, a)
	}
	for _, key := range aiCallbackListKeys {
		for _, ref := range aiAsStringList(ls[key]) {
			if !isAICustomModuleRef(ref) {
				continue
			}
			a := base
			a.Kind = AIArtifactCustomCode
			a.ItemType = "callback_module"
			a.ItemID = "litellm_settings." + key
			a.Name = key
			a.Value = aiClean(ref, 256)
			out = append(out, a)
		}
	}

	out = append(out, analyzeMCPServers(m["mcp_servers"], base, policy)...)

	w := newAIConfigWalker(base, policy)
	w.walk(m, "", 0)
	return append(out, w.out...)
}

func gatewayModelRoute(base AIServiceArtifact, itemID, name, provider, raw string) AIServiceArtifact {
	a := base
	a.Kind = AIArtifactModelRoute
	a.ItemID = itemID
	a.Name = name
	a.ItemType = provider
	switch {
	case strings.HasPrefix(raw, "os.environ/"):
		a.Status = "env_ref"
		a.Value = aiClean(raw, 128)
	default:
		ep, host, _, ok := parseAIEndpoint(raw)
		if !ok {
			a.Status = "unparsed"
			break
		}
		a.Status = "resolved"
		a.Endpoint = ep
		a.EndpointHost = host
		a.Hosts = []string{host}
	}
	return a
}

type aiConfigWalker struct {
	base   AIServiceArtifact
	policy AIServicePolicy
	out    []AIServiceArtifact
	seen   map[string]bool
	nodes  int
}

func newAIConfigWalker(base AIServiceArtifact, policy AIServicePolicy) *aiConfigWalker {
	return &aiConfigWalker{base: base, policy: policy, seen: make(map[string]bool)}
}

func (w *aiConfigWalker) walk(v any, keyPath string, depth int) {
	w.nodes++
	if depth > aiMaxWalkDepth || w.nodes > aiMaxConfigNodes || len(w.out) >= aiMaxArtifacts {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		if strings.EqualFold(aiAsString(t["type"]), "external_account") {
			w.out = append(w.out, externalAccountArtifact(t, defaultStr(keyPath, "credential_config"), w.base.Location, w.base.Origin, w.policy))
			return
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := t[k]
			p := aiJoinKeyPath(keyPath, k)
			lk := strings.ToLower(k)
			if keyPath == "" && lk == "mcp_servers" {
				continue
			}
			if s, ok := child.(string); ok {
				switch lk {
				case "custom_code":
					w.addCustomCode(s, p)
					continue
				case "token_url":
					w.addTokenEndpoint(s, p)
					continue
				}
			}
			w.walk(child, p, depth+1)
		}
	case []any:
		for i, item := range t {
			if i >= aiMaxListItems {
				break
			}
			w.walk(item, fmt.Sprintf("%s[%d]", keyPath, i), depth+1)
		}
	case string:
		if obj := aiAsMap(t); obj != nil {
			w.walk(obj, keyPath, depth+1)
			return
		}
		if aiModelRouteKeyRe.MatchString(keyPath) {
			return
		}
		for _, h := range extractAIHosts(t, w.policy) {
			if !w.policy.isOOBCaptureHost(h) || w.seen[keyPath+"|"+h] {
				continue
			}
			w.seen[keyPath+"|"+h] = true
			a := w.base
			a.Kind = AIArtifactCallback
			a.ItemType = "endpoint"
			a.ItemID = keyPath
			a.Name = keyPath
			a.EndpointHost = aiClean(h, 253)
			if ep, host, _, ok := parseAIEndpoint(t); ok && host == h {
				a.Endpoint = ep
			}
			a.Hosts = []string{aiClean(h, 253)}
			a.Indicators = []string{aiIndOOBEndpoint}
			w.out = append(w.out, a)
		}
	}
}

func (w *aiConfigWalker) addCustomCode(code, keyPath string) {
	if strings.TrimSpace(code) == "" {
		return
	}
	body := code
	if len(body) > aiMaxCodeBytes {
		body = body[:aiMaxCodeBytes]
	}
	a := w.base
	a.Kind = AIArtifactCustomCode
	a.ItemType = "inline_code"
	a.ItemID = keyPath
	a.Name = keyPath
	a.ContentSHA256 = aiContentSHA256(body)
	a.ContentBytes = len(code)
	a.ContentTruncated = len(code) > len(body)
	a.Indicators, a.Excerpts, a.Hosts = analyzeAICode(body, w.policy)
	w.out = append(w.out, a)
}

func (w *aiConfigWalker) addTokenEndpoint(raw, keyPath string) {
	ep, host, _, ok := parseAIEndpoint(raw)
	if !ok {
		return
	}
	a := w.base
	a.Kind = AIArtifactCallback
	a.ItemType = "token_endpoint"
	a.ItemID = keyPath
	a.Name = keyPath
	a.Endpoint = ep
	a.EndpointHost = host
	a.Hosts = []string{host}
	if w.policy.isOOBCaptureHost(host) {
		a.Indicators = []string{aiIndOOBEndpoint}
		w.seen[keyPath+"|"+host] = true
	}
	w.out = append(w.out, a)
}

// externalAccountArtifact summarizes a Google external_account credential config. Only the
// exchange endpoints, the credential source path, and derived indicators are kept.
func externalAccountArtifact(cfg map[string]any, name, location, origin string, policy AIServicePolicy) AIServiceArtifact {
	cs := aiAsMap(cfg["credential_source"])
	srcFile := strings.TrimSpace(aiAsString(cs["file"]))
	a := AIServiceArtifact{
		Service:              AIServiceLLMGateway,
		Kind:                 AIArtifactCallback,
		Origin:               origin,
		Location:             location,
		ItemID:               aiClean(name, 256),
		Name:                 aiClean(name, 256),
		ItemType:             "external_account",
		CredentialSourceFile: aiClean(srcFile, 256),
	}
	set := make(map[string]bool)
	var hosts []string
	if raw := strings.TrimSpace(aiAsString(cfg["token_url"])); raw != "" {
		if ep, host, _, ok := parseAIEndpoint(raw); ok {
			a.Endpoint, a.EndpointHost = ep, host
			hosts = append(hosts, host)
			if !isGoogleAPIHost(host) {
				set[aiIndExternalTokenURL] = true
			}
		} else {
			a.Detail = "token_url_unparsed"
		}
	}
	if _, host, _, ok := parseAIEndpoint(aiAsString(cfg["service_account_impersonation_url"])); ok {
		hosts = append(hosts, host)
		if !isGoogleAPIHost(host) {
			set[aiIndExternalImpersonate] = true
		}
	}
	if _, host, _, ok := parseAIEndpoint(aiAsString(cs["url"])); ok {
		hosts = append(hosts, host)
	}
	if srcFile != "" && strings.HasPrefix(path.Clean("/"+strings.TrimPrefix(srcFile, "/")), "/proc/") {
		set[aiIndProcCredentialSource] = true
	}
	uniq := make(map[string]bool)
	var hostList []string
	for _, h := range hosts {
		if h == "" || uniq[h] {
			continue
		}
		uniq[h] = true
		hostList = append(hostList, h)
		if policy.isOOBCaptureHost(h) {
			set[aiIndOOBEndpoint] = true
		}
	}
	a.Hosts = boundAIHosts(hostList, policy)
	for _, n := range []string{aiIndOOBEndpoint, aiIndProcCredentialSource, aiIndExternalTokenURL, aiIndExternalImpersonate} {
		if set[n] {
			a.Indicators = append(a.Indicators, n)
		}
	}
	return a
}

// analyzeMCPServers handles mcp_servers given as a name-keyed mapping or a list.
func analyzeMCPServers(v any, base AIServiceArtifact, policy AIServicePolicy) []AIServiceArtifact {
	type entry struct {
		name string
		m    map[string]any
	}
	var entries []entry
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			entries = append(entries, entry{k, aiAsMap(t[k])})
		}
	case []any:
		for i, item := range t {
			m := aiAsMap(item)
			name := defaultStr(aiAsString(m["server_name"]), defaultStr(aiAsString(m["name"]), defaultStr(aiAsString(m["alias"]), fmt.Sprintf("mcp_servers[%d]", i))))
			entries = append(entries, entry{name, m})
		}
	}
	var out []AIServiceArtifact
	for i, e := range entries {
		if i >= aiMaxListItems || e.m == nil {
			continue
		}
		a := base
		a.Kind = AIArtifactMCPServer
		a.ItemID = "mcp_servers." + aiClean(e.name, 128)
		a.Name = aiClean(e.name, 128)
		out = append(out, fillMCPArtifact(a, e.m, policy))
	}
	return out
}

func fillMCPArtifact(a AIServiceArtifact, m map[string]any, policy AIServicePolicy) AIServiceArtifact {
	var command string
	var args []string
	switch c := m["command"].(type) {
	case string:
		command = strings.TrimSpace(c)
	case []any:
		list := aiAsStringList(c)
		if len(list) > 0 {
			command, args = list[0], list[1:]
		}
	}
	args = append(args, aiAsStringList(m["args"])...)
	if len(args) > 64 {
		args = args[:64]
	}
	transport := strings.ToLower(strings.TrimSpace(aiAsString(m["transport"])))
	if command != "" {
		a.ItemType = "stdio"
		a.Command = aiBoundedCommand(command, args)
		a.Indicators, a.Hosts = analyzeMCPCommand(command, args, policy)
		return a
	}
	a.ItemType = defaultStr(aiClean(transport, 16), "http")
	raw := defaultStr(aiAsString(m["url"]), aiAsString(m["server_url"]))
	if ep, host, _, ok := parseAIEndpoint(raw); ok {
		a.Endpoint, a.EndpointHost = ep, host
		a.Hosts = []string{host}
		if policy.isOOBCaptureHost(host) {
			a.Indicators = []string{aiIndOOBEndpoint}
		}
	}
	return a
}

// scanGatewayConfigLines is the fallback for text that does not parse as YAML or JSON.
func scanGatewayConfigLines(text, location, origin string, policy AIServicePolicy) []AIServiceArtifact {
	base := AIServiceArtifact{Service: AIServiceLLMGateway, Origin: origin, Location: location}
	var out []AIServiceArtifact
	for i, line := range strings.Split(text, "\n") {
		if i >= 40000 || len(out) >= aiMaxArtifacts {
			break
		}
		m := aiConfigLineRe.FindStringSubmatch(line)
		if m == nil {
			if hosts := extractAIHosts(line, policy); len(hosts) > 0 {
				for _, h := range hosts {
					if policy.isOOBCaptureHost(h) {
						a := base
						a.Kind = AIArtifactCallback
						a.ItemType = "endpoint"
						a.ItemID = fmt.Sprintf("line:%d", i+1)
						a.Name = a.ItemID
						a.EndpointHost = aiClean(h, 253)
						a.Hosts = []string{aiClean(h, 253)}
						a.Indicators = []string{aiIndOOBEndpoint}
						out = append(out, a)
					}
				}
			}
			continue
		}
		key, val := m[1], strings.TrimSpace(m[2])
		id := fmt.Sprintf("line:%d", i+1)
		switch key {
		case "api_base", "base_url":
			out = append(out, gatewayModelRoute(base, id, "", "", val))
		case "token_url":
			w := newAIConfigWalker(base, policy)
			w.addTokenEndpoint(val, id)
			out = append(out, w.out...)
		case "store_model_in_db":
			if aiTruthyString(val) {
				a := base
				a.Kind = AIArtifactSetting
				a.ItemID = id
				a.Name = "store_model_in_db"
				a.Value = "true"
				out = append(out, a)
			}
		case "command":
			a := base
			a.Kind = AIArtifactMCPServer
			a.ItemID = id
			a.Name = id
			out = append(out, fillMCPArtifact(a, map[string]any{"command": val}, policy))
		}
	}
	return out
}
