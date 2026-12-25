package collectors

import (
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ProxyRouteEntry represents a parsed reverse-proxy route from Caddy, Nginx, Traefik, or NPM.
type ProxyRouteEntry struct {
	ProxyKind   string
	ConfigPath  string
	Host        string
	Listen      string
	Path        string
	Entrypoints []string
	Upstream    string
	Public      bool
}

// ParseProxyConfigsSection parses ===KYUU_SECTION:proxy_configs=== blocks with [/path/to/cfg] headers.
func ParseProxyConfigsSection(content string) []ProxyRouteEntry {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return nil
	}

	type fileBlock struct {
		path string
		body strings.Builder
	}
	var blocks []fileBlock
	curIdx := -1

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "[/") && strings.HasSuffix(line, "]") {
			blocks = append(blocks, fileBlock{path: line[1 : len(line)-1]})
			curIdx = len(blocks) - 1
			continue
		}
		if curIdx >= 0 {
			blocks[curIdx].body.WriteString(rawLine)
			blocks[curIdx].body.WriteByte('\n')
		}
	}

	var traefikEntrypoints map[string]string
	var traefikConfigPath string
	var out []ProxyRouteEntry

	// First pass: capture traefik static entrypoints so dynamic routes inherit them.
	for _, b := range blocks {
		if detectProxyKind(b.path) == "traefik" {
			eps := parseTraefikEntrypoints(b.body.String())
			if len(eps) > 0 {
				if traefikEntrypoints == nil {
					traefikEntrypoints = make(map[string]string)
				}
				for k, v := range eps {
					traefikEntrypoints[k] = v
				}
				if traefikConfigPath == "" && strings.HasSuffix(b.path, "traefik.yml") {
					traefikConfigPath = b.path
				}
			}
		}
	}

	for _, b := range blocks {
		kind := detectProxyKind(b.path)
		switch kind {
		case "caddy":
			out = append(out, ParseCaddyfile(b.path, b.body.String())...)
		case "nginx", "npm":
			routes := ParseNginxConf(b.path, b.body.String())
			if kind == "npm" {
				for i := range routes {
					routes[i].ProxyKind = "npm"
				}
			}
			out = append(out, routes...)
		case "traefik":
			cfgPath := b.path
			if traefikConfigPath != "" {
				cfgPath = traefikConfigPath
			}
			out = append(out, ParseTraefikDynamic(cfgPath, b.body.String(), traefikEntrypoints)...)
		}
	}
	return out
}

func detectProxyKind(configPath string) string {
	lower := strings.ToLower(configPath)
	base := strings.ToLower(filepath.Base(configPath))
	switch {
	case strings.Contains(base, "caddy") || strings.Contains(lower, "/caddy/"):
		return "caddy"
	case strings.Contains(lower, "proxy_host") || strings.Contains(lower, "nginx-proxy-manager") || strings.Contains(lower, "/npm/"):
		return "npm"
	case strings.Contains(base, "nginx") || strings.Contains(lower, "/nginx/"):
		return "nginx"
	case strings.Contains(base, "traefik") || strings.Contains(lower, "/traefik") || strings.Contains(lower, "/coolify/proxy/"):
		return "traefik"
	default:
		return ""
	}
}

// ParseCaddyfile extracts reverse_proxy routes from a Caddyfile.
func ParseCaddyfile(configPath, content string) []ProxyRouteEntry {
	var out []ProxyRouteEntry
	lines := strings.Split(content, "\n")

	var siteAddrs []string
	depth := 0
	siteDepth := 0
	curHandlePath := ""
	handleDepth := 0

	for _, rawLine := range lines {
		line := stripHashComment(rawLine)
		if line == "" {
			continue
		}
		openBraces := strings.Count(line, "{")
		closeBraces := strings.Count(line, "}")

		if depth == 0 && openBraces > 0 {
			header := strings.TrimSpace(strings.SplitN(line, "{", 2)[0])
			if header != "" && !strings.HasPrefix(header, "(") {
				siteAddrs = splitCaddySiteAddresses(header)
				siteDepth = 1
			}
			depth += openBraces - closeBraces
			if depth <= 0 {
				siteAddrs = nil
				siteDepth = 0
				depth = 0
			}
			continue
		}

		if siteDepth > 0 {
			fields := strings.Fields(line)
			if len(fields) >= 2 && (fields[0] == "handle" || fields[0] == "handle_path" || fields[0] == "route") {
				if fields[1] != "{" {
					curHandlePath = fields[1]
					handleDepth = depth + openBraces
				}
			}
			if len(fields) >= 2 && fields[0] == "reverse_proxy" {
				matcherPath, upstream := extractCaddyReverseProxy(fields[1:])
				if upstream != "" {
					routePath := matcherPath
					if routePath == "" {
						routePath = curHandlePath
					}
					if routePath == "" {
						routePath = "/*"
					}
					host, listen, pub := classifyCaddySiteAddrs(siteAddrs)
					out = append(out, ProxyRouteEntry{
						ProxyKind:  "caddy",
						ConfigPath: configPath,
						Host:       host,
						Listen:     listen,
						Path:       routePath,
						Upstream:   upstream,
						Public:     pub,
					})
				}
			}
		}

		depth += openBraces - closeBraces
		if depth < 0 {
			depth = 0
		}
		if handleDepth > 0 && depth < handleDepth {
			curHandlePath = ""
			handleDepth = 0
		}
		if depth == 0 {
			siteAddrs = nil
			siteDepth = 0
		}
	}
	return out
}

func splitCaddySiteAddresses(header string) []string {
	var out []string
	for _, part := range strings.Split(header, ",") {
		for _, tok := range strings.Fields(part) {
			if tok != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

func extractCaddyReverseProxy(args []string) (path, upstream string) {
	idx := 0
	if idx < len(args) && (strings.HasPrefix(args[idx], "/") || strings.HasPrefix(args[idx], "@")) {
		if strings.HasPrefix(args[idx], "/") {
			path = args[idx]
		}
		idx++
	}
	for idx < len(args) {
		tok := args[idx]
		if tok == "{" || strings.HasPrefix(tok, "-") {
			idx++
			continue
		}
		if tok == "to" {
			idx++
			continue
		}
		return path, tok
	}
	return path, ""
}

func classifyCaddySiteAddrs(addrs []string) (host, listen string, public bool) {
	public = false
	for _, a := range addrs {
		clean := strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
		clean = strings.TrimSuffix(clean, "/")
		if strings.HasPrefix(clean, ":") {
			if listen == "" {
				listen = clean
			}
			public = true
			continue
		}
		h := clean
		if colon := strings.LastIndex(clean, ":"); colon > 0 {
			h = clean[:colon]
			if listen == "" {
				listen = clean
			}
		}
		if host == "" && !IsLoopbackBind(h) && !IsWildcardBind(h) {
			host = h
		}
		if !IsLoopbackBind(h) && !IsTailscaleIP(h) {
			public = true
		} else if listen == "" {
			listen = clean
		}
	}
	if host == "" && len(addrs) > 0 {
		host = strings.TrimPrefix(strings.TrimPrefix(addrs[0], "https://"), "http://")
	}
	return host, listen, public
}

var (
	nginxUpstreamRe = regexp.MustCompile(`(?s)upstream\s+([A-Za-z0-9_.-]+)\s*\{([^}]*)\}`)
	nginxServerRe   = regexp.MustCompile(`server\s+([^\s;]+)\s*;`)
)

// ParseNginxConf extracts server/location proxy_pass routes from nginx.conf.
func ParseNginxConf(configPath, content string) []ProxyRouteEntry {
	cleaned := stripNginxComments(content)

	upstreams := make(map[string]string)
	for _, m := range nginxUpstreamRe.FindAllStringSubmatch(cleaned, -1) {
		name := m[1]
		if sm := nginxServerRe.FindStringSubmatch(m[2]); len(sm) == 2 {
			upstreams[name] = sm[1]
		}
	}

	var out []ProxyRouteEntry
	serverBlocks := extractNamedBraceBlocks(cleaned, "server")
	for _, sb := range serverBlocks {
		listen := extractNginxDirective(sb, "listen")
		serverName := extractNginxDirective(sb, "server_name")
		public := listen == ""
		for _, fields := range extractTopLevelNginxDirectives(sb, "listen") {
			public = public || isNginxListenPublic(fields[1])
		}

		locs := extractNginxLocations(sb)
		for _, loc := range locs {
			proxyPass := extractNginxDirective(loc.body, "proxy_pass")
			if proxyPass == "" {
				continue
			}
			resolved := resolveNginxUpstream(proxyPass, upstreams)
			out = append(out, ProxyRouteEntry{
				ProxyKind:  "nginx",
				ConfigPath: configPath,
				Host:       serverName,
				Listen:     listen,
				Path:       loc.path,
				Upstream:   resolved,
				Public:     public,
			})
		}
	}
	return out
}

func stripNginxComments(content string) string {
	var b strings.Builder
	for _, rawLine := range strings.Split(content, "\n") {
		b.WriteString(stripHashComment(rawLine))
		b.WriteByte('\n')
	}
	return b.String()
}

func stripHashComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

func extractNamedBraceBlocks(s, keyword string) []string {
	var blocks []string
	idx := 0
	for idx < len(s) {
		pos := strings.Index(s[idx:], keyword)
		if pos < 0 {
			break
		}
		absPos := idx + pos
		if absPos > 0 {
			prev := s[absPos-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || prev == '_' {
				idx = absPos + len(keyword)
				continue
			}
		}
		after := absPos + len(keyword)
		// Next non-whitespace must be '{' for `server {`
		k := after
		for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\r' || s[k] == '\n') {
			k++
		}
		if k >= len(s) || s[k] != '{' {
			idx = after
			continue
		}
		depth := 0
		end := k
		for end < len(s) {
			if s[end] == '{' {
				depth++
			} else if s[end] == '}' {
				depth--
				if depth == 0 {
					blocks = append(blocks, s[k+1:end])
					break
				}
			}
			end++
		}
		idx = end + 1
	}
	return blocks
}

type nginxLocation struct {
	path string
	body string
}

func extractNginxLocations(serverBody string) []nginxLocation {
	var locs []nginxLocation
	idx := 0
	const kw = "location"
	for idx < len(serverBody) {
		pos := strings.Index(serverBody[idx:], kw)
		if pos < 0 {
			break
		}
		absPos := idx + pos
		if absPos > 0 {
			prev := serverBody[absPos-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || prev == '_' {
				idx = absPos + len(kw)
				continue
			}
		}
		after := absPos + len(kw)
		braceOffset := strings.IndexByte(serverBody[after:], '{')
		if braceOffset < 0 {
			break
		}
		braceIdx := after + braceOffset
		pathRaw := strings.TrimSpace(serverBody[after:braceIdx])
		fields := strings.Fields(pathRaw)
		path := "/"
		if len(fields) > 0 {
			path = fields[len(fields)-1]
		}
		depth := 0
		end := braceIdx
		for end < len(serverBody) {
			if serverBody[end] == '{' {
				depth++
			} else if serverBody[end] == '}' {
				depth--
				if depth == 0 {
					locs = append(locs, nginxLocation{
						path: path,
						body: serverBody[braceIdx+1 : end],
					})
					break
				}
			}
			end++
		}
		idx = end + 1
	}
	return locs
}

func extractNginxDirective(body, name string) string {
	// Read top-level directives inside body (skipping nested {...} blocks when reading server-level directives)
	var top strings.Builder
	depth := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '{' {
			depth++
			continue
		}
		if body[i] == '}' {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 {
			top.WriteByte(body[i])
		}
	}
	for _, stmt := range strings.Split(top.String(), ";") {
		fields := strings.Fields(strings.TrimSpace(stmt))
		if len(fields) >= 2 && fields[0] == name {
			return fields[1]
		}
	}
	return ""
}

func resolveNginxUpstream(proxyPass string, upstreams map[string]string) string {
	for _, scheme := range []string{"http://", "https://"} {
		if strings.HasPrefix(proxyPass, scheme) {
			rest := proxyPass[len(scheme):]
			hostPart, suffix, hasSlash := strings.Cut(rest, "/")
			if target, ok := upstreams[hostPart]; ok {
				if hasSlash && suffix != "" {
					return scheme + target + "/" + suffix
				}
				return scheme + target
			}
		}
	}
	return proxyPass
}

func isNginxListenPublic(listen string) bool {
	if listen == "" {
		return true
	}
	host := listen
	if colon := strings.LastIndex(listen, ":"); colon >= 0 {
		host = listen[:colon]
	} else {
		// Port-only like `listen 80;` binds 0.0.0.0:80
		return true
	}
	host = strings.Trim(host, "[]")
	if host == "" || IsWildcardBind(host) {
		return true
	}
	if IsLoopbackBind(host) || IsTailscaleIP(host) {
		return false
	}
	return true
}

type traefikStaticYAML struct {
	EntryPoints map[string]struct {
		Address string `yaml:"address"`
	} `yaml:"entryPoints"`
}

type traefikDynamicYAML struct {
	HTTP struct {
		Routers map[string]struct {
			Rule        string   `yaml:"rule"`
			EntryPoints []string `yaml:"entryPoints"`
			Service     string   `yaml:"service"`
		} `yaml:"routers"`
		Services map[string]struct {
			LoadBalancer struct {
				Servers []struct {
					URL string `yaml:"url"`
				} `yaml:"servers"`
			} `yaml:"loadBalancer"`
		} `yaml:"services"`
	} `yaml:"http"`
}

func parseTraefikEntrypoints(content string) map[string]string {
	out := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "entryPoints:") && strings.Contains(line, "=") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "entryPoints:"))
			for _, tok := range strings.Fields(rest) {
				k, v, ok := strings.Cut(tok, "=")
				if ok && k != "" && v != "" && k != "dashboard" {
					out[k] = v
				}
			}
		}
	}
	var st traefikStaticYAML
	if err := yaml.Unmarshal([]byte(content), &st); err == nil {
		for k, ep := range st.EntryPoints {
			if ep.Address != "" {
				out[k] = ep.Address
			}
		}
	}
	return out
}

var (
	traefikHostRuleRe = regexp.MustCompile("Host\\(`([^`]+)`\\)")
	traefikPathRuleRe = regexp.MustCompile("Path(?:Prefix)?\\(`([^`]+)`\\)")
)

// ParseTraefikDynamic parses Traefik dynamic router YAML or compact router=... summary lines.
func ParseTraefikDynamic(configPath, content string, entrypoints map[string]string) []ProxyRouteEntry {
	var out []ProxyRouteEntry

	// Compact collector_output.txt format: router=acme-web rule=Host(`app.acme.example`) entryPoints=websecure upstream=http://acme-web:3000
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "router=") {
			continue
		}
		var rule, upstream string
		var eps []string
		for _, tok := range strings.Fields(line) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			switch k {
			case "rule":
				rule = v
			case "entryPoints":
				for _, ep := range strings.Split(v, ",") {
					if tep := strings.TrimSpace(ep); tep != "" {
						eps = append(eps, tep)
					}
				}
			case "upstream":
				upstream = v
			}
		}
		host, path := parseTraefikRule(rule)
		out = append(out, ProxyRouteEntry{
			ProxyKind:   "traefik",
			ConfigPath:  configPath,
			Host:        host,
			Path:        path,
			Entrypoints: eps,
			Upstream:    upstream,
			Public:      areTraefikEntrypointsPublic(eps, entrypoints),
		})
	}
	if len(out) > 0 {
		return out
	}

	var dyn traefikDynamicYAML
	if err := yaml.Unmarshal([]byte(content), &dyn); err != nil || len(dyn.HTTP.Routers) == 0 {
		return nil
	}
	for _, r := range dyn.HTTP.Routers {
		host, path := parseTraefikRule(r.Rule)
		upstream := ""
		if svc, ok := dyn.HTTP.Services[r.Service]; ok && len(svc.LoadBalancer.Servers) > 0 {
			upstream = svc.LoadBalancer.Servers[0].URL
		}
		out = append(out, ProxyRouteEntry{
			ProxyKind:   "traefik",
			ConfigPath:  configPath,
			Host:        host,
			Path:        path,
			Entrypoints: r.EntryPoints,
			Upstream:    upstream,
			Public:      areTraefikEntrypointsPublic(r.EntryPoints, entrypoints),
		})
	}
	return out
}

func parseTraefikRule(rule string) (host, path string) {
	if m := traefikHostRuleRe.FindStringSubmatch(rule); len(m) == 2 {
		host = m[1]
	}
	if m := traefikPathRuleRe.FindStringSubmatch(rule); len(m) == 2 {
		path = m[1]
	}
	return host, path
}

func areTraefikEntrypointsPublic(eps []string, addrByEP map[string]string) bool {
	if len(eps) == 0 {
		return true
	}
	for _, ep := range eps {
		addr, ok := addrByEP[ep]
		if !ok {
			if ep == "web" || ep == "websecure" || ep == "http" || ep == "https" {
				return true
			}
			continue
		}
		if isNginxListenPublic(addr) {
			return true
		}
	}
	return false
}

func extractTopLevelNginxDirectives(body, name string) [][]string {
	var top strings.Builder
	depth := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '{' {
			depth++
			continue
		}
		if body[i] == '}' {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 {
			top.WriteByte(body[i])
		}
	}
	var out [][]string
	for _, stmt := range strings.Split(top.String(), ";") {
		fields := strings.Fields(strings.TrimSpace(stmt))
		if len(fields) >= 2 && fields[0] == name {
			out = append(out, fields)
		}
	}
	return out
}
