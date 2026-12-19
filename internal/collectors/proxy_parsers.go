package collectors

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ProxyRouteEntry represents a parsed reverse-proxy route from Caddy, Nginx, Traefik, or NPM.
type ProxyRouteEntry struct {
	ProxyKind            string
	ConfigPath           string
	Host                 string
	Listen               string
	Path                 string
	Entrypoints          []string
	Upstream             string
	Public               bool
	HasTLS               bool
	SSLRejectHandshake   bool
	ProxyInterceptErrors bool
}

// ProxyHardeningPosture captures reverse-proxy anti-recon hardening directives (such as Nginx
// ssl_reject_handshake on; and proxy_intercept_errors on; or Caddy handle_errors) for one config file.
type ProxyHardeningPosture struct {
	ProxyKind               string
	ConfigPath              string
	HasPublicTLS            bool
	HasDefaultTLSCatchAll   bool
	HasSSLRejectHandshake   bool
	CatchAllTLSWithoutAbort bool
	HasProxiedAPI           bool
	HasProxyInterceptErrors bool
	UninterceptedAPIRoutes  []string
	ServerNames             []string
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
	httpIntercept, hasHTTPIntercept := nginxProxyInterceptErrorsInHTTP(cleaned)

	upstreams := make(map[string]string)
	for _, m := range nginxUpstreamRe.FindAllStringSubmatch(cleaned, -1) {
		name := m[1]
		if sm := nginxServerRe.FindStringSubmatch(m[2]); len(sm) == 2 {
			upstreams[name] = sm[1]
		}
	}

	var out []ProxyRouteEntry
	serverBlocks := extractNamedBraceBlocks(cleaned, "server")
	fileHasSSLReject := false
	for _, sb := range serverBlocks {
		if strings.EqualFold(extractNginxDirective(sb, "ssl_reject_handshake"), "on") {
			fileHasSSLReject = true
		}
	}
	for _, sb := range serverBlocks {
		listen := extractNginxDirective(sb, "listen")
		serverName := extractNginxDirective(sb, "server_name")
		public, hasTLS, _ := inspectNginxServerListen(sb)
		if listen == "" {
			public = isNginxListenPublic(listen)
		}
		srvIntercept, hasSrvIntercept := parseNginxOnOffDirective(sb, "proxy_intercept_errors")

		locs := extractNginxLocations(sb)
		for _, loc := range locs {
			proxyPass := extractNginxDirective(loc.body, "proxy_pass")
			if proxyPass == "" {
				continue
			}
			locIntercept, hasLocIntercept := parseNginxOnOffDirective(loc.body, "proxy_intercept_errors")
			effIntercept := resolveInheritedBool(hasLocIntercept, locIntercept, hasSrvIntercept, srvIntercept, hasHTTPIntercept, httpIntercept)
			resolved := resolveNginxUpstream(proxyPass, upstreams)
			out = append(out, ProxyRouteEntry{
				ProxyKind:            "nginx",
				ConfigPath:           configPath,
				Host:                 serverName,
				Listen:               listen,
				Path:                 loc.path,
				Upstream:             resolved,
				Public:               public,
				HasTLS:               hasTLS,
				SSLRejectHandshake:   fileHasSSLReject,
				ProxyInterceptErrors: effIntercept,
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

// ProxyConfigFile represents one reverse-proxy configuration file for multi-file hardening analysis.
type ProxyConfigFile struct {
	Path    string
	Content string
}

// ParseProxyHardeningSection parses ===KYUU_SECTION:proxy_configs=== blocks for reverse-proxy
// anti-recon hardening directives (ssl_reject_handshake, proxy_intercept_errors, Caddy handle_errors).
// Host-wide Nginx/NPM settings (catch-all `ssl_reject_handshake on;` and `http`-context
// `proxy_intercept_errors`) propagate across included files in the section.
func ParseProxyHardeningSection(content string) []ProxyHardeningPosture {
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

	files := make([]ProxyConfigFile, 0, len(blocks))
	for _, b := range blocks {
		files = append(files, ProxyConfigFile{Path: b.path, Content: b.body.String()})
	}
	return ParseProxyHardeningFiles(files)
}

// ParseProxyHardeningFiles parses multiple reverse-proxy config files together so host-wide Nginx/NPM
// directives such as a catch-all `ssl_reject_handshake on;` server block and `http`-block
// `proxy_intercept_errors on|off;` inherit across included site files (while explicit `server` or
// `location` overrides in individual files still take precedence).
func ParseProxyHardeningFiles(files []ProxyConfigFile) []ProxyHardeningPosture {
	if len(files) == 0 {
		return nil
	}

	hasHTTPBlockIntercept := false
	httpBlockIntercept := false
	hasTopLevelIntercept := false
	topLevelIntercept := false

	kinds := make([]string, len(files))
	for i, f := range files {
		kind := detectProxyKindForHardening(f.Path, f.Content)
		kinds[i] = kind
		if kind != "nginx" && kind != "npm" {
			continue
		}
		cleaned := stripNginxComments(f.Content)
		if v, ok := nginxProxyInterceptErrorsInHTTP(cleaned); ok {
			hasHTTPBlockIntercept = true
			httpBlockIntercept = v
		} else if v, ok := parseNginxOnOffDirective(cleaned, "proxy_intercept_errors"); ok {
			hasTopLevelIntercept = true
			topLevelIntercept = v
		}
	}

	hasInheritedHTTP := hasHTTPBlockIntercept || hasTopLevelIntercept
	inheritedHTTP := httpBlockIntercept
	if hasTopLevelIntercept {
		inheritedHTTP = topLevelIntercept
	}

	var out []ProxyHardeningPosture
	nginxHasGlobalReject := false
	for i, f := range files {
		var postures []ProxyHardeningPosture
		switch kinds[i] {
		case "nginx", "npm":
			postures = parseNginxHardeningWithHTTPDefault(f.Path, f.Content, hasInheritedHTTP, inheritedHTTP)
			if kinds[i] == "npm" {
				for j := range postures {
					postures[j].ProxyKind = "npm"
				}
			}
		case "caddy":
			postures = ParseCaddyHardening(f.Path, f.Content)
		}
		for _, p := range postures {
			if (p.ProxyKind == "nginx" || p.ProxyKind == "npm") && p.HasSSLRejectHandshake {
				nginxHasGlobalReject = true
			}
		}
		out = append(out, postures...)
	}
	if nginxHasGlobalReject {
		for i := range out {
			if out[i].ProxyKind == "nginx" || out[i].ProxyKind == "npm" {
				out[i].HasSSLRejectHandshake = true
			}
		}
	}
	return out
}

func detectProxyKindForHardening(configPath, content string) string {
	if kind := detectProxyKind(configPath); kind != "" {
		return kind
	}
	ext := strings.ToLower(filepath.Ext(filepath.Base(configPath)))
	switch ext {
	case "", ".conf", ".cfg", ".vhost", ".caddyfile":
	default:
		return ""
	}
	lower := strings.ToLower(content)
	switch {
	case strings.Contains(lower, "proxy_pass") ||
		strings.Contains(lower, "ssl_reject_handshake") ||
		strings.Contains(lower, "server_name") ||
		strings.Contains(lower, "proxy_intercept_errors"):
		return "nginx"
	case strings.Contains(lower, "reverse_proxy") || strings.Contains(lower, "handle_errors"):
		return "caddy"
	default:
		return ""
	}
}

// ParseProxyHardening auto-detects Nginx, NPM, or Caddy syntax and extracts anti-recon hardening posture.
func ParseProxyHardening(configPath, content string) []ProxyHardeningPosture {
	kind := detectProxyKindForHardening(configPath, content)
	switch kind {
	case "nginx", "npm":
		postures := ParseNginxHardening(configPath, content)
		if kind == "npm" {
			for i := range postures {
				postures[i].ProxyKind = "npm"
			}
		}
		return postures
	case "caddy":
		return ParseCaddyHardening(configPath, content)
	default:
		return nil
	}
}

// ParseNginxHardening inspects Nginx server/location blocks for bare-IP TLS handshake rejection
// (`ssl_reject_handshake on;`) and uniform error interception (`proxy_intercept_errors on;`).
func ParseNginxHardening(configPath, content string) []ProxyHardeningPosture {
	return parseNginxHardeningWithHTTPDefault(configPath, content, false, false)
}

func parseNginxHardeningWithHTTPDefault(configPath, content string, hasInheritedHTTP, inheritedHTTP bool) []ProxyHardeningPosture {
	cleaned := stripNginxComments(content)
	serverBlocks := extractNamedBraceBlocks(cleaned, "server")
	if len(serverBlocks) == 0 {
		return nil
	}
	httpIntercept, hasHTTPIntercept := nginxProxyInterceptErrorsInHTTP(cleaned)
	if !hasHTTPIntercept {
		httpIntercept, hasHTTPIntercept = parseNginxOnOffDirective(cleaned, "proxy_intercept_errors")
	}
	if !hasHTTPIntercept && hasInheritedHTTP {
		httpIntercept, hasHTTPIntercept = inheritedHTTP, true
	}

	p := ProxyHardeningPosture{
		ProxyKind:  "nginx",
		ConfigPath: configPath,
	}
	serverNameSet := make(map[string]bool)
	uninterceptedSet := make(map[string]bool)

	for _, sb := range serverBlocks {
		public, hasTLS, isDefaultServer := inspectNginxServerListen(sb)
		serverNames := extractNginxServerNames(sb)
		isCatchAllName := len(serverNames) == 0
		for _, sn := range serverNames {
			if sn == "_" || sn == `""` {
				isCatchAllName = true
			} else if sn != "" && !serverNameSet[sn] {
				serverNameSet[sn] = true
				p.ServerNames = append(p.ServerNames, sn)
			}
		}
		sslReject := strings.EqualFold(extractNginxDirective(sb, "ssl_reject_handshake"), "on")
		if sslReject {
			hasTLS = true
		}

		if public && hasTLS {
			p.HasPublicTLS = true
			if isDefaultServer || isCatchAllName {
				p.HasDefaultTLSCatchAll = true
				if sslReject {
					p.HasSSLRejectHandshake = true
				}
			}
		}

		if !public {
			continue
		}
		srvIntercept, hasSrvIntercept := parseNginxOnOffDirective(sb, "proxy_intercept_errors")
		isAPIVHost := hasAPIServerName(serverNames)
		for _, loc := range extractNginxLocations(sb) {
			if extractNginxDirective(loc.body, "proxy_pass") == "" {
				continue
			}
			if !isProxiedAPILocation(loc.path) && (loc.path != "/" || !isAPIVHost) {
				continue
			}
			p.HasProxiedAPI = true
			locIntercept, hasLocIntercept := parseNginxOnOffDirective(loc.body, "proxy_intercept_errors")
			effIntercept := resolveInheritedBool(hasLocIntercept, locIntercept, hasSrvIntercept, srvIntercept, hasHTTPIntercept, httpIntercept)
			if !effIntercept && !uninterceptedSet[loc.path] {
				uninterceptedSet[loc.path] = true
				p.UninterceptedAPIRoutes = append(p.UninterceptedAPIRoutes, loc.path)
			}
		}
	}

	sort.Strings(p.ServerNames)
	sort.Strings(p.UninterceptedAPIRoutes)
	if p.HasProxiedAPI && len(p.UninterceptedAPIRoutes) == 0 {
		p.HasProxyInterceptErrors = true
	}
	if !p.HasPublicTLS && !p.HasProxiedAPI && !p.HasSSLRejectHandshake {
		return nil
	}
	return []ProxyHardeningPosture{p}
}

// ParseCaddyHardening inspects a Caddyfile for explicit catch-all TLS blocks lacking `abort` and
// proxied API routes lacking `handle_errors` uniform error envelopes.
func ParseCaddyHardening(configPath, content string) []ProxyHardeningPosture {
	type caddySite struct {
		addrs        []string
		bodyLines    []string
		routes       []string
		hasErrors    bool
		hasAbort     bool
		public       bool
		hasPublicTLS bool
		isCatchAll   bool
	}

	var sites []caddySite
	var cur *caddySite
	depth := 0
	curHandlePath := ""
	handleDepth := 0

	for _, rawLine := range strings.Split(content, "\n") {
		line := stripHashComment(rawLine)
		if line == "" {
			continue
		}
		openBraces := strings.Count(line, "{")
		closeBraces := strings.Count(line, "}")

		if depth == 0 && openBraces > 0 {
			header := strings.TrimSpace(strings.SplitN(line, "{", 2)[0])
			if header != "" && !strings.HasPrefix(header, "(") {
				addrs := splitCaddySiteAddresses(header)
				_, _, pub := classifyCaddySiteAddrs(addrs)
				hasTLS, isCatchAll := classifyCaddySiteTLS(addrs)
				sites = append(sites, caddySite{
					addrs:        addrs,
					public:       pub,
					hasPublicTLS: pub && hasTLS,
					isCatchAll:   isCatchAll,
				})
				cur = &sites[len(sites)-1]
			}
			depth += openBraces - closeBraces
			if depth <= 0 {
				depth = 0
				cur = nil
			}
			continue
		}

		if cur != nil {
			cur.bodyLines = append(cur.bodyLines, line)
			fields := strings.Fields(line)
			if len(fields) > 0 {
				switch fields[0] {
				case "handle_errors":
					cur.hasErrors = true
				case "abort":
					cur.hasAbort = true
				case "handle", "handle_path", "route":
					if len(fields) >= 2 && fields[1] != "{" {
						curHandlePath = fields[1]
						handleDepth = depth + openBraces
					}
				case "reverse_proxy":
					if len(fields) >= 2 {
						matcherPath, upstream := extractCaddyReverseProxy(fields[1:])
						if upstream != "" {
							rp := matcherPath
							if rp == "" {
								rp = curHandlePath
							}
							if rp == "" {
								rp = "/*"
							}
							cur.routes = append(cur.routes, rp)
						}
					}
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
			cur = nil
		}
	}

	if len(sites) == 0 {
		return nil
	}

	p := ProxyHardeningPosture{
		ProxyKind:  "caddy",
		ConfigPath: configPath,
	}
	serverNameSet := make(map[string]bool)
	uninterceptedSet := make(map[string]bool)

	for _, st := range sites {
		if st.hasPublicTLS {
			p.HasPublicTLS = true
			if st.isCatchAll {
				p.HasDefaultTLSCatchAll = true
				if st.hasAbort {
					p.HasSSLRejectHandshake = true
				} else {
					p.CatchAllTLSWithoutAbort = true
				}
			}
		}
		for _, a := range st.addrs {
			h := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://"), "/")
			if h != "" && !strings.HasPrefix(h, ":") && !IsLoopbackBind(h) && !serverNameSet[h] {
				serverNameSet[h] = true
				p.ServerNames = append(p.ServerNames, h)
			}
		}
		if !st.public {
			continue
		}
		isAPISite := hasAPIServerName(st.addrs)
		for _, rp := range st.routes {
			if !isProxiedAPILocation(rp) && ((rp != "/" && rp != "/*") || !isAPISite) {
				continue
			}
			p.HasProxiedAPI = true
			if !st.hasErrors && !uninterceptedSet[rp] {
				uninterceptedSet[rp] = true
				p.UninterceptedAPIRoutes = append(p.UninterceptedAPIRoutes, rp)
			}
		}
	}
	// Caddy natively rejects unknown SNI handshakes unless an explicit catch-all :443/IP block serves TLS without abort.
	if p.HasPublicTLS && !p.CatchAllTLSWithoutAbort {
		p.HasSSLRejectHandshake = true
	}
	sort.Strings(p.ServerNames)
	sort.Strings(p.UninterceptedAPIRoutes)
	if p.HasProxiedAPI && len(p.UninterceptedAPIRoutes) == 0 {
		p.HasProxyInterceptErrors = true
	}
	if !p.HasPublicTLS && !p.HasProxiedAPI {
		return nil
	}
	return []ProxyHardeningPosture{p}
}

// BuildProxyHardeningFacts converts parsed ProxyHardeningPosture entries into canonical host.proxy_hardening facts.
func BuildProxyHardeningFacts(collector, targetID string, postures []ProxyHardeningPosture, collectedAt time.Time) []core.Fact {
	if len(postures) == 0 {
		return nil
	}
	out := make([]core.Fact, 0, len(postures))
	for _, p := range postures {
		routes := p.UninterceptedAPIRoutes
		if routes == nil {
			routes = []string{}
		}
		names := p.ServerNames
		if names == nil {
			names = []string{}
		}
		key := fmt.Sprintf("%s:%s", p.ProxyKind, p.ConfigPath)
		data := map[string]any{
			"proxy_kind":                 p.ProxyKind,
			"config_path":                p.ConfigPath,
			"has_public_tls":             p.HasPublicTLS,
			"has_default_tls_catch_all":  p.HasDefaultTLSCatchAll,
			"has_ssl_reject_handshake":   p.HasSSLRejectHandshake,
			"catchall_tls_without_abort": p.CatchAllTLSWithoutAbort,
			"has_proxied_api":            p.HasProxiedAPI,
			"has_proxy_intercept_errors": p.HasProxyInterceptErrors,
			"unintercepted_api_routes":   routes,
			"server_names":               names,
		}
		out = append(out, stampFact(core.NewFact(collector, targetID, core.FactKindHostProxyHardening, key, data), collectedAt))
	}
	return out
}

func inspectNginxServerListen(serverBody string) (public, hasTLS, isDefaultServer bool) {
	lines := extractTopLevelNginxDirectives(serverBody, "listen")
	if len(lines) == 0 {
		// Nginx defaults to `listen 80` if omitted unless ssl_certificate is set.
		public = true
	}
	for _, fields := range lines {
		if len(fields) < 2 {
			continue
		}
		addr := fields[1]
		if isNginxListenPublic(addr) {
			public = true
		}
		if strings.HasSuffix(addr, ":443") || addr == "443" || strings.HasSuffix(addr, ":8443") || addr == "8443" {
			// Port 443/8443 counts as TLS if ssl parameter or ssl_certificate is present.
			for _, tok := range fields[2:] {
				if strings.EqualFold(tok, "ssl") {
					hasTLS = true
				}
			}
		}
		for _, tok := range fields[2:] {
			lower := strings.ToLower(tok)
			if lower == "ssl" {
				hasTLS = true
			}
			if lower == "default_server" || lower == "default" {
				isDefaultServer = true
			}
		}
	}
	if extractNginxDirective(serverBody, "ssl_certificate") != "" || extractNginxDirective(serverBody, "ssl_reject_handshake") != "" {
		hasTLS = true
	}
	return public, hasTLS, isDefaultServer
}

func extractNginxServerNames(serverBody string) []string {
	var out []string
	for _, fields := range extractTopLevelNginxDirectives(serverBody, "server_name") {
		for _, tok := range fields[1:] {
			clean := strings.TrimSpace(tok)
			if clean != "" {
				out = append(out, clean)
			}
		}
	}
	return out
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

func parseNginxOnOffDirective(body, name string) (on bool, present bool) {
	lines := extractTopLevelNginxDirectives(body, name)
	for _, fields := range lines {
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[1]) {
		case "on":
			on, present = true, true
		case "off":
			on, present = false, true
		}
	}
	return on, present
}

func nginxProxyInterceptErrorsInHTTP(cleaned string) (on bool, present bool) {
	for _, hb := range extractNamedBraceBlocks(cleaned, "http") {
		if v, ok := parseNginxOnOffDirective(hb, "proxy_intercept_errors"); ok {
			on, present = v, true
		}
	}
	return on, present
}

func resolveInheritedBool(hasLoc, locVal, hasSrv, srvVal, hasHTTP, httpVal bool) bool {
	if hasLoc {
		return locVal
	}
	if hasSrv {
		return srvVal
	}
	if hasHTTP {
		return httpVal
	}
	return false
}

func isProxiedAPILocation(rawPath string) bool {
	p := strings.ToLower(strings.TrimSpace(rawPath))
	if p == "" {
		return false
	}
	// Match explicit API/application prefixes; leave static asset paths (/static, /assets, /images) untouched.
	for _, pfx := range []string{"/api", "/v1", "/v2", "/v3", "/graphql", "/rpc", "/auth", "/oauth", "/admin", "/internal", "/mcp"} {
		if p == pfx || strings.HasPrefix(p, pfx+"/") || strings.HasPrefix(p, pfx+"*") || strings.HasPrefix(p, "^"+pfx) {
			return true
		}
	}
	return false
}

func hasAPIServerName(names []string) bool {
	for _, raw := range names {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "https://"), "http://"), "/"))
		if colon := strings.IndexByte(clean, ':'); colon > 0 {
			clean = clean[:colon]
		}
		if clean == "" {
			continue
		}
		firstLabel := clean
		if dot := strings.IndexByte(clean, '.'); dot > 0 {
			firstLabel = clean[:dot]
		}
		if firstLabel == "api" || firstLabel == "gateway" || strings.HasSuffix(firstLabel, "-api") || strings.HasPrefix(firstLabel, "api-") {
			return true
		}
	}
	return false
}

func classifyCaddySiteTLS(addrs []string) (hasTLS, isCatchAll bool) {
	for _, a := range addrs {
		lower := strings.ToLower(strings.TrimSpace(a))
		if lower == "" {
			continue
		}
		if strings.HasPrefix(lower, "http://") || lower == ":80" || strings.HasSuffix(lower, ":80") {
			continue
		}
		hasTLS = true
		if lower == ":443" || lower == "https://" || lower == ":8443" {
			isCatchAll = true
			continue
		}
		clean := strings.TrimSuffix(strings.TrimPrefix(lower, "https://"), "/")
		hostOnly := clean
		if idx := strings.LastIndex(clean, ":"); idx > 0 && !strings.HasSuffix(clean, "]") {
			hostOnly = clean[:idx]
		}
		hostOnly = strings.Trim(hostOnly, "[]")
		if IsWildcardBind(hostOnly) {
			isCatchAll = true
		} else if addr, err := netip.ParseAddr(hostOnly); err == nil && !addr.IsLoopback() {
			isCatchAll = true
		}
	}
	return hasTLS, isCatchAll
}
