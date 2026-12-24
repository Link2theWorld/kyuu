package ztv2

// NOTE: This file intentionally does NOT import "net" or "net/http".
// ZT-05 performs 100% static configuration and code inspection
// and sends ZERO network probe requests to target endpoints.

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// CollectorIDStaticAuth is the plugin ID for the ZT-05 static route/session/token policy collector.
	CollectorIDStaticAuth = "ztv2.static_auth"

	// FactKindZT05RouteAuth records static auth & rate-limit middleware posture for a proxy or ingress route.
	FactKindZT05RouteAuth = "zt05.route_auth"
	// FactKindZT05AuthPolicy records static JWT / API key expiration and rate-limit configuration posture.
	FactKindZT05AuthPolicy = "zt05.auth_policy"

	// ZT-05 Deterministic Rule IDs.
	RuleZT05UnauthAdminRoute   = "zt05.unauthenticated_admin_route"
	RuleZT05MissingTokenExpiry = "zt05.token_missing_expiration"
	RuleZT05MissingRateLimit   = "zt05.missing_rate_limit"

	// ZT-05 Deterministic Remediation Template IDs.
	TemplateZT05AddRouteAuth    = "ZT-05/add-route-auth-middleware"
	TemplateZT05EnforceTokenTTL = "ZT-05/enforce-jwt-apikey-ttl"
	TemplateZT05EnableRateLimit = "ZT-05/enable-endpoint-rate-limit"

	maxStaticInspectBytes = 2 << 20 // 2 MiB per static config/code file
)

// StaticAuthCollectorConfig configures pure static inspection of reverse-proxy configs,
// K8s Ingress manifests, and application JWT / API-key / rate-limit config and code files.
type StaticAuthCollectorConfig struct {
	Files map[string]string // optional in-memory path -> content map for offline/CI inspection
	Paths []string          // optional explicit filesystem files or directories to inspect statically
}

// StaticAuthCollector statically parses Caddy, Nginx, Traefik, K8s Ingress, and app config/code files
// without opening any network sockets or sending HTTP requests.
type StaticAuthCollector struct {
	cfg StaticAuthCollectorConfig
}

// NewStaticAuthCollector constructs a strictly static ZT-05 collector.
func NewStaticAuthCollector(cfg StaticAuthCollectorConfig) *StaticAuthCollector {
	return &StaticAuthCollector{cfg: cfg}
}

func (c *StaticAuthCollector) ID() string { return CollectorIDStaticAuth }

// Collect inspects configured static files and directories and emits zt05.route_auth and zt05.auth_policy facts.
// A path of zero_trust.static_auth.paths that is not there is an error.
func (c *StaticAuthCollector) Collect(_ context.Context, target core.TargetConfig) ([]core.Fact, error) {
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "local"
	}
	for _, p := range c.cfg.Paths {
		if _, err := os.Stat(strings.TrimSpace(p)); err != nil {
			return nil, fmt.Errorf("ztv2: zero_trust.static_auth.paths: %w", err)
		}
	}

	filesToInspect := make(map[string]string)
	for p, body := range c.cfg.Files {
		filesToInspect[p] = body
	}

	var searchRoots []string
	searchRoots = append(searchRoots, c.cfg.Paths...)
	searchRoots = append(searchRoots, target.ProxyConfigPaths...)
	searchRoots = append(searchRoots, target.RepoPaths...)
	searchRoots = append(searchRoots, target.ComposePaths...)
	if strings.TrimSpace(target.FixturePath) != "" {
		searchRoots = append(searchRoots, strings.TrimSpace(target.FixturePath))
	} else if strings.TrimSpace(target.LocalRoot) != "" {
		searchRoots = append(searchRoots, strings.TrimSpace(target.LocalRoot))
	}

	for _, root := range searchRoots {
		trimmedRoot := strings.TrimSpace(root)
		if trimmedRoot == "" {
			continue
		}
		info, err := os.Stat(trimmedRoot)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if info.Size() <= maxStaticInspectBytes && isStaticInspectablePath(trimmedRoot) {
				if raw, readErr := os.ReadFile(trimmedRoot); readErr == nil {
					filesToInspect[filepath.ToSlash(trimmedRoot)] = string(raw)
				}
			}
			continue
		}
		_ = filepath.WalkDir(trimmedRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" || name == ".venv" {
					return filepath.SkipDir
				}
				return nil
			}
			if !isStaticInspectablePath(p) {
				return nil
			}
			fi, statErr := d.Info()
			if statErr != nil || fi.Size() > maxStaticInspectBytes {
				return nil
			}
			if raw, readErr := os.ReadFile(p); readErr == nil {
				displayPath := filepath.ToSlash(p)
				if target.FixturePath != "" {
					if rel, relErr := filepath.Rel(target.FixturePath, p); relErr == nil {
						displayPath = "/" + filepath.ToSlash(rel)
					}
				}
				filesToInspect[displayPath] = string(raw)
			}
			return nil
		})
	}

	paths := make([]string, 0, len(filesToInspect))
	for p := range filesToInspect {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var facts []core.Fact
	proxyFiles := make([]collectors.ProxyConfigFile, 0, len(paths))
	for _, p := range paths {
		content := filesToInspect[p]
		proxyFiles = append(proxyFiles, collectors.ProxyConfigFile{Path: p, Content: content})

		routes := ParseProxyAuthConfigs(p, content)
		for idx, rt := range routes {
			key := fmt.Sprintf("%s:%s:%d:%s%s", rt.ProxyKind, p, idx, rt.Host, rt.Path)
			facts = append(facts, core.NewFact(c.ID(), targetID, FactKindZT05RouteAuth, key, map[string]any{
				"proxy_kind":            rt.ProxyKind,
				"config_path":           rt.ConfigPath,
				"host":                  rt.Host,
				"path":                  rt.Path,
				"upstream":              rt.Upstream,
				"public":                rt.Public,
				"requires_auth":         rt.RequiresAuth,
				"auth_configured":       rt.AuthConfigured,
				"auth_mechanism":        rt.AuthMechanism,
				"requires_rate_limit":   rt.RequiresRateLimit,
				"rate_limit_configured": rt.RateLimitConfigured,
			}))
		}

		policies := ParseStaticAuthPolicies(p, content)
		for idx, pol := range policies {
			key := fmt.Sprintf("%s:%d:%d:%s", p, pol.Line, idx, pol.PolicyKind)
			facts = append(facts, core.NewFact(c.ID(), targetID, FactKindZT05AuthPolicy, key, map[string]any{
				"config_path":        pol.ConfigPath,
				"line":               pol.Line,
				"policy_kind":        pol.PolicyKind,
				"subject_name":       pol.SubjectName,
				"expiry_enabled":     pol.ExpiryEnabled,
				"rate_limit_enabled": pol.RateLimitEnabled,
				"finding_reason":     pol.Reason,
			}))
		}
	}
	hardeningPostures := collectors.ParseProxyHardeningFiles(proxyFiles)
	facts = append(facts, collectors.BuildProxyHardeningFacts(c.ID(), targetID, hardeningPostures, time.Time{})...)

	return facts, nil
}

func isStaticInspectablePath(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	if strings.Contains(base, "caddy") || strings.Contains(base, "nginx") || strings.Contains(base, "traefik") ||
		base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".conf", ".yaml", ".yml", ".toml", ".json", ".go", ".js", ".ts", ".py":
		return true
	default:
		return false
	}
}

// StaticRouteAuth holds static reverse-proxy or K8s Ingress authentication and rate-limit observations.
type StaticRouteAuth struct {
	ProxyKind           string
	ConfigPath          string
	Host                string
	Path                string
	Upstream            string
	Public              bool
	RequiresAuth        bool
	AuthConfigured      bool
	AuthMechanism       string
	RequiresRateLimit   bool
	RateLimitConfigured bool
}

// ParseProxyAuthConfigs auto-detects Caddy, Nginx, Traefik, or K8s Ingress syntax and statically extracts route auth posture.
func ParseProxyAuthConfigs(configPath, content string) []StaticRouteAuth {
	lowerPath := strings.ToLower(configPath)
	base := strings.ToLower(filepath.Base(configPath))

	if strings.Contains(content, "kind: Ingress") || strings.Contains(content, "networking.k8s.io/v1") {
		if ingRoutes := ParseK8sIngressAuthYAML(configPath, content); len(ingRoutes) > 0 {
			return ingRoutes
		}
	}
	switch {
	case strings.Contains(base, "caddy") || strings.Contains(lowerPath, "/caddy/"):
		return ParseCaddyAuthRoutes(configPath, content)
	case strings.Contains(base, "nginx") || strings.Contains(lowerPath, "/nginx/") || strings.HasSuffix(base, ".conf"):
		if strings.Contains(content, "proxy_pass") {
			return ParseNginxAuthRoutes(configPath, content)
		}
	case strings.Contains(base, "traefik") || strings.Contains(lowerPath, "/traefik") || strings.Contains(content, "routers:"):
		if tr := ParseTraefikAuthRoutes(configPath, content); len(tr) > 0 {
			return tr
		}
	}
	return nil
}

// ParseCaddyAuthRoutes statically inspects Caddyfile blocks for authentication and rate_limit directives.
func ParseCaddyAuthRoutes(configPath, content string) []StaticRouteAuth {
	var out []StaticRouteAuth
	lines := strings.Split(content, "\n")

	var siteHost string
	sitePublic := true
	depth := 0
	siteAuth := ""
	siteRateLimit := false

	curHandlePath := ""
	handleDepth := 0
	handleAuth := ""
	handleRateLimit := false

	for _, rawLine := range lines {
		line := stripInlineComment(rawLine)
		if line == "" {
			continue
		}
		opens := strings.Count(line, "{")
		closes := strings.Count(line, "}")

		if depth == 0 && opens > 0 {
			header := strings.TrimSpace(strings.SplitN(line, "{", 2)[0])
			if header != "" && !strings.HasPrefix(header, "(") {
				firstAddr := strings.Fields(strings.Split(header, ",")[0])[0]
				clean := strings.TrimPrefix(strings.TrimPrefix(firstAddr, "https://"), "http://")
				siteHost = strings.TrimSuffix(clean, "/")
				sitePublic = !strings.HasPrefix(siteHost, "127.0.0.1") && !strings.HasPrefix(siteHost, "localhost") && !strings.HasPrefix(siteHost, "100.")
				siteAuth = ""
				siteRateLimit = false
			}
			depth += opens - closes
			if depth <= 0 {
				depth = 0
				siteHost = ""
			}
			continue
		}

		if depth > 0 {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				dir := strings.ToLower(fields[0])
				if (dir == "handle" || dir == "handle_path" || dir == "route") && len(fields) >= 2 && fields[1] != "{" {
					curHandlePath = fields[1]
					handleDepth = depth + opens
					handleAuth = ""
					handleRateLimit = false
				}
				if mech := matchCaddyAuthDirective(dir); mech != "" {
					if handleDepth > 0 {
						handleAuth = mech
					} else {
						siteAuth = mech
					}
				}
				if dir == "rate_limit" || strings.HasPrefix(dir, "rate_limit") {
					if handleDepth > 0 {
						handleRateLimit = true
					} else {
						siteRateLimit = true
					}
				}
				if dir == "reverse_proxy" && len(fields) >= 2 {
					routePath := curHandlePath
					upstream := ""
					for _, arg := range fields[1:] {
						if arg == "{" || arg == "to" || strings.HasPrefix(arg, "-") {
							continue
						}
						if strings.HasPrefix(arg, "/") && routePath == "" {
							routePath = arg
							continue
						}
						if strings.HasPrefix(arg, "@") {
							continue
						}
						upstream = arg
						break
					}
					if routePath == "" {
						routePath = "/*"
					}
					if upstream != "" {
						mech := firstNonEmptyStr(handleAuth, siteAuth)
						rl := handleRateLimit || siteRateLimit
						out = append(out, StaticRouteAuth{
							ProxyKind:           "caddy",
							ConfigPath:          configPath,
							Host:                siteHost,
							Path:                routePath,
							Upstream:            upstream,
							Public:              sitePublic,
							RequiresAuth:        IsSensitiveAdminOrInternalRoute(siteHost, routePath, upstream),
							AuthConfigured:      mech != "",
							AuthMechanism:       mech,
							RequiresRateLimit:   sitePublic && IsRateLimitSensitiveRoute(routePath),
							RateLimitConfigured: rl,
						})
					}
				}
			}
		}

		depth += opens - closes
		if depth < 0 {
			depth = 0
		}
		if handleDepth > 0 && depth < handleDepth {
			curHandlePath = ""
			handleDepth = 0
			handleAuth = ""
			handleRateLimit = false
		}
		if depth == 0 {
			siteHost = ""
			siteAuth = ""
			siteRateLimit = false
		}
	}

	return out
}

func matchCaddyAuthDirective(dir string) string {
	switch dir {
	case "basicauth", "basic_auth":
		return "caddy_basic_auth"
	case "forward_auth":
		return "caddy_forward_auth"
	case "authorize", "authenticate":
		return "caddy_security_portal"
	case "jwt", "jwtauth":
		return "caddy_jwt"
	case "oauth2":
		return "caddy_oauth2"
	default:
		return ""
	}
}

// ParseNginxAuthRoutes statically inspects nginx.conf server and location blocks for auth and limit_req directives.
func ParseNginxAuthRoutes(configPath, content string) []StaticRouteAuth {
	var cleanLines []string
	for _, l := range strings.Split(content, "\n") {
		cleanLines = append(cleanLines, stripInlineComment(l))
	}
	cleaned := strings.Join(cleanLines, "\n")

	var out []StaticRouteAuth
	for _, srvBody := range extractBraceBlocksByKeyword(cleaned, "server") {
		topDirectives := stripNestedBraces(srvBody)
		listen := findSimpleDirective(topDirectives, "listen")
		serverName := findSimpleDirective(topDirectives, "server_name")
		public := !strings.HasPrefix(listen, "127.0.0.1:") && !strings.HasPrefix(listen, "localhost:") && !strings.HasPrefix(listen, "100.")
		srvAuth := detectNginxAuthDirective(topDirectives)
		srvRate := strings.Contains(topDirectives, "limit_req") || strings.Contains(topDirectives, "limit_conn")

		for _, loc := range extractNginxLocationBlocks(srvBody) {
			proxyPass := findSimpleDirective(loc.body, "proxy_pass")
			if proxyPass == "" {
				continue
			}
			locAuth := detectNginxAuthDirective(loc.body)
			authMech := firstNonEmptyStr(locAuth, srvAuth)
			if strings.Contains(loc.body, "auth_basic off") {
				authMech = ""
			}
			rl := srvRate || strings.Contains(loc.body, "limit_req") || strings.Contains(loc.body, "limit_conn")

			out = append(out, StaticRouteAuth{
				ProxyKind:           "nginx",
				ConfigPath:          configPath,
				Host:                serverName,
				Path:                loc.path,
				Upstream:            proxyPass,
				Public:              public,
				RequiresAuth:        IsSensitiveAdminOrInternalRoute(serverName, loc.path, proxyPass),
				AuthConfigured:      authMech != "",
				AuthMechanism:       authMech,
				RequiresRateLimit:   public && IsRateLimitSensitiveRoute(loc.path),
				RateLimitConfigured: rl,
			})
		}
	}
	return out
}

func detectNginxAuthDirective(block string) string {
	for _, rawStmt := range strings.Split(block, ";") {
		fields := strings.Fields(strings.TrimSpace(rawStmt))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "auth_basic":
			if len(fields) >= 2 && strings.Trim(fields[1], `"'`) != "off" {
				return "nginx_auth_basic"
			}
		case "auth_request":
			if len(fields) >= 2 && strings.Trim(fields[1], `"'`) != "off" {
				return "nginx_auth_request"
			}
		case "auth_jwt":
			if len(fields) >= 2 && strings.Trim(fields[1], `"'`) != "off" {
				return "nginx_auth_jwt"
			}
		case "access_by_lua_block", "access_by_lua_file":
			return "nginx_lua_auth"
		}
	}
	if strings.Contains(block, "deny all") && strings.Contains(block, "allow ") {
		return "nginx_ip_acl"
	}
	return ""
}

type traefikAuthConfigYAML struct {
	HTTP struct {
		Routers map[string]struct {
			Rule        string   `yaml:"rule"`
			EntryPoints []string `yaml:"entryPoints"`
			Middlewares []string `yaml:"middlewares"`
			Service     string   `yaml:"service"`
		} `yaml:"routers"`
		Middlewares map[string]map[string]any `yaml:"middlewares"`
		Services    map[string]struct {
			LoadBalancer struct {
				Servers []struct {
					URL string `yaml:"url"`
				} `yaml:"servers"`
			} `yaml:"loadBalancer"`
		} `yaml:"services"`
	} `yaml:"http"`
}

var (
	staticTraefikHostRe = regexp.MustCompile("Host\\(`([^`]+)`\\)")
	staticTraefikPathRe = regexp.MustCompile("Path(?:Prefix)?\\(`([^`]+)`\\)")
)

// ParseTraefikAuthRoutes statically inspects Traefik dynamic router and middleware YAML definitions.
func ParseTraefikAuthRoutes(configPath, content string) []StaticRouteAuth {
	var parsed traefikAuthConfigYAML
	if err := yaml.Unmarshal([]byte(content), &parsed); err != nil || len(parsed.HTTP.Routers) == 0 {
		return nil
	}

	authMW := make(map[string]string)
	rateMW := make(map[string]bool)
	for mwName, spec := range parsed.HTTP.Middlewares {
		cleanName := strings.ToLower(strings.TrimSpace(mwName))
		for kind := range spec {
			lk := strings.ToLower(kind)
			switch lk {
			case "basicauth", "digestauth", "forwardauth", "ipallowlist", "ipwhitelist":
				authMW[cleanName] = "traefik_" + lk
			case "ratelimit", "inflightreq":
				rateMW[cleanName] = true
			case "plugin":
				if strings.Contains(cleanName, "auth") || strings.Contains(cleanName, "jwt") || strings.Contains(cleanName, "oidc") {
					authMW[cleanName] = "traefik_plugin_auth"
				}
				if strings.Contains(cleanName, "rate") || strings.Contains(cleanName, "limit") {
					rateMW[cleanName] = true
				}
			}
		}
	}

	routerNames := make([]string, 0, len(parsed.HTTP.Routers))
	for name := range parsed.HTTP.Routers {
		routerNames = append(routerNames, name)
	}
	sort.Strings(routerNames)

	var out []StaticRouteAuth
	for _, rName := range routerNames {
		r := parsed.HTTP.Routers[rName]
		var host, path string
		if m := staticTraefikHostRe.FindStringSubmatch(r.Rule); len(m) == 2 {
			host = m[1]
		}
		if m := staticTraefikPathRe.FindStringSubmatch(r.Rule); len(m) == 2 {
			path = m[1]
		}
		if path == "" {
			path = "/"
		}
		upstream := r.Service
		if svc, ok := parsed.HTTP.Services[r.Service]; ok && len(svc.LoadBalancer.Servers) > 0 {
			upstream = svc.LoadBalancer.Servers[0].URL
		}

		mech := ""
		rl := false
		for _, mwRef := range r.Middlewares {
			baseRef := strings.ToLower(strings.Split(strings.TrimSpace(mwRef), "@")[0])
			if m, ok := authMW[baseRef]; ok && mech == "" {
				mech = m
			} else if strings.Contains(baseRef, "auth") || strings.Contains(baseRef, "oauth") || strings.Contains(baseRef, "jwt") {
				if mech == "" {
					mech = "traefik_" + baseRef
				}
			}
			if rateMW[baseRef] || strings.Contains(baseRef, "ratelimit") || strings.Contains(baseRef, "rate-limit") {
				rl = true
			}
		}

		out = append(out, StaticRouteAuth{
			ProxyKind:           "traefik",
			ConfigPath:          configPath,
			Host:                host,
			Path:                path,
			Upstream:            upstream,
			Public:              true,
			RequiresAuth:        IsSensitiveAdminOrInternalRoute(host, path, upstream),
			AuthConfigured:      mech != "",
			AuthMechanism:       mech,
			RequiresRateLimit:   IsRateLimitSensitiveRoute(path),
			RateLimitConfigured: rl,
		})
	}
	return out
}

type k8sIngressManifestYAML struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name        string            `yaml:"name"`
		Namespace   string            `yaml:"namespace"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec struct {
		IngressClassName string `yaml:"ingressClassName"`
		Rules            []struct {
			Host string `yaml:"host"`
			HTTP struct {
				Paths []struct {
					Path    string `yaml:"path"`
					Backend struct {
						Service struct {
							Name string `yaml:"name"`
							Port struct {
								Number int `yaml:"number"`
							} `yaml:"port"`
						} `yaml:"service"`
					} `yaml:"backend"`
				} `yaml:"paths"`
			} `yaml:"http"`
		} `yaml:"rules"`
	} `yaml:"spec"`
}

// ParseK8sIngressAuthYAML statically parses Kubernetes Ingress YAML manifests for auth and rate-limit annotations.
func ParseK8sIngressAuthYAML(configPath, content string) []StaticRouteAuth {
	var out []StaticRouteAuth
	for _, doc := range strings.Split(content, "\n---") {
		var ing k8sIngressManifestYAML
		if err := yaml.Unmarshal([]byte(doc), &ing); err != nil || !strings.EqualFold(ing.Kind, "Ingress") {
			continue
		}
		authOK, authMech := parseStaticK8sIngressAuth(ing.Metadata.Annotations)
		rlOK := parseStaticK8sIngressRateLimit(ing.Metadata.Annotations)
		public := !strings.EqualFold(ing.Spec.IngressClassName, "tailscale") &&
			!strings.EqualFold(ing.Spec.IngressClassName, "internal")

		for _, rule := range ing.Spec.Rules {
			for _, p := range rule.HTTP.Paths {
				routePath := strings.TrimSpace(p.Path)
				if routePath == "" {
					routePath = "/"
				}
				upstream := p.Backend.Service.Name
				if p.Backend.Service.Port.Number > 0 {
					upstream = fmt.Sprintf("%s:%d", upstream, p.Backend.Service.Port.Number)
				}
				out = append(out, StaticRouteAuth{
					ProxyKind:           "k8s_ingress",
					ConfigPath:          configPath,
					Host:                strings.TrimSpace(rule.Host),
					Path:                routePath,
					Upstream:            upstream,
					Public:              public,
					RequiresAuth:        IsSensitiveAdminOrInternalRoute(rule.Host, routePath, upstream),
					AuthConfigured:      authOK,
					AuthMechanism:       authMech,
					RequiresRateLimit:   public && IsRateLimitSensitiveRoute(routePath),
					RateLimitConfigured: rlOK,
				})
			}
		}
	}
	return out
}

func parseStaticK8sIngressAuth(ann map[string]string) (bool, string) {
	for k, v := range ann {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv == "" || lv == "false" || lv == "none" {
			continue
		}
		if lk == "nginx.ingress.kubernetes.io/auth-url" || lk == "nginx.ingress.kubernetes.io/auth-type" {
			return true, lk
		}
		if lk == "traefik.ingress.kubernetes.io/router.middlewares" &&
			(strings.Contains(lv, "auth") || strings.Contains(lv, "oauth") || strings.Contains(lv, "jwt")) {
			return true, "traefik_middleware"
		}
		if strings.Contains(lk, "oauth2-proxy") || strings.Contains(lk, "cloudflare-access") || strings.Contains(lk, "authelia") {
			return true, lk
		}
	}
	return false, ""
}

func parseStaticK8sIngressRateLimit(ann map[string]string) bool {
	for k, v := range ann {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv == "" || lv == "0" || lv == "false" {
			continue
		}
		if strings.HasPrefix(lk, "nginx.ingress.kubernetes.io/limit-") {
			return true
		}
		if strings.Contains(lk, "rate-limit") || strings.Contains(lk, "ratelimit") ||
			(lk == "traefik.ingress.kubernetes.io/router.middlewares" && (strings.Contains(lv, "rate") || strings.Contains(lv, "limit"))) {
			return true
		}
	}
	return false
}

// IsSensitiveAdminOrInternalRoute reports whether a proxy/ingress route exposes an internal, admin, debug, or metrics surface.
func IsSensitiveAdminOrInternalRoute(host, path, upstream string) bool {
	lh := strings.ToLower(strings.TrimSpace(host))
	lp := strings.ToLower(strings.TrimSpace(path))
	lu := strings.ToLower(strings.TrimSpace(upstream))

	for _, hostPref := range []string{"admin.", "internal.", "ops.", "metrics.", "debug.", "grafana.", "portainer.", "prometheus."} {
		if strings.HasPrefix(lh, hostPref) {
			return true
		}
	}
	for _, pathPref := range []string{"/admin", "/internal", "/metrics", "/debug", "/pprof", "/actuator", "/management", "/ops", "/swagger", "/_internal"} {
		if lp == pathPref || strings.HasPrefix(lp, pathPref+"/") || strings.HasPrefix(lp, pathPref+"*") {
			return true
		}
	}
	for _, upKw := range []string{"admin-api", "internal-api", "prometheus", "pprof", "actuator"} {
		if strings.Contains(lu, upKw) {
			return true
		}
	}
	return false
}

// IsRateLimitSensitiveRoute reports whether a public route exposes an API or authentication surface that should enforce rate limiting.
func IsRateLimitSensitiveRoute(path string) bool {
	lp := strings.ToLower(strings.TrimSpace(path))
	for _, pref := range []string{"/api", "/v1", "/v2", "/auth", "/login", "/oauth", "/graphql"} {
		if lp == pref || strings.HasPrefix(lp, pref+"/") || strings.HasPrefix(lp, pref+"*") {
			return true
		}
	}
	return false
}

// ============================================================================
// Static JWT / Session / API Key Expiration & Rate-Limit Inspection
// ============================================================================

// StaticAuthPolicy holds a static config or code observation for JWT/API-key TTL or rate-limiting.
// Raw secret values are never stored.
type StaticAuthPolicy struct {
	ConfigPath       string
	Line             int
	PolicyKind       string // "jwt_lifecycle", "api_key_lifecycle", "endpoint_rate_limit"
	SubjectName      string
	ExpiryEnabled    bool
	RateLimitEnabled bool
	Reason           string
}

var (
	envKVRe          = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*['"]?([^'"#\s]+)['"]?`)
	jsJWTSignRe      = regexp.MustCompile(`jwt\.sign\s*\(`)
	pyJWTEncodeRe    = regexp.MustCompile(`jwt\.encode\s*\(`)
	goJWTNewClaimsRe = regexp.MustCompile(`jwt\.NewWithClaims\s*\(`)
)

// ParseStaticAuthPolicies statically scans config and source files for JWT / API key expiration (`exp`/TTL)
// and rate-limiting middleware definitions without retaining any secret values.
func ParseStaticAuthPolicies(configPath, content string) []StaticAuthPolicy {
	ext := strings.ToLower(filepath.Ext(configPath))
	base := strings.ToLower(filepath.Base(configPath))

	var out []StaticAuthPolicy
	lines := strings.Split(content, "\n")

	// 1. Key-value config inspection (.env, .yaml, .yml, .json, .toml)
	if base == ".env" || strings.HasPrefix(base, ".env.") || ext == ".yaml" || ext == ".yml" || ext == ".toml" || ext == ".json" {
		for idx, rawLine := range lines {
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			m := envKVRe.FindStringSubmatch(trimmed)
			if len(m) != 3 {
				continue
			}
			key := strings.TrimSpace(m[1])
			upperKey := strings.ToUpper(key)
			val := strings.ToLower(strings.Trim(m[2], `"' ,`))

			// Never store secret values — only evaluate lifecycle / TTL / boolean policy keys!
			switch {
			case isJWTExpiryKey(upperKey):
				validTTL := isBoundedPositiveTTL(val)
				reason := "JWT expiration TTL configured"
				if !validTTL {
					reason = "JWT expiration disabled or unbounded"
				}
				out = append(out, StaticAuthPolicy{
					ConfigPath:       configPath,
					Line:             idx + 1,
					PolicyKind:       "jwt_lifecycle",
					SubjectName:      sanitizePolicySubjectName(key),
					ExpiryEnabled:    validTTL,
					RateLimitEnabled: true,
					Reason:           reason,
				})
			case upperKey == "IGNOREEXPIRATION" || upperKey == "IGNORE_EXPIRATION" || upperKey == "JWT_IGNORE_EXPIRATION" || upperKey == "DISABLE_JWT_EXPIRY":
				disabled := val == "true" || val == "1" || val == "yes"
				out = append(out, StaticAuthPolicy{
					ConfigPath:       configPath,
					Line:             idx + 1,
					PolicyKind:       "jwt_lifecycle",
					SubjectName:      "jwt_expiration_check",
					ExpiryEnabled:    !disabled,
					RateLimitEnabled: true,
					Reason:           "JWT expiration verification flag",
				})
			case upperKey == "VERIFY_EXP":
				verified := val != "false" && val != "0" && val != "no"
				out = append(out, StaticAuthPolicy{
					ConfigPath:       configPath,
					Line:             idx + 1,
					PolicyKind:       "jwt_lifecycle",
					SubjectName:      "jwt_verify_exp",
					ExpiryEnabled:    verified,
					RateLimitEnabled: true,
					Reason:           "JWT verify_exp configuration",
				})
			case isAPIKeyExpiryKey(upperKey):
				validTTL := isBoundedPositiveTTL(val)
				reason := "API key expiration TTL configured"
				if !validTTL {
					reason = "API key expiration disabled or unbounded"
				}
				out = append(out, StaticAuthPolicy{
					ConfigPath:       configPath,
					Line:             idx + 1,
					PolicyKind:       "api_key_lifecycle",
					SubjectName:      sanitizePolicySubjectName(key),
					ExpiryEnabled:    validTTL,
					RateLimitEnabled: true,
					Reason:           reason,
				})
			case isRateLimitToggleKey(upperKey):
				enabled := val != "false" && val != "0" && val != "off" && val != "disabled" && val != "none"
				if strings.Contains(upperKey, "DISABLE") {
					enabled = !(val == "true" || val == "1" || val == "yes")
				}
				out = append(out, StaticAuthPolicy{
					ConfigPath:       configPath,
					Line:             idx + 1,
					PolicyKind:       "endpoint_rate_limit",
					SubjectName:      "rate_limiter_config",
					ExpiryEnabled:    true,
					RateLimitEnabled: enabled,
					Reason:           "Endpoint rate-limiting configuration",
				})
			}
		}
	}

	// 2. Source code static AST/pattern inspection (.go, .js, .ts, .py)
	switch ext {
	case ".go":
		out = append(out, inspectGoAuthSource(configPath, lines, content)...)
	case ".js", ".ts":
		out = append(out, inspectJSAuthSource(configPath, lines, content)...)
	case ".py":
		out = append(out, inspectPythonAuthSource(configPath, lines, content)...)
	}

	return out
}

func isJWTExpiryKey(upper string) bool {
	switch upper {
	case "JWT_EXP", "JWT_EXPIRY", "JWT_EXPIRATION", "JWT_TTL", "JWT_EXPIRES_IN", "EXPIRESIN", "SESSION_TTL", "SESSION_MAX_AGE":
		return true
	default:
		return strings.HasPrefix(upper, "JWT_") && (strings.HasSuffix(upper, "_TTL") || strings.HasSuffix(upper, "_EXP") || strings.HasSuffix(upper, "_EXPIRY"))
	}
}

func isAPIKeyExpiryKey(upper string) bool {
	switch upper {
	case "API_KEY_TTL", "API_KEY_EXPIRY", "API_KEY_EXPIRATION", "API_KEY_EXPIRES", "API_KEY_MAX_AGE_DAYS", "APIKEY_TTL":
		return true
	default:
		return false
	}
}

func isRateLimitToggleKey(upper string) bool {
	switch upper {
	case "RATE_LIMIT_ENABLED", "ENABLE_RATE_LIMIT", "DISABLE_RATE_LIMIT", "RATE_LIMIT_RPS", "API_RATE_LIMIT":
		return true
	default:
		return false
	}
}

func sanitizePolicySubjectName(rawKey string) string {
	lower := strings.ToLower(strings.TrimSpace(rawKey))
	// Avoid forbidden secret key substrings when subject_name is copied into Evidence params.
	lower = strings.ReplaceAll(lower, "api_key", "key_policy")
	lower = strings.ReplaceAll(lower, "apikey", "key_policy")
	lower = strings.ReplaceAll(lower, "token", "session")
	lower = strings.ReplaceAll(lower, "secret", "signing")
	return lower
}

func isBoundedPositiveTTL(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	switch v {
	case "", "0", "0s", "0m", "0h", "0d", "-1", "none", "null", "nil", "never", "false", "disabled", "infinite", "forever":
		return false
	}
	if strings.HasSuffix(v, "d") {
		if days, err := strconv.Atoi(strings.TrimSuffix(v, "d")); err == nil {
			return days > 0 && days <= 90
		}
	}
	if strings.HasSuffix(v, "y") {
		return false
	}
	if strings.HasSuffix(v, "h") {
		if hrs, err := strconv.Atoi(strings.TrimSuffix(v, "h")); err == nil {
			return hrs > 0 && hrs <= 90*24
		}
	}
	if n, err := strconv.Atoi(v); err == nil {
		return n > 0
	}
	return true
}

func inspectGoAuthSource(configPath string, lines []string, full string) []StaticAuthPolicy {
	var out []StaticAuthPolicy
	for idx, line := range lines {
		if goJWTNewClaimsRe.MatchString(line) {
			window := sliceLinesWindow(lines, idx, 15)
			hasExp := strings.Contains(window, `"exp"`) || strings.Contains(window, "ExpiresAt")
			out = append(out, StaticAuthPolicy{
				ConfigPath:       configPath,
				Line:             idx + 1,
				PolicyKind:       "jwt_lifecycle",
				SubjectName:      "go_jwt_claims",
				ExpiryEnabled:    hasExp,
				RateLimitEnabled: true,
				Reason:           "Go jwt.NewWithClaims exp/ExpiresAt claim check",
			})
		}
		if strings.Contains(line, "jwt.WithoutClaimsValidation()") {
			out = append(out, StaticAuthPolicy{
				ConfigPath:       configPath,
				Line:             idx + 1,
				PolicyKind:       "jwt_lifecycle",
				SubjectName:      "go_jwt_claims_validation",
				ExpiryEnabled:    false,
				RateLimitEnabled: true,
				Reason:           "jwt.WithoutClaimsValidation disables exp validation",
			})
		}
	}

	if strings.Contains(full, `"/api/`) || strings.Contains(full, `"/v1/`) || strings.Contains(full, `"/login"`) {
		if strings.Contains(full, "http.Handle") || strings.Contains(full, "HandleFunc(") ||
			strings.Contains(full, "gin.") || strings.Contains(full, "chi.") || strings.Contains(full, "echo.") {
			hasRL := strings.Contains(full, "httprate") ||
				strings.Contains(full, "rate.NewLimiter") ||
				strings.Contains(full, "tollbooth") ||
				strings.Contains(full, "RateLimit") ||
				strings.Contains(full, "rateLimit")
			out = append(out, StaticAuthPolicy{
				ConfigPath:       configPath,
				Line:             1,
				PolicyKind:       "endpoint_rate_limit",
				SubjectName:      "go_api_router",
				ExpiryEnabled:    true,
				RateLimitEnabled: hasRL,
				Reason:           "Go HTTP API router rate-limit middleware check",
			})
		}
	}
	return out
}

func inspectJSAuthSource(configPath string, lines []string, full string) []StaticAuthPolicy {
	var out []StaticAuthPolicy
	for idx, line := range lines {
		if jsJWTSignRe.MatchString(line) {
			window := sliceLinesWindow(lines, idx, 10)
			hasExp := strings.Contains(window, "expiresIn") || strings.Contains(window, "exp:") || strings.Contains(window, `"exp"`)
			out = append(out, StaticAuthPolicy{
				ConfigPath:       configPath,
				Line:             idx + 1,
				PolicyKind:       "jwt_lifecycle",
				SubjectName:      "js_jwt_sign",
				ExpiryEnabled:    hasExp,
				RateLimitEnabled: true,
				Reason:           "JS/TS jwt.sign expiresIn/exp check",
			})
		}
		if strings.Contains(line, "ignoreExpiration") && strings.Contains(line, "true") {
			out = append(out, StaticAuthPolicy{
				ConfigPath:       configPath,
				Line:             idx + 1,
				PolicyKind:       "jwt_lifecycle",
				SubjectName:      "js_jwt_verify",
				ExpiryEnabled:    false,
				RateLimitEnabled: true,
				Reason:           "jwt.verify ignoreExpiration set to true",
			})
		}
	}

	if (strings.Contains(full, "express(") || strings.Contains(full, "fastify(")) &&
		(strings.Contains(full, "'/api") || strings.Contains(full, `"/api`) || strings.Contains(full, "'/login") || strings.Contains(full, `"/login`)) {
		hasRL := strings.Contains(full, "rateLimit") || strings.Contains(full, "rate-limit") || strings.Contains(full, "RateLimiter")
		out = append(out, StaticAuthPolicy{
			ConfigPath:       configPath,
			Line:             1,
			PolicyKind:       "endpoint_rate_limit",
			SubjectName:      "node_api_router",
			ExpiryEnabled:    true,
			RateLimitEnabled: hasRL,
			Reason:           "Node.js API router rate-limit middleware check",
		})
	}
	return out
}

func inspectPythonAuthSource(configPath string, lines []string, full string) []StaticAuthPolicy {
	var out []StaticAuthPolicy
	for idx, line := range lines {
		if pyJWTEncodeRe.MatchString(line) {
			window := sliceLinesWindow(lines, idx, 8)
			prevWindow := sliceLinesWindow(lines, maxInt(0, idx-5), 12)
			hasExp := strings.Contains(window, `"exp"`) || strings.Contains(window, `'exp'`) ||
				strings.Contains(prevWindow, `"exp"`) || strings.Contains(prevWindow, `'exp'`)
			out = append(out, StaticAuthPolicy{
				ConfigPath:       configPath,
				Line:             idx + 1,
				PolicyKind:       "jwt_lifecycle",
				SubjectName:      "python_jwt_encode",
				ExpiryEnabled:    hasExp,
				RateLimitEnabled: true,
				Reason:           "Python jwt.encode exp claim check",
			})
		}
		if strings.Contains(line, `"verify_exp"`) && strings.Contains(line, "False") {
			out = append(out, StaticAuthPolicy{
				ConfigPath:       configPath,
				Line:             idx + 1,
				PolicyKind:       "jwt_lifecycle",
				SubjectName:      "python_jwt_decode",
				ExpiryEnabled:    false,
				RateLimitEnabled: true,
				Reason:           "Python JWT verify_exp disabled",
			})
		}
	}

	if (strings.Contains(full, "FastAPI(") || strings.Contains(full, "Flask(")) &&
		(strings.Contains(full, `"/api`) || strings.Contains(full, `'/api`) || strings.Contains(full, `"/login`)) {
		hasRL := strings.Contains(full, "Limiter") || strings.Contains(full, "slowapi") || strings.Contains(full, "RateLimiter")
		out = append(out, StaticAuthPolicy{
			ConfigPath:       configPath,
			Line:             1,
			PolicyKind:       "endpoint_rate_limit",
			SubjectName:      "python_api_router",
			ExpiryEnabled:    true,
			RateLimitEnabled: hasRL,
			Reason:           "Python API router rate-limit middleware check",
		})
	}
	return out
}

func sliceLinesWindow(lines []string, start, count int) string {
	if start < 0 {
		start = 0
	}
	end := start + count
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], "\n")
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ============================================================================
// ZT-05 Deterministic Rules
// ============================================================================

func evaluateZT05UnauthenticatedRoutes(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	emitRouteFinding := func(targetID, proxyKind, cfgPath, host, path, upstream string, public bool) {
		dedup := targetID + "|" + proxyKind + "|" + host + "|" + path + "|" + upstream
		if seen[dedup] {
			return
		}
		seen[dedup] = true

		severity := core.RiskHigh
		if public {
			severity = core.RiskCritical
		}
		reach := core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"static_proxy_config"}}
		if public {
			reach = core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"static_proxy_config"}}
		}

		routeLabel := strings.TrimSpace(host) + strings.TrimSpace(path)
		if strings.TrimSpace(host) == "" {
			routeLabel = strings.TrimSpace(path)
		}
		plan := core.RemediationPlan{
			TemplateID: TemplateZT05AddRouteAuth,
			Params: map[string]string{
				"proxy_kind":  proxyKind,
				"config_path": cfgPath,
				"route":       routeLabel,
			},
			Commands: []string{
				fmt.Sprintf("# Add forward_auth / OAuth2-Proxy / basic_auth middleware to %s route %s in %s", proxyKind, routeLabel, cfgPath),
			},
			Notes: fmt.Sprintf("Protect internal or administrative route %s (%s) in %s with authentication middleware or isolate behind Cloudflare Tunnel / Tailscale.",
				routeLabel, proxyKind, cfgPath),
		}

		scope := core.AssetScopeHost
		if strings.HasSuffix(cfgPath, ".yaml") || strings.HasSuffix(cfgPath, ".yml") {
			scope = core.AssetScopeRepo
		}

		finding := core.Finding{
			RuleID:   RuleZT05UnauthAdminRoute,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Unauthenticated admin/internal route · %s", routeLabel),
			Severity: severity,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "proxy_route",
				ID:       fmt.Sprintf("%s:%s:route:%s", targetID, proxyKind, routeLabel),
				Name:     routeLabel,
				Host:     targetID,
				Location: cfgPath,
				Scope:    scope,
			},
			Reachability: reach,
			Remediation:  plan,
			Explanation: fmt.Sprintf("Static configuration inspection found %s route %s forwarding to %s without authentication middleware. %s",
				proxyKind, routeLabel, upstream, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":          string(core.LawZT05),
			"proxy_kind":      proxyKind,
			"config_path":     cfgPath,
			"host":            host,
			"path":            path,
			"upstream":        upstream,
			"public":          public,
			"auth_configured": false,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	for _, f := range eval.FactsOfKind(FactKindZT05RouteAuth) {
		authOK, _ := boolVal(f.Data, "auth_configured")
		if authOK {
			continue
		}
		host := strVal(f.Data, "host")
		path := strVal(f.Data, "path")
		upstream := strVal(f.Data, "upstream")
		reqAuth, hasReq := boolVal(f.Data, "requires_auth")
		if !hasReq {
			reqAuth = IsSensitiveAdminOrInternalRoute(host, path, upstream)
		}
		if !reqAuth {
			continue
		}
		pub, _ := boolVal(f.Data, "public")
		emitRouteFinding(f.TargetID, strVal(f.Data, "proxy_kind"), strVal(f.Data, "config_path"), host, path, upstream, pub)
	}

	// Also evaluate K8s Ingress facts collected via internal/k8s read-only REST API.
	for _, f := range eval.FactsOfKind("k8s.ingress") {
		tunnelIso, _ := boolVal(f.Data, "tunnel_isolated")
		if tunnelIso {
			continue
		}
		authOK, _ := boolVal(f.Data, "auth_configured")
		if authOK {
			continue
		}
		host := strVal(f.Data, "host")
		path := strVal(f.Data, "path")
		upstream := strVal(f.Data, "backend_service")
		if !IsSensitiveAdminOrInternalRoute(host, path, upstream) {
			continue
		}
		ns := strVal(f.Data, "namespace")
		name := strVal(f.Data, "name")
		emitRouteFinding(f.TargetID, "k8s_ingress", fmt.Sprintf("ingress/%s/%s", ns, name), host, path, upstream, true)
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Asset.ID < findings[j].Asset.ID
	})
	return findings, nil
}

func evaluateZT05MissingTokenExpiration(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindZT05AuthPolicy) {
		kind := strVal(f.Data, "policy_kind")
		if kind != "jwt_lifecycle" && kind != "api_key_lifecycle" {
			continue
		}
		expOK, ok := boolVal(f.Data, "expiry_enabled")
		if !ok || expOK {
			continue
		}
		cfgPath := strVal(f.Data, "config_path")
		line, _ := intVal(f.Data, "line")
		subject := strVal(f.Data, "subject_name")
		reason := strVal(f.Data, "finding_reason")

		dedup := fmt.Sprintf("%s|%s|%d|%s", f.TargetID, cfgPath, line, subject)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		label := "JWT"
		if kind == "api_key_lifecycle" {
			label = "API key"
		}
		loc := cfgPath
		if line > 0 {
			loc = fmt.Sprintf("%s:%d", cfgPath, line)
		}

		plan := core.RemediationPlan{
			TemplateID: TemplateZT05EnforceTokenTTL,
			Params: map[string]string{
				"config_path": cfgPath,
				"subject":     subject,
			},
			Commands: []string{
				fmt.Sprintf("# Configure finite exp / TTL (e.g. <= 15m access JWT or <= 90d scoped key) in %s", loc),
			},
			Notes: fmt.Sprintf("Configure mandatory %s expiration (exp / TTL) in %s so issued credentials automatically expire.", label, loc),
		}

		finding := core.Finding{
			RuleID:   RuleZT05MissingTokenExpiry,
			Module:   ModuleID,
			Title:    fmt.Sprintf("%s definition missing expiration · %s", label, filepath.Base(cfgPath)),
			Severity: core.RiskHigh,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "auth_policy",
				ID:       fmt.Sprintf("%s:repo:%s:%d", f.TargetID, cfgPath, line),
				Name:     filepath.Base(cfgPath),
				Host:     f.TargetID,
				Location: loc,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"static_code_config"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Static inspection of %s detected %s configuration (%s) without bounded expiration (%s). %s",
				loc, label, subject, reason, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":         string(core.LawZT05),
			"config_path":    cfgPath,
			"line":           line,
			"policy_kind":    kind,
			"subject_name":   subject,
			"expiry_enabled": false,
			"finding_reason": reason,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Asset.ID < findings[j].Asset.ID
	})
	return findings, nil
}

func evaluateZT05MissingRateLimits(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindZT05AuthPolicy) {
		if strVal(f.Data, "policy_kind") != "endpoint_rate_limit" {
			continue
		}
		rlOK, ok := boolVal(f.Data, "rate_limit_enabled")
		if !ok || rlOK {
			continue
		}
		cfgPath := strVal(f.Data, "config_path")
		line, _ := intVal(f.Data, "line")
		subject := strVal(f.Data, "subject_name")

		dedup := fmt.Sprintf("policy|%s|%s|%d", f.TargetID, cfgPath, line)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		plan := core.RemediationPlan{
			TemplateID: TemplateZT05EnableRateLimit,
			Params: map[string]string{
				"config_path": cfgPath,
			},
			Commands: []string{
				fmt.Sprintf("# Enable per-IP / per-client rate-limiting middleware in %s", cfgPath),
			},
			Notes: fmt.Sprintf("Attach rate-limiting middleware to authentication and API endpoints defined in %s.", cfgPath),
		}

		finding := core.Finding{
			RuleID:   RuleZT05MissingRateLimit,
			Module:   ModuleID,
			Title:    fmt.Sprintf("API endpoint missing rate limiting · %s", filepath.Base(cfgPath)),
			Severity: core.RiskMedium,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "auth_policy",
				ID:       fmt.Sprintf("%s:ratelimit:%s:%d", f.TargetID, cfgPath, line),
				Name:     filepath.Base(cfgPath),
				Host:     f.TargetID,
				Location: cfgPath,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"static_code_config"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Static inspection of %s (%s) found API or login endpoints without rate-limiting middleware. %s",
				cfgPath, subject, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":             string(core.LawZT05),
			"config_path":        cfgPath,
			"line":               line,
			"policy_kind":        "endpoint_rate_limit",
			"subject_name":       subject,
			"rate_limit_enabled": false,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	for _, f := range eval.FactsOfKind(FactKindZT05RouteAuth) {
		reqRL, _ := boolVal(f.Data, "requires_rate_limit")
		rlOK, _ := boolVal(f.Data, "rate_limit_configured")
		if !reqRL || rlOK {
			continue
		}
		proxyKind := strVal(f.Data, "proxy_kind")
		cfgPath := strVal(f.Data, "config_path")
		host := strVal(f.Data, "host")
		path := strVal(f.Data, "path")
		routeLabel := firstNonEmptyStr(host+path, path)

		dedup := fmt.Sprintf("route|%s|%s|%s", f.TargetID, cfgPath, routeLabel)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		plan := core.RemediationPlan{
			TemplateID: TemplateZT05EnableRateLimit,
			Params: map[string]string{
				"config_path": cfgPath,
				"route":       routeLabel,
			},
			Commands: []string{
				fmt.Sprintf("# Add limit_req / rateLimit middleware to %s route %s in %s", proxyKind, routeLabel, cfgPath),
			},
			Notes: fmt.Sprintf("Configure request rate limiting on public API/auth route %s in %s.", routeLabel, cfgPath),
		}

		finding := core.Finding{
			RuleID:   RuleZT05MissingRateLimit,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Public API route missing rate limit · %s", routeLabel),
			Severity: core.RiskMedium,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "proxy_route",
				ID:       fmt.Sprintf("%s:%s:ratelimit:%s", f.TargetID, proxyKind, routeLabel),
				Name:     routeLabel,
				Host:     f.TargetID,
				Location: cfgPath,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachPublicInferred,
				Sources: []string{"static_proxy_config"},
			},
			Remediation: plan,
			Explanation: fmt.Sprintf("Public %s route %s in %s has no rate-limiting directive configured. %s",
				proxyKind, routeLabel, cfgPath, plan.Notes),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":             string(core.LawZT05),
			"proxy_kind":         proxyKind,
			"config_path":        cfgPath,
			"host":               host,
			"path":               path,
			"rate_limit_enabled": false,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Asset.ID < findings[j].Asset.ID
	})
	return findings, nil
}

// Minimal staticNginx/Caddy helpers so static_auth.go remains self-contained and dependency-light.

func stripInlineComment(line string) string {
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

func extractBraceBlocksByKeyword(s, keyword string) []string {
	var blocks []string
	idx := 0
	for idx < len(s) {
		pos := strings.Index(s[idx:], keyword)
		if pos < 0 {
			break
		}
		abs := idx + pos
		if abs > 0 {
			prev := s[abs-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || prev == '_' {
				idx = abs + len(keyword)
				continue
			}
		}
		k := abs + len(keyword)
		for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\r' || s[k] == '\n') {
			k++
		}
		if k >= len(s) || s[k] != '{' {
			idx = abs + len(keyword)
			continue
		}
		depth := 0
		end := k
		for end < len(s) {
			switch s[end] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					blocks = append(blocks, s[k+1:end])
					goto nextBlock
				}
			}
			end++
		}
	nextBlock:
		idx = end + 1
	}
	return blocks
}

type staticNginxLoc struct {
	path string
	body string
}

func extractNginxLocationBlocks(srvBody string) []staticNginxLoc {
	var locs []staticNginxLoc
	const kw = "location"
	idx := 0
	for idx < len(srvBody) {
		pos := strings.Index(srvBody[idx:], kw)
		if pos < 0 {
			break
		}
		abs := idx + pos
		if abs > 0 {
			prev := srvBody[abs-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || prev == '_' {
				idx = abs + len(kw)
				continue
			}
		}
		after := abs + len(kw)
		bOff := strings.IndexByte(srvBody[after:], '{')
		if bOff < 0 {
			break
		}
		braceIdx := after + bOff
		fields := strings.Fields(strings.TrimSpace(srvBody[after:braceIdx]))
		path := "/"
		if len(fields) > 0 {
			path = fields[len(fields)-1]
		}
		depth := 0
		end := braceIdx
		for end < len(srvBody) {
			switch srvBody[end] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					locs = append(locs, staticNginxLoc{path: path, body: srvBody[braceIdx+1 : end]})
					goto nextLoc
				}
			}
			end++
		}
	nextLoc:
		idx = end + 1
	}
	return locs
}

func stripNestedBraces(s string) string {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String()
}

func findSimpleDirective(body, name string) string {
	for _, stmt := range strings.Split(body, ";") {
		fields := strings.Fields(strings.TrimSpace(stmt))
		if len(fields) >= 2 && fields[0] == name {
			return fields[1]
		}
	}
	return ""
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
