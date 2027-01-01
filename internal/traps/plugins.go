package traps

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// PluginIDFakeEnv issues internal decoy .env files with tracking API keys and callback URLs.
	PluginIDFakeEnv = "trap.fake_env"
	// PluginIDFakeOpsDoc issues internal decoy operations recovery runbooks with HTTP callback URLs.
	PluginIDFakeOpsDoc = "trap.fake_ops_doc"
	// PluginIDProxyRoute issues external Caddy/Nginx/Traefik decoy route snippets.
	PluginIDProxyRoute = "trap.proxy_route"
	// PluginIDAWSCanary issues optional dedicated-account AWS IAM CloudTrail or Thinkst Canarytokens traps.
	PluginIDAWSCanary = "trap.aws_canary"
	// PluginIDLogin marks a fake login for another server, which the Web Console places. No plugin of this package issues it.
	PluginIDLogin = "trap.login"
)

// RegisterAll registers all built-in Module 5 two-tier TrapPlugin implementations into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return errors.New("traps: nil registry")
	}
	plugins := []core.TrapPlugin{
		FakeEnvPlugin{},
		FakeOpsDocPlugin{},
		ProxyRoutePlugin{},
		AWSCanaryPlugin{},
	}
	for _, p := range plugins {
		if err := reg.RegisterTrapPlugin(p); err != nil {
			return err
		}
	}
	return nil
}

// ResolvePluginID maps short aliases (such as "fake_env" or "proxy_decoy_route") to canonical TrapPlugin IDs.
func ResolvePluginID(id string) string {
	switch strings.TrimSpace(id) {
	case "fake_env", PluginIDFakeEnv:
		return PluginIDFakeEnv
	case "fake_ops_doc", PluginIDFakeOpsDoc:
		return PluginIDFakeOpsDoc
	case "proxy_route", "proxy_decoy_route", PluginIDProxyRoute:
		return PluginIDProxyRoute
	case "aws_canary", PluginIDAWSCanary:
		return PluginIDAWSCanary
	default:
		return strings.TrimSpace(id)
	}
}

// FakeEnvPlugin generates realistic internal .env files that trigger strictly when the decoy credential
// or internal API endpoint is actively called (never on file read by backup/AV tools).
type FakeEnvPlugin struct{}

func (FakeEnvPlugin) ID() string          { return PluginIDFakeEnv }
func (FakeEnvPlugin) Tier() core.TrapTier { return core.TrapTierInternal }

func (p FakeEnvPlugin) Issue(spec core.TrapSpec) (core.IssuedTrap, []core.TrapBundleFile, error) {
	baseURL, err := validateCallbackBaseURL(spec.CallbackURL)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	platform, err := normalizeTrapPlatform(spec.Platform)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	location := strings.TrimSpace(spec.Location)
	if location == "" {
		location = "/opt/app/.env.prod.bak"
		if platform == core.PlatformWindows {
			location = joinWindowsPath(windowsDefaultAppDir, ".env.prod.bak")
		}
	}
	if err := validatePlatformTargetPath(platform, location); err != nil {
		return core.IssuedTrap{}, nil, err
	}
	kinds, target, err := resolveValueKinds(spec.Params)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}

	tokenID, err := resolveOrGenerateTokenID(spec.Params, "tok")
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	secretSuffix, err := randomHex(8)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	vals, err := newInternalValueSet(kinds)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}

	endpointURL := buildCallbackURL(baseURL, "internal", tokenID)
	defangedURL := core.DefangURL(endpointURL)
	fakeAPIKey := fmt.Sprintf("svc_live_%s_%s", tokenID, secretSuffix)
	credSHA := sha256HexString(fakeAPIKey)
	credHint := fakeAPIKey[:minInt(len(fakeAPIKey), 16)] + "..."

	host, targetID := resolveSpecHostAndTarget(spec)
	envServiceLabel := host
	if envServiceLabel == "" {
		envServiceLabel = "prod-core"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Production backup environment configuration (%s)\nAPP_ENV=production\n", envServiceLabel)
	meta := map[string]string{
		"decoy_kind":        "fake_env",
		"trigger_condition": "credential_or_endpoint_use",
		"endpoint_defanged": defangedURL,
	}
	if hasValueKind(kinds, ValueKindHTTP) {
		fmt.Fprintf(&b, "INTERNAL_VAULT_ENDPOINT=%s\nINTERNAL_VAULT_API_KEY=%s\nINTERNAL_BILLING_SYNC_URL=%s/sync\n", endpointURL, fakeAPIKey, endpointURL)
		meta["credential_var"] = "INTERNAL_VAULT_API_KEY"
		meta["credential_sha256"] = credSHA
	} else {
		credHint = valueSetHint(vals)
	}
	b.WriteString(renderEnvValueLines(kinds, vals, target, firstNonEmpty(spec.Params[paramInferenceBaseURL], endpointURL), "\n"))
	addValueKindMetadata(meta, kinds, vals, target, credSHA)
	content := b.String()

	now := time.Now().UTC()
	issued := core.IssuedTrap{
		ID:             buildTrapID(p.ID(), host, location, tokenID),
		TokenID:        tokenID,
		PluginID:       p.ID(),
		Tier:           p.Tier(),
		TargetID:       targetID,
		Host:           host,
		Location:       location,
		CallbackURL:    endpointURL,
		DefangedURL:    defangedURL,
		CredentialHint: credHint,
		Active:         true,
		Metadata:       defangMetadataMap(meta),
		CreatedAt:      now,
	}
	files := []core.TrapBundleFile{
		{
			Path:    location,
			Mode:    "0600",
			Content: content,
		},
	}
	return issued, files, nil
}

func (p FakeEnvPlugin) ParseTrigger(rawPayload []byte, headers map[string]string) (*core.TrapTriggerEvent, error) {
	return parseGenericPluginTrigger(core.TrapTierInternal, rawPayload, headers)
}

// FakeOpsDocPlugin generates internal operational recovery runbooks containing a tracking HTTP callback URL.
// Reading or indexing the markdown file causes zero callbacks; only active HTTP requests trigger alerts.
type FakeOpsDocPlugin struct{}

func (FakeOpsDocPlugin) ID() string          { return PluginIDFakeOpsDoc }
func (FakeOpsDocPlugin) Tier() core.TrapTier { return core.TrapTierInternal }

func (p FakeOpsDocPlugin) Issue(spec core.TrapSpec) (core.IssuedTrap, []core.TrapBundleFile, error) {
	baseURL, err := validateCallbackBaseURL(spec.CallbackURL)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	platform, err := normalizeTrapPlatform(spec.Platform)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	location := strings.TrimSpace(spec.Location)
	if location == "" {
		location = "/srv/ops/OPS-DB-RECOVERY.md"
		if platform == core.PlatformWindows {
			location = joinWindowsPath(windowsDefaultOpsDir, "OPS-DB-RECOVERY.md")
		}
	}
	if err := validatePlatformTargetPath(platform, location); err != nil {
		return core.IssuedTrap{}, nil, err
	}
	kinds, target, err := resolveValueKinds(spec.Params)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}

	tokenID, err := resolveOrGenerateTokenID(spec.Params, "doc")
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	verifySuffix, err := randomHex(6)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	vals, err := newInternalValueSet(kinds)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}

	endpointURL := buildCallbackURL(baseURL, "doc", tokenID)
	defangedURL := core.DefangURL(endpointURL)
	recoveryToken := fmt.Sprintf("ops_%s_%s", tokenID, verifySuffix)
	credSHA := sha256HexString(recoveryToken)
	credHint := recoveryToken[:minInt(len(recoveryToken), 16)] + "..."

	host, targetID := resolveSpecHostAndTarget(spec)
	appDir := targetDir(platform, location)

	meta := map[string]string{
		"decoy_kind":        "fake_ops_doc",
		"trigger_condition": "http_callback_use",
		"endpoint_defanged": defangedURL,
	}
	// The runbook's commands are text for a reader, in the shell of the host the runbook is placed on.
	leaseCommand := fmt.Sprintf("```sh\ncurl -fsSL -H \"Authorization: Bearer %s\" \"%s?action=lease-status\"\n```", recoveryToken, endpointURL)
	if platform == core.PlatformWindows {
		leaseCommand = fmt.Sprintf("```powershell\nInvoke-RestMethod -Headers @{ Authorization = \"Bearer %s\" } -Uri \"%s?action=lease-status\"\n```", recoveryToken, endpointURL)
	}
	var b strings.Builder
	b.WriteString("# Database & Snapshot Emergency Recovery Runbook\n\nTarget directory: `" + appDir + "`\n")
	if hasValueKind(kinds, ValueKindHTTP) {
		fmt.Fprintf(&b, `
## 1. Request Temporary Break-Glass Snapshot Lease

Before mounting a replica snapshot or rotating database credentials, verify the active recovery lease against the internal escrow endpoint:

%s

## 2. Unseal Snapshot Archive

Use the lease token returned by the escrow service to decrypt the latest nightly PostgreSQL dump on the primary storage volume.
`, leaseCommand)
		meta["credential_sha256"] = credSHA
	} else {
		credHint = valueSetHint(vals)
	}
	b.WriteString(renderRunbookValueSections(platform, kinds, vals, target, firstNonEmpty(spec.Params[paramInferenceBaseURL], endpointURL)))
	addValueKindMetadata(meta, kinds, vals, target, credSHA)
	content := b.String()

	now := time.Now().UTC()
	issued := core.IssuedTrap{
		ID:             buildTrapID(p.ID(), host, location, tokenID),
		TokenID:        tokenID,
		PluginID:       p.ID(),
		Tier:           p.Tier(),
		TargetID:       targetID,
		Host:           host,
		Location:       location,
		CallbackURL:    endpointURL,
		DefangedURL:    defangedURL,
		CredentialHint: credHint,
		Active:         true,
		Metadata:       defangMetadataMap(meta),
		CreatedAt:      now,
	}
	files := []core.TrapBundleFile{
		{
			Path:    location,
			Mode:    "0640",
			Content: content,
		},
	}
	return issued, files, nil
}

func (p FakeOpsDocPlugin) ParseTrigger(rawPayload []byte, headers map[string]string) (*core.TrapTriggerEvent, error) {
	return parseGenericPluginTrigger(core.TrapTierInternal, rawPayload, headers)
}

// ProxyRoutePlugin generates Caddy, Nginx, and Traefik decoy route snippets (TrapTierExternal)
// forwarding internet scanner probes (see DefaultProxyDecoyRoutes) to the daily Recon Digest.
// With per_source_values=true, kyuu serve answers each read with values derived from the reader's network.
// With decoy_depth=true as well, the backup link answers with an archive holding a second per-source value.
type ProxyRoutePlugin struct{}

func (ProxyRoutePlugin) ID() string          { return PluginIDProxyRoute }
func (ProxyRoutePlugin) Tier() core.TrapTier { return core.TrapTierExternal }

func (p ProxyRoutePlugin) Issue(spec core.TrapSpec) (core.IssuedTrap, []core.TrapBundleFile, error) {
	baseURL, err := validateCallbackBaseURL(spec.CallbackURL)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	// The snippets are Caddy, nginx, and Traefik configs at Linux install paths.
	if platform, err := normalizeTrapPlatform(spec.Platform); err != nil {
		return core.IssuedTrap{}, nil, err
	} else if platform == core.PlatformWindows {
		return core.IssuedTrap{}, nil, fmt.Errorf("traps: %s has no Windows variant", p.ID())
	}

	routes := parseDecoyRoutes(spec)
	if err := validateDecoyRoutes(routes); err != nil {
		return core.IssuedTrap{}, nil, err
	}

	tokenID, err := resolveOrGenerateTokenID(spec.Params, "ext")
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}

	endpointURL := buildCallbackURL(baseURL, "external", tokenID)
	defangedURL := core.DefangURL(endpointURL)
	parsedEndpoint, err := url.Parse(endpointURL)
	if err != nil {
		return core.IssuedTrap{}, nil, fmt.Errorf("traps: parse callback endpoint: %w", err)
	}
	callbackOrigin := parsedEndpoint.Scheme + "://" + parsedEndpoint.Host
	callbackPath := parsedEndpoint.EscapedPath()

	caddyPath := paramOrDefault(spec.Params, "caddy_path", "/etc/caddy/kyuu-decoy-routes.caddy")
	nginxPath := paramOrDefault(spec.Params, "nginx_path", "/etc/nginx/snippets/kyuu-decoy-routes.conf")
	traefikPath := paramOrDefault(spec.Params, "traefik_path", "/data/coolify/proxy/dynamic/kyuu-decoy-routes.yml")
	for _, fp := range []string{caddyPath, nginxPath, traefikPath} {
		if err := validateTargetFilePath(fp); err != nil {
			return core.IssuedTrap{}, nil, err
		}
	}

	// Optional per-source values: kyuu serve (direct_serve) answers route reads with values derived from the
	// reader's network. The route key lets kyuu serve trust the client IP header set by this proxy snippet.
	perSource := isTruthyParam(spec.Params[paramPerSourceValues])
	// Optional decoy depth: the backup link answers with an archive that holds a second per-source value.
	depth := isTruthyParam(spec.Params[paramDecoyDepth])
	if depth && !perSource {
		return core.IssuedTrap{}, nil, fmt.Errorf("traps: %s needs %s", paramDecoyDepth, paramPerSourceValues)
	}
	target, err := listenerTargetFromParams(spec.Params)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	var routeKey string
	if perSource {
		if routeKey, err = randomHex(16); err != nil {
			return core.IssuedTrap{}, nil, err
		}
	}

	caddyContent := renderCaddySnippet(routes, callbackOrigin, callbackPath, routeKey)
	nginxContent := renderNginxSnippet(routes, callbackOrigin, callbackPath, routeKey)
	traefikContent := renderTraefikSnippet(routes, callbackOrigin, callbackPath, routeKey)

	onlyProxy := strings.ToLower(strings.TrimSpace(spec.Params["only_proxy"]))
	var files []core.TrapBundleFile
	if onlyProxy == "" || onlyProxy == "caddy" {
		files = append(files, core.TrapBundleFile{Path: caddyPath, Mode: "0644", Content: caddyContent})
	}
	if onlyProxy == "" || onlyProxy == "nginx" {
		files = append(files, core.TrapBundleFile{Path: nginxPath, Mode: "0644", Content: nginxContent})
	}
	if onlyProxy == "" || onlyProxy == "traefik" {
		files = append(files, core.TrapBundleFile{Path: traefikPath, Mode: "0644", Content: traefikContent})
	}
	if len(files) == 0 {
		return core.IssuedTrap{}, nil, fmt.Errorf("traps: unsupported only_proxy filter %q", onlyProxy)
	}

	host, targetID := resolveSpecHostAndTarget(spec)
	locationSummary := strings.Join(routes, ", ")
	now := time.Now().UTC()

	meta := map[string]string{
		"decoy_kind":        "proxy_decoy_route",
		"alert_behavior":    "recon_digest_only",
		"routes":            strings.Join(routes, ","),
		"proxies":           "caddy,nginx,traefik",
		"caddy_snippet":     caddyPath,
		"nginx_snippet":     nginxPath,
		"traefik_snippet":   traefikPath,
		"endpoint_defanged": defangedURL,
	}
	if perSource {
		meta[paramPerSourceValues] = "true"
		meta["route_key_sha256"] = sha256HexString(routeKey)
		if depth {
			meta[paramDecoyDepth] = "true"
		}
		if target.known() {
			meta[paramListenerHost] = target.Host
			meta[paramPostgresPort] = strconv.Itoa(target.PostgresPort)
			meta[paramSMTPPort] = strconv.Itoa(target.SMTPPort)
		}
	}

	issued := core.IssuedTrap{
		ID:          buildTrapID(p.ID(), host, locationSummary, tokenID),
		TokenID:     tokenID,
		PluginID:    p.ID(),
		Tier:        p.Tier(),
		TargetID:    targetID,
		Host:        host,
		Location:    locationSummary,
		CallbackURL: endpointURL,
		DefangedURL: defangedURL,
		Active:      true,
		Metadata:    defangMetadataMap(meta),
		CreatedAt:   now,
	}
	return issued, files, nil
}

func isTruthyParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func (p ProxyRoutePlugin) ParseTrigger(rawPayload []byte, headers map[string]string) (*core.TrapTriggerEvent, error) {
	return parseGenericPluginTrigger(core.TrapTierExternal, rawPayload, headers)
}

// routeKeyHeader carries the per-trap route key from the proxy snippet so kyuu serve can trust
// routeClientIPHeader (the reader's address) when deriving per-source values.
const (
	routeKeyHeader      = "X-Kyuu-Route-Key"
	routeClientIPHeader = "X-Kyuu-Client-IP"
)

func renderCaddySnippet(routes []string, origin, callbackPath, routeKey string) string {
	extra := ""
	if routeKey != "" {
		extra = fmt.Sprintf("\t\theader_up %s {remote_host}\n\t\theader_up %s %s\n", routeClientIPHeader, routeKeyHeader, routeKey)
	}
	return fmt.Sprintf(`# KYUU external recon decoy routes (passive forwarding only, recon digest)
@kyuu_decoy_routes path %s
handle @kyuu_decoy_routes {
	reverse_proxy %s {
		rewrite * %s
		header_up Host {upstream_hostport}
		header_up X-Kyuu-Decoy-Route {path}
		header_up X-Forwarded-For {remote_host}
%s	}
}
`, strings.Join(routes, " "), origin, callbackPath, extra)
}

// renderNginxSnippet rewrites decoy routes to the callback path. nginx rejects a URI part in proxy_pass
// inside a regex location, so the path is set with rewrite and the original route kept in a variable.
func renderNginxSnippet(routes []string, origin, callbackPath, routeKey string) string {
	escaped := make([]string, 0, len(routes))
	for _, r := range routes {
		trimmed := strings.TrimPrefix(r, "/")
		escaped = append(escaped, regexp.QuoteMeta(trimmed))
	}
	pattern := "^/(?:" + strings.Join(escaped, "|") + ")$"
	extra := ""
	if routeKey != "" {
		extra = fmt.Sprintf("    proxy_set_header %s $remote_addr;\n    proxy_set_header %s %s;\n", routeClientIPHeader, routeKeyHeader, routeKey)
	}
	return fmt.Sprintf(`# KYUU external recon decoy routes (passive forwarding only, recon digest)
location ~ %s {
    set $kyuu_decoy_route $uri;
    rewrite ^ %s break;
    proxy_ssl_server_name on;
    proxy_set_header X-Kyuu-Decoy-Route $kyuu_decoy_route;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header User-Agent $http_user_agent;
%s    proxy_pass %s;
}
`, pattern, callbackPath, extra, origin)
}

// renderTraefikSnippet rewrites decoy routes to the callback path. Traefik keeps the original path in
// X-Replaced-Path and sets X-Real-Ip itself; the headers middleware drops any client-sent X-Kyuu-Client-IP.
func renderTraefikSnippet(routes []string, origin, callbackPath, routeKey string) string {
	matchers := make([]string, 0, len(routes))
	for _, r := range routes {
		matchers = append(matchers, fmt.Sprintf("Path(`%s`)", r))
	}
	headerMiddleware, headerRef := "", ""
	if routeKey != "" {
		headerRef = "        - kyuu-decoy-headers\n"
		headerMiddleware = fmt.Sprintf("    kyuu-decoy-headers:\n      headers:\n        customRequestHeaders:\n          %s: \"%s\"\n          %s: \"\"\n", routeKeyHeader, routeKey, routeClientIPHeader)
	}
	return fmt.Sprintf(`# KYUU external recon decoy routes (passive forwarding only, recon digest)
http:
  routers:
    kyuu-decoy-routes:
      rule: "%s"
      priority: 500
      middlewares:
        - kyuu-decoy-rewrite
%s      service: kyuu-decoy-callback
  middlewares:
    kyuu-decoy-rewrite:
      replacePathRegex:
        regex: "^/.*"
        replacement: "%s"
%s  services:
    kyuu-decoy-callback:
      loadBalancer:
        passHostHeader: false
        servers:
          - url: "%s"
`, strings.Join(matchers, " || "), headerRef, callbackPath, headerMiddleware, origin)
}

// AWSCanaryPlugin places an AWS key that nobody uses. CloudTrail reports a use of it through an EventBridge
// rule in a dedicated account (mode cloudtrail), or a self-hosted Thinkst Canarytokens does (mode thinkst). The
// latter can also place a host name and report who looks it up. The key has to exist first: Issue says for
// which IAM user or token to create it.
type AWSCanaryPlugin struct{}

func (AWSCanaryPlugin) ID() string          { return PluginIDAWSCanary }
func (AWSCanaryPlugin) Tier() core.TrapTier { return core.TrapTierInternal }

func (p AWSCanaryPlugin) Issue(spec core.TrapSpec) (core.IssuedTrap, []core.TrapBundleFile, error) {
	baseURL, err := validateCallbackBaseURL(spec.CallbackURL)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}

	mode := strings.ToLower(strings.TrimSpace(spec.Params["mode"]))
	if mode == "" {
		if strings.TrimSpace(spec.Params["thinkst_url"]) != "" || strings.TrimSpace(spec.Params["canary_kind"]) == "dns" {
			mode = "thinkst"
		} else {
			mode = "cloudtrail"
		}
	}
	if mode != "cloudtrail" && mode != "thinkst" {
		return core.IssuedTrap{}, nil, fmt.Errorf("traps: unsupported aws_canary mode %q (want cloudtrail or thinkst)", mode)
	}

	canaryKind := strings.ToLower(strings.TrimSpace(spec.Params["canary_kind"]))
	if canaryKind == "" {
		canaryKind = "aws_keys"
	}
	if canaryKind == "dns" && mode != "thinkst" {
		return core.IssuedTrap{}, nil, errors.New("traps: DNS canaries require mode=thinkst with self-hosted authoritative DNS")
	}

	platform, err := normalizeTrapPlatform(spec.Platform)
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}
	location := strings.TrimSpace(spec.Location)
	if location == "" {
		switch {
		case platform == core.PlatformWindows && canaryKind == "dns":
			location = joinWindowsPath(windowsDefaultAppDir, "internal-endpoints.conf")
		case platform == core.PlatformWindows:
			location = joinWindowsPath(windowsDefaultAppDir, `.aws\credentials.bak`)
		case canaryKind == "dns":
			location = "/opt/app/internal-endpoints.conf"
		default:
			location = "/opt/app/.aws/credentials.bak"
		}
	}
	if err := validatePlatformTargetPath(platform, location); err != nil {
		return core.IssuedTrap{}, nil, err
	}

	tokenID, err := resolveOrGenerateTokenID(spec.Params, "aws")
	if err != nil {
		return core.IssuedTrap{}, nil, err
	}

	subPath := "aws"
	if mode == "thinkst" {
		subPath = "thinkst"
	}
	endpointURL := buildCallbackURL(baseURL, subPath, tokenID)
	defangedURL := core.DefangURL(endpointURL)
	host, targetID := resolveSpecHostAndTarget(spec)
	iamUser := fmt.Sprintf("backup-sync-%s", tokenID)

	meta := map[string]string{
		"decoy_kind":        "aws_canary",
		"adapter_mode":      mode,
		"canary_kind":       canaryKind,
		"iam_user":          iamUser,
		"endpoint_defanged": defangedURL,
	}
	if thinkstBase := strings.TrimSpace(spec.Params["thinkst_url"]); mode == "thinkst" && thinkstBase != "" {
		meta["thinkst_defanged"] = core.DefangURL(thinkstBase)
	}

	// The file holds nothing that is still to be filled in, and nothing about its purpose.
	var content string
	if canaryKind == "dns" {
		domain := strings.TrimPrefix(strings.TrimSpace(spec.Params["dns_domain"]), ".")
		if domain == "" {
			return core.IssuedTrap{}, nil, errors.New("traps: dns_domain is required: the domain whose lookups the Canarytokens server reports")
		}
		fqdn := tokenID + "." + domain
		meta["dns_token_fqdn"] = strings.ReplaceAll(fqdn, ".", "[.]")
		content = fmt.Sprintf(`# Internal archive Vault & RDS failover resolver target
ARCHIVE_DB_PRIMARY_HOST=%s
ARCHIVE_DB_PORT=5432
`, fqdn)
	} else {
		keyID, secret := strings.TrimSpace(spec.Params["access_key_id"]), strings.TrimSpace(spec.Params["secret_access_key"])
		if keyID == "" || secret == "" || strings.TrimSpace(spec.Params["token_id"]) == "" {
			first := fmt.Sprintf("create the IAM user %s without permissions and an access key for it", iamUser)
			if mode == "thinkst" {
				first = fmt.Sprintf("create an AWS key token with the webhook %s", defangedURL)
			}
			return core.IssuedTrap{}, nil, fmt.Errorf("traps: %s, then set token_id=%s, access_key_id, and secret_access_key", first, tokenID)
		}
		region := paramOrDefault(spec.Params, "aws_region", "us-east-1")
		content = fmt.Sprintf("[%s]\nregion = %s\naws_access_key_id = %s\naws_secret_access_key = %s\n",
			paramOrDefault(spec.Params, "aws_profile", "prod-archive"), region, keyID, secret)
		if mode == "cloudtrail" {
			meta["aws_region"] = region
			// The operator sends the events that match to an API destination with the callback address.
			meta["eventbridge_pattern"] = fmt.Sprintf(`{"detail-type":["AWS API Call via CloudTrail"],"detail":{"userIdentity":{"userName":[%q]}}}`, iamUser)
		}
	}
	files := []core.TrapBundleFile{{Path: location, Mode: "0600", Content: content}}

	now := time.Now().UTC()
	issued := core.IssuedTrap{
		ID:             buildTrapID(p.ID(), host, location, tokenID),
		TokenID:        tokenID,
		PluginID:       p.ID(),
		Tier:           p.Tier(),
		TargetID:       targetID,
		Host:           host,
		Location:       location,
		CallbackURL:    endpointURL,
		DefangedURL:    defangedURL,
		CredentialHint: iamUser,
		Active:         true,
		Metadata:       defangMetadataMap(meta),
		CreatedAt:      now,
	}
	return issued, files, nil
}

func (p AWSCanaryPlugin) ParseTrigger(rawPayload []byte, headers map[string]string) (*core.TrapTriggerEvent, error) {
	if ev, ok, err := parseThinkstWebhookPayload(rawPayload, headers); ok || err != nil {
		return ev, err
	}
	if ev, ok, err := parseCloudTrailEventPayload(rawPayload, headers); ok || err != nil {
		return ev, err
	}
	return parseGenericPluginTrigger(core.TrapTierInternal, rawPayload, headers)
}

// --- Shared payload parsers for Worker, Thinkst Canarytokens (DNS & AWS), and CloudTrail ---

type workerWebhookPayload struct {
	SchemaVersion string `json:"schema_version"`
	EventID       string `json:"event_id"`
	Timestamp     string `json:"timestamp"`
	Tier          string `json:"tier"`
	DecoyKind     string `json:"decoy_kind"`
	DecoyID       string `json:"decoy_id"`
	SelfTest      bool   `json:"self_test"`
	Source        struct {
		IP             string `json:"ip"`
		ASN            *int   `json:"asn"`
		ASOrganization string `json:"as_organization"`
		Country        string `json:"country"`
		Region         string `json:"region"`
		Colo           string `json:"colo"`
	} `json:"source"`
	UserAgent      string `json:"user_agent"`
	CredentialUsed *struct {
		Prefix string `json:"prefix"`
		SHA256 string `json:"sha256"`
		Source string `json:"source"`
	} `json:"credential_used"`
	RequestSummary *struct {
		Method      string   `json:"method"`
		Path        string   `json:"path"`
		Host        string   `json:"host"`
		QueryKeys   []string `json:"query_keys"`
		ContentType string   `json:"content_type"`
		BodyBytes   int      `json:"body_bytes"`
		BodyPreview string   `json:"body_preview"`
	} `json:"request_summary"`
}

func isWorkerWebhookJSON(raw []byte) bool {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	_, hasSchema := probe["schema_version"]
	_, hasDecoyKind := probe["decoy_kind"]
	_, hasSource := probe["source"]
	return hasSchema && (hasDecoyKind || hasSource)
}

func parseWorkerWebhookPayload(defaultTier core.TrapTier, raw []byte, headers map[string]string) (*core.TrapTriggerEvent, error) {
	var wp workerWebhookPayload
	if err := json.Unmarshal(raw, &wp); err != nil {
		return nil, fmt.Errorf("traps: invalid worker webhook JSON: %w", err)
	}

	tier := defaultTier
	switch core.TrapTier(strings.ToLower(strings.TrimSpace(wp.Tier))) {
	case core.TrapTierInternal:
		tier = core.TrapTierInternal
	case core.TrapTierExternal:
		tier = core.TrapTierExternal
	}

	triggeredAt := time.Now().UTC()
	if strings.TrimSpace(wp.Timestamp) != "" {
		if ts, err := time.Parse(time.RFC3339Nano, wp.Timestamp); err == nil {
			triggeredAt = ts.UTC()
		} else if ts, err := time.Parse(time.RFC3339, wp.Timestamp); err == nil {
			triggeredAt = ts.UTC()
		}
	}

	asnStr := "Unknown"
	if wp.Source.ASN != nil && *wp.Source.ASN > 0 {
		org := strings.TrimSpace(wp.Source.ASOrganization)
		if org != "" && !strings.EqualFold(org, "Unknown") {
			asnStr = fmt.Sprintf("AS%d %s", *wp.Source.ASN, org)
		} else {
			asnStr = fmt.Sprintf("AS%d", *wp.Source.ASN)
		}
	} else if org := strings.TrimSpace(wp.Source.ASOrganization); org != "" && !strings.EqualFold(org, "Unknown") {
		asnStr = org
	}

	credSummary := ""
	if wp.CredentialUsed != nil {
		shortSHA := wp.CredentialUsed.SHA256
		if len(shortSHA) > 16 {
			shortSHA = shortSHA[:16]
		}
		if wp.CredentialUsed.Prefix != "" && shortSHA != "" {
			credSummary = fmt.Sprintf("%s... (sha256:%s)", wp.CredentialUsed.Prefix, shortSHA)
		} else if shortSHA != "" {
			credSummary = "sha256:" + shortSHA
		} else {
			credSummary = wp.CredentialUsed.Prefix
		}
	}

	routePath := ""
	reqSummary := ""
	if wp.RequestSummary != nil {
		routePath = wp.RequestSummary.Path
		if strings.HasPrefix(wp.DecoyID, "route:") {
			routePath = strings.TrimPrefix(wp.DecoyID, "route:")
		}
		reqSummary = fmt.Sprintf("%s %s", wp.RequestSummary.Method, wp.RequestSummary.Path)
		if len(wp.RequestSummary.QueryKeys) > 0 {
			reqSummary += " ?" + strings.Join(wp.RequestSummary.QueryKeys, ",")
		}
		if wp.RequestSummary.BodyBytes > 0 {
			reqSummary += fmt.Sprintf(" (%dB)", wp.RequestSummary.BodyBytes)
			if wp.RequestSummary.BodyPreview != "" {
				reqSummary += " " + wp.RequestSummary.BodyPreview
			}
		}
	}

	tokenID := strings.TrimSpace(wp.DecoyID)
	if strings.HasPrefix(tokenID, "route:") && wp.RequestSummary != nil {
		if extracted := extractTokenFromPath(wp.RequestSummary.Path); extracted != "" {
			tokenID = extracted
		}
	}

	pubScanner := IsPublicSecretScanner(wp.UserAgent, asnStr, headers)
	ev := &core.TrapTriggerEvent{
		ID:             core.SanitizeUntrustedText(wp.EventID, 64),
		TokenID:        core.SanitizeUntrustedText(tokenID, 96),
		Tier:           tier,
		SourceIP:       nonEmptyOrUnknown(core.SanitizeUntrustedText(wp.Source.IP, 64)),
		ASN:            nonEmptyOrUnknown(core.SanitizeUntrustedText(asnStr, 128)),
		Country:        nonEmptyOrUnknown(core.SanitizeUntrustedText(wp.Source.Country, 32)),
		UserAgent:      nonEmptyOrUnknown(core.SanitizeUntrustedText(wp.UserAgent, 256)),
		CredentialUsed: core.SanitizeUntrustedText(credSummary, 128),
		RoutePath:      core.SanitizeUntrustedText(routePath, 256),
		RequestSummary: core.SanitizeUntrustedText(defangAnyEmbeddedURLs(reqSummary), 256),
		SelfTest:       wp.SelfTest,
		PublicScanner:  pubScanner,
		Headers:        sanitizeHeaderMap(headers),
		TriggeredAt:    triggeredAt,
	}
	ev.Kind = classifyEventKind(ev.Tier, ev.SelfTest, ev.PublicScanner)
	if ev.ID == "" {
		ev.ID = newEventID(ev.TokenID, ev.SourceIP, ev.TriggeredAt)
	}
	return ev, nil
}

type thinkstWebhookPayload struct {
	Channel        string `json:"channel"`
	TokenType      string `json:"token_type"`
	Token          string `json:"token"`
	Memo           string `json:"memo"`
	ManageURL      string `json:"manage_url"`
	SrcIP          string `json:"src_ip"`
	UserAgent      string `json:"useragent"`
	Time           string `json:"time"`
	AdditionalData struct {
		SrcIP         string            `json:"src_ip"`
		UserAgent     string            `json:"useragent"`
		Hostname      string            `json:"hostname"`
		AWSKeyLogData map[string]string `json:"aws_key_log_data"`
	} `json:"additional_data"`
}

func parseThinkstWebhookPayload(raw []byte, headers map[string]string) (*core.TrapTriggerEvent, bool, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, false, nil
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, false, nil
	}
	_, hasTokenType := probe["token_type"]
	_, hasManageURL := probe["manage_url"]
	_, hasMemo := probe["memo"]
	if !hasTokenType && !hasManageURL && !(hasMemo && probe["additional_data"] != nil) {
		return nil, false, nil
	}

	var tp thinkstWebhookPayload
	if err := json.Unmarshal(raw, &tp); err != nil {
		return nil, true, fmt.Errorf("traps: invalid thinkst canarytoken payload: %w", err)
	}

	srcIP := strings.TrimSpace(tp.SrcIP)
	if srcIP == "" {
		srcIP = strings.TrimSpace(tp.AdditionalData.SrcIP)
	}
	ua := strings.TrimSpace(tp.UserAgent)
	if ua == "" {
		ua = strings.TrimSpace(tp.AdditionalData.UserAgent)
	}
	if ua == "" && len(tp.AdditionalData.AWSKeyLogData) > 0 {
		ua = tp.AdditionalData.AWSKeyLogData["useragent"]
	}

	tokenID := extractEmbeddedTokenID(tp.Token)
	if tokenID == "" {
		tokenID = extractEmbeddedTokenID(tp.Memo)
	}
	if tokenID == "" && tp.AdditionalData.Hostname != "" {
		if idx := strings.IndexByte(tp.AdditionalData.Hostname, '.'); idx > 0 {
			tokenID = tp.AdditionalData.Hostname[:idx]
		}
	}
	if tokenID == "" {
		tokenID = firstNonEmpty(strings.TrimSpace(tp.Token), strings.TrimSpace(tp.Memo), "thinkst_unknown")
	}

	tokenKind := strings.ToLower(strings.TrimSpace(tp.TokenType))
	if tokenKind == "" {
		if tp.AdditionalData.Hostname != "" {
			tokenKind = "dns"
		} else {
			tokenKind = "aws_keys"
		}
	}

	var summary string
	var credUsed string
	if tokenKind == "dns" {
		fqdn := strings.ReplaceAll(tp.AdditionalData.Hostname, ".", "[.]")
		summary = fmt.Sprintf("DNS query %s", nonEmptyOrUnknown(fqdn))
		credUsed = "dns_canarytoken:" + tokenID
		if ua == "" {
			ua = "DNS resolver"
		}
	} else {
		eventName := tp.AdditionalData.AWSKeyLogData["eventName"]
		if eventName == "" {
			eventName = "AWS API call"
		}
		accessKey := tp.AdditionalData.AWSKeyLogData["accessKeyId"]
		if accessKey != "" {
			credUsed = fmt.Sprintf("aws_key:%s (sha256:%s)", accessKey[:minInt(len(accessKey), 10)], sha256HexString(accessKey)[:16])
		} else {
			credUsed = "aws_canarytoken:" + tokenID
		}
		summary = fmt.Sprintf("Thinkst %s · %s", tokenKind, eventName)
	}

	triggeredAt := time.Now().UTC()
	if strings.TrimSpace(tp.Time) != "" {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05 (UTC)", "2006-01-02 15:04:05"} {
			if ts, err := time.Parse(layout, strings.TrimSpace(tp.Time)); err == nil {
				triggeredAt = ts.UTC()
				break
			}
		}
	}

	pubScanner := IsPublicSecretScanner(ua, "", headers)
	ev := &core.TrapTriggerEvent{
		TokenID:        core.SanitizeUntrustedText(tokenID, 96),
		Tier:           core.TrapTierInternal,
		SourceIP:       nonEmptyOrUnknown(core.SanitizeUntrustedText(srcIP, 64)),
		SourceVerified: tokenKind != "dns", // a DNS token reports the resolver, not the caller
		ASN:            "Unknown",
		Country:        "Unknown",
		UserAgent:      nonEmptyOrUnknown(core.SanitizeUntrustedText(ua, 256)),
		CredentialUsed: core.SanitizeUntrustedText(credUsed, 128),
		RequestSummary: core.SanitizeUntrustedText(defangAnyEmbeddedURLs(summary), 256),
		PublicScanner:  pubScanner,
		Headers:        sanitizeHeaderMap(headers),
		TriggeredAt:    triggeredAt,
	}
	ev.Kind = classifyEventKind(ev.Tier, ev.SelfTest, ev.PublicScanner)
	ev.ID = newEventID(ev.TokenID, ev.SourceIP, ev.TriggeredAt)
	return ev, true, nil
}

type cloudTrailEventPayload struct {
	ID         string `json:"id"`
	DetailType string `json:"detail-type"`
	Time       string `json:"time"`
	Region     string `json:"region"`
	Detail     struct {
		EventTime       string `json:"eventTime"`
		EventSource     string `json:"eventSource"`
		EventName       string `json:"eventName"`
		SourceIPAddress string `json:"sourceIPAddress"`
		UserAgent       string `json:"userAgent"`
		UserIdentity    struct {
			UserName    string `json:"userName"`
			AccessKeyID string `json:"accessKeyId"`
			ARN         string `json:"arn"`
		} `json:"userIdentity"`
	} `json:"detail"`
}

func parseCloudTrailEventPayload(raw []byte, headers map[string]string) (*core.TrapTriggerEvent, bool, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, false, nil
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, false, nil
	}
	if _, ok := probe["detail-type"]; !ok {
		return nil, false, nil
	}
	var ct cloudTrailEventPayload
	if err := json.Unmarshal(raw, &ct); err != nil {
		return nil, true, fmt.Errorf("traps: invalid cloudtrail event payload: %w", err)
	}
	if !strings.Contains(strings.ToLower(ct.DetailType), "cloudtrail") && ct.Detail.EventName == "" {
		return nil, false, nil
	}

	tokenID := extractEmbeddedTokenID(ct.Detail.UserIdentity.UserName)
	if tokenID == "" {
		tokenID = extractEmbeddedTokenID(ct.Detail.UserIdentity.ARN)
	}
	if tokenID == "" {
		tokenID = firstNonEmpty(ct.Detail.UserIdentity.UserName, "aws_cloudtrail")
	}

	triggeredAt := time.Now().UTC()
	for _, rawTS := range []string{ct.Detail.EventTime, ct.Time} {
		if ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rawTS)); err == nil {
			triggeredAt = ts.UTC()
			break
		}
	}

	credUsed := ct.Detail.UserIdentity.UserName
	if ak := strings.TrimSpace(ct.Detail.UserIdentity.AccessKeyID); ak != "" {
		credUsed = fmt.Sprintf("%s (sha256:%s)", ak[:minInt(len(ak), 10)], sha256HexString(ak)[:16])
	}
	reqSummary := fmt.Sprintf("CloudTrail %s:%s", ct.Detail.EventSource, ct.Detail.EventName)

	pubScanner := IsPublicSecretScanner(ct.Detail.UserAgent, "", headers)
	ev := &core.TrapTriggerEvent{
		ID:             core.SanitizeUntrustedText(ct.ID, 64),
		TokenID:        core.SanitizeUntrustedText(tokenID, 96),
		Tier:           core.TrapTierInternal,
		SourceIP:       nonEmptyOrUnknown(core.SanitizeUntrustedText(ct.Detail.SourceIPAddress, 64)),
		SourceVerified: true,
		ASN:            "Unknown",
		Country:        nonEmptyOrUnknown(core.SanitizeUntrustedText(ct.Region, 32)),
		UserAgent:      nonEmptyOrUnknown(core.SanitizeUntrustedText(ct.Detail.UserAgent, 256)),
		CredentialUsed: core.SanitizeUntrustedText(credUsed, 128),
		RequestSummary: core.SanitizeUntrustedText(reqSummary, 256),
		PublicScanner:  pubScanner,
		Headers:        sanitizeHeaderMap(headers),
		TriggeredAt:    triggeredAt,
	}
	ev.Kind = classifyEventKind(ev.Tier, ev.SelfTest, ev.PublicScanner)
	if ev.ID == "" {
		ev.ID = newEventID(ev.TokenID, ev.SourceIP, ev.TriggeredAt)
	}
	return ev, true, nil
}

func parseGenericPluginTrigger(defaultTier core.TrapTier, raw []byte, headers map[string]string) (*core.TrapTriggerEvent, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" && isWorkerWebhookJSON(raw) {
		return parseWorkerWebhookPayload(defaultTier, raw, headers)
	}
	var generic core.TrapTriggerEvent
	if trimmed != "" && strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(raw, &generic); err == nil && (generic.TokenID != "" || generic.SourceIP != "" || generic.RoutePath != "") {
			if generic.Tier == "" {
				generic.Tier = defaultTier
			}
			if generic.TriggeredAt.IsZero() {
				generic.TriggeredAt = time.Now().UTC()
			}
			generic.SourceIP = nonEmptyOrUnknown(core.SanitizeUntrustedText(generic.SourceIP, 64))
			generic.SourceVerified = false
			generic.ASN = nonEmptyOrUnknown(core.SanitizeUntrustedText(generic.ASN, 128))
			generic.Country = nonEmptyOrUnknown(core.SanitizeUntrustedText(generic.Country, 32))
			generic.UserAgent = nonEmptyOrUnknown(core.SanitizeUntrustedText(generic.UserAgent, 256))
			generic.CredentialUsed = core.SanitizeUntrustedText(generic.CredentialUsed, 128)
			generic.RoutePath = core.SanitizeUntrustedText(generic.RoutePath, 256)
			generic.RequestSummary = core.SanitizeUntrustedText(defangAnyEmbeddedURLs(generic.RequestSummary), 256)
			if IsPublicSecretScanner(generic.UserAgent, generic.ASN, headers) {
				generic.PublicScanner = true
			}
			generic.Kind = classifyEventKind(generic.Tier, generic.SelfTest, generic.PublicScanner)
			if generic.ID == "" {
				generic.ID = newEventID(generic.TokenID, generic.SourceIP, generic.TriggeredAt)
			}
			return &generic, nil
		}
	}

	ua := headerLookup(headers, "User-Agent")
	srcIP := firstNonEmpty(headerLookup(headers, "CF-Connecting-IP"), headerLookup(headers, "X-Real-IP"), "Unknown")
	route := headerLookup(headers, "X-Kyuu-Decoy-Route")
	tokenID := headerLookup(headers, "X-Kyuu-Token-ID")
	pubScanner := IsPublicSecretScanner(ua, "", headers)
	now := time.Now().UTC()

	ev := &core.TrapTriggerEvent{
		TokenID:        core.SanitizeUntrustedText(tokenID, 96),
		Tier:           defaultTier,
		SourceIP:       nonEmptyOrUnknown(core.SanitizeUntrustedText(srcIP, 64)),
		ASN:            "Unknown",
		Country:        "Unknown",
		UserAgent:      nonEmptyOrUnknown(core.SanitizeUntrustedText(ua, 256)),
		RoutePath:      core.SanitizeUntrustedText(route, 256),
		RequestSummary: core.SanitizeUntrustedText(defangAnyEmbeddedURLs(trimmed), 256),
		PublicScanner:  pubScanner,
		Headers:        sanitizeHeaderMap(headers),
		TriggeredAt:    now,
	}
	ev.Kind = classifyEventKind(ev.Tier, ev.SelfTest, ev.PublicScanner)
	ev.ID = newEventID(ev.TokenID, ev.SourceIP, now)
	return ev, nil
}

// --- Helpers ---

var tokenIDExtractRe = regexp.MustCompile(`\b(?:tok|doc|ext|aws)_[0-9a-f]{12,48}\b`)
var safeTokenIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{4,80}$`)
var embeddedURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

func extractEmbeddedTokenID(s string) string {
	return tokenIDExtractRe.FindString(s)
}

func extractTokenFromPath(urlPath string) string {
	if rest, ok := CutCallbackPath(urlPath); ok {
		if segments := strings.Split(rest, "/"); len(segments) >= 2 && segments[1] != "" {
			return segments[1]
		}
	}
	return extractEmbeddedTokenID(urlPath)
}

func validateCallbackBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("traps: callback_url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("traps: invalid callback_url %q (must be http or https URL)", raw)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// Decoys call <callback address>/relay/<kind>/<token>. The path is written into files an intruder reads, so it
// does not say what it is. Decoys of v0.7.1 and before call /canary/<kind>/<token>.
const (
	callbackPrefix    = "/relay/"
	oldCallbackPrefix = "/canary/"
)

// CallbackPath is the path a decoy of the kind internal, doc, external, aws, or thinkst calls.
func CallbackPath(kind, tokenID string) string {
	return callbackPrefix + kind + "/" + tokenID
}

// CutCallbackPath returns what follows /relay/ or /canary/ in a path or an address: <kind>/<token>, and what the
// caller added. The callback address may have a path of its own in front. It returns false without either.
func CutCallbackPath(urlPath string) (string, bool) {
	for _, prefix := range []string{callbackPrefix, oldCallbackPrefix} {
		if _, rest, ok := strings.Cut("/"+strings.TrimLeft(urlPath, "/"), prefix); ok {
			return rest, true
		}
	}
	return "", false
}

var telltaleRe = regexp.MustCompile(`(?i)canary|decoy|honey|trap|kyuu`)

// Telltale returns the word of a callback address that tells whoever reads a decoy what it is, or "".
func Telltale(callbackURL string) string {
	return telltaleRe.FindString(callbackURL)
}

func buildCallbackURL(baseURL, kind, tokenID string) string {
	if strings.Contains(baseURL, callbackPrefix+kind+"/") || strings.Contains(baseURL, oldCallbackPrefix+kind+"/") {
		return baseURL
	}
	return strings.TrimRight(baseURL, "/") + CallbackPath(kind, tokenID)
}

// validateTargetFilePath accepts an absolute POSIX path in canonical form (path.Clean leaves it unchanged).
// A non-canonical path is refused rather than cleaned: the path is written into the deploy scripts, the
// bundle's files/ and diff, the trap record, and the ledger as given, and cleaning "dir/.." lexically can
// name another file than the shell resolves when dir is a symlink.
func validateTargetFilePath(p string) error {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return fmt.Errorf("traps: target path %q must be an absolute path", p)
	}
	if strings.ContainsAny(trimmed, "\x00\r\n`$;|&<>") {
		return fmt.Errorf("traps: target path %q contains unsafe shell metacharacters", p)
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "/" || cleaned == "/etc/passwd" || cleaned == "/etc/shadow" || cleaned == "/etc/sudoers" {
		return fmt.Errorf("traps: refusing to target critical system file %q", p)
	}
	if cleaned != p {
		return fmt.Errorf("traps: target path %q is not canonical (%q)", p, cleaned)
	}
	return nil
}

func parseDecoyRoutes(spec core.TrapSpec) []string {
	raw := strings.TrimSpace(spec.Params["routes"])
	if raw == "" && strings.Contains(spec.Location, "/") {
		// Only treat spec.Location as routes if it doesn't look like a proxy config file path on disk.
		lower := strings.ToLower(spec.Location)
		if !strings.HasSuffix(lower, ".conf") && !strings.HasSuffix(lower, ".caddy") && !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
			raw = spec.Location
		}
	}
	if raw == "" {
		return DefaultProxyDecoyRoutes()
	}
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		r := strings.TrimSpace(part)
		if r == "" {
			continue
		}
		if !strings.HasPrefix(r, "/") {
			r = "/" + r
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return DefaultProxyDecoyRoutes()
	}
	return out
}

func validateDecoyRoutes(routes []string) error {
	for _, r := range routes {
		if r == "/" {
			return errors.New("traps: root path '/' cannot be used as a decoy route")
		}
		if strings.ContainsAny(r, " \t\r\n\"'`\\{};") {
			return fmt.Errorf("traps: decoy route %q contains invalid characters", r)
		}
	}
	return nil
}

func resolveOrGenerateTokenID(params map[string]string, prefix string) (string, error) {
	if params != nil {
		if custom := strings.TrimSpace(params["token_id"]); custom != "" {
			if !safeTokenIDRe.MatchString(custom) {
				return "", fmt.Errorf("traps: invalid custom token_id %q", custom)
			}
			return custom, nil
		}
	}
	rnd, err := randomHex(12)
	if err != nil {
		return "", err
	}
	return prefix + "_" + rnd, nil
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("traps: crypto/rand read: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func buildTrapID(pluginID, host, location, tokenID string) string {
	return "trap_" + core.ComputeFingerprint(pluginID, host+":"+location, tokenID)[:16]
}

func newEventID(tokenID, sourceIP string, ts time.Time) string {
	if rnd, err := randomHex(8); err == nil {
		return "ev_" + rnd
	}
	return "ev_" + core.ComputeFingerprint(tokenID, sourceIP, ts.UTC().Format(time.RFC3339Nano))[:16]
}

func resolveSpecHostAndTarget(spec core.TrapSpec) (host, targetID string) {
	host = strings.TrimSpace(spec.Host)
	targetID = strings.TrimSpace(spec.TargetID)
	if host == "" {
		host = targetID
	}
	if targetID == "" {
		targetID = host
	}
	return host, targetID
}

func defangAnyEmbeddedURLs(s string) string {
	return protocolURIRe.ReplaceAllStringFunc(embeddedURLRe.ReplaceAllStringFunc(s, core.DefangURL), defangProtocolURI)
}

func defangMetadataMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = defangAnyEmbeddedURLs(v)
	}
	return out
}

func paramOrDefault(params map[string]string, key, fallback string) string {
	if params != nil {
		if v := strings.TrimSpace(params[key]); v != "" {
			return v
		}
	}
	return fallback
}

func classifyEventKind(tier core.TrapTier, selfTest, publicScanner bool) core.TrapEventKind {
	switch {
	case selfTest:
		return core.TrapEventSelfTest
	case publicScanner:
		return core.TrapEventPublicLeak
	case tier == core.TrapTierInternal:
		return core.TrapEventIntrusion
	default:
		return core.TrapEventRecon
	}
}

func headerLookup(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func sanitizeHeaderMap(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		lower := strings.ToLower(strings.TrimSpace(k))
		if lower == "authorization" || lower == "x-api-key" || lower == "cookie" || strings.Contains(lower, "signature") || strings.Contains(lower, "token") {
			continue
		}
		// Presented LLM keys, proxy credentials, and the per-trap route key are never stored.
		if lower == "api-key" || lower == "x-litellm-api-key" || lower == "proxy-authorization" || lower == strings.ToLower(routeKeyHeader) {
			continue
		}
		out[core.SanitizeUntrustedText(k, 64)] = core.SanitizeUntrustedText(v, 256)
	}
	return out
}

func nonEmptyOrUnknown(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "Unknown"
	}
	return trimmed
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
