package remediation

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Template IDs for KYUU v0.1 deterministic remediation library.
const (
	TemplateZT02ClosePort               = "ZT-02/close-port"
	TemplateZT02CloseRoute              = "ZT-02/close-route"
	TemplateZT02SSHRestrictTailscale    = "ZT-02/ssh-restrict-tailscale"
	TemplateZT02SSHKeysOnly             = "ZT-02/ssh-keys-only"
	TemplateZT02AIServiceSettings       = "ZT-02/ai-service-settings"
	TemplateZT06ContainerLeastPrivilege = "ZT-06/container-least-privilege"
	TemplateZT01ComposeSecretRotate     = "ZT-01/compose-secret-rotate"
	TemplateZT01EnvTokenRotate          = "ZT-01/env-token-rotate"
	TemplateZT01SecretOnWebsite         = "ZT-01/secret-on-website"
	TemplateZT01DefaultPassword         = "ZT-01/default-password"
	TemplateZT01SecretInCode            = "ZT-01/secret-in-code"
	TemplateID01RemoveOrphanSSHKey      = "ID-01/remove-orphan-ssh-key"
	TemplateID02RevokeNopasswdSudo      = "ID-02/revoke-nopasswd-sudo"
	TemplateID03DisableLegacyAccount    = "ID-03/disable-legacy-account"
	TemplateWindowsFirewallOn           = "WIN-02/enable-firewall-profile"
	TemplateWindowsRDPNLA               = "WIN-05/require-rdp-nla"
	TemplateWindowsSMB1Off              = "WIN-06/disable-smb1"
	TemplateWindowsDefenderOn           = "WIN-07/enable-defender-realtime"
	TemplateWindowsAutostart            = "WIN-08/restrict-autostart-acl"
	TemplateNDAY01UpgradePackage        = "NDAY-01/upgrade-package"
	TemplateNDAY02UpgradeDependency     = "NDAY-02/upgrade-dependency"
	TemplateProxyRejectBareIPTLS        = "PROXY-01/nginx-ssl-reject-handshake"
	TemplateProxyHideVersion            = "PROXY-02/hide-version"
	TemplateProxyVisitorAddress         = "PROXY-03/visitor-address"
	TemplateProxyRefuseScripts          = "PROXY-04/refuse-scripts-in-uploads"
	TemplateReconHideMetadata           = "RECON-01/hide-api-description"
	TemplateReconRemoveSourceMaps       = "RECON-02/remove-public-source-maps"
	TemplateReconRotateBundleKey        = "RECON-03/rotate-bundle-key"
	TemplateReconRestrictPublicKey      = "RECON-04/restrict-public-key"
	TemplateReconCleanRuntimeConfig     = "RECON-05/clean-runtime-config"
	TemplateReconDisableDebugErrors     = "RECON-06/disable-debug-errors"
	TemplateReconReviewAPIDisclosure    = "RECON-07/review-api-disclosure"
	TemplateZT04SegmentNetwork          = "ZT-04/segment-east-west-network"
	TemplateLimitOutbound               = "EGRESS-01/restrict-outbound-allowlist"
	TemplateBlockOutbound               = "EGRESS-02/block-anomalous-egress"
	TemplateReviewTunnelTool            = "EGRESS-03/review-tunnel-or-remote-control-tool"
	TemplateReviewModelAPI              = "EGRESS-04/review-model-api-connection"
	TemplatePublicName                  = "ZT-02/cloudflare-tunnel-access"
	TemplateRouteLogin                  = "ZT-05/add-route-auth-middleware"
	TemplateLoginExpiry                 = "ZT-05/enforce-jwt-apikey-ttl"
	TemplateRequestLimit                = "ZT-05/enable-endpoint-rate-limit"
	TemplateDeletedProgram              = "DFIR-01/capture-and-terminate-volatile-process"
	TemplateShellBelowService           = "DFIR-02/contain-service-shell-breakout"
	TemplatePreloadedLibrary            = "DFIR-03/remove-ld-preload-hook"
	TemplateStartsByItself              = "DFIR-04/quarantine-persistence-artifact"
	TemplateContainerFiles              = "DFIR-05/quarantine-and-rebuild-tampered-container"
	TemplateConnection                  = "DFIR-06/sever-c2-egress-and-quarantine-binary"
	TemplateChatCode                    = "DFIR-07/disable-and-preserve-chat-ui-code"
	TemplateChatFunction                = "DFIR-08/disable-message-executing-function"
	TemplateGatewayKeys                 = "DFIR-09/revoke-unrecognized-gateway-keys"
	TemplateGatewayDatabase             = "DFIR-10/export-db-backed-gateway-state"
	TemplateGatewayRoute                = "DFIR-11/remove-unapproved-model-route"
	TemplateGatewayCallback             = "DFIR-12/remove-callback-and-rotate-credentials"
	TemplateGatewayToolServer           = "DFIR-13/remove-mcp-stdio-server"
	TemplateGatewayCode                 = "DFIR-14/remove-custom-gateway-code"
	TemplateWebScript                   = "DFIR-15/preserve-and-remove-web-script"
	TemplateProbe                       = "DFIR-16/preserve-and-trace-probe-artifact"
	TemplateDatabaseLog                 = "DFIR-17/move-database-log-out-of-web-root"
	TemplateFoundTool                   = "DFIR-18/review-tunnel-or-remote-control-tool"
	TemplateDisguisedProgram            = "DFIR-19/capture-disguised-process"
	TemplateFoundModelAPI               = "DFIR-20/review-model-api-connection"
	TemplatePageScript                  = "DFIR-21/restore-page-from-release"
	TemplateKeepChange                  = "FIX-01/keep-change"
)

type dynamicTemplate struct {
	id     string
	render func(finding core.Finding, params map[string]string) (core.RemediationPlan, error)
}

func (t dynamicTemplate) ID() string { return t.id }

func (t dynamicTemplate) Render(finding core.Finding, params map[string]string) (core.RemediationPlan, error) {
	merged := DefaultParamsForFinding(finding)
	for k, v := range params {
		if strings.TrimSpace(v) != "" {
			merged[k] = v
		}
	}
	sanitized := make(map[string]string, len(merged))
	for k, v := range merged {
		sanitized[k] = sanitizeParam(v)
	}
	return t.render(finding, sanitized)
}

// Windows parameters must be safe inside single-quoted PowerShell strings; a command whose parameter
// does not match is left out and the notes still apply.
var (
	winPathParam = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9 _.()\\-]{1,240}$`)
	winNameParam = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)
)

var (
	containerNameParam = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	composePathParam   = regexp.MustCompile(`^/[A-Za-z0-9_./-]{1,240}$`)
)

func sanitizeParam(val string) string {
	cleaned := core.SanitizeUntrustedText(strings.TrimSpace(val), 256)
	// Strip shell metacharacters that could break out of deterministic arguments.
	replacer := strings.NewReplacer("`", "", "$(", "", ";", "", "|", "", "&", "", "\n", "", "\r", "")
	return replacer.Replace(cleaned)
}

func paramOrDefault(params map[string]string, key, fallback string) string {
	if v := strings.TrimSpace(params[key]); v != "" {
		return v
	}
	return fallback
}

// BuiltinTemplates returns all built-in deterministic RemediationTemplate plugins.
func BuiltinTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		hostTemplate{id: TemplateZT02ClosePort, render: renderClosePort},
		hostTemplate{id: TemplateZT02CloseRoute, render: renderCloseRoute},
		hostTemplate{id: TemplateZT02SSHRestrictTailscale, render: renderSSHTunnelOnly},
		hostTemplate{id: TemplateZT02SSHKeysOnly, render: renderSSHKeysOnly},
		hostTemplate{id: TemplateZT02AIServiceSettings, render: renderAIServiceSettings},
		hostTemplate{id: TemplateZT06ContainerLeastPrivilege, render: renderContainerLeastPrivilege},
		hostTemplate{id: TemplateZT01ComposeSecretRotate, render: renderComposeSecret},
		hostTemplate{id: TemplateZT01EnvTokenRotate, render: renderEnvToken},
		hostTemplate{id: TemplateZT01SecretOnWebsite, render: renderHideFromWebsite},
		hostTemplate{id: TemplateZT01DefaultPassword, render: renderDefaultPassword},
		dynamicTemplate{id: TemplateZT01SecretInCode, render: renderSecretInCode},
		hostTemplate{id: TemplateID01RemoveOrphanSSHKey, render: renderRemoveSSHKey},
		hostTemplate{id: TemplateID02RevokeNopasswdSudo, render: renderAskForPassword},
		hostTemplate{id: TemplateID03DisableLegacyAccount, render: renderDisableAccount},
		hostTemplate{id: TemplateWindowsFirewallOn, render: renderWindowsFirewallOn},
		hostTemplate{id: TemplateWindowsRDPNLA, render: renderWindowsNLA},
		hostTemplate{id: TemplateWindowsSMB1Off, render: renderWindowsSMB1},
		hostTemplate{id: TemplateWindowsDefenderOn, render: renderWindowsDefender},
		hostTemplate{id: TemplateWindowsAutostart, render: renderWindowsAutostart},
		hostTemplate{id: TemplateNDAY01UpgradePackage, render: renderUpgradePackage},
		hostTemplate{id: TemplateNDAY02UpgradeDependency, render: renderUpgradeDependency},
		hostTemplate{id: TemplateProxyRejectBareIPTLS, render: renderRejectBareIPTLS},
		hostTemplate{id: TemplateProxyHideVersion, render: renderHideVersion},
		hostTemplate{id: TemplateProxyVisitorAddress, render: renderVisitorAddress},
		dynamicTemplate{id: TemplateProxyRefuseScripts, render: renderRefuseScripts},
		dynamicTemplate{id: TemplateReconHideMetadata, render: renderPublicDocs},
		dynamicTemplate{id: TemplateReconRemoveSourceMaps, render: renderSourceMaps},
		dynamicTemplate{id: TemplateReconRotateBundleKey, render: renderBundleKey},
		dynamicTemplate{id: TemplateReconRestrictPublicKey, render: renderPublicKeys},
		dynamicTemplate{id: TemplateReconCleanRuntimeConfig, render: renderRuntimeConfig},
		dynamicTemplate{id: TemplateReconDisableDebugErrors, render: renderErrorPage},
		dynamicTemplate{id: TemplateReconReviewAPIDisclosure, render: renderAPIPaths},
		hostTemplate{id: TemplateZT04SegmentNetwork, render: renderSegment},
		dynamicTemplate{id: TemplateLimitOutbound, render: renderLimitOutbound},
		hostTemplate{id: TemplateBlockOutbound, render: renderBlockOutbound},
		dynamicTemplate{id: TemplateReviewTunnelTool, render: renderTunnelTool},
		hostTemplate{id: TemplateReviewModelAPI, render: renderModelAPI},
		dynamicTemplate{id: TemplatePublicName, render: renderPublicName},
		dynamicTemplate{id: TemplateRouteLogin, render: renderRouteLogin},
		dynamicTemplate{id: TemplateLoginExpiry, render: renderLoginExpiry},
		dynamicTemplate{id: TemplateRequestLimit, render: renderRequestLimit},
		hostTemplate{id: TemplateDeletedProgram, render: renderPauseProgram},
		hostTemplate{id: TemplateShellBelowService, render: renderPauseProgram},
		hostTemplate{id: TemplatePreloadedLibrary, render: renderUnloadLibrary},
		hostTemplate{id: TemplateStartsByItself, render: renderRemoveEntry},
		hostTemplate{id: TemplateContainerFiles, render: renderPauseContainer},
		hostTemplate{id: TemplateConnection, render: renderStopConnection},
		dynamicTemplate{id: TemplateChatCode, render: renderChatCode},
		dynamicTemplate{id: TemplateChatFunction, render: renderChatCode},
		dynamicTemplate{id: TemplateGatewayKeys, render: renderGatewayKeys},
		dynamicTemplate{id: TemplateGatewayDatabase, render: renderGatewayDatabase},
		dynamicTemplate{id: TemplateGatewayRoute, render: renderGatewayItem},
		dynamicTemplate{id: TemplateGatewayCallback, render: renderGatewayItem},
		dynamicTemplate{id: TemplateGatewayToolServer, render: renderGatewayItem},
		dynamicTemplate{id: TemplateGatewayCode, render: renderGatewayItem},
		hostTemplate{id: TemplateWebScript, render: renderRemoveScript},
		hostTemplate{id: TemplateProbe, render: renderRemoveProbe},
		dynamicTemplate{id: TemplateDatabaseLog, render: renderDatabaseLog},
		hostTemplate{id: TemplateFoundTool, render: renderFoundTool},
		hostTemplate{id: TemplateDisguisedProgram, render: renderPauseProgram},
		hostTemplate{id: TemplateFoundModelAPI, render: renderFoundModelAPI},
		dynamicTemplate{id: TemplatePageScript, render: renderPageScript},
		hostTemplate{id: TemplateKeepChange, render: renderKeepChange},
	}
}

func parseSafePort(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return fallback
	}
	return n
}

// shellQuote wraps s in single quotes for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// RegisterAll registers all built-in deterministic remediation templates into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("remediation: nil registry")
	}
	for _, tpl := range BuiltinTemplates() {
		if _, exists := reg.RemediationTemplate(tpl.ID()); exists {
			continue
		}
		if err := reg.RegisterRemediationTemplate(tpl); err != nil {
			return err
		}
	}
	return nil
}

// DefaultTemplateIDForFinding selects the deterministic remediation template ID for a finding.
func DefaultTemplateIDForFinding(f core.Finding) string {
	if f.Remediation.TemplateID != "" {
		return f.Remediation.TemplateID
	}
	switch f.RuleID {
	case "zt02.public_database", "zt02.public_management_panel", "network.nonstandard_origin_api_exposed":
		if f.Asset.Type == "proxy_route" {
			return TemplateZT02CloseRoute
		}
		return TemplateZT02ClosePort
	case "zt02.public_ssh":
		return TemplateZT02SSHRestrictTailscale
	case "zt02.ssh_password_login":
		return TemplateZT02SSHKeysOnly
	case "zt06.container_privileged_and_docker_sock":
		return TemplateZT06ContainerLeastPrivilege
	case "secrets.plaintext_compose_credential":
		return TemplateZT01ComposeSecretRotate
	case "secrets.static_env_token", "secrets.credential_file", "secrets.llm_gateway_key":
		return TemplateZT01EnvTokenRotate
	case "secrets.in_git":
		switch {
		case f.Evidence["in_repository"] == true:
			return TemplateZT01SecretInCode
		case f.Evidence["file_class"] == "compose_file":
			return TemplateZT01ComposeSecretRotate
		}
		return TemplateZT01EnvTokenRotate
	case "secrets.on_website":
		return TemplateZT01SecretOnWebsite
	case "secrets.default_password":
		return TemplateZT01DefaultPassword
	case "secrets.hardcoded_repo_secret", "ci.plaintext_secret":
		return TemplateZT01SecretInCode
	case "identity.orphan_ssh_key_privileged", "identity.orphan_ssh_key":
		return TemplateID01RemoveOrphanSSHKey
	case "identity.nopasswd_sudo_legacy_account":
		return TemplateID02RevokeNopasswdSudo
	case "identity.legacy_account_naming", "identity.stale_account":
		return TemplateID03DisableLegacyAccount
	case "nday.kev_reachable", "nday.vuln_package":
		return TemplateNDAY01UpgradePackage
	case "nday.vuln_dependency":
		return TemplateNDAY02UpgradeDependency
	case "l0.tls_ip_cert_leak", "proxy.missing_ssl_reject_handshake":
		return TemplateProxyRejectBareIPTLS
	case "proxy.version_shown":
		return TemplateProxyHideVersion
	case "proxy.visitors_hidden":
		return TemplateProxyVisitorAddress
	case "proxy.scripts_in_uploads":
		return TemplateProxyRefuseScripts
	default:
		if f.Vuln != nil {
			if f.Asset.Scope == core.AssetScopeRepo {
				return TemplateNDAY02UpgradeDependency
			}
			return TemplateNDAY01UpgradePackage
		}
		return ""
	}
}

// DefaultParamsForFinding extracts deterministic template parameters from a Finding's structured fields.
func DefaultParamsForFinding(f core.Finding) map[string]string {
	params := make(map[string]string)
	for k, v := range f.Remediation.Params {
		params[k] = v
	}

	setIfEmpty := func(k, v string) {
		if params[k] == "" && strings.TrimSpace(v) != "" {
			params[k] = strings.TrimSpace(v)
		}
	}

	if f.Vuln != nil {
		setIfEmpty("package", f.Vuln.Package)
		setIfEmpty("fixed_version", f.Vuln.FixedVersion)
		setIfEmpty("ecosystem", inferManagerOrEcosystem(f))
		setIfEmpty("manager", inferManagerOrEcosystem(f))
	}

	setIfEmpty("username", stringFromEvidence(f.Evidence, "username"))
	if params["username"] == "" && f.Asset.Type == "user" {
		setIfEmpty("username", f.Asset.Name)
	}
	setIfEmpty("sudoers_file", stringFromEvidence(f.Evidence, "sudoers_file"))
	if params["sudoers_file"] == "" && strings.HasPrefix(f.Asset.Location, "/etc/sudoers") {
		setIfEmpty("sudoers_file", f.Asset.Location)
	}

	setIfEmpty("compose_path", stringFromEvidence(f.Evidence, "compose_path"))
	if params["compose_path"] == "" && f.Asset.Type == "compose" {
		setIfEmpty("compose_path", f.Asset.Location)
	}

	setIfEmpty("path", stringFromEvidence(f.Evidence, "path"))
	if params["path"] == "" {
		setIfEmpty("path", stringFromEvidence(f.Evidence, "location"))
	}
	if params["path"] == "" && f.Asset.Location != "" {
		loc := f.Asset.Location
		if idx := strings.LastIndex(loc, ":"); idx > 0 && !strings.Contains(loc[idx+1:], "/") {
			// Strip :line suffix if present.
			allDigits := true
			for _, r := range loc[idx+1:] {
				if r < '0' || r > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				loc = loc[:idx]
			}
		}
		setIfEmpty("path", loc)
	}

	setIfEmpty("platform", stringFromEvidence(f.Evidence, "platform"))
	setIfEmpty("home_user", stringFromEvidence(f.Evidence, "home_user"))

	setIfEmpty("manifest_path", stringFromEvidence(f.Evidence, "manifest_path"))
	if params["manifest_path"] == "" {
		setIfEmpty("manifest_path", params["path"])
	}

	setIfEmpty("key_name", stringFromEvidence(f.Evidence, "key_name"))
	if keys := sliceFromEvidence(f.Evidence, "keys"); len(keys) > 0 {
		setIfEmpty("keys", strings.Join(keys, ", "))
	}

	setIfEmpty("port", stringFromEvidence(f.Evidence, "port"))
	if params["port"] == "" {
		if idx := strings.LastIndex(f.Asset.ID, ":"); idx >= 0 {
			cand := f.Asset.ID[idx+1:]
			if len(cand) > 0 && cand[0] >= '0' && cand[0] <= '9' {
				setIfEmpty("port", cand)
			}
		}
	}
	setIfEmpty("service", stringFromEvidence(f.Evidence, "service"))
	if params["service"] == "" && f.Asset.Name != "" {
		setIfEmpty("service", strings.ToLower(f.Asset.Name))
	}

	return params
}

func inferManagerOrEcosystem(f core.Finding) string {
	if m := stringFromEvidence(f.Evidence, "manager"); m != "" {
		return m
	}
	if eco := stringFromEvidence(f.Evidence, "ecosystem"); eco != "" {
		return eco
	}
	if f.Vuln != nil && f.Vuln.Ecosystem != "" {
		lower := strings.ToLower(f.Vuln.Ecosystem)
		switch {
		case strings.HasPrefix(lower, "debian"), strings.HasPrefix(lower, "ubuntu"):
			return "dpkg"
		case strings.HasPrefix(lower, "alpine"):
			return "apk"
		case strings.HasPrefix(lower, "rocky"), strings.HasPrefix(lower, "rhel"), strings.HasPrefix(lower, "fedora"):
			return "rpm"
		default:
			return lower
		}
	}
	loc := strings.ToLower(f.Asset.Location + " " + f.Asset.ID)
	switch {
	case strings.Contains(loc, "go.mod"):
		return "go"
	case strings.Contains(loc, "package.json"):
		return "npm"
	case strings.Contains(loc, "requirements.txt"):
		return "pypi"
	default:
		return "dpkg"
	}
}

func stringFromEvidence(ev map[string]any, key string) string {
	if len(ev) == 0 {
		return ""
	}
	switch v := ev[key].(type) {
	case string:
		return v
	case int:
		return fmt.Sprintf("%d", v)
	case int64:
		return fmt.Sprintf("%d", v)
	case float64:
		return fmt.Sprintf("%.0f", v)
	default:
		return ""
	}
}

func sliceFromEvidence(ev map[string]any, key string) []string {
	if len(ev) == 0 {
		return nil
	}
	switch v := ev[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// FormatExplanation produces factual, restrained deterministic explanation prose for --no-llm mode
// adhering strictly to deterministic-first and copy rules (zero "!", zero "100%"/"guaranteed").
func FormatExplanation(f core.Finding) string {
	var parts []string

	switch f.RuleID {
	case "identity.orphan_ssh_key_privileged", "identity.orphan_ssh_key":
		user := paramOrDefault(DefaultParamsForFinding(f), "username", f.Asset.Name)
		fp := stringFromEvidence(f.Evidence, "key_fingerprint")
		if fp != "" {
			parts = append(parts, fmt.Sprintf("Account %s authorizes SSH key %s not matched to any registered identity.", user, fp))
		} else {
			parts = append(parts, fmt.Sprintf("Account %s authorizes an SSH key not matched to any registered identity.", user))
		}
		if len(f.AttackPath) > 0 {
			parts = append(parts, "Attack path: "+strings.Join(f.AttackPath, " -> ")+".")
		}
	case "identity.nopasswd_sudo_legacy_account":
		user := paramOrDefault(DefaultParamsForFinding(f), "username", f.Asset.Name)
		sudoFile := paramOrDefault(DefaultParamsForFinding(f), "sudoers_file", "/etc/sudoers")
		parts = append(parts, fmt.Sprintf("Account %s has NOPASSWD sudo privileges in %s, granting local root execution without authentication.", user, sudoFile))
	case "identity.legacy_account_naming", "identity.stale_account":
		user := paramOrDefault(DefaultParamsForFinding(f), "username", f.Asset.Name)
		parts = append(parts, fmt.Sprintf("Account %s retains an active login shell on %s.", user, hostOrTarget(f)))
		if lbl := stringFromEvidence(f.Evidence, "history_label"); lbl != "" {
			parts = append(parts, lbl+".")
		} else if f.HistoryDays != nil && *f.HistoryDays < 90 {
			parts = append(parts, fmt.Sprintf("Last login: unknown · history %d d.", *f.HistoryDays))
		}
	case "secrets.plaintext_compose_credential", "secrets.static_env_token":
		parts = append(parts, fmt.Sprintf("Every account of %s can read %s, which holds %s.",
			hostOrTarget(f), stringFromEvidence(f.Evidence, "path"), strings.Join(secretNames(f), ", ")))
	case "secrets.in_git":
		parts = append(parts, fmt.Sprintf("%s is part of a git repository. Every copy of the repository holds %s.",
			stringFromEvidence(f.Evidence, "path"), strings.Join(secretNames(f), ", ")))
	case "secrets.on_website":
		parts = append(parts, fmt.Sprintf("A website hands out %s at %s.", stringFromEvidence(f.Evidence, "path"), f.Reachability.Detail))
	case "secrets.default_password":
		parts = append(parts, fmt.Sprintf("Container %s on %s uses a published default for %s.", f.Asset.Name, hostOrTarget(f), strings.Join(secretNames(f), ", ")))
	case "secrets.hardcoded_repo_secret":
		parts = append(parts, fmt.Sprintf("%s holds %s in plain text.", stringFromEvidence(f.Evidence, "path"), strings.Join(secretNames(f), ", ")))
	case "zt02.public_database", "zt02.public_management_panel":
		svc := f.Asset.Name
		if svc == "" {
			svc = "Database"
		}
		authInfo := ""
		if v, ok := f.Evidence["auth_enabled"].(bool); ok && !v {
			authInfo = " without authentication"
		}
		parts = append(parts, fmt.Sprintf("%s on %s is reachable from the public internet (%s)%s.", svc, hostOrTarget(f), f.Reachability.Level, authInfo))
	case "zt02.public_ssh":
		parts = append(parts, fmt.Sprintf("SSH daemon on %s listens on a public network interface (%s) rather than a private mesh or tunnel.", hostOrTarget(f), f.Reachability.Level))
	case "zt02.ssh_password_login":
		who := "accounts with a password"
		if names := sliceFromEvidence(f.Evidence, "accounts"); len(names) > 0 {
			who = strings.Join(names, ", ")
		}
		parts = append(parts, fmt.Sprintf("SSH on %s is reachable from the public internet (%s) and lets anyone in who guesses the password of %s.", hostOrTarget(f), f.Reachability.Level, who))
	case "l0.tls_ip_cert_leak", "proxy.missing_ssl_reject_handshake":
		parts = append(parts, fmt.Sprintf("TLS endpoint on %s responds to bare-IP handshakes without SNI and exposes production certificate hostnames.", hostOrTarget(f)))
	case "proxy.version_shown":
		parts = append(parts, fmt.Sprintf("%s on %s sends its version with every answer.", f.Asset.Name, hostOrTarget(f)))
	case "proxy.visitors_hidden":
		parts = append(parts, fmt.Sprintf("The log of %s on %s has the address of a proxy in place of the visitors'.", f.Asset.Name, hostOrTarget(f)))
	case "proxy.scripts_in_uploads":
		parts = append(parts, fmt.Sprintf("%s on %s runs scripts from a directory for uploads.", f.Asset.Name, hostOrTarget(f)))
	case "network.nonstandard_origin_api_exposed":
		port := paramOrDefault(DefaultParamsForFinding(f), "port", "8443")
		parts = append(parts, fmt.Sprintf("Non-standard origin port %s on %s is directly reachable from the public internet, bypassing CDN WAF controls.", port, hostOrTarget(f)))
	case "zt06.container_privileged_and_docker_sock":
		privs := sliceFromEvidence(f.Evidence, "privileged_containers")
		socks := sliceFromEvidence(f.Evidence, "docker_sock_containers")
		if len(privs) > 0 && len(socks) > 0 {
			parts = append(parts, fmt.Sprintf("Containers (%s) run with privileged mode and (%s) mount /var/run/docker.sock, permitting host root escape.", strings.Join(privs, ", "), strings.Join(socks, ", ")))
		} else if len(privs) > 0 {
			parts = append(parts, fmt.Sprintf("Containers (%s) run with privileged mode enabled, permitting host root escape.", strings.Join(privs, ", ")))
		} else {
			parts = append(parts, fmt.Sprintf("Container configuration on %s grants host-equivalent runtime privileges.", hostOrTarget(f)))
		}
	default:
		if f.Vuln != nil {
			kevLabel := "KEV: no"
			if f.Vuln.KEV {
				kevLabel = "KEV: yes"
			}
			cve := f.Vuln.CVE
			if cve == "" {
				cve = f.Vuln.ID
			}
			parts = append(parts, fmt.Sprintf("%s %s matches %s (%s, EPSS %.4f, reachability %s).", f.Vuln.Package, f.Vuln.InstalledVersion, cve, kevLabel, f.Vuln.EPSS, f.Reachability.Level))
		} else if f.Title != "" {
			parts = append(parts, fmt.Sprintf("%s on %s (%s).", f.Title, hostOrTarget(f), f.Reachability.Level))
		}
	}

	if f.Remediation.Notes != "" {
		parts = append(parts, f.Remediation.Notes)
	}

	out := strings.Join(parts, " ")
	out = strings.ReplaceAll(out, "!", ".")
	return strings.TrimSpace(out)
}

func hostOrTarget(f core.Finding) string {
	if f.Asset.Host != "" {
		return f.Asset.Host
	}
	if f.Asset.Name != "" {
		return f.Asset.Name
	}
	return f.Asset.ID
}

// AttachRemediations writes the plan and the explanation of every finding in place and returns findings.
// facts describe the hosts: a template that depends on the host renders its plan from them, replacing one
// that a rule rendered without. A finding on a host that facts do not describe gets a plan without commands.
func AttachRemediations(reg *core.Registry, findings []core.Finding, facts []core.Fact) []core.Finding {
	return AttachFor(nil, reg, findings, facts)
}

// AttachFor is AttachRemediations for a person who logs in to the hosts with the accounts in owners, by the ID of the host.
func AttachFor(owners map[string]string, reg *core.Registry, findings []core.Finding, facts []core.Fact) []core.Finding {
	if len(findings) == 0 {
		return findings
	}
	fallback := core.NewRegistry()
	_ = RegisterAll(fallback)
	hosts := Hosts(facts)
	for id, h := range hosts {
		h.Owner = owners[id]
	}
	for _, f := range findings {
		if h := hosts[f.Asset.Host]; h != nil {
			h.UnknownKeys = append(h.UnknownKeys, sliceFromEvidence(f.Evidence, "unknown_fingerprints")...)
		}
	}

	for i := range findings {
		f := &findings[i]
		tpl, ok := fallback.RemediationTemplate(DefaultTemplateIDForFinding(*f))
		if reg != nil {
			if own, found := reg.RemediationTemplate(DefaultTemplateIDForFinding(*f)); found {
				tpl, ok = own, true
			}
		}
		if ok {
			attach(tpl, f, hosts[f.Asset.Host])
		}
		if strings.TrimSpace(f.Explanation) == "" {
			f.Explanation = FormatExplanation(*f)
		}
	}
	return findings
}

// Plan returns the fix of the built-in templates for a finding on h, which is nil when the audit did not read the host.
func Plan(h *Host, f core.Finding) core.RemediationPlan {
	for _, tpl := range BuiltinTemplates() {
		if tpl.ID() == DefaultTemplateIDForFinding(f) {
			attach(tpl, &f, h)
		}
	}
	return f.Remediation
}

func attach(tpl core.RemediationTemplate, f *core.Finding, h *Host) {
	var plan core.RemediationPlan
	var err error
	if ht, ok := tpl.(hostRenderer); ok {
		if h == nil && (len(f.Remediation.Commands) > 0 || len(f.Remediation.Before) > 0) {
			return // rendered earlier, when the facts were at hand
		}
		plan, err = ht.RenderForHost(h, *f, f.Remediation.Params)
	} else {
		if len(f.Remediation.Commands) > 0 && f.Remediation.TemplateID != "" {
			return
		}
		plan, err = tpl.Render(*f, f.Remediation.Params)
	}
	if err == nil {
		f.Remediation = plan
	}
}
