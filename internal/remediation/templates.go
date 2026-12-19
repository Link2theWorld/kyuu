package remediation

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Template IDs for KYUU v0.1 deterministic remediation library.
const (
	TemplateZT02RedisBindLocalhost      = "ZT-02/redis-bind-localhost"
	TemplateZT02DatabaseBindLocalhost   = "ZT-02/database-bind-localhost"
	TemplateZT02SSHRestrictTailscale    = "ZT-02/ssh-restrict-tailscale"
	TemplateZT02PanelTunnelIsolate      = "ZT-02/panel-tunnel-isolate"
	TemplateZT02AIServiceSettings       = "ZT-02/ai-service-settings"
	TemplateZT02OriginPortLockdown      = "ZT-02/origin-port-lockdown"
	TemplateZT06ContainerLeastPrivilege = "ZT-06/container-least-privilege"
	TemplateZT01ComposeSecretRotate     = "ZT-01/compose-secret-rotate"
	TemplateZT01EnvTokenRotate          = "ZT-01/env-token-rotate"
	TemplateID01RemoveOrphanSSHKey      = "ID-01/remove-orphan-ssh-key"
	TemplateID02RevokeNopasswdSudo      = "ID-02/revoke-nopasswd-sudo"
	TemplateID03DisableLegacyAccount    = "ID-03/disable-legacy-account"
	TemplateNDAY01UpgradePackage        = "NDAY-01/upgrade-package"
	TemplateNDAY02UpgradeDependency     = "NDAY-02/upgrade-dependency"
	TemplateProxyRejectBareIPTLS        = "PROXY-01/nginx-ssl-reject-handshake"
	TemplateProxyUniformErrorEnvelope   = "PROXY-02/nginx-uniform-error-envelope"
	TemplateWAFAntiOCRAuthChallenge     = "WAF-01/anti-ocr-auth-challenge"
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

// AI service settings parameters: a container name, environment variable names and an absolute compose path.
var (
	containerNameParam = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	envKeyParam        = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	composePathParam   = regexp.MustCompile(`^/[A-Za-z0-9_./-]{1,240}$`)
	netIfaceParam      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	safeURLPathParam   = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{1,64}$`)
)

// windowsTokenCommand prints a random 32-byte hex token in Windows PowerShell 5.1.
const windowsTokenCommand = `$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') })`

func isWindowsParams(params map[string]string) bool {
	return strings.EqualFold(strings.TrimSpace(params["platform"]), core.PlatformWindows)
}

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
		// lines 581-583 exact Redis bind-localhost remediation.
		dynamicTemplate{
			id: TemplateZT02RedisBindLocalhost,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				cfgPath := paramOrDefault(params, "config_path", "/etc/redis/redis.conf")
				unit := paramOrDefault(params, "service_unit", "redis-server")
				copied := map[string]string{
					"config_path":  cfgPath,
					"service_unit": unit,
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT02RedisBindLocalhost,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sudo sed -i 's/^bind .*/bind 127.0.0.1 ::1/' %s", cfgPath),
						fmt.Sprintf("sudo systemctl restart %s", unit),
					},
					Notes: "Bind Redis to loopback and restart the service.",
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT02DatabaseBindLocalhost,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				port := paramOrDefault(params, "port", "5432")
				service := paramOrDefault(params, "service", "postgresql")
				copied := map[string]string{
					"port":    port,
					"service": service,
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT02DatabaseBindLocalhost,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sudo ufw delete allow %s/tcp", port),
						fmt.Sprintf("sudo ufw deny in to any port %s proto tcp", port),
						fmt.Sprintf("sudo systemctl restart %s", service),
					},
					Notes: fmt.Sprintf("Close public ingress on TCP port %s and bind %s to 127.0.0.1 or a private tunnel interface.", port, service),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT02SSHRestrictTailscale,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				port := paramOrDefault(params, "port", "22")
				iface := paramOrDefault(params, "tunnel_interface", "tailscale0")
				copied := map[string]string{
					"port":             port,
					"tunnel_interface": iface,
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT02SSHRestrictTailscale,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sudo ufw allow in on %s to any port %s proto tcp", iface, port),
						fmt.Sprintf("sudo ufw delete allow %s/tcp", port),
						"sudo systemctl reload ssh",
					},
					Notes: fmt.Sprintf("Restrict SSH port %s to %s and remove public firewall ingress.", port, iface),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT02PanelTunnelIsolate,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				port := paramOrDefault(params, "port", "3000")
				panel := paramOrDefault(params, "service", "panel")
				copied := map[string]string{
					"port":    port,
					"service": panel,
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT02PanelTunnelIsolate,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sudo ufw delete allow %s/tcp", port),
						fmt.Sprintf("sudo tailscale serve --bg http://127.0.0.1:%s", port),
					},
					Notes: fmt.Sprintf("Bind %s to 127.0.0.1:%s and publish access only over Tailscale or Cloudflare Tunnel.", panel, port),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT02AIServiceSettings,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				fix := paramOrDefault(params, "fix", "Change the reported settings in the container environment.")
				copied := map[string]string{"fix": fix}
				var commands []string
				notes := fix
				if p := strings.TrimSpace(params["compose_path"]); composePathParam.MatchString(p) && !strings.Contains(p, "..") {
					copied["compose_path"] = p
					commands = append(commands, fmt.Sprintf("docker compose -f %s up -d", p))
					notes += fmt.Sprintf(" Edit the service in %s and recreate it.", filepath.Base(p))
				} else {
					notes += " Recreate the container with the new settings."
				}
				var keys []string
				for _, k := range strings.Split(params["keys"], ",") {
					if k = strings.TrimSpace(k); envKeyParam.MatchString(k) {
						keys = append(keys, k)
					}
				}
				if c := strings.TrimSpace(params["container"]); containerNameParam.MatchString(c) && len(keys) > 0 {
					copied["container"] = c
					copied["keys"] = strings.Join(keys, ",")
					// Prints only the listed settings, which hold no secret values.
					commands = append(commands, fmt.Sprintf("docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' %s | grep -E '^(%s)='", c, strings.Join(keys, "|")))
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT02AIServiceSettings,
					Params:     copied,
					Commands:   commands,
					Notes:      notes,
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT06ContainerLeastPrivilege,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				composePath := paramOrDefault(params, "compose_path", "compose.yml")
				copied := map[string]string{
					"compose_path": composePath,
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT06ContainerLeastPrivilege,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sed -i 's/privileged: true/privileged: false/g' %s", composePath),
						fmt.Sprintf("docker compose -f %s up -d", composePath),
					},
					Notes: "Disable privileged mode, set a non-root user, drop SYS_ADMIN and NET_ADMIN capabilities, and replace direct /var/run/docker.sock mounts with a read-only docker-socket-proxy.",
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT01ComposeSecretRotate,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				path := paramOrDefault(params, "path", "compose.yml")
				keyName := paramOrDefault(params, "key_name", "SECRET_KEY")
				copied := map[string]string{
					"path":     path,
					"key_name": keyName,
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT01ComposeSecretRotate,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sed -i 's/%s:.*/%s: \"${%s}\"/' %s", keyName, keyName, keyName, path),
						fmt.Sprintf("docker compose -f %s up -d", path),
					},
					Notes: fmt.Sprintf("Rotate %s, replace plaintext value in %s with an environment reference or runtime secret mount, and redeploy.", keyName, filepath.Base(path)),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT01EnvTokenRotate,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				path := paramOrDefault(params, "path", ".env")
				keys := paramOrDefault(params, "keys", "API_TOKEN")
				copied := map[string]string{
					"path": path,
					"keys": keys,
				}
				if isWindowsParams(params) {
					copied["platform"] = core.PlatformWindows
					winPath := strings.ReplaceAll(path, "/", `\`)
					var cmds []string
					if winPathParam.MatchString(winPath) {
						grants := "'*S-1-5-18:(F)' '*S-1-5-32-544:(F)'"
						if user := strings.TrimSpace(params["home_user"]); winNameParam.MatchString(user) {
							grants = "'" + user + ":(R,W)' " + grants
						}
						cmds = append(cmds, fmt.Sprintf("icacls '%s' /inheritance:r /grant:r %s", winPath, grants))
					}
					cmds = append(cmds, windowsTokenCommand)
					return core.RemediationPlan{
						TemplateID: TemplateZT01EnvTokenRotate,
						Params:     copied,
						Commands:   cmds,
						Notes:      fmt.Sprintf("Rotate static tokens (%s) in %s, enforce finite token lifetime, and limit the file to its owner, SYSTEM, and Administrators.", keys, winPath),
					}, nil
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT01EnvTokenRotate,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("chmod 600 %s", path),
						"openssl rand -hex 32",
					},
					Notes: fmt.Sprintf("Rotate static tokens (%s) in %s, enforce finite token lifetime, and restrict file permissions to 0600.", keys, path),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateID01RemoveOrphanSSHKey,
			render: func(finding core.Finding, params map[string]string) (core.RemediationPlan, error) {
				username := paramOrDefault(params, "username", "user")
				authKeysPath := paramOrDefault(params, "authorized_keys_path", fmt.Sprintf("/home/%s/.ssh/authorized_keys", username))
				fps := sshFingerprintList(params["key_fingerprints"])
				copied := map[string]string{
					"username":             username,
					"authorized_keys_path": authKeysPath,
					"key_fingerprints":     strings.Join(fps, ","),
				}
				// Keys are removed by fingerprint only: comments are free text an attacker controls.
				notes := fmt.Sprintf("Remove unregistered SSH key from %s and review %s account privilege.", authKeysPath, username)
				var cmds []string
				if len(fps) == 0 {
					cmds = []string{"sudo ssh-keygen -lf " + shellQuote(authKeysPath)}
					notes = fmt.Sprintf("Key fingerprint unknown: compare the keys listed for %s and remove the unregistered entry by hand.", authKeysPath)
				} else {
					quotedFPs := make([]string, 0, len(fps))
					for _, fp := range fps {
						quotedFPs = append(quotedFPs, shellQuote(fp))
					}
					cmds = []string{
						fmt.Sprintf("sudo cp -p %s %s", shellQuote(authKeysPath), shellQuote(authKeysPath+".bak")),
						removeKeysByFingerprintScript + " _ " + shellQuote(authKeysPath) + " " + strings.Join(quotedFPs, " "),
						"sudo ssh-keygen -lf " + shellQuote(authKeysPath),
					}
				}
				if finding.RuleID == "identity.orphan_ssh_key_privileged" || params["remove_docker_group"] == "true" {
					if hasGroupInEvidence(finding.Evidence, "docker") || params["remove_docker_group"] == "true" {
						cmds = append(cmds, fmt.Sprintf("sudo gpasswd -d %s docker", username))
					}
				}
				return core.RemediationPlan{
					TemplateID: TemplateID01RemoveOrphanSSHKey,
					Params:     copied,
					Commands:   cmds,
					Notes:      notes,
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateID02RevokeNopasswdSudo,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				username := paramOrDefault(params, "username", "user")
				sudoersFile := paramOrDefault(params, "sudoers_file", "/etc/sudoers")
				copied := map[string]string{
					"username":     username,
					"sudoers_file": sudoersFile,
				}
				var cmds []string
				if strings.HasPrefix(sudoersFile, "/etc/sudoers.d/") {
					cmds = []string{
						fmt.Sprintf("sudo rm -f %s", sudoersFile),
						"sudo visudo -c",
						fmt.Sprintf("sudo usermod -L %s", username),
					}
				} else {
					cmds = []string{
						fmt.Sprintf("sudo sed -i '/^%s[[:space:]].*NOPASSWD/d' %s", escapeSedPattern(username), sudoersFile),
						"sudo visudo -c",
						fmt.Sprintf("sudo usermod -L %s", username),
					}
				}
				return core.RemediationPlan{
					TemplateID: TemplateID02RevokeNopasswdSudo,
					Params:     copied,
					Commands:   cmds,
					Notes:      fmt.Sprintf("Revoke passwordless sudo grant for %s and lock unused account credentials.", username),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateID03DisableLegacyAccount,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				username := paramOrDefault(params, "username", "user")
				copied := map[string]string{
					"username": username,
				}
				if isWindowsParams(params) {
					copied["platform"] = core.PlatformWindows
					var cmds []string
					if winNameParam.MatchString(username) {
						cmds = append(cmds, fmt.Sprintf("Disable-LocalUser -Name '%s'", username))
					}
					return core.RemediationPlan{
						TemplateID: TemplateID03DisableLegacyAccount,
						Params:     copied,
						Commands:   cmds,
						Notes:      fmt.Sprintf("Disable the local account %s.", username),
					}, nil
				}
				return core.RemediationPlan{
					TemplateID: TemplateID03DisableLegacyAccount,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sudo usermod -L -s /usr/sbin/nologin %s", username),
						fmt.Sprintf("sudo chage -E 0 %s", username),
					},
					Notes: fmt.Sprintf("Lock %s and set login shell to /usr/sbin/nologin.", username),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateNDAY01UpgradePackage,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				pkg := paramOrDefault(params, "package", "package")
				fixed := params["fixed_version"]
				manager := strings.ToLower(paramOrDefault(params, "manager", "dpkg"))
				copied := map[string]string{
					"package": pkg,
					"manager": manager,
				}
				if fixed != "" {
					copied["fixed_version"] = fixed
				}
				var cmd string
				switch manager {
				case "apk", "alpine":
					cmd = fmt.Sprintf("sudo apk update && sudo apk add --upgrade %s", pkg)
				case "rpm", "dnf", "yum", "rocky":
					cmd = fmt.Sprintf("sudo dnf upgrade -y %s", pkg)
				default:
					cmd = fmt.Sprintf("sudo apt-get update && sudo apt-get install --only-upgrade -y %s", pkg)
				}
				note := fmt.Sprintf("Upgrade %s using system package manager and restart affected service.", pkg)
				if fixed != "" {
					note = fmt.Sprintf("Upgrade %s to %s or later and restart affected service.", pkg, fixed)
				}
				return core.RemediationPlan{
					TemplateID: TemplateNDAY01UpgradePackage,
					Params:     copied,
					Commands:   []string{cmd},
					Notes:      note,
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateNDAY02UpgradeDependency,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				pkg := paramOrDefault(params, "package", "dependency")
				fixed := params["fixed_version"]
				ecosystem := strings.ToLower(paramOrDefault(params, "ecosystem", "npm"))
				manifestPath := paramOrDefault(params, "manifest_path", "package.json")
				manifestDir := filepath.Dir(manifestPath)
				if manifestDir == "" || manifestDir == "." {
					manifestDir = "."
				}
				targetVer := "latest"
				if fixed != "" {
					targetVer = fixed
					if ecosystem == "go" && !strings.HasPrefix(targetVer, "v") {
						targetVer = "v" + targetVer
					}
				}
				copied := map[string]string{
					"package":       pkg,
					"ecosystem":     ecosystem,
					"manifest_path": manifestPath,
				}
				if fixed != "" {
					copied["fixed_version"] = fixed
				}

				var cmds []string
				switch ecosystem {
				case "go", "golang":
					if manifestDir != "." {
						cmds = []string{
							fmt.Sprintf("cd %s && go get %s@%s && go mod tidy", manifestDir, pkg, targetVer),
						}
					} else {
						cmds = []string{
							fmt.Sprintf("go get %s@%s && go mod tidy", pkg, targetVer),
						}
					}
				case "pypi", "pip", "python":
					if fixed != "" {
						cmds = []string{fmt.Sprintf("pip install --upgrade '%s>=%s'", pkg, fixed)}
					} else {
						cmds = []string{fmt.Sprintf("pip install --upgrade '%s'", pkg)}
					}
				default:
					if manifestDir != "." {
						cmds = []string{
							fmt.Sprintf("cd %s && npm install %s@%s", manifestDir, pkg, targetVer),
						}
					} else {
						cmds = []string{
							fmt.Sprintf("npm install %s@%s", pkg, targetVer),
						}
					}
				}
				note := fmt.Sprintf("Update %s in %s and rebuild the application artifact.", pkg, manifestPath)
				if fixed != "" {
					note = fmt.Sprintf("Update %s to %s or later in %s and rebuild the application artifact.", pkg, fixed, manifestPath)
				}
				return core.RemediationPlan{
					TemplateID: TemplateNDAY02UpgradeDependency,
					Params:     copied,
					Commands:   cmds,
					Notes:      note,
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateProxyRejectBareIPTLS,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				portNum := parseSafePort(params["port"], 443)
				port := strconv.Itoa(portNum)
				snippetPath := "/etc/nginx/conf.d/00-kyuu-reject-bare-ip.conf"
				if p := strings.TrimSpace(params["snippet_path"]); composePathParam.MatchString(p) && !strings.Contains(p, "..") {
					snippetPath = p
				}
				copied := map[string]string{
					"port":         port,
					"snippet_path": snippetPath,
				}
				nginxBlock := fmt.Sprintf("server {\n    listen %s ssl default_server;\n    listen [::]:%s ssl default_server;\n    server_name _;\n    ssl_reject_handshake on;\n}\n", port, port)
				return core.RemediationPlan{
					TemplateID: TemplateProxyRejectBareIPTLS,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("printf %%s %s | sudo tee %s >/dev/null", shellQuote(nginxBlock), shellQuote(snippetPath)),
						"sudo nginx -t && sudo systemctl reload nginx",
					},
					Notes: fmt.Sprintf("Configure a default_server block with ssl_reject_handshake on for port %s so bare-IP TLS handshakes without a valid SNI hostname do not expose production certificate SANs.", port),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateProxyUniformErrorEnvelope,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				snippetPath := "/etc/nginx/snippets/kyuu-uniform-errors.conf"
				if p := strings.TrimSpace(params["snippet_path"]); composePathParam.MatchString(p) && !strings.Contains(p, "..") {
					snippetPath = p
				}
				copied := map[string]string{
					"snippet_path": snippetPath,
				}
				nginxBlock := "proxy_intercept_errors on;\n" +
					"proxy_hide_header Allow;\n" +
					"error_page 404 405 422 =404 @kyuu_uniform_not_found;\n" +
					"location @kyuu_uniform_not_found {\n" +
					"    default_type application/json;\n" +
					"    return 404 '{\"detail\":\"Not Found\"}';\n" +
					"}\n"
				return core.RemediationPlan{
					TemplateID: TemplateProxyUniformErrorEnvelope,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("printf %%s %s | sudo tee %s >/dev/null", shellQuote(nginxBlock), shellQuote(snippetPath)),
						fmt.Sprintf("# Include %s inside proxied API server blocks, then validate and reload:", snippetPath),
						"sudo nginx -t && sudo systemctl reload nginx",
					},
					Notes: "Enable proxy_intercept_errors on and normalize 404, 405, and 422 envelopes at the reverse proxy so automated scanners cannot distinguish proxy routes from backend API endpoints.",
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateWAFAntiOCRAuthChallenge,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				rateNum := 15
				if n, err := strconv.Atoi(strings.TrimSpace(params["rate_limit"])); err == nil && n >= 1 && n <= 1000 {
					rateNum = n
				}
				var validPaths []string
				for _, raw := range strings.Split(params["auth_paths"], ",") {
					p := strings.TrimSpace(raw)
					if safeURLPathParam.MatchString(p) && !strings.Contains(p, "//") && strings.Trim(p, "/") != "" {
						validPaths = append(validPaths, p)
					}
				}
				if len(validPaths) == 0 {
					validPaths = []string{"/captcha", "/login", "/register", "/api/v1/auth/"}
				}
				copied := map[string]string{
					"auth_paths": strings.Join(validPaths, ","),
					"rate_limit": strconv.Itoa(rateNum),
				}
				var exprParts []string
				for _, p := range validPaths {
					exprParts = append(exprParts, fmt.Sprintf(`starts_with(http.request.uri.path, "%s")`, p))
				}
				expr := "(" + strings.Join(exprParts, " or ") + ")"
				return core.RemediationPlan{
					TemplateID: TemplateWAFAntiOCRAuthChallenge,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("# Cloudflare WAF http_ratelimit (%d req/60s -> managed_challenge): %s", rateNum, expr),
						"# Replace image CAPTCHA on auth endpoints with Cloudflare Turnstile and disable public /docs, /redoc, and /openapi.json in production.",
						"kyuu wake --mode dry-run --allow-waf-modify --no-llm --path /captcha",
					},
					Notes: fmt.Sprintf("Protect authentication and CAPTCHA endpoints (%s) with Cloudflare Turnstile or Managed Challenge plus a %d req/60s edge rate limit to defeat automated OCR and schema fuzzing.", strings.Join(validPaths, ", "), rateNum),
				}, nil
			},
		},
		dynamicTemplate{
			id: TemplateZT02OriginPortLockdown,
			render: func(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
				portNum := parseSafePort(params["port"], 8443)
				port := strconv.Itoa(portNum)
				iface := "tailscale0"
				if cand := strings.TrimSpace(params["tunnel_interface"]); netIfaceParam.MatchString(cand) {
					iface = cand
				}
				allowCIDR := "198.51.100.0/24"
				if rawCIDR := strings.TrimSpace(params["allow_cidr"]); rawCIDR != "" {
					if pfx, err := netip.ParsePrefix(rawCIDR); err == nil {
						allowCIDR = pfx.Masked().String()
					}
				}
				copied := map[string]string{
					"port":             port,
					"tunnel_interface": iface,
					"allow_cidr":       allowCIDR,
				}
				if portNum == 22 {
					return core.RemediationPlan{
						TemplateID: TemplateZT02OriginPortLockdown,
						Params:     copied,
						Notes:      "Port 22 carries SSH; use ZT-02/ssh-restrict-tailscale to avoid locking out administrative access.",
					}, nil
				}
				return core.RemediationPlan{
					TemplateID: TemplateZT02OriginPortLockdown,
					Params:     copied,
					Commands: []string{
						fmt.Sprintf("sudo ufw allow in on %s to any port %s proto tcp", iface, port),
						fmt.Sprintf("sudo ufw allow from %s to any port %s proto tcp", allowCIDR, port),
						fmt.Sprintf("# For CDN-proxied origins, add published Cloudflare IPv4/IPv6 CIDR allow rules for port %s before removing public ingress:", port),
						fmt.Sprintf("sudo ufw delete allow %s/tcp", port),
						fmt.Sprintf("sudo ufw deny in to any port %s proto tcp", port),
					},
					Notes: fmt.Sprintf("Restrict non-standard origin port %s to VPN (%s), allowlisted management CIDR (%s), or Cloudflare proxy CIDRs so scanners cannot bypass CDN WAF controls.", port, iface, allowCIDR),
				}, nil
			},
		},
	}
}

func parseSafePort(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return fallback
	}
	return n
}

// removeKeysByFingerprintScript rewrites an authorized_keys file in place (keeping owner and mode),
// dropping only lines whose ssh-keygen SHA-256 fingerprint equals one of the trailing arguments.
const removeKeysByFingerprintScript = `sudo sh -c 'f=$1; shift; t=$(mktemp) || exit 1; ` +
	`while IFS= read -r l || [ -n "$l" ]; do ` +
	`k=$(printf "%s\n" "$l" | ssh-keygen -lf /dev/stdin 2>/dev/null | cut -d" " -f2); ` +
	`for x in "$@"; do [ -n "$k" ] && [ "$k" = "$x" ] && continue 2; done; ` +
	`printf "%s\n" "$l"; done < "$f" > "$t" && cat "$t" > "$f"; rm -f "$t"'`

var sshSHA256Fingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=?$`)

// sshFingerprintList keeps well-formed, de-duplicated OpenSSH SHA-256 fingerprints from a comma-separated list.
func sshFingerprintList(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		fp := strings.TrimSpace(part)
		if !sshSHA256Fingerprint.MatchString(fp) || seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, fp)
	}
	return out
}

// shellQuote wraps s in single quotes for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func escapeSedPattern(s string) string {
	replacer := strings.NewReplacer("/", `\/`, "'", "", `\`, `\\`, "&", `\&`)
	return replacer.Replace(s)
}

func hasGroupInEvidence(ev map[string]any, target string) bool {
	if len(ev) == 0 {
		return false
	}
	check := func(raw any) bool {
		switch tv := raw.(type) {
		case []string:
			for _, g := range tv {
				if g == target {
					return true
				}
			}
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok && s == target {
					return true
				}
			}
		}
		return false
	}
	return check(ev["groups"]) || check(ev["privileged_groups"])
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
	case "zt02.public_database":
		svc := strings.ToLower(stringFromEvidence(f.Evidence, "service"))
		if svc == "redis" || svc == "redis-server" || strings.Contains(strings.ToLower(f.Title), "redis") || strings.HasSuffix(f.Asset.ID, ":6379") {
			return TemplateZT02RedisBindLocalhost
		}
		return TemplateZT02DatabaseBindLocalhost
	case "zt02.public_ssh":
		return TemplateZT02SSHRestrictTailscale
	case "zt02.public_management_panel":
		return TemplateZT02PanelTunnelIsolate
	case "zt06.container_privileged_and_docker_sock":
		return TemplateZT06ContainerLeastPrivilege
	case "secrets.plaintext_compose_credential", "secrets.hardcoded_repo_secret":
		return TemplateZT01ComposeSecretRotate
	case "secrets.static_env_token":
		return TemplateZT01EnvTokenRotate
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
	case "l0.error_fingerprint_diff", "proxy.missing_error_interception":
		return TemplateProxyUniformErrorEnvelope
	case "l0.ai_recon_metadata_leak", "anomaly.captcha_ocr_burst", "anomaly.cross_content_type_schema_fuzz":
		return TemplateWAFAntiOCRAuthChallenge
	case "network.nonstandard_origin_api_exposed":
		return TemplateZT02OriginPortLockdown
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
	setIfEmpty("authorized_keys_path", stringFromEvidence(f.Evidence, "authorized_keys_path"))
	if params["authorized_keys_path"] == "" && strings.Contains(f.Asset.Location, "authorized_keys") {
		setIfEmpty("authorized_keys_path", f.Asset.Location)
	}
	setIfEmpty("comment", stringFromEvidence(f.Evidence, "comment"))
	setIfEmpty("key_fingerprints", strings.Join(keyFingerprintsFromEvidence(f.Evidence), ","))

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
		case strings.HasPrefix(lower, "rocky"), strings.HasPrefix(lower, "rhel"):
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
	case "secrets.plaintext_compose_credential", "secrets.hardcoded_repo_secret":
		keyName := stringFromEvidence(f.Evidence, "key_name")
		path := stringFromEvidence(f.Evidence, "path")
		if path == "" {
			path = f.Asset.Location
		}
		parts = append(parts, fmt.Sprintf("Static credential %s is stored in plaintext at %s.", keyName, path))
	case "secrets.static_env_token":
		keys := sliceFromEvidence(f.Evidence, "keys")
		path := stringFromEvidence(f.Evidence, "path")
		if path == "" {
			path = f.Asset.Location
		}
		if len(keys) > 0 {
			parts = append(parts, fmt.Sprintf("Long-lived static tokens (%s) are configured in %s without rotation metadata.", strings.Join(keys, ", "), path))
		} else {
			parts = append(parts, fmt.Sprintf("Long-lived static token is configured in %s without rotation metadata.", path))
		}
	case "zt02.public_database":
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
	case "zt02.public_management_panel":
		parts = append(parts, fmt.Sprintf("Management panel %s on %s is exposed to the public internet (%s).", f.Asset.Name, hostOrTarget(f), f.Reachability.Level))
	case "l0.tls_ip_cert_leak", "proxy.missing_ssl_reject_handshake":
		parts = append(parts, fmt.Sprintf("TLS endpoint on %s responds to bare-IP handshakes without SNI and exposes production certificate hostnames.", hostOrTarget(f)))
	case "l0.error_fingerprint_diff", "proxy.missing_error_interception":
		parts = append(parts, fmt.Sprintf("Reverse proxy on %s returns distinct error envelopes for proxy vs backend routes, enabling automated route mapping.", hostOrTarget(f)))
	case "l0.ai_recon_metadata_leak", "anomaly.captcha_ocr_burst", "anomaly.cross_content_type_schema_fuzz":
		parts = append(parts, fmt.Sprintf("Endpoint on %s exposes recon metadata or experiences automated auth/CAPTCHA probing.", hostOrTarget(f)))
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

// AttachRemediations deterministically populates RemediationPlan and --no-llm Explanation
// on every finding in-place (and returns the updated slice) using templates registered in reg.
func AttachRemediations(reg *core.Registry, findings []core.Finding) []core.Finding {
	if len(findings) == 0 {
		return findings
	}
	lookup := reg
	if lookup == nil {
		lookup = core.NewRegistry()
		_ = RegisterAll(lookup)
	} else if len(lookup.RemediationTemplates()) == 0 {
		_ = RegisterAll(lookup)
	}

	fallback := core.NewRegistry()
	_ = RegisterAll(fallback)

	for i := range findings {
		tplID := DefaultTemplateIDForFinding(findings[i])
		if tplID != "" {
			tpl, ok := lookup.RemediationTemplate(tplID)
			if !ok {
				tpl, ok = fallback.RemediationTemplate(tplID)
			}
			if ok {
				if len(findings[i].Remediation.Commands) == 0 || findings[i].Remediation.TemplateID == "" {
					plan, err := tpl.Render(findings[i], findings[i].Remediation.Params)
					if err == nil {
						findings[i].Remediation = plan
					}
				}
			}
		}
		if strings.TrimSpace(findings[i].Explanation) == "" {
			findings[i].Explanation = FormatExplanation(findings[i])
		}
	}
	return findings
}

// keyFingerprintsFromEvidence returns every orphan key fingerprint recorded on a finding.
func keyFingerprintsFromEvidence(ev map[string]any) []string {
	var out []string
	switch v := ev["all_key_fingerprints"].(type) {
	case []string:
		out = append(out, v...)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		if fp := stringFromEvidence(ev, "key_fingerprint"); fp != "" {
			out = append(out, fp)
		}
	}
	return out
}
