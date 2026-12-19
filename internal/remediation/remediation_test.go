package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func TestRegisterAllAndRedisComponentParity(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll failed: %v", err)
	}
	// Idempotent registration check.
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("second RegisterAll failed: %v", err)
	}

	requiredIDs := []string{
		remediation.TemplateZT02RedisBindLocalhost,
		remediation.TemplateZT02SSHRestrictTailscale,
		remediation.TemplateZT02PanelTunnelIsolate,
		remediation.TemplateZT06ContainerLeastPrivilege,
		remediation.TemplateZT01ComposeSecretRotate,
		remediation.TemplateZT01EnvTokenRotate,
		remediation.TemplateID01RemoveOrphanSSHKey,
		remediation.TemplateID02RevokeNopasswdSudo,
		remediation.TemplateID03DisableLegacyAccount,
		remediation.TemplateNDAY01UpgradePackage,
		remediation.TemplateNDAY02UpgradeDependency,
	}
	for _, id := range requiredIDs {
		if _, ok := reg.RemediationTemplate(id); !ok {
			t.Errorf("missing required template %q", id)
		}
	}

	// Verify lines 581-583 exact Redis remediation commands.
	redisFinding := core.Finding{
		RuleID:   "zt02.public_database",
		Module:   "module-4-zerotrust",
		Title:    "Redis 6379 open to the internet",
		Severity: core.RiskCritical,
		Asset: core.Asset{
			Type:  "socket",
			ID:    "host-02:tcp:6379",
			Name:  "Redis",
			Host:  "host-02",
			Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{Level: core.ReachPublicVerified, Verified: true},
		Evidence:     map[string]any{"service": "redis", "port": 6379, "auth_enabled": false},
	}

	findings := remediation.AttachRemediations(reg, []core.Finding{redisFinding})
	got := findings[0]
	if got.Remediation.TemplateID != "ZT-02/redis-bind-localhost" {
		t.Fatalf("TemplateID = %q, want ZT-02/redis-bind-localhost", got.Remediation.TemplateID)
	}
	wantCmds := []string{
		"sudo sed -i 's/^bind .*/bind 127.0.0.1 ::1/' /etc/redis/redis.conf",
		"sudo systemctl restart redis-server",
	}
	if len(got.Remediation.Commands) != len(wantCmds) {
		t.Fatalf("commands len = %d, want %d (%v)", len(got.Remediation.Commands), len(wantCmds), got.Remediation.Commands)
	}
	for i := range wantCmds {
		if got.Remediation.Commands[i] != wantCmds[i] {
			t.Errorf("command[%d] = %q, want %q", i, got.Remediation.Commands[i], wantCmds[i])
		}
	}
}

func TestAllTemplatesAndUntrustedParamSanitization(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}

	history12 := 12
	cases := []struct {
		name         string
		finding      core.Finding
		wantTemplate string
		wantSubstr   string
	}{
		{
			name: "public_ssh",
			finding: core.Finding{
				RuleID: "zt02.public_ssh",
				Asset:  core.Asset{ID: "host-01:tcp:22", Host: "host-01"},
			},
			wantTemplate: remediation.TemplateZT02SSHRestrictTailscale,
			wantSubstr:   "tailscale0",
		},
		{
			name: "public_panel",
			finding: core.Finding{
				RuleID:   "zt02.public_management_panel",
				Asset:    core.Asset{ID: "host-01:tcp:9000", Name: "Portainer", Host: "host-01"},
				Evidence: map[string]any{"port": 9000, "service": "portainer"},
			},
			wantTemplate: remediation.TemplateZT02PanelTunnelIsolate,
			wantSubstr:   "127.0.0.1:9000",
		},
		{
			name: "privileged_container",
			finding: core.Finding{
				RuleID:   "zt06.container_privileged_and_docker_sock",
				Asset:    core.Asset{Type: "compose", Location: "/data/coolify/applications/acme-saas/compose.yml", Host: "host-03"},
				Evidence: map[string]any{"privileged_containers": []string{"acme-worker"}, "docker_sock_containers": []string{"acme-ops-agent"}},
			},
			wantTemplate: remediation.TemplateZT06ContainerLeastPrivilege,
			wantSubstr:   "privileged: false",
		},
		{
			name: "compose_secret",
			finding: core.Finding{
				RuleID:   "secrets.plaintext_compose_credential",
				Asset:    core.Asset{Location: "/data/coolify/applications/acme-saas/compose.yml:26", Host: "host-03"},
				Evidence: map[string]any{"path": "/data/coolify/applications/acme-saas/compose.yml", "key_name": "POSTGRES_PASSWORD"},
			},
			wantTemplate: remediation.TemplateZT01ComposeSecretRotate,
			wantSubstr:   "${POSTGRES_PASSWORD}",
		},
		{
			name: "env_token",
			finding: core.Finding{
				RuleID:   "secrets.static_env_token",
				Asset:    core.Asset{Location: "/data/coolify/applications/acme-saas/.env", Host: "host-03"},
				Evidence: map[string]any{"path": "/data/coolify/applications/acme-saas/.env", "keys": []string{"JWT_SIGNING_SECRET", "INTERNAL_ADMIN_API_TOKEN"}},
			},
			wantTemplate: remediation.TemplateZT01EnvTokenRotate,
			wantSubstr:   "chmod 600 /data/coolify/applications/acme-saas/.env",
		},
		{
			name: "orphan_key_docker",
			finding: core.Finding{
				RuleID:   "identity.orphan_ssh_key_privileged",
				Asset:    core.Asset{Type: "user", Name: "deploy_old", Host: "host-01", Location: "/home/deploy_old/.ssh/authorized_keys"},
				Evidence: map[string]any{"username": "deploy_old", "comment": "ex-contractor@laptop", "groups": []string{"docker"}},
			},
			wantTemplate: remediation.TemplateID01RemoveOrphanSSHKey,
			wantSubstr:   "gpasswd -d deploy_old docker",
		},
		{
			name: "nopasswd_sudo",
			finding: core.Finding{
				RuleID:   "identity.nopasswd_sudo_legacy_account",
				Asset:    core.Asset{Type: "user", Name: "dev_temp", Host: "host-01", Location: "/etc/sudoers.d/90-dev-temp"},
				Evidence: map[string]any{"username": "dev_temp", "sudoers_file": "/etc/sudoers.d/90-dev-temp"},
			},
			wantTemplate: remediation.TemplateID02RevokeNopasswdSudo,
			wantSubstr:   "/etc/sudoers.d/90-dev-temp",
		},
		{
			name: "legacy_account_12d",
			finding: core.Finding{
				RuleID:      "identity.legacy_account_naming",
				Asset:       core.Asset{Type: "user", Name: "backup_test", Host: "host-02"},
				HistoryDays: &history12,
				Evidence:    map[string]any{"username": "backup_test", "history_label": "Last login: unknown · history 12 d"},
			},
			wantTemplate: remediation.TemplateID03DisableLegacyAccount,
			wantSubstr:   "/usr/sbin/nologin backup_test",
		},
		{
			name: "nday_package_dpkg",
			finding: core.Finding{
				RuleID: "nday.kev_reachable",
				Asset:  core.Asset{ID: "host-02:pkg:jenkins", Host: "host-02", Scope: core.AssetScopeHost},
				Vuln:   &core.VulnIntel{Package: "jenkins", InstalledVersion: "2.441", FixedVersion: "2.442", CVE: "CVE-2024-23897", KEV: true, Ecosystem: "Debian:12"},
			},
			wantTemplate: remediation.TemplateNDAY01UpgradePackage,
			wantSubstr:   "apt-get install --only-upgrade -y jenkins",
		},
		{
			name: "nday_dependency_go",
			finding: core.Finding{
				RuleID: "nday.vuln_dependency",
				Asset:  core.Asset{ID: "host-03:repo:/srv/apps/worker-go/go.mod", Location: "/srv/apps/worker-go/go.mod", Host: "host-03", Scope: core.AssetScopeRepo},
				Vuln:   &core.VulnIntel{Package: "golang.org/x/net", InstalledVersion: "v0.17.0", FixedVersion: "v0.23.0", CVE: "CVE-2023-45288", Ecosystem: "Go"},
			},
			wantTemplate: remediation.TemplateNDAY02UpgradeDependency,
			wantSubstr:   "go get golang.org/x/net@v0.23.0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := remediation.AttachRemediations(reg, []core.Finding{tc.finding})[0]
			if out.Remediation.TemplateID != tc.wantTemplate {
				t.Fatalf("TemplateID = %q, want %q", out.Remediation.TemplateID, tc.wantTemplate)
			}
			joined := strings.Join(out.Remediation.Commands, "\n")
			if !strings.Contains(joined, tc.wantSubstr) {
				t.Errorf("commands %q missing %q", joined, tc.wantSubstr)
			}
			// copywriting checks: zero "!", zero "100%", zero "guaranteed".
			if strings.Contains(out.Explanation, "!") || strings.Contains(out.Remediation.Notes, "!") {
				t.Errorf("violation: exclamation mark found in %q / %q", out.Explanation, out.Remediation.Notes)
			}
			lowerExp := strings.ToLower(out.Explanation + " " + out.Remediation.Notes)
			if strings.Contains(lowerExp, "100%") || strings.Contains(lowerExp, "guaranteed") {
				t.Errorf("violation: forbidden marketing word in %q", lowerExp)
			}
		})
	}

	// Injection safety check on untrusted username/comment parameters.
	malicious := core.Finding{
		RuleID: "identity.legacy_account_naming",
		Asset:  core.Asset{Type: "user", Name: "bad; rm -rf / $(whoami) `id`", Host: "host-01"},
	}
	rendered := remediation.AttachRemediations(reg, []core.Finding{malicious})[0]
	for _, cmd := range rendered.Remediation.Commands {
		if strings.ContainsAny(cmd, ";|`") || strings.Contains(cmd, "$(") {
			t.Fatalf("shell metacharacter escaped sanitization in command: %q", cmd)
		}
	}
}

func TestAIServiceSettingsTemplate(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	tpl, ok := reg.RemediationTemplate(remediation.TemplateZT02AIServiceSettings)
	if !ok {
		t.Fatal("ai service settings template not registered")
	}
	f := core.Finding{RuleID: "zt02.ai_service_config", Asset: core.Asset{Type: "container", Name: "open-webui"}}

	plan, err := tpl.Render(f, map[string]string{
		"fix":          "Set ENABLE_SIGNUP=false or DEFAULT_USER_ROLE=pending.",
		"container":    "open-webui",
		"compose_path": "/srv/ai/compose.yml",
		"keys":         "ENABLE_SIGNUP,DEFAULT_USER_ROLE",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantCmds := []string{
		"docker compose -f /srv/ai/compose.yml up -d",
		"docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' open-webui | grep -E '^(ENABLE_SIGNUP|DEFAULT_USER_ROLE)='",
	}
	if strings.Join(plan.Commands, "\n") != strings.Join(wantCmds, "\n") {
		t.Fatalf("commands = %q", plan.Commands)
	}
	if plan.Notes != "Set ENABLE_SIGNUP=false or DEFAULT_USER_ROLE=pending. Edit the service in compose.yml and recreate it." {
		t.Fatalf("notes = %q", plan.Notes)
	}

	// Untrusted names and paths are left out of commands rather than quoted.
	plan, err = tpl.Render(f, map[string]string{
		"container":    "webui $(id)",
		"compose_path": "../../etc/compose.yml",
		"keys":         "ENABLE_SIGNUP,lower,BAD KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Commands) != 0 {
		t.Fatalf("commands rendered from unsafe parameters: %q", plan.Commands)
	}
	if plan.Notes != "Change the reported settings in the container environment. Recreate the container with the new settings." {
		t.Fatalf("notes = %q", plan.Notes)
	}
}

func TestAntiARTEXRemediationTemplates(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}

	cases := []struct {
		name         string
		finding      core.Finding
		wantTemplate string
		wantSubstrs  []string
	}{
		{
			name: "bare_ip_tls_reject_handshake",
			finding: core.Finding{
				RuleID: "l0.tls_ip_cert_leak",
				Asset:  core.Asset{ID: "edge-01:tcp:443", Host: "edge-01"},
				Evidence: map[string]any{
					"port": 443,
				},
			},
			wantTemplate: remediation.TemplateProxyRejectBareIPTLS,
			wantSubstrs:  []string{"ssl_reject_handshake on;", "default_server", "nginx -t"},
		},
		{
			name: "uniform_error_envelope",
			finding: core.Finding{
				RuleID: "l0.error_fingerprint_diff",
				Asset:  core.Asset{ID: "edge-01:proxy:nginx", Host: "edge-01"},
			},
			wantTemplate: remediation.TemplateProxyUniformErrorEnvelope,
			wantSubstrs:  []string{"proxy_intercept_errors on;", "error_page 404 405 422 =404", "nginx -t"},
		},
		{
			name: "anti_ocr_auth_challenge",
			finding: core.Finding{
				RuleID: "anomaly.captcha_ocr_burst",
				Asset:  core.Asset{ID: "api.example.test:path:/captcha", Host: "edge-01"},
			},
			wantTemplate: remediation.TemplateWAFAntiOCRAuthChallenge,
			wantSubstrs:  []string{"http_ratelimit", "Turnstile", "/captcha", "/api/v1/auth/"},
		},
		{
			name: "nonstandard_origin_port_lockdown",
			finding: core.Finding{
				RuleID:   "network.nonstandard_origin_api_exposed",
				Asset:    core.Asset{ID: "edge-01:tcp:8443", Host: "edge-01"},
				Evidence: map[string]any{"port": 8443},
			},
			wantTemplate: remediation.TemplateZT02OriginPortLockdown,
			wantSubstrs:  []string{"tailscale0", "198.51.100.0/24", "8443", "ufw delete allow 8443/tcp"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := remediation.AttachRemediations(reg, []core.Finding{tc.finding})[0]
			if out.Remediation.TemplateID != tc.wantTemplate {
				t.Fatalf("TemplateID = %q, want %q", out.Remediation.TemplateID, tc.wantTemplate)
			}
			joined := strings.Join(out.Remediation.Commands, "\n")
			for _, sub := range tc.wantSubstrs {
				if !strings.Contains(joined, sub) {
					t.Errorf("commands missing %q:\n%s", sub, joined)
				}
			}
			if strings.Contains(out.Explanation, "!") || strings.Contains(out.Remediation.Notes, "!") {
				t.Errorf("exclamation mark found in %q / %q", out.Explanation, out.Remediation.Notes)
			}
			lower := strings.ToLower(out.Explanation + " " + out.Remediation.Notes)
			if strings.Contains(lower, "100%") || strings.Contains(lower, "guaranteed") {
				t.Errorf("forbidden marketing term in %q", lower)
			}
		})
	}

	// Origin port lockdown MUST refuse destructive commands for SSH port 22.
	tpl, ok := reg.RemediationTemplate(remediation.TemplateZT02OriginPortLockdown)
	if !ok {
		t.Fatalf("missing %s", remediation.TemplateZT02OriginPortLockdown)
	}
	sshPlan, err := tpl.Render(core.Finding{RuleID: "network.nonstandard_origin_api_exposed"}, map[string]string{"port": "22"})
	if err != nil {
		t.Fatalf("render port 22: %v", err)
	}
	if len(sshPlan.Commands) != 0 {
		t.Fatalf("origin port lockdown must not emit deny commands for SSH port 22: %v", sshPlan.Commands)
	}

	// Untrusted parameters must not inject shell metacharacters.
	injPlan, err := tpl.Render(core.Finding{RuleID: "network.nonstandard_origin_api_exposed"}, map[string]string{
		"port":             "8443; rm -rf /",
		"tunnel_interface": "eth0 $(id)",
		"allow_cidr":       "198.51.100.0/24; reboot",
	})
	if err != nil {
		t.Fatalf("render injected params: %v", err)
	}
	for _, cmd := range injPlan.Commands {
		if strings.ContainsAny(cmd, ";|`") || strings.Contains(cmd, "$(") {
			t.Fatalf("shell metacharacter escaped in command: %q", cmd)
		}
	}
}
