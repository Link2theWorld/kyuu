package remediation_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func secretFinding(rule string, evidence map[string]any) core.Finding {
	f := core.Finding{RuleID: rule, Asset: core.Asset{Type: "file", ID: "web:file", Host: "web"}}
	f.SetEvidence(evidence)
	return f
}

// appServer is a host with Docker Compose where the audit has seen all programs.
func appServer(more ...core.Fact) []core.Fact {
	return sshHost("ubuntu", "ufw", nil, append([]core.Fact{
		hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{"sudo", "nft", "compose"}, "programs_read": true}),
	}, more...)...)
}

// secretPlan renders the fix of a finding and checks that no part of it is cut out where the page hides secrets, and
// that a shell with a history does not replace a part of it, which it does with exclamation marks.
func secretPlan(t *testing.T, f core.Finding, facts []core.Fact) core.RemediationPlan {
	t.Helper()
	plan := remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
	texts := append(append([]string{}, plan.Commands...), plan.Undo...)
	for _, n := range append(append([]core.PlanNote{}, plan.Before...), plan.After...) {
		texts = append(texts, n.Text)
	}
	for _, text := range texts {
		if got := core.SanitizeEvidence(map[string]any{"command": text})["command"]; got != text {
			t.Errorf("hidden on the page as %q:\n%s", got, text)
		}
		if strings.Contains(text, "!") {
			t.Errorf("an exclamation mark in\n%s", text)
		}
	}
	return plan
}

func afterCodes(p core.RemediationPlan) string {
	return noteCodes(core.RemediationPlan{Before: p.After})
}

func database(name, image string, data map[string]any) core.Fact {
	d := map[string]any{"name": name, "engine": "docker", "image": image}
	for k, v := range data {
		d[k] = v
	}
	return hostFact("container.runtime", name, d)
}

// A program that reads the file as another account keeps it: through the group that all of them have, or there is
// nothing to run.
func TestCloseFile(t *testing.T) {
	env := func(more map[string]any) map[string]any {
		ev := map[string]any{"path": "/srv/my app/.env", "mode": "0644", "group_name": "deploy", "world_accessible": true, "keys": []string{"DB_PASSWORD"}, "path_is_fixed": true}
		for k, v := range more {
			ev[k] = v
		}
		return ev
	}
	platform := map[string]any{"path": "/data/coolify/applications/abc/.env", "platform_path": "/data/coolify", "platform_mode": "0755"}
	for name, tc := range map[string]struct {
		evidence      map[string]any
		variant       string
		change, undo  string
		before, after string
	}{
		"nobody else needs it": {
			evidence: env(nil), variant: "mode", change: "sudo chmod o= '/srv/my app/.env'", undo: "sudo chmod 0644 '/srv/my app/.env'",
		},
		"nothing was found that uses it": {
			evidence: env(map[string]any{"no_user_found": true}), variant: "mode", change: "sudo chmod o= '/srv/my app/.env'",
			undo: "sudo chmod 0644 '/srv/my app/.env'", after: "no_user_found",
		},
		"a path that a shell would run": {
			evidence: env(map[string]any{"path": "/srv/a'; reboot; '/.env"}), variant: "mode",
			change: `sudo chmod o= '/srv/a'\''; reboot; '\''/.env'`, undo: `sudo chmod 0644 '/srv/a'\''; reboot; '\''/.env'`,
		},
		"its group needs it": {
			evidence: env(map[string]any{"used_by": []string{"api (node)"}, "shared_group_name": "deploy"}),
			variant:  "group", change: "sudo chmod o=,g+r '/srv/my app/.env'", undo: "sudo chmod 0644 '/srv/my app/.env'", after: "still_read",
		},
		"another group needs it": {
			evidence: env(map[string]any{"used_by": []string{"www-data (php-fpm8.3)"}, "shared_group_name": "www-data"}),
			variant:  "group", change: "sudo chgrp 'www-data' '/srv/my app/.env' &&\n  sudo chmod o=,g+r '/srv/my app/.env'",
			undo: "sudo chmod 0644 '/srv/my app/.env' &&\n  sudo chgrp 'deploy' '/srv/my app/.env'", after: "still_read",
		},
		"no group has all of them": {
			evidence: env(map[string]any{"used_by": []string{"api (node)", "backup (cron)"}, "shared_group_name": ""}), before: "no_common_group",
		},
		"key for ssh, which wants it closed to the group too": {
			evidence: env(map[string]any{"path": "/home/deploy/.ssh/id_ed25519", "file_class": "ssh_private_key"}), variant: "mode",
			change: "sudo chmod go= '/home/deploy/.ssh/id_ed25519'", undo: "sudo chmod 0644 '/home/deploy/.ssh/id_ed25519'",
		},
		"written by k3s at every start": {
			evidence: env(map[string]any{"path": "/etc/rancher/k3s/k3s.yaml", "file_class": "kubeconfig"}), before: "k3s_writes_file",
		},
		"written by a platform": {
			evidence: env(platform), variant: "platform", change: "sudo chmod o= /data/coolify", undo: "sudo chmod 0755 /data/coolify", before: "platform_directory",
		},
		"somebody works inside the platform": {
			evidence: env(map[string]any{"path": "/opt/1panel/apps/x/.env", "platform_path": "/opt/1panel", "platform_mode": "0755", "platform_used_by": []string{"site"}}),
			before:   "platform_in_use",
		},
	} {
		for _, rule := range []string{"secrets.static_env_token", "secrets.plaintext_compose_credential", "secrets.credential_file"} {
			t.Run(name+"/"+rule, func(t *testing.T) {
				plan := secretPlan(t, secretFinding(rule, tc.evidence), appServer())
				if got := strings.Join(plan.Commands, "\n"); got != tc.change || plan.Variant != tc.variant {
					t.Errorf("%s: %s\nwant %s: %s", plan.Variant, got, tc.variant, tc.change)
				}
				if got := strings.Join(plan.Undo, "\n"); got != tc.undo {
					t.Errorf("undo %s\nwant %s", got, tc.undo)
				}
				if noteCodes(plan) != tc.before || afterCodes(plan) != tc.after {
					t.Errorf("notes %q and %q, want %q and %q", noteCodes(plan), afterCodes(plan), tc.before, tc.after)
				}
			})
		}
	}
}

// An account that can change a directory above the file can put a link to any other file in its place.
func TestCloseFileOfAnAccount(t *testing.T) {
	f := secretFinding("secrets.static_env_token", map[string]any{"path": "/srv/my app/.env", "mode": "0644", "group_name": "deploy", "owner_uid": 1000,
		"world_accessible": true, "used_by": []string{"www-data (php-fpm8.3)"}, "shared_group_name": "www-data"})
	plan := secretPlan(t, f, appServer())
	if len(plan.Commands) != 1 || len(plan.Undo) != 1 {
		t.Fatalf("plan %+v", plan)
	}
	inOrder(t, plan.Commands[0], []string{`sudo sh -c 'it=/proc/self/fd/3`, `exec 3<"$1"`, `    chgrp '\''www-data'\'' $it && chmod o=,g+r $it`, "\nfi' kyuu '/srv/my app/.env' '1000'"})
	inOrder(t, plan.Undo[0], []string{`sudo sh -c 'it=/proc/self/fd/3`, `exec 3<"$1"`, `    chmod 0644 $it && chgrp '\''deploy'\'' $it`, "\nfi' kyuu '/srv/my app/.env' '1000'"})
}

// Closing a file can stop a program that the audit has not seen.
func TestCloseFileWithoutItsReaders(t *testing.T) {
	for _, rule := range []string{"secrets.static_env_token", "secrets.plaintext_compose_credential", "secrets.credential_file"} {
		f := secretFinding(rule, map[string]any{"path": "/srv/shop/.env", "mode": "0644", "world_accessible": true})
		if plan := secretPlan(t, f, sshHost("ubuntu", "ufw", nil)); noteCodes(plan) != "readers_unknown" || len(plan.Commands) > 0 {
			t.Errorf("%s: %+v", rule, plan)
		}
	}
}

// The commands of a finding that a mode does not end are the steps that do.
func TestGatewayAndAIServiceNotes(t *testing.T) {
	for want, evidence := range map[string]map[string]any{
		"gateway_default_key,choose_key": {"path": "/etc/litellm/config.yaml", "default_master_key": true, "world_accessible": true, "mode": "0644"},
		"ai_service_reads":               {"path": "/home/ai/.aws/credentials", "world_accessible": false, "exposed_service": "open-webui", "exposed_port": 8080, "mode": "0600"},
	} {
		plan := secretPlan(t, secretFinding("secrets.credential_file", evidence), appServer())
		if noteCodes(plan) != want || len(plan.Commands) > 0 {
			t.Errorf("plan %+v, want the note %s", plan, want)
		}
		if want == "ai_service_reads" && !strings.Contains(plan.Before[0].Text, "port 8080 ") {
			t.Errorf("no port in %q", plan.Before[0].Text)
		}
	}
}

func composeInGit(more map[string]any) core.Finding {
	ev := map[string]any{
		"path": "/srv/shop/docker-compose.yml", "repo_path": "/srv/shop", "file_class": "compose_file", "in_repository": false,
		"keys": []string{"POSTGRES_PASSWORD", "PGPASSWORD"}, "lines": []int{6, 12}, "item_names": []string{"POSTGRES_PASSWORD", "PGPASSWORD"},
	}
	for k, v := range more {
		ev[k] = v
	}
	return secretFinding("secrets.in_git", ev)
}

func TestMoveToEnvFile(t *testing.T) {
	shop := func(more map[string]any) []core.Fact {
		data := map[string]any{
			"compose_dir": "/srv/shop", "compose_files": []string{"/srv/shop/docker-compose.yml", "/srv/shop/docker-compose.override.yml"},
			"env_names": []string{"POSTGRES_PASSWORD"}, "settings": []string{"POSTGRES_USER=shop"},
		}
		for k, v := range more {
			data[k] = v
		}
		return appServer(database("shop-db-1", "postgres:16", data))
	}
	const places = "'6:POSTGRES_PASSWORD 12:PGPASSWORD'"
	project := " '/srv/shop/docker-compose.yml' '/srv/shop/docker-compose.override.yml'"

	plan := secretPlan(t, composeInGit(nil), shop(nil))
	if plan.TemplateID != remediation.TemplateZT01ComposeSecretRotate || plan.Variant != "env_file" || len(plan.Commands) != 1 || len(plan.Undo) != 1 {
		t.Fatalf("plan %+v", plan)
	}
	if !strings.HasSuffix(plan.Commands[0], " '/srv/shop' '/srv/shop' 'docker-compose.yml' "+places+" ''"+project) {
		t.Errorf("arguments of the command:\n%s", plan.Commands[0][strings.LastIndex(plan.Commands[0], "kyuu "):])
	}
	_, kept, _ := strings.Cut(plan.Commands[0], "' kyuu ")
	kept, _, _ = strings.Cut(kept, " ")
	if !strings.HasPrefix(kept, "'/var/backups/kyuu-") || !strings.HasSuffix(plan.Undo[0], " "+kept+" '/srv/shop' 'docker-compose.yml'") {
		t.Errorf("the undo does not read %q:\n%s", kept, plan.Undo[0])
	}
	if afterCodes(plan) != "commit_files,git_history,change_in_database,start_with_compose" || !strings.Contains(plan.After[2].Text, `\password shop`) {
		t.Errorf("after the commands %+v", plan.After)
	}

	plan = secretPlan(t, composeInGit(map[string]any{"env_used_by": []string{"ops (docker compose)"}, "env_shared_group_name": "docker", "env_file_used": true}), shop(nil))
	if !strings.HasSuffix(plan.Commands[0], places+" 'docker'"+project) || !strings.HasPrefix(afterCodes(plan), "env_file_shared,") {
		t.Errorf("group of the .env file: %s\n%s", afterCodes(plan), plan.Commands[0][strings.LastIndex(plan.Commands[0], "kyuu "):])
	}

	// docker compose reads the .env file of the directory it was started for.
	plan = secretPlan(t, composeInGit(nil), shop(map[string]any{"compose_dir": "/srv"}))
	if noteCodes(plan) != "other_env_file" || plan.Before[0].Args["file"] != "/srv/.env" || len(plan.Commands) > 0 {
		t.Errorf("another directory: %+v", plan)
	}
	plan = secretPlan(t, composeInGit(map[string]any{"env_link_path": "/etc/shop/production"}), shop(nil))
	if noteCodes(plan) != "other_env_file" || plan.Before[0].Args["file"] != "/etc/shop/production" || len(plan.Commands) > 0 {
		t.Errorf("a link: %+v", plan)
	}

	for want, tc := range map[string]struct {
		finding core.Finding
		facts   []core.Fact
	}{
		"env_in_git_first": {composeInGit(map[string]any{"env_file_in_git": true}), shop(nil)},
		"other_env_file":   {composeInGit(nil), shop(map[string]any{"compose_env_files": []string{"/etc/shop/prod.env"}})},
		"need_compose":     {composeInGit(nil), sshHost("ubuntu", "ufw", nil, hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{"sudo"}, "programs_read": true}))},
		"readers_unknown":  {composeInGit(nil), sshHost("ubuntu", "ufw", nil)},
		"no_common_group":  {composeInGit(map[string]any{"env_used_by": []string{"1500 (container web)", "ops (docker compose)"}}), shop(nil)},
		"secret_in_code":   {composeInGit(map[string]any{"platform_path": "/data/coolify"}), shop(nil)},
	} {
		if plan := secretPlan(t, tc.finding, tc.facts); noteCodes(plan) != want || len(plan.Commands) > 0 {
			t.Errorf("plan %s with %d commands, want only %s", noteCodes(plan), len(plan.Commands), want)
		}
	}
}

func TestSecretsInARepository(t *testing.T) {
	env := secretFinding("secrets.in_git", map[string]any{"path": "/srv/shop/api/.env", "repo_path": "/srv/shop", "file_class": "dotenv", "keys": []string{"DB_PASSWORD"}})
	plan := secretPlan(t, env, appServer())
	if plan.TemplateID != remediation.TemplateZT01EnvTokenRotate || noteCodes(plan) != "env_in_git,env_in_git_pull" || len(plan.Commands) > 0 {
		t.Fatalf("plan %+v", plan)
	}
	inOrder(t, plan.Before[0].Text, []string{`git rm --cached 'api/.env' && printf '\n%s\n' '/api/.env' >> .gitignore && git add .gitignore && git commit -m 'Remove api/.env' && git push`})
	inOrder(t, plan.Before[1].Text, []string{"cp -p 'api/.env' .git/kept && { git checkout 'api/.env' && git pull; mkdir -p 'api' && mv .git/kept 'api/.env'; }"})
	if afterCodes(plan) != "git_history" {
		t.Errorf("after the steps %s", afterCodes(plan))
	}
	env.Evidence["repo_differs"] = true
	if plan := secretPlan(t, env, appServer()); noteCodes(plan) != "env_in_git,env_in_git_pull" || afterCodes(plan) != "git_has_another" {
		t.Errorf("another version in the repository: %s, %s", noteCodes(plan), afterCodes(plan))
	}

	// The code of a program is not on a host, so its finding needs none.
	for _, f := range []core.Finding{
		composeInGit(map[string]any{"in_repository": true}),
		secretFinding("secrets.hardcoded_repo_secret", map[string]any{"path": "src/config.py", "key_name": "API_TOKEN", "in_repository": true}),
	} {
		if plan := secretPlan(t, f, nil); plan.TemplateID != remediation.TemplateZT01SecretInCode || noteCodes(plan) != "secret_in_code" || len(plan.Commands) > 0 {
			t.Errorf("%s: plan %+v", f.RuleID, plan)
		}
	}
	for fixed, command := range map[bool]string{
		true:  "sudo chgrp GROUP '/opt/app/config.php' &&\n  sudo chmod o=,g+r '/opt/app/config.php'",
		false: "sudo sh -c 'it=/proc/self/fd/3;",
	} {
		onHost := secretFinding("secrets.hardcoded_repo_secret", map[string]any{
			"path": "/opt/app/config.php", "key_name": "DB_PASSWORD", "in_repository": false, "owner_uid": 1000, "path_is_fixed": fixed,
		})
		if plan := secretPlan(t, onHost, nil); noteCodes(plan) != "host_file" || !strings.Contains(plan.Before[0].Text, command) {
			t.Errorf("a file of the host: %+v", plan)
		}
	}
}

func site(more map[string]any) map[string]any {
	s := map[string]any{
		"url": "https://shop.example.com/.env", "server": "nginx", "exe": "/usr/sbin/nginx", "main_config_path": "/etc/nginx/nginx.conf",
		"config_path": "/etc/nginx/sites-enabled/shop", "line": 1, "fits": true, "public": true, "trusted": true,
	}
	for k, v := range more {
		s[k] = v
	}
	return s
}

func TestHideFromWebsite(t *testing.T) {
	const rule = `'    location ~ /\.env { return 404; } # Added by KYUU, `
	apache := map[string]any{"server": "apache", "exe": "/usr/sbin/apache2", "main_config_path": "/etc/apache2/apache2.conf", "config_path": "/etc/apache2/sites-enabled/shop.conf"}
	caddy := map[string]any{"url": "https://shop.example.com/docker-compose.yml", "server": "caddy", "exe": "/usr/bin/caddy", "main_config_path": "/etc/caddy/Caddyfile", "config_path": "/etc/caddy/Caddyfile"}
	panel := map[string]any{"container": "openresty", "engine": "docker", "main_config_path": "/usr/local/openresty/nginx/conf/nginx.conf", "config_path": "/opt/1panel/www/conf.d/shop.conf", "exe": "/usr/local/openresty/nginx/sbin/nginx"}
	for name, tc := range map[string]struct {
		file, variant, code string
		sites               []map[string]any
		want, undo          []string
		waits               string // is not in the command
	}{
		"nginx": {
			file: "/var/www/shop/.env", variant: "nginx",
			// All lines of a file are in one argument: the command changes each file once, and counts the lines it adds.
			sites: []map[string]any{site(map[string]any{"line": 12}), site(map[string]any{"line": 3}), site(map[string]any{"line": 3}), site(map[string]any{"config_path": "/etc/nginx/a.conf", "line": 7})},
			want:  []string{" kyuu '' '' '/usr/sbin/nginx' '/etc/nginx/nginx.conf' " + rule, "' '7:/etc/nginx/a.conf' '3,12:/etc/nginx/sites-enabled/shop'"},
			undo:  []string{" kyuu '' '' '/usr/sbin/nginx' '/etc/nginx/nginx.conf' " + rule, "' '7:/etc/nginx/a.conf' '3,12:/etc/nginx/sites-enabled/shop'"},
		},
		"Compose file": {
			file: "/var/www/shop/docker-compose.yml", variant: "nginx", sites: []map[string]any{site(map[string]any{"url": "https://shop.example.com/docker-compose.yml"})},
			want: []string{`location ~ /(\.env|docker-compose\.yml$) { return 404; }`},
		},
		"nginx in a container": {
			file: "/opt/1panel/www/shop/.env", variant: "nginx_container", sites: []map[string]any{site(panel)},
			want: []string{" kyuu 'docker' 'openresty' '/usr/local/openresty/nginx/sbin/nginx' '/usr/local/openresty/nginx/conf/nginx.conf' ", " '1:/opt/1panel/www/conf.d/shop.conf'"},
		},
		"Caddy": {
			file: "/srv/shop/docker-compose.yml", variant: "caddy", sites: []map[string]any{site(caddy)},
			want: []string{" kyuu '' '' '/usr/bin/caddy' '/etc/caddy/Caddyfile' '    @kyuu-", " path */.env* */docker-compose.yml # Added by KYUU, ", "\n    handle @kyuu-", " { # Added by KYUU, ",
				"\n        respond 404 # Added by KYUU, ", "\n    } # Added by KYUU, ", "' '1:/etc/caddy/Caddyfile'"},
			undo: []string{" path */.env* */docker-compose.yml # Added by KYUU, ", "' '1:/etc/caddy/Caddyfile'"},
		},
		"Caddy in a container": {
			file: "/srv/shop/.env", variant: "caddy_container",
			sites: []map[string]any{site(map[string]any{"server": "caddy", "container": "caddy", "engine": "docker", "exe": "/usr/bin/caddy", "main_config_path": "/etc/caddy/Caddyfile", "config_path": "/srv/caddy/Caddyfile"})},
			want:  []string{" kyuu 'docker' 'caddy' '/usr/bin/caddy' '/etc/caddy/Caddyfile' ", " path */.env */.env* #", " '1:/srv/caddy/Caddyfile'"},
		},
		"Caddy with a unit of its own": {
			file: "/srv/shop/.env", code: "site_by_hand",
			sites: []map[string]any{site(map[string]any{"server": "caddy", "exe": "/opt/web/caddy", "main_config_path": "/opt/web/Caddyfile", "config_path": "/opt/web/Caddyfile"})},
		},
		"another web server waits": {
			file: "/var/www/shop/.env", variant: "nginx", sites: []map[string]any{site(nil), site(panel)}, want: []string{" '1:/etc/nginx/sites-enabled/shop'"}, waits: "/opt/1panel",
		},
		"one that the commands cannot change comes first": {
			file: "/var/www/shop/.env", variant: "nginx", sites: []map[string]any{site(map[string]any{"main_config_path": "/home/eve/nginx.conf", "trusted": false}), site(nil)},
			want: []string{" '/etc/nginx/nginx.conf' ", " '1:/etc/nginx/sites-enabled/shop'"}, waits: "/home/eve",
		},
		"a link with another name": {
			file: "/etc/shop/settings", variant: "nginx",
			sites: []map[string]any{site(map[string]any{"url": "https://shop.example.com/prod.env"}), site(map[string]any{"url": "https://shop.example.com/old.env", "line": 9})},
			want:  []string{`location ~ /(\.env|prod\.env$) { return 404; }`, " '1:/etc/nginx/sites-enabled/shop'"}, waits: "'9:/etc/nginx",
		},
		"Apache": {
			file: "/var/www/shop/.env", variant: "apache", sites: []map[string]any{site(apache)},
			want: []string{`RedirectMatch 404 "/\.env"`, "tee /etc/apache2/conf-enabled/kyuu-", "apache2ctl -t", "systemctl reload apache2"},
			undo: []string{"rm -f /etc/apache2/conf-enabled/kyuu-", "systemctl reload apache2"},
		},
		"Apache of a panel": {
			file: "/www/wwwroot/shop/.env", code: "site_by_hand",
			sites: []map[string]any{site(map[string]any{"server": "apache", "main_config_path": "/www/server/apache/conf/httpd.conf", "config_path": "/www/server/panel/vhost/apache/shop.conf"})},
		},
		"another account can change the program or its settings": {file: "/var/www/shop/.env", code: "site_by_hand", sites: []map[string]any{site(map[string]any{"trusted": false})}},
		"a name that ends the rule": {file: `/var/www/shop/x) { return 404; } location ~ (b.env`, code: "site_odd_name",
			sites: []map[string]any{site(map[string]any{"url": "https://shop.example.com/x%29%20%7B%20return%20404;%20%7D%20location%20~%20%28b.env", "fits": false})}},
		"a rule there does not help": {file: "/var/www/shop/.env", code: "site_by_hand", sites: []map[string]any{site(map[string]any{"fits": false})}},
		"settings in the image":      {file: "/srv/shop/.env", code: "site_in_image", sites: []map[string]any{site(map[string]any{"container": "shop-web-1", "config_path": ""})}},
	} {
		t.Run(name, func(t *testing.T) {
			plan := secretPlan(t, secretFinding("secrets.on_website", map[string]any{"path": tc.file, "keys": []string{"DB_PASSWORD"}, "websites": tc.sites}), appServer())
			if plan.Variant != tc.variant || noteCodes(plan) != tc.code || (len(plan.Commands) == 1) != (tc.variant != "") || (len(plan.Undo) == 1) != (tc.variant != "") {
				t.Fatalf("plan %+v", plan)
			}
			if afterCodes(plan) != "was_public" {
				t.Errorf("afterwards %q", afterCodes(plan))
			}
			if tc.variant == "" {
				return
			}
			inOrder(t, plan.Commands[0], tc.want)
			inOrder(t, plan.Undo[0], tc.undo)
			if tc.waits != "" && strings.Contains(plan.Commands[0], tc.waits) {
				t.Errorf("%s in\n%s", tc.waits, plan.Commands[0])
			}
		})
	}
}

// Two websites have their settings in one file, or share those of Apache. The rule of each finding is its own, so that
// the undo of one leaves the other.
func TestRulesOfTwoWebsites(t *testing.T) {
	mark := regexp.MustCompile(`kyuu-[0-9a-f]{8}|Added by KYUU, [a-z-]*[0-9a-f]{8}`)
	for server, more := range map[string]map[string]any{
		"nginx":  nil,
		"caddy":  {"server": "caddy", "exe": "/usr/bin/caddy", "main_config_path": "/etc/caddy/Caddyfile", "config_path": "/etc/caddy/Caddyfile"},
		"apache": {"server": "apache", "exe": "/usr/sbin/apache2", "main_config_path": "/etc/apache2/apache2.conf", "config_path": "/etc/apache2/sites-enabled/shop.conf"},
	} {
		marks := map[string]string{}
		for _, file := range []string{"/srv/shop/.env", "/srv/blog/.env"} {
			plan := secretPlan(t, secretFinding("secrets.on_website", map[string]any{"path": file, "keys": []string{"DB_PASSWORD"}, "websites": []map[string]any{site(more)}}), appServer())
			for _, m := range append(mark.FindAllString(plan.Commands[0], -1), mark.FindAllString(plan.Undo[0], -1)...) {
				if other, taken := marks[m]; taken && other != file {
					t.Errorf("%s: %q stands for %s and %s", server, m, file, other)
				}
				marks[m] = file
			}
		}
		if len(marks) < 2 {
			t.Errorf("%s: marks %v", server, marks)
		}
	}
}

// The database gets the new password first: it keeps the one it was started with.
func TestChangeDefaultPassword(t *testing.T) {
	compose := map[string]any{"compose_dir": "/srv/shop", "compose_project": "shop", "compose_files": []string{"/srv/shop/compose.yml"}}
	with := func(more map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range []map[string]any{compose, more} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	for name, tc := range map[string]struct {
		box  core.Fact
		keys []string
		want string
		text []string
	}{
		"postgres": {
			database("shop-db-1", "postgres:16", with(map[string]any{"env_names": []string{"POSTGRES_PASSWORD"}, "settings": []string{"POSTGRES_USER=shop"}})), []string{"POSTGRES_PASSWORD"},
			"default_in_use,change_in_database,start_with_compose",
			[]string{"sudo docker exec -it shop-db-1 psql -d postgres -U shop", `\password shop`, "sudo docker compose -p shop -f /srv/shop/compose.yml up -d"},
		},
		// Without them, docker compose starts a second set of containers, or the same ones without their settings.
		"started with options": {
			database("shop-db-1", "postgres:16", map[string]any{
				"compose_dir": "/srv", "compose_project": "prod", "compose_env_files": []string{"/etc/shop/a.env", "/etc/shop/b.env"},
				"compose_files": []string{"/srv/shop/compose.yml", "/srv/shop/prod.yml"}, "env_names": []string{"POSTGRES_PASSWORD"},
			}), []string{"POSTGRES_PASSWORD"},
			"default_in_use,change_in_database,start_with_compose",
			[]string{"sudo docker compose -p prod --project-directory /srv --env-file /etc/shop/a.env --env-file /etc/shop/b.env -f /srv/shop/compose.yml -f /srv/shop/prod.yml up -d"},
		},
		// Each password has an account of its own.
		"mysql": {
			database("shop-db-1", "mysql:8", with(map[string]any{"env_names": []string{"MYSQL_ROOT_PASSWORD", "MYSQL_USER", "MYSQL_PASSWORD"}, "settings": []string{"MYSQL_USER=shop"}})),
			[]string{"MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD"},
			"default_in_use,change_in_database,change_in_database,start_with_compose",
			[]string{"exec -it shop-db-1 mysql -u root -p", "ALTER USER IF EXISTS 'root'@'%' IDENTIFIED BY '...', 'root'@'localhost' IDENTIFIED BY '...';", "exec -it shop-db-1 mysql -u root -p", "ALTER USER 'shop'@'%' IDENTIFIED BY '...';"},
		},
		"mariadb": {
			database("shop-db-1", "mariadb:11", with(map[string]any{"env_names": []string{"MARIADB_ROOT_PASSWORD"}})), []string{"MARIADB_ROOT_PASSWORD"},
			"default_in_use,change_in_database,start_with_compose", []string{"exec -it shop-db-1 mariadb -u root -p", "'root'@'%'"},
		},
		// The name of the account is written in a way that the collector does not print.
		"unknown account": {
			database("shop-db-1", "postgres:16", with(map[string]any{"env_names": []string{"POSTGRES_PASSWORD", "POSTGRES_USER"}})), []string{"POSTGRES_PASSWORD"},
			"default_in_use,start_with_compose,old_still_works", nil,
		},
		"program that stores it": {
			database("shop-db-1", "mongo:8", with(map[string]any{"env_names": []string{"MONGO_INITDB_ROOT_PASSWORD"}})), []string{"MONGO_INITDB_ROOT_PASSWORD"},
			"default_in_use,start_with_compose,old_still_works", []string{"up -d", "shop-db-1 still takes the old"},
		},
		"program that logs in": {
			database("shop-db-1", "wordpress", with(map[string]any{"env_names": []string{"WORDPRESS_DB_PASSWORD"}})), []string{"WORDPRESS_DB_PASSWORD"}, "default_in_use,start_with_compose", nil,
		},
		"docker run": {
			database("shop-db-1", "postgres:16", map[string]any{"env_names": []string{"POSTGRES_PASSWORD"}}), []string{"POSTGRES_PASSWORD"},
			"default_in_use,change_in_database,start_with_run",
			[]string{`\password postgres`, "sudo docker update --restart no shop-db-1 && sudo docker stop shop-db-1 && sudo docker rename shop-db-1 shop-db-1-old", "--volumes-from shop-db-1-old"},
		},
		// Docker deletes this one when it stops, and its data unless another container has it.
		"docker run --rm": {
			database("shop-db-1", "postgres:16", map[string]any{"env_names": []string{"POSTGRES_PASSWORD"}, "auto_remove": true}), []string{"POSTGRES_PASSWORD"},
			"default_in_use,change_in_database,start_with_run",
			[]string{"sudo docker create --name shop-db-1-data --volumes-from shop-db-1 'postgres:16' && sudo docker stop shop-db-1. ", "--volumes-from shop-db-1-data"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := secretFinding("secrets.default_password", map[string]any{"name": "shop-db-1", "keys": tc.keys})
			plan := secretPlan(t, f, appServer(tc.box))
			if noteCodes(plan) != tc.want || len(plan.Commands) > 0 {
				t.Fatalf("plan %s: %+v", noteCodes(plan), plan)
			}
			text := ""
			for _, n := range plan.Before {
				text += n.Text + "\n"
			}
			inOrder(t, text, tc.text)
		})
	}
}

// The Compose file hands DB_PASSWORD to the database as POSTGRES_PASSWORD.
func TestChangePasswordUnderAnotherName(t *testing.T) {
	shop := map[string]any{"compose_dir": "/srv/shop", "compose_files": []string{"/srv/shop/compose.yml"}, "env_names": []string{"POSTGRES_PASSWORD"}}
	facts := appServer(database("shop-db-1", "postgres:16", shop))
	for want, keys := range map[string][]string{
		"git_history,change_in_database,start_with_compose": {"STRIPE_KEY", "DB_PASSWORD"},
		"git_history,start_with_compose":                    {"STRIPE_KEY"},
	} {
		f := secretFinding("secrets.in_git", map[string]any{"path": "/srv/shop/.env", "repo_path": "/srv/shop", "file_class": "dotenv", "keys": keys})
		if plan := secretPlan(t, f, facts); afterCodes(plan) != want {
			t.Errorf("%v: notes %s, want %s", keys, afterCodes(plan), want)
		}
	}
}
