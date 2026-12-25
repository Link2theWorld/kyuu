package remediation_test

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// containerFact describes a container of the service app in files, which are Compose files by path. more overrides
// what the audit read.
func containerFact(files map[string]string, more map[string]any) core.Fact {
	data := map[string]any{
		"name": "app-1", "engine": "docker", "container_id": "a1", "image": "example.com/app:1", "running_as_root": true,
		"compose_project": "shop", "compose_service": "app", "compose_dir": "/opt/shop",
	}
	var paths, lines []string
	for file, text := range files {
		paths = append(paths, file)
		for i, line := range strings.Split(text, "\n") {
			if line != "" {
				lines = append(lines, fmt.Sprintf("%s:%d:%s", file, i+1, line))
			}
		}
	}
	if slices.Sort(paths); len(paths) > 0 {
		data["compose_files"], data["compose_lines"] = paths, lines
	}
	for k, v := range more {
		data[k] = v
	}
	return hostFact("container.runtime", data["name"].(string), data)
}

// containerPlan is the plan for a finding, without what makes the marks of a change its own.
func containerPlan(f core.Finding, facts ...core.Fact) core.RemediationPlan {
	plan := remediation.AttachRemediations(nil, []core.Finding{f}, append(dockerHost("compose"), facts...))[0].Remediation
	for _, commands := range [][]string{plan.Commands, plan.Undo} {
		for i := range commands {
			commands[i] = ownMark.ReplaceAllString(commands[i], "$1")
		}
	}
	return plan
}

var ownMark = regexp.MustCompile(`(# kyuu-(?:rights|login))-[0-9a-f]{8}`)

func dockerHost(tools ...string) []core.Fact {
	return []core.Fact{
		hostFact("host.meta", "web", map[string]any{"os_id": "debian", "os_version": "12", "collector_version": "2"}),
		hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": append(tools, "sudo", "docker")}),
	}
}

func rightsFinding(containers ...string) core.Finding {
	return core.Finding{
		RuleID: "zt06.container_privileged_and_docker_sock", Asset: core.Asset{Type: "compose", Host: "web"},
		Evidence: map[string]any{"containers": containers},
	}
}

func aiFinding(issues ...string) core.Finding {
	return core.Finding{
		RuleID: "zt02.ai_service_config", Asset: core.Asset{Type: "container", Host: "web"},
		Evidence:    map[string]any{"container": "app-1", "issues": issues},
		Remediation: core.RemediationPlan{TemplateID: remediation.TemplateZT02AIServiceSettings},
	}
}

// Without commands, the plan says why, and what to do instead.
func TestContainerRightsWithoutCommands(t *testing.T) {
	compose := func(service string) map[string]string {
		return map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n    image: example.com/app:1\n" + service}
	}
	privileged := compose("    privileged: true\n")
	for name, tc := range map[string]struct {
		files map[string]string
		more  map[string]any
		notes string
	}{
		"variable of the shell": {files: privileged, more: map[string]any{"privileged": true, "compose_unset": []string{"TAG", "ZONE"}}, notes: "unset_vars"},
		"home of the person":    {files: privileged, more: map[string]any{"privileged": true, "compose_unset": []string{"~", "PWD"}}, notes: "own_vars"},
		"variables of both":     {files: privileged, more: map[string]any{"privileged": true, "compose_unset": []string{"HOME", "TAG"}}, notes: "own_vars,unset_vars"},
		"flag from elsewhere":   {files: compose("    <<: inline\n"), more: map[string]any{"privileged": true}, notes: "by_hand,leave_out,shared_settings"},
		"whole disk":            {files: compose("    volumes:\n      - /:/host\n"), more: map[string]any{"sensitive_host_mounts": []string{"/"}}, notes: "by_hand,mount_less"},
		"home directory":        {files: compose("    volumes:\n      - /home/ops:/srv\n"), more: map[string]any{"writable_mounts": []string{"/home/ops"}}, notes: "by_hand,mount_less"},
		"engine socket":         {files: privileged, more: map[string]any{"privileged": true, "sensitive_host_mounts": []string{"/run/docker.sock"}}, notes: "uses_docker"},
		"socket of containerd":  {files: compose(""), more: map[string]any{"sensitive_host_mounts": []string{"/run/containerd"}}, notes: "controls_host"},
		"system bus":            {files: privileged, more: map[string]any{"privileged": true, "sensitive_host_mounts": []string{"/run/dbus"}}, notes: "controls_host"},
		"containers of its own": {files: privileged, more: map[string]any{"privileged": true, "uses": []string{"containers"}}, notes: "runs_containers"},
		"disk":                  {files: privileged, more: map[string]any{"privileged": true, "uses": []string{"/dev/sda1", "/dev/snd/timer"}}, notes: "needs_rights"},
		"audit without root":    {files: privileged, more: map[string]any{"privileged": true, "uses": []string{"unread"}}, notes: "old_collector"},
		"panel":                 {files: privileged, more: map[string]any{"privileged": true, "paas_platform": "coolify"}, notes: "by_panel,leave_out"},
		"podman":                {files: privileged, more: map[string]any{"privileged": true, "engine": "podman"}, notes: "by_hand,leave_out"},
		"Podman in a service": {more: map[string]any{"privileged": true, "engine": "podman", "service_unit": "app.service", "service_file": "/etc/containers/systemd/app.container"},
			notes: "by_service,leave_out"},
		"docker run": {
			more:  map[string]any{"privileged": true, "uses": []string{"net:wg0"}, "sensitive_host_mounts": []string{"/etc"}},
			notes: "create_again,leave_out,add_options",
		},
	} {
		plan := containerPlan(rightsFinding("app-1"), containerFact(tc.files, tc.more))
		if plan.TemplateID != remediation.TemplateZT06ContainerLeastPrivilege || noteCodes(plan) != tc.notes || len(plan.Commands) > 0 {
			t.Errorf("%s: notes = %s, want %s\n%+v", name, noteCodes(plan), tc.notes, plan)
		}
	}
}

// Who is logged in through a container gets the old one back when nobody confirms, and what shares its network
// starts again with it.
func TestContainerRightsOfATunnel(t *testing.T) {
	files := map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n    image: example.com/app:1\n    privileged: true\n"}
	tunnel := containerFact(files, map[string]any{"privileged": true, "uses": []string{"net:tun0", "/dev/net/tun"}})
	inside := func(project string) core.Fact {
		return containerFact(nil, map[string]any{"name": "ui-1", "compose_project": project, "compose_service": "ui", "network_mode": "container:a1"})
	}
	plan := containerPlan(rightsFinding("app-1"), tunnel, inside("shop"))
	if len(plan.Confirm) != 1 || !strings.Contains(plan.Confirm[0], "kyuu-undo-rights-shop") {
		t.Fatalf("plan = %+v, want a confirmation", plan)
	}
	inOrder(t, plan.Commands[0], []string{
		"ExecStart=-/usr/bin/env systemctl start docker\n",
		"ExecStart=-/usr/bin/env sed -i --follow-symlinks '\\''s/# kyuu-rights: //;/# kyuu-rights/d'\\'' /opt/shop/compose.yml\n",
		"ExecStart=-/usr/bin/env docker compose -p shop -f /opt/shop/compose.yml up -d --no-deps app ui\n",
		"systemd-run", "/opt/shop/compose.yml|app|||0|keep|cap_add: [NET_ADMIN]|devices: [/dev/net/tun]' ", "docker compose -p shop -f /opt/shop/compose.yml &&\n",
		"sudo systemd-run --quiet --collect --wait --pipe sh -c", "'shop' 'app ui' '/opt/shop/compose.yml' docker compose -p shop -f /opt/shop/compose.yml",
	})
	inOrder(t, plan.Undo[0], []string{"sudo sed ", "sudo systemd-run --quiet --collect --wait --pipe docker compose -p shop -f /opt/shop/compose.yml up -d --no-deps app ui"})
	if noteCodes(plan) != "starts_again,cuts_logins,keeps_rights" {
		t.Errorf("notes = %+v", plan.Before)
	}
	if back, _, _ := strings.Cut(plan.Commands[0], "[Install]"); strings.Contains(strings.ReplaceAll(back, `'\''`, "'"), `\`) {
		t.Errorf("systemd refuses the backslash in\n%s", back)
	}

	if plan := containerPlan(rightsFinding("app-1"), tunnel, inside("other")); len(plan.Commands) > 0 || noteCodes(plan) != "by_hand,leave_out,add_options" {
		t.Errorf("a container of another project loses its network: %+v", plan)
	}

	openrc := hostFact("host.services", "web", map[string]any{"init": "openrc", "tools": []string{"compose", "sudo", "docker"}})
	if plan := containerPlan(rightsFinding("app-1"), tunnel, openrc); len(plan.Commands) > 0 || noteCodes(plan) != "need_systemd" {
		t.Errorf("nothing undoes the change: %+v", plan)
	}
}

// A project started with its own directory, settings file and more than one Compose file keeps them.
func TestContainerRightsOfTheWholeProject(t *testing.T) {
	const app = "services:\n    app:\n        image: example.com/app:1\n"
	fact := containerFact(map[string]string{
		"/srv/a/compose.yml": app + "        cap_add:\n            - NET_RAW\n", "/srv/a/more files.yml": app + "        privileged: true\n",
	}, map[string]any{"privileged": true, "network_mode": "host", "compose_env_files": []string{"prod.env"}})
	db := containerFact(map[string]string{
		"/srv/a/compose.yml": app + "    db:\n        image: example.com/db:1\n        privileged: true\n", "/srv/a/more files.yml": app,
	}, map[string]any{"name": "db-1", "privileged": true, "compose_service": "db", "sensitive_host_mounts": []string{"/var/run/docker.sock"}})

	plan := containerPlan(rightsFinding("app-1", "db-1"), fact, db)
	if noteCodes(plan) != "starts_again,keeps_rights,uses_docker" || plan.Before[2].Args["name"] != "db-1" {
		t.Errorf("notes = %+v", plan.Before)
	}
	const compose = "docker compose -p shop --project-directory /opt/shop --env-file /opt/shop/prod.env -f /srv/a/compose.yml -f '/srv/a/more files.yml'"
	inOrder(t, plan.Commands[0], []string{
		"'/srv/a/more files.yml|app|privileged||1|cut\n/srv/a/more files.yml|app|||0|keep|cap_add: [NET_ADMIN]' ", " " + compose + " &&\n",
		"sudo sh -c", "'shop' 'app' '/srv/a/more files.yml' " + compose,
	})
	if want := "sudo sed -i --follow-symlinks 's/# kyuu-rights: //;/# kyuu-rights/d' '/srv/a/more files.yml' &&\n  sudo " + compose + " up -d --no-deps app"; plan.Undo[0] != want {
		t.Errorf("undo\n%s\nwant\n%s", plan.Undo[0], want)
	}
}

// Labels of a container are written by whoever made it.
func TestContainerRightsWithNamesThatAreCommands(t *testing.T) {
	const compose = "services:\n  app:\n    privileged: true\n"
	for label, more := range map[string]map[string]any{
		"project": {"compose_project": "a$(id)"}, "service": {"compose_service": "a;id"}, "directory": {"compose_dir": "/opt/$(id)"},
		"settings file": {"compose_env_files": []string{"a'id'"}},
	} {
		more["privileged"], more["uses"] = true, []string{"net:wg0"}
		plan := containerPlan(rightsFinding("app-1"), containerFact(map[string]string{"/opt/shop/compose.yml": compose}, more))
		if len(plan.Commands) > 0 || noteCodes(plan) != "by_hand,leave_out,add_options" {
			t.Errorf("%s: %+v", label, plan)
		}
	}
}

func TestContainerRightsWithoutTheComposePlugin(t *testing.T) {
	fact := containerFact(map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n    privileged: true\n"}, map[string]any{"privileged": true})
	for _, tc := range []struct{ tool, path, want string }{
		{"compose", "/usr/local/bin/docker-compose", "' docker compose -p"},
		{"docker-compose", "", "' docker-compose -p"},
		{"docker-compose", "/usr/local/bin/docker-compose", "' /usr/local/bin/docker-compose -p"},
		{"nft", "", ""},
	} {
		services := hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{tc.tool, "sudo"}, "paths": []string{tc.path}})
		plan := remediation.AttachRemediations(nil, []core.Finding{rightsFinding("app-1")}, append(dockerHost(), services, fact))[0].Remediation
		if tc.want == "" {
			if len(plan.Commands) > 0 || noteCodes(plan) != "need_compose" {
				t.Errorf("%s: %+v", tc.tool, plan)
			}
		} else if len(plan.Commands) != 1 || !strings.Contains(plan.Commands[0], tc.want) {
			t.Errorf("%s: want %q in %q", tc.tool, tc.want, plan.Commands)
		}
	}
}

// The collector of v0.7.1 does not tell what a container uses of its rights, nor how its Compose file is written.
func TestContainersOfAnOldCollector(t *testing.T) {
	old := hostFact("host.meta", "web", map[string]any{"os_id": "debian", "os_version": "12"})
	fact := containerFact(map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n    privileged: true\n"}, map[string]any{"privileged": true})
	login := core.Finding{
		RuleID: "zt02.ai_service_config", Asset: core.Asset{Type: "container", Host: "web"},
		Evidence:    map[string]any{"container": "app-1", "issues": []string{"signup_open"}},
		Remediation: core.RemediationPlan{TemplateID: remediation.TemplateZT02AIServiceSettings},
	}
	for _, f := range remediation.AttachRemediations(nil, []core.Finding{rightsFinding("app-1"), login}, []core.Fact{old, fact}) {
		if plan := f.Remediation; len(plan.Commands) > 0 || noteCodes(plan) != "old_collector" {
			t.Errorf("%s: %+v", f.RuleID, plan)
		}
	}
}

// Only what hands over the host counts: root in a container is not root on the host.
func TestContainerGrants(t *testing.T) {
	for name, tc := range map[string]struct {
		data map[string]any
		want string
	}{
		"root":                      {map[string]any{}, "[]"},
		"privileged without root":   {map[string]any{"privileged": true, "running_as_root": false}, "[{privileged }]"},
		"socket of Docker":          {map[string]any{"docker_sock_mounted": true}, "[{socket /var/run/docker.sock}]"},
		"socket of Podman":          {map[string]any{"sensitive_host_mounts": []string{"/run/podman/podman.sock"}, "read_only_mounts": []string{"/run/podman/podman.sock"}}, "[{socket /run/podman/podman.sock}]"},
		"socket for Portainer":      {map[string]any{"image": "docker.io/portainer/portainer-ce:2.33.6", "docker_sock_mounted": true}, "[]"},
		"full rights for Portainer": {map[string]any{"image": "portainer/portainer-ce", "docker_sock_mounted": true, "privileged": true}, "[{privileged }]"},
		"directory for Portainer":   {map[string]any{"image": "portainer/portainer-ce", "sensitive_host_mounts": []string{"/var/run"}}, "[{socket /var/run}]"},
		"directory with the socket": {map[string]any{"sensitive_host_mounts": []string{"/var/run"}, "read_only_mounts": []string{"/var/run"}}, "[{socket /var/run}]"},
		"disk to read":              {map[string]any{"sensitive_host_mounts": []string{"/"}, "read_only_mounts": []string{"/"}}, "[{socket /}]"},
		"disk to read without root": {map[string]any{"sensitive_host_mounts": []string{"/"}, "read_only_mounts": []string{"/"}, "running_as_root": false}, "[]"},
		"clock and certificates":    {map[string]any{"sensitive_host_mounts": []string{"/etc/localtime", "/etc/letsencrypt", "/home/app/data"}}, "[]"},
		"settings to read":          {map[string]any{"sensitive_host_mounts": []string{"/etc"}, "read_only_mounts": []string{"/etc"}}, "[]"},
		"settings to write": {map[string]any{"sensitive_host_mounts": []string{"/etc", "/etc/cron.d", "/root/.ssh", "/home/ops/.ssh", "/var/lib/docker"}},
			"[{mount /etc} {mount /etc/cron.d} {mount /root/.ssh} {mount /home/ops/.ssh} {mount /var/lib/docker}]"},
		"directories above them": {map[string]any{"writable_mounts": []string{"/", "/home", "/home/ops", "/root", "/root/.config", "/usr/local", "/var", "/var/lib"}},
			"[{mount /} {mount /home} {mount /home/ops} {mount /root} {mount /root/.config} {mount /usr/local} {mount /var} {mount /var/lib}]"},
		"files in them": {map[string]any{"sensitive_host_mounts": []string{"/etc/cron.d/report", "/root/.ssh/authorized_keys"}, "writable_mounts": []string{"/home/ops/.bashrc", "/usr/bin/docker", "/lib/modules", "/var/lib/docker/containers"}},
			"[{mount /etc/cron.d/report} {mount /root/.ssh/authorized_keys} {mount /home/ops/.bashrc} {mount /usr/bin/docker} {mount /lib/modules} {mount /var/lib/docker/containers}]"},
		"directory of containerd": {map[string]any{"sensitive_host_mounts": []string{"/run/containerd", "/var/run/podman"}, "read_only_mounts": []string{"/run/containerd"}}, "[{socket /run/containerd} {socket /var/run/podman}]"},
		"systemd": {map[string]any{"sensitive_host_mounts": []string{"/run/dbus", "/var/run/dbus/system_bus_socket", "/run/systemd/journal"}, "read_only_mounts": []string{"/run/dbus"}},
			"[{systemd /run/dbus} {systemd /var/run/dbus/system_bus_socket}]"},
		"systemd, kept away by the kernel": {map[string]any{"sensitive_host_mounts": []string{"/run/dbus"}, "confined": true}, "[]"},
		"systemd without root":             {map[string]any{"sensitive_host_mounts": []string{"/run/dbus"}, "running_as_root": false}, "[]"},
		"processes of the host":            {map[string]any{"dangerous_caps": []string{"SYS_PTRACE"}, "pid_mode": "host"}, "[{capability SYS_PTRACE}]"},
		"processes of the host, kept away": {map[string]any{"dangerous_caps": []string{"SYS_PTRACE"}, "pid_mode": "host", "confined": true}, "[]"},
		"data":                             {map[string]any{"writable_mounts": []string{"/home/ops/shop/data", "/home/ops/.config/shop", "/root/shop", "/root/.ssh/known_hosts", "/opt/shop", "/var/log", "/usr/share/zoneinfo/UTC", "/var/lib/docker/volumes/shop_data/_data", "/etc/letsencrypt", "/sys/fs/cgroup", "/proc/meminfo"}}, "[]"},
		"settings without root":            {map[string]any{"sensitive_host_mounts": []string{"/etc"}, "running_as_root": false}, "[]"},
		"capabilities":                     {map[string]any{"dangerous_caps": []string{"NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE", "SYS_ADMIN", "ALL"}}, "[{capability SYS_ADMIN} {capability ALL}]"},
		"keys of the cluster": {map[string]any{"sensitive_host_mounts": []string{"/etc/rancher/k3s", "/etc/kubernetes/manifests", "/run/containerd"}, "read_only_mounts": []string{"/etc/rancher/k3s", "/etc/kubernetes/manifests"}},
			"[{cluster /etc/rancher/k3s} {socket /run/containerd}]"},
		"pods that the node starts": {map[string]any{"sensitive_host_mounts": []string{"/etc/kubernetes/manifests"}}, "[{mount /etc/kubernetes/manifests}]"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := fmt.Sprint(remediation.ContainerFromFact(containerFact(nil, tc.data)).Grants()); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

// A container without root has the rights of an account of the host with the same number.
func TestContainerGrantsOfAnAccount(t *testing.T) {
	account := func(name string, uid int, home string, more map[string]any) core.Fact {
		data := map[string]any{"username": name, "uid": uid, "home": home, "interactive_shell": true}
		maps.Copy(data, more)
		return hostFact("host.user", name, data)
	}
	accounts := []core.Fact{
		account("ops", 1000, "/home/ops", map[string]any{"sudo_all": true}), account("ci", 1001, "/data/ci", map[string]any{"groups": []string{"docker"}}),
		account("web", 1002, "/home/web", nil), account("root", 0, "/root", nil),
	}
	mounts := []string{"/", "/data", "/etc", "/home", "/home/ops", "/home/ops/.ssh/authorized_keys", "/home/ops/shop", "/home/web", "/data/ci/.bashrc"}
	for uid, want := range map[int]string{
		1000: "[{mount /} {mount /home} {mount /home/ops} {mount /home/ops/.ssh/authorized_keys}]",
		1001: "[{mount /} {mount /data} {mount /data/ci/.bashrc}]", 1002: "[]", 1003: "[]",
	} {
		fact := containerFact(nil, map[string]any{"running_as_root": false, "uids": []int{uid}, "writable_mounts": mounts})
		if got := fmt.Sprint(remediation.Hosts(append(accounts, fact))["web"].Containers[0].Grants()); got != want {
			t.Errorf("%d: got %s, want %s", uid, got, want)
		}
	}
}

// What comes before and after a change to an AI service, and what to do where the commands cannot make it.
func TestAIServiceSettings(t *testing.T) {
	const image = "    image: example.com/app:1\n"
	compose := func(service string) map[string]string {
		return map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n" + service}
	}
	plan := func(issue string, files map[string]string, more map[string]any) core.RemediationPlan {
		data := map[string]any{"mount_points": []string{"/app/backend/data"}}
		maps.Copy(data, more)
		return containerPlan(aiFinding(issue), containerFact(files, data))
	}
	for name, files := range map[string]map[string]string{
		"environment on one line": compose("    environment: inline\n"), "environment from elsewhere": compose("    <<: inline\n    image: example.com/app:1\n"),
	} {
		if p := plan("signup_open", files, nil); len(p.Commands) > 0 || strings.TrimSuffix(noteCodes(p), ",shared_settings") != "by_hand,add_options" || p.Before[1].Args["options"] != "environment: ENABLE_SIGNUP=false" {
			t.Errorf("%s: %+v", name, p)
		}
	}

	webui := compose(image + "    environment:\n      WEBUI_AUTH:\n")
	p := containerPlan(aiFinding("login_off", "signup_open"), containerFact(webui, map[string]any{"mount_points": []string{"/app/backend"}}))
	if len(p.After) != 2 || p.After[0].Code != "new_login" || p.After[1].Code != "old_accounts" || p.Variant != "open-webui-login" {
		t.Errorf("plan = %+v", p)
	}
	p = plan("login_off", webui, nil)
	if noteCodes(p) != "no_way_back,starts_again" || len(p.Undo) > 0 || p.After[0].Code != "new_login" {
		t.Errorf("plan = %+v", p)
	}

	// The chats and the new password are gone with the old container when they are in no volume.
	inside := map[string]any{"mount_points": []string{"/app/backend/data2"}}
	for _, issue := range []string{"login_off", "signup_open"} {
		p = plan(issue, webui, inside)
		if noteCodes(p) != "data_inside" || len(p.Commands) > 0 || p.Before[0].Args["command"] != "sudo docker stop app-1 && sudo docker cp -a app-1:/app/backend/data /opt/shop/open-webui-data" {
			t.Errorf("%s: %+v", issue, p)
		}
		if p = plan(issue, nil, map[string]any{"mount_points": nil, "compose_dir": ""}); noteCodes(p) != "data_inside" || p.Before[0].Args["dir"] != "/opt/open-webui-data" {
			t.Errorf("%s without a Compose file: %+v", issue, p)
		}
	}
	inside["env_names"] = []string{"DATABASE_URL"}
	if p = plan("signup_open", webui, inside); len(p.Commands) != 1 {
		t.Errorf("the chats are in a database: %+v", p)
	}

	p = plan("no_key", compose(image), nil)
	if p.After[0].Args["command"] != "sudo grep ^LITELLM_MASTER_KEY= /opt/shop/.env" {
		t.Errorf("plan = %+v", p)
	}

	// What strangers got before the change stays with them.
	fixedKey := map[string]any{"env_names": []string{"WEBUI_AUTH", "WEBUI_SECRET_KEY"}}
	noKey := map[string]any{"env_names": []string{"WEBUI_AUTH", "WEBUI_SECRET_KEY"}, "settings": []string{"WEBUI_AUTH=False", "WEBUI_SECRET_KEY="}}
	database := map[string]any{"env_names": []string{"DATABASE_URL"}}
	for _, tc := range []struct {
		issue string
		files map[string]string
		more  map[string]any
		want  string
	}{
		{"login_off", webui, fixedKey, "new_login,old_logins"}, {"login_off", webui, noKey, "new_login"}, {"login_off", nil, fixedKey, "old_logins"},
		{"signup_open", webui, nil, "old_accounts"}, {"signup_open", nil, nil, "old_accounts"},
		{"no_key", compose(image), nil, "new_key"}, {"no_key", compose(image), database, "new_key,old_keys"}, {"default_key", nil, database, "old_keys"},
		{"default_key_in_file", nil, database, "old_keys"}, {"proxy_auth_off", nil, nil, "key_in_log"},
	} {
		var codes []string
		for _, n := range plan(tc.issue, tc.files, tc.more).After {
			codes = append(codes, n.Code)
		}
		if got := strings.Join(codes, ","); got != tc.want {
			t.Errorf("%s, Compose %v, %v: afterwards %s, want %s", tc.issue, tc.files != nil, tc.more, got, tc.want)
		}
	}

	for issue, want := range map[string]string{
		"login_off": "create_again,add_options,change_login", "signup_open": "create_again,add_options", "default_key": "create_again,add_options,choose_key",
		"proxy_auth_off": "starts_programs,create_again,add_options", "default_key_in_file": "key_in_file",
	} {
		if p := plan(issue, nil, nil); len(p.Commands) > 0 || noteCodes(p) != want {
			t.Errorf("%s without a Compose file: %+v, want %s", issue, p, want)
		}
	}
}

// The page of MCP Inspector gives its token to everybody who loads it, so only the host goes on reaching it.
func TestWayIntoMCPInspector(t *testing.T) {
	const image = "    image: ghcr.io/modelcontextprotocol/inspector:latest\n    environment:\n      - DANGEROUSLY_OMIT_AUTH\n"
	for name, tc := range map[string]struct {
		service string
		ports   []int // that the container has on the host
		notes   string
		command string // of the way in
	}{
		"ports in a list": {
			service: "    ports:\n      - \"6274:6274\"\n      - 0.0.0.0:6275:6275/tcp\n", ports: []int{6274, 6275},
			notes: "starts_programs,host_only,starts_again", command: "ssh -L 6274:127.0.0.1:6274 -L 6275:127.0.0.1:6275 <user>@<server>",
		},
		"port that a variable sets": {
			service: "    ports:\n      - ${PORT}:6274\n", ports: []int{6274},
			notes: "starts_programs,host_only,by_hand,leave_out,add_options", command: "ssh -L 6274:127.0.0.1:6274 <user>@<server>",
		},
		"ports from elsewhere": {
			service: "    <<: inline\n", ports: []int{6274},
			notes: "starts_programs,host_only,by_hand,leave_out,add_options,shared_settings", command: "ssh -L 6274:127.0.0.1:6274 <user>@<server>",
		},
		"no port": {notes: "starts_programs,starts_again"},
	} {
		facts := []core.Fact{containerFact(map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n" + image + tc.service}, nil)}
		for _, port := range tc.ports {
			facts = append(facts, hostFact("host.socket", fmt.Sprint(port), map[string]any{"proto": "tcp", "bind_address": "0.0.0.0", "port": port, "container": "app-1", "published": true}))
		}
		p := containerPlan(aiFinding("proxy_auth_off"), facts...)
		if noteCodes(p) != tc.notes || (len(p.Commands) > 0) != strings.HasSuffix(tc.notes, "starts_again") {
			t.Fatalf("%s: notes = %s, want %s\n%+v", name, noteCodes(p), tc.notes, p)
		}
		if len(p.Commands) == 0 {
			if leave, add := p.Before[3].Args["options"], p.Before[4].Args["options"]; leave != "ports: 6274:…" || add != "environment: DANGEROUSLY_OMIT_AUTH=, ports: 127.0.0.1:6274:…" {
				t.Errorf("%s: leave out %s, add %s", name, leave, add)
			}
		}
		if got := p.After[len(p.After)-1]; got.Code != "key_in_log" || got.Args["command"] != "sudo docker logs app-1 2>&1 | grep -i token" {
			t.Errorf("%s: after = %+v", name, p.After)
		}
		if tc.command != "" && p.After[0].Args["command"] != tc.command {
			t.Errorf("%s: after = %+v, want %s", name, p.After, tc.command)
		}
	}
}
