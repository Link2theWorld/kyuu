package remediation_test

import (
	"cmp"
	"fmt"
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

const composeUp = " &&\n  sudo docker compose -p shop -f /opt/shop/compose.yml up -d --no-deps "

// The commands change the lines that give a container too much, leave it what its programs use, and nothing else.
func TestContainerRights(t *testing.T) {
	compose := func(service string) map[string]string {
		return map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n    image: example.com/app:1\n" + service}
	}
	privileged := compose("    privileged: true\n")
	mount := func(volumes string) map[string]string { return compose("    volumes:\n" + volumes) }
	etc := map[string]any{"sensitive_host_mounts": []string{"/etc"}}

	for name, tc := range map[string]struct {
		files map[string]string
		more  map[string]any
		edits string // of sed, without those that undo an earlier run
		up    string // the services that start again
		notes string
	}{
		"needless flag": {
			files: privileged, more: map[string]any{"privileged": true},
			edits: `s|^( *)(privileged: true([[:space:]].*)?)$|\1# kyuu-rights: \2|`, up: "app", notes: "starts_again",
		},
		"virtual machine": {
			files: privileged, more: map[string]any{"privileged": true, "uses": []string{"/dev/kvm"}, "network_mode": "host"},
			edits: `s|^( *)(privileged: true([[:space:]].*)?)$|\1cap_add: [NET_ADMIN] # kyuu-rights\n\1devices: [/dev/kvm] # kyuu-rights\n\1# kyuu-rights: \2|`,
			up:    "app", notes: "starts_again,keeps_rights,needs_devices",
		},
		"devices, and lists that are there": {
			files: compose("    privileged: true\n    cap_add: [NET_RAW]\n    devices:\n      - /dev/fuse2\n"),
			more:  map[string]any{"privileged": true, "network_mode": "host", "uses": []string{"/dev/dri/renderD128", "/dev/dri/card0", "/dev/ttyUSB0"}},
			edits: `s|^( *)(privileged: true([[:space:]].*)?)$|\1# kyuu-rights: \2|;` +
				`s|^( *)(cap_add: \[NET_RAW\]([[:space:]].*)?)$|\1cap_add: [NET_RAW, NET_ADMIN] # kyuu-rights\n\1# kyuu-rights: \2|;` +
				`s|^( *)(- /dev/fuse2([[:space:]].*)?)$|\1- /dev/dri # kyuu-rights\n\1- /dev/ttyUSB0 # kyuu-rights\n&|`,
			up: "app", notes: "starts_again,keeps_rights,needs_devices",
		},
		"capability in a list": {
			files: compose("    cap_add:\n      - CAP_SYS_ADMIN\n      - NET_ADMIN\n"), more: map[string]any{"dangerous_caps": []string{"SYS_ADMIN", "NET_ADMIN"}},
			edits: `s|^( *)(- CAP_SYS_ADMIN([[:space:]].*)?)$|\1# kyuu-rights: \2|`, up: "app", notes: "starts_again",
		},
		"only capability in a list": {
			files: compose("    cap_add:\n      - SYS_MODULE\n"), more: map[string]any{"dangerous_caps": []string{"SYS_MODULE"}},
			edits: `s|^( *)(cap_add:([[:space:]].*)?)$|\1# kyuu-rights: \2|;s|^( *)(- SYS_MODULE([[:space:]].*)?)$|\1# kyuu-rights: \2|`,
			up:    "app", notes: "starts_again",
		},
		"capabilities on one line": {
			files: compose("    cap_add: [SYS_ADMIN, NET_ADMIN]\n"), more: map[string]any{"dangerous_caps": []string{"SYS_ADMIN", "NET_ADMIN"}},
			edits: `s|^( *)(cap_add: \[SYS_ADMIN, NET_ADMIN\]([[:space:]].*)?)$|\1cap_add: [NET_ADMIN] # kyuu-rights\n\1# kyuu-rights: \2|`,
			up:    "app", notes: "starts_again",
		},
		"writable directory": {
			files: mount("      - \"/etc/:/host/etc:rw,rslave\"\n      - data:/data\n"), more: etc,
			edits: `s|^( *)(- "/etc/:/host/etc:rw,rslave"([[:space:]].*)?)$|\1- "/etc/:/host/etc:rslave,ro" # kyuu-rights\n\1# kyuu-rights: \2|`,
			up:    "app", notes: "starts_again,read_only",
		},
		"writable directory, long form": {
			files: mount("      - type: bind\n        source: /etc\n        target: /host/etc\n"), more: etc,
			edits: `s|^( *)(source: /etc([[:space:]].*)?)$|\1read_only: true # kyuu-rights\n&|`, up: "app", notes: "starts_again,read_only",
		},
		"writable directory, long form that starts with it": {
			files: mount("      - source: /etc\n        type: bind\n        target: /host/etc\n"), more: etc,
			edits: `s|^( *)(target: /host/etc([[:space:]].*)?)$|\1read_only: true # kyuu-rights\n&|`, up: "app", notes: "starts_again,read_only",
		},
		"writable directory, long form that says so": {
			files: mount("      - source: /etc\n        target: /host/etc\n        read_only: false\n"), more: etc,
			edits: `s|^( *)(read_only: false([[:space:]].*)?)$|\1read_only: true # kyuu-rights\n\1# kyuu-rights: \2|`, up: "app", notes: "starts_again,read_only",
		},
		"variable of the shell": {files: privileged, more: map[string]any{"privileged": true, "compose_unset": []string{"TAG", "ZONE"}}, notes: "unset_vars"},
		"flag from elsewhere":   {files: compose("    <<:\n"), more: map[string]any{"privileged": true}, notes: "by_hand,leave_out"},
		"flag that a variable sets": {
			files: compose("    privileged: ${ALL_RIGHTS}\n"), more: map[string]any{"privileged": true},
			edits: `s|^( *)(privileged: \$\{ALL_RIGHTS\}([[:space:]].*)?)$|\1# kyuu-rights: \2|`, up: "app", notes: "starts_again",
		},
		"whole disk":    {files: mount("      - /:/host\n"), more: map[string]any{"sensitive_host_mounts": []string{"/"}}, notes: "by_hand,leave_out"},
		"engine socket": {files: privileged, more: map[string]any{"privileged": true, "sensitive_host_mounts": []string{"/run/docker.sock"}}, notes: "uses_docker"},
		"containers of its own": {
			files: privileged, more: map[string]any{"privileged": true, "uses": []string{"containers"}}, notes: "runs_containers",
		},
		"disk":   {files: privileged, more: map[string]any{"privileged": true, "uses": []string{"/dev/sda1", "/dev/snd/timer"}}, notes: "needs_rights"},
		"panel":  {files: privileged, more: map[string]any{"privileged": true, "paas_platform": "coolify"}, notes: "by_panel,leave_out"},
		"podman": {files: privileged, more: map[string]any{"privileged": true, "engine": "podman"}, notes: "by_hand,leave_out"},
		"Podman in a service": {more: map[string]any{"privileged": true, "engine": "podman", "service_unit": "app.service", "service_file": "/etc/containers/systemd/app.container"},
			notes: "by_service,leave_out"},
		"docker run": {
			more:  map[string]any{"privileged": true, "uses": []string{"net:wg0"}, "sensitive_host_mounts": []string{"/etc"}},
			notes: "create_again,leave_out,add_options",
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := containerPlan(rightsFinding("app-1"), containerFact(tc.files, tc.more))
			if plan.TemplateID != remediation.TemplateZT06ContainerLeastPrivilege || noteCodes(plan) != tc.notes {
				t.Fatalf("notes = %s, want %s\n%+v", noteCodes(plan), tc.notes, plan)
			}
			if tc.edits == "" {
				if len(plan.Commands) > 0 {
					t.Fatalf("commands = %q", plan.Commands)
				}
				return
			}
			const back = `/^  app:/,/^ {0,2}[^[:space:]#]/{s/# kyuu-rights: //;/# kyuu-rights/d`
			want := "sudo sed -i -E --follow-symlinks '" + back + ";" + tc.edits + "}' /opt/shop/compose.yml &&\n  sudo grep '# kyuu-rights' /opt/shop/compose.yml" + composeUp + tc.up
			undo := "sudo sed -i -E --follow-symlinks '" + back + "}' /opt/shop/compose.yml" + composeUp + tc.up
			if plan.Variant != "compose" || len(plan.Commands) != 1 || plan.Commands[0] != want {
				t.Errorf("commands\n%s\nwant\n%s", strings.Join(plan.Commands, "\n"), want)
			}
			if len(plan.Undo) != 1 || plan.Undo[0] != undo {
				t.Errorf("undo\n%s\nwant\n%s", strings.Join(plan.Undo, "\n"), undo)
			}
		})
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
		"ExecStart=-/usr/bin/env sed -i -E --follow-symlinks '\\''/^  app:/",
		"ExecStart=-/usr/bin/env docker compose -p shop -f /opt/shop/compose.yml up -d --no-deps app ui\n",
		"systemd-run", `\1cap_add: [NET_ADMIN] # kyuu-rights\n\1devices: [/dev/net/tun] # kyuu-rights\n`,
		"sudo systemd-run --quiet --collect --wait --pipe docker compose -p shop -f /opt/shop/compose.yml up -d --no-deps app ui",
	})
	inOrder(t, plan.Undo[0], []string{"sudo sed ", "sudo systemd-run --quiet --collect --wait --pipe docker compose -p shop -f /opt/shop/compose.yml up -d --no-deps app ui"})
	if noteCodes(plan) != "starts_again,cuts_logins,keeps_rights" {
		t.Errorf("notes = %+v", plan.Before)
	}
	if back, _, _ := strings.Cut(plan.Commands[0], "[Install]"); strings.Contains(back, `\1`) || strings.Contains(back, `\.`) {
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
	inOrder(t, plan.Commands[0], []string{
		`'/^    app:/,/^ {0,4}[^[:space:]#]/{`, `\1cap_add: [NET_ADMIN] # kyuu-rights\n\1# kyuu-rights: \2|}' '/srv/a/more files.yml' &&`,
		"docker compose -p shop --project-directory /opt/shop --env-file /opt/shop/prod.env -f /srv/a/compose.yml -f '/srv/a/more files.yml' up -d --no-deps app",
	})
	if strings.Contains(plan.Commands[0], "db") || strings.Contains(plan.Commands[0], "sed -i -E --follow-symlinks '/^    app:/,/^ {0,4}[^[:space:]#]/{s/# kyuu-rights: //;/# kyuu-rights/d}' /srv/a/compose.yml") {
		t.Errorf("more than needed changes in\n%s", plan.Commands[0])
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
		{"compose", "/usr/local/bin/docker-compose", "sudo docker compose -p"},
		{"docker-compose", "", "sudo docker-compose -p"},
		{"docker-compose", "/usr/local/bin/docker-compose", "sudo /usr/local/bin/docker-compose -p"},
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
		"directory with the socket": {map[string]any{"sensitive_host_mounts": []string{"/var/run"}, "read_only_mounts": []string{"/var/run"}}, "[{socket /var/run}]"},
		"disk to read":              {map[string]any{"sensitive_host_mounts": []string{"/"}, "read_only_mounts": []string{"/"}}, "[{socket /}]"},
		"disk to read without root": {map[string]any{"sensitive_host_mounts": []string{"/"}, "read_only_mounts": []string{"/"}, "running_as_root": false}, "[]"},
		"clock and certificates":    {map[string]any{"sensitive_host_mounts": []string{"/etc/localtime", "/etc/letsencrypt", "/home/app/data"}}, "[]"},
		"settings to read":          {map[string]any{"sensitive_host_mounts": []string{"/etc"}, "read_only_mounts": []string{"/etc"}}, "[]"},
		"settings to write": {map[string]any{"sensitive_host_mounts": []string{"/etc", "/etc/cron.d", "/root/.ssh", "/home/ops/.ssh", "/var/lib/docker"}},
			"[{mount /etc} {mount /etc/cron.d} {mount /root/.ssh} {mount /home/ops/.ssh} {mount /var/lib/docker}]"},
		"settings without root": {map[string]any{"sensitive_host_mounts": []string{"/etc"}, "running_as_root": false}, "[]"},
		"capabilities":          {map[string]any{"dangerous_caps": []string{"NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE", "SYS_ADMIN", "ALL"}}, "[{capability SYS_ADMIN} {capability ALL}]"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := fmt.Sprint(remediation.ContainerFromFact(containerFact(nil, tc.data)).Grants()); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}
}

// The setting goes into the Compose file in the form that is there, and into the last file that decides.
func TestAIServiceSettings(t *testing.T) {
	const image = "    image: example.com/app:1\n"
	compose := func(service string) map[string]string {
		return map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n" + service}
	}
	plan := func(issue string, files map[string]string, more map[string]any) core.RemediationPlan {
		return containerPlan(aiFinding(issue), containerFact(files, more))
	}
	for name, tc := range map[string]struct {
		files map[string]string
		file  string
		edits string
	}{
		"entry of a map": {
			files: compose(image + "    environment:\n      ENABLE_SIGNUP:\n      TZ:\n"),
			edits: `s|^( *)((- *)?[^A-Za-z0-9_#]?ENABLE_SIGNUP([^A-Za-z0-9_].*)?)$|\1ENABLE_SIGNUP: "false" # kyuu-login\n\1# kyuu-login: \2|`,
		},
		"entry of a list": {
			files: compose(image + "    environment:\n      - TZ\n      - ENABLE_SIGNUP\n"),
			edits: `s|^( *)((- *)?[^A-Za-z0-9_#]?ENABLE_SIGNUP([^A-Za-z0-9_].*)?)$|\1- ENABLE_SIGNUP=false # kyuu-login\n\1# kyuu-login: \2|`,
		},
		"map without it": {
			files: compose(image + "    environment:\n      TZ:\n"),
			edits: `s|^( *)((- *)?[^A-Za-z0-9_#]?TZ([^A-Za-z0-9_].*)?)$|\1ENABLE_SIGNUP: "false" # kyuu-login\n&|`,
		},
		"list without it": {
			files: compose(image + "    environment:\n      - TZ\n"),
			edits: `s|^( *)((- *)?[^A-Za-z0-9_#]?TZ([^A-Za-z0-9_].*)?)$|\1- ENABLE_SIGNUP=false # kyuu-login\n&|`,
		},
		"no environment": {
			files: compose(image),
			edits: `s|^( *)(image: example\.com/app:1([[:space:]].*)?)$|\1environment: {ENABLE_SIGNUP: "false"} # kyuu-login\n&|`,
		},
		"override file": {
			files: map[string]string{
				"/opt/shop/a.yml": "services:\n  app:\n    environment:\n      ENABLE_SIGNUP:\n",
				"/opt/shop/b.yml": "services:\n  app:\n    environment:\n      - ENABLE_SIGNUP\n",
				"/opt/shop/c.yml": "services:\n  app:\n    environment:\n      TZ:\n",
			},
			file:  "/opt/shop/b.yml",
			edits: `s|^( *)((- *)?[^A-Za-z0-9_#]?ENABLE_SIGNUP([^A-Za-z0-9_].*)?)$|\1- ENABLE_SIGNUP=false # kyuu-login\n\1# kyuu-login: \2|`,
		},
		"environment on one line":    {files: compose("    environment: inline\n")},
		"environment from elsewhere": {files: compose("    <<:\n    image: example.com/app:1\n")},
	} {
		t.Run(name, func(t *testing.T) {
			p := plan("signup_open", tc.files, nil)
			if tc.edits == "" {
				if len(p.Commands) > 0 || noteCodes(p) != "by_hand,add_options" || p.Before[1].Args["options"] != "environment: ENABLE_SIGNUP=false" {
					t.Fatalf("plan = %+v", p)
				}
				return
			}
			file := cmp.Or(tc.file, "/opt/shop/compose.yml")
			const back = `/^  app:/,/^ {0,2}[^[:space:]#]/{s/# kyuu-login: //;/# kyuu-login/d`
			if len(p.Commands) != 1 || p.Variant != "open-webui-signup" || noteCodes(p) != "starts_again" {
				t.Fatalf("plan = %+v", p)
			}
			if want := "sudo sed -i -E --follow-symlinks '" + back + ";" + tc.edits + "}' " + file + " &&\n  sudo grep '# kyuu-login' " + file + " &&\n"; !strings.HasPrefix(p.Commands[0], want) {
				t.Errorf("commands\n%s\nwant\n%s", p.Commands[0], want)
			}
			if want := "sudo sed -i -E --follow-symlinks '" + back + "}' " + file + " &&\n"; !strings.HasPrefix(p.Undo[0], want) {
				t.Errorf("undo\n%s\nwant\n%s", p.Undo[0], want)
			}
		})
	}

	webui := compose(image + "    environment:\n      WEBUI_AUTH:\n")
	p := containerPlan(aiFinding("login_off", "signup_open"), containerFact(webui, nil))
	if len(p.After) != 2 || p.After[0].Code != "new_login" || p.After[1].Code != "old_accounts" || p.Variant != "open-webui-login" {
		t.Errorf("plan = %+v", p)
	}
	inOrder(t, p.Commands[0], []string{`WEBUI_AUTH: "true" # kyuu-login`, `ENABLE_SIGNUP: "false" # kyuu-login`, "up -d --no-deps app"})
	p = plan("login_off", webui, nil)
	if noteCodes(p) != "no_way_back,starts_again" || len(p.Undo) > 0 || p.After[0].Code != "new_login" {
		t.Errorf("plan = %+v", p)
	}
	inOrder(t, p.Commands[0], []string{"sudo docker exec app-1 python3 -c '", "update/password", `WEBUI_AUTH: "true" # kyuu-login`, "up -d --no-deps app"})

	p = plan("no_key", compose(image), nil)
	inOrder(t, p.Commands[0], []string{
		"sudo sh -ec 'file=/opt/shop/.env", "chown --reference=/opt/shop/compose.yml $file", "key=sk-$(od ",
		`environment: {LITELLM_MASTER_KEY: "${LITELLM_MASTER_KEY:?}"} # kyuu-login`,
	})
	inOrder(t, p.Undo[0], []string{"/opt/shop/.env", "/opt/shop/compose.yml", "up -d"})
	if strings.Contains(p.Commands[0], "SALT") || p.After[0].Args["command"] != "sudo grep ^LITELLM_MASTER_KEY= /opt/shop/.env" {
		t.Errorf("plan = %+v", p)
	}
	// Models in the database are encrypted with the old key.
	p = plan("default_key", compose(image+"    environment:\n      - DATABASE_URL\n"), map[string]any{"env_names": []string{"DATABASE_URL", "LITELLM_MASTER_KEY"}, "compose_env_files": []string{"prod.env"}})
	inOrder(t, p.Commands[0], []string{
		"file=/opt/shop/prod.env", "LITELLM_SALT_KEY=sk-1234",
		`\1- "LITELLM_MASTER_KEY=${LITELLM_MASTER_KEY:?}" # kyuu-login\n\1- "LITELLM_SALT_KEY=${LITELLM_SALT_KEY:?}" # kyuu-login\n&|`,
	})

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
func TestMCPInspector(t *testing.T) {
	const image = "    image: ghcr.io/modelcontextprotocol/inspector:latest\n"
	const login = "    environment:\n      - DANGEROUSLY_OMIT_AUTH\n"
	const omit = `s|^( *)((- *)?[^A-Za-z0-9_#]?DANGEROUSLY_OMIT_AUTH([^A-Za-z0-9_].*)?)$|\1- DANGEROUSLY_OMIT_AUTH= # kyuu-login\n\1# kyuu-login: \2|`
	entry := func(old, new string) string {
		return `s|^( *)(` + old + `([[:space:]].*)?)$|\1` + new + ` # kyuu-login\n\1# kyuu-login: \2|;`
	}
	for name, tc := range map[string]struct {
		service string
		more    map[string]any
		ports   []int // that the container has on the host
		edits   string
		notes   string
		command string // of the way in
	}{
		"ports in a list": {
			service: image + login + "    ports:\n      - \"6274:6274\"\n      - 0.0.0.0:6275:6275/tcp\n", ports: []int{6274, 6275},
			edits: omit + ";" + entry(`- "6274:6274"`, `- 127.0.0.1:6274:6274`) + strings.TrimSuffix(entry(`- 0\.0\.0\.0:6275:6275/tcp`, `- 127.0.0.1:6275:6275/tcp`), ";"),
			notes: "starts_programs,host_only,starts_again", command: "ssh -L 6274:127.0.0.1:6274 -L 6275:127.0.0.1:6275 <user>@<server>",
		},
		"one port on both kinds of addresses": {
			service: image + "    ports: [\"0.0.0.0:80:6274\", \"[::]:80:6274\"]\n" + login, ports: []int{80},
			edits: entry(`ports: \["0\.0\.0\.0:80:6274", "\[::\]:80:6274"\]`, `ports: [127.0.0.1:80:6274]`) + omit,
			notes: "starts_programs,host_only,starts_again", command: "ssh -L 80:127.0.0.1:80 <user>@<server>",
		},
		"port of this host only": {
			service: image + "    ports:\n      - 127.0.0.1:6274:6274\n" + login, ports: []int{6274}, edits: omit,
			notes: "starts_programs,host_only,starts_again", command: "ssh -L 6274:127.0.0.1:6274 <user>@<server>",
		},
		"network of the host": {
			service: image + "    network_mode: host\n" + login, more: map[string]any{"network_mode": "host"}, ports: []int{6274},
			edits: strings.Replace(omit, `# kyuu-login\n`, `# kyuu-login\n\1- HOST=127.0.0.1 # kyuu-login\n`, 1),
			notes: "starts_programs,host_only,starts_again", command: "ssh -L 6274:127.0.0.1:6274 <user>@<server>",
		},
		"behind a proxy":            {service: image + login, edits: omit, notes: "starts_programs,starts_again"},
		"port that a variable sets": {service: image + login + "    ports:\n      - ${PORT}:6274\n", ports: []int{6274}, notes: "starts_programs,host_only,by_hand,leave_out,add_options"},
		"ports from elsewhere":      {service: image + login + "    <<:\n", ports: []int{6274}, notes: "starts_programs,host_only,by_hand,leave_out,add_options"},
	} {
		t.Run(name, func(t *testing.T) {
			facts := []core.Fact{containerFact(map[string]string{"/opt/shop/compose.yml": "services:\n  app:\n" + tc.service}, tc.more)}
			for _, p := range tc.ports {
				for _, bind := range []string{"0.0.0.0", "::"} {
					facts = append(facts, hostFact("host.socket", fmt.Sprint(bind, p), map[string]any{"proto": "tcp", "bind_address": bind, "port": p, "container": "app-1", "published": true}))
				}
			}
			p := containerPlan(aiFinding("proxy_auth_off"), facts...)
			if noteCodes(p) != tc.notes {
				t.Fatalf("notes = %s, want %s\n%+v", noteCodes(p), tc.notes, p)
			}
			if tc.edits == "" {
				if leave, add := p.Before[3].Args["options"], p.Before[4].Args["options"]; leave != "ports: 6274:…" || add != "environment: DANGEROUSLY_OMIT_AUTH=, ports: 127.0.0.1:6274:…" {
					t.Errorf("leave out %s, add %s", leave, add)
				}
			} else if want := "/d;" + tc.edits + "}' /opt/shop/compose.yml"; !strings.Contains(p.Commands[0], want) {
				t.Errorf("commands\n%s\nwant\n%s", p.Commands[0], want)
			}
			if got := p.After[len(p.After)-1]; got.Code != "key_in_log" || got.Args["command"] != "sudo docker logs app-1 2>&1 | grep -i token" {
				t.Errorf("after = %+v", p.After)
			}
			if tc.command != "" && p.After[0].Args["command"] != tc.command {
				t.Errorf("after = %+v, want %s", p.After, tc.command)
			}
		})
	}
}
