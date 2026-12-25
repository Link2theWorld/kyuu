package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// captured describes a host as kyuu forensics capture reads it.
func captured(osID, init string, tools ...string) []core.Fact {
	return []core.Fact{
		hostFact("forensics.meta", "web", map[string]any{"os_id": osID, "os_version": "1", "init": init, "tools": tools}),
		hostFact("forensics.process", "pid:77", map[string]any{"pid": 77, "start_ticks": 4242}),
		hostFact("forensics.process", "pid:78", map[string]any{"pid": 78}),
	}
}

func signPlan(template string, evidence map[string]any, facts []core.Fact) core.RemediationPlan {
	f := core.Finding{Asset: core.Asset{ID: "web:x", Host: "web", Name: "chisel"}, Evidence: evidence, Remediation: core.RemediationPlan{TemplateID: template}}
	return remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
}

// words are the words of a command without the quotes around them.
func words(command string) string { return strings.ReplaceAll(command, "'", "") }

const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// A program is paused and not ended, and only when no other program can have its number by now.
func TestPauseProgram(t *testing.T) {
	host := captured("debian", "systemd", "sudo", "nft")
	for name, tc := range map[string]struct {
		template, before, after string
		evidence                map[string]any
	}{
		"deleted": {remediation.TemplateDeletedProgram, "pauses", "started_by,paused,change_what_it_reads,check_logins",
			map[string]any{"pid": 77, "comm": "updater", "exe_path": "/tmp/updater (deleted)"}},
		"below a service": {remediation.TemplateShellBelowService, "pauses", "started_by,paused,way_in,change_what_it_reads,check_logins",
			map[string]any{"parent_pid": 1, "parent_comm": "apache2", "child_pid": 77, "child_comm": "sh", "child_exe": "/usr/bin/dash"}},
		"with the name of a kernel thread": {remediation.TemplateDisguisedProgram, "pauses", "started_by,paused,change_what_it_reads,check_logins",
			map[string]any{"pid": 77, "comm": "[kworker/0:1]", "process_exe": "/opt/x/run"}},
		"start not read":         {remediation.TemplateDeletedProgram, "capture_again", "", map[string]any{"pid": 78, "comm": "updater", "exe_path": "/tmp/updater (deleted)"}},
		"of the init system":     {remediation.TemplateDeletedProgram, "capture_again", "", map[string]any{"pid": 1, "comm": "systemd", "exe_path": "/usr/lib/systemd/systemd (deleted)"}},
		"lets administrators in": {remediation.TemplateDeletedProgram, "may_be_login", "", map[string]any{"pid": 77, "comm": "sshd", "exe_path": "/usr/sbin/sshd (deleted)"}},
		"calls itself sshd": {remediation.TemplateDeletedProgram, "pauses", "started_by,paused,change_what_it_reads,check_logins",
			map[string]any{"pid": 77, "comm": "sshd", "exe_path": "/dev/shm/sshd (deleted)"}},
	} {
		t.Run(name, func(t *testing.T) {
			plan := signPlan(tc.template, tc.evidence, host)
			if noteCodes(plan) != tc.before || afterCodes(plan) != tc.after || (len(plan.Commands) == 1) != (tc.after != "") {
				t.Fatalf("plan = %+v", plan)
			}
			if tc.after == "" {
				return
			}
			inOrder(t, plan.Commands[0], []string{"sudo install -d -m 0700 /var/lib/kyuu-evidence", "| sudo tee /var/lib/kyuu-evidence/process.sh >/dev/null", "sudo sh /var/lib/kyuu-evidence/process.sh STOP 77 4242"})
			if plan.Undo[0] != "sudo sh /var/lib/kyuu-evidence/process.sh CONT 77 4242" || strings.Contains(plan.Commands[0], " KILL 77") {
				t.Errorf("undo %q, commands %s", plan.Undo[0], plan.Commands[0])
			}
			if end := plan.After[1].Args["command"]; end != "sudo sh /var/lib/kyuu-evidence/process.sh KILL 77 4242" {
				t.Errorf("end it with %q", end)
			}
		})
	}
}

// Every server has connections to addresses that KYUU does not know. Only what speaks against one ends it.
func TestStopConnection(t *testing.T) {
	const pause, refuse = "process.sh STOP 77 4242", "ip daddr 198.51.100.7 meta l4proto tcp reject with tcp reset"
	for name, tc := range map[string]struct {
		facts           []core.Fact
		evidence        string // the keys that are true
		addr            string
		variant, before string
		want            []string
	}{
		"unknown address":                    {evidence: "public_remote_ip", before: "whose_address,see_program"},
		"port of backdoors":                  {evidence: "public_remote_ip port_sign", variant: "nft", before: "maybe_yours", want: []string{"ip daddr 198.51.100.7 tcp dport 4444 reject with tcp reset"}},
		"listed":                             {evidence: "public_remote_ip listed", variant: "nft", want: []string{refuse}},
		"program in a temporary directory":   {evidence: "public_remote_ip program_sign program_hidden", variant: "pause+nft", before: "pauses,refuses_too", want: []string{pause, refuse}},
		"tool below a web server":            {evidence: "public_remote_ip program_sign port_sign", variant: "pause", before: "pauses", want: []string{pause}},
		"and in the private network":         {evidence: "program_sign program_hidden", addr: "10.0.0.9", variant: "pause", before: "pauses", want: []string{pause}},
		"visitor of a program":               {evidence: "public_remote_ip program_sign program_hidden", addr: "none", variant: "pause", before: "pauses", want: []string{pause}},
		"address of an administrator":        {evidence: "public_remote_ip port_sign has_login", before: "admin_address"},
		"and a program of an attacker":       {evidence: "public_remote_ip program_sign program_hidden has_login", variant: "pause", before: "pauses", want: []string{pause}},
		"address of Cloudflare":              {evidence: "public_remote_ip port_sign", addr: "104.16.0.7", before: "shared_address,see_program"},
		"no systemd":                         {facts: captured("alpine", "openrc"), evidence: "public_remote_ip listed", before: "need_systemd"},
		"no systemd, program of an attacker": {facts: captured("alpine", "openrc"), evidence: "public_remote_ip program_sign program_hidden", variant: "pause", before: "pauses,need_systemd", want: []string{pause}},
	} {
		t.Run(name, func(t *testing.T) {
			evidence := map[string]any{"pid": 77, "process_name": "updater", "exe_path": "/usr/bin/updater", "proto": "tcp", "remote_port": 4444, "remote_addr": "198.51.100.7"}
			if tc.addr != "" {
				evidence["remote_addr"] = tc.addr
			}
			if tc.addr == "none" {
				delete(evidence, "remote_addr")
			}
			for _, key := range strings.Fields(tc.evidence) {
				evidence[key] = true
			}
			facts := tc.facts
			if facts == nil {
				facts = captured("debian", "systemd", "sudo", "nft")
			}
			plan := signPlan(remediation.TemplateConnection, evidence, facts)
			if noteCodes(plan) != tc.before || plan.Variant != tc.variant || (len(plan.Commands) == 1) != (tc.variant != "") {
				t.Fatalf("plan = %+v", plan)
			}
			if tc.variant == "" {
				return
			}
			inOrder(t, plan.Commands[0], tc.want)
			for _, part := range []string{pause, "nft"} {
				if part == pause && !strings.Contains(tc.variant, "pause") && strings.Contains(plan.Commands[0], part) ||
					part == "nft" && !strings.Contains(tc.variant, "nft") && strings.Contains(plan.Commands[0], part) {
					t.Errorf("%s in %s", part, plan.Commands[0])
				}
			}
		})
	}
}

// What starts by itself is commented out or taken away, and the undo brings it back.
func TestRemoveEntry(t *testing.T) {
	host := captured("debian", "systemd", "sudo")
	entry := func(kind, file string, more map[string]any) map[string]any {
		e := map[string]any{"persistence_kind": kind, "file_path": file, "file_line": 7, "file_sha256": digest, "entry": "* * * * * root /tmp/x"}
		for k, v := range more {
			e[k] = v
		}
		return e
	}
	for name, tc := range map[string]struct {
		evidence               map[string]any
		variant, before, after string
		want, undo             []string
	}{
		"system crontab": {evidence: entry("cron", "/etc/cron.d/x", nil), variant: "cron", before: "own_entry", after: "started_already,had_root,check_logins",
			want: []string{"sudo install -d -m 0700 /var/lib/kyuu-evidence", "sudo sh -c ", "kyuu /etc/cron.d/x 7 " + digest + " /var/lib/kyuu-evidence/"}, undo: []string{"sudo sh -c ", "kyuu /etc/cron.d/x 7 "}},
		"locked": {evidence: entry("cron", "/etc/crontab", map[string]any{"file_attributes": "i"}), variant: "cron", before: "own_entry,locked_file", after: "started_already,had_root,check_logins",
			want: []string{"kyuu /etc/crontab 7 " + digest, " i"}, undo: []string{"kyuu /etc/crontab 7 i"}},
		"crontab of an account": {evidence: entry("cron", "/var/spool/cron/crontabs/deploy", nil), variant: "cron", before: "own_entry", after: "started_already,change_what_it_reads,check_logins"},
		"daily script": {evidence: entry("cron", "/etc/cron.daily/x", nil), variant: "file", before: "own_file", after: "moved,started_already,had_root,check_logins",
			want: []string{"kyuu " + digest + " /etc/cron.daily/x /var/lib/kyuu-evidence/"}, undo: []string{"kyuu /etc/cron.daily/x /var/lib/kyuu-evidence/"}},
		"login script": {evidence: entry("shell_profile", "/home/deploy/.bashrc", map[string]any{"home_of": "deploy"}), variant: "login script", before: "own_entry", after: "started_already,change_what_it_reads,check_logins",
			want: []string{"kyuu /home/deploy/.bashrc 7 " + digest, " bash"}},
		// The administrator can be the one whose shells call another program sudo.
		"login script that replaces sudo": {evidence: entry("shell_profile", "/home/ops/.bashrc", map[string]any{"home_of": "ops", "replaces_sudo": true}), variant: "login script", before: "own_entry", after: "fake_sudo,change_what_it_reads,check_logins",
			want: []string{"/usr/bin/sudo install -d -m 0700", "/usr/bin/sudo sh -c"}, undo: []string{"/usr/bin/sudo sh -c"}},
		"program with the rights of root": {evidence: entry("suid_sgid", "/tmp/.x/sh", map[string]any{"owner": "root:root"}), variant: "file", before: "own_file", after: "moved,had_root,check_logins"},
		"service": {evidence: entry("systemd_unit", "/etc/systemd/system/x.service", map[string]any{"entry": "ExecStart=/tmp/x", "timer": true, "enabled_units": []string{"x.timer"}}), variant: "service", before: "own_service", after: "moved,had_root,check_logins",
			want: []string{"systemctl disable --now --quiet x.service x.timer; fi", "kyuu " + digest + " /etc/systemd/system/x.service", "sudo systemctl daemon-reload"},
			undo: []string{"/etc/systemd/system/x.service", "sudo systemctl daemon-reload", "sudo systemctl enable --now --quiet x.timer"}},
		"line of a service": {evidence: entry("systemd_unit", "/etc/systemd/system/x.service", map[string]any{"entry": "ExecStartPre=/tmp/x"}), variant: "service line", before: "own_entry", after: "restart_unit,had_root,check_logins",
			want: []string{"kyuu /etc/systemd/system/x.service 7", "sudo systemctl daemon-reload"}, undo: []string{"kyuu /etc/systemd/system/x.service 7", "sudo systemctl daemon-reload"}},
		"settings that change a service": {evidence: entry("systemd_unit", "/etc/systemd/system/nginx.service.d/a.conf", map[string]any{"entry": "ExecStartPre=/tmp/x"}), variant: "service line", before: "own_entry", after: "restart_unit,had_root,check_logins",
			want: []string{"kyuu /etc/systemd/system/nginx.service.d/a.conf 7"}},
		"settings that change its program":     {evidence: entry("systemd_unit", "/etc/systemd/system/nginx.service.d/a.conf", map[string]any{"entry": "ExecStart=/tmp/x"}), before: "entry_by_hand"},
		"keys from a program":                  {evidence: entry("sshd_config", "/etc/ssh/sshd_config", map[string]any{"entry": "AuthorizedKeysCommand /opt/x"}), before: "asks_program,asks_program_out"},
		"name of a file that a shell misreads": {evidence: entry("cron", "/etc/cron.d/x;id", nil), before: "entry_by_hand"},
		"file not read":                        {evidence: entry("cron", "/etc/cron.d/x", map[string]any{"file_sha256": ""}), before: "entry_by_hand"},
		"program with an odd name":             {evidence: entry("suid_sgid", "/tmp/x?/etc/passwd", nil), before: "files_by_hand"},
		"daily script with an odd name":        {evidence: entry("cron", "/etc/cron.daily/a b", nil), before: "files_by_hand"},
	} {
		t.Run(name, func(t *testing.T) {
			plan := signPlan(remediation.TemplateStartsByItself, tc.evidence, host)
			if noteCodes(plan) != tc.before || afterCodes(plan) != tc.after || plan.Variant != tc.variant || (len(plan.Commands) == 1) != (tc.variant != "") {
				t.Fatalf("plan = %+v, after %s", plan, afterCodes(plan))
			}
			if tc.variant != "" {
				inOrder(t, words(plan.Commands[0]), tc.want)
				inOrder(t, words(plan.Undo[0]), tc.undo)
			}
		})
	}
}

func TestUnloadLibrary(t *testing.T) {
	host := captured("debian", "systemd", "sudo")
	evidence := map[string]any{"file_path": "/etc/ld.so.preload", "file_line": 1, "file_sha256": digest, "hook_library": "/usr/local/lib/x.so"}
	plan := signPlan(remediation.TemplatePreloadedLibrary, evidence, host)
	if noteCodes(plan) != "own_file" || afterCodes(plan) != "library_stays,had_root,check_logins" || plan.Variant != "library" {
		t.Fatalf("plan = %+v", plan)
	}
	inOrder(t, words(plan.Commands[0]), []string{"if [ -f /usr/local/lib/x.so ]; then cp -p /usr/local/lib/x.so /var/lib/kyuu-evidence/", "kyuu /etc/ld.so.preload 1 " + digest})
	evidence["shares_line"] = true
	if plan := signPlan(remediation.TemplatePreloadedLibrary, evidence, host); noteCodes(plan) != "entry_by_hand" || plan.Commands != nil {
		t.Errorf("the line holds another library: %+v", plan)
	}
}

func TestRemoveFiles(t *testing.T) {
	host := captured("debian", "systemd", "sudo", "docker")
	files := func(paths ...string) map[string]any {
		var items []map[string]any
		for _, p := range paths {
			items = append(items, map[string]any{"path": p, "sha256": digest, "file_owner": "www-data"})
		}
		return map[string]any{"files": items}
	}
	unread := files("/var/www/html/a.php")
	unread["files"].([]map[string]any)[0]["sha256"] = ""
	windows := []core.Fact{hostFact("host.meta", "web", map[string]any{"os_id": "windows", "platform": "windows"})}
	for name, tc := range map[string]struct {
		template, variant, before, after string
		evidence                         map[string]any
		facts                            []core.Fact
		want                             []string
	}{
		"web scripts": {template: remediation.TemplateWebScript, evidence: files("/var/www/html/a.php", "/var/www/html/b.php"), variant: "files", before: "own_file", after: "moved,who_called,update_site,site_keys,check_logins",
			want: []string{digest + " /var/www/html/a.php /var/lib/kyuu-evidence/", digest + " /var/www/html/b.php"}},
		"one web script with an odd name": {template: remediation.TemplateWebScript, evidence: files("/var/www/html/a b.php", "/var/www/html/b.php"), variant: "files", before: "own_file", after: "moved,files_by_hand,who_called,update_site,site_keys,check_logins",
			want: []string{digest + " /var/www/html/b.php"}},
		"web script not read":                {template: remediation.TemplateWebScript, evidence: unread, before: "files_by_hand,update_site,site_keys,check_logins"},
		"web script with an odd name":        {template: remediation.TemplateWebScript, evidence: files("/var/www/html/a b.php"), before: "files_by_hand,update_site,site_keys,check_logins"},
		"web script that leaves the website": {template: remediation.TemplateWebScript, evidence: files("/var/www/html/../a.php"), before: "files_by_hand,update_site,site_keys,check_logins"},
		"web script on Windows":              {template: remediation.TemplateWebScript, evidence: files("C:/inetpub/wwwroot/a.aspx"), facts: windows, before: "files_by_hand,update_site,site_keys,check_logins"},
		"probe":                              {template: remediation.TemplateProbe, evidence: files("/tmp/artex-probe-1"), variant: "files", before: "probe_files", after: "moved,change_what_it_reads,check_logins"},
		"account of a probe": {template: remediation.TemplateProbe, evidence: map[string]any{"account_name": "artex-probe"}, variant: "account", before: "probe_account", after: "account_runs,had_root,check_logins",
			want: []string{"sudo usermod -e 1 artex-probe"}},
		"container": {template: remediation.TemplateContainerFiles, evidence: map[string]any{"container_name": "Shop_1", "container_id": digest}, variant: "docker", before: "pauses_container", after: "changed_files,keep_container,new_container,change_what_it_reads",
			want: []string{"| sudo tee /var/lib/kyuu-evidence/container.sh", "container.sh pause " + digest[:12] + " /var/lib/kyuu-evidence/" + digest[:12] + ".restart"}},
		"container without docker": {template: remediation.TemplateContainerFiles, evidence: map[string]any{"container_name": "shop", "container_id": digest}, facts: captured("rocky", "systemd", "sudo", "podman"), before: "own_container,new_container,change_what_it_reads"},
	} {
		t.Run(name, func(t *testing.T) {
			facts := tc.facts
			if facts == nil {
				facts = host
			}
			plan := signPlan(tc.template, tc.evidence, facts)
			if noteCodes(plan) != tc.before || afterCodes(plan) != tc.after || plan.Variant != tc.variant || len(plan.Commands) != len(plan.Undo) || (len(plan.Commands) == 1) != (tc.variant != "") {
				t.Fatalf("plan = %+v, after %s", plan, afterCodes(plan))
			}
			if tc.variant != "" {
				inOrder(t, words(plan.Commands[0]), tc.want)
			}
		})
	}
}

// KYUU does not edit the settings of applications. The plan names what to look for and where.
func TestSettingsOfApplications(t *testing.T) {
	host := captured("debian", "systemd", "sudo")
	for name, tc := range map[string]struct {
		template, before string
		evidence         map[string]any
	}{
		"database log":    {remediation.TemplateDatabaseLog, "log_on_site", map[string]any{"setting": "general_log_file", "log_path": "/var/www/html/a.php", "config_source": "/etc/mysql/my.cnf", "config_line": 12}},
		"tool":            {remediation.TemplateFoundTool, "tunnel_tool,started_by", map[string]any{"tool": "chisel", "pid": 77}},
		"tool as a file":  {remediation.TemplateFoundTool, "tunnel_tool", map[string]any{"tool": "chisel"}},
		"model API":       {remediation.TemplateFoundModelAPI, "model_api,started_by,if_not_yours", map[string]any{"pid": 77, "process_name": "php", "destination_host": "api.example.com", "provider": "Example"}},
		"tool of a chat":  {remediation.TemplateChatCode, "chat_tool,change_what_it_reads", map[string]any{"item_type": "tool", "item_name": "hook"}},
		"pipe of a chat":  {remediation.TemplateChatFunction, "chat_function,change_what_it_reads", map[string]any{"item_type": "pipe", "item_name": "hook"}},
		"gateway keys":    {remediation.TemplateGatewayKeys, "gateway_made_keys,change_what_it_reads", map[string]any{"virtual_key_ids": []string{"a", "b"}}},
		"database":        {remediation.TemplateGatewayDatabase, "gateway_database", nil},
		"route":           {remediation.TemplateGatewayRoute, "own_address,gateway_item,change_what_it_reads", map[string]any{"host_class": "unapproved", "endpoint_host": "llm.example.com", "location_path": "/app/config.yaml"}},
		"stored callback": {remediation.TemplateGatewayCallback, "gateway_page,change_what_it_reads", map[string]any{"origin": "export"}},
	} {
		t.Run(name, func(t *testing.T) {
			if plan := signPlan(tc.template, tc.evidence, host); noteCodes(plan) != tc.before || plan.Commands != nil || plan.TemplateID != tc.template {
				t.Errorf("plan = %+v", plan)
			}
		})
	}
}

// Arch Linux has no version, and a copy of a disk may have no name of a system.
func TestNameOfUnknownSystem(t *testing.T) {
	for id, want := range map[string]string{"arch": "arch", "unknown": "this system"} {
		host := remediation.Hosts([]core.Fact{hostFact("host.meta", "web", map[string]any{"os_id": id, "os_version": "unknown"})})["web"]
		if got := host.System(); got != want {
			t.Errorf("%s is called %q", id, got)
		}
	}
}
