package remediation

import (
	_ "embed"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// A sign of a break-in is not a proof. What these fixes do can be undone, and they keep what they change or take away
// for whoever looks into it. The command for what cannot be undone, such as ending a program, is in a note.

// evidenceDir belongs to root, and nobody else can open it.
const evidenceDir = "/var/lib/kyuu-evidence"

var (
	//go:embed scripts/process.sh
	processScript string
	//go:embed scripts/comment-out.sh
	commentOut string
	//go:embed scripts/comment-in.sh
	commentIn string
	//go:embed scripts/take-away.sh
	takeAway string
	//go:embed scripts/bring-back.sh
	bringBack string
	//go:embed scripts/container.sh
	pauseContainer string
)

// Whoever broke in chooses the names of files. A command holds only those that nobody can misread.
var (
	foundPath   = regexp.MustCompile(`^(?:/[A-Za-z0-9._@+-]+){2,}$`)
	plainUnit   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*\.(?:service|timer)$`)
	fileDigest  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	containerID = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	attributes  = regexp.MustCompile(`^[ia]{1,2}$`)
)

func isPlain(file string) bool { return foundPath.MatchString(file) && path.Clean(file) == file }

func inTemporaryDir(file string) bool {
	return slices.ContainsFunc([]string{"/tmp/", "/var/tmp/", "/dev/shm/", "memfd:", "/memfd:"}, func(dir string) bool { return strings.HasPrefix(file, dir) })
}

func makeEvidenceDir() step { return run("install -d -m 0700 %s", evidenceDir) }

// copyOf is where a file with this content goes in evidenceDir.
func copyOf(file, digest string) string {
	return path.Join(evidenceDir, shortHash(file+digest)+"-"+path.Base(file))
}

func fromEvidence(f core.Finding, key string) string {
	return sanitizeParam(stringFromEvidence(f.Evidence, key))
}

/* ---------- Programs ---------- */

// doors are programs through which administrators log in. Whoever pauses one of them can lock himself out.
var doors = []string{"sshd", "sshd-session", "dropbear", "ssh", "autossh", "tailscaled", "cloudflared", "zerotier-one", "openvpn",
	"wireguard-go", "netbird", "nebula", "frpc", "frps", "ngrok", "chisel", "gost", "rathole", "bore", "teleport",
	"systemd", "init", "dockerd", "containerd"}

// program is a running program that a finding is about.
type program struct {
	pid, start int // start is 0 when the audit did not read it
	name, file string
}

func (h *Host) programOf(f core.Finding) program {
	first := func(keys ...string) string {
		for _, k := range keys {
			if v := fromEvidence(f, k); v != "" {
				return v
			}
		}
		return ""
	}
	pid, _ := strconv.Atoi(first("child_pid", "pid"))
	return program{
		pid: pid, start: h.Started[pid], name: first("child_comm", "comm", "process_name"),
		file: strings.TrimSuffix(first("child_exe", "process_exe", "exe_path"), " (deleted)"),
	}
}

// lookAt shows a program with the service, login or container that started it.
func (h *Host) lookAt(p program) string {
	if h.Init == "systemd" {
		return h.command([]step{run("systemctl status %d", p.pid)})
	}
	return h.command([]step{run("ps -o pid,ppid,user,lstart,args -p %d", p.pid)})
}

// mustRun is the note that says why a plan does not pause a program, or nothing.
func (h *Host) mustRun(p program) []core.PlanNote {
	switch {
	case p.pid <= 1 || p.start == 0:
		return []core.PlanNote{note("capture_again", "name", p.name)}
	case slices.Contains(doors, path.Base(p.file)) && !inTemporaryDir(p.file):
		return []core.PlanNote{note("may_be_login", "name", p.name, "command", h.lookAt(p))}
	}
	return nil
}

// pause stops a program and what it started. after says what to do then.
func (h *Host) pause(p program) (change, undo []step, after []core.PlanNote) {
	file := path.Join(evidenceDir, "process.sh")
	signal := func(name string) step { return run("sh %s %s %d %d", file, name, p.pid, p.start) }
	return []step{makeEvidenceDir(), writeFile(file, processScript), signal("STOP")}, []step{signal("CONT")}, []core.PlanNote{
		note("started_by", "name", p.name, "command", h.lookAt(p)),
		note("paused", "name", p.name, "directory", evidenceDir, "command", h.command([]step{signal("KILL")})),
	}
}

func pauses(p program) core.PlanNote {
	return note("pauses", "name", p.name, "pid", strconv.Itoa(p.pid))
}

// renderPauseProgram pauses a program that has no file any more, shows the name of another one, or was started by a
// service that strangers reach.
func renderPauseProgram(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	p := h.programOf(f)
	if why := h.mustRun(p); why != nil {
		return core.RemediationPlan{Before: why}
	}
	change, undo, after := h.pause(p)
	reads := p.name
	if service := fromEvidence(f, "parent_comm"); service != "" {
		after, reads = append(after, note("way_in", "name", p.name, "service", service)), service
	}
	plan := core.RemediationPlan{
		Params: map[string]string{"pid": strconv.Itoa(p.pid)}, Variant: "pause", Before: []core.PlanNote{pauses(p)},
		After: append(after, note("change_what_it_reads", "name", reads), note("check_logins")),
	}
	h.apply(&plan, change, undo)
	return plan
}

// renderStopConnection pauses the program when the program itself is suspicious. It refuses the address when its owner
// lists it, or the program can hardly be anything but one of an attacker. Any other address can be one that the owner
// needs, so the plan asks first.
func renderStopConnection(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	p := h.programOf(f)
	is := func(key string) bool { return f.Evidence[key] == true }
	addr, _ := netip.ParseAddr(fromEvidence(f, "remote_addr")) // none for a visitor of the program
	port := parseSafePort(fromEvidence(f, "remote_port"), 0)
	ip, address := addr.String(), net.JoinHostPort(addr.String(), strconv.Itoa(port))

	b := core.OutboundBlock{Addr: addr}
	var ask []core.PlanNote
	see := note("see_program", "command", h.lookAt(p))
	switch refuse := is("listed") || is("program_hidden") && is("public_remote_ip"); {
	case !addr.IsValid() || !refuse && is("program_sign"):
		b.Addr = netip.Addr{}
	case slices.ContainsFunc(core.CloudflareNetworks, func(n netip.Prefix) bool { return n.Contains(addr) }):
		ask = []core.PlanNote{note("shared_address", "name", p.name, "address", ip), see}
	case is("has_login"):
		ask = []core.PlanNote{note("admin_address", "address", ip, "command", h.loginsFrom(ip))}
	case refuse:
	case is("port_sign") && port > 0:
		b.Port, b.Proto, ip = port, strings.TrimSuffix(fromEvidence(f, "proto"), "6"), address
	default:
		ask = []core.PlanNote{note("whose_address", "name", p.name, "address", address, "ip", ip, "again", "kyuu forensics capture"), see}
	}

	plan := core.RemediationPlan{Params: map[string]string{"pid": strconv.Itoa(p.pid)}}
	var change, undo []step
	if is("program_sign") {
		if why := h.mustRun(p); why != nil {
			plan.Before = why
		} else {
			plan.Variant, plan.Before = "pause", []core.PlanNote{pauses(p)}
			change, undo, plan.After = h.pause(p)
		}
	} else {
		plan.Before = ask
	}
	if b.Addr.IsValid() && ask == nil {
		c := h.refuse(b)
		switch {
		case h.Init != "systemd":
			plan.Before = append(plan.Before, note("need_systemd"))
		case change != nil:
			plan.Variant += "+" + c.variant
			plan.Before = append(plan.Before, note("refuses_too", "address", ip))
			change, undo = append(change, c.change...), append(c.undo, undo...)
		default:
			plan.Variant, change, undo = c.variant, c.change, c.undo
			if !is("listed") { // that list is the owner's
				plan.Before = append(plan.Before, note("maybe_yours", "name", p.name, "address", ip))
			}
			plan.After = []core.PlanNote{note("still_runs", "name", p.name), see}
		}
	}
	if change == nil {
		return plan
	}
	plan.After = append(plan.After, note("change_what_it_reads", "name", p.name), note("check_logins"))
	h.apply(&plan, change, undo)
	return plan
}

/* ---------- What starts by itself ---------- */

// lineOut turns the line that a finding is about into a comment. ok is false when a person has to do it.
func lineOut(f core.Finding, shell string) (change, undo []step, ok bool) {
	file, digest := stringFromEvidence(f.Evidence, "file_path"), stringFromEvidence(f.Evidence, "file_sha256")
	line, _ := toInt(f.Evidence["file_line"])
	if !isPlain(file) || !fileDigest.MatchString(digest) || line < 1 {
		return nil, nil, false
	}
	at, lock := strconv.Itoa(line), lockOf(f)
	return []step{makeEvidenceDir(), script(commentOut, file, at, digest, copyOf(file, digest), shell, lock)},
		[]step{script(commentIn, file, at, lock)}, true
}

// lockOf returns the attributes of chattr that keep the file of a finding as it is.
func lockOf(f core.Finding) string {
	return attributes.FindString(stringFromEvidence(f.Evidence, "file_attributes"))
}

func locked(f core.Finding) []core.PlanNote {
	if lockOf(f) == "" {
		return nil
	}
	return []core.PlanNote{note("locked_file", "files", fromEvidence(f, "file_path"))}
}

// foundFile is a file with the digest and the attributes of chattr that it had when the audit read it.
type foundFile struct{ path, digest, lock string }

// filesAway moves files to evidenceDir.
func filesAway(files ...foundFile) (change, undo []step) {
	var there, back []string
	for _, f := range files {
		there, back = append(there, f.digest, f.path, copyOf(f.path, f.digest)), append(back, f.path, copyOf(f.path, f.digest), f.lock)
	}
	return []step{makeEvidenceDir(), script(takeAway, there...)}, []step{script(bringBack, back...)}
}

// wroteAs says what else to do about whoever could write as an account.
func wroteAs(account string) []core.PlanNote {
	if account == "root" {
		return []core.PlanNote{note("had_root"), note("check_logins")}
	}
	return []core.PlanNote{note("change_what_it_reads", "name", account), note("check_logins")}
}

func entryByHand(f core.Finding, entry string) core.RemediationPlan {
	return core.RemediationPlan{Before: []core.PlanNote{
		note("entry_by_hand", "file", fromEvidence(f, "file_path"), "line", fromEvidence(f, "file_line"), "entry", entry)}}
}

// renderUnloadLibrary takes a library out of /etc/ld.so.preload, from which every program loads it.
func renderUnloadLibrary(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	library := fromEvidence(f, "hook_library")
	change, undo, ok := lineOut(f, "")
	if !ok || f.Evidence["shares_line"] == true {
		return entryByHand(f, library)
	}
	if isPlain(library) {
		keep := run("sh -c 'if [ -f %[1]s ]; then cp -p %[1]s %[2]s; fi'", library, copyOf(library, stringFromEvidence(f.Evidence, "file_sha256")))
		change = slices.Insert(change, len(change)-1, keep)
	}
	plan := core.RemediationPlan{
		Params: map[string]string{"path": library}, Variant: "library",
		Before: append([]core.PlanNote{note("own_file", "files", library)}, locked(f)...),
		After:  append([]core.PlanNote{note("library_stays", "library", library, "directory", evidenceDir)}, wroteAs("root")...),
	}
	h.apply(&plan, change, undo)
	return plan
}

// renderRemoveEntry turns off what starts a program by itself, or gives it the rights of another account.
func renderRemoveEntry(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	replacesSudo := f.Evidence["replaces_sudo"] == true
	if replacesSudo {
		inPath := *h
		inPath.sudo = "/usr/bin/sudo"
		h = &inPath
	}
	file, entry, account := fromEvidence(f, "file_path"), fromEvidence(f, "entry"), "root"
	found := foundFile{stringFromEvidence(f.Evidence, "file_path"), stringFromEvidence(f.Evidence, "file_sha256"), lockOf(f)}
	started := note("started_already", "command", h.command([]step{run("ps -e -o pid,user,lstart,args --sort=start_time")}))

	plan := core.RemediationPlan{Params: map[string]string{"path": file}}
	var change, undo []step
	ok := true
	yours := note("own_entry", "file", file, "line", fromEvidence(f, "file_line"), "entry", entry)
	switch kind, dir := fromEvidence(f, "persistence_kind"), path.Dir(file); {
	case kind == "sshd_config":
		plan.Before = []core.PlanNote{note("asks_program", "file", file, "line", fromEvidence(f, "file_line"), "entry", entry), note("asks_program_out")}
		return plan
	case kind == "suid_sgid", kind == "cron" && strings.HasPrefix(dir, "/etc/cron.") && dir != "/etc/cron.d":
		if !isPlain(found.path) || !fileDigest.MatchString(found.digest) {
			plan.Before = []core.PlanNote{note("files_by_hand", "files", file)}
			return plan
		}
		plan.Variant, yours, plan.After = "file", note("own_file", "files", file), []core.PlanNote{note("moved", "files", file, "directory", evidenceDir)}
		change, undo = filesAway(found)
		if kind == "cron" {
			plan.After = append(plan.After, started)
		} else if owner, _, _ := strings.Cut(fromEvidence(f, "owner"), ":"); owner != "" {
			account = owner
		}
	case kind == "cron":
		if strings.HasPrefix(dir, "/var/spool/") {
			account = path.Base(file)
		}
		plan.Variant, plan.After = "cron", []core.PlanNote{started}
		change, undo, ok = lineOut(f, "")
	case kind == "shell_profile":
		if home := fromEvidence(f, "home_of"); home != "" {
			account = home
		}
		plan.Variant, plan.After = "login script", []core.PlanNote{started}
		if replacesSudo {
			plan.After = []core.PlanNote{note("fake_sudo")}
		}
		change, undo, ok = lineOut(f, "bash")
	case kind == "systemd_unit":
		return h.removeUnit(f, plan, found, entry)
	default:
		ok = false
	}
	if !ok {
		return entryByHand(f, entry)
	}
	plan.Before = append([]core.PlanNote{yours}, locked(f)...)
	plan.After = append(plan.After, wroteAs(account)...)
	h.apply(&plan, change, undo)
	return plan
}

// removeUnit takes the file of a service away when its main program is suspicious. Of any other service it takes out
// the line: the service may be one that the owner needs.
func (h *Host) removeUnit(f core.Finding, plan core.RemediationPlan, found foundFile, entry string) core.RemediationPlan {
	dir, unit := path.Split(found.path)
	inside := strings.HasSuffix(dir, ".service.d/") // settings that change a unit of another file
	if inside {
		unit = strings.TrimSuffix(path.Base(dir), ".d")
	}
	setting, _, _ := strings.Cut(entry, "=")
	main := strings.TrimSpace(setting) == "ExecStart"
	if h.Init != "systemd" || !plainUnit.MatchString(unit) || !strings.HasPrefix(dir, "/etc/systemd/system/") || inside && main || !isPlain(found.path) || !fileDigest.MatchString(found.digest) {
		return entryByHand(f, entry)
	}
	reload := run("systemctl daemon-reload")
	var change, undo []step
	if main {
		units := []string{unit}
		if f.Evidence["timer"] == true {
			units = append(units, strings.TrimSuffix(unit, ".service")+".timer")
		}
		all := strings.Join(units, " ")
		change, undo = filesAway(found)
		change = append(append([]step{run("sh -c 'if [ -e %s ]; then systemctl disable --now --quiet %s; fi'", found.path, all)}, change...), reload)
		undo = append(undo, reload)
		if on := slices.DeleteFunc(units, func(u string) bool { return !slices.Contains(sliceFromEvidence(f.Evidence, "enabled_units"), u) }); len(on) > 0 {
			undo = append(undo, run("systemctl enable --now --quiet %s", strings.Join(on, " ")))
		}
		plan.Variant, plan.Before = "service", []core.PlanNote{note("own_service", "unit", all, "entry", entry)}
		plan.After = []core.PlanNote{note("moved", "files", found.path, "directory", evidenceDir)}
	} else {
		var ok bool
		if change, undo, ok = lineOut(f, ""); !ok {
			return entryByHand(f, entry)
		}
		change, undo = append(change, reload), append(undo, reload)
		plan.Variant, plan.Before = "service line", []core.PlanNote{note("own_entry", "file", found.path, "line", fromEvidence(f, "file_line"), "entry", entry)}
		plan.After = []core.PlanNote{note("restart_unit", "unit", unit, "command", h.command([]step{run("systemctl restart %s", unit)}))}
	}
	plan.Before = append(plan.Before, locked(f)...)
	plan.After = append(plan.After, wroteAs("root")...)
	h.apply(&plan, change, undo)
	return plan
}

/* ---------- Files and containers ---------- */

// filesOf returns the files of a finding that a command can move, their names, and the names of the others.
func filesOf(f core.Finding) (files []foundFile, names, others string) {
	var plain, odd []string
	for _, item := range mapsFromEvidence(f.Evidence, "files") {
		file := foundFile{path: stringFromEvidence(item, "path"), digest: stringFromEvidence(item, "sha256")}
		if isPlain(file.path) && fileDigest.MatchString(file.digest) {
			files, plain = append(files, file), append(plain, file.path)
		} else {
			odd = append(odd, sanitizeParam(file.path))
		}
	}
	return files, strings.Join(plain, ", "), strings.Join(odd, ", ")
}

// moveFiles takes files away, and leaves those with odd names to a person.
func (h *Host) moveFiles(f core.Finding, before func(files string) core.PlanNote, after ...core.PlanNote) core.RemediationPlan {
	files, names, others := filesOf(f)
	if len(files) == 0 {
		return core.RemediationPlan{Before: append([]core.PlanNote{note("files_by_hand", "files", others)}, after...)}
	}
	plan := core.RemediationPlan{
		Params: map[string]string{"path": files[0].path}, Variant: "files", Before: []core.PlanNote{before(names)},
		After: []core.PlanNote{note("moved", "files", names, "directory", evidenceDir)},
	}
	if others != "" {
		plan.After = append(plan.After, note("files_by_hand", "files", others))
	}
	plan.After = append(plan.After, after...)
	change, undo := filesAway(files...)
	h.apply(&plan, change, undo)
	return plan
}

// renderRemoveScript takes scripts out of a website.
func renderRemoveScript(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	after := []core.PlanNote{note("update_site"), note("site_keys"), note("check_logins")}
	if files, _, _ := filesOf(f); len(files) > 0 {
		grep := "grep -rhsF"
		for _, file := range files {
			grep += " -e " + path.Base(file.path)
		}
		after = slices.Insert(after, 0, note("who_called", "command", h.command([]step{run("%s /var/log/nginx /var/log/apache2 /var/log/httpd | tail -n 50", grep)})))
	}
	return h.moveFiles(f, func(files string) core.PlanNote { return note("own_file", "files", files) }, after...)
}

// renderPageScript names a file of a website to put back. Without the file the shop would stand still.
func renderPageScript(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	file := fromEvidence(f, "file_path")
	return core.RemediationPlan{TemplateID: TemplatePageScript, Before: []core.PlanNote{
		note("page_script", "file", file), note("page_restore", "file", file),
		note("page_cards", "time", fromEvidence(f, "changed_at")), note("page_database"), note("update_site"),
	}}, nil
}

// renderRemoveProbe takes the files of an attack program away, or locks its account.
func renderRemoveProbe(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	if name := fromEvidence(f, "worker_container"); name != "" {
		return core.RemediationPlan{Before: []core.PlanNote{note("probe_container", "name", name), note("had_root"), note("check_logins")}}
	}
	account := stringFromEvidence(f.Evidence, "account_name")
	if account == "" {
		var owners []string
		for _, item := range mapsFromEvidence(f.Evidence, "files") {
			if owner := sanitizeParam(stringFromEvidence(item, "file_owner")); owner != "" && !slices.Contains(owners, owner) {
				owners = append(owners, owner)
			}
		}
		return h.moveFiles(f, func(files string) core.PlanNote { return note("probe_files", "files", files) }, wroteAs(strings.Join(owners, ", "))...)
	}
	name := sanitizeParam(account)
	plan := core.RemediationPlan{
		Params: map[string]string{"account": name}, Before: []core.PlanNote{note("probe_account", "account", name)},
		After: []core.PlanNote{note("had_root"), note("check_logins")},
	}
	if !accountName.MatchString(account) {
		plan.Before, plan.After = append(plan.Before, plan.After...), nil
		return plan
	}
	plan.Variant = "account"
	plan.After = slices.Insert(plan.After, 0, note("account_runs", "account", name, "command", h.command([]step{run("ps -o pid,lstart,args -u %s", account)})))
	h.apply(&plan, []step{run("usermod -e 1 %s", account)}, []step{run("usermod -e '' %s", account)})
	return plan
}

// renderPauseContainer pauses a container whose files are not those of its image.
func renderPauseContainer(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	name, id := fromEvidence(f, "container_name"), fromEvidence(f, "container_id")
	if !containerNameParam.MatchString(name) || !containerID.MatchString(id) || h.lacks("docker") {
		return core.RemediationPlan{Before: []core.PlanNote{note("own_container", "name", name), note("new_container", "name", name), note("change_what_it_reads", "name", name)}}
	}
	id = id[:12]
	file, restart := path.Join(evidenceDir, "container.sh"), path.Join(evidenceDir, id+".restart")
	act := func(what string) step { return run("sh %s %s %s %s", file, what, id, restart) }
	plan := core.RemediationPlan{
		Params: map[string]string{"container": name}, Variant: "docker",
		Before: []core.PlanNote{note("pauses_container", "name", name)},
		After: []core.PlanNote{
			note("changed_files", "name", name, "command", h.command([]step{run("docker diff %s", name)})),
			note("keep_container", "command", h.command([]step{run("docker commit %s kyuu-evidence:%[1]s", name)})),
			note("new_container", "name", name), note("change_what_it_reads", "name", name),
		},
	}
	h.apply(&plan, []step{makeEvidenceDir(), writeFile(file, pauseContainer), act("pause")}, []step{act("unpause")})
	return plan
}

/* ---------- Settings of applications ---------- */

// These have no commands: KYUU sees the setting, but not who needs it.

func renderDatabaseLog(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	return core.RemediationPlan{TemplateID: TemplateDatabaseLog, Before: []core.PlanNote{
		note("log_on_site", "path", fromEvidence(f, "log_path"), "setting", fromEvidence(f, "setting"),
			"line", fromEvidence(f, "config_line"), "file", fromEvidence(f, "config_source")),
	}}, nil
}

func renderFoundTool(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	plan := core.RemediationPlan{Before: []core.PlanNote{note("tunnel_tool", "tool", sanitizeParam(f.Asset.Name))}}
	if p := h.programOf(f); p.pid > 1 {
		plan.Before = append(plan.Before, note("started_by", "name", sanitizeParam(f.Asset.Name), "command", h.lookAt(p)))
	}
	return plan
}

func renderFoundModelAPI(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	p := h.programOf(f)
	return core.RemediationPlan{Before: []core.PlanNote{
		note("model_api", "name", p.name, "host", fromEvidence(f, "destination_host"), "provider", fromEvidence(f, "provider")),
		note("started_by", "name", p.name, "command", h.lookAt(p)),
		note("if_not_yours", "name", p.name),
	}}
}

func renderChatCode(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	open := note("chat_function", "item", fromEvidence(f, "item_name"))
	if fromEvidence(f, "item_type") == "tool" {
		open = note("chat_tool", "item", fromEvidence(f, "item_name"))
	}
	return core.RemediationPlan{TemplateID: f.Remediation.TemplateID, Before: []core.PlanNote{open, note("change_what_it_reads", "name", "Open WebUI")}}, nil
}

func renderGatewayKeys(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	keys := sliceFromEvidence(f.Evidence, "virtual_key_aliases")
	if len(keys) == 0 {
		keys = sliceFromEvidence(f.Evidence, "virtual_key_ids")
	}
	return core.RemediationPlan{TemplateID: TemplateGatewayKeys, Before: []core.PlanNote{
		note("gateway_made_keys", "keys", sanitizeParam(strings.Join(keys, ", "))), note("change_what_it_reads", "name", "LiteLLM"),
	}}, nil
}

func renderGatewayDatabase(core.Finding, map[string]string) (core.RemediationPlan, error) {
	return core.RemediationPlan{TemplateID: TemplateGatewayDatabase, Before: []core.PlanNote{note("gateway_database")}}, nil
}

// renderGatewayItem is about a model, a tool server, a callback or code of the gateway.
func renderGatewayItem(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	item := sanitizeParam(f.Asset.Name)
	plan := core.RemediationPlan{TemplateID: f.Remediation.TemplateID}
	if f.Evidence["host_class"] == "unapproved" {
		plan.Before = append(plan.Before, note("own_address", "host", fromEvidence(f, "endpoint_host")))
	}
	if fromEvidence(f, "origin") == "export" {
		plan.Before = append(plan.Before, note("gateway_page", "item", item))
	} else {
		plan.Before = append(plan.Before, note("gateway_item", "item", item, "file", fromEvidence(f, "location_path")))
	}
	plan.Before = append(plan.Before, note("change_what_it_reads", "name", "LiteLLM"))
	return plan, nil
}
