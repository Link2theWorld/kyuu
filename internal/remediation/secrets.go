package remediation

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// renderEnvToken takes a .env or credential file away from those who do not need it.
func renderEnvToken(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	file := stringFromEvidence(f.Evidence, "path")
	switch {
	case h.Windows:
		return closeWindowsFile(params)
	case f.RuleID == "secrets.in_git":
		return h.takeOutOfGit(f)
	case f.Evidence["default_master_key"] == true:
		return core.RemediationPlan{Before: []core.PlanNote{note("gateway_default_key", "file", file), note("choose_key", "command", gatewayKey)}}
	case f.Evidence["world_accessible"] == false:
		return core.RemediationPlan{Before: []core.PlanNote{note("ai_service_reads",
			"service", stringFromEvidence(f.Evidence, "exposed_service"), "file", file, "port", stringFromEvidence(f.Evidence, "exposed_port"))}}
	}
	return h.closeFile(f)
}

// renderComposeSecret does the same for a Compose file, and moves the passwords in it to a file that git ignores.
func renderComposeSecret(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	if f.RuleID == "secrets.in_git" {
		return h.moveToEnvFile(f)
	}
	return h.closeFile(f)
}

// renderSecretInCode has no commands: only the authors of a program know how it gets its settings.
func renderSecretInCode(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	file, keys := stringFromEvidence(f.Evidence, "path"), strings.Join(secretNames(f), ", ")
	n := note("secret_in_code", "file", file, "keys", keys)
	if f.Evidence["in_repository"] == false {
		n = note("host_file", "file", file, "keys", keys, "command", new(Host).command(onFile(f, "chgrp GROUP", "chmod o=,g+r")))
	}
	return core.RemediationPlan{TemplateID: TemplateZT01SecretInCode, Before: []core.PlanNote{n}}, nil
}

func secretNames(f core.Finding) []string {
	if keys := sliceFromEvidence(f.Evidence, "keys"); len(keys) > 0 {
		return keys
	}
	return []string{stringFromEvidence(f.Evidence, "key_name")}
}

// closeFile closes a file to the accounts that do not need it. A program that reads it as another account gets it
// through its group. The directory of a platform is closed instead of the files in it, which the platform writes again.
func (h *Host) closeFile(f core.Finding) core.RemediationPlan {
	ev := f.Evidence
	file := stringFromEvidence(ev, "path")
	plan := core.RemediationPlan{Params: map[string]string{"path": file}}
	if !h.ProgramsRead {
		plan.Before = []core.PlanNote{note("readers_unknown", "file", file)}
		return plan
	}
	if dir := stringFromEvidence(ev, "platform_path"); dir != "" {
		if inside := sliceFromEvidence(ev, "platform_used_by"); len(inside) > 0 {
			plan.Before = []core.PlanNote{note("platform_in_use", "directory", dir, "accounts", strings.Join(inside, ", "))}
			return plan
		}
		plan.Variant = "platform"
		plan.Before = []core.PlanNote{note("platform_directory", "directory", dir)}
		h.apply(&plan, []step{run("chmod o= %s", dir)}, []step{run("chmod %s %s", stringFromEvidence(ev, "platform_mode"), dir)})
		return plan
	}
	closed := "o="
	switch {
	case file == "/etc/rancher/k3s/k3s.yaml":
		plan.Before = []core.PlanNote{note("k3s_writes_file", "file", file, "command", h.command([]step{run("chmod o= %s", shellQuote(file))}))}
		return plan
	case stringFromEvidence(ev, "file_class") == "ssh_private_key":
		closed = "go=" // ssh refuses a key that a group can read
	}
	users, group, was := sliceFromEvidence(ev, "used_by"), stringFromEvidence(ev, "shared_group_name"), stringFromEvidence(ev, "group_name")
	if len(users) > 0 && group == "" {
		plan.Before = []core.PlanNote{note("no_common_group", "file", file, "accounts", strings.Join(users, ", "))}
		return plan
	}
	change, undo := []string{"chmod " + closed}, []string{"chmod " + stringFromEvidence(ev, "mode")}
	plan.Variant = "mode"
	if ev["no_user_found"] == true {
		plan.After = []core.PlanNote{note("no_user_found", "file", file)}
	}
	if len(users) > 0 {
		plan.Variant = "group"
		change = []string{"chmod o=,g+r"}
		if group != was {
			// The group first: nobody who needs the file is without it in between.
			change = append([]string{"chgrp " + shellQuote(group)}, change...)
			undo = append(undo, "chgrp "+shellQuote(was))
		}
		plan.After = []core.PlanNote{note("still_read", "file", file, "accounts", strings.Join(users, ", "))}
	}
	h.apply(&plan, onFile(f, change...), onFile(f, undo...))
	return plan
}

// onFile runs commands on the file of a finding. An account that can change a directory on the way there can put
// another file or a link in its place, at any time. Then one step opens the file, and the commands get what is open.
func onFile(f core.Finding, commands ...string) []step {
	file := stringFromEvidence(f.Evidence, "path")
	if f.Evidence["path_is_fixed"] == true {
		steps := make([]step, 0, len(commands))
		for _, c := range commands {
			steps = append(steps, run("%s %s", c, shellQuote(file)))
		}
		return steps
	}
	// The lines end with semicolons because a note on the page shows them as one.
	return []step{script(`it=/proc/self/fd/3;
if [ -f "$1" ] && exec 3<"$1" && [ "$(readlink $it) $(stat -L -c %h:%u $it)" = "$1 1:$2" ]; then
    `+strings.Join(commands, " $it && ")+` $it;
else
    echo "$1 is a link, or it has a second name or another owner. Nothing was changed.";
    exit 1;
fi`, file, stringFromEvidence(f.Evidence, "owner_uid"))}
}

func closeWindowsFile(params map[string]string) core.RemediationPlan {
	file := strings.ReplaceAll(params["path"], "/", `\`)
	plan := core.RemediationPlan{Params: map[string]string{"path": file, "platform": core.PlatformWindows}}
	if !winPathParam.MatchString(file) {
		plan.Before = []core.PlanNote{note("windows_by_hand", "file", file)}
		return plan
	}
	grants := "'*S-1-5-18:(F)' '*S-1-5-32-544:(F)'"
	if user := strings.TrimSpace(params["home_user"]); winNameParam.MatchString(user) {
		grants = "'" + user + ":(R,W)' " + grants
	}
	plan.Commands = []string{fmt.Sprintf("icacls '%s' /inheritance:r /grant:r %s", file, grants)}
	plan.Undo = []string{fmt.Sprintf("icacls '%s' /reset", file)}
	plan.After = []core.PlanNote{note("undo_inherits", "file", file)}
	return plan
}

// takeOutOfGit has no commands. The change belongs into the repository where people work on it, and a server that pulls
// it loses the file.
func (h *Host) takeOutOfGit(f core.Finding) core.RemediationPlan {
	file, repo := stringFromEvidence(f.Evidence, "path"), stringFromEvidence(f.Evidence, "repo_path")
	name := strings.TrimPrefix(file, repo+"/")
	back := "mv .git/kept " + shellQuote(name)
	if dir := path.Dir(name); dir != "." {
		back = "mkdir -p " + shellQuote(dir) + " && " + back // git deletes a directory with its last file
	}
	return core.RemediationPlan{
		Before: []core.PlanNote{
			note("env_in_git", "file", file, "repo", repo, "command", outOfGit(name)),
			// git does not pull over a file that was changed here, so it gets its own version back for that time.
			note("env_in_git_pull", "repo", repo, "command", fmt.Sprintf(
				"cp -p %[1]s .git/kept && { git checkout %[1]s && git pull; %[2]s; }", shellQuote(name), back)),
		},
		After: h.changeSteps(inHistory(f), f),
	}
}

// outOfGit takes a file out of a repository and leaves it in the directory. The last line of .gitignore can be without
// an end.
func outOfGit(name string) string {
	return fmt.Sprintf(`git rm --cached %s && printf '\n%%s\n' %s >> .gitignore && git add .gitignore && git commit -m %s && git push`,
		shellQuote(name), shellQuote("/"+name), shellQuote("Remove "+name))
}

// inHistory names the values that a repository gives away even without the file.
func inHistory(f core.Finding) core.PlanNote {
	repo, keys := stringFromEvidence(f.Evidence, "repo_path"), strings.Join(secretNames(f), ", ")
	if f.Evidence["repo_differs"] == true {
		return note("git_has_another", "file", stringFromEvidence(f.Evidence, "path"), "keys", keys)
	}
	return note("git_history", "repo", repo, "keys", keys)
}

// The scripts run as one step each. With a step for every part, a failure would leave a file half changed.
var (
	//go:embed scripts/move-to-env.sh
	moveToEnv string
	//go:embed scripts/move-to-env-undo.sh
	moveToEnvUndo string
	//go:embed scripts/hide-file.sh
	hideFile string
	//go:embed scripts/hide-file-undo.sh
	hideFileUndo string
)

// script is a step that runs a shell script with arguments.
func script(text string, args ...string) step {
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, shellQuote(a))
	}
	return run("sh -c %s kyuu %s", shellQuote(strings.TrimSpace(text)), strings.Join(quoted, " "))
}

// moveToEnvFile moves the passwords of a Compose file into the .env file beside it. The values stay the same, so the
// containers go on running.
func (h *Host) moveToEnvFile(f core.Finding) core.RemediationPlan {
	ev := f.Evidence
	file, repo := stringFromEvidence(ev, "path"), stringFromEvidence(ev, "repo_path")
	dir, env := path.Dir(file), path.Join(path.Dir(file), ".env")
	users, group := sliceFromEvidence(ev, "env_used_by"), stringFromEvidence(ev, "env_shared_group_name")
	plan := core.RemediationPlan{Params: map[string]string{"path": file}}
	project := []string{file}
	reads := cmp.Or(stringFromEvidence(ev, "env_link_path"), env) // where docker compose looks up the variables of the file
	for _, c := range h.Containers {
		if slices.Contains(c.ComposeFiles, file) {
			project = c.ComposeFiles
			if len(c.EnvFiles) > 0 {
				reads = strings.Join(c.EnvFiles, ", ")
			} else if c.ComposeDir != "" && c.ComposeDir != dir {
				reads = path.Join(c.ComposeDir, ".env")
			}
		}
	}
	keys := strings.Join(secretNames(f), ", ")
	switch {
	case stringFromEvidence(ev, "platform_path") != "":
		// The platform copies the repository here again and again.
		plan.Before = []core.PlanNote{note("secret_in_code", "file", path.Base(file), "keys", keys)}
	case ev["env_file_in_git"] == true:
		plan.Before = []core.PlanNote{note("env_in_git_first", "file", env, "command",
			fmt.Sprintf("cd %s && %s", shellQuote(repo), outOfGit(strings.TrimPrefix(env, repo+"/"))))}
	case reads != env:
		plan.Before = []core.PlanNote{note("other_env_file", "file", reads, "keys", keys)}
	case !h.ProgramsRead:
		plan.Before = []core.PlanNote{note("readers_unknown", "file", env)}
	case h.lacks("compose"):
		plan.Before = []core.PlanNote{note("need_compose")}
	case len(users) > 0 && group == "":
		plan.Before = []core.PlanNote{note("no_common_group", "file", env, "accounts", strings.Join(users, ", "))}
	}
	if len(plan.Before) > 0 {
		return plan
	}
	var places []string
	names, lines := sliceFromEvidence(ev, "item_names"), intsFromEvidence(ev, "lines")
	for i := range min(len(names), len(lines)) {
		places = append(places, fmt.Sprintf("%d:%s", lines[i], names[i]))
	}
	at := strings.Join(places, " ")
	kept := "/var/backups/kyuu-" + shortHash(file+" "+at)
	if len(users) == 0 {
		group = ""
	}
	plan.Variant = "env_file"
	h.apply(&plan,
		[]step{script(moveToEnv, append([]string{kept, dir, repo, path.Base(file), at, group}, project...)...)},
		[]step{script(moveToEnvUndo, kept, dir, path.Base(file))})
	if ev["env_file_used"] == true {
		plan.After = append(plan.After, note("env_file_shared", "file", env))
	}
	plan.After = append(plan.After, note("commit_files", "files", path.Base(file)+", .gitignore", "repo", repo, "file", env))
	plan.After = append(plan.After, h.changeSteps(inHistory(f), f)...)
	return plan
}

func intsFromEvidence(ev map[string]any, key string) []int {
	switch v := ev[key].(type) {
	case []int:
		return v
	case []any:
		out := make([]int, 0, len(v))
		for _, item := range v {
			n, _ := toInt(item)
			out = append(out, n)
		}
		return out
	}
	return nil
}

func shortHash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s)))[:8] }

// changeSteps tells how to change passwords that others may have, in the containers that use them. why is the note that
// says so.
func (h *Host) changeSteps(why core.PlanNote, f core.Finding) []core.PlanNote {
	file, name, keys := stringFromEvidence(f.Evidence, "path"), stringFromEvidence(f.Evidence, "name"), secretNames(f)
	var boxes []HostContainer
	for _, c := range h.Containers {
		if c.Name == name || slices.Contains(c.ComposeFiles, file) || c.ComposeDir != "" && c.ComposeDir == path.Dir(file) {
			boxes = append(boxes, c)
		}
	}
	// A Compose file can hand a password from .env to the database under another name.
	renamed := slices.ContainsFunc(keys, func(k string) bool {
		return credfile.IsPasswordName(k) && !slices.ContainsFunc(boxes, func(c HostContainer) bool { return slices.Contains(c.EnvNames, k) })
	})
	var change, start, check []core.PlanNote
	for _, c := range boxes {
		for _, k := range c.EnvNames {
			if !renamed && !slices.Contains(keys, k) {
				continue
			}
			if n, ok := h.changeInDatabase(c, k); ok {
				change = append(change, n)
			} else if slices.Contains(keys, k) && firstStart.MatchString(k) {
				check = append(check, note("old_still_works", "name", c.Name))
			}
		}
		if again := h.startAgain(c); !slices.ContainsFunc(start, func(n core.PlanNote) bool { return n.Text == again.Text }) {
			start = append(start, again)
		}
	}
	return slices.Concat([]core.PlanNote{why}, change, start, check)
}

// firstStart matches the names of passwords that many programs read at their first start only.
var firstStart = regexp.MustCompile(`(?i)(INIT|DEFAULT|ADMIN|ROOT)|^(POSTGRES|MYSQL|MARIADB)_PASSWORD$`)

// changeInDatabase tells how to change the password in the variable key of a database. It keeps the one it was first
// started with, whatever the settings of its container say.
func (h *Host) changeInDatabase(c HostContainer, key string) (core.PlanNote, bool) {
	// The collector does not print a name that is written in an unusual way.
	account := func(usual string, names ...string) string {
		for _, s := range c.Settings {
			if name, v, _ := strings.Cut(s, "="); v != "" && slices.Contains(names, name) {
				return v
			}
		}
		if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(c.EnvNames, n) }) {
			return ""
		}
		return usual
	}
	client := "mysql -u root -p"
	if strings.Contains(c.Image, "mariadb") {
		client = "mariadb -u root -p"
	}
	user, command, input := "", "", ""
	switch key {
	case "POSTGRES_PASSWORD":
		user = account("postgres", "POSTGRES_USER")
		command, input = "psql -d postgres -U "+user, `\password `+user
	case "MYSQL_ROOT_PASSWORD", "MARIADB_ROOT_PASSWORD":
		user, command = "root", client
		input = "ALTER USER IF EXISTS 'root'@'%' IDENTIFIED BY '...', 'root'@'localhost' IDENTIFIED BY '...';"
	case "MYSQL_PASSWORD", "MARIADB_PASSWORD":
		user = account("", "MYSQL_USER", "MARIADB_USER")
		command, input = client, "ALTER USER '"+user+"'@'%' IDENTIFIED BY '...';"
	}
	if user == "" {
		return core.PlanNote{}, false
	}
	return note("change_in_database", "name", c.Name, "command", h.engineCommand(c, "exec -it "+c.Name+" "+command), "input", input), true
}

func (h *Host) startAgain(c HostContainer) core.PlanNote {
	if len(c.ComposeFiles) == 0 {
		old, stop := c.Name+"-old", h.engineCommand(c, "stop "+c.Name)
		if c.AutoRemove {
			// The stop deletes it, and its data too unless another container has the same volumes.
			old = c.Name + "-data"
			stop = h.engineCommand(c, "create --name "+old+" --volumes-from "+c.Name+" "+shellQuote(c.Image)) + " && " + stop
		} else {
			stop += " && " + h.engineCommand(c, "rename "+c.Name+" "+old)
			if c.Engine != "podman" { // Many versions of Podman cannot change it.
				// With "--restart always", the old container comes back with the next start of the server and takes the port.
				stop = h.engineCommand(c, "update --restart no "+c.Name) + " && " + stop
			}
		}
		return note("start_with_run", "name", c.Name, "old", old, "command", stop)
	}
	return note("start_with_compose", "command", h.command([]step{run("%s up -d", h.compose(c))}))
}

func (h *Host) engineCommand(c HostContainer, command string) string {
	engine := c.Engine
	if engine == "" {
		engine = "docker"
	}
	return h.command([]step{run("%s %s", engine, command)})
}

// renderDefaultPassword has no commands: the new password goes into the database, the settings of the container and
// every program that logs in, in this order.
func renderDefaultPassword(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	why := note("default_in_use", "name", stringFromEvidence(f.Evidence, "name"), "keys", strings.Join(secretNames(f), ", "))
	return core.RemediationPlan{Before: h.changeSteps(why, f)}
}

// renderHideFromWebsite makes a web server refuse a file.
func renderHideFromWebsite(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	file := stringFromEvidence(f.Evidence, "path")
	plan := core.RemediationPlan{Params: map[string]string{"path": file}}
	sites := mapsFromEvidence(f.Evidence, "websites")
	if len(sites) == 0 {
		return plan
	}
	// Root would run what another account put into a program or its settings.
	ready := func(s map[string]any) bool { return s["fits"] == true && s["trusted"] == true }
	// One web server at a time: another one that hands the file out as well is in the finding that remains.
	if i := slices.IndexFunc(sites, ready); i > 0 {
		sites = sites[i:]
	}
	str := func(i int, key string) string { return stringFromEvidence(sites[i], key) }
	plan.After = h.changeSteps(note("was_public", "url", str(0, "url")), f)
	// A link to the file can have another name.
	base := path.Base(str(0, "url"))
	if !website.CanHide(base) {
		plan.Before = []core.PlanNote{note("site_odd_name", "file", file, "url", str(0, "url"))}
		return plan
	}
	box, conf, server := str(0, "container"), str(0, "main_config_path"), str(0, "server")
	rule, byHand := hidingRule(server, base, shortHash(file)), hidingRule(server, base, "")
	sites = slices.DeleteFunc(slices.Clone(sites), func(s map[string]any) bool {
		return stringFromEvidence(s, "main_config_path") != conf || stringFromEvidence(s, "container") != box || path.Base(stringFromEvidence(s, "url")) != base
	})
	var lines []siteLine
	for i, s := range sites {
		n, _ := toInt(s["line"])
		switch config := str(i, "config_path"); {
		case config == "":
			plan.Before = []core.PlanNote{note("site_in_image", "name", box, "url", str(i, "url"), "rule", byHand)}
			return plan
		case !ready(s):
			plan.Before = []core.PlanNote{note("site_by_hand", "config", config, "url", str(i, "url"), "rule", byHand)}
			return plan
		default:
			lines = append(lines, siteLine{config, n})
		}
	}
	var added, check, unit string
	name := "kyuu-" + shortHash(file) + ".conf"
	switch {
	case server == "nginx", server == "caddy" && (box != "" || conf == "/etc/caddy/Caddyfile"):
		h.hideBelow(&plan, sites[0], rule, lines)
		return plan
	case box == "" && conf == "/etc/apache2/apache2.conf":
		added, check, unit = "/etc/apache2/conf-enabled/"+name, "apache2ctl", "apache2"
	case box == "" && conf == "/etc/httpd/conf/httpd.conf":
		added, check, unit = "/etc/httpd/conf.d/"+name, "httpd", "httpd"
	default:
		plan.Before = []core.PlanNote{note("site_by_hand", "config", conf, "url", str(0, "url"), "rule", byHand)}
		return plan
	}
	plan.Variant = "apache"
	h.apply(&plan, []step{
		writeFile(added, "# Added by KYUU: visitors do not get files with passwords.\n"+rule+"\n"),
		run("sh -c '%s -t 2>/dev/null || { rm %s; %s -t; exit 1; }'", check, added, check),
		run("systemctl reload %s", unit),
	}, []step{run("rm -f %s", added), run("systemctl reload %s", unit)})
	return plan
}

// hidingRule returns what the settings of a web server need to keep a file from visitors. Settings can have such a rule
// for each of several files. The undo takes out the lines with the mark of its own.
func hidingRule(server, base, id string) string {
	name, mark := "kyuu", ""
	if id != "" {
		name, mark = "kyuu-"+id, " # Added by KYUU, "+id
	}
	switch server {
	case "apache":
		return `RedirectMatch 404 "` + website.Hide(base) + `"`
	case "caddy":
		return "\n    @" + name + " path " + strings.Join(website.HidePaths(base), " ") + mark + "\n    handle @" + name + " {" + mark + "\n        respond 404" + mark + "\n    }" + mark
	}
	return "location ~ " + website.Hide(base) + " { return 404; }" + mark
}

// siteLine is the line of a configuration file that opens the block of a website.
type siteLine struct {
	file string
	line int
}

// hideBelow adds the rule to the block of every website, at its top.
func (h *Host) hideBelow(plan *core.RemediationPlan, site map[string]any, rule string, lines []siteLine) {
	engine, box := "", stringFromEvidence(site, "container")
	plan.Variant = stringFromEvidence(site, "server")
	if box != "" {
		plan.Variant, engine = plan.Variant+"_container", stringFromEvidence(site, "engine")
	}
	args := []string{engine, box, stringFromEvidence(site, "exe"), stringFromEvidence(site, "main_config_path"), "    " + strings.TrimSpace(rule)}
	slices.SortFunc(lines, func(a, b siteLine) int { return cmp.Or(strings.Compare(a.file, b.file), a.line-b.line) })
	var files []string
	numbers := map[string]string{}
	for _, l := range slices.Compact(lines) {
		if before, ok := numbers[l.file]; ok {
			numbers[l.file] = fmt.Sprintf("%s,%d", before, l.line)
		} else {
			files, numbers[l.file] = append(files, l.file), fmt.Sprint(l.line)
		}
	}
	for _, file := range files {
		args = append(args, numbers[file]+":"+file)
	}
	h.apply(plan, []step{script(hideFile, args...)}, []step{script(hideFileUndo, args...)})
}

func mapsFromEvidence(ev map[string]any, key string) []map[string]any {
	switch v := ev[key].(type) {
	case []map[string]any:
		return v
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}
