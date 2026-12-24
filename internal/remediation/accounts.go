package remediation

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// What these match needs no quotes, or only single ones: in a shell, in a pattern of sed, in a rule of sudo and in a
// unit of systemd. Whoever controls a host chooses the names on it.
var (
	accountName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	accountShell   = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)
	keyFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]+$`)
	keyBody        = regexp.MustCompile(`^[A-Za-z0-9+/]+=*$`)
	keyFile        = regexp.MustCompile(`^/[^'\\$[:cntrl:]]+$`)
)

// fileName is the name of an account inside the names of files. sudo ignores files with a dot in the name.
func fileName(account string) string { return strings.ReplaceAll(account, ".", "_") }

// loginAs is the command that logs in to the host with an account, with more options if given.
func (h *Host) loginAs(account string, options ...string) string {
	if !accountName.MatchString(account) {
		account = "<user>"
	}
	return strings.Replace(h.sshCommand(options...), "<user>", account, 1)
}

// addKeyCommand is the command that gives the person at a computer a key for an account of the host.
func (h *Host) addKeyCommand(account string) string {
	return "[ -e ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 && " +
		strings.Replace(h.loginAs(account, "-i ~/.ssh/id_ed25519.pub"), "ssh ", "ssh-copy-id ", 1)
}

// AdminsBesides returns the administrators other than name who can log in, those with a key first. The keys with the
// given fingerprints do not count.
func (h *Host) AdminsBesides(name string, without []string) []HostAccount {
	admins := append(h.keyAdmins(without...), h.passwordAdmins()...)
	return slices.DeleteFunc(admins, func(a HostAccount) bool { return a.Name == name })
}

// label names a key for the person who has to recognize it. Its comment is free text of whoever added the key.
func (k HostKey) label() string {
	comment := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" @._-", r) {
			return r
		}
		return -1
	}, k.Comment)
	if comment = core.SanitizeUntrustedText(strings.TrimSpace(comment), 40); comment == "" {
		return k.Fingerprint
	}
	return k.Fingerprint + " (" + comment + ")"
}

// RegisterSSHKeys says how to tell kyuu whose the keys are. Until one key is known, none can be judged.
func RegisterSSHKeys(keys []HostKey) core.RemediationPlan {
	register := whoseKeys(keys, func(key, command string) core.PlanNote {
		return note("trust_key", "key", key, "command", command)
	})
	return core.RemediationPlan{
		Before: append([]core.PlanNote{note("trust_github")}, register...),
		After:  []core.PlanNote{note("trust_rest")},
	}
}

// whoseKeys returns the notes that let a person recognize the keys. ask makes the note about a key, with the command
// that registers it.
func whoseKeys(keys []HostKey, ask func(key, command string) core.PlanNote) []core.PlanNote {
	out := []core.PlanNote{note("own_keys", "command", "cat ~/.ssh/*.pub | ssh-keygen -lf -")}
	var seen []string
	for _, k := range keys {
		if keyFingerprint.MatchString(k.Fingerprint) && !slices.Contains(seen, k.Fingerprint) {
			seen = append(seen, k.Fingerprint)
			out = append(out, ask(k.label(), "kyuu init --non-interactive --trusted-key "+k.Fingerprint))
		}
	}
	return out
}

// renderRemoveSSHKey turns the reported keys of an account into comments, as long as an administrator can log in
// without them.
func renderRemoveSSHKey(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	name := params["username"]
	plan := core.RemediationPlan{Params: map[string]string{"username": name}}
	reported := sliceFromEvidence(f.Evidence, "all_key_fingerprints")
	if len(reported) == 0 {
		reported = []string{stringFromEvidence(f.Evidence, "key_fingerprint")}
	}
	account := h.Account(name)
	var keys []HostKey
	others := false // keys of the account that stay
	if account != nil && accountName.MatchString(name) {
		for _, k := range account.Keys {
			if !slices.Contains(reported, k.Fingerprint) {
				others = true
			} else if keyFingerprint.MatchString(k.Fingerprint) && keyBody.MatchString(k.Body) && keyFile.MatchString(k.Path) {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) == 0 {
		plan.Before = []core.PlanNote{note("no_access")}
		return plan
	}
	if h.Init != "systemd" {
		plan.Before = []core.PlanNote{note("need_systemd")}
		return plan
	}

	if h.SSHD == nil {
		plan.Before = []core.PlanNote{note("sshd_unread", "command", h.command([]step{run("sshd -T")}))}
		return plan
	}
	if strings.HasPrefix(f.RuleID, "identity.") {
		plan.Before = whoseKeys(keys, func(key, command string) core.PlanNote {
			return note("known_key", "key", key, "command", command)
		})
	}
	var change, undo, lock []step
	if admins := h.keyAdmins(slices.Concat(sliceFromEvidence(f.Evidence, "unknown_fingerprints"), reported)...); len(admins) > 0 {
		var stay []string
		for _, a := range admins {
			for _, k := range a.Keys {
				stay = append(stay, a.Name+" "+k.label())
			}
		}
		plan.Before = append(plan.Before, note("keys_stay", "keys", strings.Join(stay, ", ")))
	} else if admins := h.passwordAdmins(); len(admins) > 0 {
		var stay []string
		for _, a := range admins {
			stay = append(stay, a.Name)
		}
		plan.Before = append(plan.Before, note("logins_stay", "accounts", strings.Join(stay, ", ")))
		// Another fix may have turned the passwords off since the audit.
		change = append(change, run("sshd -T | grep -Ex '(password|kbdinteractive)authentication yes'"))
	} else {
		user := ""
		for _, a := range h.Accounts {
			if a.Admin && a.Interactive && (user == "" || a.Name == name) {
				user = a.Name
			}
		}
		add := h.addKeyCommand(user) + ` && kyuu init --non-interactive --trusted-key "$(cat ~/.ssh/id_ed25519.pub)"`
		plan.Before = append(plan.Before, note("last_way_in", "command", add))
		return plan
	}
	passwords, _ := h.PasswordLogins()
	if account.Interactive && !others && !slices.ContainsFunc(passwords, func(a HostAccount) bool { return a.Name == name }) {
		plan.Before = append(plan.Before, note("loses_login", "accounts", name))
	}

	var locked []string
	for _, k := range keys {
		for _, l := range []struct{ path, attributes string }{{k.Path, k.FileAttributes}, {path.Dir(k.Path), k.DirAttributes}} {
			if l.attributes != "" && !slices.Contains(locked, l.path) {
				locked = append(locked, l.path)
				change = append(change, run("chattr -%s %s", l.attributes, shellQuote(l.path)))
				lock = append(lock, run("chattr +%s %s", l.attributes, shellQuote(l.path)))
			}
		}
	}
	if len(locked) > 0 {
		plan.Before = append(plan.Before, note("locked_file", "files", strings.Join(locked, ", ")))
	}
	for _, k := range keys {
		// The pattern would end at a slash. A dot matches it too.
		body := strings.ReplaceAll(k.Body, "/", ".")
		change = append(change, run("sed -i --follow-symlinks '/^[^#].*%s/s/^/# kyuu /' %s", body, shellQuote(k.Path)))
		undo = append(undo, run("sed -i --follow-symlinks '/%s/s/^# kyuu //' %s", body, shellQuote(k.Path)))
	}
	plan.Variant = "authorized_keys"
	plan.After = []core.PlanNote{note("key_used", "command",
		h.command([]step{run("journalctl -q -t sshd -t sshd-session | grep -F -e %s", strings.Join(reported, " -e "))}))}
	h.applyGuarded(&plan, "key-"+fileName(name), change, append(undo, lock...))
	return plan
}

// renderAskForPassword makes sudo ask an account for its password.
func renderAskForPassword(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	name := params["username"]
	plan := core.RemediationPlan{Params: map[string]string{"username": name}}
	account := h.Account(name)
	if account == nil || !accountName.MatchString(name) {
		plan.Before = []core.PlanNote{note("no_access")}
		return plan
	}
	if h.Init != "systemd" {
		plan.Before = []core.PlanNote{note("need_systemd")}
		return plan
	}
	set := h.command([]step{run("passwd %s", name)})
	switch {
	case !account.Locked():
		plan.Before = []core.PlanNote{note("sudo_asks", "account", name, "command", set)}
	case account.Interactive && len(h.AdminsBesides(name, sliceFromEvidence(f.Evidence, "unknown_fingerprints"))) == 0:
		plan.Before = []core.PlanNote{note("last_admin", "account", name, "command", set)}
		return plan
	default:
		plan.Before = []core.PlanNote{note("sudo_refused", "account", name)}
	}
	plan.Before = append(plan.Before, note("sudo_scripts", "account", name))

	rule := name + " ALL=(ALL:ALL) PASSWD: ALL"
	asks := run("sh -c 'if runuser -u %s -- sudo -kn true 2>/dev/null; then exit 1; fi'", name)
	guard := "sudo-" + fileName(name)
	if h.SudoersDir {
		file := "/etc/sudoers.d/zz-kyuu-" + fileName(name)
		plan.Variant = "sudoers.d"
		h.applyGuarded(&plan, guard,
			[]step{writeFile(file, rule+"\n"), run("chmod 440 %s", file), run("visudo -cf %s", file), asks},
			[]step{run("rm -f %s", file)})
		return plan
	}
	// The rules after the line that includes the directory count more than those in it.
	plan.Variant = "sudoers"
	h.applyGuarded(&plan, guard,
		[]step{run("sed -i -e '$a %s # kyuu' -e '/^%s ALL=.* # kyuu/d' /etc/sudoers", rule, name), run("visudo -cf /etc/sudoers"), asks},
		[]step{run("sed -i '/^%s ALL=.* # kyuu/d' /etc/sudoers", name)})
	return plan
}

// renderDisableAccount disables an account that nobody needs.
func renderDisableAccount(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	name := params["username"]
	plan := core.RemediationPlan{Params: map[string]string{"username": name}}
	if h.Windows && winNameParam.MatchString(name) {
		plan.Commands = []string{"Disable-LocalUser -Name '" + name + "'"}
		plan.Undo = []string{"Enable-LocalUser -Name '" + name + "'"}
		return plan
	}
	account := h.Account(name)
	if h.Windows || account == nil || !accountName.MatchString(name) || !accountShell.MatchString(account.Shell) {
		plan.Before = []core.PlanNote{note("no_access")}
		return plan
	}
	if h.Init != "systemd" {
		plan.Before = []core.PlanNote{note("need_systemd")}
		return plan
	}
	if h.SSHD == nil {
		plan.Before = []core.PlanNote{note("sshd_unread", "command", h.command([]step{run("sshd -T")}))}
		return plan
	}
	others := h.AdminsBesides(name, sliceFromEvidence(f.Evidence, "unknown_fingerprints"))
	if len(others) == 0 {
		plan.Before = []core.PlanNote{note("no_other_admin")}
		return plan
	}
	if account.Admin {
		plan.Before = append(plan.Before, note("other_admin", "login", h.loginAs(others[0].Name)))
	}
	if account.CronJobs {
		plan.Before = append(plan.Before, note("cron_stops", "account", name))
	}
	if account.UserServices {
		plan.Before = append(plan.Before, note("user_services_stop", "account", name))
	}
	if len(account.Programs) > 0 {
		plan.After = []core.PlanNote{note("programs_stay", "account", name, "programs", strings.Join(account.Programs, ", "),
			"command", h.command([]step{run("pkill -u %s", name)}))}
	}

	// The shell alone still lets a key forward ports, and the lock alone still lets a key in.
	lock, unlock := "", ""
	if account.HasPassword != nil && *account.HasPassword {
		lock, unlock = "-L ", "-U "
	}
	day := "-1"
	if account.ExpireDay != "" {
		day = account.ExpireDay
	}
	undo := []step{run("usermod %s-e %s -s %s %s", unlock, day, account.Shell, name)}
	if account.EmptyPassword {
		lock = "-L "
		undo = append(undo, run("passwd -d %s", name))
	}
	plan.Variant = "usermod"
	h.applyGuarded(&plan, "account-"+fileName(name), []step{run("usermod %s-e 1 -s /usr/sbin/nologin %s", lock, name)}, undo)
	return plan
}
