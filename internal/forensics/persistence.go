package forensics

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// What an entry does that starts programs by itself or hands out rights, when it looks like one of an attacker.
const (
	signDownload       = "downloads a script and runs it"
	signEncoded        = "runs an encoded script"
	signTemporary      = "runs a program from a temporary directory"
	signRemoteShell    = "opens a shell for another machine"
	signLibrary        = "loads a library into other programs"
	signPreload        = "loads a library into every program"
	signFakeSudo       = "runs another program in place of sudo"
	signKeys           = "asks a program which SSH keys may log in"
	signKeysTemporary  = "asks a program in a temporary directory which SSH keys may log in"
	signOwner          = "gives whoever starts it the rights of its owner"
	signOwnerTemporary = "lies in a temporary directory and gives whoever starts it the rights of its owner"
)

// persistenceNames are the subjects of the sentences above.
var persistenceNames = map[string]string{
	"cron": "Scheduled task", "systemd_unit": "Service", "shell_profile": "Login script", "sshd_config": "sshd", "suid_sgid": "Program",
}

func persistenceSeverityAndMITRE(item PersistenceItem) (core.RiskLevel, []string) {
	severity := core.RiskHigh
	switch item.Reason {
	case signDownload, signEncoded, signTemporary, signRemoteShell, signKeysTemporary, signOwnerTemporary:
		severity = core.RiskCritical
	case signKeys, signOwner: // administrators set these up as well
		severity = core.RiskMedium
	}
	switch item.Kind {
	case "cron":
		return severity, []string{"T1053.003"}
	case "systemd_unit":
		return severity, []string{"T1543.002"}
	case "sshd_config":
		return severity, []string{"T1098.004", "T1543.002"}
	case "suid_sgid":
		return severity, []string{"T1548.001"}
	default: // shell_profile
		return severity, []string{"T1546.004", "T1053.003"}
	}
}

// persistenceSign says what is suspicious about an entry, or "".
func persistenceSign(item PersistenceItem) string {
	if item.Package != "" {
		return ""
	}
	switch item.Kind {
	case "ld_so_preload":
		return signPreload
	case "sshd_config":
		return sshdSign(item.Entry)
	case "suid_sgid":
		return ownerRightsSign(item.Path)
	case "systemd_unit":
		// systemd takes nothing but the name from the links in these directories.
		if isUnitLink(item.Path) {
			return ""
		}
	case "shell_profile":
		if m := sudoAliasRe.FindStringSubmatch(item.Entry); m != nil && !realSudo[m[1]] {
			return signFakeSudo
		}
		return commandSign(item.Entry)
	}
	return commandSign(persistedCommand(item))
}

// agentLibraries are lines that agents for monitoring put into /etc/ld.so.preload, and the programs that run with them. No
// package has these files.
var agentLibraries = map[string][]string{
	"/$LIB/libonion.so":        {"YDService", "YDEdr", "tat_agent", "barad_agent", "sgagent"}, // servers of Tencent Cloud
	"/$LIB/liboneagentproc.so": {"oneagentwatchdog", "oneagentos"},                            // Dynatrace
}

// ofAgent reports whether an entry of /etc/ld.so.preload belongs to an agent that runs.
func ofAgent(entry string, processes []ProcessRecord) bool {
	programs := agentLibraries[strings.TrimSpace(entry)]
	return slices.ContainsFunc(processes, func(p ProcessRecord) bool {
		return slices.ContainsFunc(programs, func(name string) bool { return path.Base(p.ExePath) == name && inRootOnlyDir(p.ExePath) })
	})
}

func isUnitLink(file string) bool {
	return strings.HasSuffix(path.Dir(file), ".wants") || strings.HasSuffix(path.Dir(file), ".requires")
}

const shellRe = `(?:\S*/)?(?:ba|da|z|k|a)?sh\b`

var (
	temporaryDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}
	// systemLibraries hold what the packages of the distribution install.
	systemLibraries = []string{"/lib/", "/lib32/", "/lib64/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/"}

	downloadRe    = regexp.MustCompile(`(?i)\b(?:curl|wget)\b.*\|\s*(?:sudo\s+)?` + shellRe + `|` + shellRe + `\s*(?:-c\s*)?["']?(?:<\(|\$\(|` + "`" + `)\s*(?:curl|wget)\b`)
	encodedRe     = regexp.MustCompile(`\bbase64\s+(?:-d|-D|--decode)\b.*\|\s*(?:sudo\s+)?` + shellRe)
	remoteShellRe = regexp.MustCompile(`/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^|;&]*\s-[a-z]*[ec]\b|\bsocat\b.*\b(?i:exec|system):`)
	temporaryRe   = regexp.MustCompile(`(?:/tmp/|/var/tmp/|/dev/shm/)[^|;&]*\|\s*(?:sudo\s+)?` + shellRe)
	preloadRe     = regexp.MustCompile(`\bLD_PRELOAD=["']?([^\s"';]+)`)
	sudoAliasRe   = regexp.MustCompile(`\balias\s+sudo=["']?\s*(\S*?)["']?(?:\s|$)`)
	// realSudo are the first words of the aliases that people set for sudo itself.
	realSudo = stringSet("sudo", "/usr/bin/sudo", "doas", "command", "nocorrect", "noglob")
	// portCheckRe matches how scripts wait for a port: they open it, and send nothing of worth.
	portCheckRe  = regexp.MustCompile(`(?:\b(?:echo|true)|:|\bcat\s*<\s*/dev/null)\s*>\s*/dev/tcp/[^\s;|&)"']+|\b(?:ba)?sh\s+-c\s+["']?\s*<\s*/dev/tcp/[^\s;|&)"']+`)
	localPortRe  = regexp.MustCompile(`/dev/(?:tcp|udp)/(?:localhost|127\.[0-9.]+|\[?::1\]?)/`)
	commandEndRe = regexp.MustCompile("[;|&\n(){}`]+")
	assignmentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

	// runners start the program that follows them, and the options of interpreters stand before their script.
	runners = stringSet("sudo", "nohup", "exec", "setsid", "env", "nice", "ionice", "timeout", "command", "eval", "source", ".",
		"sh", "bash", "dash", "zsh", "ksh", "ash", "python", "php", "perl", "ruby", "node", "if", "then", "do", "else", "while", "!")
	runnerValueRe = regexp.MustCompile(`^[0-9.]+[smhd]?$`)
)

func inTemporaryDir(file string) bool {
	return slices.ContainsFunc(temporaryDirs, func(dir string) bool { return strings.HasPrefix(file, dir) })
}

// commandSign says what is suspicious about a line of a shell. Files that a program reads or writes in a temporary
// directory are not: only a program that starts from one is.
func commandSign(line string) string {
	switch {
	case downloadRe.MatchString(line):
		return signDownload
	case encodedRe.MatchString(line):
		return signEncoded
	case remoteShellRe.MatchString(localPortRe.ReplaceAllString(portCheckRe.ReplaceAllString(line, ""), "")):
		return signRemoteShell
	case temporaryRe.MatchString(line):
		return signTemporary
	}
	for _, command := range commandEndRe.Split(line, -1) {
		if inTemporaryDir(startedProgram(command)) {
			return signTemporary
		}
	}
	for _, m := range preloadRe.FindAllStringSubmatch(line, -1) {
		if !slices.ContainsFunc(systemLibraries, func(dir string) bool { return strings.HasPrefix(m[1], dir) }) {
			return signLibrary
		}
	}
	return ""
}

// startedProgram returns the program that a simple command starts, or the script that it gives to an interpreter.
func startedProgram(command string) string {
	before := ""
	for _, word := range strings.Fields(command) {
		option := before
		before, word = word, strings.Trim(word, `"'$`)
		switch name := path.Base(word); {
		case option == "-u", option == "-g": // an account or group
		case word == "", assignmentRe.MatchString(word), strings.HasPrefix(word, "-"), runnerValueRe.MatchString(word):
		case runners[name], strings.HasPrefix(name, "python"), strings.HasPrefix(name, "php"):
			if inTemporaryDir(word) {
				return word
			}
		default:
			return word
		}
	}
	return ""
}

// sshdSign looks at AuthorizedKeysCommand. The programs of distributions and clouds lie in /usr or /opt/aws.
func sshdSign(entry string) string {
	fields := strings.Fields(entry)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "AuthorizedKeysCommand") || strings.EqualFold(fields[1], "none") {
		return ""
	}
	program := fields[1]
	switch {
	case inTemporaryDir(program):
		return signKeysTemporary
	case strings.HasPrefix(program, "/usr/") && !strings.HasPrefix(program, "/usr/local/"), strings.HasPrefix(program, "/opt/aws/"):
		return ""
	}
	return signKeys
}

// ownerRightsSign looks at a file with the SUID or SGID bit. Programs built on Chromium bring a chrome-sandbox.
func ownerRightsSign(file string) string {
	switch {
	case inTemporaryDir(file):
		return signOwnerTemporary
	case path.Base(file) == "chrome-sandbox":
		return ""
	}
	return signOwner
}

// startsService reports whether an entry is the program that a service is there for.
func startsService(item PersistenceItem) bool {
	setting, _, _ := strings.Cut(item.Entry, "=")
	return item.Kind == "systemd_unit" && strings.TrimSpace(setting) == "ExecStart" && !strings.HasSuffix(path.Dir(item.Path), ".d")
}

// unitState says whether a timer of the same name starts a service, and which of the two start with the host.
func unitState(snap Snapshot, file string) (timer bool, enabled []string) {
	name := path.Base(file)
	names := []string{name, strings.TrimSuffix(name, ".service") + ".timer"}
	for _, item := range snap.Persistence {
		unit := path.Base(item.Path)
		if item.Kind != "systemd_unit" || !slices.Contains(names, unit) {
			continue
		}
		if unit == names[1] && unit != name {
			timer = true
		}
		if isUnitLink(item.Path) {
			enabled = appendUniqueStr(enabled, unit)
		}
	}
	return timer, enabled
}
