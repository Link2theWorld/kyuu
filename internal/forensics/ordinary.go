package forensics

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// What servers do every day, and what looks like a break-in at first.

// helperPrograms send mail and convert files for websites, which start them with the shell.
var helperPrograms = stringSet("sendmail", "msmtp", "ssmtp", "nullmailer-send", "convert", "magick", "identify", "mogrify", "composite", "gs",
	"pdftotext", "pdftoppm", "pdfinfo", "ffmpeg", "ffprobe", "exiftool", "jpegoptim", "optipng", "pngquant", "cwebp", "gifsicle",
	"wkhtmltopdf", "wkhtmltoimage", "soffice", "libreoffice")

var (
	// buildStepRe matches the scripts that Jenkins writes for the steps of a build.
	buildStepRe = regexp.MustCompile(`/jenkins[0-9]+\.sh(?:\s|$|,|\))|@tmp/durable-[0-9a-f]+/`)
	jenkinsRe   = regexp.MustCompile(`/jenkins\S*\.war\b|/(?:remoting|agent|slave)\.jar\b`)
	// postgresOwnRe matches the processes of PostgreSQL that start the commands of its settings, not those of a query.
	postgresOwnRe = regexp.MustCompile(`^postgres: (?:\S+: )?(?:archiver|startup|checkpointer)\b`)
	erlangSelfRe  = regexp.MustCompile(`^\S*sh (?:-c exec \S*sh )?-s (?:disksup|rabbit_disk_monitor)\b`)
	galeraSyncRe  = regexp.MustCompile(`(?:^|[\s/])wsrep_sst_[a-z0-9_]+\s`)
	shellHelperRe = regexp.MustCompile(`^\S*sh -c (?:exec )?(\S+)`)
	redirectRe    = regexp.MustCompile(`(?:[012&]?>>?|<)\s*(?:&[012]|/dev/null)`)
)

// rootOnlyDirs cannot be written by the account of a website.
var rootOnlyDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/opt/", "/snap/", "/nix/store/"}

func inRootOnlyDir(file string) bool {
	return slices.ContainsFunc(rootOnlyDirs, func(dir string) bool { return strings.HasPrefix(file, dir) })
}

func isHelper(name, file string) bool { return helperPrograms[name] && inRootOnlyDir(file) }

// isServiceCommand reports whether a service starts a command for its own work, and not for a visitor.
func isServiceCommand(child, service ProcessRecord) bool {
	switch canonicalProcessName(service) {
	case "postgres":
		return postgresOwnRe.MatchString(service.Args) && commandSign(child.Args) == "" && strings.HasSuffix(canonicalProcessName(child), "sh")
	case "beam.smp":
		return erlangSelfRe.MatchString(child.Args)
	case "mysqld", "mariadbd":
		return galeraSyncRe.MatchString(child.Args)
	}
	// One helper alone. What a visitor smuggles into the command starts another one after it.
	m := shellHelperRe.FindStringSubmatch(child.Args)
	return m != nil && helperPrograms[path.Base(m[1])] && !strings.ContainsAny(redirectRe.ReplaceAllString(child.Args, ""), ";|&$`<>\n(){}")
}

// isBuildStep reports whether one of the command lines below Jenkins or its agent is a step of a build.
func isBuildStep(lines []string, service ProcessRecord) bool {
	return jenkinsRe.MatchString(service.Args) && slices.ContainsFunc(lines, buildStepRe.MatchString)
}

// livingOffTheLand are installed programs that serve whoever breaks in as well.
var livingOffTheLand = stringSet("ssh", "openssl", "telnet", "gdb", "nmap", "masscan", "tmux", "screen", "script", "awk", "gawk", "mawk", "lua", "rclone", "aria2c", "ftp", "tftp")

// asWebUser reports whether p runs as the account of a website without being a service that somebody installed, or a
// program of the person who works with that account.
func (x hostProcessIndex) asWebUser(p ProcessRecord) bool {
	if !x.webUsers[p.User] {
		return false
	}
	name := canonicalProcessName(p)
	if p.PPID == 1 && inRootOnlyDir(p.ExePath) && !p.Deleted && !suspiciousSpawnedTools[name] && !livingOffTheLand[name] && !languages[name] {
		return false
	}
	return p.UID < 1000 || !x.below(p, func(parent ProcessRecord) bool { return starters[canonicalProcessName(parent)] })
}

// below reports whether a program above p matches.
func (x hostProcessIndex) below(p ProcessRecord, matches func(ProcessRecord) bool) bool {
	seen := map[int]bool{p.PID: true}
	for pid := p.PPID; pid > 1 && !seen[pid]; pid = x.byPID[pid].PPID {
		seen[pid] = true
		if parent, ok := x.byPID[pid]; ok && matches(parent) {
			return true
		}
	}
	return false
}

func (x hostProcessIndex) inContainer(p ProcessRecord) bool {
	return x.below(p, func(parent ProcessRecord) bool {
		return strings.HasPrefix(parent.Comm, "containerd-shim") || parent.Comm == "conmon" || parent.Comm == "lxc-start"
	})
}

// startsContainer reports whether p is runc, which copies itself to memory before it starts a container, or the helper
// that the kernel starts for its packet filter.
func (x hostProcessIndex) startsContainer(p ProcessRecord) bool {
	if p.PPID == 2 && p.Comm == "bpfilter_umh" {
		return true
	}
	for pid := p.PID; pid > 1 && isRuncCopy(p); p = x.byPID[pid] {
		if pid = p.PPID; isEngine(x.byPID[pid]) {
			return true
		}
	}
	return false
}

func isRuncCopy(p ProcessRecord) bool {
	return p.Memfd && strings.Contains(p.ExePath, "memfd:runc_cloned") && strings.HasPrefix(p.Comm, "runc")
}

func isEngine(p ProcessRecord) bool {
	switch name := path.Base(p.ExePath); name {
	case "runc", "dockerd", "containerd", "buildkitd", "podman", "conmon", "crio":
		return inRootOnlyDir(p.ExePath) && !p.Deleted
	default:
		return strings.HasPrefix(name, "containerd-shim") && inRootOnlyDir(p.ExePath) && !p.Deleted
	}
}

// listeningPrograms returns the names of the programs that take connections.
func listeningPrograms(snap Snapshot) map[string]bool {
	out := make(map[string]bool)
	for _, s := range snap.Sockets {
		if s.State == "LISTEN" || s.State == "UNCONN" {
			out[strings.ToLower(s.ProcessName)] = true
		}
	}
	return out
}
