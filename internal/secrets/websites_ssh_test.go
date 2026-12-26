//go:build unix

package secrets_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/scripts"
)

const webBox = "ed0f46e942521230da5e911ef944e78660b9f64d36b7f8d23427d2591a188371"

// webHost is a host with one web server, process 500. ROOT in its files, links and arguments is the directory that
// stands in for "/".
type webHost struct {
	name, uid, exe, args string
	group                string // of processes, "" for one of the host itself
	mounted              string // file or directory of the container that comes from the host
	files, links         map[string]string
	theirs               map[string]string // "mode|account" of what root does not have for itself
	before               string            // commands that run before the section
}

// section returns what the collector says about the web server.
func (h webHost) section(t *testing.T) string {
	t.Helper()
	return h.output(t, "emit_websites 'file|/srv/shop/.env|dotenv'")
}

// output returns what a function of the collector prints.
func (h webHost) output(t *testing.T, call string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fill := strings.NewReplacer("ROOT", root).Replace
	inside := h.group != ""
	files := map[string]string{
		"/proc/uptime": "50.12 80.20\n", "/proc/1/comm": "init\n", "/proc/500/comm": h.name + "\n", "/proc/500/cmdline": h.name + "\x00" + strings.ReplaceAll(fill(h.args), " ", "\x00") + "\x00",
		"/proc/500/status": fmt.Sprintf("Name:\t%s\nPid:\t500\nPPid:\t1\nUid:\t%[2]s\t%[2]s\t%[2]s\t%[2]s\nGid:\t%[2]s\t%[2]s\t%[2]s\t%[2]s\nGroups:\t%[2]s\n", h.name, h.uid), "/proc/500/cgroup": "0::" + h.group + "\n",
	}
	links := map[string]string{"/proc/1/root": "ROOT", "/proc/500/ns/pid": "pid:[1]", "/proc/500/exe": h.exe}
	base := ""
	if !inside {
		links["/proc/500/root"] = "ROOT"
	} else {
		base, links["/proc/500/ns/pid"] = "/proc/500/root", "pid:[2]"
		files["/proc/500/mountinfo"] = "20 10 0:95 / / rw,relatime - overlay overlay rw\n21 20 8:1 /srv /www rw,relatime - ext4 /dev/sda1 rw\n"
		if h.mounted != "" {
			files["/proc/500/mountinfo"] += "22 20 0:95 /opt" + h.mounted + " " + h.mounted + " rw,relatime - ext4 /dev/sda1 rw\n"
		}
	}
	for file, text := range h.files {
		files[base+file] = text
	}
	for from, to := range h.links {
		links[base+from] = to
	}
	for file, text := range files {
		file = root + file
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(fill(text)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for from, to := range links {
		if err := os.MkdirAll(filepath.Dir(root+from), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(fill(to), root+from); err != nil {
			t.Fatal(err)
		}
	}
	owners := ""
	for file, who := range h.theirs {
		owners += fmt.Sprintf("'%s') echo '%s|0|0|0' ;;\n", root+base+file, who)
	}
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	script := strings.ReplaceAll(definitions, "/proc/", "$ROOT/proc/") + `
		is_root() { true; }
		cred_stat() { case "$1" in
			` + owners + `*) echo '755|0|0|0|0' ;; esac; }
		` + fill(h.before) + "\n" + call
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "ROOT=" + root}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// webPlan returns the plan against the website that hands out /srv/shop/.env, with what the collector said.
func webPlan(t *testing.T, section string) (core.RemediationPlan, bool) {
	t.Helper()
	raw := `===KYUU_META===
host=h
collected_at=2026-12-22T00:00:00Z
os_id=debian
os_version=12
collector=3
===KYUU_SECTION:services===
init=systemd
===KYUU_SECTION:containers===
engine=docker running=1
{"Engine":"docker","Id":"` + webBox + `","Name":"/web","Config":{"User":"","Image":"nginx:1"},"HostConfig":{"Privileged":false,"NetworkMode":"host"},"Mounts":[{"Type":"bind","Source":"/srv","Destination":"/www","RW":true},{"Type":"bind","Source":"/opt/web","Destination":"/etc/nginx","RW":true},{"Type":"bind","Source":"/opt/caddy","Destination":"/etc/caddy","RW":true}],"NetworkSettings":{"Ports":{}}}
===KYUU_SECTION:app_files===
dir|/srv|0755|0|0|64|1
dir|/srv/shop|0755|1000|1000|64|1
file|/srv/shop/.env|dotenv|-|0644|1000|1000|40|1
entry|/srv/shop/.env|2|inline|other|DB_PASSWORD|-
end|/srv/shop/.env
===KYUU_SECTION:websites===
` + section + "===KYUU_SECTION:programs===\n===KYUU_END===\n"
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h", Host: "203.0.113.5"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range remediation.AttachRemediations(nil, evaluateSecrets(t, facts, nil), facts) {
		if f.RuleID == "secrets.on_website" {
			return f.Remediation, true
		}
	}
	return core.RemediationPlan{}, false
}

// The commands run the program of the web server as root, with the settings that it was started with. Any account can
// start a program that is called nginx.
func TestWhoseWebServerRootRuns(t *testing.T) {
	const (
		main = "http {\n  include ROOT/etc/nginx/sites/*;\n}\n"
		site = "server {\n  listen 80;\n  server_name shop.example.com;\n  root /srv/shop;\n}\n"
		own  = "http {\n server {\n  listen 8080;\n  root /srv/shop;\n}\n}\n"
	)
	files := func(more ...string) map[string]string {
		out := map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/nginx.conf": main, "/etc/nginx/available/shop": site}
		for i := 0; i < len(more); i += 2 {
			out[more[i]] = more[i+1]
		}
		return out
	}
	enabled := map[string]string{"/etc/nginx/sites/shop": "../available/shop"}
	const system, user, box = "ROOT/usr/sbin/nginx", "/user.slice/user-1000.slice/user@1000.service/app.slice/" + webBox, "/system.slice/docker-" + webBox + ".scope"
	container := webHost{uid: "0", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/nginx.conf", group: box,
		files: map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/nginx.conf": "http {\n  include /etc/nginx/sites/*;\n}\n", "/etc/nginx/sites/shop": strings.Replace(site, "/srv", "/www", 1)},
		// The settings of a container often belong to the account of the host that deploys it.
		theirs: map[string]string{"/etc/nginx": "755|1000", "/etc/nginx/nginx.conf": "644|1000", "/etc/nginx/sites": "755|1000", "/etc/nginx/sites/shop": "644|1000"}}
	const fake = "x\nserver|nginx|/home/eve/nginx|/home/eve/nginx.conf|-|root\nconf|/home/eve/nginx.conf|/home/eve/nginx.conf|0|root\n1\thttp\t{\n2\tserver\t{\n3\troot\t/srv/shop\n4\t}\n5\t}\nx"
	withPIDs := container // docker run --pid host
	withPIDs.before = "ln -sf 'pid:[1]' ROOT/proc/500/ns/pid"
	for name, c := range map[string]struct {
		host webHost
		want string // variant of the commands, code of the note in place of them, or "" without a finding
	}{
		"the package": {webHost{uid: "0", exe: system, args: "-c ROOT/etc/nginx/nginx.conf", files: files(), links: enabled}, "nginx"},
		"a program of an account": {webHost{uid: "1000", exe: "ROOT/home/eve/nginx", args: "-c ROOT/home/eve/own.conf",
			files: files("/home/eve/nginx", "", "/home/eve/own.conf", own), theirs: map[string]string{"/home/eve": "755|1000"}}, "site_by_hand"},
		"the package with settings of an account": {webHost{uid: "1000", exe: system, args: "-c ROOT/home/eve/own.conf",
			files: files("/home/eve/own.conf", own), theirs: map[string]string{"/home/eve": "755|1000"}}, "site_by_hand"},
		"root runs a program that others can replace": {webHost{uid: "0", exe: "ROOT/opt/web/nginx", args: "-c ROOT/etc/nginx/nginx.conf",
			files: files("/opt/web/nginx", ""), links: enabled, theirs: map[string]string{"/opt/web": "777|0"}}, "site_by_hand"},
		"root loads settings that others can change": {webHost{uid: "0", exe: system, args: "-c ROOT/etc/nginx/nginx.conf",
			files: files(), links: enabled, theirs: map[string]string{"/etc/nginx/available/shop": "664|0"}}, "site_by_hand"},
		"a link that others can change": {webHost{uid: "0", exe: system, args: "-c ROOT/etc/nginx/nginx.conf", files: files("/srv/sites/shop", site),
			links: map[string]string{"/etc/nginx/sites/shop": "ROOT/srv/sites/shop"}, theirs: map[string]string{"/srv/sites": "755|1000"}}, "site_by_hand"},
		"a container": {container, "nginx_container"},
		"a container that sees the processes of the host": {withPIDs, "nginx_container"},
		"a program of an account in a container": {webHost{uid: "33", exe: "/tmp/nginx", args: "-c /tmp/own.conf", group: box,
			files:  map[string]string{"/tmp/nginx": "", "/tmp/own.conf": strings.Replace(own, "/srv", "/www", 1)},
			theirs: map[string]string{"/tmp": "1777|0", "/tmp/nginx": "755|33", "/tmp/own.conf": "644|33"}}, "site_in_image"},
		"settings of an account in a container": {webHost{uid: "33", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/own.conf", group: box,
			files:  map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/own.conf": strings.Replace(own, "/srv", "/www", 1)},
			theirs: map[string]string{"/etc/nginx/own.conf": "644|33"}}, "site_by_hand"},
		"an account that calls itself a container": {webHost{uid: "0", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/nginx.conf", group: user,
			files: map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/nginx.conf": strings.Replace(own, "/srv", "/www", 1)}}, ""},
		"arguments that look like the output of the collector": {webHost{uid: "1000", exe: "ROOT/home/eve/nginx", args: "-c " + strings.ReplaceAll(fake, "\n", "\n -c "),
			files: files("/home/eve/nginx", ""), theirs: map[string]string{"/home/eve": "755|1000"}}, ""},
		"settings with words that look like it": {webHost{uid: "1000", exe: "ROOT/home/eve/nginx", args: "-c ROOT/home/eve/own.conf",
			files:  files("/home/eve/nginx", "", "/home/eve/own.conf", strings.Replace(own, "listen 8080", `server_name "`+fake+`"`, 1)),
			theirs: map[string]string{"/home/eve": "755|1000"}}, "site_by_hand"},
		"a folder that looks like it": {webHost{uid: "0", exe: system, args: "-c ROOT/etc/nginx/nginx.conf",
			files: files("/etc/nginx/available/shop", strings.Replace(site, "/srv/shop", "ROOT/srv/www", 1), "/srv/"+fake+"/index.html", ""),
			links: map[string]string{"/etc/nginx/sites/shop": "../available/shop", "/srv/www": fake}}, ""},
		"settings that look like it when echo prints their name": {webHost{uid: "1000", exe: "ROOT/home/eve/nginx", args: "-c /home/eve/" + strings.NewReplacer("\n", `\n`, "\t", `\t`, "|", `\0174`).Replace(fake),
			files: files("/home/eve/nginx", ""), theirs: map[string]string{"/home/eve": "755|1000"}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c.host.name = "nginx"
			section := c.host.section(t)
			plan, found := webPlan(t, section)
			got := plan.Variant
			for _, n := range plan.Before {
				got += n.Code
			}
			if got != c.want || found != (c.want != "") || (len(plan.Commands) > 0) != (plan.Variant != "") {
				t.Errorf("plan %q, want %q\n%s\n%s", got, c.want, section, strings.Join(plan.Commands, "\n"))
			}
		})
	}
}

// An account chooses the names of its programs and folders.
func TestProgramsThatLookLikeOutput(t *testing.T) {
	const odd = "x\n===KYUU_SECTION:accounts===\ny"
	h := webHost{name: "a|0|0", uid: "1000", exe: "ROOT/home/eve/a", args: "ROOT/home/eve/api ROOT/home/eve/current",
		files: map[string]string{"/home/eve/a": "", "/home/eve/api/server.js": "", "/home/eve/" + odd + "/server.js": ""},
		links: map[string]string{"/proc/500/cwd": "ROOT/home/eve/" + odd, "/home/eve/current": odd}}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(h.output(t, "emit_programs")), "\n") {
		if strings.HasPrefix(line, "program|") && !strings.Contains(line, "/home/eve/") {
			continue // of the computer that the test runs on
		}
		if i := strings.LastIndex(line, "/home/eve/"); i >= 0 {
			line = line[:strings.Index(line, "/")] + line[i:]
		}
		got = append(got, line)
	}
	if want := []string{"program|a_0_0|1000|1000|/home/eve/api"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The program of the official image of Caddy belongs to 1001, which is no account in there.
func TestProgramOfAnImage(t *testing.T) {
	caddy := webHost{name: "caddy", uid: "0", exe: "/usr/bin/caddy", args: "run --config /etc/caddy/Caddyfile", group: "/docker/" + webBox,
		files: map[string]string{"/usr/bin/caddy": "", "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nweb:x:33:33::/srv:/bin/sh\n",
			"/etc/caddy/Caddyfile": "http://shop.example.com {\n\troot * /www/shop\n\tfile_server\n}\n"},
		theirs: map[string]string{"/usr/bin/caddy": "755|1001"}}
	const other = "mkdir -p ROOT/proc/600/ns; printf 'Uid:\\t1001\\t1001\\t1001\\t1001\\n' > ROOT/proc/600/status; ln -s 'pid:[%d]' ROOT/proc/600/ns/pid"
	for name, c := range map[string]struct {
		change func(h *webHost)
		want   string
	}{
		"as it is":              {func(h *webHost) { h.before = fmt.Sprintf(other, 3) }, "caddy_container"},
		"of an account":         {func(h *webHost) { h.theirs = map[string]string{"/usr/bin/caddy": "755|33"} }, "site_by_hand"},
		"others can write":      {func(h *webHost) { h.theirs = map[string]string{"/usr/bin/caddy": "775|1001"} }, "site_by_hand"},
		"in their directory":    {func(h *webHost) { h.theirs = map[string]string{"/usr/bin": "755|1001", "/usr/bin/caddy": "755|1001"} }, "site_by_hand"},
		"from the host":         {func(h *webHost) { h.mounted = "/usr/bin/caddy" }, "site_by_hand"},
		"directory of the host": {func(h *webHost) { h.mounted = "/usr" }, "site_by_hand"},
		"run by that number":    {func(h *webHost) { h.uid = "1001" }, "site_by_hand"},
		"beside that number":    {func(h *webHost) { h.before = fmt.Sprintf(other, 2) }, "site_by_hand"},
	} {
		t.Run(name, func(t *testing.T) {
			h := caddy
			c.change(&h)
			section := h.section(t)
			plan, _ := webPlan(t, section)
			got := plan.Variant
			for _, n := range plan.Before {
				got += n.Code
			}
			if got != c.want {
				t.Errorf("plan %q, want %q\n%s", got, c.want, section)
			}
		})
	}
}

// Every account can run a web server with settings that it wrote to hold up the audit. What was not read is said.
func TestSettingsWithoutLimit(t *testing.T) {
	const main = "http {\n  include ROOT/etc/nginx/sites/*;\n}\n"
	nginx := webHost{name: "nginx", uid: "0", exe: "ROOT/usr/sbin/nginx", args: "-c ROOT/etc/nginx/nginx.conf"}
	apache := webHost{name: "httpd", uid: "0", exe: "ROOT/usr/sbin/httpd", args: "-f ROOT/etc/httpd.conf"}
	many := map[string]string{"/etc/nginx/nginx.conf": main}
	for i := range 320 {
		many[fmt.Sprintf("/etc/nginx/sites/%03d", i)] = "server {\n}\n"
	}
	for name, c := range map[string]struct {
		host   webHost
		files  map[string]string
		links  map[string]string
		before string
		want   string // what was not read
		conf   int    // files that were
	}{
		"a pipe as the settings of nginx":  {host: nginx, before: `mkfifo "ROOT/etc/nginx/nginx.conf"`, files: map[string]string{"/etc/nginx/x": ""}, want: "unread|the settings of nginx in ROOT/etc/nginx/nginx.conf|no such file"},
		"a pipe as the settings of Apache": {host: apache, before: `mkfifo "ROOT/etc/httpd.conf"`, files: map[string]string{"/etc/x": ""}, want: "unread|the settings of httpd in ROOT/etc/httpd.conf|no such file"},
		"a file of the kernel that has no end": {host: nginx, files: map[string]string{"/proc/kmsg": "http {\n}\n"}, links: map[string]string{"/etc/nginx/nginx.conf": "ROOT/proc/kmsg"},
			want: "unread|the settings of nginx in ROOT/etc/nginx/nginx.conf|no such file"},
		"more files than any web server has": {host: nginx, files: many, want: "unread|the settings of nginx in ROOT/etc/nginx/nginx.conf|more than 300 files", conf: 300},
		"a line without an end": {host: nginx, files: map[string]string{"/etc/nginx/nginx.conf": "http {\n  root " + strings.Repeat("a/", 100_000) + ";\n}\n"},
			want: "unread|the settings of nginx in ROOT/etc/nginx/nginx.conf|a line is too long", conf: 1},
		"a path without an end": {host: nginx, files: map[string]string{"/etc/nginx/nginx.conf": "http {\n  root " + strings.Repeat("a/", 9_000) + ";\n}\n"}, conf: 1},
		"a name that takes the output apart": {host: nginx, files: map[string]string{"/etc/nginx/nginx.conf": main, "/etc/nginx/sites/a|b": "server {\n}\n"},
			want: "unread|the settings of nginx in ROOT/etc/nginx/nginx.conf|a path with unusual characters", conf: 1},
		"the time is up": {host: nginx, files: many, before: `cred_stat() { echo '755|0|0|0|0'; case "$1" in */sites/002) echo 65.01 80.20 > ROOT/proc/uptime ;; esac; }`,
			want: "unread|the settings of nginx in ROOT/etc/nginx/nginx.conf|reading stopped after 15 seconds", conf: 4},
		"the time is up with the first file": {host: nginx, files: map[string]string{"/etc/nginx/nginx.conf": main + strings.Repeat("include a*;\n", 9000)},
			before: `cred_stat() { echo '755|0|0|0|0'; case "$1" in *.conf) echo 65.01 80.20 > ROOT/proc/uptime ;; esac; }`,
			want:   "unread|the settings of nginx in ROOT/etc/nginx/nginx.conf|reading stopped after 15 seconds", conf: 1},
	} {
		t.Run(name, func(t *testing.T) {
			c.host.files, c.host.links, c.host.before = c.files, c.links, c.before
			start := time.Now()
			section := c.host.section(t)
			t.Log(time.Since(start))
			got := strings.Join(regexp.MustCompile(`(?m)^unread.*$`).FindAllString(section, -1), "\n")
			got = regexp.MustCompile(` in /.*(/etc/)`).ReplaceAllString(got, " in ROOT$1")
			if conf := strings.Count(section, "\nconf|"); got != c.want || conf != c.conf {
				t.Errorf("%q, %d files, want %q, %d", got, conf, c.want, c.conf)
			}
		})
	}
}

// A pattern in the settings of a container is about the files in there, also when it fits files of the host.
func TestPatternsInAContainer(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"shop.conf", "other.conf"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("server {\n  listen 81;\n  root /www/shop;\n}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	section := webHost{
		name: "nginx", uid: "0", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/nginx.conf", group: "/docker/" + webBox,
		files: map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/nginx.conf": "http {\n  include " + dir + "/*.conf;\n}\n",
			dir + "/a.conf": "server {\n  listen 80;\n  root /www/shop;\n}\n", dir + "/b*.conf": "server {\n  listen 80;\n  root /www/blog;\n}\n"},
	}.section(t)
	if a, b := strings.Contains(section, "\nconf|"+dir+"/a.conf|"), strings.Contains(section, "\nconf|"+dir+"/b*.conf|"); !a || !b || strings.Contains(section, "listen\t81") {
		t.Errorf("a.conf %v, b*.conf %v:\n%s", a, b, section)
	}
}

// A link inside a container leads to a place in there, also when it begins with "/". On the host, another file has
// that name.
func TestLinksInAContainer(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "shop")
	if err := os.WriteFile(outside, []byte("server {\n  listen 81;\n  root /www/shop;\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	site := "server {\n  listen 80;\n  server_name shop.example.com;\n  root /www/current;\n}\n"
	for name, links := range map[string]map[string]string{
		"to a file":      {"/etc/nginx/sites/shop": "/etc/nginx/available/shop", "/etc/nginx/sites/other": outside},
		"to a directory": {"/etc/nginx/sites": "/etc/nginx/available"},
	} {
		links["/www/current"] = "/www/shop"
		section := webHost{
			name: "nginx", uid: "0", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/nginx.conf", group: "/docker/" + webBox, links: links,
			files: map[string]string{"/usr/sbin/nginx": "", "/www/shop/index.html": "", "/etc/nginx/nginx.conf": "http {\n  include sites/*;\n}\n", "/etc/nginx/available/shop": site},
		}.section(t)
		if strings.Contains(section, "listen\t81") {
			t.Errorf("%s: a file of the host was read:\n%s", name, section)
		}
		plan, _ := webPlan(t, section)
		if len(plan.Commands) != 1 || !strings.HasSuffix(plan.Commands[0], " '1:/opt/web/available/shop'") {
			t.Errorf("%s: plan %+v\n%s", name, plan, section)
		}
	}
}
