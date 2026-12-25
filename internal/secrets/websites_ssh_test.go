//go:build unix

package secrets_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
	files, links         map[string]string
	theirs               map[string]string // "mode|account" of what root does not have for itself
}

// section returns what the collector says about the web server.
func (h webHost) section(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fill := strings.NewReplacer("ROOT", root).Replace
	inside := h.group != ""
	files := map[string]string{
		"/proc/1/comm": "init\n", "/proc/500/comm": h.name + "\n", "/proc/500/cmdline": h.name + "\x00" + strings.ReplaceAll(fill(h.args), " ", "\x00") + "\x00",
		"/proc/500/status": fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t%[2]s\t%[2]s\t%[2]s\t%[2]s\n", h.name, h.uid), "/proc/500/cgroup": "0::" + h.group + "\n",
	}
	links := map[string]string{"/proc/1/ns/pid": "pid:[1]", "/proc/500/ns/pid": "pid:[1]", "/proc/500/exe": h.exe}
	base := ""
	if inside {
		base, links["/proc/500/ns/pid"] = "/proc/500/root", "pid:[2]"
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
		pgrep() { if [ "$2" = ` + h.name + ` ]; then echo 500; fi; }
		cred_stat() { case "$1" in
			` + owners + `*) echo '755|0|0|0|0' ;; esac; }
		emit_websites 'file|/srv/shop/.env|dotenv'`
	cmd := exec.Command("/bin/sh", "-c", script)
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
{"Engine":"docker","Id":"` + webBox + `","Name":"/web","Config":{"User":"","Image":"nginx:1"},"HostConfig":{"Privileged":false,"NetworkMode":"host"},"Mounts":[{"Type":"bind","Source":"/srv","Destination":"/www","RW":true},{"Type":"bind","Source":"/opt/web","Destination":"/etc/nginx","RW":true}],"NetworkSettings":{"Ports":{}}}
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
		"a container": {webHost{uid: "0", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/nginx.conf", group: box,
			files: map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/nginx.conf": "http {\n  include /etc/nginx/sites/*;\n}\n", "/etc/nginx/sites/shop": strings.Replace(site, "/srv", "/www", 1)},
			// The settings of a container often belong to the account of the host that deploys it.
			theirs: map[string]string{"/etc/nginx": "755|1000", "/etc/nginx/nginx.conf": "644|1000", "/etc/nginx/sites": "755|1000", "/etc/nginx/sites/shop": "644|1000"}}, "nginx_container"},
		"a program of an account in a container": {webHost{uid: "33", exe: "/tmp/nginx", args: "-c /tmp/own.conf", group: box,
			files:  map[string]string{"/tmp/nginx": "", "/tmp/own.conf": strings.Replace(own, "/srv", "/www", 1)},
			theirs: map[string]string{"/tmp": "1777|0", "/tmp/nginx": "755|33", "/tmp/own.conf": "644|33"}}, "site_in_image"},
		"settings of an account in a container": {webHost{uid: "33", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/own.conf", group: box,
			files:  map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/own.conf": strings.Replace(own, "/srv", "/www", 1)},
			theirs: map[string]string{"/etc/nginx/own.conf": "644|33"}}, "site_by_hand"},
		"an account that calls itself a container": {webHost{uid: "0", exe: "/usr/sbin/nginx", args: "-c /etc/nginx/nginx.conf", group: user,
			files: map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/nginx.conf": strings.Replace(own, "/srv", "/www", 1)}}, ""},
		"arguments that look like the output of the collector": {webHost{uid: "1000", exe: "ROOT/home/eve/nginx", args: strings.Join([]string{"",
			"x", "server|nginx|/home/eve/nginx|/etc/nginx/nginx.conf|-|root", "conf|/etc/nginx/nginx.conf|/etc/nginx/nginx.conf|0|root",
			"1\thttp\t{", "2\tserver\t{", "3\troot\t/srv/shop", "4\t}", "5\t}", "x"}, "\n -c "),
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
		if strings.Contains(section, "81") {
			t.Errorf("%s: a file of the host was read:\n%s", name, section)
		}
		plan, _ := webPlan(t, section)
		if len(plan.Commands) != 1 || !strings.HasSuffix(plan.Commands[0], " '1:/opt/web/available/shop'") {
			t.Errorf("%s: plan %+v\n%s", name, plan, section)
		}
	}
}
