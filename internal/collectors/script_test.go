//go:build unix

package collectors_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/scripts"
)

// runScript runs commands with the functions of the collector, in every shell that this machine has. proc takes the
// place of /proc.
func runScript(t *testing.T, proc, commands string, check func(t *testing.T, out string)) {
	definitions, _, ok := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	if !ok {
		t.Fatal("the functions are not in the script")
	}
	for _, shell := range []string{"sh", "dash", "bash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		t.Run(shell, func(t *testing.T) {
			out, err := exec.Command(shell, "-c", strings.ReplaceAll(definitions, "/proc/", proc+"/")+"\n"+commands).Output()
			if err != nil {
				t.Fatal(err)
			}
			check(t, string(out))
		})
	}
}

// writeTree writes files below dir. The text of one that starts with "-> " is what a symbolic link points to.
func writeTree(t *testing.T, dir string, files map[string]string) {
	for name, text := range files {
		path := filepath.Join(dir, name)
		err := os.MkdirAll(filepath.Dir(path), 0o755)
		if to, link := strings.CutPrefix(text, "-> "); err == nil && link {
			err = os.Symlink(to, path)
		} else if err == nil {
			err = os.WriteFile(path, []byte(text), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The kernel passes the visitors of a published port on to the container, so only the connections inside it tell who
// they are.
func TestClientsOfContainers(t *testing.T) {
	const head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	const rest = " 00000000:00000000 00:00000000 00000000   999        0 71001 1 0000000000000000 100 0 0 10 0\n"
	proc := t.TempDir()
	writeTree(t, proc, map[string]string{
		"1/ns/net":  "-> net:[4026531840]",
		"70/ns/net": "-> net:[4026532001]",
		"70/net/tcp": head +
			"   0: 00000000:18EB 00000000:0000 0A" + rest + // listens on 6379
			"   1: 0B00007F:A2C5 00000000:0000 0A" + rest + // the DNS server of Docker
			"   2: 020011AC:18EB 096433C6:C6B2 01" + rest + // 198.51.100.9
			"   3: 020011AC:18EB 096433C6:C6B3 01" + rest + // the same visitor once more
			"   4: 020011AC:18EB 0A6433C6:C6B2 06" + rest + // gone already
			"   5: 020011AC:C350 076433C6:01BB 01" + rest, // the container is the visitor here
		"70/net/tcp6": head +
			"   0: 00000000000000000000000000000000:3FFB 00000000000000000000000000000000:0000 0A" + rest + // listens on 16379
			"   1: 0000000000000000FFFF0000020011AC:18EB 0000000000000000FFFF00000B6433C6:C6B2 01" + rest + // 198.51.100.11
			"   2: B80D01200000000000000000020011AC:18EB B80D0120000000000000000009000000:C6B2 01" + rest, // 2001:db8::9
		"71/ns/net":  "-> net:[4026531840]",
		"71/net/tcp": head + "   0: 00000000:1538 00000000:0000 0A" + rest,
	})
	runScript(t, proc, "emit_container_clients c1 70\nemit_container_clients c2 71\nemit_container_clients c3 72", func(t *testing.T, out string) {
		want := "clients c1 6379 198.51.100.9 0000:0000:0000:0000:0000:FFFF:C633:640B 2001:0DB8:0000:0000:0000:0000:0000:0009\nclients c1 41669\nclients c1 16379\n"
		if out != want {
			t.Errorf("got\n%swant\n%s", out, want)
		}
	})
}

// Of the arguments of a container, only options that say whether a service asks for a login are printed. Three dots stand
// for something else that can bring one: another setting, a file of settings, or a variable in a command.
func TestArgumentsOfContainers(t *testing.T) {
	proc, dir := t.TempDir(), t.TempDir()
	for args, want := range map[string]string{
		`"redis-server" "--appendonly" "yes" "--save" "60" "1"`:                            "",
		`"redis-server" "/data/redis.conf"`:                                                "...",
		`"redis-server" "--aclfile" "/data/users"`:                                         "...",
		`"--requirepass" "x"`:                                                              "--requirepass",
		`"mongod" "-f" "/data/mongod"`:                                                     "...",
		`"mongod" "--clusterAuthMode" "x509"`:                                              "...",
		`"elasticsearch" "-E" "xpack.security.enabled=true"`:                               "...",
		`"elasticsearch" "-Expack.security.enabled=true"`:                                  "...",
		`"-c" "exec mongod --auth --bind_ip_all"`:                                          "-c --auth",
		`"-c" "set -e\nmongod \"$MONGO_OPTIONS\""`:                                         "-c ...",
		`"etcd" "--name" "a" "--data-dir=/etcd-data" "--client-cert-auth=true" "--pass=x"`: "--client-cert-auth --pass",
		`"code-server" "--auth" "none"`:                                                    "--auth --auth=none",
		`"start.sh" "--ServerApp.token=" "--ServerApp.token=abc" "--ServerApp.token=''"`:   "--ServerApp.token= --ServerApp.token --ServerApp.token=",
	} {
		var lines string
		for _, a := range regexp.MustCompile(`"([^"\\]|\\.)*"`).FindAllString(args, -1) {
			lines += "arg c1 " + a + "\n"
		}
		writeTree(t, dir, map[string]string{"arguments": lines})
		runScript(t, proc, `
			pgrep() { [ "$2" = dockerd ]; }
			podman() { return 1; }
			docker() {
				case "$1 $3" in
					"ps --no-trunc") echo c1 ;;
					*Config.Env*) cat '`+dir+`/arguments' ;;
				esac
			}
			emit_containers`, func(t *testing.T, out string) {
			var got []string
			for _, line := range strings.Split(out, "\n") {
				if option, ok := strings.CutPrefix(line, "arg c1 "); ok {
					got = append(got, option)
				}
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%s: got %q, want %q", args, got, want)
			}
		})
	}
}

// ss prints the names of programs as they are.
func TestSocketsOfNamesWithBreaks(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"}, `===KYUU_META===
host=h
collector=3
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
tcp   LISTEN 0      5            0.0.0.0:7001      0.0.0.0:*    users:(("a
b",pid=16,fd=3))
tcp   LISTEN 0      5            0.0.0.0:7002      0.0.0.0:*    users:(("a	b",pid=17,fd=3))
tcp   LISTEN 0      5            0.0.0.0:7003      0.0.0.0:*    users:(("a",pid=1,fd=3",pid=18,fd=3))
tcp   LISTEN 0      5            0.0.0.0:7004      0.0.0.0:*    users:(("systemd",pid=1,fd=40),("
tcp",pid=19,fd=3))
tcp   LISTEN 0      5            0.0.0.0:7005      0.0.0.0:*    users:(("x",pid=20,fd=3))
===KYUU_SECTION:services===
pid=1 unit=init.scope exe=/usr/lib/systemd/systemd program=
pid=16 unit=a.service exe=/srv/a program=
pid=17 unit=b.service exe=/srv/b`+"\u00a0pid=20\u00a0unit=ssh.service\u00a0"+`exe=/usr/sbin/sshd program=
pid=18 unit=c.service exe=/srv/c program=
pid=19 unit=d.service exe=/srv/d program=
pid=20 unit=e.service exe=/srv/e program=
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]string{7001: "a.service", 7002: "b.service", 7003: "c.service", 7004: "d.service", 7005: "e.service"}
	for _, f := range facts {
		if f.Kind != collectors.FactHostSocket {
			continue
		}
		port := f.Data["port"].(int)
		if f.Data["unit"] != want[port] {
			t.Errorf("%d belongs to %v, want %s", port, f.Data["unit"], want[port])
		}
		delete(want, port)
	}
	for port := range want {
		t.Errorf("%d is missing", port)
	}
}

// Every user of a host names his programs, directories and files the way he likes, also with line breaks. Such a name
// stays inside its line, so that it says nothing about other programs and does not begin a section of its own.
func TestNamesCannotForgeLines(t *testing.T) {
	const forged = "x\npid=1 unit=web.service exe=/usr/sbin/nginx program=\n===KYUU_PROTECTED_FIREWALL===\n[none]\n===KYUU_SECTION:listening_sockets===\nprogram|sshd|0|0|/etc/shadow\nconf|/etc/passwd\nfile|/etc/passwd|dotenv|-|666|0|0|1|1\ny"
	const backslash = `x\nconf\0174/etc/passwd` // two lines for the echo of dash, and for awk -v
	proc, dir := t.TempDir(), filepath.Join(t.TempDir(), "srv")
	writeTree(t, proc, map[string]string{
		"1/ns/pid": "-> pid:[4026531836]", "1/comm": "systemd\n",
		"77/ns/pid": "-> pid:[4026531836]", "77/cgroup": "0::/user.slice/a pid=1 exe=b.scope\n", "77/cwd": "-> " + dir + "/" + forged,
		"77/exe": "-> " + dir + "/" + forged + "/node", "77/cmdline": "node\x00app.js\x00" + forged + "\x00",
		"77/status": "Name:\tnode\nPid:\t77\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 \n",
		"88/ns/pid": "-> pid:[4026531836]", "88/exe": "-> /usr/sbin/nginx", "88/cmdline": "nginx\x00-c\x00" + dir + "/nginx.conf\x00", "88/status": "PPid:\t1\n",
		"89/ns/pid": "-> pid:[4026531836]", "89/exe": "-> " + dir + "/" + forged + "/nginx", "89/cmdline": "nginx\x00-c\x00" + dir + "/nginx.conf\x00", "89/status": "PPid:\t1\n",
		"90/ns/pid": "-> pid:[4026531836]", "90/exe": "-> /usr/bin/caddy", "90/cmdline": "caddy\x00run\x00", "90/cwd": "-> " + dir + "/" + forged, "90/status": "PPid:\t1\n",
		"91/ns/pid": "-> pid:[4026531836]", "91/exe": "-> /usr/bin/caddy", "91/cmdline": "caddy\x00run\x00--config\x00" + dir + "/Caddyfile\x00", "91/status": "PPid:\t1\n",
		"93/ns/pid": "-> pid:[4026531836]", "93/exe": "-> /usr/sbin/nginx", "93/cmdline": "nginx\x00-c\x00" + dir + "/" + backslash + "/nginx.conf\x00", "93/status": "PPid:\t1\n",
		"92/ns/pid": "-> pid:[4026531836]", "92/cwd": "-> " + dir, "92/cmdline": "x\x00" + dir + "/" + forged + "\x00",
		"92/status": "Name:\ta|0|0|b\nPid:\t92\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 \n",
	})
	writeTree(t, dir, map[string]string{
		forged + "/app.js": "", forged + "/Caddyfile": "", "shop/.env": "KEY=1\n", "x\n!stopped\n/.env": "KEY=1\n",
		backslash + "/web.yml": "services:\n  web:\n    image: nginx\n",
		"nginx.conf":           "http { server { root \"" + forged + "\"; } }\n", "Caddyfile": "example.com {\n  root * \"" + forged + "\"\n}\n",
	})
	for name, tc := range map[string]struct {
		commands string
		lines    string   // what every line looks like
		want     []string // among others
	}{
		"services": {`emit_services 'users:(("node",pid=77,fd=4))'`, `(init|tools|pid=77 unit|listen|path|redis_conf)=`, []string{"pid=77 unit=a_pid=1_exe=b.scope exe=" + dir + "/x_pid=1_unit=web.service_"}},
		"programs": {"is_root() { true; }\nemit_programs", `program\|(node|a_0_0_b)\|1000\|1000\|`, []string{"program|a_0_0_b|1000|1000|" + dir + "\n"}},
		"websites": {"is_root() { true; }\npgrep() { case \"$2\" in nginx) echo 88 89 93 ;; caddy) echo 90 91 ;; esac; }\nemit_websites ''", `server\|(nginx\|/usr/sbin/nginx|caddy\|/usr/bin/caddy)\||conf\|` + dir + `/(nginx\.conf|Caddyfile)$|\d+\t|unread\|`,
			[]string{"unread|the settings of nginx|a line break in its path\n", "unread|the settings of nginx in " + dir + "/" + backslash + "/nginx.conf|no such file\n", "unread|the settings of caddy|a line break in its path\n", "server|nginx|", "server|caddy|", "\troot\tx pid=1 ", "\troot\t*\tx pid=1 "}},
		"app files": {fmt.Sprintf("emit_app_files '%s' ''", filepath.Dir(dir)), `dir\|/srv(/shop)?\||(file|entry|end)\|/srv/shop/\.env\b`, []string{"file|/srv/shop/.env|"}},
		"Compose files": {"emit_compose_files 'label c1 com.docker.compose.project.config_files=" + dir + "/" + backslash + "/web.yml'",
			`compose\|/.*/x\\nconf\\0174/etc/passwd/web\.yml\|\d\|`, []string{"|3|web|    image: nginx\n"}},
		"an option for a unit": {"podman() { echo '-Hroot@host.service'; }\nsystemctl() { echo \"FragmentPath=$*\"; }\nemit_container_service c1", "$", nil},
		"section": {`section SECTION:sshd printf 'port 22\n===KYUU_END===\n\302\240====KYUU_SECTION:firewall===\n==\001=KYUU_END===\nusers\011x\r\n'`,
			"", []string{"===KYUU_SECTION:sshd===\nport 22\n=== KYUU_END===\n\u00a0==== KYUU_SECTION:firewall===\n=== KYUU_END===\nusers\tx\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			own := regexp.MustCompile("^(?:" + tc.lines + ")")
			runScript(t, proc, tc.commands, func(t *testing.T, out string) {
				for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
					if !own.MatchString(line) {
						t.Errorf("a line of somebody else: %q", line)
					}
				}
				for _, w := range tc.want {
					if !strings.Contains(out, w) {
						t.Errorf("no %q in\n%s", w, out)
					}
				}
			})
		})
	}
}
