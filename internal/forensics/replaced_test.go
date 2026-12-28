package forensics

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// runningTree is a host on which exe runs: PID, name of the user, then the target of /proc/<pid>/exe.
func runningTree(t *testing.T, procs [][3]string, connections ...string) string {
	t.Helper()
	root := t.TempDir()
	writeFixtureFile(t, root, "meta/started_at", "2026-12-09T11:55:00Z\n", 0o644)
	writeFixtureFile(t, root, "etc/hostname", "web01\n", 0o644)
	writeFixtureFile(t, root, "etc/passwd", "root:x:0:0::/root:/bin/bash\npostgres:x:114:114::/var/lib/postgresql:/bin/bash\n"+
		"ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n", 0o644)
	uids := map[string]string{"root": "0", "postgres": "114", "ubuntu": "1000", "www-data": "33"}
	for _, p := range procs {
		dir := "proc/" + p[0]
		name := filepath.Base(strings.TrimSuffix(p[2], " (deleted)"))
		writeFixtureFile(t, root, dir+"/status", "PPid:\t1\nUid:\t"+uids[p[1]]+"\n", 0o644)
		writeFixtureFile(t, root, dir+"/comm", name+"\n", 0o644)
		writeFixtureFile(t, root, dir+"/cmdline", name+"\x00", 0o644)
		if err := os.Symlink(p[2], filepath.Join(root, dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	writeFixtureFile(t, root, "network/ss_tupna.txt", strings.Join(connections, "\n")+"\n", 0o644)
	return root
}

func analyzeTree(t *testing.T, root string) AnalysisResult {
	t.Helper()
	snap, _, err := CollectFromFixture(context.Background(), "web01", root)
	if err != nil {
		t.Fatal(err)
	}
	return AnalyzeSnapshot(snap)
}

// The owner upgraded packages and has not restarted the services. Visitors and the owner are connected.
func TestUpgradeWithoutARestartIsNotABreakIn(t *testing.T) {
	root := runningTree(t, [][3]string{
		{"811", "postgres", "/usr/lib/postgresql/16/bin/postgres (deleted)"},
		{"812", "postgres", "/usr/lib/postgresql/16/bin/postgres (deleted)"},
		{"901", "www-data", "/usr/sbin/nginx (deleted)"},
		{"4242", "ubuntu", "/home/ubuntu/site/server (deleted)"},
		{"5150", "root", "/usr/sbin/sshd (deleted)"},
		{"6001", "ubuntu", "/home/ubuntu/.local/share/claude/versions/2.0.14 (deleted)"},
		{"6002", "ubuntu", "/home/ubuntu/.vscode-server/cli/servers/Stable-0f0d87fa9e96c856c5212fc86db137ac0d783365/server/node (deleted)"},
		{"6003", "root", "/usr/local/bin/.cloudflared.old (deleted)"},
	},
		`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=700,fd=3))`,
		`tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=901,fd=6))`,
		`tcp ESTAB 0 0 192.0.2.10:22 203.0.113.50:54122 users:(("sshd",pid=5150,fd=4))`,
		`tcp ESTAB 0 0 192.0.2.10:443 203.0.113.60:50111 users:(("nginx",pid=901,fd=9))`)
	for _, f := range []string{"usr/lib/postgresql/16/bin/postgres", "usr/sbin/nginx", "home/ubuntu/site/server", "usr/sbin/sshd",
		"home/ubuntu/.local/share/claude/versions/2.0.20", "home/ubuntu/.vscode-server/cli/servers/Stable-7d842fb85a0275a4a8e4d7e040d2625abbf7f084/server/node",
		"usr/local/bin/cloudflared"} {
		writeFixtureFile(t, root, f, "the new version", 0o755)
	}
	got := map[string]core.Finding{}
	for _, f := range analyzeTree(t, root).Findings {
		if f.RuleID != RuleOldVersionRunningID {
			t.Errorf("%s %s: %s", f.Severity, f.RuleID, f.Title)
			continue
		}
		got[f.Asset.Location] = f
	}
	if len(got) != 7 {
		t.Fatalf("%d programs reported, want 7: %v", len(got), got)
	}
	f := got["/usr/lib/postgresql/16/bin/postgres"]
	if f.Severity != core.RiskLow || !strings.Contains(f.Remediation.Notes, "restart") || len(f.Remediation.Commands) != 0 {
		t.Errorf("finding = %s, notes %q, commands %q", f.Severity, f.Remediation.Notes, f.Remediation.Commands)
	}
	if pids, _ := f.Evidence["pids"].([]any); len(pids) != 2 {
		t.Errorf("pids = %v", f.Evidence["pids"])
	}
	// Containment turns these keys into blocks and account locks.
	for _, k := range []string{"user", "username", "account", "uid", "remote_ip"} {
		if _, ok := f.Evidence[k]; ok {
			t.Errorf("evidence key %q reaches containment", k)
		}
	}
}

func TestDeletedProgramsStayCritical(t *testing.T) {
	cases := map[string]string{
		"memory":                           "/memfd:x (deleted)",
		"gone":                             "/usr/bin/x (deleted)",
		"gone from a folder with a number": "/home/ubuntu/.cache/1.2/x (deleted)",
		"replaced in /tmp":                 "/tmp/x (deleted)",
		"replaced in /var/tmp":             "/var/tmp/x (deleted)",
		"replaced in /dev/shm":             "/dev/shm/x (deleted)",
		"replaced in the runtime folder":   "/run/user/1000/x (deleted)",
		"replaced in the folder of a log":  "/var/log/x (deleted)",
	}
	for name, exe := range cases {
		t.Run(name, func(t *testing.T) {
			root := runningTree(t, [][3]string{{"4112", "www-data", exe}})
			writeFixtureFile(t, root, "home/ubuntu/.cache/1.3/y", "another program", 0o755)
			if strings.HasPrefix(name, "replaced") {
				writeFixtureFile(t, root, strings.TrimSuffix(exe, " (deleted)"), "another file", 0o755)
			}
			var hits int
			for _, f := range analyzeTree(t, root).Findings {
				if f.RuleID == RuleDeletedOrMemfdBinaryID && f.Severity == core.RiskCritical {
					hits++
				}
				if f.RuleID == RuleOldVersionRunningID {
					t.Errorf("%s reported as an old version", exe)
				}
			}
			if hits != 1 {
				t.Errorf("%s: %s critical findings, want 1", exe, strconv.Itoa(hits))
			}
		})
	}
}
