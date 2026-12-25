package app

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// statusOf returns the stored status of the finding of a rule on a host, or "".
func statusOf(t *testing.T, cfg *core.Config, host, rule string) core.FindingStatus {
	t.Helper()
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// The lists leave out the servers that audits do not cover.
	if err := st.SetUncovered(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	all, err := st.ListFindings(context.Background(), store.FindingFilter{TargetHost: host})
	if err != nil {
		t.Fatal(err)
	}
	var status core.FindingStatus
	for _, f := range all {
		if f.RuleID == rule {
			status = f.Status
		}
	}
	return status
}

// later is a clock that moves on with every run.
var later = func() func() time.Time {
	start := time.Now()
	var runs int
	return func() time.Time {
		runs++
		return start.Add(time.Duration(runs) * time.Minute)
	}
}()

func auditOnce(t *testing.T, cfgPath string) {
	t.Helper()
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.Now = later
	if _, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true}); err != nil {
		t.Fatal(err)
	}
}

// A problem is not fixed because the file that showed it can no longer be read.
func TestAuditKeepsAProblemItCanNoLongerSee(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	const sudoRule, redisRule = "identity.nopasswd_sudo_legacy_account", "zt02.public_database"
	dir := t.TempDir()
	write := func(name, text string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const redis = "tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\",pid=70,fd=6))\n"
	const header = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	write("etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndeploy_old:x:1001:1001::/home/deploy_old:/bin/bash\n")
	write("etc/sudoers", "deploy_old ALL=(ALL) NOPASSWD: ALL\n")
	write("network/listening_sockets.txt", header+redis)
	write("network/firewall.txt", "[ufw status verbose]\nStatus: inactive\n")
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-1", Type: core.TargetTypeLocal, LocalRoot: dir})
	savePartialAuditConfig(t, cfgPath, &cfg)
	want := func(when string, sudo, port bool) {
		t.Helper()
		auditOnce(t, cfgPath)
		if s := statusOf(t, &cfg, "web-1", sudoRule); s.IsActive() != sudo || s == "" {
			t.Errorf("%s: sudo without a password is %q", when, s)
		}
		if s := statusOf(t, &cfg, "web-1", redisRule); s.IsActive() != port || s == "" {
			t.Errorf("%s: the open port is %q", when, s)
		}
	}
	sudoers := filepath.Join(dir, "etc", "sudoers")

	want("found", true, true)
	if err := os.Chmod(sudoers, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sudoers, 0o600) })
	write("network/listening_sockets.txt", header)
	want("sudoers no longer readable, port closed", true, false)
	want("still not readable", true, false)
	if err := os.Chmod(sudoers, 0o600); err != nil {
		t.Fatal(err)
	}
	write("etc/sudoers", "root ALL=(ALL:ALL) ALL\n")
	want("readable again, and fixed", false, false)
}

// A port of the private network is not closed because the audit no longer tries it.
func TestAuditKeepsAPortItDidNotTryAgain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc", "os-release"), []byte("ID=ubuntu\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "db-1", Type: core.TargetTypeLocal, LocalRoot: dir, PublicIP: "127.0.0.1"})
	cfg.ZeroTrust.EastWest.SourceNode = "laptop"
	cfg.ZeroTrust.EastWest.Targets = []core.EastWestTarget{{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}}
	for _, round := range []struct {
		when           string
		listens, tried bool
		active         bool
	}{
		{"found", true, true, true},
		{"not tried", false, false, true},
		{"closed", false, true, false},
	} {
		if !round.listens {
			ln.Close()
		}
		cfg.ZeroTrust.EastWest.Enabled = round.tried
		savePartialAuditConfig(t, cfgPath, &cfg)
		auditOnce(t, cfgPath)
		if s := statusOf(t, &cfg, "db-1", ztv2.RuleZT04EastWestUnsegmented); s.IsActive() != round.active || s == "" {
			t.Errorf("%s: the port is %q", round.when, s)
		}
	}
}

// A new port of a container that no engine lists says nothing about the problems found before.
func TestAuditFixesAProblemNextToAnUnseenContainer(t *testing.T) {
	const rule = "zt02.public_database"
	dir := t.TempDir()
	for _, sub := range []string{"etc", "network"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "etc", "os-release"), []byte("ID=rocky\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-1", Type: core.TargetTypeLocal, LocalRoot: dir})
	savePartialAuditConfig(t, cfgPath, &cfg)
	for _, round := range []struct {
		listens string
		active  bool
	}{
		{`0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=70,fd=6))`, true},
		{`0.0.0.0:8080 0.0.0.0:* users:(("rootlessport",pid=71,fd=6))`, false},
	} {
		text := "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 511 " + round.listens + "\n"
		if err := os.WriteFile(filepath.Join(dir, "network", "listening_sockets.txt"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		auditOnce(t, cfgPath)
		if s := statusOf(t, &cfg, "web-1", rule); s.IsActive() != round.active || s == "" {
			t.Errorf("%s: the open database is %q", round.listens, s)
		}
	}
}

// A server outside kyuu.yaml that a mission checked is not part of the audits.
func TestAuditLeavesServersItDoesNotCover(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.Now = later
	res, err := RunDefend(context.Background(), g, DefendOptions{Target: linuxFixtureHost(t, "ops-box").FixturePath})
	if err != nil {
		t.Fatal(err)
	}
	host := res.Report.Target.TargetID
	if s := statusOf(t, &cfg, host, "zt02.public_database"); !s.IsActive() {
		t.Fatalf("the mission stored the open port as %q", s)
	}
	auditOnce(t, cfgPath)
	if s := statusOf(t, &cfg, host, "zt02.public_database"); !s.IsActive() {
		t.Errorf("after an audit of another server the open port is %q", s)
	}
}

// The problems of a server that was removed from kyuu.yaml are not fixed. The lists leave them out until it is back.
func TestAuditOfARemovedServer(t *testing.T) {
	const rule = "zt02.public_database"
	web, db := linuxFixtureHost(t, "web-1"), linuxFixtureHost(t, "db-1")
	cfgPath, cfg := newPartialAuditConfig(t, web, db)
	listed := func() bool {
		t.Helper()
		list, err := RunShowList(context.Background(), partialAuditGlobals(cfgPath, io.Discard))
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(list.Findings, func(f core.Finding) bool { return f.Asset.Host == "db-1" && f.RuleID == rule })
	}
	for _, step := range []struct {
		name    string
		targets []core.TargetConfig
		listed  bool
	}{
		{"both", []core.TargetConfig{web, db}, true},
		{"removed", []core.TargetConfig{web}, false},
		{"back", []core.TargetConfig{web, db}, true},
	} {
		cfg.Targets = step.targets
		savePartialAuditConfig(t, cfgPath, &cfg)
		auditOnce(t, cfgPath)
		if got := listed(); got != step.listed {
			t.Errorf("%s: listed %v", step.name, got)
		}
		if s := statusOf(t, &cfg, "db-1", rule); s != core.StatusNew {
			t.Errorf("%s: %q", step.name, s)
		}
	}
}

// Audits do not look at running programs. What a mission found there stays until a mission looks again.
func TestAuditLeavesWhatItDoesNotLookFor(t *testing.T) {
	const rule = "forensics.deleted_or_memfd_binary"
	implant := "PROC\tpid=777\tppid=1\tuid=0\tuser=root\tstart=2026-06-01T11:59:00Z\tetime=00:01:00\tcomm=implant\texe=/tmp/.implant (deleted)\tdeleted=1\tmemfd=0\targs=/tmp/.implant\n"
	defend := func(cfgPath, mode, processes string) {
		t.Helper()
		runner := target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			script, err := io.ReadAll(req.Stdin)
			if err != nil {
				return target.SSHExecResult{}, err
			}
			if strings.Contains(string(script), "KYUU_FORENSIC") {
				return target.SSHExecResult{Stdout: "===KYUU_FORENSIC:meta===\nhostname=web-1\n===KYUU_FORENSIC:processes===\n" +
					"PROC\tpid=1\tppid=0\tuid=0\tuser=root\tstart=2026-06-01T10:00:00Z\tetime=02:00:00\tcomm=systemd\texe=/usr/lib/systemd/systemd\tdeleted=0\tmemfd=0\targs=/sbin/init\n" + processes +
					"===KYUU_FORENSIC:network_sockets===\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 511 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=70,fd=6))\n===KYUU_FORENSIC:end===\n"}, nil
			}
			return target.SSHExecResult{Stdout: "===KYUU_META===\nhost=web-1\ncollector=2\nos_id=ubuntu\n===KYUU_SECTION:listening_sockets===\n" +
				"Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 511 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=70,fd=6))\n===KYUU_END===\n"}, nil
		})
		g := partialAuditGlobals(cfgPath, io.Discard)
		g.Now = later
		if _, err := RunDefend(context.Background(), g, DefendOptions{Target: "web-1", Mode: mode, SSHRunner: runner, L0Collector: quietL0([]int{22}, nil)}); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-1", Type: core.TargetTypeSSH, Host: "192.0.2.10", SSHUser: "root", PrivateKeyVaultRef: "web_ro"})
	savePartialAuditConfig(t, cfgPath, &cfg)
	onDisk := cfg
	onDisk.Targets = []core.TargetConfig{linuxFixtureHost(t, "web-1")}
	auditPath := filepath.Join(filepath.Dir(cfgPath), "audit.yaml")
	savePartialAuditConfig(t, auditPath, &onDisk)

	for _, step := range []struct {
		name   string
		run    func()
		active bool
	}{
		{"a mission found it", func() { defend(cfgPath, "ir", implant) }, true},
		{"an audit", func() { auditOnce(t, auditPath) }, true},
		{"a mission that does not look at programs", func() { defend(cfgPath, "posture", "") }, true},
		{"a mission of the same kind", func() { defend(cfgPath, "ir", "") }, false},
	} {
		step.run()
		if s := statusOf(t, &cfg, "web-1", rule); s.IsActive() != step.active || s == "" {
			t.Errorf("after %s the running program is %q", step.name, s)
		}
	}
}

// Closing a file ends the problem that everybody could read it. What a file holds that is closed is not known.
func TestAuditOfFilesItDoesNotOpen(t *testing.T) {
	const shared, inGit, home, port = "secrets.static_env_token", "secrets.in_git", "secrets.credential_file", "zt02.public_database"
	const search, keys = "===KYUU_SECTION:app_files===\n", "===KYUU_SECTION:credential_files===\nscan|root\n"
	file := func(mode string, more ...string) string {
		return search + "dir|/srv|0755|0|0|64|1\nfile|/srv/shop/.env|dotenv|-|" + mode + "|1000|1000|40|1\n" + strings.Join(append(more, "end|/srv/shop/.env\n"), "\n")
	}
	const entry, closed, git = "entry|/srv/shop/.env|2|inline|other|DB_PASSWORD|-", "closed|/srv/shop/.env", "git|/srv/shop/.env|/srv/shop|differs"
	type step struct {
		name, files string
		open        bool // the port of the database
		active      []string
	}
	for _, steps := range [][]step{
		{
			{"found", file("0644", entry), true, []string{shared, port}},
			{"closed, as the port", file("0640", closed), false, nil},
		},
		{
			{"in a repository", file("0644", git, entry), true, []string{shared, inGit, port}},
			{"closed", file("0640", git, closed), true, []string{inGit, port}},
			{"taken out of the repository", file("0640", closed), true, []string{port}},
		},
		{
			{"found before the search stops", file("0644", entry), true, []string{shared, port}},
			{"not reached", search + "unread|.env and Compose files|the search stopped after 20 seconds\n", false, []string{shared}},
			{"again not reached", search + "unread|.env and Compose files|the search stopped after 20 seconds\n", false, []string{shared}},
			{"gone", search, false, nil},
		},
		{
			{"found on network drives", file("0644", entry) + keys + "file|/home/eve/.aws/credentials|aws_cli|eve|0644|1000|1000|40|1\nentry|/home/eve/.aws/credentials|2|inline|other|default.aws_secret_access_key|-\nend|/home/eve/.aws/credentials\n",
				true, []string{shared, home, port}},
			{"both do not answer", search + "unread|/srv|its drive is not there\n" + keys + "unread|/home/eve|its drive is not there\n", false, []string{shared, home}},
			{"one is back, without the file", search + keys + "unread|/home/eve|its drive is not there\n", false, []string{home}},
			{"the other, too", search + keys, false, nil},
		},
	} {
		host := linuxFixtureHost(t, "web-1")
		output := filepath.Join(host.FixturePath, "collector_output.txt")
		raw, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		cfgPath, cfg := newPartialAuditConfig(t, host)
		savePartialAuditConfig(t, cfgPath, &cfg)
		for i, s := range steps {
			text := strings.Replace(string(raw), "===KYUU_END===", s.files+"===KYUU_END===", 1)
			if !s.open {
				text = strings.Replace(text, "0.0.0.0:6379", "127.0.0.1:6379", 1)
			}
			if err := os.WriteFile(output, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			auditOnce(t, cfgPath)
			for _, rule := range []string{shared, inGit, home, port} {
				if got := statusOf(t, &cfg, "web-1", rule); got.IsActive() != slices.Contains(s.active, rule) {
					t.Errorf("%s: %s is %q", s.name, rule, got)
				} else if i == 0 && got == core.StatusFixed {
					t.Errorf("%s: %s is fixed in the first audit", s.name, rule)
				}
			}
		}
	}
}

// A problem in a directory of kyuu.yaml is not fixed because KYUU may no longer read the file. The audit names it.
func TestAuditOfARepositoryItMayNotRead(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("needs an account that a mode keeps out")
	}
	host := linuxFixtureHost(t, "web-1")
	repo := t.TempDir()
	host.RepoPaths = []string{repo}
	compose, dir := filepath.Join(repo, "compose.yaml"), filepath.Join(repo, "config")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	settings := filepath.Join(dir, "settings.yaml")
	if err := os.WriteFile(settings, []byte("port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath, cfg := newPartialAuditConfig(t, host)
	savePartialAuditConfig(t, cfgPath, &cfg)
	for _, step := range []struct {
		name, password string
		closed         map[string]os.FileMode
		unread         string
		active         bool
	}{
		{"found", "Hx7Kq2mR9vTz", nil, "", true},
		{"closed to KYUU", "Hx7Kq2mR9vTz", map[string]os.FileMode{compose: 0, dir: 0}, compose + ", " + dir, true},
		{"a directory that only shows its names", "Hx7Kq2mR9vTz", map[string]os.FileMode{dir: 0o444}, settings, true},
		{"moved to .env", "${DB_PASSWORD}", nil, "", false},
	} {
		_ = os.Remove(compose)
		if err := os.WriteFile(compose, []byte("services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: "+step.password+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for path, mode := range step.closed {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
		var want []core.UnreadPart
		if step.unread != "" {
			want = []core.UnreadPart{{TargetID: "web-1", Part: "repo_paths: permission denied on the KYUU host (" + step.unread + ")"}}
		}
		auditOnce(t, cfgPath)
		if got := statusOf(t, &cfg, "web-1", "secrets.in_git"); got.IsActive() != step.active {
			t.Errorf("%s: the problem is %q", step.name, got)
		}
		got := slices.DeleteFunc(storedCoverage(t, &cfg).Unread, func(u core.UnreadPart) bool { return !strings.HasPrefix(u.Part, "repo_paths") })
		if !slices.Equal(got, want) {
			t.Errorf("%s: not read %+v, want %+v", step.name, got, want)
		}
	}
}
