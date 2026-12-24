package app

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// lockedServer is an SSH server that refuses every login. It returns its port and its line for known_hosts.
func lockedServer(t *testing.T) (port int, knownHost string) {
	t.Helper()
	key, err := ssh.ParsePrivateKey([]byte(testSSHKeyPEM(t)))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return nil, errors.New("refused")
	}}
	cfg.AddHostKey(key)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, cfg)
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	_, sshPort, _ := net.SplitHostPort(addr.String())
	return addr.Port, "[127.0.0.1]:" + sshPort + " " + string(ssh.MarshalAuthorizedKey(key.PublicKey()))
}

// The console names the reason of each failure in its own words. These are real failures of an audit, so that a
// change to the text of an error does not turn its reason into "other". Each server is named after its reason.
func TestConsoleSaysWhyAServerWasNotRead(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	knownHosts := func(name, lines string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	port, line := lockedServer(t)
	otherPort, otherLine := lockedServer(t)
	_, oldKey, _ := strings.Cut(line, " ")
	otherHost, _, _ := strings.Cut(otherLine, " ")
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()

	login := func(id string, port int, hosts string) core.TargetConfig {
		return core.TargetConfig{ID: id, Type: core.TargetTypeSSH, Host: "127.0.0.1", SSHPort: port, PrivateKeyVaultRef: "own_key", KnownHostsPath: hosts}
	}
	noKey := login("no_key", port, knownHosts("right", line))
	noKey.PrivateKeyVaultRef = ""
	targets := []core.TargetConfig{
		login("unreachable", closedPort, knownHosts("closed", line)),
		login("login", port, knownHosts("right", line)),
		login("host_key", otherPort, knownHosts("none", "")),
		login("host_key_changed", otherPort, knownHosts("old", otherHost+" "+oldKey)),
		{ID: "empty", Type: core.TargetTypeFixture, FixturePath: t.TempDir()},
		noKey, missingTarget(t, "not_found"),
	}
	if os.Geteuid() != 0 {
		locked := filepath.Join(dir, "locked")
		if err := os.Mkdir(locked, 0); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, core.TargetConfig{ID: "permission", Type: core.TargetTypeFixture, FixturePath: locked})
	}

	cfgPath, cfg := newPartialAuditConfig(t, targets...)
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	vault, err := OpenVaultIfNeeded(g, &cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("own_key", testSSHKeyPEM(t)); err != nil {
		t.Fatal(err)
	}
	rep, err := RunAudit(ctx, g, AuditOptions{NoNotify: true})
	requirePartial(t, rep, err)

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := dashboard.NewServer(dashboard.Config{Store: st, AppConfig: &cfg, Now: g.Now, Coverage: resultStore{st, &cfg}.Coverage})
	if err != nil {
		t.Fatal(err)
	}
	home, err := srv.Home(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(home.Servers) != len(targets) || len(rep.FailedSources) != len(targets) {
		t.Errorf("%d servers and %d failures, want %d", len(home.Servers), len(rep.FailedSources), len(targets))
	}
	for _, s := range home.Servers {
		if s.Why != s.ID {
			t.Errorf("%s: %q\n%+v", s.ID, s.Why, rep.FailedSources)
		}
	}
}

func TestAuditMissionFailsWhenAServerWasNotRead(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), missingTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	run := func() dashboard.MissionJobView {
		t.Helper()
		ctrl := newDashboardConsoleController(dashboardConsoleConfig{Global: partialAuditGlobals(cfgPath, io.Discard), Config: &cfg, Store: st, Interactive: true})
		if _, err := ctrl.StartAuditMission(ctx, dashboard.MissionAuditRequest{}, "tester"); err != nil {
			t.Fatal(err)
		}
		ctrl.Close()
		snap, err := ctrl.DefenseSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Missions[0]
	}

	job := run()
	if job.Status != "failed" || !strings.Contains(job.Error, "target host-02: ") || !strings.HasSuffix(job.Summary, " findings across 1 host(s)") {
		t.Errorf("audit that missed host-02: %+v", job)
	}
	cfg.Targets = cfg.Targets[:1]
	if job = run(); job.Status != "completed" || job.Error != "" {
		t.Errorf("audit that read every server: %+v", job)
	}
}
