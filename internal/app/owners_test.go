package app

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func ownersOf(t *testing.T, st *store.Store) string {
	t.Helper()
	owners, err := st.Owners(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, o := range owners {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s %s", o.Address, o.How, o.Server, o.Account)))
	}
	return strings.Join(out, ", ")
}

func TestConsoleUseMakesAnOwner(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	use := noteConsoleUse(context.Background(), st, func() time.Time { return now })
	for _, addr := range []string{"127.0.0.1", "::1", "203.0.113.7", "2001:db8:1:2::7"} {
		use(netip.MustParseAddr(addr))
	}
	if got := ownersOf(t, st); got != "2001:db8:1:2::/64 console, 203.0.113.7 console" {
		t.Fatal(got)
	}
	lastSeen := func() time.Time {
		owners, err := st.Owners(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return owners[0].LastSeen
	}
	first := now
	now = now.Add(time.Minute)
	if use(netip.MustParseAddr("203.0.113.7")); !lastSeen().Equal(first) {
		t.Fatal("every request is stored")
	}
	now = now.Add(consoleUseEvery)
	if use(netip.MustParseAddr("203.0.113.7")); !lastSeen().Equal(now) {
		t.Fatalf("still seen at %s", lastSeen())
	}
}

// The owner mistypes the password a few times and then logs in with a key. The log tells KYUU both.
func TestOwnerWhoMistypedIsNotBlockedByTheAutomaticDefence(t *testing.T) {
	at := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	for name, last := range map[string]string{
		"owner":                      "Accepted publickey for deploy from 203.0.113.7 port 40100 ssh2: ED25519 SHA256:abc",
		"attacker":                   "Accepted password for deploy from 203.0.113.7 port 40100 ssh2",
		"a user of the repositories": "Accepted publickey for git from 203.0.113.7 port 40100 ssh2: ED25519 SHA256:abc",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var lines []string
			add := func(message string) {
				lines = append(lines, at.Add(time.Duration(len(lines))*3*time.Second).Format("2006-01-02T15:04:05.000Z07:00")+" web sshd[101]: "+message)
			}
			for i := range 12 {
				add(fmt.Sprintf("Failed password for deploy from 203.0.113.7 port %d ssh2", 40000+i))
			}
			add(last)
			log := filepath.Join(dir, "auth.log")
			if err := os.WriteFile(log, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "198.51.100.10"})
			cfgPath := filepath.Join(dir, "kyuu.yaml")
			if err := core.SaveConfig(cfgPath, &cfg); err != nil {
				t.Fatal(err)
			}
			host := &recordingHostChannel{available: map[string]bool{"web": true}}
			res, err := RunWake(context.Background(), GlobalOptions{
				ConfigPath: cfgPath, NoLLM: true, Stdout: io.Discard, Stderr: io.Discard, Now: func() time.Time { return at.Add(time.Hour) },
			}, WakeOptions{
				Mode: "auto", AllowFirewallHotDeploy: true, FromSSHLogs: []string{log}, ExplicitConfig: true, Quiet: true,
				HotDeployOptions: HotDeployOptions{Host: host},
			})
			if err != nil || res.Report == nil || len(res.Report.FirewallActions) != 1 {
				t.Fatalf("%v %+v", err, res)
			}
			action := res.Report.FirewallActions[0]
			if blocked := strings.Contains(strings.Join(host.requests(), "\n"), "block_source 203.0.113.7"); blocked != (name != "owner") {
				t.Fatalf("blocked %v: %+v", blocked, action)
			}
			if name == "owner" && (action.Status != "pending_approval" || !strings.Contains(action.Reason, "SSH login with a key on web as deploy, last 2026-12-09 08:00 UTC")) {
				t.Fatalf("%+v", action)
			}
		})
	}
}

func TestServeNotesKeyLogins(t *testing.T) {
	dir := t.TempDir()
	cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "198.51.100.10"})
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(log, []byte("Dec  9 08:00:00 web sshd[101]: Accepted publickey for deploy from 203.0.113.7 port 40100 ssh2: ED25519 SHA256:abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled, policy.Mode = true, core.AutoDefenseModeDryRun
	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: GlobalOptions{NoLLM: true}, Config: &cfg, Store: st, Ledger: ledger, Policy: policy,
		SSHLogPaths: []string{log}, LogPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.Start(context.Background())
	defer func() { _ = svc.Stop(context.Background()) }()
	for range 200 {
		if ownersOf(t, st) == "203.0.113.7 key web deploy" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%q", ownersOf(t, st))
}
