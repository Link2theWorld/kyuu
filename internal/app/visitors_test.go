package app

import (
	"context"
	"fmt"
	"io"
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

// siteLog writes an access log in the format that nginx uses by default.
type siteLog struct {
	at    time.Time
	lines []string
}

func (l *siteLog) get(ip, path string, status int, referer, browser string) {
	l.lines = append(l.lines, fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" %d 512 "%s" "%s"`,
		ip, l.at.Format("02/Jan/2006:15:04:05 -0700"), path, status, referer, browser))
}

// visit is a browser that loads a page and what belongs to it.
func (l *siteLog) visit(ip, browser string) {
	l.get(ip, "/posts/1", 200, "-", browser)
	for _, file := range []string{"/assets/site.css", "/assets/site.js", "/assets/logo.svg"} {
		l.get(ip, file, 200, "https://www.example.com/posts/1", browser)
	}
	l.at = l.at.Add(10 * time.Minute)
}

// scan is a tool that looks for forgotten files.
func (l *siteLog) scan(ip string) {
	for _, dir := range []string{"", "/app", "/api", "/old", "/backup", "/admin"} {
		for _, file := range []string{"/.env", "/.git/config", "/wp-config.php.bak", "/.aws/credentials", "/id_rsa", "/dump.sql", "/config.php.old"} {
			l.get(ip, dir+file, 404, "-", "Mozilla/5.0 zgrab/0.x")
			l.at = l.at.Add(time.Second)
		}
	}
}

var browsers = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
}

func (l *siteLog) text() []byte { return []byte(strings.Join(l.lines, "\n") + "\n") }

func TestAddressOfManyVisitorsIsNotBlocked(t *testing.T) {
	const proxy = "203.0.113.7"
	for name, tc := range map[string]struct {
		visitors int
		blocked  bool
	}{
		"a scanner":                          {0, true},
		"a scanner who also uses a browser":  {1, true},
		"a scanner and visitors, by a proxy": {30, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log := siteLog{at: time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)}
			for i := range tc.visitors {
				log.visit(proxy, browsers[i%len(browsers)])
			}
			log.scan(proxy)
			path := filepath.Join(dir, "access.log")
			if err := os.WriteFile(path, log.text(), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "198.51.100.10"})
			cfgPath := filepath.Join(dir, "kyuu.yaml")
			if err := core.SaveConfig(cfgPath, &cfg); err != nil {
				t.Fatal(err)
			}
			host := &recordingHostChannel{available: map[string]bool{"web": true}}
			res, err := RunWake(context.Background(), GlobalOptions{
				ConfigPath: cfgPath, NoLLM: true, Stdout: io.Discard, Stderr: io.Discard, Now: func() time.Time { return log.at },
			}, WakeOptions{
				Mode: "auto", AllowFirewallHotDeploy: true, FromAccessLogs: []string{path}, ExplicitConfig: true, Quiet: true,
				HotDeployOptions: HotDeployOptions{Host: host},
			})
			if err != nil || res.Report == nil || len(res.Report.FirewallActions) == 0 {
				t.Fatalf("%v %+v", err, res)
			}
			if blocked := strings.Contains(strings.Join(host.requests(), "\n"), "block_source "+proxy); blocked != tc.blocked {
				t.Fatalf("blocked %v: %+v", blocked, res.Report.FirewallActions)
			}
		})
	}
}

// KYUU starts when the proxy has sent visitors for a while, and then a scanner comes through it.
func TestServeKnowsTheVisitorsFromBefore(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	log := siteLog{at: time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)}
	for i := range 30 {
		log.visit("203.0.113.7", browsers[i%len(browsers)])
	}
	log.scan("203.0.113.9") // over before KYUU started
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, log.text(), 0o600); err != nil {
		t.Fatal(err)
	}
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
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled, policy.Mode, policy.AllowFirewallHotDeploy, policy.CoalesceWindow = true, core.AutoDefenseModeAuto, true, 0
	host := &recordingHostChannel{available: map[string]bool{"web": true}}
	now := log.at
	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: GlobalOptions{NoLLM: true, Now: func() time.Time { return now }}, Config: &cfg, Store: st, Ledger: ledger, Policy: policy,
		AccessLogPaths: []string{path}, LogPollInterval: 5 * time.Millisecond, LogStartAtEnd: true, HotDeployOptions: HotDeployOptions{Host: host},
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.Start(ctx)
	defer func() { _ = svc.Stop(ctx) }()
	wait := func(what string, done func() bool) {
		t.Helper()
		for range 400 {
			if done() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: %s, %v", what, ownersOf(t, st), host.requests())
	}
	wait("the visitors", func() bool { return strings.HasPrefix(ownersOf(t, st), "203.0.113.7 visitors") })

	log.lines = nil
	log.scan("203.0.113.7")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(log.text()); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var recs []core.EnforcementRecord
	wait("the request", func() bool {
		recs, err = st.ListEnforcementRecords(ctx, core.EnforcementFilter{})
		return err != nil || len(recs) > 0
	})
	if err != nil || len(recs) != 1 || recs[0].Subject != "203.0.113.7" || recs[0].Status != core.EnforcementPending || recs[0].Reason != "visitors_address" {
		t.Fatalf("%v %+v", err, recs)
	}
	if done := strings.Join(host.requests(), "\n"); strings.Contains(done, "block_source") {
		t.Fatal(done)
	}
}
