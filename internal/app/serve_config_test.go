package app

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

func init() {
	configPoll = 50 * time.Millisecond
	_ = os.Setenv("LC_ALL", "C") // the terminal asks in English
}

// setUp runs kyuu init without questions.
func setUp(t *testing.T, g GlobalOptions, opts InitOptions) {
	t.Helper()
	g.Stdout, g.Stderr, opts.NonInteractive = io.Discard, io.Discard, true
	if _, err := RunInit(t.Context(), g, opts); err != nil {
		t.Fatal(err)
	}
}

// openedAgain waits until the console has opened n times. In between it does not answer.
func (s *servedConsole) openedAgain(n int) {
	s.t.Helper()
	s.wait("console that opens again", func() bool { return strings.Count(s.out.String(), " KYUU dashboard · "+s.url) == n })
}

// Somebody opens the console first and connects a server in another terminal. KYUU takes the server up by itself: it asks
// for the passphrase that the vault got there, audits the server, goes on doing so, and stays at its address.
func TestServeTakesUpTheFirstServer(t *testing.T) {
	t.Setenv("KYUU_PASSPHRASE", "")
	server := demoFixtureTarget(t, "host-01").FixturePath
	t.Chdir(t.TempDir())
	keyboard, operator := io.Pipe()
	prompts := &syncOutput{}
	s := serveConsole(t, GlobalOptions{NoLLM: true, NoColor: true, Stdin: typedPassphrase{keyboard}, Stderr: prompts}, ServeOptions{DashboardInteractive: true})
	if home := s.home(); home.Audits != nil || home.Locked {
		t.Fatalf("home without a server: %+v", home)
	}

	g := GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "first-server-test-pass"}
	setUp(t, g, InitOptions{FixtureDirs: []string{server}})
	typeAt := func(question int, passphrase string) {
		t.Helper()
		s.wait("question for the passphrase", func() bool { return strings.Count(prompts.String(), "Vault passphrase: ") == question })
		if home := s.home(); !home.Locked || home.Audit != dashboard.AuditNone {
			t.Errorf("home while the terminal asks for the passphrase: %+v", home)
		}
		if _, err := io.WriteString(operator, passphrase+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	typeAt(1, "a slip of the finger")
	typeAt(2, g.Passphrase)
	s.openedAgain(2)
	s.wait("alerts on the home page", s.hasAlerts)
	if home := s.home(); home.Locked || home.Audits == nil {
		t.Errorf("home after the first server: %+v", home)
	}
	if code := s.audit(); code != http.StatusAccepted {
		t.Errorf("POST /api/v1/audits = %d", code)
	}

	// The next step for unknown login keys is a command that changes kyuu.yaml. The next audit has to know it.
	unknownKeys := func() bool {
		return slices.ContainsFunc(s.home().Alerts, func(a dashboard.HomeAlert) bool { return a.Rule == "identity.no_trust_baseline" })
	}
	if !unknownKeys() {
		t.Fatal("the server has no unknown login keys to try this with")
	}
	setUp(t, g, InitOptions{TrustedKeys: []string{"SHA256:" + strings.Repeat("A", 43)}})
	s.openedAgain(3)
	s.wait("audit that knows a key", func() bool { return !unknownKeys() })
	if n := strings.Count(prompts.String(), "Vault passphrase: "); n != 2 {
		t.Errorf("asked %d times for the passphrase, want 2", n)
	}
}

// Another kyuu.yaml that does not work changes nothing: KYUU goes on with the one it has, and says why, once.
func TestServeKeepsItsConfigWhenTheNewOneDoesNotWork(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	s := serveConsole(t, partialAuditGlobals(cfgPath, nil), ServeOptions{})
	s.wait("alerts on the home page", s.hasAlerts)
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	says := func(text string, n int) {
		t.Helper()
		s.wait(text, func() bool { return strings.Count(s.out.String(), text) >= n })
		time.Sleep(4 * configPoll)
		if got := strings.Count(s.out.String(), text); got != n {
			t.Errorf("%d times %q in the log, want %d", got, text, n)
		}
	}

	write("targets: [")
	says(" KYUU serve · kyuu.yaml not used · ", 1)
	write("") // as an editor or kyuu init leaves it for a moment
	time.Sleep(4 * configPoll)

	// This one is valid and names another server, but KYUU cannot start with it.
	other := cfg
	other.Targets = []core.TargetConfig{demoFixtureTarget(t, "host-02")}
	other.Storage.DBPath = filepath.Join(cfgPath, "kyuu.db")
	savePartialAuditConfig(t, cfgPath, &other)
	says(" KYUU serve · kyuu.yaml not used · ", 2)
	s.openedAgain(2)
	if home := s.home(); len(home.Servers) != 1 || home.Servers[0].ID != "host-01" || len(home.Alerts) == 0 {
		t.Errorf("home after a kyuu.yaml that does not work: %+v", home)
	}

	savePartialAuditConfig(t, cfgPath, &cfg) // the first one again, so nothing changes
	time.Sleep(4 * configPoll)
	other.Storage = cfg.Storage
	savePartialAuditConfig(t, cfgPath, &other)
	s.wait("the other server", func() bool {
		return strings.Count(s.out.String(), " KYUU dashboard · "+s.url) == 3 // at the start, after the broken file, and now
	})
	s.wait("results of the other server", func() bool {
		home := s.home()
		return len(home.Servers) == 1 && home.Servers[0].ID == "host-02" && home.Servers[0].Why == ""
	})
}

// A page keeps a connection to the console open for news. KYUU ends without waiting for it.
func TestServeEndsWithAnOpenPage(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	s := serveConsole(t, partialAuditGlobals(cfgPath, nil), ServeOptions{})
	s.wait("alerts on the home page", s.hasAlerts)
	page, err := http.Get(s.url + "/api/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer page.Body.Close()
	began := time.Now()
	s.stop()
	<-s.done
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("serve took %s to end", took)
	}
}
