package containment

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// autoEngine is an engine in the automatic mode. It blocks addresses through the Enforcer of h, or drafts them.
func autoEngine(t *testing.T, h *enforceHarness) *Engine {
	t.Helper()
	cfg := EngineConfig{Policy: DefaultPolicy(), BundleDir: t.TempDir(), Freezer: ForensicFreezerFunc(func(context.Context, FreezeRequest) (FreezeReceipt, error) {
		return FreezeReceipt{BundleID: "evb_1"}, nil
	})}
	cfg.Policy.Mode, cfg.Policy.AllowCriticalCompromise, cfg.Policy.HostIPs = ModeAutoContain, true, nil
	if h != nil {
		cfg.Enforcer, cfg.Ledger, cfg.Clock = h.e, h.ledger, h.clock
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func canaryAlert(trap map[string]string) core.IntrusionAlert {
	return core.IntrusionAlert{
		ID: "al-1", Severity: core.RiskIntrusion,
		Trap:  core.IssuedTrap{Metadata: trap},
		Event: core.TrapTriggerEvent{Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "203.0.113.77", SourceVerified: true},
	}
}

// The automatic mode does only what ends by itself. An account, a key and a container stay as they are: the wrong one is
// the way in of the owner, or the site.
func TestAutomaticModeOnlyBlocksAddresses(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	eng := autoEngine(t, h)
	_, fp, _ := makeSSHKeyFixture("implant", "x")
	here := Target{ID: "web-1", Here: true}
	finding, err := eng.RespondToCriticalFindings(context.Background(), here, []core.Finding{{
		RuleID: "forensics.deleted_or_memfd_binary", Module: "forensics", Severity: core.RiskCritical,
		Evidence: map[string]any{"user": "deploy", "uid": 1001, "remote_ip": "203.0.113.77", "container_id": "webapp-1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := eng.RespondToIntrusion(context.Background(), here, canaryAlert(map[string]string{"username": "deploy", "lock_session": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	key, err := eng.RespondToIntrusion(context.Background(), here, canaryAlert(map[string]string{"username": "deploy", "ssh_key_fingerprint": fp}))
	if err != nil {
		t.Fatal(err)
	}
	left := map[ActionKind]string{ActionLockUserSession: "lock=deploy", ActionPauseContainer: "contain.sh", ActionQuarantineSSHKey: "contain.sh"}
	for name, out := range map[string]*ResponseOutcome{"finding": finding, "decoy": decoy, "key": key} {
		if len(out.Actions) < 2 {
			t.Errorf("%s: actions %+v", name, out.Actions)
		}
		for _, a := range out.Actions {
			if a.Kind == ActionBlockSourceIP {
				if a.Status != StatusExecuted {
					t.Errorf("%s: the block is %s: %s %s", name, a.Status, a.NotRun, a.Error)
				}
			} else if a.Status != StatusDrafted || !strings.Contains(a.NotRun, left[a.Kind]) {
				t.Errorf("%s: %s is %q, reason %q", name, a.Kind, a.Status, a.NotRun)
			}
		}
	}
	if strings.Count(strings.Join(h.reqs, "\n"), " apply ") != 1 {
		t.Errorf("requests: %v", h.reqs)
	}
}

func TestEngineActsOnlyOnTheMachineItRunsOn(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}, "local", "web-1")
	eng := autoEngine(t, h)
	finding := core.Finding{
		RuleID: "forensics.outbound_c2_process", Module: "forensics", Severity: core.RiskCritical,
		Evidence: map[string]any{"remote_ip": "203.0.113.77", "container_id": "webapp-1", "username": "deploy", "uid": 1001},
	}
	remote, err := eng.RespondToCriticalFindings(context.Background(), Target{ID: "web-1"}, []core.Finding{finding})
	if err != nil {
		t.Fatal(err)
	}
	// The alert of another server can arrive while KYUU looks at its own machine.
	alert := canaryAlert(nil)
	alert.Trap.TargetID = "web-1"
	decoy, err := eng.RespondToIntrusion(context.Background(), Target{ID: "local", Here: true}, alert)
	if err != nil {
		t.Fatal(err)
	}
	if len(remote.Actions) != 3 || len(decoy.Actions) != 1 {
		t.Fatalf("actions = %d and %d, want 3 and 1", len(remote.Actions), len(decoy.Actions))
	}
	for _, a := range append(remote.Actions, decoy.Actions...) {
		if a.Status != StatusDrafted || !strings.Contains(a.NotRun, "web-1") {
			t.Errorf("%s is %q, reason %q", a.Kind, a.Status, a.NotRun)
		}
	}
	if len(h.reqs) != 0 {
		t.Errorf("requests: %v", h.reqs)
	}
}

func TestOperatorIsKnownThroughSudo(t *testing.T) {
	for _, name := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		t.Setenv(name, "")
	}
	t.Setenv("SUDO_USER", "deploy")
	uid := 1001
	if err := DefaultPolicy().CheckUserAllowed("deploy", &uid); !errors.Is(err, ErrProtectedUser) {
		t.Errorf("the account behind sudo is not protected: %v", err)
	}
}

func TestSystemAccountsAreLookedUp(t *testing.T) {
	for _, name := range []string{"_www", "www-data", "mail", "games"} {
		if _, err := user.Lookup(name); err != nil {
			continue
		}
		if err := DefaultPolicy().CheckUserAllowed(name, nil); !errors.Is(err, ErrProtectedUser) {
			t.Errorf("%s is not protected: %v", name, err)
		}
		return
	}
	t.Skip("no system account to look up")
}

// accountServer is a server made of files, with stand-ins for the commands that contain.sh runs on it.
type accountServer struct {
	t   *testing.T
	dir string
	env []string
}

func newAccountServer(t *testing.T) *accountServer {
	s := &accountServer{t: t, dir: t.TempDir()}
	s.env = []string{"PATH=" + filepath.Join(s.dir, "bin") + ":/usr/bin:/bin", "SERVER=" + s.dir}
	for name, body := range map[string]string{
		"getent": `db=$1; shift; for n; do grep "^$n:" "$SERVER/$db" || missing=1; done; [ -z "${missing-}" ] || exit 2`,
		"chage": `days=$2; [ "$days" != -1 ] || days=
awk -F: -v OFS=: -v u="$3" -v d="$days" '$1 == u { $8 = d } { print }' "$SERVER/shadow" > "$SERVER/new" && mv "$SERVER/new" "$SERVER/shadow"`,
		"loginctl":  `echo "$*" >> "$SERVER/loginctl.log"`,
		"sshd":      `cat "$SERVER/sshd"`,
		"systemctl": `cat "$SERVER/services"`,
		"ps":        `echo "4242 node server.js"`,
	} {
		s.write("bin/"+name, "#!/bin/sh\n"+body+"\n", 0o700)
	}
	s.write("sshd", "pubkeyauthentication yes\npermitrootlogin prohibit-password\n", 0o600)
	s.write("services", "\npostgres\n61001\n", 0o600)
	s.write("group", "sudo:x:27:deploy,ops\n", 0o600)
	s.account("root", "0", "/bin/bash", "")
	s.account("ops", "61002", "/bin/bash", "")
	s.account("deploy", "61001", "/bin/bash", "")
	s.key("ops")
	s.key("deploy")
	return s
}

func (s *accountServer) write(name, body string, mode os.FileMode) {
	s.t.Helper()
	path := filepath.Join(s.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		s.t.Fatal(err)
	}
}

func (s *accountServer) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(s.dir, name))
	return string(b)
}

// account adds or replaces an account. closes is the day it expires, as in /etc/shadow.
func (s *accountServer) account(name, uid, shell, closes string) {
	for file, line := range map[string]string{
		"passwd": name + ":x:" + uid + ":" + uid + "::" + filepath.Join(s.dir, "home", name) + ":" + shell,
		"shadow": name + ":!:20000:0:99999:7::" + closes + ":",
	} {
		var keep []string
		for _, l := range strings.Split(s.read(file), "\n") {
			if l != "" && !strings.HasPrefix(l, name+":") {
				keep = append(keep, l)
			}
		}
		s.write(file, strings.Join(append(keep, line), "\n")+"\n", 0o600)
	}
}

func (s *accountServer) key(name string) {
	line, _, _ := makeSSHKeyFixture("key of "+name, name+"@laptop")
	s.write("home/"+name+"/.ssh/authorized_keys", line+"\n", 0o600)
}

// closes returns the day on which the account expires.
func (s *accountServer) closes(name string) string {
	for _, l := range strings.Split(s.read("shadow"), "\n") {
		if f := strings.Split(l, ":"); f[0] == name {
			return f[7]
		}
	}
	return "no such account"
}

// run runs contain.sh or rollback.sh for specs with every shell there is.
func (s *accountServer) run(script string, specs []ActionSpec, args ...string) (output string, status int) {
	s.t.Helper()
	p := DefaultPolicy()
	p.ActiveOperatorUser, p.UIDLookup = "", nil
	b, err := RenderEmergencyBundle(filepath.Join(s.dir, "bundle"), p, specs, BundleMeta{IncidentID: "inc_1"})
	if err != nil {
		s.t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(b.Dir, script), args...)
	if sh := s.shell(); sh != "" {
		cmd = exec.Command(sh, append([]string{filepath.Join(b.Dir, script)}, args...)...)
	}
	cmd.Env = s.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		s.t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// shell is dash where there is one: it is /bin/sh on Debian and Ubuntu.
func (s *accountServer) shell() string {
	sh, _ := exec.LookPath("dash")
	return sh
}

func TestContainScriptLocksOnlyTheAccountItIsTold(t *testing.T) {
	lock := []ActionSpec{AccountQuarantineSpec{Username: "deploy", Operation: AccountOpLockSession}}
	for _, closes := range []string{"", "99999"} {
		s := newAccountServer(t)
		s.account("deploy", "61001", "/bin/bash", closes)
		for _, args := range [][]string{nil, {"lock=ops"}, {"deploy"}} {
			out, status := s.run("contain.sh", lock, args...)
			if s.closes("deploy") != closes || s.read("loginctl.log") != "" || status != 0 {
				t.Fatalf("contain.sh %q locked the account, status %d:\n%s", args, status, out)
			}
			// Whoever decides has to know what ends.
			if !strings.Contains(out, "contain.sh lock=deploy") || !strings.Contains(out, "4242 node server.js") {
				t.Errorf("contain.sh %q says\n%s", args, out)
			}
		}
		for range 2 { // the second run finds the account locked
			if out, status := s.run("contain.sh", lock, "lock=deploy"); status != 0 || s.closes("deploy") != "0" {
				t.Fatalf("not locked, status %d:\n%s", status, out)
			}
		}
		if got := s.read("loginctl.log"); !strings.HasPrefix(got, "terminate-user deploy\n") {
			t.Errorf("sessions: %q", got)
		}
		if out, status := s.run("rollback.sh", lock); status != 0 || s.closes("deploy") != closes {
			t.Errorf("after rollback.sh the account closes on %q, want %q, status %d:\n%s", s.closes("deploy"), closes, status, out)
		}
	}
}

func TestContainScriptRefusesToLock(t *testing.T) {
	rootOnly := func(s *accountServer) { s.write("group", "sudo:x:27:deploy\n", 0o600) }
	cases := map[string]struct {
		change func(*accountServer)
		reason string
	}{
		"system account":   {func(s *accountServer) { s.account("deploy", "998", "/bin/bash", "") }, "A service uses"},
		"no login shell":   {func(s *accountServer) { s.account("deploy", "61001", "/usr/sbin/nologin", "") }, "A service uses"},
		"runs a service":   {func(s *accountServer) { s.write("services", "\ndeploy\n", 0o600) }, "A service uses"},
		"operator":         {func(s *accountServer) { s.env = append(s.env, "SUDO_USER=deploy") }, "You are logged in"},
		"only one in sudo": {rootOnly, "Nobody but deploy"},
		"root is not let in": {func(s *accountServer) {
			rootOnly(s)
			s.key("root")
			s.write("sshd", "pubkeyauthentication yes\npermitrootlogin no\n", 0o600)
		}, "Nobody but deploy"},
		"other has no key": {func(s *accountServer) { s.write("home/ops/.ssh/authorized_keys", "# none\n", 0o600) }, "Nobody but deploy"},
		"other is locked":  {func(s *accountServer) { s.account("ops", "61002", "/bin/bash", "0") }, "Nobody but deploy"},
		"other is not on the list of sshd": {func(s *accountServer) {
			s.write("sshd", "pubkeyauthentication yes\nallowusers deploy\n", 0o600)
		}, "Nobody but deploy"},
		"sshd takes no keys": {func(s *accountServer) { s.write("sshd", "pubkeyauthentication no\n", 0o600) }, "Nobody but deploy"},
	}
	lock := []ActionSpec{AccountQuarantineSpec{Username: "deploy", Operation: AccountOpLockSession}}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newAccountServer(t)
			c.change(s)
			out, status := s.run("contain.sh", lock, "lock=deploy")
			if s.closes("deploy") != "" || s.read("loginctl.log") != "" || status != 1 || !strings.Contains(out, c.reason) {
				t.Errorf("closes on %q, status %s, says:\n%s", s.closes("deploy"), strconv.Itoa(status), out)
			}
		})
	}
	t.Run("root can log in", func(t *testing.T) {
		s := newAccountServer(t)
		rootOnly(s)
		s.key("root")
		if out, status := s.run("contain.sh", lock, "lock=deploy"); status != 0 || s.closes("deploy") != "0" {
			t.Errorf("not locked, status %d:\n%s", status, out)
		}
	})
}
