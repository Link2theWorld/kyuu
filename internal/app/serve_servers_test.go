package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

func init() { setupPoll = 20 * time.Millisecond }

func (s *servedConsole) post(path string, body any) (code int, setup *dashboard.ServerSetup) {
	s.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, s.url+"/api/v1/"+path, bytes.NewReader(raw))
	req.Header.Set("Origin", s.url)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var home struct{ Setup *dashboard.ServerSetup }
	if err := json.NewDecoder(resp.Body).Decode(&home); err != nil {
		s.t.Fatal(err)
	}
	return resp.StatusCode, home.Setup
}

// Somebody connects the first server on the page. Nothing changes before the command has set up the server, and the
// terminal of KYUU does not ask for the passphrase that the page took.
func TestConsoleConnectsAServer(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs sh")
	}
	t.Setenv("KYUU_PASSPHRASE", "")
	home, bin := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	// ssh prints the host key at the first login and fails while the file "refuse" exists.
	key, err := generateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	calls, refuse := filepath.Join(bin, "calls"), filepath.Join(bin, "refuse")
	for name, text := range map[string]string{
		"ssh": "#!/bin/sh\necho \"ssh $*\" >> " + calls + "\n[ ! -e " + refuse + " ] || { echo 'admin@127.0.0.1: Permission denied (publickey).' >&2; exit 255; }\ncase \"$*\" in *ssh_host_*) echo '" + key.authorizedKey() + "' ;; esac\n",
		"scp": "#!/bin/sh\necho \"scp $*\" >> " + calls + "\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	keyboard, _ := io.Pipe()
	prompts := &syncOutput{}
	s := serveConsole(t, GlobalOptions{NoLLM: true, NoColor: true, Stdin: typedPassphrase{keyboard}, Stderr: prompts}, ServeOptions{DashboardInteractive: true})
	if code, _ := s.post("servers", dashboard.ServerRequest{Host: "127.0.0.1", Port: 1}); code != http.StatusBadRequest {
		t.Errorf("without a passphrase = %d", code)
	}
	if code, _ := s.post("servers", dashboard.ServerRequest{Host: "127.0.0.1", Port: 1, Passphrase: "short"}); code != http.StatusBadRequest {
		t.Errorf("with a short passphrase = %d", code)
	}
	// The person logs in with a key of their own, which has no file with the public half.
	own, err := generateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	ownFile := filepath.Join(home, "own key")
	if err := os.WriteFile(ownFile, []byte(own.pem), 0o600); err != nil {
		t.Fatal(err)
	}
	code, setup := s.post("servers", dashboard.ServerRequest{Host: "127.0.0.1", Port: 1, Login: "admin", KeyFile: ownFile, Passphrase: "typed-on-the-page"})
	if code != http.StatusOK || setup == nil || setup.Pending == nil {
		t.Fatalf("POST /api/v1/servers = %d, %+v", code, setup)
	}
	run := func() error { return exec.Command("sh", "-c", setup.Pending.Command).Run() }

	if err := os.WriteFile(refuse, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if run() == nil {
		t.Error("the command hides a refused login")
	}
	time.Sleep(5 * setupPoll)
	if p := s.home().Setup.Pending; p == nil || p.Why != "login" {
		t.Errorf("the page does not say why the login failed: %+v", p)
	}
	if _, err := os.Stat("kyuu.yaml"); err == nil {
		t.Fatal("kyuu.yaml names a server that is not set up")
	}
	if err := os.Remove(refuse); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	s.openedAgain(2)
	cfg, err := core.LoadConfig("kyuu.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Targets) != 1 || cfg.Targets[0].Host != "127.0.0.1" || cfg.Targets[0].SSHPort != 1 || cfg.Targets[0].SSHUser != "kyuu-ro" {
		t.Errorf("targets = %+v", cfg.Targets)
	}
	if got := cfg.Trust.TrustedSSHKeyFingerprints; len(got) != 1 || got[0] != ssh.FingerprintSHA256(own.public) {
		t.Errorf("trusted keys = %q, want that of the person", got)
	}
	if known, _ := os.ReadFile(filepath.Join(home, ".ssh", "known_hosts")); !strings.HasPrefix(string(known), "[127.0.0.1]:1 ssh-ed25519 ") {
		t.Errorf("known_hosts = %q", known)
	}
	log, _ := os.ReadFile(calls)
	if !strings.Contains(string(log), "admin@127.0.0.1 sudo sh kyuu-target-init.sh --pubkey 'ssh-ed25519 ") {
		t.Errorf("commands:\n%s", log)
	}
	if prompts.String() != "" {
		t.Errorf("the terminal asked: %s", prompts)
	}

	// KYUU may block there once the person ran a second command, with a key that is not the one of the checks.
	id := cfg.Targets[0].ID
	if code, setup = s.post("servers/blocking", dashboard.ServerRequest{ID: id, Login: "admin"}); code != http.StatusOK || setup.Pending == nil || setup.Pending.Block != id {
		t.Fatalf("POST /api/v1/servers/blocking = %d, %+v", code, setup)
	}
	if strings.Contains(setup.Pending.Script, "PRIVATE KEY") {
		t.Error("the page got a private key")
	}
	time.Sleep(5 * setupPoll)
	if cfg, err = core.LoadConfig("kyuu.yaml"); err != nil || cfg.EnforcementEnabled() || len(s.home().Blocking.Servers) != 0 {
		t.Fatalf("KYUU may block before the command ran: %+v, %v", cfg.Targets, err)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	s.openedAgain(3)
	if cfg, err = core.LoadConfig("kyuu.yaml"); err != nil || !cfg.Targets[0].EnforceChannelConfigured() {
		t.Fatalf("targets = %+v, %v", cfg.Targets, err)
	}
	if got := s.home().Blocking.Servers; len(got) != 1 || got[0] != id {
		t.Errorf("KYUU can block on %q", got)
	}
	log, _ = os.ReadFile(calls)
	keys := regexp.MustCompile(`--pubkey '(ssh-ed25519 \S+) \S+' --enforce --enforce-pubkey '(ssh-ed25519 \S+) `).FindStringSubmatch(string(log))
	if len(keys) != 3 || keys[1] == keys[2] {
		t.Errorf("commands:\n%s", log)
	}

	if code, _ := s.post("servers/remove", map[string]string{"id": cfg.Targets[0].ID}); code != http.StatusOK {
		t.Errorf("POST /api/v1/servers/remove = %d", code)
	}
	s.openedAgain(4)
	if home := s.home(); len(home.Servers) != 0 || home.Audit != dashboard.AuditNone {
		t.Errorf("home without the server: %+v", home)
	}
}

// KYUU logs in at a new address only when the server there is the one it knows.
func TestMovedServerKeepsItsIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	line := func(addr string) string {
		key, err := generateSSHKey()
		if err != nil {
			t.Fatal(err)
		}
		return addr + " " + key.authorizedKey() + "\n"
	}
	if err := os.WriteFile(path, []byte(line("192.0.2.10")+line("192.0.2.11")), 0o600); err != nil {
		t.Fatal(err)
	}
	var coded *dashboard.CodedError
	if err := carryHostKeys(path, "192.0.2.10:22", "192.0.2.11:22"); !errors.As(err, &coded) || coded.Code != dashboard.CodeOtherHost {
		t.Errorf("the address of another server: %v", err)
	}
	if err := carryHostKeys(path, "192.0.2.10:22", "192.0.2.12:2222"); err != nil {
		t.Fatal(err)
	}
	known, err := collectors.LoadKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	was, is := known.Keys("192.0.2.10:22"), known.Keys("192.0.2.12:2222")
	if len(was) != 1 || len(is) != 1 || !bytes.Equal(was[0].Marshal(), is[0].Marshal()) {
		t.Errorf("KYUU knew %v and expects %v", was, is)
	}
}

// What is typed into the form becomes part of a script.
func TestServerFormTakesAddressesOnly(t *testing.T) {
	for _, req := range []dashboard.ServerRequest{
		{Host: ""}, {Host: "-oProxyCommand=id"}, {Host: "a=203.0.113.10"}, {Host: "$(id)"}, {Host: "203.0.113.10;id"}, {Host: "a b"}, {Host: "a\nb"},
		{Host: "203.0.113.10", Login: "-l"}, {Host: "203.0.113.10", Login: "root;id"}, {Host: "'x'@203.0.113.10"},
		{Host: "203.0.113.10", Port: -1}, {Host: "203.0.113.10", Port: 70000}, {Host: "203.0.113.10", KeyFile: "/no/such/key"},
	} {
		if p, err := readServerRequest(req); err == nil {
			t.Errorf("%+v is taken as %+v", req, p)
		}
	}
	for host, want := range map[string]string{
		"203.0.113.10": "root@203.0.113.10:22", " deploy@web-1.example.com:2222 ": "deploy@web-1.example.com:2222", "[2001:db8::1]:2200": "root@2001:db8::1:2200", "2001:db8::1": "root@2001:db8::1:22",
	} {
		p, err := readServerRequest(dashboard.ServerRequest{Host: host})
		if err != nil {
			t.Errorf("%q: %v", host, err)
		} else if got := fmt.Sprintf("%s@%s:%d", p.Login, p.Host, p.Port); got != want {
			t.Errorf("%q is taken as %s, want %s", host, got, want)
		}
	}
}
