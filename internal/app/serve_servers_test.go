package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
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

	// What an earlier run waited for is of no use when its file is damaged.
	waits := filepath.Join(".kyuu", pendingFileName)
	if err := errors.Join(os.Mkdir(".kyuu", 0o700), os.WriteFile(waits, []byte(`{"host":"`), 0o600)); err != nil {
		t.Fatal(err)
	}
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
	if !strings.Contains(string(log), `admin@127.0.0.1 sudo sh -c 'sh kyuu-target-init.sh --pubkey '\''ssh-ed25519 `) {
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
	// KYUU starts again meanwhile, and still waits for the command.
	kept, err := os.ReadFile(waits)
	if info, serr := os.Stat(waits); err != nil || serr != nil || info.Mode().Perm() != 0o600 || strings.Contains(string(kept), "PRIVATE KEY") || strings.Contains(string(kept), "typed-on-the-page") {
		t.Errorf("%s = %s, %v, %v", waits, kept, err, serr)
	}
	cfg.Trust.GitHubUsers = append(cfg.Trust.GitHubUsers, "alice")
	if err := core.SaveConfig("kyuu.yaml", cfg); err != nil {
		t.Fatal(err)
	}
	s.openedAgain(3)
	if err := run(); err != nil {
		t.Fatal(err)
	}
	s.openedAgain(4)
	if _, err := os.Stat(waits); err == nil {
		t.Errorf("KYUU still waits for a command that is done")
	}
	if cfg, err = core.LoadConfig("kyuu.yaml"); err != nil || !cfg.Targets[0].EnforceChannelConfigured() {
		t.Fatalf("targets = %+v, %v", cfg.Targets, err)
	}
	if got := s.home().Blocking.Servers; len(got) != 1 || got[0] != id {
		t.Errorf("KYUU can block on %q", got)
	}
	log, _ = os.ReadFile(calls)
	keys := regexp.MustCompile(`--pubkey \S+?(ssh-ed25519 \S+) \S+ --enforce --enforce-pubkey \S+?(ssh-ed25519 \S+) `).FindStringSubmatch(string(log))
	if len(keys) != 3 || keys[1] == keys[2] {
		t.Errorf("commands:\n%s", log)
	}

	if code, _ := s.post("servers/remove", map[string]string{"id": cfg.Targets[0].ID}); code != http.StatusOK {
		t.Errorf("POST /api/v1/servers/remove = %d", code)
	}
	s.openedAgain(5)
	if home := s.home(); len(home.Servers) != 0 || home.Audit != dashboard.AuditNone {
		t.Errorf("home without the server: %+v", home)
	}
}

// A server with blocks is removed only when KYUU has undone them, or when it does not answer and the person knows. What is
// stored about it stays its own: the next server gets another ID.
func TestServerIsRemovedWithItsBlocks(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	g := GlobalOptions{ConfigPath: filepath.Join(dir, "kyuu.yaml"), Passphrase: "typed-on-the-page", NoLLM: true, NonInteractive: true, Stdout: io.Discard, Stderr: io.Discard, Now: func() time.Time { return now }}
	for n, state := range []string{"answers", "silent", "no firewall"} {
		answers := state == "answers"
		if _, err := RunInit(ctx, g, InitOptions{NonInteractive: true, Hosts: []string{"192.0.2.10"}}); err != nil {
			t.Fatal(err)
		}
		cfg, err := core.LoadConfig(g.ConfigPath)
		if err != nil || len(cfg.Targets) != 1 {
			t.Fatal(cfg, err)
		}
		id := cfg.Targets[0].ID
		if want := fmt.Sprintf("host-%02d", n+1); id != want {
			t.Errorf("the server is %s, want %s", id, want)
		}
		cfg.Targets[0].EnforceKeyVaultRef = enforceKeyName(id)
		cfg.Enforcement.Mode = "auto"
		host := &recordingHostChannel{available: map[string]bool{id: true}}
		rt, err := newEnforcementRuntime(g, cfg, enforcementOptions{Host: host, NoNotify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		ends := now.Add(time.Hour)
		rec := core.EnforcementRecord{ID: "enf_00000000000" + id[len(id)-1:], Key: "block_source|" + id + "|203.0.113.7", Kind: string(containment.ActionBlockSource), TargetID: id, Subject: "203.0.113.7",
			Status: core.EnforcementActive, Channels: []string{containment.LegHost}, CreatedAt: now, UpdatedAt: now, ExpiresAt: &ends}
		if err := rt.store.PutEnforcementRecord(ctx, rec); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(core.ServerCheck{Server: id, At: now, Tried: now})
		if err := rt.store.SetEnforcementState(ctx, "check:"+id, string(raw)); err != nil {
			t.Fatal(err)
		}
		want, why := dashboard.CodeHasBlocks, ""
		switch state {
		case "silent":
			host.silent, want, why = true, dashboard.CodeBlocksStay, "did not answer"
		case "no firewall":
			host.refuses, want, why = "no_firewall", dashboard.CodeNoFirewall, "neither nft nor iptables"
		}
		if !answers { // since the last time that KYUU read its rules
			now = now.Add(20 * time.Minute)
			if _, err := rt.enforcer.ExpireDue(ctx); err != nil {
				t.Fatal(err)
			}
		}
		desk := &serverDesk{enforcer: rt.enforcer, setupDesk: &setupDesk{key: &vaultKey{g: g}, g: g, cfg: cfg, st: rt.store,
			load: func(GlobalOptions) (*core.Config, error) { return core.LoadConfig(g.ConfigPath) }, restart: func(*serveConfig) {}}}

		var coded *dashboard.CodedError
		if _, err := desk.RemoveServer(ctx, dashboard.ServerRemoval{ID: id}); !errors.As(err, &coded) || coded.Code != want {
			t.Errorf("%s, %s: %v, want %s", id, state, err, want)
		}
		if _, err := desk.RemoveServer(ctx, dashboard.ServerRemoval{ID: id, Anyway: true}); err != nil {
			t.Errorf("%s, %s: %v", id, state, err)
		}
		if asked := slices.Contains(host.reqs, id+" off "); !asked {
			t.Errorf("KYUU did not try to undo the blocks on %s: %q", id, host.reqs)
		}
		if rec, err = rt.store.GetEnforcementRecord(ctx, rec.ID); err != nil || rec.Open() || (rec.Error == "") != answers || !strings.Contains(rec.Error, why) {
			t.Errorf("the block on %s: %+v, %v", id, rec, err)
		}
		if cfg, err = core.LoadConfig(g.ConfigPath); err != nil || len(cfg.Targets) != 0 {
			t.Errorf("targets = %+v, %v", cfg.Targets, err)
		}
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
