package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Somebody places decoys on the page, where one of the servers takes its file only at the second try. What is in the files
// is nowhere else, and the page takes them back.
func TestConsolePlacesDecoys(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs sh")
	}
	home, bin := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KYUU_PASSPHRASE", "")
	t.Chdir(t.TempDir())
	// scp keeps the list for each port. While the file "taken" exists, the script on the second server finds its place taken,
	// and while "changed" exists, the one on the first finds an old decoy that is no longer as KYUU made it.
	lists, taken, edited := filepath.Join(bin, "lists"), filepath.Join(bin, "taken"), filepath.Join(bin, "changed")
	for name, text := range map[string]string{
		"ssh": "#!/bin/sh\ncase \"$*\" in *-p\\ 2\\ *--pubkey*) [ ! -e " + taken + " ] || exit 5 ;; *-p\\ 1\\ *--pubkey*) [ ! -e " + edited + " ] || exit 6 ;; esac\n",
		"scp": "#!/bin/sh\nport=$3\nfor f; do case \"$f\" in *.list) cat \"$f\" >> " + lists + ".$port; echo >> " + lists + ".$port ;; esac; done\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(taken, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	g := GlobalOptions{Passphrase: "typed-on-the-page", NoLLM: true, NoColor: true, NonInteractive: true}
	if _, err := RunInit(context.Background(), g, InitOptions{NonInteractive: true, Hosts: []string{"127.0.0.1:1", "127.0.0.1:2"}}); err != nil {
		t.Fatal(err)
	}
	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})
	do := func(req dashboard.DecoyRequest) (steps string) {
		t.Helper()
		code, setup := s.post("servers/decoys", req)
		if code != http.StatusOK || setup == nil || setup.Decoys == nil || strings.Contains(setup.Decoys.Script, "PRIVATE KEY") {
			t.Fatalf("POST /api/v1/servers/decoys = %d, %+v", code, setup)
		}
		_ = exec.Command("sh", "-c", setup.Decoys.Command).Run()
		s.wait("the end of the command", func() bool {
			d := s.home().Setup.Decoys
			if d == nil || !d.Finished {
				return false
			}
			steps = ""
			for _, step := range d.Servers {
				steps += step.ID + " " + step.Step + " " + step.Why + "\n"
			}
			return true
		})
		return steps
	}
	if code, _ := s.post("servers/decoys", dashboard.DecoyRequest{IDs: []string{"host-01", "host-09"}}); code != http.StatusBadRequest {
		t.Errorf("with a server that is not there = %d", code)
	}
	if steps := do(dashboard.DecoyRequest{IDs: []string{"host-01", "host-02"}, Lang: "en"}); steps != "host-01 done \nhost-02 failed taken\n" {
		t.Fatalf("steps:\n%s", steps)
	}
	// A cleaning takes what an older command left, and nothing of the one that the page offers to run again.
	old := time.Now().Add(-48 * time.Hour)
	forgotten := filepath.Join(".kyuu", "connect-0123456789abcdef.done")
	again, _ := filepath.Glob(filepath.Join(".kyuu", decoysDirPrefix+"*"))
	if err := os.WriteFile(forgotten, []byte("a host key\n"), 0o600); err != nil || len(again) != 1 {
		t.Fatalf("%v, %v", again, err)
	}
	if err := errors.Join(os.Chtimes(forgotten, old, old), os.Chtimes(again[0], old, old)); err != nil {
		t.Fatal(err)
	}
	if code, _, why := s.upkeep("clean", "application/json", strings.NewReader("{}")); code != http.StatusOK || there(forgotten) || !there(filepath.Join(again[0], "2.sh")) {
		t.Fatalf("clean = %d %s, the old one is there: %v", code, why, there(forgotten))
	}
	if err := os.Remove(taken); err != nil {
		t.Fatal(err)
	}
	// The first server gets another decoy for its first one.
	if steps := do(dashboard.DecoyRequest{IDs: []string{"host-01", "host-02"}, Lang: "zh"}); steps != "host-01 done \nhost-02 done \n" {
		t.Fatalf("steps:\n%s", steps)
	}
	full, body := s.fullHome()
	if len(full.LoginDecoys) != 2 {
		t.Fatalf("decoys %+v", full.LoginDecoys)
	}
	var secrets []string
	for _, port := range []string{"1", "2"} {
		list, err := os.ReadFile(lists + "." + port)
		if err != nil {
			t.Fatal(err)
		}
		found := regexp.MustCompile(`[a-z]+-[0-9]{7}|\b[a-zA-Z0-9]{20}\b`).FindAllString(string(list), -1)
		if len(found) != 4 { // a name and a password in each of two files
			t.Fatalf("%q in\n%s", found, list)
		}
		secrets = append(secrets, found...)
	}
	for _, d := range full.LoginDecoys {
		if d.Server == d.PointsTo || d.Alone || d.State == "on" { // KYUU cannot log in there
			t.Errorf("decoy %+v", d)
		}
	}
	clean := func(where, text string) {
		t.Helper()
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Errorf("%s has %s", where, secret)
			}
		}
	}
	clean("the home page", body)
	clean("the terminal", s.out.String())
	if err := filepath.WalkDir(".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		clean(p, string(raw))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(edited, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if steps := do(dashboard.DecoyRequest{IDs: []string{"host-01", "host-02"}, Off: true, Lang: "en"}); steps != "host-01 done stays\nhost-02 done \n" {
		t.Fatalf("steps:\n%s", steps)
	}
	if full, _ = s.fullHome(); len(full.LoginDecoys) != 0 {
		t.Errorf("decoys after their removal %+v", full.LoginDecoys)
	}
	for _, port := range []string{"1", "2"} {
		list, _ := os.ReadFile(lists + "." + port)
		for _, put := range regexp.MustCompile(`(?m)^put (\S+) `).FindAllStringSubmatch(string(list), -1) {
			// "drop" is for the one that the second server refused: KYUU does not know whether it is there.
			if !strings.Contains(string(list), "\ntake "+put[1]+" ") && !strings.Contains(string(list), "\ndrop "+put[1]+" ") {
				t.Errorf("%s stays on the server", put[1])
			}
		}
	}
}

func TestDecoysNameAnotherServer(t *testing.T) {
	cfg := &core.Config{Targets: []core.TargetConfig{
		{ID: "a", Type: core.TargetTypeSSH}, {ID: "b", Type: core.TargetTypeSSH}, {ID: "c", Type: core.TargetTypeSSH}, {ID: "d", Type: core.TargetTypeSSH, Platform: core.PlatformWindows},
	}}
	watched := map[string]core.LoginWatch{"c": {Watched: true}, "b": {Watched: true, Error: "old_script"}, "d": {Watched: true}}
	if got := pointsTo(cfg, cfg.Targets[:1], nil, watched); got["a"].ID != "c" {
		t.Errorf("a points to %q", got["a"].ID)
	}
	if got := pointsTo(cfg, cfg.Targets[:1], nil, nil); got["a"].ID != "a" {
		t.Errorf("alone, a points to %q", got["a"].ID)
	}
}

// The command that takes KYUU off a server deletes only what KYUU put there, and says so when a decoy stays.
func TestCleanupKeepsChangedDecoys(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("needs sha256sum")
	}
	dir := t.TempDir()
	decoy := func(name, text string, state string) core.LoginDecoy {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return core.LoginDecoy{File: file, ContentSum: fmt.Sprintf("%x", sha256.Sum256([]byte("ours"))), State: state}
	}
	ours, theirs := decoy("ours", "ours", core.LoginDecoyPlaced), decoy("theirs", "theirs", core.LoginDecoyWaiting)
	for _, c := range []struct {
		on   []core.LoginDecoy
		says string
	}{
		{[]core.LoginDecoy{ours, theirs}, ""},
		{[]core.LoginDecoy{decoy("changed", "ours, and more", core.LoginDecoyPlaced)}, "Kept: " + filepath.Join(dir, "changed") + ", which somebody changed.\n1\n"},
	} {
		out, err := exec.Command("sh", "-uc", removeDecoys(c.on)+`[ -z "${kept:-}" ] || echo "$kept"`).CombinedOutput()
		if err != nil || string(out) != c.says {
			t.Errorf("%q, %v", out, err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(left) != 2 || filepath.Base(left[0]) != "changed" || filepath.Base(left[1]) != "theirs" {
		t.Errorf("left: %v", left)
	}
}

// A person pastes this command into a shell. Nothing in it may run anything else, and a login that the server no longer takes
// is not offered.
func TestTheLoginCommandRunsNothingElse(t *testing.T) {
	server := core.TargetConfig{Host: "203.0.113.10"}
	closed := &remediation.Host{SSHD: &remediation.HostSSHD{RootLogin: "no"}, Accounts: []remediation.HostAccount{{Name: "root"}, {Name: "old", Expired: true}}}
	for name, tc := range map[string]struct {
		t    core.TargetConfig
		way  dashboard.DecoyLogin
		h    *remediation.Host
		want string
	}{
		"plain":             {t: server, way: dashboard.DecoyLogin{Login: "root"}, want: "ssh root@203.0.113.10"},
		"port and key":      {t: core.TargetConfig{Host: "web.example.com", SSHPort: 2222}, way: dashboard.DecoyLogin{Login: "deploy", KeyFile: "/home/me/.ssh/web"}, want: "ssh -p 2222 -o IdentitiesOnly=yes -i /home/me/.ssh/web deploy@web.example.com"},
		"key with a space":  {t: server, way: dashboard.DecoyLogin{Login: "root", KeyFile: "/Users/me/My Keys/it's $(id);`id`"}, want: `ssh -o IdentitiesOnly=yes -i '/Users/me/My Keys/it'\''s $(id);` + "`id`' root@203.0.113.10"},
		"account":           {t: server, way: dashboard.DecoyLogin{Login: "-oProxyCommand=id"}},
		"address":           {t: core.TargetConfig{Host: "web;id"}, way: dashboard.DecoyLogin{Login: "root"}},
		"zone":              {t: core.TargetConfig{Host: "fe80::1%$(id)"}, way: dashboard.DecoyLogin{Login: "root"}, want: "ssh 'root@fe80::1%$(id)'"},
		"no login for root": {t: server, way: dashboard.DecoyLogin{Login: "root"}, h: closed},
		"expired":           {t: server, way: dashboard.DecoyLogin{Login: "old"}, h: closed},
	} {
		if got := sshCommand(tc.t, tc.way, tc.h); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}
