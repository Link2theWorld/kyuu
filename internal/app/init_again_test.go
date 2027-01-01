package app

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

// Running kyuu init again adds to kyuu.yaml. What is set there stays, also what init never asks for.
func TestInitAgainKeepsTheSettings(t *testing.T) {
	home := initHome(t)
	g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil)
	g.NoLLM = false
	key := writeKeyFile(t, filepath.Join(home, "key"), testSSHKeyPEM(t))
	run := func(opts InitOptions, answers ...string) (InitResult, *core.Config) {
		t.Helper()
		res, out, err := runInit(t, g, opts, answers...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return res, loadTestConfig(t, g)
	}
	run(InitOptions{
		Hosts: []string{"web=192.0.2.10", "192.0.2.11"}, SSHKeyPath: key, GitHubUsers: []string{"octocat"},
		NtfyURL: "https://ntfy.sh/example-topic", LLMProvider: "ollama", LLMURL: "http://127.0.0.1:11434", ExternalView: "external_probe",
	})
	before := loadTestConfig(t, g)
	before.Serve.AuditInterval = "1h"
	before.Targets[0].DockerProxyURL = "http://127.0.0.1:2375"
	savePartialAuditConfig(t, g.ConfigPath, before)

	// The advice of the finding about the missing trust list.
	_, after := run(InitOptions{GitHubUsers: []string{"hubber"}, TrustedKeys: []string{"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}})
	want := *before
	want.Trust.GitHubUsers = []string{"octocat", "hubber"}
	want.Trust.TrustedSSHKeyFingerprints = []string{"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}
	if !reflect.DeepEqual(*after, want) {
		t.Fatalf("got  %+v\nwant %+v", *after, want)
	}

	// A new server from the wizard, with every other question skipped.
	res, after := run(InitOptions{}, "192.0.2.12", "", "", "", "", "", "")
	if len(after.Targets) != 3 || after.Targets[2].ID != "host-03" || after.Targets[2].PrivateKeyVaultRef == "" {
		t.Fatalf("targets %+v", after.Targets)
	}
	for _, step := range res.NextSteps {
		if step.Target != "" && step.Target != "host-03" {
			t.Errorf("a step for %s, which is set up already: %s", step.Target, step.Command)
		}
	}
	want.Targets = after.Targets
	if !reflect.DeepEqual(*after, want) || !reflect.DeepEqual(after.Targets[:2], before.Targets) {
		t.Fatalf("got  %+v\nwant %+v", *after, want)
	}

	// The same servers again: no second entry, and the other settings of an entry stay.
	_, after = run(InitOptions{Hosts: []string{"192.0.2.10", "192.0.2.11,192.0.2.13"}})
	var ids []string
	for _, target := range after.Targets {
		ids = append(ids, target.ID+"="+target.Host)
	}
	if got := strings.Join(ids, " "); got != "web=192.0.2.10 host-02=192.0.2.11 host-03=192.0.2.12 host-04=192.0.2.13" {
		t.Errorf("targets %s", got)
	}
	if after.Targets[0].DockerProxyURL == "" {
		t.Error("the target lost its docker_proxy_url")
	}

	// A new address for a name.
	if _, after = run(InitOptions{Hosts: []string{"web=192.0.2.99"}}); len(after.Targets) != 4 || after.Targets[0].Host != "192.0.2.99" || after.Targets[0].DockerProxyURL == "" {
		t.Errorf("targets %+v", after.Targets)
	}
	// Another ntfy topic takes the place of the first.
	if _, after = run(InitOptions{NtfyURL: "https://ntfy.sh/other-topic"}); len(after.Notifiers.Channels) != 1 || after.Notifiers.Channels[0].Options["topic"] != "other-topic" {
		t.Errorf("channels %+v", after.Notifiers.Channels)
	}
	if _, after = run(InitOptions{LLMModel: "qwen3"}); after.LLM.Model != "qwen3" || after.LLM.BaseURL == "" {
		t.Errorf("LLM %+v", after.LLM)
	}
	if _, after = run(InitOptions{LLMProvider: "none"}); after.LLM.Enabled() {
		t.Error("the LLM is still on")
	}

	// A fixture does not take the name of a server.
	if _, _, err := runInit(t, g, InitOptions{FixtureDirs: []string{demoFixtureTarget(t, "host-02").FixturePath}}); err == nil {
		t.Error("a fixture replaced the server host-02")
	}
}

// A script that adds a trusted key needs no vault passphrase. One that brings a secret does.
func TestInitLeavesTheVaultLockedForTheConfig(t *testing.T) {
	t.Setenv("KYUU_PASSPHRASE", "")
	home := initHome(t)
	g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil)
	first := InitOptions{Hosts: []string{"192.0.2.10"}, SSHKeyPath: writeKeyFile(t, filepath.Join(home, "key"), testSSHKeyPEM(t))}
	if _, out, err := runInit(t, g, first); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := loadTestConfig(t, g)
	vault, err := os.ReadFile(want.Storage.VaultPath)
	if err != nil {
		t.Fatal(err)
	}

	g.Passphrase = ""
	const fingerprint = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	if _, out, err := runInit(t, g, InitOptions{TrustedKeys: []string{fingerprint}}); err != nil {
		t.Fatalf("a trusted key: %v\n%s", err, out)
	}
	want.Trust.TrustedSSHKeyFingerprints = []string{fingerprint}
	if got := loadTestConfig(t, g); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if now, err := os.ReadFile(want.Storage.VaultPath); err != nil || string(now) != string(vault) {
		t.Errorf("the vault changed (%v)", err)
	}

	for name, opts := range map[string]InitOptions{
		"a server": {Hosts: []string{"192.0.2.11"}},
		"a key":    {SSHKeyPath: first.SSHKeyPath},
		"a token":  {GitHubToken: "x"},
		"a topic":  {NtfyURL: "https://ntfy.sh/example-topic"},
	} {
		if _, _, err := runInit(t, g, opts); err == nil || !strings.Contains(err.Error(), "vault passphrase required") {
			t.Errorf("%s without the passphrase: %v", name, err)
		}
	}
}

// Ctrl+C ends the wizard while it waits for an answer, and nothing is written.
func TestInitEndsAtCtrlC(t *testing.T) {
	initHome(t)
	for _, opts := range []InitOptions{{}, {Hosts: []string{"192.0.2.10"}}} {
		ctx, cancel := context.WithCancel(t.Context())
		terminal, _ := io.Pipe() // nobody types
		out := &syncOutput{}
		g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), out)
		g.Stdin = terminal
		ended := make(chan error, 1)
		go func() {
			_, err := RunInit(ctx, g, opts)
			ended <- err
		}()
		for !strings.HasSuffix(out.String(), ": ") {
			time.Sleep(time.Millisecond)
		}
		asked := out.String()
		cancel()
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Errorf("error %v", err)
		}
		if out.String() != asked {
			t.Errorf("kyuu init asks on after Ctrl+C:\n%s", out.String())
		}
		if _, err := os.Stat(g.ConfigPath); err == nil {
			t.Error("kyuu init wrote kyuu.yaml")
		}
	}
}

// A kyuu.yaml that cannot be read may hold settings that only a typing mistake hides.
func TestInitLeavesABrokenConfigAlone(t *testing.T) {
	initHome(t)
	g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil)
	broken := "targets:\n  - id: web\n   host: 192.0.2.10\n"
	if err := os.WriteFile(g.ConfigPath, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInit(t, g, InitOptions{Hosts: []string{"192.0.2.11"}}); err == nil || !strings.Contains(err.Error(), g.ConfigPath) {
		t.Errorf("error %v", err)
	}
	if raw, _ := os.ReadFile(g.ConfigPath); string(raw) != broken {
		t.Errorf("kyuu.yaml is now\n%s", raw)
	}
}

// Nobody can recover the passphrase, so a new vault asks for it twice, and an empty line asks again.
func TestNewVaultAsksForThePassphraseTwice(t *testing.T) {
	t.Setenv("KYUU_PASSPHRASE", "")
	for name, tc := range map[string]struct {
		typed  []string
		exists bool
		want   string
	}{
		"twice":           {typed: []string{"a warm lamp", "a warm lamp"}, want: "a warm lamp"},
		"empty, then set": {typed: []string{"", "a warm lamp", "a warm lamp"}, want: "a warm lamp"},
		"mistyped":        {typed: []string{"a warm lamp", "a warm lamb", "a warm lamp", "a warm lamp"}, want: "a warm lamp"},
		"too short":       {typed: []string{"lamp", "a warm lamp", "a warm lamp"}, want: "a warm lamp"},
		"end of input":    {typed: []string{"a warm lamp"}},
		"existing vault":  {typed: []string{"", "lamp"}, exists: true, want: "lamp"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vault.enc")
			if tc.exists {
				if _, err := security.OpenVault(path, "lamp"); err != nil {
					t.Fatal(err)
				}
			}
			var prompts strings.Builder
			g := GlobalOptions{Stdin: typedPassphrase{strings.NewReader(strings.Join(tc.typed, "\n") + "\n")}, Stderr: &prompts}
			got, err := ResolvePassphrase(g, wording.English, path, !tc.exists)
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("got %q, %v\n%s", got, err, prompts.String())
			}
			if strings.Contains(prompts.String(), "lamp") {
				t.Error("the prompt shows the passphrase")
			}
		})
	}
}

// Only the terminal asks again after a wrong passphrase. A service or a script ends at once, and nobody shows what was typed.
func TestTheTerminalAsksThreeTimesForThePassphrase(t *testing.T) {
	cfg := &core.Config{Storage: core.StorageConfig{VaultPath: filepath.Join(t.TempDir(), "vault.enc")}}
	v, err := security.OpenVault(cfg.Storage.VaultPath, "a warm lamp")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		typed string
		env   string
		pipe  bool
		asked int
		opens bool
	}{
		"right at last":       {typed: "a cold lamp\na warm lamb\na warm lamp\n", asked: 3, opens: true},
		"wrong three times":   {typed: "a cold lamp\na warm lamb\nno lamp\na warm lamp\n", asked: 3},
		"wrong in the setup":  {typed: "a warm lamp\n", env: "a cold lamp"},
		"without a terminal":  {typed: "a warm lamp\n", pipe: true},
		"the end of the file": {typed: "a cold lamp\n", asked: 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KYUU_PASSPHRASE", tc.env)
			var said strings.Builder
			in := iotest.OneByteReader(strings.NewReader(tc.typed))
			g := GlobalOptions{Stdin: typedPassphrase{in}, Stdout: &said, Stderr: &said}
			if tc.pipe {
				g.Stdin = in
			}
			_, pass, err := openVaultIfNeeded(g, cfg, false)
			if (err == nil) != tc.opens || tc.opens && pass != "a warm lamp" {
				t.Errorf("opened with %q: %v", pass, err)
			}
			if n := strings.Count(said.String(), "Vault passphrase: "); n != tc.asked {
				t.Errorf("asked %d times, want %d", n, tc.asked)
			}
			if strings.Contains(said.String(), "lam") || err != nil && strings.Contains(err.Error(), "lam") {
				t.Errorf("shows what was typed: %s %v", said.String(), err)
			}
		})
	}
}
