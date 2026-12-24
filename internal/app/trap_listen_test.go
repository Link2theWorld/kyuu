package app_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func updateTrapsConfig(t *testing.T, path string, edit func(*core.TrapsConfig)) {
	t.Helper()
	cfg, err := core.LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	edit(&cfg.Traps)
	if err := core.SaveConfig(path, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
}

func envFileValue(t *testing.T, content, key string) string {
	t.Helper()
	for _, line := range strings.Split(content, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return v
		}
	}
	t.Fatalf("%s not in decoy file", key)
	return ""
}

// smtpDecoyLogin authenticates with AUTH PLAIN and quits; it fails unless the login is accepted.
func smtpDecoyLogin(t *testing.T, addr, user, password string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	expect := func(code string) {
		t.Helper()
		for {
			line, err := r.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, code) {
				t.Fatalf("reply %q %v, want %s", line, err, code)
			}
			if len(line) < 4 || line[3] != '-' {
				return
			}
		}
	}
	send := func(cmd, code string) {
		t.Helper()
		if _, err := io.WriteString(conn, cmd+"\r\n"); err != nil {
			t.Fatal(err)
		}
		expect(code)
	}
	expect("220")
	send("EHLO client.example.com", "250")
	send("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+password)), "235")
	send("QUIT", "221")
}

func TestTrapProtocolListener_PlanSelfTestAndListen(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	g := app.GlobalOptions{
		ConfigPath: filepath.Join(tmpDir, "kyuu.yaml"),
		NoColor:    true,
		NoLLM:      true,
		Passphrase: "trap-listen-test-passphrase",
		Stdout:     io.Discard,
		Stderr:     io.Discard,
	}
	if _, err := app.RunInit(ctx, g, app.InitOptions{NonInteractive: true, FixtureDirs: []string{repoFixturesDir(t)}}); err != nil {
		t.Fatalf("RunInit: %v", err)
	}
	if _, err := app.RunAudit(ctx, g, app.AuditOptions{NoNotify: true, Quiet: true}); err != nil {
		t.Fatalf("RunAudit: %v", err)
	}

	// Per-source values need kyuu serve to answer the decoy routes.
	updateTrapsConfig(t, g.ConfigPath, func(tc *core.TrapsConfig) { tc.PerSourceValues = true })
	_, err := app.RunTrapPlan(ctx, g, app.TrapPlanOptions{OutputDir: filepath.Join(tmpDir, "worker"), CallbackMode: "cloudflare_worker", CallbackURL: "https://canary.example.com"})
	if err == nil || !strings.Contains(err.Error(), "per_source_values") {
		t.Fatalf("per_source_values with cloudflare_worker: %v", err)
	}
	updateTrapsConfig(t, g.ConfigPath, func(tc *core.TrapsConfig) { tc.PerSourceValues = false })

	// Decoy depth serves its archive from per-source values only.
	updateTrapsConfig(t, g.ConfigPath, func(tc *core.TrapsConfig) { tc.DecoyDepth = true })
	_, err = app.RunTrapPlan(ctx, g, app.TrapPlanOptions{OutputDir: filepath.Join(tmpDir, "depth"), CallbackMode: "direct_serve", CallbackURL: "https://canary.example.com"})
	if err == nil || !strings.Contains(err.Error(), "decoy_depth") {
		t.Fatalf("decoy_depth without per_source_values: %v", err)
	}
	updateTrapsConfig(t, g.ConfigPath, func(tc *core.TrapsConfig) { tc.DecoyDepth = false })

	// protocol_listener mode points Postgres and SMTP values at the callback host.
	var planBuf bytes.Buffer
	gPlan := g
	gPlan.Stdout = &planBuf
	planRes, err := app.RunTrapPlan(ctx, gPlan, app.TrapPlanOptions{
		OutputDir:    filepath.Join(tmpDir, "bundle"),
		CallbackMode: "protocol_listener",
		CallbackURL:  "https://decoys.example.com",
	})
	if err != nil {
		t.Fatalf("RunTrapPlan: %v", err)
	}
	assertCopyRules(t, "kyuu trap plan stdout", planBuf.String())
	for _, want := range []string{
		"    Values    http, postgres, smtp\n",
		"    Postgres  decoys[.]example[.]com:5432 · kyuu serve --postgres\n",
		"    SMTP      decoys[.]example[.]com:587 · kyuu serve --smtp\n",
	} {
		if !strings.Contains(planBuf.String(), want) {
			t.Errorf("plan output missing %q:\n%s", want, planBuf.String())
		}
	}
	var envTrap core.IssuedTrap
	var envContent string
	protocolKinds := 0
	for _, tr := range planRes.Bundle.Traps {
		protocolKinds += len(traps.ProtocolSelfTestKinds(tr))
		if tr.PluginID == traps.PluginIDFakeEnv && envTrap.ID == "" {
			envTrap = tr
			for _, f := range planRes.Bundle.Files {
				if f.Path == tr.Location {
					envContent = f.Content
				}
			}
		}
	}
	if envTrap.ID == "" || envContent == "" || protocolKinds < 2 {
		t.Fatalf("no fake_env decoy with login values: %+v", planRes.Bundle.Traps)
	}

	// kyuu trap test exercises the Postgres and SMTP logins through a local in-process listener.
	var testBuf bytes.Buffer
	gTest := g
	gTest.Stdout = &testBuf
	results, err := app.RunTrapTest(ctx, gTest, app.TrapTestOptions{})
	var partial *app.PartialAuditError
	if !errors.As(err, &partial) || len(partial.Failed) != 1 || partial.Failed[0].ID != "hxxps[://]decoys[.]example[.]com" {
		t.Fatalf("RunTrapTest: %v", err)
	}
	if len(results) != len(planRes.Bundle.Traps)+protocolKinds {
		t.Fatalf("self-test results = %d, want %d", len(results), len(planRes.Bundle.Traps)+protocolKinds)
	}
	assertCopyRules(t, "kyuu trap test stdout", testBuf.String())
	for _, want := range []string{
		" · postgres login · local listener · recorded as self_test\n",
		" · smtp login · local listener · recorded as self_test\n",
		" Not tested · decoys[.]example[.]com:5432 · postgres login is tested with a local listener only\n",
		" Not tested · decoys[.]example[.]com:587 · smtp login is tested with a local listener only\n",
	} {
		if !strings.Contains(testBuf.String(), want) {
			t.Errorf("trap test output misses %q:\n%s", want, testBuf.String())
		}
	}

	// Both listeners disabled is an error.
	if err := app.RunTrapListen(ctx, g, app.TrapListenOptions{PostgresAddr: "off", SMTPAddr: "off"}); err == nil {
		t.Fatal("expected an error with both listeners off")
	}

	// kyuu trap listen answers a decoy SMTP login and raises an INTRUSION through the pipeline.
	listenCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &lockedBuffer{}
	gListen := g
	gListen.Stdout = out
	ready := make(chan app.TrapListenAddrs, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- app.RunTrapListen(listenCtx, gListen, app.TrapListenOptions{PostgresAddr: "127.0.0.1:0", SMTPAddr: "127.0.0.1:0", ReadyCh: ready})
	}()
	var addrs app.TrapListenAddrs
	select {
	case addrs = <-ready:
	case err := <-errCh:
		t.Fatalf("RunTrapListen: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("trap listen did not start")
	}
	if addrs.Postgres == "" || addrs.SMTP == "" {
		t.Fatalf("addrs = %+v", addrs)
	}
	smtpDecoyLogin(t, addrs.SMTP, envFileValue(t, envContent, "SMTP_USER"), envFileValue(t, envContent, "SMTP_PASS"))
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "smtp · decoys[.]example[.]com:587") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RunTrapListen: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("trap listen did not stop")
	}

	output := out.String()
	assertCopyRules(t, "kyuu trap listen stdout", output)
	for _, want := range []string{
		" KYUU trap listen · postgres " + addrs.Postgres + " · smtp " + addrs.SMTP,
		" Decoys · postgres decoys[.]example[.]com:5432 · smtp decoys[.]example[.]com:587",
		"smtp · decoys[.]example[.]com:587",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("listen output missing %q:\n%s", want, output)
		}
	}

	cfg, err := core.LoadConfig(g.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	evs, err := st.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: envTrap.ID, Kind: core.TrapEventIntrusion})
	if err != nil || len(evs) != 1 || evs[0].RoutePath != "smtp:auth" {
		t.Fatalf("intrusion events = %+v %v", evs, err)
	}
	selfTests, err := st.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: envTrap.ID, Kind: core.TrapEventSelfTest})
	if err != nil || len(selfTests) != 3 {
		t.Fatalf("self-test events = %d %v, want http, postgres, and smtp", len(selfTests), err)
	}
}
