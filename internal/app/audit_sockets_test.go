package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const (
	alpineNetstatSockets = `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name    
tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN      -
tcp        0      0 127.0.0.11:41347        0.0.0.0:*               LISTEN      -
tcp        0      0 :::5432                 :::*                    LISTEN      -
tcp        0      0 :::22                   :::*                    LISTEN      -
udp        0      0 127.0.0.11:54597        0.0.0.0:*                           -
`
	alpineSSSockets = `Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      244          0.0.0.0:5432       0.0.0.0:*
tcp   LISTEN 0      4096      127.0.0.11:41347      0.0.0.0:*
tcp   LISTEN 0      244             [::]:5432          [::]:*
tcp   LISTEN 0      128             [::]:22            [::]:*
udp   UNCONN 0      0         127.0.0.11:54597      0.0.0.0:*
`
)

// collectorOutputTarget returns a fixture target whose collector output has the given listening_sockets section.
func collectorOutputTarget(t *testing.T, id, sockets string) core.TargetConfig {
	t.Helper()
	dir := t.TempDir()
	out := "===KYUU_META===\nhost=" + id + "\ncollected_at=2026-05-30T12:00:00Z\nos_id=alpine\nos_version=3.24.4\n" +
		"===KYUU_SECTION:passwd===\nroot:x:0:0:root:/root:/bin/sh\n" +
		"===KYUU_SECTION:listening_sockets===\n" + sockets +
		"===KYUU_SECTION:firewall===\n===KYUU_END===\n"
	if err := os.WriteFile(filepath.Join(dir, "collector_output.txt"), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	return core.TargetConfig{ID: id, Type: core.TargetTypeFixture, FixturePath: dir}
}

func lawZT02(t *testing.T, zt core.ZeroTrustScore) core.ZeroTrustLawAssessment {
	t.Helper()
	for _, l := range zt.Laws {
		if l.ID == core.LawZT02 {
			return l
		}
	}
	t.Fatalf("no ZT-02 in %+v", zt.Laws)
	return core.ZeroTrustLawAssessment{}
}

// A host without ss gives the same findings and score from its netstat output.
func TestAuditReportsPublicDatabaseFromNetstat(t *testing.T) {
	audit := func(sockets string) (titles []string, score string) {
		cfgPath, cfg := newPartialAuditConfig(t, collectorOutputTarget(t, "alpine-01", sockets))
		savePartialAuditConfig(t, cfgPath, &cfg)
		rep, err := RunAudit(context.Background(), partialAuditGlobals(cfgPath, io.Discard), AuditOptions{NoNotify: true, Quiet: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range rep.Findings {
			titles = append(titles, string(f.Severity)+" "+f.Title)
		}
		return titles, rep.ZeroTrust.Summary()
	}
	titles, score := audit(alpineNetstatSockets)
	want := []string{"HIGH Port 5432 open to the internet · looks like PostgreSQL", "MEDIUM SSH 22 open to the internet · alpine-01"}
	if !reflect.DeepEqual(titles, want) || strings.HasPrefix(score, "100/") {
		t.Errorf("netstat: findings %q, zero trust %s", titles, score)
	}
	if ssTitles, ssScore := audit(alpineSSSockets); !reflect.DeepEqual(titles, ssTitles) || score != ssScore {
		t.Errorf("netstat gives %q %s, ss gives %q %s", titles, score, ssTitles, ssScore)
	}
}

func TestAuditWithoutListeningSockets(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, collectorOutputTarget(t, "slim-01", alpineNetstatSockets))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	if err != nil || len(rep.Findings) != 2 {
		t.Fatalf("round 1: %v, %+v", err, rep)
	}
	exposed := rep.Findings

	cfg.Targets = []core.TargetConfig{collectorOutputTarget(t, "slim-01", "")}
	savePartialAuditConfig(t, cfgPath, &cfg)
	rep, err = RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
	_ = requirePartial(t, rep, err)
	want := []core.SourceFailure{{Kind: core.SourceKindTarget, ID: "slim-01", Collector: "fixture", Error: "listening ports not read: no usable ss or netstat output"}}
	if !reflect.DeepEqual(rep.FailedSources, want) || !reflect.DeepEqual(rep.TargetIDs, []string{"slim-01"}) {
		t.Errorf("failed sources %+v, targets %v", rep.FailedSources, rep.TargetIDs)
	}
	if l := lawZT02(t, rep.ZeroTrust); l.Status != core.ZTNotAssessed || l.Score != nil {
		t.Errorf("ZT-02 = %s %q", l.Status, l.Summary)
	}
	text := out.String()
	if !strings.Contains(text, " Source failed · target slim-01 · listening ports not read: no usable ss or netstat output\n") {
		t.Errorf("summary:\n%s", text)
	}
	if err := ui.ValidateCopy(text); err != nil {
		t.Error(err)
	}
	// The exposed ports of round 1 were not checked, so they are not fixed.
	stored := storedFindings(t, cfg.Storage.DBPath)
	for _, f := range exposed {
		if got := stored[f.Fingerprint].Status; !got.IsActive() {
			t.Errorf("%s is %s", f.Title, got)
		}
	}

	// Next to a host with sockets, ZT-02 covers that host and counts the other one.
	cfg.Targets = append(cfg.Targets, collectorOutputTarget(t, "web-01", "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	rep, err = RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	_ = requirePartial(t, rep, err)
	if l := lawZT02(t, rep.ZeroTrust); l.Status != core.ZTPass || l.Summary != "All management plane endpoints isolated · 1 host partially collected" {
		t.Errorf("ZT-02 with a second host = %s %q", l.Status, l.Summary)
	}

	// Once the sockets can be read again and nothing is exposed, the findings are fixed.
	cfg.Targets = []core.TargetConfig{collectorOutputTarget(t, "slim-01", "tcp   LISTEN 0      244        127.0.0.1:5432       0.0.0.0:*\n")}
	savePartialAuditConfig(t, cfgPath, &cfg)
	if _, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true}); err != nil {
		t.Fatal(err)
	}
	stored = storedFindings(t, cfg.Storage.DBPath)
	for _, f := range exposed {
		if got := stored[f.Fingerprint].Status; got != core.StatusFixed {
			t.Errorf("%s is %s after a full collection", f.Title, got)
		}
	}
}

func TestInitWritesKnownHostsPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	keyPath := filepath.Join(home, "kyuu_ro_ed25519")
	if err := os.WriteFile(keyPath, []byte(testSSHKeyPEM(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	fixture := demoFixtureTarget(t, "host-01").FixturePath
	initConfig := func(hosts []string, flag string) (string, GlobalOptions, *core.Config) {
		cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
		var out bytes.Buffer
		g := partialAuditGlobals(cfgPath, &out)
		if _, err := RunInit(context.Background(), g, InitOptions{
			NonInteractive: true, Hosts: hosts, SSHKeyPath: keyPath, KnownHostsPath: flag, FixtureDirs: []string{fixture},
		}); err != nil {
			t.Fatal(err)
		}
		cfg, err := core.LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return out.String(), g, cfg
	}

	defaultPath := filepath.Join(home, ".ssh", "known_hosts")
	for flag, want := range map[string]string{
		"":                defaultPath,
		"~/kyuu/hosts":    filepath.Join(home, "kyuu", "hosts"),
		"keys/hosts":      filepath.Join(cwd, "keys", "hosts"),
		"/etc/kyuu/hosts": filepath.FromSlash("/etc/kyuu/hosts"),
	} {
		out, _, cfg := initConfig([]string{"web-1=kyuu-ro@192.0.2.10:22,web-2=kyuu-ro@192.0.2.11:2222"}, flag)
		if len(cfg.Targets) != 3 || cfg.Targets[0].KnownHostsPath != want || cfg.Targets[1].KnownHostsPath != want || cfg.Targets[2].KnownHostsPath != "" {
			t.Errorf("--known-hosts %q: targets %+v, want path %s", flag, cfg.Targets, want)
		}
		if !strings.Contains(out, "   Known hosts     "+want+"\n") {
			t.Errorf("--known-hosts %q: init output:\n%s", flag, out)
		}
	}
	if out, _, cfg := initConfig(nil, ""); cfg.Targets[0].KnownHostsPath != "" || strings.Contains(out, "Known hosts") {
		t.Errorf("without SSH targets: %+v\n%s", cfg.Targets, out)
	}

	// The first audit before the host key is recorded prints the whole command.
	_, g, _ := initConfig([]string{"web-2=kyuu-ro@192.0.2.11:2222"}, "")
	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	_ = requirePartial(t, rep, err)
	want := "collectors: known_hosts: file does not exist: run `ssh-keyscan -p 2222 192.0.2.11 >> " + defaultPath + "`"
	if len(rep.FailedSources) != 1 || rep.FailedSources[0].ID != "web-2" || !strings.HasPrefix(rep.FailedSources[0].Error, want) {
		raw, _ := json.Marshal(rep.FailedSources)
		t.Errorf("failed sources %s, want %s", raw, want)
	}
}
