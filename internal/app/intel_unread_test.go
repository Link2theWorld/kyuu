package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const sudoAdvisory = `{"vulnerabilities": [{"id": "TEST-0003", "aliases": ["CVE-2099-0003"],
	"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	"affected": [{"package": {"ecosystem": "generic", "name": "sudo"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9"}]}]}]}]}`

// writeSyncedOSV stores content as the OSV feed synced for cfg.
func writeSyncedOSV(t *testing.T, cfg *core.Config, content string) {
	t.Helper()
	dir := StateIntelDir(cfg)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"osv_sync.json":  content,
		"sync_meta.json": `{"entries": {"osv": {"synced_at": "2026-05-31T12:00:00Z", "count": 1}}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func requireTask(t *testing.T, err error, task string) *PartialAuditError {
	t.Helper()
	var partial *PartialAuditError
	if !errors.As(err, &partial) || partial.Task != task {
		t.Fatalf("error %v, want a partial result of task %q", err, task)
	}
	return partial
}

func requireFailedFeed(t *testing.T, err error, task string) {
	t.Helper()
	partial := requireTask(t, err, task)
	if got := failedIDs(partial.Failed); !slices.Equal(got, []string{"osv"}) {
		t.Errorf("failed sources %q, want the osv feed", got)
	}
	if msg := partial.Error(); !strings.Contains(msg, "vulnerability intelligence osv: ") || !strings.Contains(msg, "osv_sync.json") {
		t.Errorf("error %q does not name the file", msg)
	}
}

func TestIntelStatusNamesFeedsItCouldNotRead(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	writeSyncedOSV(t, &cfg, "{")
	var out bytes.Buffer
	fr, err := RunIntelStatus(context.Background(), partialAuditGlobals(cfgPath, &out))
	requireFailedFeed(t, err, "intel status")
	if len(fr.FailedSources) != 1 {
		t.Errorf("result lists %d failed feeds, want 1", len(fr.FailedSources))
	}
	if s := out.String(); !strings.Contains(s, "OSV    not read · ") || strings.Contains(s, "synced 2026-05-31") {
		t.Errorf("output:\n%s", s)
	}
}

func TestIntelSyncReturnsFeedsThatDidNotFail(t *testing.T) {
	srv, _ := fakeIntelFeeds(t)
	t.Chdir(t.TempDir())
	g := GlobalOptions{ConfigPath: DefaultConfigPath, Stdout: io.Discard, Stderr: io.Discard, HTTPClient: srv.Client()}
	rep, err := RunIntelSync(context.Background(), g, IntelSyncOptions{OSVAPI: srv.URL, KEVURL: srv.URL + "/missing.json", EPSSAPI: srv.URL + "/epss"})
	partial := requireTask(t, err, "intel sync")
	if got := failedIDs(partial.Failed); !slices.Equal(got, []string{"kev"}) || rep.OSVRecords != 1 {
		t.Errorf("failed feeds %q, %d OSV records; want only kev to fail", got, rep.OSVRecords)
	}
}

// Without the synced advisories a finding that rests on them is neither gone nor fixed.
func TestAuditNamesFeedsItCouldNotRead(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	statusOf := func() core.FindingStatus {
		t.Helper()
		for _, f := range storedFindings(t, cfg.Storage.DBPath) {
			if f.Vuln != nil && f.Vuln.CVE == "CVE-2099-0003" {
				return f.Status
			}
		}
		t.Fatal("the synced advisory gave no finding")
		return ""
	}
	writeSyncedOSV(t, &cfg, sudoAdvisory)
	if _, err := RunAuditWithConfig(context.Background(), partialAuditGlobals(cfgPath, io.Discard), &cfg, AuditOptions{NoNotify: true}); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(); got != core.StatusNew {
		t.Fatalf("status %q after the first audit, want new", got)
	}

	writeSyncedOSV(t, &cfg, "{")
	var out bytes.Buffer
	rep, err := RunAuditWithConfig(context.Background(), partialAuditGlobals(cfgPath, &out), &cfg, AuditOptions{NoNotify: true})
	requireFailedFeed(t, err, "")
	if len(rep.Findings) == 0 || !strings.Contains(out.String(), "Source failed · vulnerability intelligence osv · ") {
		t.Errorf("%d findings, output:\n%s", len(rep.Findings), out.String())
	}
	if got := statusOf(); got != core.StatusNew {
		t.Errorf("status %q after an audit without the feed, want new", got)
	}

	writeSyncedOSV(t, &cfg, `{"vulnerabilities": []}`)
	if _, err := RunAuditWithConfig(context.Background(), partialAuditGlobals(cfgPath, io.Discard), &cfg, AuditOptions{NoNotify: true}); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(); got != core.StatusFixed {
		t.Errorf("status %q after the advisory is gone, want fixed", got)
	}
}

func TestDefendNamesFeedsItCouldNotRead(t *testing.T) {
	state := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(state, "kyuu.db")
	writeSyncedOSV(t, &cfg, "{")
	var out bytes.Buffer
	res, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "passphrase", Stdout: &out, Stderr: &out},
		DefendOptions{Target: demoFixtureTarget(t, "host-01").FixturePath, StateDir: state})
	requireFailedFeed(t, err, "")
	if res == nil || len(res.Report.Findings) == 0 || !strings.Contains(out.String(), "vulnerability intelligence osv") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestCINamesFeedsItCouldNotRead(t *testing.T) {
	t.Chdir(t.TempDir())
	writeSyncedOSV(t, nil, "{")
	repo := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g := GlobalOptions{NoColor: true, Stdout: io.Discard}
	write("main.go", "package main\n")
	if _, err := RunCI(context.Background(), g, CIOptions{RepoRoot: repo}); err != nil {
		t.Errorf("a repository without dependencies: %v", err)
	}
	write("go.mod", "module example.com/m\n\nrequire example.com/lib v1.0.0\n")
	res, err := RunCI(context.Background(), g, CIOptions{RepoRoot: repo})
	requireFailedFeed(t, err, "ci")
	if res == nil || res.Gate.Passed || res.Gate.FilesScanned != 2 {
		t.Errorf("result: %+v", res)
	}
}

// A closed port or a file without read access is not a decision of KYUU's policy.
func TestAccessErrorsAreNotPolicyRefusals(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	_, closed := net.Dial("tcp", addr)
	if closed == nil {
		t.Fatalf("%s still answers", addr)
	}
	for _, err := range []error{closed, &fs.PathError{Op: "open", Path: "kyuu.yaml", Err: fs.ErrPermission}, errors.New("ssh: open /etc/shadow: Permission denied")} {
		if code, exit := ClassifyCLIError(err, ExitRuntimeError); code != "runtime_error" || exit != ExitRuntimeError {
			t.Errorf("%v: code %q, exit %d", err, code, exit)
		}
	}
	if code, _ := ClassifyCLIError(errors.New("app: change refused by policy"), ExitRuntimeError); code != "policy_refused" {
		t.Errorf("code %q for a policy refusal", code)
	}
}
