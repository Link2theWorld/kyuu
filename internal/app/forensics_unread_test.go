package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestForensicsCaptureNeedsHostData(t *testing.T) {
	for _, tc := range []struct{ target, want string }{
		{"192.0.2.10", "ssh://user@host"},
		{t.TempDir(), "no host data"},
	} {
		state := t.TempDir()
		res, err := RunForensicsCapture(context.Background(), GlobalOptions{Passphrase: "capture-test", Stdout: &bytes.Buffer{}}, ForensicsCaptureOptions{
			Target: tc.target, StateDir: state,
		})
		if res != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.target, err, tc.want)
		}
		if bundles, _ := os.ReadDir(filepath.Join(state, "bundles")); len(bundles) > 0 {
			t.Errorf("%s: sealed %v", tc.target, bundles)
		}
	}
}

// The login that kyuu init sets up answers every command with the output of the audit collector.
func TestForensicsNeedsALoginWithAShell(t *testing.T) {
	collector := target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: "===KYUU_META===\nhost=h\ncollector=2\nos_id=ubuntu\n===KYUU_END===\n"}, nil
	})
	g := GlobalOptions{NoLLM: true, Passphrase: "capture-test", Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	_, capture := RunForensicsCapture(context.Background(), g, ForensicsCaptureOptions{Target: "kyuu-ro@192.0.2.10", StateDir: t.TempDir(), SSHRunner: collector})
	_, hunt := RunDefend(context.Background(), g, DefendOptions{
		Target: "kyuu-ro@192.0.2.10", Mode: "hunt", StateDir: t.TempDir(), SSHRunner: collector, L0Collector: quietL0([]int{22}, nil),
	})
	for _, err := range []error{capture, hunt} {
		if err == nil || !strings.Contains(err.Error(), "runs only the audit collector") || !strings.Contains(err.Error(), "--ssh-key") {
			t.Errorf("%v", err)
		}
	}
}

func TestForensicsCaptureListsWhatWasNotRead(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "crontab"), []byte("17 * * * * root run-parts /etc/cron.hourly\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	res, err := RunForensicsCapture(context.Background(), GlobalOptions{Passphrase: "capture-test", Stdout: &out}, ForensicsCaptureOptions{
		Target: root, StateDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"processes: no output", "connections: no output", "login log: no output"} {
		if !strings.Contains(out.String(), " Not read · "+res.TargetID+" · "+part+"\n") {
			t.Errorf("missing %q in\n%s", part, out.String())
		}
	}
	if len(res.Unread) != 3 || strings.Contains(out.String(), "DFIR findings · 0 detected") || !strings.Contains(out.String(), "No findings in what was checked") {
		t.Errorf("unread %+v\n%s", res.Unread, out.String())
	}
	if err := ui.ValidateCopy(out.String()); err != nil {
		t.Error(err)
	}
}

// A login that breaks off leaves evidence to seal, and an incomplete capture.
func TestForensicsCaptureReportsOutputThatEndedEarly(t *testing.T) {
	raw := "===KYUU_FORENSIC:meta===\nhostname=web-01\n===KYUU_FORENSIC:processes===\n" +
		"PROC\tpid=1\tppid=0\tuid=0\tuser=root\tcomm=systemd\texe=/usr/lib/systemd/systemd\targs=/sbin/init\n"
	lost := target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: raw}, errors.New("connection lost")
	})
	var out bytes.Buffer
	res, err := RunForensicsCapture(context.Background(), GlobalOptions{Passphrase: "capture-test", Stdout: &out}, ForensicsCaptureOptions{
		Target: "ssh://ops@192.0.2.10", StateDir: t.TempDir(), SSHRunner: lost, JSON: true,
	})
	var partial *PartialAuditError
	if !errors.As(err, &partial) || len(partial.Failed) != 1 || !strings.Contains(err.Error(), "capture incomplete: target ") || !strings.Contains(err.Error(), "ended early, in processes") {
		t.Fatalf("capture: %v", err)
	}
	var got ForensicsCaptureResult
	if jErr := json.Unmarshal(out.Bytes(), &got); jErr != nil || len(got.FailedSources) != 1 {
		t.Errorf("--json: %v\n%s", jErr, out.String())
	}
	if _, err := os.Stat(res.BundlePath); err != nil {
		t.Errorf("sealed bundle: %v", err)
	}
}
