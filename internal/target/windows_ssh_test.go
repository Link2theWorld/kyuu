package target_test

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/target"
)

// windowsServerRunner emulates execSSH against a server announcing serverVersion: it applies
// SSHExecRequest.ForServer the way the real transport does after the handshake.
func windowsServerRunner(t *testing.T, serverVersion string, winOut string, seen *[]string) target.SSHRunner {
	return target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
		req, windows := req.ForServer(serverVersion)
		*seen = append(*seen, req.Command)
		var stdin string
		if req.Stdin != nil {
			b, err := io.ReadAll(req.Stdin)
			if err != nil {
				return target.SSHExecResult{}, err
			}
			stdin = string(b)
		}
		res := target.SSHExecResult{ServerVersion: serverVersion, Windows: windows}
		switch {
		case req.Command == collectors.WindowsCollectorCommand && stdin == collectors.WindowsBootstrap():
			res.Stdout = winOut
		case req.Command == collectors.WindowsCollectorCommand:
			t.Errorf("windows command without bootstrap stdin (%d bytes)", len(stdin))
		default:
			res.Stdout = sampleSnapshotOutput
		}
		return res, nil
	})
}

func TestEphemeralSSHCollectorWindows(t *testing.T) {
	raw, err := os.ReadFile("../../demo/windows_fixtures/win-01/collector_output.txt")
	if err != nil {
		t.Fatal(err)
	}
	winOut := string(raw)
	for _, tc := range []struct {
		name, serverVersion, platform, user string
		wantWindows                         bool
	}{
		{"auto agentless", "SSH-2.0-OpenSSH_for_Windows_9.5", "", "administrator", true},
		{"auto forced first", "SSH-2.0-OpenSSH_for_Windows_9.5", "", "kyuu-ro", true},
		{"explicit windows", "SSH-2.0-OpenSSH_9.6", "windows", "kyuu-ro", true},
		{"explicit linux", "SSH-2.0-OpenSSH_for_Windows_9.5", "linux", "ubuntu", false},
		{"auto linux", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "", "ubuntu", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seen []string
			col := target.NewEphemeralSSHCollector(nil)
			col.Runner = windowsServerRunner(t, tc.serverVersion, winOut, &seen)
			facts, err := col.Collect(context.Background(), core.TargetConfig{
				ID: "win-a", Type: core.TargetTypeSSH, Host: "203.0.113.40", SSHUser: tc.user, Platform: tc.platform,
			})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			if len(seen) != 1 {
				t.Fatalf("commands = %q, want one", seen)
			}
			if got := seen[0] == collectors.WindowsCollectorCommand; got != tc.wantWindows {
				t.Fatalf("command = %q", seen[0])
			}
			eval := core.NewEvalContext(facts, nil, time.Now().UTC())
			if got := len(eval.FactsOfKind(collectors.FactWindowsCollection)) == 1; got != tc.wantWindows {
				t.Fatalf("windows facts = %v, want %v", got, tc.wantWindows)
			}
		})
	}

	t.Run("windows output without sentinel", func(t *testing.T) {
		col := target.NewEphemeralSSHCollector(nil)
		col.Runner = target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			req, windows := req.ForServer("SSH-2.0-OpenSSH_for_Windows_9.5")
			return target.SSHExecResult{Stdout: "#< CLIXML\n", Stderr: "access denied\x1b[2J", Windows: windows}, nil
		})
		_, err := col.Collect(context.Background(), core.TargetConfig{ID: "win-a", Host: "203.0.113.40", SSHUser: "kyuu-ro"})
		if err == nil || !strings.Contains(err.Error(), "missing ===KYUU_META===") || strings.Contains(err.Error(), "\x1b") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("invalid platform", func(t *testing.T) {
		col := target.NewEphemeralSSHCollector(nil)
		col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
			t.Fatal("runner called for invalid platform")
			return target.SSHExecResult{}, nil
		})
		if _, err := col.Collect(context.Background(), core.TargetConfig{ID: "x", Host: "203.0.113.40", Platform: "macos"}); err == nil {
			t.Fatal("invalid platform accepted")
		}
	})
}

func TestSSHExecRequestForServer(t *testing.T) {
	base := target.SSHExecRequest{Command: "sh -s", Stdin: strings.NewReader("posix"), WindowsCommand: "pwsh", WindowsStdin: strings.NewReader("ps")}
	if r, ok := base.ForServer("SSH-2.0-OpenSSH_for_Windows_9.5"); !ok || r.Command != "pwsh" || r.Stdin != base.WindowsStdin {
		t.Fatalf("windows server: %+v %v", r, ok)
	}
	if r, ok := base.ForServer("SSH-2.0-OpenSSH_9.6"); ok || r.Command != "sh -s" {
		t.Fatalf("linux server: %+v %v", r, ok)
	}
	linux := base
	linux.Platform = "linux"
	if _, ok := linux.ForServer("SSH-2.0-OpenSSH_for_Windows_9.5"); ok {
		t.Fatal("platform linux overridden by server version")
	}
	noWin := base
	noWin.WindowsCommand = ""
	if _, ok := noWin.ForServer("SSH-2.0-OpenSSH_for_Windows_9.5"); ok {
		t.Fatal("swapped without a Windows command")
	}
}

func TestStreamForensicRefusesWindowsHosts(t *testing.T) {
	calls := 0
	col := target.NewEphemeralSSHCollector(nil)
	col.Runner = target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
		calls++
		return target.SSHExecResult{ServerVersion: "SSH-2.0-OpenSSH_for_Windows_9.5", Stderr: "'sh' is not recognized"}, nil
	})
	_, err := col.StreamForensicTarget(context.Background(), core.TargetConfig{ID: "win-a", Host: "203.0.113.40", SSHUser: "kyuu-ro", Platform: "windows"}, "")
	if err == nil || !strings.Contains(err.Error(), "Windows target") || calls != 0 {
		t.Fatalf("explicit windows: err=%v calls=%d", err, calls)
	}
	_, err = col.StreamForensicTarget(context.Background(), core.TargetConfig{ID: "win-a", Host: "203.0.113.40", SSHUser: "kyuu-ro"}, "")
	if err == nil || !strings.Contains(err.Error(), "OpenSSH for Windows") {
		t.Fatalf("detected windows: err=%v", err)
	}
}
