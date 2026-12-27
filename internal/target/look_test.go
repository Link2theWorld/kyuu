package target_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/scripts"
)

func TestLookRequestValidation(t *testing.T) {
	valid := []target.LookRequest{
		{Look: "processes"}, {Look: "connections"}, {Look: "logins"},
		{Look: "process", Arg: "1234"},
		{Look: "file", Arg: "/etc/nginx/nginx.conf"}, {Look: "dir", Arg: "/srv/app"}, {Look: "changed", Arg: "/"},
		{Look: "service", Arg: "nginx.service"}, {Look: "log", Arg: "sshd"}, {Look: "package", Arg: "openssh-server"},
		{Look: "container", Arg: "web_1"},
	}
	for _, req := range valid {
		if err := req.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", req, err)
		}
	}

	bad := []target.LookRequest{
		{Look: ""}, {Look: "shell", Arg: "id"}, {Look: "PROCESSES"}, {Look: "processes;id"}, {Look: "processes "},
		{Look: "processes", Arg: "1"}, {Look: "connections", Arg: "tcp"}, {Look: "logins", Arg: "root"},
		{Look: "process", Arg: ""}, {Look: "process", Arg: "0"}, {Look: "process", Arg: "01"}, {Look: "process", Arg: "12a"}, {Look: "process", Arg: "1234567890"},
		{Look: "file", Arg: ""}, {Look: "file", Arg: "etc/passwd"}, {Look: "file", Arg: "/etc/../etc/passwd"},
		{Look: "file", Arg: "/etc/./passwd"}, {Look: "file", Arg: "/etc//passwd"}, {Look: "dir", Arg: "proc/self"},
		{Look: "dir", Arg: "/proc"}, {Look: "dir", Arg: "/proc/1"}, {Look: "dir", Arg: "/sys"}, {Look: "file", Arg: "/dev/sda"},
		{Look: "file", Arg: "/etc/passwd;id"}, {Look: "file", Arg: "/tmp/a b"}, {Look: "file", Arg: "$(id)"}, {Look: "file", Arg: "/tmp/`id`"},
		{Look: "file", Arg: "/tmp/a\nb"}, {Look: "file", Arg: "-/tmp"}, {Look: "file", Arg: "/tmp/" + strings.Repeat("a", 240)},
		{Look: "service", Arg: ""}, {Look: "service", Arg: "a/b"}, {Look: "service", Arg: ".ssh"}, {Look: "service", Arg: "-a"},
		{Look: "package", Arg: "pkg|id"}, {Look: "container", Arg: "c && id"},
	}
	calls := 0
	col := target.NewEphemeralSSHCollector(nil)
	col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		calls++
		return target.SSHExecResult{}, nil
	})
	for _, req := range bad {
		if err := req.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want error", req)
		}
		if _, err := col.Look(context.Background(), core.TargetConfig{ID: "t1", Type: core.TargetTypeSSH, Host: "192.0.2.1"}, req); err == nil {
			t.Errorf("Look(%+v) = nil error, want error", req)
		}
	}
	if calls != 0 {
		t.Fatalf("runner called %d times for invalid requests", calls)
	}
}

func TestLookSSHModesAndNotInstalled(t *testing.T) {
	ctx := context.Background()
	lookOut := "===KYUU_LOOK:process===\nstate|running\naccount|alice\nprogram|/usr/bin/sshd\ncolumns|pid|parent|account|name|program\nrow|12|1|alice|sshd|/usr/bin/sshd\nrow|13|1\nrow|14|1|bob|bad|extra|fields\nunread|x|not_root\nmore|3\n===KYUU_LOOK_END===\n"

	t.Run("kyuu_ro forced command", func(t *testing.T) {
		col := target.NewEphemeralSSHCollector(nil)
		var got target.SSHExecRequest
		col.Runner = target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			got = req
			return target.SSHExecResult{Stdout: lookOut}, nil
		})
		// Default empty SSHUser resolves to kyuu-ro.
		res, err := col.Look(context.Background(), core.TargetConfig{ID: "t1", Type: core.TargetTypeSSH, Host: "192.0.2.5"}, target.LookRequest{Look: "process", Arg: "42"})
		if err != nil {
			t.Fatal(err)
		}
		if got.Command != "kyuu-look process 42" || got.Stdin != nil || got.User != "kyuu-ro" {
			t.Fatalf("request = %+v", got)
		}
		if len(res.Values) != 3 || res.Values[1].Value != "alice" || len(res.Tables) != 1 {
			t.Fatalf("values/tables = %+v", res)
		}
		if len(res.Tables[0].Rows) != 1 || len(res.Tables[0].Rows[0]) != 5 {
			t.Fatalf("rows = %+v (wrong field count rows must be dropped)", res.Tables[0].Rows)
		}
		if len(res.Unread) != 1 || res.Unread[0].Name != "x" || res.Tables[0].More != 3 || res.Look != "process" || res.Arg != "42" {
			t.Fatalf("unexpected parse: %+v", res)
		}
	})

	t.Run("PreferForcedCommand custom user", func(t *testing.T) {
		col := target.NewEphemeralSSHCollector(nil)
		col.PreferForcedCommand = true
		col.Runner = target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			if req.Command != "kyuu-look processes" {
				t.Errorf("command = %q", req.Command)
			}
			return target.SSHExecResult{Stdout: "===KYUU_LOOK_MISSING===\n", ExitCode: 3}, errors.New("exit status 3")
		})
		_, err := col.Look(ctx, core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.5", SSHUser: "ops"}, target.LookRequest{Look: "processes"})
		if !errors.Is(err, target.ErrLookNotInstalled) {
			t.Fatalf("err = %v, want ErrLookNotInstalled", err)
		}
	})

	t.Run("old server full audit gives ErrLookNotInstalled", func(t *testing.T) {
		col := target.NewEphemeralSSHCollector(nil)
		col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
			return target.SSHExecResult{Stdout: "===KYUU_META===\n===KYUU_SECTION:processes===\nfoo\n===KYUU_END===\n"}, nil
		})
		_, err := col.Look(ctx, core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.5", SSHUser: "kyuu-ro"}, target.LookRequest{Look: "processes"})
		if err != target.ErrLookNotInstalled {
			t.Fatalf("err = %v, want ErrLookNotInstalled", err)
		}
	})

	t.Run("other user streams scripts.Look with words after sh -s --", func(t *testing.T) {
		col := target.NewEphemeralSSHCollector(nil)
		var got target.SSHExecRequest
		var stdin string
		col.Runner = target.SSHRunnerFunc(func(ctx context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			got = req
			b, _ := io.ReadAll(req.Stdin)
			stdin = string(b)
			d, ok := ctx.Deadline()
			if !ok || time.Until(d) < 50*time.Second || time.Until(d) > 61*time.Second {
				t.Errorf("ctx deadline not ~60s: %v %v", ok, time.Until(d))
			}
			return target.SSHExecResult{Stdout: lookOut}, nil
		})
		_, err := col.Look(ctx, core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.5", SSHUser: "ops"}, target.LookRequest{Look: "file", Arg: "/etc/ssh/sshd_config"})
		if err != nil {
			t.Fatal(err)
		}
		if stdin != scripts.Look {
			t.Error("stdin is not the embedded scripts.Look")
		}
		if !strings.Contains(got.Command, "sh -s -- file /etc/ssh/sshd_config") || strings.Contains(got.Command, "kyuu-look file") {
			t.Fatalf("stream command = %q", got.Command)
		}
	})

	t.Run("windows refused clearly", func(t *testing.T) {
		calls := 0
		col := target.NewEphemeralSSHCollector(nil)
		col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
			calls++
			return target.SSHExecResult{ServerVersion: "OpenSSH_for_Windows_9.5", Stdout: "===KYUU_LOOK_END==="}, nil
		})
		_, err := col.Look(ctx, core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.5", Platform: "windows"}, target.LookRequest{Look: "processes"})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "windows") {
			t.Fatalf("windows platform err = %v", err)
		}
		_, err = col.Look(ctx, core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.5"}, target.LookRequest{Look: "processes"})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "windows") {
			t.Fatalf("windows banner err = %v", err)
		}
		_, err = col.Look(ctx, core.TargetConfig{Type: core.TargetTypeLocal, Platform: "windows"}, target.LookRequest{Look: "processes"})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "windows") {
			t.Fatalf("local windows err = %v", err)
		}
		if calls != 1 {
			t.Fatalf("expected only banner case to reach SSH, calls=%d", calls)
		}
	})
}

func TestLookParserCapsAndMarkers(t *testing.T) {
	col := target.NewEphemeralSSHCollector(nil)
	// Hostile fields: control characters, pipes and over-long values.
	longVal := strings.Repeat("é", 300)
	raw := "===KYUU_LOOK:service===\n" +
		"account|ro\x00ot\x1b[31m\r\n" +
		"note|" + longVal + "\n" +
		"columns|a|b\n" +
		"row|1|2\n" +
		"more|bad\n" +
		"more|7\n" +
		"===KYUU_LOOK_END===\n" +
		"after|ignored\n"
	col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: raw}, nil
	})
	res, err := col.Look(context.Background(), core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.9", SSHUser: "kyuu-ro"}, target.LookRequest{Look: "service", Arg: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Values) != 2 || res.Values[0].Value != "root[31m" {
		t.Fatalf("control chars not stripped: %+v", res.Values)
	}
	if got := []rune(res.Values[1].Value); len(got) != 240 {
		t.Fatalf("field rune length = %d, want 240", len(got))
	}
	if len(res.Tables) != 1 || len(res.Tables[0].Rows) != 1 || res.Tables[0].More != 7 {
		t.Fatalf("table = %+v", res.Tables)
	}

	// Missing end marker is an error.
	col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: "===KYUU_LOOK:processes===\na|b\n"}, nil
	})
	if _, err := col.Look(context.Background(), core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.9"}, target.LookRequest{Look: "processes"}); err == nil {
		t.Fatal("expected error when end marker is missing")
	}

	// End marker beyond the 400-line cap is not reached.
	var sb strings.Builder
	sb.WriteString("===KYUU_LOOK:processes===\n")
	for i := 0; i < 450; i++ {
		fmt.Fprintf(&sb, "k%d|v%d\n", i, i)
	}
	sb.WriteString("===KYUU_LOOK_END===\n")
	col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: sb.String()}, nil
	})
	if _, err := col.Look(context.Background(), core.TargetConfig{Type: core.TargetTypeSSH, Host: "192.0.2.9"}, target.LookRequest{Look: "processes"}); err == nil {
		t.Fatal("expected error when end marker is past line 400")
	}
}
