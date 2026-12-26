package target

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestEnforceSSHChannelUsesWriteIdentityAndParsesReceipts(t *testing.T) {
	targets := []core.TargetConfig{
		{ID: "web-1", Type: core.TargetTypeSSH, Host: "192.0.2.10", SSHPort: 2222, SSHUser: "kyuu-ro",
			PrivateKeyVaultRef: "ro_key", EnforceKeyVaultRef: "enforce_key"},
		{ID: "web-2", Type: core.TargetTypeSSH, Host: "192.0.2.11", SSHUser: "kyuu-ro", PrivateKeyVaultRef: "ro_key"},
		{ID: "lab", Type: core.TargetTypeFixture},
	}
	ch := NewEnforceSSHChannel(targets, nil)
	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	ch.Clock = func() time.Time { return now }

	var got []SSHExecRequest
	var stdin []string
	reply := "KYUU-ENFORCE-RECEIPT/1\nop=apply\nstatus=ok\nid=enf_0123456789ab\nrules=4\nfamilies=4,6\ndocker_user=4\nexpires=2026-12-10T08:00:00Z\nend\n"
	ch.Runner = SSHRunnerFunc(func(_ context.Context, req SSHExecRequest) (SSHExecResult, error) {
		got = append(got, req)
		b, _ := io.ReadAll(req.Stdin)
		stdin = append(stdin, string(b))
		return SSHExecResult{Stdout: "motd noise\n" + reply}, nil
	})

	if !ch.Available("web-1") || ch.Available("web-2") || ch.Available("lab") || ch.Available("missing") {
		t.Fatal("only ssh targets with enforce_key_vault_ref have the write channel")
	}

	req := containment.EnforceRequest{Op: containment.EnforceApply, ID: "enf_0123456789ab", Kind: containment.ActionBlockSource,
		Src: "203.0.113.7", Expires: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)}
	rc, err := ch.Enforce(context.Background(), "web-1", req)
	if err != nil {
		t.Fatalf("Enforce: %v", err)
	}
	if !rc.OK() || rc.Rules != 4 || rc.Families != "4,6" || rc.DockerUser != "4" {
		t.Fatalf("receipt %+v", rc)
	}
	if len(got) != 1 || got[0].User != core.DefaultEnforceSSHUser || got[0].Host != "192.0.2.10" || got[0].Port != 2222 ||
		got[0].Command != EnforceRemoteCommand {
		t.Fatalf("ssh request %+v", got)
	}
	want, _ := req.Render(now)
	if !strings.Contains(want, "\nttl=3600\n") || stdin[0] != want {
		t.Fatalf("stdin %q, want %q", stdin[0], want)
	}

	col, wt := ch.collectorFor(ch.Targets["web-1"])
	if col.UseSSHAgent || col.PrivateKeyVaultRef != "" || col.PrivateKeyPath != "" || len(col.PrivateKeyPEM) != 0 {
		t.Fatalf("enforce collector must authenticate only with the enforce key: %+v", col)
	}
	if wt.PrivateKeyVaultRef != "enforce_key" || wt.SSHUser != core.DefaultEnforceSSHUser {
		t.Fatalf("enforce target identity %q@%q", wt.SSHUser, wt.PrivateKeyVaultRef)
	}
	if ch.Targets["web-1"].PrivateKeyVaultRef != "ro_key" {
		t.Fatal("the configured target must keep its read-only key")
	}

	if _, err := ch.Enforce(context.Background(), "web-2", req); !errors.Is(err, ErrEnforceChannelNotConfigured) {
		t.Fatalf("web-2: %v", err)
	}
	if len(got) != 1 {
		t.Fatal("targets without the write channel must not be contacted")
	}

	reply = "KYUU-ENFORCE-RECEIPT/1\nop=apply\nstatus=error\nerror=ssh_client\nend\n"
	if rc, err := ch.Enforce(context.Background(), "web-1", req); err == nil || rc.Error != "ssh_client" {
		t.Fatalf("refusal must surface as an error: %+v %v", rc, err)
	}

	ch.Runner = SSHRunnerFunc(func(context.Context, SSHExecRequest) (SSHExecResult, error) {
		return SSHExecResult{Stdout: "sudo: a password is required\n"}, errors.New("exit status 1")
	})
	if _, err := ch.Enforce(context.Background(), "web-1", req); err == nil || !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("missing receipt must fail: %v", err)
	}

	bad := req
	bad.Src = "203.0.113.7; reboot"
	if _, err := ch.Enforce(context.Background(), "web-1", bad); err == nil {
		t.Fatal("invalid requests must be rejected before SSH")
	}
}

func TestEnforceSSHChannelInspectAndFallback(t *testing.T) {
	targets := []core.TargetConfig{
		{ID: "web-1", Type: core.TargetTypeSSH, Host: "192.0.2.10", SSHPort: 22, SSHUser: "kyuu-ro",
			PrivateKeyVaultRef: "ro_key", EnforceKeyVaultRef: "enforce_key"},
	}
	ch := NewEnforceSSHChannel(targets, nil)

	// Case 1: remote kyuu-enforce supports op=inspect.
	ch.Runner = SSHRunnerFunc(func(_ context.Context, req SSHExecRequest) (SSHExecResult, error) {
		b, _ := io.ReadAll(req.Stdin)
		if !strings.Contains(string(b), "op=inspect") {
			t.Fatalf("expected op=inspect, got %q", string(b))
		}
		return SSHExecResult{
			Stdout: "KYUU-ENFORCE-RECEIPT/1\nop=inspect\nstatus=ok\nbackend=nftables\nfamilies=4,6\nrule=enf_0123456789ab|input|ip saddr 203.0.113.7 drop|2026-12-20T08:00:00Z\nend\n",
		}, nil
	})
	rc, err := ch.Inspect(context.Background(), "web-1")
	if err != nil || !rc.OK() || rc.Backend != "nftables" || len(rc.InspectRules) != 1 || rc.InspectRules[0].ID != "enf_0123456789ab" {
		t.Fatalf("Inspect: rc=%+v err=%v", rc, err)
	}

	// Case 2: legacy remote kyuu-enforce refuses op=inspect -> falls back cleanly to op=list.
	calls := 0
	ch.Runner = SSHRunnerFunc(func(_ context.Context, req SSHExecRequest) (SSHExecResult, error) {
		calls++
		b, _ := io.ReadAll(req.Stdin)
		if strings.Contains(string(b), "op=inspect") {
			return SSHExecResult{Stdout: "KYUU-ENFORCE-RECEIPT/1\nop=none\nstatus=error\nerror=invalid_op\nend\n"}, errors.New("exit 1")
		}
		return SSHExecResult{Stdout: "KYUU-ENFORCE-RECEIPT/1\nop=list\nstatus=ok\nfamilies=4,6\nactive=enf_0123456789ab:2\nend\n"}, nil
	})
	rc2, err := ch.Inspect(context.Background(), "web-1")
	if err != nil || !rc2.OK() || calls != 2 || rc2.Active["enf_0123456789ab"] != 2 {
		t.Fatalf("Inspect fallback: rc=%+v calls=%d err=%v", rc2, calls, err)
	}
}
