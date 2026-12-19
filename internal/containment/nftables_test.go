package containment

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRenderNFTablesRulesetAndSSHPreservation(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour)
	past := now.Add(-time.Minute)

	active := map[string]EnforceRequest{
		"enf_000000000001": {
			Op: EnforceApply, ID: "enf_000000000001", Kind: ActionBlockSource,
			Src: "203.0.113.55", Expires: future,
		},
		"enf_000000000002": {
			Op: EnforceApply, ID: "enf_000000000002", Kind: ActionRateLimitPort,
			Proto: "tcp", Port: 11434, RatePerSec: 15, Burst: 30,
			Allow: []string{"198.51.100.0/24"}, Expires: future,
		},
		"enf_000000000003": {
			Op: EnforceApply, ID: "enf_000000000003", Kind: ActionBlockSource,
			Src: "203.0.113.99", Expires: past, // expired -> must be omitted
		},
	}

	script, count, err := RenderNFTablesRuleset(active, NFTablesRenderOptions{
		SSHPort:      2222,
		SSHClientIP:  "198.51.100.10",
		Now:          now,
		IncludeFlush: true,
	})
	if err != nil {
		t.Fatalf("RenderNFTablesRuleset: %v", err)
	}
	if count != 12 { // 4 for block_source + 8 for rate_limit_port
		t.Fatalf("expected 12 managed rules, got %d\nscript:\n%s", count, script)
	}
	for _, want := range []string{
		"flush table inet kyuu",
		`tcp dport { 22, 2222 } ct state established,related accept comment "kyuu-ssh-preserve"`,
		`ip saddr 198.51.100.10 tcp dport { 22, 2222 } accept comment "kyuu-ssh-client"`,
		`ip saddr 203.0.113.55 drop comment "kyuu-enf_000000000001|`,
		`tcp dport 11434 meter k4_000000000002 { ip saddr limit rate over 15/second burst 30 packets } drop comment "kyuu-enf_000000000002|`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q\nfull:\n%s", want, script)
		}
	}
	if strings.Contains(script, "203.0.113.99") {
		t.Fatalf("expired rule must not be rendered:\n%s", script)
	}

	// ParseNFTablesInspect round-trip.
	inspected, counts := ParseNFTablesInspect(script)
	if len(inspected) != 12 || counts["enf_000000000001"] != 4 || counts["enf_000000000002"] != 8 {
		t.Fatalf("ParseNFTablesInspect mismatch: len=%d counts=%v", len(inspected), counts)
	}

	// Anti-lockout: SSH port cannot be rate-limited or restricted.
	bad := map[string]EnforceRequest{
		"enf_000000000004": {
			Op: EnforceApply, ID: "enf_000000000004", Kind: ActionRateLimitPort,
			Proto: "tcp", Port: 2222, RatePerSec: 10, Burst: 20, Expires: future,
		},
	}
	if _, _, err := RenderNFTablesRuleset(bad, NFTablesRenderOptions{SSHPort: 2222, Now: now}); !errors.Is(err, ErrSafetyGuardBlocked) {
		t.Fatalf("expected ErrSafetyGuardBlocked for SSH port 2222, got %v", err)
	}
}

func TestCommitNFTablesAtomicValidationAndRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("syntax check failure aborts before kernel commit", func(t *testing.T) {
		runner := NewRecordingCommandRunner()
		runner.StdinStub = func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "-c" {
				return []byte("syntax error"), errors.New("exit 1")
			}
			return nil, nil
		}
		err := CommitNFTablesAtomic(ctx, runner, BinNFT, "table inet kyuu {}")
		if !errors.Is(err, ErrNFTablesSyntaxFailed) {
			t.Fatalf("expected ErrNFTablesSyntaxFailed, got %v", err)
		}
		for _, c := range runner.Commands() {
			if len(c.Args) == 2 && c.Args[0] == "-f" {
				t.Fatalf("commit must not run after syntax failure: %+v", c)
			}
		}
	})

	t.Run("commit failure restores prior snapshot", func(t *testing.T) {
		runner := NewRecordingCommandRunner()
		commitAttempts := 0
		runner.StdinStub = func(_ context.Context, stdin []byte, _ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "list" {
				return []byte("table inet kyuu {\n  chain input {}\n}"), nil
			}
			if len(args) == 2 && args[0] == "-f" && args[1] == "-" {
				commitAttempts++
				if commitAttempts == 1 {
					return []byte("netlink busy"), errors.New("exit 1")
				}
				// Restore call must contain previous snapshot.
				if !strings.Contains(string(stdin), "chain input") {
					t.Errorf("rollback stdin missing snapshot: %q", string(stdin))
				}
				return nil, nil
			}
			return nil, nil
		}
		err := CommitNFTablesAtomic(ctx, runner, BinNFT, "table inet kyuu { chain new {} }")
		if !errors.Is(err, ErrNFTablesCommitFailed) {
			t.Fatalf("expected ErrNFTablesCommitFailed, got %v", err)
		}
		if commitAttempts != 2 {
			t.Fatalf("expected 1 failed commit + 1 snapshot restore commit, got %d", commitAttempts)
		}
	})
}
