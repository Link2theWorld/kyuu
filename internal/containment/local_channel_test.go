package containment

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLocalHostChannelNFTablesLifecycleAndGuards(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	runner := NewRecordingCommandRunner()

	ch := NewLocalHostChannel(LocalHostChannelConfig{
		TargetIDs:   []string{"local-node"},
		Backend:     "nftables",
		SSHPort:     2222,
		SSHClientIP: "198.51.100.50",
		AllowCIDRs:  []string{"198.51.100.0/24"},
		Runner:      runner,
		Clock:       func() time.Time { return now },
		NFTBin:      BinNFT,
	})
	if !ch.Available("local-node") || ch.Available("remote-node") {
		t.Fatalf("unexpected Available() results")
	}

	// Anti-lockout rejections.
	badReqs := []EnforceRequest{
		{Op: EnforceApply, ID: "enf_000000000001", Kind: ActionBlockSource, Src: "127.0.0.1", Expires: now.Add(time.Hour)},
		{Op: EnforceApply, ID: "enf_000000000002", Kind: ActionBlockSource, Src: "198.51.100.50", Expires: now.Add(time.Hour)},
		{Op: EnforceApply, ID: "enf_000000000003", Kind: ActionRateLimitPort, Proto: "tcp", Port: 2222, RatePerSec: 10, Burst: 20, Expires: now.Add(time.Hour)},
		{Op: EnforceApply, ID: "enf_000000000004", Kind: ActionBlockSource, Src: "203.0.113.5", Expires: now.Add(200 * time.Hour)},
	}
	for _, r := range badReqs {
		if _, err := ch.Enforce(ctx, "local-node", r); err == nil {
			t.Fatalf("expected guard rejection for %+v", r)
		}
	}

	// Valid block_source + rate_limit_port.
	rc, err := ch.Enforce(ctx, "local-node", EnforceRequest{
		Op: EnforceApply, ID: "enf_111111111111", Kind: ActionBlockSource,
		Src: "203.0.113.44", Expires: now.Add(24 * time.Hour),
	})
	if err != nil || !rc.OK() || rc.Backend != "nftables" || rc.Rules != 4 {
		t.Fatalf("apply block_source: rc=%+v err=%v", rc, err)
	}
	rc2, err := ch.Enforce(ctx, "local-node", EnforceRequest{
		Op: EnforceApply, ID: "enf_222222222222", Kind: ActionRateLimitPort,
		Proto: "tcp", Port: 8080, RatePerSec: 25, Burst: 50, Expires: now.Add(12 * time.Hour),
	})
	if err != nil || !rc2.OK() || rc2.Rules != 12 {
		t.Fatalf("apply rate_limit_port: rc=%+v err=%v", rc2, err)
	}

	// Inspect returns both active rules.
	insp, err := ch.Enforce(ctx, "local-node", EnforceRequest{Op: EnforceInspect})
	if err != nil || !insp.OK() || len(insp.InspectRules) != 2 {
		t.Fatalf("inspect: rc=%+v err=%v", insp, err)
	}

	// Rollback one rule leaves the other intact.
	rb, err := ch.Enforce(ctx, "local-node", EnforceRequest{Op: EnforceRollback, ID: "enf_111111111111"})
	if err != nil || !rb.OK() || rb.Rules != 8 {
		t.Fatalf("rollback: rc=%+v err=%v", rb, err)
	}

	// Off deletes table inet kyuu.
	off, err := ch.Enforce(ctx, "local-node", EnforceRequest{Op: EnforceOff})
	if err != nil || !off.OK() {
		t.Fatalf("off: rc=%+v err=%v", off, err)
	}
}

func TestLocalHostChannelPFAtomicAndRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	runner := NewRecordingCommandRunner()

	ch := NewLocalHostChannel(LocalHostChannelConfig{
		TargetIDs: []string{"mac-host"},
		Backend:   "pf",
		SSHPort:   22,
		Runner:    runner,
		Clock:     func() time.Time { return now },
		PFctlBin:  "/sbin/pfctl",
	})

	rc, err := ch.Enforce(ctx, "mac-host", EnforceRequest{
		Op: EnforceApply, ID: "enf_aaaaaaaaaaaa", Kind: ActionBlockSource,
		Src: "203.0.113.77", Expires: now.Add(time.Hour),
	})
	if err != nil || !rc.OK() || rc.Backend != "pf" || rc.Rules != 2 {
		t.Fatalf("pf apply: rc=%+v err=%v", rc, err)
	}
	foundValidate := false
	for _, c := range runner.Commands() {
		if c.Binary == "/sbin/pfctl" && len(c.Args) > 0 && c.Args[0] == "-n" && strings.Contains(c.Stdin, "203.0.113.77") {
			foundValidate = true
		}
	}
	if !foundValidate {
		t.Fatalf("expected pfctl -n syntax check before commit")
	}

	// Simulate commit error -> snapshot restore attempted.
	commits := 0
	runner.StdinStub = func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
		if len(args) >= 3 && args[2] == "-sr" {
			return []byte("block drop in quick from 203.0.113.77 to any\n"), nil
		}
		if len(args) >= 4 && args[0] == "-a" && args[2] == "-f" {
			commits++
			if commits == 1 {
				return []byte("pfctl commit error"), errors.New("exit 1")
			}
		}
		return nil, nil
	}
	if _, err := ch.Enforce(ctx, "mac-host", EnforceRequest{
		Op: EnforceApply, ID: "enf_bbbbbbbbbbbb", Kind: ActionRateLimitPort,
		Proto: "tcp", Port: 443, RatePerSec: 30, Burst: 60, Expires: now.Add(time.Hour),
	}); err == nil {
		t.Fatalf("expected pf commit error")
	}
	if commits != 2 {
		t.Fatalf("expected snapshot restore after pf commit failure, got %d commits", commits)
	}
}

func TestMultiHostChannelRouting(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	local := NewLocalHostChannel(LocalHostChannelConfig{
		TargetIDs: []string{"local-a"},
		Backend:   "nftables",
		Runner:    NewRecordingCommandRunner(),
		Clock:     func() time.Time { return now },
	})
	other := NewLocalHostChannel(LocalHostChannelConfig{
		TargetIDs: []string{"local-b"},
		Backend:   "pf",
		Runner:    NewRecordingCommandRunner(),
		Clock:     func() time.Time { return now },
	})
	multi := &MultiHostChannel{Channels: []HostChannel{local, other}}
	if !multi.Available("local-a") || !multi.Available("local-b") || multi.Available("unknown") {
		t.Fatalf("unexpected MultiHostChannel.Available")
	}
	rcA, err := multi.Enforce(ctx, "local-a", EnforceRequest{Op: EnforceInspect})
	if err != nil || rcA.Backend != "nftables" {
		t.Fatalf("route local-a: rc=%+v err=%v", rcA, err)
	}
	rcB, err := multi.Enforce(ctx, "local-b", EnforceRequest{Op: EnforceInspect})
	if err != nil || rcB.Backend != "pf" {
		t.Fatalf("route local-b: rc=%+v err=%v", rcB, err)
	}
}

func TestLocalHostChannelVerifierSecurityAndRollbackRegressions(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	t.Run("AllowCIDRs automatically merged into Policy.ProtectedCIDRs and IPv4-embedded IPv6 blocked", func(t *testing.T) {
		ch := NewLocalHostChannel(LocalHostChannelConfig{
			TargetIDs:  []string{"local-node"},
			Backend:    "nftables",
			AllowCIDRs: []string{"198.51.100.0/24"},
			Runner:     NewRecordingCommandRunner(),
			Clock:      func() time.Time { return now },
		})
		for _, src := range []string{"198.51.100.42", "198.51.100.0/25", "::fffe:0:0/95", "64:ff9b::/96"} {
			if _, err := ch.Enforce(ctx, "local-node", EnforceRequest{
				Op: EnforceApply, ID: "enf_000000000099", Kind: ActionBlockSource,
				Src: src, Expires: now.Add(time.Hour),
			}); !errors.Is(err, ErrSafetyGuardBlocked) {
				t.Fatalf("expected ErrSafetyGuardBlocked for %q, got %v", src, err)
			}
		}
	})

	t.Run("iptables rollback restores both IPv4 and IPv6 snapshots without --noflush", func(t *testing.T) {
		runner := NewRecordingCommandRunner()
		runner.StdinStub = func(_ context.Context, _ []byte, binary string, args ...string) ([]byte, error) {
			switch binary {
			case "/sbin/iptables-save":
				return []byte("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"), nil
			case "/sbin/ip6tables-save":
				return []byte("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"), nil
			case BinIP6Tables:
				for _, a := range args {
					if a == "2001:db8::5" {
						return []byte("ip6tables apply error"), errors.New("exit 1")
					}
				}
			}
			return nil, nil
		}
		ch := NewLocalHostChannel(LocalHostChannelConfig{
			TargetIDs:           []string{"linux-host"},
			Backend:             "iptables",
			Runner:              runner,
			Clock:               func() time.Time { return now },
			IPTablesBin:         BinIPTables,
			IP6TablesBin:        BinIP6Tables,
			IPTablesSaveBin:     "/sbin/iptables-save",
			IPTablesRestoreBin:  "/sbin/iptables-restore",
			IP6TablesSaveBin:    "/sbin/ip6tables-save",
			IP6TablesRestoreBin: "/sbin/ip6tables-restore",
		})
		if _, err := ch.Enforce(ctx, "linux-host", EnforceRequest{
			Op: EnforceApply, ID: "enf_1234567890ef", Kind: ActionBlockSource,
			Src: "2001:db8::5", Expires: now.Add(time.Hour),
		}); err == nil {
			t.Fatalf("expected iptables apply error")
		}
		var sawV4Restore, sawV6Restore bool
		for _, c := range runner.Commands() {
			if c.Binary == "/sbin/iptables-restore" {
				sawV4Restore = true
				for _, a := range c.Args {
					if a == "--noflush" {
						t.Fatalf("iptables-restore must NOT pass --noflush (would duplicate rules): %+v", c)
					}
				}
			}
			if c.Binary == "/sbin/ip6tables-restore" {
				sawV6Restore = true
				for _, a := range c.Args {
					if a == "--noflush" {
						t.Fatalf("ip6tables-restore must NOT pass --noflush: %+v", c)
					}
				}
			}
		}
		if !sawV4Restore || !sawV6Restore {
			t.Fatalf("expected both iptables-restore and ip6tables-restore on failure: v4=%v v6=%v", sawV4Restore, sawV6Restore)
		}
	})

	t.Run("PF rule ordering, SSH port deduplication, UDP rejection, and allow/SSH validation", func(t *testing.T) {
		active := map[string]EnforceRequest{
			"enf_111122223333": {
				Op: EnforceApply, ID: "enf_111122223333", Kind: ActionRateLimitPort,
				Proto: "tcp", Port: 8443, RatePerSec: 15, Burst: 30,
				Allow: []string{"198.51.100.0/24"}, Expires: now.Add(time.Hour),
			},
		}
		script, count, err := RenderPFAnchorRuleset(active, 22, "198.51.100.5", nil, now)
		if err != nil || count != 3 {
			t.Fatalf("RenderPFAnchorRuleset: count=%d err=%v\n%s", count, err, script)
		}
		// Must deduplicate { 22, 22 } -> port 22.
		if strings.Contains(script, "{ 22, 22 }") || !strings.Contains(script, "port 22 ") {
			t.Fatalf("expected deduplicated port 22 in PF script:\n%s", script)
		}
		// Rule ordering: allow pass -> block drop <overload> -> pass ... overload.
		allowIdx := strings.Index(script, "pass in quick proto tcp from { ")
		blockIdx := strings.Index(script, "block drop in quick from <kyuu_rl_111122223333>")
		overloadIdx := strings.Index(script, "max-src-conn-rate 15/1, overload <kyuu_rl_111122223333>")
		if allowIdx < 0 || blockIdx < 0 || overloadIdx < 0 || allowIdx >= blockIdx || blockIdx >= overloadIdx {
			t.Fatalf("invalid PF rate_limit_port rule order (allow=%d block=%d overload=%d):\n%s",
				allowIdx, blockIdx, overloadIdx, script)
		}

		// UDP rate_limit_port must be rejected on PF (max-src-conn-rate is TCP-only).
		udpActive := map[string]EnforceRequest{
			"enf_111122224444": {
				Op: EnforceApply, ID: "enf_111122224444", Kind: ActionRateLimitPort,
				Proto: "udp", Port: 5353, RatePerSec: 10, Burst: 20, Expires: now.Add(time.Hour),
			},
		}
		if _, _, err := RenderPFAnchorRuleset(udpActive, 22, "", nil, now); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for UDP rate_limit_port on PF, got %v", err)
		}

		// Malformed sshClientIP and extraAllow entries must be rejected (no PF injection).
		if _, _, err := RenderPFAnchorRuleset(active, 22, "1.2.3.4\npass all", nil, now); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for injected sshClientIP, got %v", err)
		}
		if _, _, err := RenderPFAnchorRuleset(active, 22, "", []string{"1.2.3.4} pass all {"}, now); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for injected allow CIDR, got %v", err)
		}
	})

	t.Run("mixed-backend off clears both nftables and iptables when Backend is empty", func(t *testing.T) {
		runner := NewRecordingCommandRunner()
		ch := NewLocalHostChannel(LocalHostChannelConfig{
			TargetIDs:    []string{"linux-mixed"},
			Backend:      "nftables",
			Runner:       runner,
			Clock:        func() time.Time { return now },
			NFTBin:       BinNFT,
			IPTablesBin:  BinIPTables,
			IP6TablesBin: BinIP6Tables,
		})
		rc, err := ch.Enforce(ctx, "linux-mixed", EnforceRequest{Op: EnforceOff})
		if err != nil || !rc.OK() {
			t.Fatalf("EnforceOff mixed: rc=%+v err=%v", rc, err)
		}
		var sawNFT, sawIPT, sawIP6T bool
		for _, c := range runner.Commands() {
			if c.Binary == BinNFT && len(c.Args) >= 2 && c.Args[0] == "delete" && c.Args[1] == "table" {
				sawNFT = true
			}
			if c.Binary == BinIPTables && len(c.Args) >= 2 && c.Args[1] == "-X" {
				sawIPT = true
			}
			if c.Binary == BinIP6Tables && len(c.Args) >= 2 && c.Args[1] == "-X" {
				sawIP6T = true
			}
		}
		if !sawNFT || !sawIPT || !sawIP6T {
			t.Fatalf("emergency off must clear nftables + iptables + ip6tables on Linux: nft=%v ipt=%v ip6t=%v", sawNFT, sawIPT, sawIP6T)
		}
	})
}
