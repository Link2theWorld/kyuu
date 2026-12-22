package containment

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// localKernel records the nftables ruleset and the iptables rules a LocalHostChannel puts in place.
type localKernel struct {
	nft        string
	ipt        map[string]int
	noMetaTime bool
}

func (k *localKernel) channel(backend string, clock func() time.Time) *LocalHostChannel {
	r := NewRecordingCommandRunner()
	r.StdinStub = func(_ context.Context, stdin []byte, bin string, args ...string) ([]byte, error) {
		if k.noMetaTime && strings.Contains(string(stdin), "meta time") {
			return []byte("syntax error, unexpected string"), errors.New("exit status 1")
		}
		if len(args) == 0 { // iptables-save
			return nil, nil
		}
		if args[0] == "-f" {
			k.nft = string(stdin)
		}
		if strings.HasSuffix(bin, "tables") && len(args) > 3 && strings.HasPrefix(args[2], "KYUU") {
			switch args[1] {
			case "-A":
				k.ipt[bin+" "+args[2]+" "+strings.Join(args[3:], " ")]++
			case "-I":
				k.ipt[bin+" "+args[2]+" "+strings.Join(args[4:], " ")]++
			case "-D":
				key := bin + " " + args[2] + " " + strings.Join(args[3:], " ")
				if k.ipt[key]--; k.ipt[key] <= 0 {
					delete(k.ipt, key)
				}
			}
		}
		return nil, nil
	}
	// Name every binary, so that the tests do not depend on what is installed.
	return NewLocalHostChannel(LocalHostChannelConfig{
		TargetIDs: []string{"web-1"}, Backend: backend, Runner: r, Clock: clock,
		NFTBin: BinNFT, IPTablesBin: BinIPTables, IP6TablesBin: BinIP6Tables,
		IPTablesSaveBin: "/sbin/iptables-save", IPTablesRestoreBin: "/sbin/iptables-restore",
	})
}

func (k *localKernel) iptRules(text string) int {
	n := 0
	for rule, c := range k.ipt {
		if strings.Contains(rule, text) {
			n += c
		}
	}
	return n
}

// localHarness returns a harness whose host channel is backend, and restart, which stands for a new KYUU process.
func localHarness(t *testing.T, backend string) (h *enforceHarness, k *localKernel, restart func()) {
	h = newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	k = &localKernel{ipt: map[string]int{}}
	restart = func() {
		h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
		h.e.cfg.Host = &MultiHostChannel{Channels: []HostChannel{k.channel(backend, func() time.Time { return h.now })}}
	}
	restart()
	return h, k, restart
}

func TestLocalRulesOutliveARestart(t *testing.T) {
	const first, second, third = "203.0.113.7", "203.0.113.8", "203.0.113.9"
	for _, backend := range []string{"nftables", "iptables"} {
		t.Run(backend, func(t *testing.T) {
			h, k, restart := localHarness(t, backend)
			blocked := func(src string) bool {
				return strings.Contains(k.nft, "saddr "+src+" drop") || k.iptRules("-s "+src) > 0
			}
			one := h.process(blockCand("web-1", first, true, false)).Outcomes[0].Record
			restart()
			h.process(blockCand("web-1", second, true, false))
			if !blocked(first) || !blocked(second) {
				t.Fatalf("after a restart and a second block: %s blocked = %v, %s blocked = %v", first, blocked(first), second, blocked(second))
			}

			restart()
			if _, err := h.e.Rollback(context.Background(), one.ID, "tester"); err != nil {
				t.Fatal(err)
			}
			if blocked(first) || !blocked(second) {
				t.Fatalf("after rolling back %s: blocked = %v, %s blocked = %v", first, blocked(first), second, blocked(second))
			}

			// A running KYUU must not bring back what another process rolled back.
			running := h.e
			restart()
			for _, rec := range h.store.recs {
				if rec.Subject == second {
					if _, err := h.e.Rollback(context.Background(), rec.ID, "tester"); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := running.Process(context.Background(), []Candidate{blockCand("web-1", third, true, false)}); err != nil {
				t.Fatal(err)
			}
			if blocked(second) || !blocked(third) {
				t.Errorf("%s blocked = %v, %s blocked = %v", second, blocked(second), third, blocked(third))
			}
		})
	}
}

// An egress block is on iptables while the other rules are on nftables.
func TestLocalRulesOnTwoBackends(t *testing.T) {
	h, k, restart := localHarness(t, "nftables")
	queued := h.process(oobCand("web-1", "interactsh", []string{"oast.fun"}, nil, core.RiskCritical, true)).Outcomes[0].Record
	egress, err := h.e.Approve(context.Background(), queued.ID, "tester", "cli")
	if err != nil || k.iptRules(egress.ID) == 0 {
		t.Fatalf("egress block = %s, %v; %v", egress.Status, err, k.ipt)
	}
	for _, src := range []string{"203.0.113.7", "203.0.113.8"} {
		if out := h.process(blockCand("web-1", src, true, false)).Outcomes[0]; out.Event != EventExecuted || !strings.Contains(k.nft, src) {
			t.Fatalf("block %s = %s (%s)\n%s", src, out.Event, out.Record.Error, k.nft)
		}
		restart()
	}
	if strings.Contains(k.nft, egress.ID) || k.iptRules("203.0.113.") != 0 {
		t.Errorf("a rule is on the wrong backend\n%s\n%v", k.nft, k.ipt)
	}
}

func TestLocalRulesExpireWithoutKYUU(t *testing.T) {
	h, k, restart := localHarness(t, "nftables")
	rec := h.process(blockCand("web-1", "203.0.113.7", true, false)).Outcomes[0].Record
	if rec.ExpiresAt == nil || rec.ExpiresAt.Unix() != 1796889600 {
		t.Fatalf("expires = %v", rec.ExpiresAt)
	}
	for _, line := range strings.Split(k.nft, "\n") {
		if strings.Contains(line, rec.ID) && !strings.HasPrefix(strings.TrimSpace(line), "meta time < 1796889600 ") {
			t.Errorf("rule without an expiry: %s", line)
		}
		if strings.Contains(line, "kyuu-ssh") && strings.Contains(line, "meta time") {
			t.Errorf("the SSH rule expires: %s", line)
		}
	}

	// An nft without "meta time" still gets the rules.
	k.noMetaTime = true
	restart()
	if out := h.process(blockCand("web-1", "203.0.113.8", true, false)).Outcomes[0]; out.Event != EventExecuted {
		t.Fatalf("block on an old nft = %s (%s)", out.Event, out.Record.Error)
	}
	if strings.Contains(k.nft, "meta time") || !strings.Contains(k.nft, "203.0.113.7") || !strings.Contains(k.nft, "203.0.113.8") {
		t.Errorf("ruleset on an old nft:\n%s", k.nft)
	}
}

func TestLocalIPTablesRenewalReplacesTheRule(t *testing.T) {
	h, k, restart := localHarness(t, "iptables")
	cand := portCand("web-1", "ollama", 11434, core.RiskCritical, true)
	rec := h.process(cand).Outcomes[0].Record
	before := k.iptRules(rec.ID)
	h.now = h.now.Add(13 * time.Hour)
	restart()
	if out := h.process(cand).Outcomes; len(out) != 1 || out[0].Event != EventRenewed {
		t.Fatalf("renewal = %+v", out)
	}
	if got := k.iptRules(rec.ID); before == 0 || got != before {
		t.Errorf("%d rules after the renewal, want %d", got, before)
	}
	if _, err := h.e.Rollback(context.Background(), rec.ID, "tester"); err != nil {
		t.Fatal(err)
	}
	if got := k.iptRules(rec.ID); got != 0 {
		t.Errorf("%d rules after the rollback: %v", got, k.ipt)
	}
}

func TestApprovalKeepsTheRequestedLifetime(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	for _, tc := range []struct{ ttl, want time.Duration }{{20 * time.Minute, 20 * time.Minute}, {0, 24 * time.Hour}} {
		cand := blockCand("web-1", "203.0.113.7", false, false)
		out, err := h.e.ProcessDirect(context.Background(), cand, tc.ttl, "tester", "", false)
		if err != nil || out.Event != EventQueued {
			t.Fatalf("ProcessDirect = %s, %v", out.Event, err)
		}
		h.now = h.now.Add(time.Hour)
		rec, err := h.e.Approve(context.Background(), out.Record.ID, "tester", "cli")
		if err != nil {
			t.Fatal(err)
		}
		if got := rec.ExpiresAt.Sub(h.now); got != tc.want {
			t.Errorf("asked for %s: lifetime after approval = %s, want %s", tc.ttl, got, tc.want)
		}
	}
}
