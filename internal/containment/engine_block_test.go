package containment

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// respond lets the engine answer a finding about addr on web-1, and returns what became of the block.
func respond(t *testing.T, eng *Engine, addr string) ActionRecord {
	t.Helper()
	out, _ := eng.RespondToCriticalFindings(context.Background(), Target{ID: "web-1", Here: true}, []core.Finding{{
		RuleID: "forensics.outbound_c2_process", Module: "forensics", Severity: core.RiskCritical, Evidence: map[string]any{"remote_ip": addr},
	}})
	if out == nil || len(out.Actions) != 1 {
		t.Fatalf("outcome %+v", out)
	}
	return out.Actions[0]
}

// A block of the engine is an action of the Enforcer: no half of it stays, the next KYUU knows it, one that cannot be
// undone does not keep the others, and the kernel ends it when no KYUU runs.
func TestEngineLeavesNoBlockBehind(t *testing.T) {
	ctx := context.Background()
	addrs := []string{"203.0.113.7", "203.0.113.8", "203.0.113.9"}
	setup := func(t *testing.T) (*enforceHarness, *Engine) {
		h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
		return h, autoEngine(t, h)
	}

	t.Run("that failed", func(t *testing.T) {
		h, eng := setup(t)
		h.servers["web-1"].refuse = 1
		if a := respond(t, eng, addrs[0]); a.Status != StatusFailed || a.Error == "" || len(h.inEffect("web-1")) != 0 {
			t.Fatalf("action %+v, in effect %v", a, h.inEffect("web-1"))
		}
	})
	t.Run("whose answer got lost", func(t *testing.T) {
		h, eng := setup(t)
		h.servers["web-1"].lose = 1
		if a := respond(t, eng, addrs[0]); a.Status != StatusUnconfirmed || a.Error == "" {
			t.Fatalf("action %+v", a)
		}
		h.minute()
		if a := respond(t, eng, addrs[0]); a.Status != StatusExecuted || len(h.inEffect("web-1")) != 1 {
			t.Fatalf("after the check: %+v, in effect %v", a, h.inEffect("web-1"))
		}
	})
	t.Run("after a restart", func(t *testing.T) {
		h, eng := setup(t)
		var ids []string
		for _, a := range addrs {
			rec := respond(t, eng, a)
			if rec.Status != StatusExecuted || rec.ExpiresAt == nil || !rec.ExpiresAt.Equal(h.now.Add(24*time.Hour)) {
				t.Fatalf("action %+v", rec)
			}
			ids = append(ids, rec.EnforcementID)
		}
		h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
		if again := respond(t, autoEngine(t, h), addrs[1]); again.EnforcementID != ids[1] || len(h.inEffect("web-1")) != 3 {
			t.Fatalf("the next KYUU blocks the address again: %+v", again)
		}
		if _, err := h.e.Rollback(ctx, ids[1], "owner", ""); err != nil || h.blocks("web-1", addrs[1]) {
			t.Fatalf("rollback: %v", err)
		}
		if a := respond(t, autoEngine(t, h), addrs[1]); a.Status != StatusDrafted || !strings.Contains(a.NotRun, "rolled_back") || h.blocks("web-1", addrs[1]) {
			t.Fatalf("a person ended the block, and it came back: %+v", a)
		}
	})
	t.Run("that cannot be undone", func(t *testing.T) {
		h, eng := setup(t)
		for _, a := range addrs {
			respond(t, eng, a)
		}
		h.wait(24 * time.Hour)
		s := h.servers["web-1"]
		s.during = map[EnforceOp]func(){EnforceLogins: func() { s.refuse = 1 }} // after the rules were read
		h.minute()
		if len(s.rules) != 1 {
			t.Fatalf("%d of 3 blocks are left after one failure", len(s.rules))
		}
		h.minute()
		if len(s.rules) != 0 {
			t.Fatalf("not tried again: %d blocks", len(s.rules))
		}
	})
	t.Run("without KYUU", func(t *testing.T) {
		h, eng := setup(t)
		respond(t, eng, addrs[0])
		h.wait(24 * time.Hour)
		if h.blocks("web-1", addrs[0]) {
			t.Fatal("still blocked after its lifetime")
		}
	})
}

// What nobody could undo, or somebody stopped, is a draft with the reason.
func TestEngineDraftsWhatItMayNotBlock(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	if a := respond(t, autoEngine(t, nil), "203.0.113.7"); a.Status != StatusDrafted || !strings.Contains(a.NotRun, "kyuu.yaml") {
		t.Errorf("without records: %+v", a)
	}
	shared := respond(t, autoEngine(t, h), "203.0.113.130") // a crawler range
	if shared.Status != StatusDrafted || !strings.Contains(shared.NotRun, "kyuu enforce approve "+shared.EnforcementID) {
		t.Errorf("one that asks: %+v", shared)
	}
	if _, err := h.e.Off(context.Background(), "owner"); err != nil {
		t.Fatal(err)
	}
	if a := respond(t, autoEngine(t, h), "203.0.113.7"); a.Status != StatusDrafted || h.blocks("web-1", "203.0.113.7") {
		t.Errorf("after the emergency stop: %+v", a)
	}
}

// bundle runs contain.sh or rollback.sh for specs on a server that has the tools of the test.
func (s *fakeServer) bundle(t *testing.T, script string, specs ...ActionSpec) (output string, status int) {
	t.Helper()
	p := DefaultPolicy()
	p.HostIPs = nil
	b, err := RenderEmergencyBundle(filepath.Join(s.dir, "bundle"), p, specs, BundleMeta{IncidentID: "inc_1"})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(s.shell, filepath.Join(b.Dir, script))
	cmd.Env = []string{"PATH=" + s.dir + ":/usr/bin:/bin", "FAKE_DIR=" + s.dir, "FAKE_FAULT=" + s.fault}
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

func TestContainScriptBlocksForAWhile(t *testing.T) {
	const other = "-s 203.0.113.7 -j ACCEPT"
	chains := []string{"INPUT", "OUTPUT", "FORWARD"}
	for _, tc := range []struct{ tool, addr string }{{"iptables", "203.0.113.7"}, {"ip6tables", "2001:db8::7"}} {
		t.Run(tc.tool, func(t *testing.T) {
			s := newFakeServer(t, enforceShells(t)[0], false, "iptables", "ip6tables")
			s.edit(t, func(fw *fakeFirewall) {
				in := named(fw.Chains[tc.tool], "INPUT", chainName)
				in.Rules = append(in.Rules, fakeRule{Text: other})
			})
			spec := BlockIPSpec{IP: tc.addr, TTL: 2 * time.Hour}
			count := func() (n int) {
				t.Helper()
				for _, c := range chains {
					for _, r := range s.rules(t, tc.tool+" "+c) {
						if r == other {
							continue
						}
						if n++; !strings.Contains(r, tc.addr) || !strings.Contains(r, "--datestop "+s.expires(t, spec.TTL).Format("2006-01-02T15:04:05")) {
							t.Errorf("rule without the address or its expiry: %s", r)
						}
					}
				}
				if in := s.rules(t, tc.tool+" INPUT"); !slices.Contains(in, other) {
					t.Errorf("a rule that is not of KYUU is gone: %q", in)
				}
				return n
			}
			for range 2 { // the second run replaces the rules
				if out, status := s.bundle(t, "contain.sh", spec); status != 0 || count() != 4 {
					t.Fatalf("status %d, %d rules:\n%s", status, count(), out)
				}
			}
			if out, status := s.bundle(t, "rollback.sh", spec); status != 0 || count() != 0 {
				t.Fatalf("after rollback.sh: status %d, %d rules:\n%s", status, count(), out)
			}

			s.fault = "fail:" + tc.tool + " -w -I OUTPUT"
			if out, status := s.bundle(t, "contain.sh", spec); status != 1 || count() != 0 || !strings.Contains(out, "Not done: block IP "+tc.addr) {
				t.Fatalf("a block that fails half way: status %d, %d rules:\n%s", status, count(), out)
			}
			s.fault = ""
			s.bundle(t, "contain.sh", spec)
			s.fault = "fail:" + tc.tool + " -w -D"
			if out, status := s.bundle(t, "rollback.sh", spec); status != 1 || !strings.Contains(out, "Not done: undo: block IP") {
				t.Fatalf("rollback.sh that cannot remove a rule: status %d:\n%s", status, out)
			}
		})
	}
}

// A step that fails says so and does not keep the others from being done or undone.
func TestScriptsGoOnAfterAFailure(t *testing.T) {
	s := newFakeServer(t, enforceShells(t)[0], false, "iptables", "ip6tables")
	docker := `#!/bin/sh
echo "$1 $2" >> "$FAKE_DIR/docker.log"
[ "$1" != inspect ] || echo true
[ "$1" = inspect ]
`
	if err := os.WriteFile(filepath.Join(s.dir, "docker"), []byte(docker), 0o700); err != nil {
		t.Fatal(err)
	}
	specs := []ActionSpec{
		BlockIPSpec{IP: "203.0.113.7", TTL: time.Hour},
		ContainerActionSpec{ContainerID: "webapp-1", Operation: ContainerOpPause},
		BlockIPSpec{IP: "203.0.113.8", TTL: time.Hour},
	}
	out, status := s.bundle(t, "contain.sh", specs...)
	if in := s.rules(t, "iptables INPUT"); status != 1 || len(in) != 2 || !strings.Contains(out, "Not done: pause container webapp-1") {
		t.Fatalf("contain.sh: status %d, rules %q:\n%s", status, in, out)
	}
	out, status = s.bundle(t, "rollback.sh", specs...)
	if in := s.rules(t, "iptables INPUT"); status != 1 || len(in) != 0 || !strings.Contains(out, "Not done: undo: pause container webapp-1") {
		t.Fatalf("rollback.sh: status %d, rules %q:\n%s", status, in, out)
	}
}

// Docker forgets the names and the fixed address of a container in a network that it left, and the other containers
// find it by these.
func TestScriptsPutAContainerBack(t *testing.T) {
	s := newFakeServer(t, enforceShells(t)[0], false)
	docker := `#!/bin/sh
echo "$*" >> "$FAKE_DIR/docker.log"
case "$*" in
*Aliases*) printf '%s\n' '--alias db --ip 192.0.2.9 app_default' '--alias back back_net' '' ;;
inspect*) cat "$FAKE_DIR/networks" ;;
"network disconnect"*) sed -i.bak "s/\"$3\":{},*//" "$FAKE_DIR/networks" ;;
esac
`
	if err := os.WriteFile(filepath.Join(s.dir, "docker"), []byte(docker), 0o700); err != nil {
		t.Fatal(err)
	}
	networks, log := filepath.Join(s.dir, "networks"), filepath.Join(s.dir, "docker.log")
	if err := os.WriteFile(networks, []byte(`{"app_default":{},"back_net":{}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := ContainerActionSpec{ContainerID: "webapp-1", Operation: ContainerOpNetworkDisconnect}
	for range 2 { // the second run finds the container cut off, and keeps the note
		if out, status := s.bundle(t, "contain.sh", spec); status != 0 || content(t, networks) != "{}\n" {
			t.Fatalf("status %d, networks %s:\n%s", status, content(t, networks), out)
		}
	}
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if out, status := s.bundle(t, "rollback.sh", spec); status != 0 {
		t.Fatalf("status %d:\n%s", status, out)
	}
	for _, want := range []string{"network connect --alias db --ip 192.0.2.9 app_default webapp-1", "network connect --alias back back_net webapp-1"} {
		if !strings.Contains(content(t, log), want+"\n") {
			t.Errorf("not run: %s\n%s", want, content(t, log))
		}
	}
}
