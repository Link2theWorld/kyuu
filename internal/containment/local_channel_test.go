package containment

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// channel runs the script on the server as a KYUU does that runs there.
func (s *fakeServer) channel(t *testing.T, targetID string) *LocalHostChannel {
	t.Helper()
	script, err := os.ReadFile(enforceScriptPath(t))
	if err != nil {
		t.Fatal(err)
	}
	return NewLocalHostChannel(LocalHostChannelConfig{
		TargetIDs: []string{targetID}, Script: string(script), OS: "linux",
		Clock: func() time.Time { return time.Unix(s.firewall(t).Now, 0).UTC() },
		Run: func(ctx context.Context, stdin string, argv ...string) (string, error) {
			cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "KYUU_ENFORCE_TEST_BIN=" + s.dir, "FAKE_DIR=" + s.dir, "FAKE_FAULT=" + s.fault}
			cmd.Stdin = strings.NewReader(stdin)
			var stdout bytes.Buffer
			cmd.Stdout = &stdout
			err := cmd.Run()
			return stdout.String(), err
		},
	})
}

// localHarness returns a harness whose server web-1 is s, and restart, which stands for a new KYUU process.
func localHarness(t *testing.T, s *fakeServer) (h *enforceHarness, restart func()) {
	h = newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.now = time.Unix(s.firewall(t).Now, 0).UTC()
	restart = func() {
		h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
		h.e.cfg.Host = &MultiHostChannel{Channels: []HostChannel{s.channel(t, "web-1")}}
	}
	restart()
	return h, restart
}

// Two processes of KYUU, or one before and after a restart, change the rules of the same machine.
func TestLocalRulesOfTwoProcesses(t *testing.T) {
	const first, second, third = "203.0.113.7", "203.0.113.8", "203.0.113.9"
	onFirewalls(t, func(t *testing.T, s *fakeServer, _ string) {
		h, restart := localHarness(t, s)
		one := h.process(blockCand("web-1", first, true, false)).Outcomes[0].Record
		restart()
		two := h.process(blockCand("web-1", second, true, false)).Outcomes[0].Record
		if got := kyuuRules(t, s); got[one.ID] == 0 || got[two.ID] == 0 {
			t.Fatalf("after a restart and a second block: %v", got)
		}
		running := h.e
		restart()
		if _, err := h.e.Rollback(context.Background(), one.ID, "tester", ""); err != nil {
			t.Fatal(err)
		}
		// The process that runs must not bring back what another one undid.
		rep, err := running.Process(context.Background(), []Candidate{blockCand("web-1", third, true, false)})
		if err != nil || len(rep.Outcomes) != 1 {
			t.Fatalf("%+v, %v", rep, err)
		}
		if got := kyuuRules(t, s); got[one.ID] != 0 || got[two.ID] == 0 || got[rep.Outcomes[0].Record.ID] == 0 {
			t.Fatalf("after an undo by another process: %v", got)
		}
	})
}

// An egress block is on iptables while the other rules are on nftables.
func TestLocalRulesOnTwoFirewalls(t *testing.T) {
	shell := enforceShells(t)[0]
	s := newFakeServer(t, shell, false, "nft", "iptables", "ip6tables")
	h, restart := localHarness(t, s)
	queued := h.process(oobCand("web-1", "interactsh", []string{"oob.example.com"}, nil, core.RiskCritical, true)).Outcomes[0].Record
	egress, err := h.e.Approve(context.Background(), queued.ID, "tester", "cli")
	if err != nil {
		t.Fatal(err)
	}
	restart()
	block := h.process(blockCand("web-1", "203.0.113.7", true, false)).Outcomes[0].Record
	if len(s.rules(t, "iptables KYUU-OUT")) == 0 || len(s.rules(t, "inet kyuu prerouting")) != 1 {
		t.Fatalf("rules %v", kyuuRules(t, s))
	}
	if rep, err := h.e.Off(context.Background(), "tester"); err != nil || len(rep.Errors) > 0 {
		t.Fatalf("off: %+v %v", rep, err)
	}
	if got := kyuuRules(t, s); len(got) != 0 {
		t.Fatalf("%s and %s, left after off: %v", egress.ID, block.ID, got)
	}
}

func TestLocalChannelAnswers(t *testing.T) {
	ctx := context.Background()
	shell := enforceShells(t)[0]
	s := newFakeServer(t, shell, false, "nft")
	ch := s.channel(t, "web-1")
	if ch.Available("web-2") || !ch.Available("web-1") {
		t.Fatal("the channel serves only the machine KYUU runs on")
	}
	block := blockReq("enf_00000000000a", "203.0.113.7", s.expires(t, time.Hour))
	if _, err := ch.Enforce(ctx, "web-2", block); err == nil {
		t.Fatal("a rule for another server was accepted")
	}
	late := block
	late.Expires = s.expires(t, -time.Hour)
	if _, err := ch.Enforce(ctx, "web-1", late); err == nil {
		t.Fatal("a rule that has ended was accepted")
	}
	if rc, err := ch.Enforce(ctx, "web-1", block); err != nil || !rc.OK() || rc.Rules != 2 {
		t.Fatalf("%+v %v", rc, err)
	}
	s.fault = "fail:nft -f -"
	if rc, err := ch.Enforce(ctx, "web-1", EnforceRequest{Op: EnforceRollback, ID: block.ID}); err == nil || rc.Error != "rules_left" ||
		!strings.Contains(err.Error(), "rules are left in the firewall") || !strings.Contains(err.Error(), "nftables,prerouting,1") {
		t.Fatalf("%+v %v", rc, err)
	}
	egress := EnforceRequest{Op: EnforceApply, ID: "enf_00000000000b", Kind: ActionBlockOOBEgress, Domains: []string{"oob.example.com"}, Expires: block.Expires}
	if _, err := ch.Enforce(ctx, "web-1", egress); err == nil || !strings.Contains(err.Error(), "no iptables") {
		t.Fatalf("%v", err)
	}
	broken := NewLocalHostChannel(LocalHostChannelConfig{TargetIDs: []string{"web-1"}, OS: "linux", Script: "exit 3", Clock: ch.cfg.Clock})
	if _, err := broken.Enforce(ctx, "web-1", block); err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("a script that prints nothing: %v", err)
	}
}

func TestMultiHostChannelRouting(t *testing.T) {
	a, b := newSimWorld(time.Now(), "a"), newSimWorld(time.Now(), "b")
	multi := &MultiHostChannel{Channels: []HostChannel{a, b}}
	if !multi.Available("a") || !multi.Available("b") || multi.Available("c") {
		t.Fatal("unexpected MultiHostChannel.Available")
	}
	if _, err := multi.Enforce(context.Background(), "b", EnforceRequest{Op: EnforceList}); err != nil || len(a.reqs) != 0 || len(b.reqs) != 1 {
		t.Fatalf("a got %v, b got %v, %v", a.reqs, b.reqs, err)
	}
	if _, err := multi.Enforce(context.Background(), "c", EnforceRequest{Op: EnforceList}); err == nil {
		t.Fatal("a target without a channel was accepted")
	}
}

// fakePF is the pf of a machine. What is left out of the main ruleset has no effect, and pfctl does not say so.
type fakePF struct {
	on      bool
	main    string
	anchors map[string]string
	ignore  bool
	// fails are the commands that pfctl does not carry out: an anchor and what is asked of it.
	fails  map[string]bool
	killed []string
}

func (p *fakePF) run(_ context.Context, stdin string, argv ...string) (string, error) {
	args := strings.Join(argv[1:], " ")
	anchor := ""
	if argv[1] == "-a" {
		anchor, args = argv[2], strings.Join(argv[3:], " ")
	}
	switch {
	case p.fails[anchor+" "+args]:
		return "", errors.New("pfctl: Resource busy")
	case args == "-s info":
		return map[bool]string{true: "Status: Enabled for 3 days 01:02:03\n", false: "Status: Disabled\n"}[p.on], nil
	case args == "-s rules" && anchor == "":
		return p.main, nil
	case args == "-s rules":
		return p.anchors[anchor], nil
	case args == "-s Anchors":
		var out string
		for name := range p.anchors {
			out += "  " + name + "\n"
		}
		return out, nil
	case args == "-f -":
		if !p.ignore {
			p.anchors[anchor] = stdin
		}
		return "", nil
	case args == "-F rules":
		if !p.ignore {
			delete(p.anchors, anchor)
		}
		return "", nil
	case argv[1] == "-k":
		p.killed = append(p.killed, args)
		return "", nil
	}
	return "", fmt.Errorf("pfctl %s is not simulated", args)
}

const pfMain = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"

func TestPFFailsWhereItsRulesDoNothing(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	block := blockReq("enf_00000000000a", "203.0.113.7", now.Add(time.Hour))
	for name, tc := range map[string]struct {
		pf   fakePF
		want string
	}{
		"pf is off":                {fakePF{main: pfMain + pfLine + " all\n"}, "pf is off"},
		"nothing leads to KYUU":    {fakePF{on: true, main: pfMain}, `the line anchor "com.kyuu/*" is missing in /etc/pf.conf`},
		"the kernel holds nothing": {fakePF{on: true, main: pfMain + pfLine + " all\n", ignore: true}, "not there"},
	} {
		pf := tc.pf
		pf.anchors = map[string]string{}
		ch := NewLocalHostChannel(LocalHostChannelConfig{TargetIDs: []string{"mac"}, OS: "darwin", Run: pf.run, Clock: func() time.Time { return now }})
		if rc, err := ch.Enforce(context.Background(), "mac", block); err == nil || rc.OK() || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %+v %v, want %q", name, rc, err, tc.want)
		}
		if len(pf.anchors) != 0 {
			t.Errorf("%s: left %v", name, pf.anchors)
		}
	}
}

func TestPFChangesOneAction(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	pf := &fakePF{on: true, main: pfMain + pfLine + " all\n", anchors: map[string]string{}}
	ch := NewLocalHostChannel(LocalHostChannelConfig{TargetIDs: []string{"mac"}, OS: "darwin", Run: pf.run, Clock: func() time.Time { return now }})
	enforce := func(req EnforceRequest) EnforceReceipt {
		t.Helper()
		rc, err := ch.Enforce(ctx, "mac", req)
		if err != nil {
			t.Fatalf("%s: %v", req.Op, err)
		}
		return rc
	}
	exp := now.Add(time.Hour)
	enforce(blockReq("enf_00000000000a", "203.0.113.7", exp))
	enforce(EnforceRequest{Op: EnforceApply, ID: "enf_00000000000b", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 3000, Expires: exp})
	want := []HostAction{
		{ID: "enf_00000000000a", State: RulesInEffect, Expires: enforceTime(exp), Rules: 2},
		{ID: "enf_00000000000b", State: RulesInEffect, Expires: enforceTime(exp), Rules: 2},
	}
	list := func() []HostAction {
		rc := enforce(EnforceRequest{Op: EnforceList})
		slices.SortFunc(rc.Actions, func(a, b HostAction) int { return strings.Compare(a.ID, b.ID) })
		return rc.Actions
	}
	if got := list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("list %+v, want %+v", got, want)
	}
	if !slices.Contains(pf.killed, "-k 203.0.113.7") {
		t.Fatalf("connections of a blocked address go on: %v", pf.killed)
	}
	pf.main = pfMain
	if got := list(); got[0].State != RulesUnused {
		t.Fatalf("without the line in the main ruleset: %+v", got)
	}
	pf.main += pfLine + "\n"
	enforce(EnforceRequest{Op: EnforceRollback, ID: "enf_00000000000a"})
	if got := list(); !reflect.DeepEqual(got, want[1:]) {
		t.Fatalf("after the undo %+v, want %+v", got, want[1:])
	}
	pf.ignore = true
	if rc, err := ch.Enforce(ctx, "mac", EnforceRequest{Op: EnforceOff}); err == nil || rc.OK() || len(rc.Left) != 1 {
		t.Fatalf("off that did nothing: %+v %v", rc, err)
	}
	pf.ignore = false

	// One anchor that cannot be changed does not keep the others. What cannot be read is not taken for nothing.
	enforce(blockReq("enf_00000000000a", "203.0.113.7", exp))
	stuck := pfAnchor + "/enf_00000000000a"
	pf.fails = map[string]bool{stuck + " -F rules": true}
	if rc, err := ch.Enforce(ctx, "mac", EnforceRequest{Op: EnforceOff}); err == nil || rc.Error != "rules_left" ||
		!slices.Equal(rc.Left, []string{"pf," + stuck + ",2"}) || !strings.Contains(err.Error(), "Resource busy") || len(pf.anchors) != 1 {
		t.Fatalf("off with an anchor that does not change: %+v %v, there are %v", rc, err, pf.anchors)
	}
	pf.fails = map[string]bool{stuck + " -s rules": true}
	for _, req := range []EnforceRequest{{Op: EnforceList}, {Op: EnforceRollback, ID: "enf_00000000000a"}} {
		if rc, err := ch.Enforce(ctx, "mac", req); err == nil || rc.OK() || rc.Error != "read_failed" {
			t.Fatalf("%s of rules that cannot be read: %+v %v", req.Op, rc, err)
		}
	}
	pf.fails = nil
	enforce(EnforceRequest{Op: EnforceOff})
	if len(pf.anchors) != 0 {
		t.Fatalf("left after off: %v", pf.anchors)
	}
}

func TestPFRefuses(t *testing.T) {
	t.Setenv("SSH_CLIENT", "203.0.113.50 50022 2222")
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	pf := &fakePF{on: true, main: pfMain + pfLine + "\n", anchors: map[string]string{}}
	ch := NewLocalHostChannel(LocalHostChannelConfig{TargetIDs: []string{"mac"}, OS: "darwin", Run: pf.run, Clock: func() time.Time { return now }})
	port := func(p int) EnforceRequest {
		return EnforceRequest{Op: EnforceApply, ID: "enf_00000000000a", Kind: ActionRestrictServicePort, Proto: "tcp", Port: p, Expires: now.Add(time.Hour)}
	}
	for name, req := range map[string]EnforceRequest{
		"port 22":                port(22),
		"port of the session":    port(2222),
		"network of the session": blockReq("enf_00000000000a", "203.0.113.0/24", now.Add(time.Hour)),
		"limit":                  limitReq("enf_00000000000a", 8080, now.Add(time.Hour)),
	} {
		if rc, err := ch.Enforce(context.Background(), "mac", req); err == nil || rc.OK() {
			t.Errorf("%s: accepted, %+v", name, rc)
		}
	}
	if len(pf.anchors) != 0 {
		t.Fatalf("rules %v", pf.anchors)
	}
}
