package containment

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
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
	// states and connected are what pfctl and netstat list, and enders the processes that end rules.
	states, connected string
	enders            []pfEnds
	// fails are the commands that pfctl does not carry out: an anchor and what is asked of it.
	fails  map[string]bool
	killed []string
}

// pfEnds is what the process that ends rules is told: the anchor, the mark, the time and the sources that go before.
type pfEnds struct{ anchor, mark, at, early string }

func (p *fakePF) run(_ context.Context, stdin string, argv ...string) (string, error) {
	switch argv[0] {
	case "/bin/sh":
		p.enders = append(p.enders, pfEnds{argv[4], argv[5], argv[6], stdin})
		return "", nil
	case "/usr/sbin/netstat":
		return p.connected, nil
	}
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
		_, rules, _ := strings.Cut(p.anchors[anchor], "\n")
		return rules, nil
	case args == "-t list -T show":
		_, table, _ := strings.Cut(p.anchors[anchor], "{")
		table, _, _ = strings.Cut(table, "}")
		return strings.ReplaceAll(table, ",", "\n"), nil
	case args == "-s states":
		return p.states, nil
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
		{ID: "enf_00000000000b", State: RulesInEffect, Expires: enforceTime(exp), Rules: 1},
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

// macWith returns the channel of a Mac with pf, and what its pf holds.
func macWith(now *time.Time, target string) (*LocalHostChannel, *fakePF) {
	pf := &fakePF{on: true, main: pfMain + pfLine + " all\n", anchors: map[string]string{}}
	return NewLocalHostChannel(LocalHostChannelConfig{TargetIDs: []string{target}, OS: "darwin", Run: pf.run, Clock: func() time.Time { return *now }}), pf
}

func TestPFBlocksAList(t *testing.T) {
	t.Setenv("SSH_CLIENT", "198.51.100.50 50022 2222")
	ctx, now := context.Background(), time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ch, pf := macWith(&now, "mac")
	pf.connected = "tcp4 0 0 192.0.2.1.22 198.51.100.60.50000 ESTABLISHED\n" +
		"tcp6 0 0 2001:db8:1::1.2222 2001:db8:60::7.50000 ESTABLISHED\n" +
		"tcp4 0 0 192.0.2.1.443 203.0.113.7.50000 ESTABLISHED\ntcp4 0 0 *.22 *.* LISTEN\n"
	pf.states = "ALL tcp 192.0.2.1:443 <- 203.0.113.7:50000       ESTABLISHED:ESTABLISHED\n" +
		"ALL tcp 192.0.2.1:22 <- 198.51.100.60:50000       ESTABLISHED:ESTABLISHED\n" +
		"ALL tcp 2001:db8:1::1[443] <- 2001:db8:9::1234[50000]       ESTABLISHED:ESTABLISHED\n"
	until := now.Add(time.Hour)
	req := EnforceRequest{
		Op: EnforceApply, ID: "enf_00000000000a", Kind: ActionBlockSources, Expires: until, Life: 30 * time.Minute,
		Allow: []string{"198.51.100.128/25"}, Owners: []string{"198.51.100.9", "2001:db8:70::7"},
		Sources: []SourceBlock{{"203.0.113.7", until}, {"203.0.113.8", now.Add(10 * time.Minute)}, {"2001:db8:9::/64", until}, {"203.0.113.9", time.Time{}}},
	}
	want := []string{"2001:db8:9::/64", "203.0.113.7", "203.0.113.8"}
	spared := map[string]string{
		"198.51.100.50": "ssh", "198.51.100.60": "ssh", "2001:db8:60::/64": "ssh", "198.51.100.200": "allowed", "192.168.1.7": "allowed",
		"198.51.100.9": "owner", "2001:db8:70::/64": "owner", "127.0.0.1": "protected", "fe80::/64": "protected",
	}
	for source := range spared {
		req.Sources = append(req.Sources, SourceBlock{source, until})
	}
	rc, err := ch.Enforce(ctx, "mac", req)
	if err != nil || rc.Rules != 2 {
		t.Fatalf("%+v %v", rc, err)
	}
	got := make(map[string]string)
	for _, s := range rc.Skipped {
		got[s.Source] = s.Why
	}
	if !maps.Equal(got, spared) {
		t.Fatalf("left out %v, want %v", got, spared)
	}
	if rules := pf.anchors[pfAnchor+"/"+req.ID]; !strings.HasPrefix(rules, "table <list> { "+strings.Join(want, ", ")+" }\n") {
		t.Fatalf("rules %s", rules)
	}
	if !slices.Contains(pf.killed, "-k 203.0.113.7") || !slices.Contains(pf.killed, "-k 2001:db8:9::1234") || len(pf.killed) != 4 {
		t.Fatalf("ended the connections %v", pf.killed)
	}
	// The process gets the end by the shorter of the two lives, and what goes before.
	if e := pf.enders; len(e) != 1 || e[0].at != strconv.FormatInt(now.Add(30*time.Minute).Unix(), 10) ||
		e[0].early != fmt.Sprintf("%d 203.0.113.8\n", now.Add(10*time.Minute).Unix()) || !strings.Contains(pf.anchors[e[0].anchor], "|"+e[0].mark+`"`) {
		t.Fatalf("%+v", e)
	}
	held, err := ch.Enforce(ctx, "mac", EnforceRequest{Op: EnforceList})
	if err != nil || !held.Sources[req.ID].Holds(req.Sources[:3], now) {
		t.Fatalf("%+v %v", held, err)
	}

	req.Op = EnforceChange
	if _, err := ch.Enforce(ctx, "mac", req); !errors.Is(err, ErrSourcesNotThere) {
		t.Fatalf("a change of some sources: %v", err)
	}
	req.Op, req.Sources = EnforceApply, req.Sources[4:]
	if rc, err := ch.Enforce(ctx, "mac", req); !errors.Is(err, ErrNoSources) || len(rc.Skipped) != len(spared) || len(pf.anchors) != 0 {
		t.Fatalf("a list of which nothing can be blocked: %+v %v, rules %v", rc, err, pf.anchors)
	}
}

// pfEnder runs here with a pfctl that keeps its rules in a file, and looks every tenth of a second. The process of rules
// that were replaced does nothing to those that came after them.
func TestPFRulesEndWithoutKYUU(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		b, _ := os.ReadFile(path(name))
		return string(b)
	}
	write("pfctl", `#!/bin/sh
cd "$(dirname "$0")" || exit 1
case "$*" in
    *"-s rules") cat rules 2>/dev/null ;;
    *"-F rules") echo "$2" >>flushed; rm -f rules ;;
    *"-T delete -f -") cat >>gone ;;
esac
`)
	script := strings.NewReplacer("/sbin/pfctl", path("pfctl"), "sleep 10", "sleep 0.1", `now=$(date +%s)`, `now=$(cat '`+path("now")+`')`).Replace(pfEnder)
	begin := func(mark, end, early string) {
		t.Helper()
		if _, err := runLocal(context.Background(), early, "/bin/sh", "-c", script, "kyuu-pf-ender", "com.kyuu/enf_00000000000a", mark, end, "100000"); err != nil {
			t.Fatal(err)
		}
		write("rules", `block drop in quick from <list> to any label "kyuu-enf_00000000000a|x|1|`+mark+`"`)
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: rules %q, gone %q", what, read("rules"), read("gone"))
			}
		}
	}
	write("now", "1000")
	begin("0000000a", "2000", "1500 203.0.113.7\n1600 203.0.113.8\n")
	begin("0000000b", "3000", "2500 203.0.113.7\n")
	time.Sleep(500 * time.Millisecond)
	write("now", "2000") // the first process would be done now
	time.Sleep(500 * time.Millisecond)
	if read("gone") != "" || read("rules") == "" {
		t.Fatalf("an older process ended rules: gone %q, flushed %q", read("gone"), read("flushed"))
	}
	write("now", "2500")
	until("a source that goes before the others", func() bool { return read("gone") == "203.0.113.7\n" })
	if read("rules") == "" {
		t.Fatal("the others are gone too")
	}
	write("now", "3000")
	until("the end", func() bool { return read("rules") == "" && read("flushed") == "com.kyuu/enf_00000000000a\n" })
}

// A list on a Mac waits for a person, and nothing joins it by itself afterwards.
func TestListOnAMac(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	ch, pf := macWith(&h.now, "web-1")
	h.e.cfg.Host = ch
	attack := func(sources ...string) AttackersBlocked {
		t.Helper()
		a := Attackers{Server: "web-1", Deed: core.DeedPasswords, Severity: core.RiskHigh, SourceRef: "test"}
		for _, s := range sources {
			a.Sources = append(a.Sources, netip.MustParsePrefix(s))
		}
		out, err := h.e.BlockAttackers(ctx, a, "")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	rec := attack("203.0.113.7/32", "203.0.113.8/32").Record
	if rec.Status != core.EnforcementPending || rec.Reason != string(core.AskNoExpiry) || len(pf.anchors) != 0 {
		t.Fatalf("%+v, rules %v", rec, pf.anchors)
	}
	if got, err := h.e.Approve(ctx, rec.ID, "alice", "cli"); err != nil || got.Status != core.EnforcementActive {
		t.Fatalf("%+v %v", got, err)
	}
	holds := func(what, table string) {
		t.Helper()
		if rules := pf.anchors[pfAnchor+"/"+rec.ID]; !strings.HasPrefix(rules, "table <list> { "+table+" }\n") {
			t.Fatalf("%s: %q", what, rules)
		}
	}
	if out := attack("203.0.113.9/32"); out.Added != 0 || out.LeftOut["203.0.113.9"] != "asks" {
		t.Fatalf("%+v", out)
	}
	holds("approved", "203.0.113.7, 203.0.113.8")
	if _, err := h.e.Release(ctx, "203.0.113.8", "alice", ""); err != nil {
		t.Fatal(err)
	}
	holds("one was let go", "203.0.113.7")
	if rep := h.minute(); len(rep.Errors)+len(rep.Outcomes) != 0 {
		t.Fatalf("%+v", rep)
	}
}
