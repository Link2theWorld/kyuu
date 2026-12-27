package containment

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestRealPF blocks addresses in the pf of a Mac. It runs the commands of PFSetup, which change /etc/pf.conf, and those that
// undo them, so it needs KYUU_PF_TEST=1 and root, and a Mac that nobody uses: a runner of GitHub, see kyuu-ci.yml. The
// visitors are documentation addresses on lo0, and no rule is about any other address.
func TestRealPF(t *testing.T) {
	if os.Getenv("KYUU_PF_TEST") != "1" || runtime.GOOS != "darwin" || os.Geteuid() != 0 {
		t.Skip("needs KYUU_PF_TEST=1 and root on a Mac")
	}
	const (
		visitor4, other4, shop4 = "203.0.113.7", "198.51.100.9", "192.0.2.1"
		near4                   = "203.0.113.8"
		visitor6, other6, shop6 = "2001:db8:9::7", "2001:db8:8::9", "2001:db8:1::1"
	)
	ctx := context.Background()
	sh := func(command string) string {
		t.Helper()
		out, err := exec.Command("/bin/sh", "-c", command).CombinedOutput()
		if t.Logf("%s\n%s", command, out); err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return string(out)
	}
	address := func(a string, there bool) {
		t.Helper()
		family, verb := "inet", "-alias"
		if strings.Contains(a, ":") {
			family = "inet6"
		}
		if there {
			verb = "alias"
			a += map[string]string{"inet": "/32", "inet6": "/128"}[family]
		}
		sh("ifconfig lo0 " + family + " " + a + " " + verb)
	}
	visitors := []string{visitor4, near4, other4, visitor6, other6}
	for _, a := range append([]string{shop4, shop6}, visitors...) {
		address(a, true)
		defer address(a, false)
	}

	// The shop answers with what it hears.
	ports := make(map[string]string)
	for _, a := range []string{shop4, shop6} {
		l, err := net.Listen("tcp", net.JoinHostPort(a, "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		ports[a] = l.Addr().String()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { _, _ = io.Copy(c, c) }()
			}
		}()
	}
	visit := func(from string) net.Conn {
		to := ports[shop4]
		if strings.Contains(from, ":") {
			to = ports[shop6]
		}
		c, err := (&net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(from), 0)), Timeout: 3 * time.Second}).Dial("tcp", to)
		if err != nil {
			return nil
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	answers := func(c net.Conn) bool {
		if c == nil {
			return false
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 1)
		_, werr := c.Write([]byte("x"))
		_, rerr := io.ReadFull(c, b)
		return werr == nil && rerr == nil
	}
	wants := func(when string, want map[string]bool) {
		t.Helper()
		for from, ok := range want {
			if answers(visit(from)) != ok {
				t.Fatalf("%s: %s reaches the shop: %t\n%s", when, from, !ok, sh("pfctl -s info | head -2; pfctl -s rules; pfctl -a com.kyuu -s Anchors; pfctl -s states"))
			}
		}
	}
	everybodyBut := func(blocked ...string) map[string]bool {
		out := make(map[string]bool)
		for _, a := range visitors {
			out[a] = !slices.Contains(blocked, a)
		}
		return out
	}
	everybody := everybodyBut()
	wants("before", everybody)

	ch := NewLocalHostChannel(LocalHostChannelConfig{TargetIDs: []string{"mac"}})
	const id = "enf_00000000000a"
	block := func(source string, life time.Duration) EnforceRequest {
		return EnforceRequest{Op: EnforceApply, ID: id, Kind: ActionBlockSource, Src: source, Expires: time.Now().Add(life)}
	}
	enforce := func(req EnforceRequest) EnforceReceipt {
		t.Helper()
		rc, err := ch.Enforce(ctx, "mac", req)
		if err != nil {
			t.Fatalf("%s: %v", req.Op, err)
		}
		return rc
	}
	if _, err := ch.Enforce(ctx, "mac", block(visitor4, time.Hour)); !errors.Is(err, ErrPFNotInUse) {
		t.Fatalf("before the setup: %v", err)
	}
	conf, err := os.ReadFile("/etc/pf.conf")
	if err != nil {
		t.Fatal(err)
	}
	do, undo := PFSetup()
	defer func() {
		for _, command := range undo {
			sh(command)
		}
		if now, err := os.ReadFile("/etc/pf.conf"); err != nil || strings.TrimSpace(string(now)) != strings.TrimSpace(string(conf)) {
			t.Errorf("/etc/pf.conf is not as it was: %v\n%s", err, now)
		}
	}()
	for _, command := range append(do, do[0]) { // the first one adds the line only once
		sh(command)
	}
	if n := strings.Count(sh("cat /etc/pf.conf"), pfLine); n != 1 {
		t.Fatalf("the line is there %d times", n)
	}
	defer func() { _, _ = ch.Enforce(ctx, "mac", EnforceRequest{Op: EnforceOff}) }()
	// With a state, what is open goes on without a look at the rules.
	sh(fmt.Sprintf("echo 'pass proto tcp from any to { %s %s } keep state' | pfctl -a com.apple/kyuu-test -f -", shop4, shop6))
	defer sh("pfctl -a com.apple/kyuu-test -F rules")
	wants("nothing is blocked", everybody)

	for source, visitor := range map[string]string{visitor4: visitor4, "2001:db8:9::/64": visitor6} {
		open, others := visit(visitor), visit(other4)
		if !answers(open) || !answers(others) {
			t.Fatal("no open connection")
		}
		enforce(block(source, time.Hour))
		wants(source+" is blocked", everybodyBut(visitor))
		if answers(open) || !answers(others) {
			t.Fatalf("%s: the open connection goes on, or one of somebody else does not", source)
		}
		if rc := enforce(EnforceRequest{Op: EnforceList}); len(rc.Actions) != 1 || rc.Actions[0].State != RulesInEffect || rc.Actions[0].Rules != 2 {
			t.Fatalf("%+v", rc.Actions)
		}
		enforce(EnforceRequest{Op: EnforceRollback, ID: id})
		wants(source+" is let in again", everybody)
	}
	// The owner is in the network that is blocked.
	owner := block("203.0.113.0/24", time.Hour)
	owner.Owners = []string{visitor4}
	enforce(owner)
	wants("the network of the owner is blocked", everybodyBut(near4))
	enforce(EnforceRequest{Op: EnforceApply, ID: "enf_00000000000b", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 11434, Expires: time.Now().Add(time.Hour)})
	if rc := enforce(EnforceRequest{Op: EnforceOff}); len(rc.Left) != 0 || len(enforce(EnforceRequest{Op: EnforceList}).Actions) != 0 {
		t.Fatalf("left after off: %+v", rc)
	}

	// KYUU blocks no address of its own machine with a list, so the visitors leave lo0 for that moment.
	was := []net.Conn{visit(visitor4), visit(visitor6)}
	if !answers(was[0]) || !answers(was[1]) || !strings.Contains(sh("pfctl -s states"), visitor4) {
		t.Fatal("no open connection")
	}
	for _, a := range visitors {
		address(a, false)
	}
	until, early := time.Now().Add(time.Hour), time.Now().Add(40*time.Second)
	list := EnforceRequest{
		Op: EnforceApply, ID: id, Kind: ActionBlockSources, Expires: until, Allow: []string{other6}, Owners: []string{other4},
		Sources: []SourceBlock{{visitor4, until}, {"2001:db8:9::/64", until}, {near4, early}, {other4, until}, {"2001:db8:8::/64", until}, {shop4, until}},
	}
	for i := range 3000 {
		list.Sources = append(list.Sources, SourceBlock{fmt.Sprintf("2001:db8:a:%x::/64", i+1), until})
	}
	rc := enforce(list)
	if whys := fmt.Sprint(rc.Skipped); len(rc.Skipped) != 3 || !strings.Contains(whys, "owner") || !strings.Contains(whys, "allowed") || !strings.Contains(whys, "self") {
		t.Fatalf("%+v", rc.Skipped)
	}
	if states := sh("pfctl -s states"); strings.Contains(states, visitor4) || strings.Contains(states, visitor6) {
		t.Fatal("the connections of a list go on")
	}
	for _, a := range visitors {
		address(a, true)
	}
	wants("the list is blocked", everybodyBut(visitor4, near4, visitor6))
	if answers(was[0]) || answers(was[1]) {
		t.Fatal("an open connection goes on")
	}
	blocked := slices.DeleteFunc(list.Sources, func(s SourceBlock) bool {
		return slices.ContainsFunc(rc.Skipped, func(o SkippedSource) bool { return o.Source == s.Source })
	})
	if held := enforce(EnforceRequest{Op: EnforceList}).Sources[id]; held.N != 3003 || !held.Holds(blocked, time.Now()) {
		t.Fatalf("%+v", held)
	}
	for deadline := early.Add(30 * time.Second); enforce(EnforceRequest{Op: EnforceList}).Sources[id].N != 3002; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("a source that goes before the others stays")
		}
	}
	wants("one of the list has ended", everybodyBut(visitor4, visitor6))
	enforce(EnforceRequest{Op: EnforceRollback, ID: id})
	wants("the list is undone", everybody)

	// Rules end by themselves, and not at the time of an earlier request.
	enforce(block(visitor4, 15*time.Second))
	renewed := block(visitor4, 45*time.Second)
	renewed.Op = EnforceRenew
	enforce(renewed)
	time.Sleep(time.Until(renewed.Expires.Add(-3 * time.Second)))
	wants("before the end", map[string]bool{visitor4: false})
	time.Sleep(time.Until(renewed.Expires.Add(15 * time.Second)))
	wants("after the end", everybody)
	if left := enforce(EnforceRequest{Op: EnforceList}).Actions; len(left) != 0 {
		t.Fatalf("left: %+v", left)
	}
}
