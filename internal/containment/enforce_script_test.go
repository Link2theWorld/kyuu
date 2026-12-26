package containment

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func enforceScriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "scripts", "kyuu-enforce.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("kyuu-enforce.sh: %v", err)
	}
	return p
}

// enforceShells returns the POSIX shells to run kyuu-enforce.sh under. The test never runs as root, so the
// script cannot reach a real firewall: it refuses to start without root unless KYUU_ENFORCE_TEST_BIN is set.
func enforceShells(t *testing.T) []string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("kyuu-enforce.sh script tests must not run as root")
	}
	var shells []string
	for _, name := range []string{"sh", "dash"} {
		if p, err := exec.LookPath(name); err == nil {
			shells = append(shells, p)
		} else if name == "sh" {
			t.Skip("no sh in PATH")
		} else {
			t.Logf("dash not found; running under sh only")
		}
	}
	return shells
}

// onFirewalls runs a test on a server with nftables and on one without, under dash where there is one.
func onFirewalls(t *testing.T, test func(t *testing.T, s *fakeServer, backend string)) {
	shells := enforceShells(t)
	shell := shells[len(shells)-1]
	t.Run("nftables", func(t *testing.T) {
		t.Parallel()
		test(t, newFakeServer(t, shell, true, "nft", "iptables", "ip6tables"), "nftables")
	})
	t.Run("iptables", func(t *testing.T) {
		t.Parallel()
		test(t, newFakeServer(t, shell, true, "iptables", "ip6tables"), "iptables")
	})
}

func blockReq(id, src string, expires time.Time, owners ...string) EnforceRequest {
	return EnforceRequest{Op: EnforceApply, ID: id, Kind: ActionBlockSource, Src: src, Owners: owners, Expires: expires}
}

func limitReq(id string, port int, expires time.Time) EnforceRequest {
	return EnforceRequest{Op: EnforceApply, ID: id, Kind: ActionRateLimitPort, Proto: "tcp", Port: port, RatePerSec: 20, Burst: 40, Expires: expires}
}

// kyuuRules counts the rules of KYUU on the server by action.
func kyuuRules(t *testing.T, s *fakeServer) map[string]int {
	t.Helper()
	fw := s.firewall(t)
	n := make(map[string]int)
	count := func(chains []*fakeChain) {
		for _, c := range chains {
			for _, r := range c.Rules {
				if _, tag, ok := strings.Cut(r.Text, "kyuu-enf_"); ok {
					n["enf_"+tag[:12]]++
				}
			}
		}
	}
	for _, tbl := range fw.Tables {
		count(tbl.Chains)
	}
	for _, chains := range fw.Chains {
		count(chains)
	}
	return n
}

// The rules a person gets as contain.sh and those of the script are the same.
func TestEnforceScriptApplyMatchesHostRuleCommands(t *testing.T) {
	cases := []struct {
		name     string
		req      EnforceRequest
		ssh      string
		noMangle bool
		fams     []int
	}{
		{
			name: "restrict port with ssh client",
			req: EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 11434,
				Allow: []string{"198.51.100.0/24", "2001:db8:1::/48"}},
			ssh: "203.0.113.9 50022 2222", fams: []int{4, 6},
		},
		{
			name:     "restrict port ipv4 only, without the table mangle",
			req:      EnforceRequest{Op: EnforceRenew, ID: "enf_0123456789ac", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 6274},
			noMangle: true, fams: []int{4},
		},
		{
			name: "limit port",
			req: EnforceRequest{Op: EnforceApply, ID: "enf_1234567890ab", Kind: ActionRateLimitPort, Proto: "tcp", Port: 11434,
				RatePerSec: 20, Burst: 40, Allow: []string{"198.51.100.0/24"}},
			ssh: "203.0.113.9 50022 2222", fams: []int{4, 6},
		},
		{
			name: "oob egress with exceptions",
			req: EnforceRequest{Op: EnforceApply, ID: "enf_00000000000a", Kind: ActionBlockOOBEgress,
				Domains: []string{"oob.example.com"}, Suffixes: []string{"tunnel.example.net"}, Except: []string{"ok.tunnel.example.net"}},
			ssh: "2001:db8::9 50022 22", fams: []int{4, 6},
		},
		{
			name: "block ipv4 source",
			req:  blockReq("enf_00000000000b", "203.0.113.7", time.Time{}),
			ssh:  "198.51.100.20 50022 22", fams: []int{4, 6},
		},
		{
			name: "block network with an owner inside",
			req:  blockReq("enf_00000000000c", "2001:db8:5::/48", time.Time{}, "2001:db8:5::7", "203.0.113.8"),
			ssh:  "198.51.100.20 50022 22", fams: []int{4, 6},
		},
	}
	for _, shell := range enforceShells(t) {
		for _, tc := range cases {
			t.Run(filepath.Base(shell)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				tools := []string{"iptables", "ip6tables"}[:len(tc.fams)]
				s, byHand := newFakeServer(t, shell, false, tools...), newFakeServer(t, shell, false, tools...)
				if tc.noMangle {
					s.edit(t, func(fw *fakeFirewall) { delete(fw.Chains, "iptables mangle") })
				}
				s.ssh = tc.ssh
				req := tc.req
				req.Expires = s.expires(t, 24*time.Hour)
				rc := s.enforce(t, req)
				want, err := HostRuleCommands(req, strings.Split(tc.ssh, " ")[0], tc.fams, map[int]bool{4: !tc.noMangle, 6: !tc.noMangle})
				if err != nil {
					t.Fatalf("HostRuleCommands: %v", err)
				}
				if !rc.OK() || rc.Rules != len(want) || rc.ID != req.ID || rc.Op != string(req.Op) || rc.Expires != enforceTime(req.Expires) ||
					(rc.NotCovered == "forwarded") != tc.noMangle {
					t.Fatalf("receipt %+v, want %d rules", rc, len(want))
				}
				byHand.edit(t, func(fw *fakeFirewall) {
					for _, argv := range want {
						fw.tool = argv[0]
						for _, way := range [][3]string{{"filter", "INPUT", ChainKYUUIn}, {"filter", "OUTPUT", ChainKYUUOut}, {"mangle", "FORWARD", ChainKYUUFwd}} {
							if fakeIPTables(fw, []string{"-t", way[0], "-N", way[2]}) == nil {
								_ = fakeIPTables(fw, []string{"-t", way[0], "-I", way[1], "1", "-j", way[2]})
							}
						}
						if err := fakeIPTables(fw, argv[1:]); err != nil {
							t.Fatalf("%q: %v", argv, err)
						}
					}
				})
				got, by := s.firewall(t).Chains, byHand.firewall(t).Chains
				if tc.noMangle {
					delete(by, "iptables mangle")
				}
				if !reflect.DeepEqual(got, by) {
					t.Fatalf("the script and HostRuleCommands differ\n got: %+v\nwant: %+v", s.rules(t, "iptables KYUU-IN"), byHand.rules(t, "iptables KYUU-IN"))
				}
			})
		}
	}
}

// A page with many files is one visitor: only connections that begin count, and one that is open is not slowed down.
func TestEnforceScriptLimitCountsNewConnections(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		if rc := s.enforce(t, limitReq("enf_1234567890ab", 8080, s.expires(t, time.Hour))); !rc.OK() || rc.Backend != backend {
			t.Fatalf("receipt %+v", rc)
		}
		chain, isNew := "iptables KYUU-IN", "--ctstate NEW -m hashlimit"
		if backend == "nftables" {
			chain, isNew = "inet kyuu prerouting", "ct state new update @"
		}
		drops := 0
		for _, r := range s.rules(t, chain) {
			if strings.Contains(r, " drop ") || strings.HasSuffix(r, "DROP") {
				drops++
				if !strings.Contains(r, isNew) {
					t.Errorf("counts packets of open connections: %s", r)
				}
			}
		}
		if drops == 0 {
			t.Fatal("no rule that limits")
		}
	})
}

// Visitors come to the port that the host publishes. The port inside the container belongs to other sites as well. Docker
// can start later, or it is another program that runs the containers.
func TestEnforceScriptClosesThePublishedPort(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		s.edit(t, func(fw *fakeFirewall) {
			for _, tool := range []string{"iptables", "ip6tables"} {
				fw.Chains[tool] = slices.DeleteFunc(fw.Chains[tool], func(c *fakeChain) bool { return c.Name == "DOCKER-USER" })
			}
		})
		req := EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 3000, Expires: s.expires(t, time.Hour)}
		if rc := s.enforce(t, req); !rc.OK() {
			t.Fatalf("receipt %+v", rc)
		}
		if in := append(s.rules(t, "iptables KYUU-IN"), s.rules(t, "inet kyuu prerouting")...); !strings.Contains(strings.Join(in, "\n"), "100.64.0.0/10") {
			t.Errorf("closed to those who come over Tailscale: %q", in)
		}
		if backend == "iptables" {
			for _, tool := range []string{"iptables", "ip6tables"} {
				fwd, jump := s.rules(t, tool+" mangle KYUU-FWD"), s.rules(t, tool+" mangle FORWARD")
				if len(fwd) == 0 || !strings.HasSuffix(fwd[len(fwd)-1], "-j DROP") || !slices.Equal(jump, []string{"-j KYUU-FWD"}) {
					t.Errorf("%s: a container keeps the port open: %q, %q", tool, jump, fwd)
				}
				for _, r := range fwd {
					if !strings.Contains(r, "--ctorigdstport 3000") || strings.Contains(r, "--dport") {
						t.Errorf("matches the port inside the container: %s", r)
					}
				}
			}
			return
		}
		tbl := s.firewall(t).Tables["inet kyuu"]
		for _, c := range tbl.Chains {
			// Docker replaces address and port at priority -100.
			if strings.Contains(c.Spec, "hook forward") || !strings.Contains(c.Spec, "priority -150") {
				t.Errorf("chain %s sees packets after the port was replaced: %s", c.Name, c.Spec)
			}
			for _, r := range c.Rules {
				if !strings.Contains(r.Text, "ct direction original tcp dport 3000 ") {
					t.Errorf("a rule without the published port: %s", r.Text)
				}
			}
		}
	})
}

// KYUU can stop, and nobody undoes the rules. The kernel ends them.
func TestEnforceScriptRulesEndByThemselves(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, _ string) {
		s.enforce(t, blockReq("enf_00000000000a", "203.0.113.7", s.expires(t, 5*time.Minute)))
		s.enforce(t, limitReq("enf_00000000000b", 8080, s.expires(t, time.Hour)))
		s.enforce(t, EnforceRequest{Op: EnforceApply, ID: "enf_00000000000c", Kind: ActionBlockOOBEgress, Domains: []string{"oob.example.com"}, Expires: s.expires(t, 5*time.Minute)})
		states := func() map[string]string {
			out := make(map[string]string)
			for _, a := range s.enforce(t, EnforceRequest{Op: EnforceList}).Actions {
				out[a.ID] = a.State
			}
			return out
		}
		if got, want := states(), map[string]string{"enf_00000000000a": RulesInEffect, "enf_00000000000b": RulesInEffect, "enf_00000000000c": RulesInEffect}; !reflect.DeepEqual(got, want) {
			t.Fatalf("after the block: %v, want %v", got, want)
		}
		s.wait(t, 6*time.Minute)
		if got, want := states(), map[string]string{"enf_00000000000a": RulesEnded, "enf_00000000000b": RulesInEffect, "enf_00000000000c": RulesEnded}; !reflect.DeepEqual(got, want) {
			t.Fatalf("after its lifetime: %v, want %v", got, want)
		}
		for _, r := range s.rules(t, "inet kyuu prerouting") {
			if !strings.Contains(r, "meta nfproto @f_") {
				t.Errorf("a rule that does not end: %s", r)
			}
		}
		for _, chain := range []string{"KYUU-IN", "KYUU-OUT", "mangle KYUU-FWD"} {
			for _, r := range s.rules(t, "iptables "+chain) {
				if !strings.Contains(r, "--datestop ") {
					t.Errorf("a rule that does not end: %s", r)
				}
			}
		}
	})
}

// The lifetime is a number of seconds, so a server whose clock is wrong keeps the rules just as long.
func TestEnforceScriptLifetimeNeedsNoClock(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, _ string) {
		now := time.Unix(s.firewall(t).Now, 0)
		for _, off := range []time.Duration{-3 * time.Hour, 3 * time.Hour} {
			body, err := blockReq("enf_00000000000a", "203.0.113.7", now.Add(off+10*time.Minute)).Render(now.Add(off))
			if err != nil {
				t.Fatal(err)
			}
			if rc := s.run(t, body); !rc.OK() || rc.Time.Unix() != s.firewall(t).Now {
				t.Fatalf("KYUU is %s off, the server has %d: %+v", off, s.firewall(t).Now, rc)
			}
			s.wait(t, 9*time.Minute)
			if a := s.enforce(t, EnforceRequest{Op: EnforceList}).Actions; len(a) != 1 || a[0].State != RulesInEffect {
				t.Fatalf("KYUU is %s off, after 9 of 10 minutes: %+v", off, a)
			}
			s.wait(t, 2*time.Minute)
			if a := s.enforce(t, EnforceRequest{Op: EnforceList}).Actions; len(a) != 1 || a[0].State != RulesEnded {
				t.Fatalf("KYUU is %s off, after 11 of 10 minutes: %+v", off, a)
			}
		}
	})
}

// Each action comes and goes alone. Rules of others stay as they are, also those written between two changes.
func TestEnforceScriptChangesOneAction(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		foreign := func(fw *fakeFirewall) {
			if backend == "nftables" {
				fw.Tables = map[string]*fakeTable{"inet filter": {Chains: []*fakeChain{{Name: "input", Handle: 1, Spec: "type filter hook input priority 0; policy drop;",
					Rules: []fakeRule{{7, "tcp dport 22 accept"}}}}}}
			}
			in := named(fw.Chains["iptables"], "INPUT", chainName)
			in.Rules = append(in.Rules, fakeRule{Text: "-p tcp --dport 22 -j ACCEPT"})
		}
		s.edit(t, foreign)
		in := named(s.firewall(t).Chains["iptables"], "INPUT", chainName).Rules
		exp := s.expires(t, time.Hour)
		s.enforce(t, limitReq("enf_00000000000a", 8080, exp))
		s.enforce(t, blockReq("enf_00000000000b", "203.0.113.7", exp))
		s.enforce(t, blockReq("enf_00000000000c", "203.0.113.9", exp))
		before := kyuuRules(t, s)
		renew := limitReq("enf_00000000000a", 8080, exp.Add(time.Hour))
		renew.Op = EnforceRenew
		if rc := s.enforce(t, renew); !rc.OK() {
			t.Fatalf("renew: %+v", rc)
		}
		if got := kyuuRules(t, s); !reflect.DeepEqual(got, before) {
			t.Fatalf("a renewal changed the number of rules: %v, before %v", got, before)
		}
		if rc := s.enforce(t, EnforceRequest{Op: EnforceRollback, ID: "enf_00000000000a"}); !rc.OK() || rc.Rules != before["enf_00000000000a"] {
			t.Fatalf("undo: %+v", rc)
		}
		if rc := s.enforce(t, EnforceRequest{Op: EnforceRollback, ID: "enf_00000000000a"}); !rc.OK() || rc.Rules != 0 {
			t.Fatalf("undo of what is gone: %+v", rc)
		}
		delete(before, "enf_00000000000a")
		if got := kyuuRules(t, s); !reflect.DeepEqual(got, before) {
			t.Fatalf("rules after the undo: %v, want %v", got, before)
		}
		if tbl := s.firewall(t).Tables["inet kyuu"]; tbl != nil {
			for _, set := range tbl.Sets {
				if strings.HasSuffix(set.Name, "_00000000000a") {
					t.Errorf("set %s is left", set.Name)
				}
			}
		}
		if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); !rc.OK() {
			t.Fatalf("off: %+v", rc)
		}
		fw := s.firewall(t)
		if got := kyuuRules(t, s); len(got) != 0 || fw.Tables["inet kyuu"] != nil || named(fw.Chains["iptables"], ChainKYUUIn, chainName) != nil {
			t.Fatalf("left after off: %v", got)
		}
		if got := named(fw.Chains["iptables"], "INPUT", chainName).Rules; !reflect.DeepEqual(got, in) {
			t.Fatalf("INPUT is %v, was %v", got, in)
		}
		if backend == "nftables" && len(fw.Tables["inet filter"].Chains[0].Rules) != 1 {
			t.Fatal("the table of others changed")
		}
	})
}

// A connection of the owner inside a blocked network goes on. A new one from there does not begin.
func TestEnforceScriptKeepsOpenConnectionsOfTheOwner(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		if rc := s.enforce(t, blockReq("enf_00000000000a", "203.0.113.0/24", s.expires(t, time.Hour), "203.0.113.9", "198.51.100.4", "2001:db8::4")); !rc.OK() {
			t.Fatalf("receipt %+v", rc)
		}
		in, out := s.rules(t, "iptables KYUU-IN"), s.rules(t, "iptables KYUU-OUT")
		pass, open := "-j RETURN", "--ctstate ESTABLISHED,RELATED"
		if backend == "nftables" {
			in, out = s.rules(t, "inet kyuu prerouting"), s.rules(t, "inet kyuu postrouting")
			pass, open = " return ", "ct state established,related"
		}
		for _, rules := range [][]string{in, out} {
			if len(rules) != 2 || !strings.Contains(rules[0], "203.0.113.9") || !strings.Contains(rules[0], pass) || !strings.Contains(rules[0], open) ||
				!strings.Contains(rules[1], "203.0.113.0/24") {
				t.Errorf("rules %q", rules)
			}
		}
	})
}

// An apply that fails leaves nothing of itself and nothing else changed. One that did not reach the kernel is no success.
func TestEnforceScriptFailedApplyLeavesNothing(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		exp := s.expires(t, time.Hour)
		s.enforce(t, blockReq("enf_00000000000b", "203.0.113.7", exp))
		before := kyuuRules(t, s)
		egress := EnforceRequest{Op: EnforceApply, ID: "enf_00000000000a", Kind: ActionBlockOOBEgress, Domains: []string{"oob.example.com"}, Expires: exp}
		cases := []struct {
			fault, want string
			req         EnforceRequest
		}{
			{"fail:ip6tables-restore", "iptables_failed", egress},
			{"ignored:ip6tables-restore", "not_in_effect", egress},
		}
		if backend == "nftables" {
			cases = append(cases, []struct {
				fault, want string
				req         EnforceRequest
			}{
				{"fail:nft -f -", "nft_failed", limitReq("enf_00000000000c", 8080, exp)},
				{"ignored:nft -f -", "not_in_effect", limitReq("enf_00000000000c", 8080, exp)},
			}...)
		}
		for _, tc := range cases {
			s.fault = tc.fault
			if rc := s.enforce(t, tc.req); rc.Error != tc.want {
				t.Errorf("%s: %+v, want %s", tc.fault, rc, tc.want)
			}
			s.fault = ""
			if got := kyuuRules(t, s); !reflect.DeepEqual(got, before) {
				t.Errorf("%s: rules %v, want %v", tc.fault, got, before)
			}
		}
	})
}

// An undo or an emergency stop that could not remove everything says what is left, and where.
func TestEnforceScriptNamesWhatIsLeft(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		exp := s.expires(t, time.Hour)
		s.enforce(t, blockReq("enf_00000000000b", "203.0.113.7", exp))
		undo := EnforceRequest{Op: EnforceRollback, ID: "enf_00000000000b"}
		faults, left := []string{"fail:iptables-restore", "ignored:iptables-restore"}, []string{"iptables,KYUU-IN,1", "iptables,KYUU-OUT,1", "iptables-mangle,KYUU-FWD,2"}
		if backend == "nftables" {
			faults, left = []string{"fail:nft -f -", "ignored:nft -f -"}, []string{"nftables,postrouting,1", "nftables,prerouting,1"}
		}
		for _, fault := range faults {
			s.fault = fault
			rc := s.enforce(t, undo)
			slices.Sort(rc.Left)
			if rc.OK() || rc.Error != "rules_left" || !reflect.DeepEqual(rc.Left, left) {
				t.Errorf("undo with %s: %+v, want %v", fault, rc, left)
			}
			s.fault = ""
			s.enforce(t, blockReq("enf_00000000000b", "203.0.113.7", exp))
		}
		faults, left = []string{"fail:iptables -w 10 -t filter -F KYUU-IN", "ignored:iptables -w 10 -t filter -F KYUU-IN"}, []string{"iptables,KYUU-IN,1"}
		if backend == "nftables" {
			faults, left = []string{"fail:nft delete table", "ignored:nft delete table"}, []string{"nftables,inet_kyuu,2"}
		}
		for _, fault := range faults {
			s.fault = fault
			if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); rc.OK() || rc.Error != "rules_left" || !reflect.DeepEqual(rc.Left, left) {
				t.Errorf("off with %s: %+v, want %v", fault, rc, left)
			}
		}
		s.fault = "fail:list tables"
		if backend == "iptables" {
			s.fault = "fail:ip6tables -w 10 -S"
		}
		if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); rc.OK() || rc.Error != "read_failed" {
			t.Errorf("off without being able to read the rules: %+v", rc)
		}
		s.fault = ""
		if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); !rc.OK() || len(kyuuRules(t, s)) != 0 {
			t.Errorf("off: %+v, left %v", rc, kyuuRules(t, s))
		}
	})
}

// Without flock two changes could mix, so nothing is added, and the answer says why. An undo and a stop go on.
func TestEnforceScriptWithoutFlock(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, _ string) {
		exp := s.expires(t, time.Hour)
		s.enforce(t, blockReq("enf_00000000000a", "203.0.113.7", exp))
		s.enforce(t, blockReq("enf_00000000000b", "203.0.113.8", exp))
		if err := os.Remove(filepath.Join(s.dir, "flock")); err != nil {
			t.Fatal(err)
		}
		if rc := s.enforce(t, blockReq("enf_00000000000c", "203.0.113.9", exp)); rc.Error != "no_flock" {
			t.Errorf("a block: %+v", rc)
		}
		if rc := s.enforce(t, EnforceRequest{Op: EnforceRollback, ID: "enf_00000000000a"}); !rc.OK() || kyuuRules(t, s)["enf_00000000000a"] != 0 {
			t.Errorf("undo: %+v", rc)
		}
		if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); !rc.OK() || len(kyuuRules(t, s)) != 0 {
			t.Errorf("stop: %+v, left %v", rc, kyuuRules(t, s))
		}
	})
}

// Rules that an earlier KYUU wrote do not end by themselves everywhere. They are shown, and can be undone.
func TestEnforceScriptUndoesRulesOfAnEarlierVersion(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		want := map[string]string{"enf_00000000000a": RulesOld, "enf_00000000000b": RulesOld}
		s.edit(t, func(fw *fakeFirewall) {
			if backend == "iptables" {
				// The later ones end by themselves. Where there was no DOCKER-USER, containers were left out.
				want["enf_00000000000d"], want["enf_00000000000e"] = RulesInEffect, RulesPartial
				rule := func(match, tag string) fakeRule {
					return fakeRule{Text: match + ` -m comment --comment "kyuu-` + tag + `" -m time --datestop 2026-12-26T08:00:00 -j DROP`}
				}
				d, e := "enf_00000000000d|2026-12-26T08:00:00Z|4", "enf_00000000000e|2026-12-26T08:00:00Z|2"
				rules := map[string][]fakeRule{
					"INPUT KYUU-IN":        {rule("-s 203.0.113.7/32", "enf_00000000000a"), rule("-s 203.0.113.9/32", "enf_00000000000b"), rule("-s 203.0.113.4/32", d), rule("-s 203.0.113.5/32", e)},
					"OUTPUT KYUU-OUT":      {rule("-d 203.0.113.4/32", d), rule("-d 203.0.113.5/32", e)},
					"DOCKER-USER KYUU-FWD": {rule("-s 203.0.113.4/32", d), rule("-d 203.0.113.4/32", d)},
				}
				for way, list := range rules {
					from, to, _ := strings.Cut(way, " ")
					parent := named(fw.Chains["iptables"], from, chainName)
					parent.Rules = append(parent.Rules, fakeRule{Text: "-j " + to})
					fw.Chains["iptables"] = append(fw.Chains["iptables"], &fakeChain{Name: to, Rules: list})
				}
				return
			}
			tag := func(id string) string { return ` drop comment "kyuu-` + id + `|2026-12-26T08:00:00Z"` }
			fw.Tables = map[string]*fakeTable{"inet kyuu": {
				Sets: []*fakeSet{{Name: "k4_00000000000a", Handle: 2, Spec: "type ipv4_addr; size 65535; flags dynamic"}},
				Chains: []*fakeChain{
					{Name: "input", Handle: 3, Spec: "type filter hook input priority filter - 5; policy accept;", Rules: []fakeRule{
						{10, `tcp dport 22 ct state established,related accept comment "kyuu-ssh-preserve"`},
						{11, "tcp dport 8080 update @k4_00000000000a { ip saddr limit rate over 20/second burst 40 packets }" + tag("enf_00000000000a")},
						{12, "ip saddr 203.0.113.9" + tag("enf_00000000000b")}}},
					{Name: "output", Handle: 4, Spec: "type filter hook output priority filter - 5; policy accept;", Rules: []fakeRule{
						{13, "ip daddr 203.0.113.9" + tag("enf_00000000000b")}}},
				}}}
		})
		before := s.firewall(t)
		states := make(map[string]string)
		for _, a := range s.enforce(t, EnforceRequest{Op: EnforceList}).Actions {
			states[a.ID] = a.State
		}
		if !reflect.DeepEqual(states, want) {
			t.Fatalf("list: %v, want %v", states, want)
		}
		if rc := s.enforce(t, blockReq("enf_00000000000c", "203.0.113.8", s.expires(t, time.Hour))); !rc.OK() {
			t.Fatalf("a new block beside them: %+v", rc)
		}
		for id := range want {
			if rc := s.enforce(t, EnforceRequest{Op: EnforceRollback, ID: id}); !rc.OK() || rc.Rules == 0 {
				t.Fatalf("undo of %s: %+v", id, rc)
			}
		}
		if got := kyuuRules(t, s); len(got) != 1 || got["enf_00000000000c"] == 0 {
			t.Fatalf("left: %v", got)
		}
		if backend == "nftables" {
			if tbl := s.firewall(t).Tables["inet kyuu"]; len(tbl.Chains) != 2 || len(tbl.Sets) != 1 {
				t.Fatalf("old chains or sets are left: %+v", tbl)
			}
		}
		s.edit(t, func(fw *fakeFirewall) { *fw = *before })
		if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); !rc.OK() || slices.ContainsFunc(chainsOf(s.firewall(t)), func(c *fakeChain) bool {
			return strings.HasPrefix(c.Name, "KYUU-") || slices.ContainsFunc(c.Rules, func(r fakeRule) bool { return strings.Contains(r.Text, "KYUU-") })
		}) {
			t.Fatalf("off: %+v", rc)
		}
	})
}

// contain.sh blocks outside of the KYUU chains. Up to v0.7.1 --auto-contain did too, and those blocks have no expiry.
func TestEnforceScriptOffEndsOtherBlocksOfKYUU(t *testing.T) {
	const old, other = "-s 203.0.113.7/32 -m comment --comment kyuu-contain-0123456789ab -j DROP", "-s 203.0.113.7/32 -m comment --comment office -j ACCEPT"
	for _, tools := range [][]string{{"iptables", "ip6tables"}, {"nft", "iptables", "ip6tables"}} {
		s := newFakeServer(t, enforceShells(t)[0], false, tools...)
		s.edit(t, func(fw *fakeFirewall) {
			for _, chain := range []string{"INPUT", "FORWARD"} {
				c := named(fw.Chains["iptables"], chain, chainName)
				c.Rules = append(c.Rules, fakeRule{Text: old}, fakeRule{Text: other}, fakeRule{Text: old})
			}
		})
		s.fault = "ignored:iptables -w 10 -D FORWARD"
		if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); rc.OK() || !slices.Equal(rc.Left, []string{"iptables,FORWARD,2"}) {
			t.Errorf("%v: rules are left: %+v", tools, rc)
		}
		s.fault = ""
		if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); !rc.OK() {
			t.Errorf("%v: %+v", tools, rc)
		}
		for _, chain := range []string{"INPUT", "FORWARD"} {
			if got := s.rules(t, "iptables "+chain); !slices.Equal(got, []string{other}) {
				t.Errorf("%v: %s: %q", tools, chain, got)
			}
		}
	}
}

func TestEnforceScriptInspect(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		exp := s.expires(t, time.Hour)
		s.enforce(t, blockReq("enf_00000000000b", "203.0.113.7", exp))
		rc := s.enforce(t, EnforceRequest{Op: EnforceInspect})
		want := EnforceInspectedRule{ID: "enf_00000000000b", Chain: "prerouting", Summary: "ip saddr 203.0.113.7 drop", Expires: enforceTime(exp)}
		if backend == "iptables" {
			want.Chain, want.Summary = "KYUU-IN", "-s 203.0.113.7 -m time --datestop "+strings.TrimSuffix(enforceTime(exp), "Z")+" -j DROP"
		}
		if !rc.OK() || !slices.Contains(rc.InspectRules, want) {
			t.Fatalf("inspect %+v, want %+v", rc.InspectRules, want)
		}
	})
}

func TestEnforceScriptRejectsInvalidAndProtectedRequests(t *testing.T) {
	head := "KYUU-ENFORCE/1\n"
	tail := "expires=2026-12-26T08:00:00Z\nttl=7200\nend\n"
	port := func(p string) string {
		return head + "op=apply\nid=enf_0123456789ab\nkind=restrict_service_port\nproto=tcp\nport=" + p + "\n" + tail
	}
	src := func(s string) string {
		return head + "op=apply\nid=enf_0123456789ab\nkind=block_source\nsrc=" + s + "\n" + tail
	}
	domain := func(d string) string {
		return head + "op=apply\nid=enf_0123456789ab\nkind=block_oob_egress\ndomain=" + d + "\n" + tail
	}
	ttl := func(s string) string { return strings.Replace(src("203.0.113.7"), "ttl=7200", "ttl="+s, 1) }
	ssh := "198.51.100.20 50022 2222"
	cases := []struct{ name, request, sshClient, wantErr string }{
		{"bad header", "KYUU-ENFORCE/2\nop=list\nend\n", "", "bad_header"},
		{"no end", head + "op=list\n", "", "no_end"},
		{"unknown key", head + "op=list\ncmd=reboot\nend\n", "", "unknown_key"},
		{"bad op", head + "op=flush\nend\n", "", "invalid_op"},
		{"duplicate op", head + "op=list\nop=off\nend\n", "", "duplicate_op"},
		{"missing op", head + "end\n", "", "missing_op"},
		{"bad id", head + "op=rollback\nid=enf_xyz;reboot\nend\n", "", "invalid_id"},
		{"field on list", head + "op=list\nid=enf_0123456789ab\nend\n", "", "unexpected_field"},
		{"port zero", port("0"), ssh, "invalid_port"},
		{"port overflow", port("70000"), ssh, "invalid_port"},
		{"port 22", port("22"), ssh, "ssh_port"},
		{"ssh session port", port("2222"), ssh, "ssh_port"},
		{"port that sshd listens on", port("2200"), ssh, "ssh_port"},
		{"unparsable ssh client", port("11434"), "not-an-ip 1 2", "ssh_client_unparsed"},
		{"uppercase domain", domain("OOB.example.com"), ssh, "invalid_domain"},
		{"injected domain", domain("oob.example.com;reboot"), ssh, "invalid_domain"},
		{"spaced domain", domain("oob.example.com -j ACCEPT"), ssh, "invalid_domain"},
		{"single label", domain("localhost"), ssh, "invalid_domain"},
		{"loopback source", src("127.0.0.1"), ssh, "protected_range"},
		{"link-local v6 source", src("fe80::1"), ssh, "protected_range"},
		{"ipv4-mapped umbrella v6 ::fffe:0:0/95", src("::fffe:0:0/95"), ssh, "protected_range"},
		{"ipv4-mapped v6 ::ffff:0:0/96", src("::ffff:0:0/96"), ssh, "protected_range"},
		{"nat64 well-known 64:ff9b::/96", src("64:ff9b::/96"), ssh, "protected_range"},
		{"nat64 local 64:ff9b:1::/48", src("64:ff9b:1::/48"), ssh, "protected_range"},
		{"ipv4-compatible v6 ::/96", src("::/96"), ssh, "protected_range"},
		{"ssh client source", src("198.51.100.20"), ssh, "ssh_client"},
		{"network with ssh client", src("198.51.100.0/24"), ssh, "ssh_client"},
		{"too broad v4", src("192.0.0.0/7"), ssh, "too_broad"},
		{"too broad v6", src("2001::/16"), ssh, "too_broad"},
		{"host bits set", src("203.0.113.7/24"), ssh, "invalid_src"},
		{"bad source", src("203.0.113.256"), ssh, "invalid_src"},
		{"owner is no address", src("203.0.113.0/24\nowner=203.0.113.0/28;reboot"), ssh, "invalid_owner"},
		{"logins without a time", head + "op=logins\nend\n", ssh, "missing_since"},
		{"logins of no time", head + "op=logins\nsince=0\nend\n", ssh, "invalid_since"},
		{"logins of a year", head + "op=logins\nsince=31536000\nend\n", ssh, "invalid_since"},
		{"logins with a command", head + "op=logins\nsince=60s;reboot\nend\n", ssh, "invalid_since"},
		{"field on logins", head + "op=logins\nsince=60\nsrc=203.0.113.7\nend\n", ssh, "unexpected_field"},
		{"owner of a port", port("80\nowner=203.0.113.9"), ssh, "unexpected_field"},
		{"no lifetime", strings.Replace(src("203.0.113.7"), "ttl=7200\n", "", 1), ssh, "missing_ttl"},
		{"lifetime zero", ttl("0"), ssh, "invalid_ttl"},
		{"lifetime of nine days", ttl("777600"), ssh, "invalid_ttl"},
		{"lifetime with a command", ttl("60s, ipv4"), ssh, "invalid_ttl"},
		{"bad expiry", strings.Replace(src("203.0.113.7"), "2026-12-26T", "2026-13-26 ", 1), ssh, "invalid_expires"},
		{"kind field mix", src("203.0.113.7\nport=80"), ssh, "unexpected_field"},
	}
	for _, shell := range enforceShells(t) {
		for _, tc := range cases {
			t.Run(filepath.Base(shell)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				s := newFakeServer(t, shell, false, "nft", "iptables", "ip6tables")
				s.ssh = tc.sshClient
				s.edit(t, func(fw *fakeFirewall) { fw.SSH = []int{2200} })
				before := s.firewall(t)
				if rc := s.run(t, tc.request); rc.Error != tc.wantErr {
					t.Fatalf("receipt %+v, want error %s", rc, tc.wantErr)
				}
				if after := s.firewall(t); !reflect.DeepEqual(after, before) {
					t.Fatalf("a refused request changed the firewall: %+v", after)
				}
			})
		}
	}
	shell := enforceShells(t)[0]
	t.Run("extra arguments", func(t *testing.T) {
		cmd := exec.Command(shell, enforceScriptPath(t), "--flush")
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader(head + "op=list\nend\n")
		out, _ := cmd.Output()
		if rc, err := ParseEnforceReceipt(string(out)); err != nil || rc.Error != "unexpected_args" {
			t.Fatalf("receipt %+v err %v", rc, err)
		}
	})
	t.Run("not root", func(t *testing.T) {
		cmd := exec.Command(shell, enforceScriptPath(t))
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader(head + "op=list\nend\n")
		out, _ := cmd.Output()
		if rc, err := ParseEnforceReceipt(string(out)); err != nil || rc.Error != "not_root" {
			t.Fatalf("receipt %+v err %v", rc, err)
		}
	})
	t.Run("ipv6 family unavailable", func(t *testing.T) {
		s := newFakeServer(t, shell, false, "iptables")
		if rc := s.run(t, src("2001:db8:5::7")); rc.Error != "family_unavailable" || len(kyuuRules(t, s)) != 0 {
			t.Fatalf("receipt %+v", rc)
		}
	})
	t.Run("no firewall", func(t *testing.T) {
		for _, op := range []string{"off", "list"} {
			if rc := newFakeServer(t, shell, false).run(t, head+"op="+op+"\nend\n"); rc.Error != "no_firewall" {
				t.Fatalf("%s: receipt %+v", op, rc)
			}
		}
	})
}

// KYUU asks a server who works on it. A connection counts as a login once somebody has logged in, and a password that was
// used in the past does not count.
func TestEnforceScriptTellsTheLogins(t *testing.T) {
	const day = 24 * 60 * 60
	onFirewalls(t, func(t *testing.T, s *fakeServer, _ string) {
		s.ssh = "192.0.2.50 50011 22" // the last login below
		s.enforce(t, blockReq("enf_00000000000a", "203.0.113.66", s.expires(t, time.Hour)))
		now := s.firewall(t).Now
		s.login(t,
			fakeLogin{Peer: "203.0.113.1", Account: "deploy", By: "publickey", At: now - 40*day},
			fakeLogin{Peer: "203.0.113.2", Account: "deploy", By: "password", At: now - 60},
			fakeLogin{Peer: "203.0.113.3", Account: "git", By: "publickey", At: now - 60},
			fakeLogin{Peer: "203.0.113.4", Account: "root", By: "publickey", At: now - 5*day},
			fakeLogin{Peer: "203.0.113.4", Account: "root", By: "publickey", At: now - 2*day},
			fakeLogin{Peer: "2001:db8:1::7", Account: "deploy", By: "publickey", At: now - 600, Open: true, Title: "sshd: deploy"},
			fakeLogin{Peer: "203.0.113.5", Account: "deploy", By: "password", At: now - 500, Open: true, Title: "sshd-session: deploy@notty"},
			fakeLogin{Peer: "::ffff:203.0.113.6", Account: "admin", Open: true},
			fakeLogin{Peer: "203.0.113.7", Account: "root", Open: true, Title: "sshd: root [net]"},
			fakeLogin{Peer: "203.0.113.8", Account: "[accepted]", Open: true, Title: "sshd: [accepted]"},
			fakeLogin{Peer: "203.0.113.9", Account: "deploy", Open: true, To: "127.0.0.1:8099"},
			fakeLogin{Peer: "192.0.2.50", Account: "kyuu-enforce", By: "publickey", At: now - 1, Open: true, Title: "sshd: kyuu-enforce@notty"},
		)
		before := s.firewall(t)
		ask := func(since time.Duration) EnforceReceipt {
			return s.enforce(t, EnforceRequest{Op: EnforceLogins, Since: since})
		}
		rc := ask(30 * day * time.Second)
		login := func(addr, how, account string, ago int, open bool) HostLogin {
			return HostLogin{Addr: netip.MustParseAddr(addr), How: how, Account: account, Ago: time.Duration(ago) * time.Second, Open: open}
		}
		want := []HostLogin{
			login("2001:db8:1::7", "key", "deploy", 600, true),
			login("203.0.113.5", "password", "deploy", 500, true),
			login("203.0.113.6", "login", "admin", 0, true),
			login("192.0.2.50", "key", "kyuu-enforce", 1, true),
			login("192.0.2.50", "key", "kyuu-enforce", 1, false),
			login("2001:db8:1::7", "key", "deploy", 600, false),
			login("203.0.113.4", "key", "root", 2*day, false),
		}
		if !reflect.DeepEqual(rc.Logins, want) || !rc.LoginsRead.Open || !rc.LoginsRead.Log {
			t.Errorf("logins\n got %+v\nwant %+v", rc.Logins, want)
		}
		if len(rc.Actions) != 1 || rc.Actions[0].State != RulesInEffect {
			t.Errorf("the rules do not come along: %+v", rc.Actions)
		}
		if rc := ask(time.Hour); slices.ContainsFunc(rc.Logins, func(l HostLogin) bool { return l.Account == "root" }) {
			t.Errorf("older than asked for: %+v", rc.Logins)
		}
		if after := s.firewall(t); !reflect.DeepEqual(after, before) {
			t.Error("the firewall changed")
		}

		// What cannot be read is named.
		last := len(before.Logins) - 1
		s.edit(t, func(fw *fakeFirewall) { fw.Logins[last].By = "" })
		if rc := ask(5 * time.Second); rc.LoginsRead.Log || !rc.LoginsRead.Open {
			t.Errorf("KYUU has just logged in, and the journal does not have it: %+v", rc)
		}
		for _, program := range []string{`users:(("dropbear",pid=7,fd=4))`, " "} {
			s.edit(t, func(fw *fakeFirewall) { fw.Logins[last].Program = program })
			if rc := ask(5 * time.Second); rc.LoginsRead.Open {
				t.Errorf("KYUU has just logged in, and ss has only %q for it: %+v", program, rc)
			}
			// Without a login of KYUU nothing but the names tells.
			s.ssh = ""
			if rc := ask(5 * time.Second); !rc.LoginsRead.Open {
				t.Errorf("others are known: %+v", rc)
			}
			s.edit(t, func(fw *fakeFirewall) { fw.Logins = fw.Logins[last:] })
			if rc := ask(5 * time.Second); rc.LoginsRead.Open {
				t.Errorf("ss has only %q: %+v", program, rc)
			}
			s.ssh = "192.0.2.50 50011 22"
			s.edit(t, func(fw *fakeFirewall) { fw.Logins = before.Logins })
		}
		if err := os.Remove(filepath.Join(s.dir, "ss")); err != nil {
			t.Fatal(err)
		}
		if rc := ask(30 * day * time.Second); rc.LoginsRead.Open || !rc.LoginsRead.Log || slices.ContainsFunc(rc.Logins, func(l HostLogin) bool { return l.Open }) {
			t.Errorf("without ss: %+v", rc)
		}
		if err := os.Remove(filepath.Join(s.dir, "journalctl")); err != nil {
			t.Fatal(err)
		}
		if rc := ask(30 * day * time.Second); rc.LoginsRead.Open || rc.LoginsRead.Log || len(rc.Logins) != 0 || len(rc.Actions) != 1 {
			t.Errorf("without ss and journalctl: %+v", rc)
		}
	})
}

// One action blocks a list of addresses. Each ends by itself, and nobody who runs the server is among them.
func TestEnforceScriptBlocksAList(t *testing.T) {
	const id, other = "enf_00000000000a", "enf_00000000000b"
	shells := enforceShells(t)
	for name, tools := range map[string][]string{
		"nftables": {"nft", "iptables", "ip6tables"}, "ipset": {"ipset", "iptables", "ip6tables"}, "iptables": {"iptables", "ip6tables"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newFakeServer(t, shells[len(shells)-1], true, tools...)
			s.login(t, fakeLogin{Peer: "198.51.100.77", Account: "admin", Open: true})
			if err := os.MkdirAll(filepath.Join(s.dir, "proc", "net"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, "proc", "net", "fib_trie"), []byte("     |-- 203.0.113.250\n        /32 host LOCAL\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			s.edit(t, func(fw *fakeFirewall) {
				fw.Chains["iptables"][0].Rules = []fakeRule{{Text: "-s 203.0.113.200/32 -j DROP"}}
			})
			soon, late := s.expires(t, time.Hour), s.expires(t, 3*time.Hour)
			req := EnforceRequest{Op: EnforceApply, ID: id, Kind: ActionBlockSources, Expires: late, Allow: []string{"198.18.5.0/24"}, Owners: []string{"192.0.2.7"}}
			skipped := []SkippedSource{{"300.1.1.1", "invalid"}}
			for _, o := range [][2]string{{"127.0.0.1", "protected"}, {"203.0.113.250", "self"}, {"198.51.100.77", "ssh"}, {"10.1.2.3", "allowed"},
				{"198.18.5.9", "allowed"}, {"192.0.2.7", "owner"}} {
				req.Sources = append(req.Sources, SourceBlock{o[0], late})
				skipped = append(skipped, SkippedSource{o[0], o[1]})
			}
			var want []SourceBlock
			for i := range 300 {
				b := SourceBlock{netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(i)}).String(), late}
				if i%10 == 0 {
					b.Source = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 9, byte(i / 256), byte(i)}), 64).String()
				}
				if i%2 == 0 {
					b.Expires = soon
				}
				want = append(want, b)
			}
			req.Sources = append(req.Sources, want...)
			if name == "iptables" {
				for _, b := range want[256:] {
					skipped = append(skipped, SkippedSource{b.Source, "limit"})
				}
				want = want[:256]
			}
			now := time.Unix(s.firewall(t).Now, 0)
			body, err := req.Render(now)
			if err != nil {
				t.Fatal(err)
			}
			rc := s.run(t, strings.Replace(body, "sources=306\n", "sources=307\n300.1.1.1 60\n", 1))
			if !rc.OK() || !reflect.DeepEqual(rc.Skipped, skipped) || !rc.Sources[id].Holds(want, now) || rc.Sources[id].N != len(want) {
				t.Fatalf("%s, skipped %v, %v", rc.Error, rc.Skipped, rc.Sources)
			}
			second := EnforceRequest{Op: EnforceApply, ID: other, Kind: ActionBlockSources, Expires: soon, Sources: []SourceBlock{{"198.18.0.1", soon}}}
			if rc := s.enforce(t, second); !rc.OK() {
				t.Fatal(rc.Error)
			}

			// One more, one that may go, and one that has turned out to be an owner.
			change := req
			change.Op, change.Sources = EnforceChange, []SourceBlock{{"198.19.0.1", late}, {Source: want[3].Source}}
			change.Owners = append(change.Owners, want[5].Source)
			rc = s.enforce(t, change)
			if name == "iptables" {
				if err := rc.failure("web-1", EnforceChange); !errors.Is(err, ErrSourcesNotThere) {
					t.Fatal(err)
				}
			} else {
				want = append(slices.Delete(slices.Clone(want), 3, 6), want[4], change.Sources[0])
				if !rc.OK() || !rc.Sources[id].Holds(want, now) || !slices.Equal(rc.Skipped, []SkippedSource{{"198.18.0.5", "owner"}}) {
					t.Fatalf("%s, skipped %v, %v", rc.Error, rc.Skipped, rc.Sources)
				}
			}

			s.wait(t, 2*time.Hour)
			rc = s.enforce(t, EnforceRequest{Op: EnforceList})
			long := slices.DeleteFunc(slices.Clone(want), func(b SourceBlock) bool { return b.Expires.Equal(soon) })
			if got := rc.Sources[id]; got.N != len(long) || !got.Holds(want, now.Add(2*time.Hour)) || got.Holds(want, now) || rc.Sources[other].N != 0 {
				t.Fatalf("after two hours %v, want %d", rc.Sources, len(long))
			}
			if len(rc.Actions) != 2 || rc.Actions[0].State != RulesInEffect || rc.Actions[1].State != RulesEnded {
				t.Fatalf("after two hours: %+v", rc.Actions)
			}
			if rc := s.enforce(t, EnforceRequest{Op: EnforceRollback, ID: other}); !rc.OK() || kyuuRules(t, s)[other] != 0 || kyuuRules(t, s)[id] == 0 {
				t.Fatalf("undo: %s, left %v", rc.Error, kyuuRules(t, s))
			}
			if rc := s.enforce(t, EnforceRequest{Op: EnforceOff}); !rc.OK() || len(kyuuRules(t, s)) != 0 || len(s.firewall(t).IPSets) != 0 {
				t.Fatalf("stop: %s, left %v", rc.Error, kyuuRules(t, s))
			}
			if got := s.rules(t, "iptables INPUT"); !slices.Equal(got, []string{"-s 203.0.113.200/32 -j DROP"}) {
				t.Fatalf("the rules of others: %q", got)
			}
		})
	}
}
