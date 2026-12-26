package containment

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// othersRules lists what the firewall of a server holds that is not of KYUU, in its order.
func othersRules(fw *fakeFirewall) []string {
	var out []string
	list := func(name string, chains []*fakeChain) {
		for _, c := range chains {
			if strings.HasPrefix(c.Name, "KYUU-") {
				continue
			}
			out = append(out, name+" "+c.Name)
			for _, r := range c.Rules {
				if !strings.Contains(r.Text, "-j KYUU-") {
					out = append(out, name+" "+c.Name+": "+r.Text)
				}
			}
		}
	}
	for name, chains := range fw.Chains {
		list(name, chains)
	}
	for name, t := range fw.Tables {
		if name != "inet kyuu" {
			list(name, t.Chains)
		}
	}
	slices.Sort(out) // by chain, whose rules carry their number
	return out
}

// The tests of the engine are worth as much as simWorld is like a server. Random steps go to it and to kyuu-enforce.sh:
// both give the same answer and end up with the same actions in effect. Meanwhile another program changes rules of its
// own on the server of the script, and none of the requests touches them. KYUU_STEPS is how many steps to take.
func TestSimulationAndScriptAgree(t *testing.T) {
	steps := 16
	if s := os.Getenv("KYUU_STEPS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		steps = n
	}
	onFirewalls(t, func(t *testing.T, s *fakeServer, backend string) {
		r := rand.New(rand.NewPCG(uint64(len(backend)), 1))
		w := newSimWorld(time.Unix(s.firewall(t).Now, 0).UTC(), "web-1")
		sim := w.servers["web-1"]
		ids := []string{"enf_00000000000a", "enf_00000000000b", "enf_00000000000c"}
		if backend == "nftables" {
			s.edit(t, func(fw *fakeFirewall) {
				fw.Tables = map[string]*fakeTable{"inet filter": {Chains: []*fakeChain{{Name: "input", Handle: 1, Spec: "type filter hook input priority 0; policy drop;"}}}}
			})
		}
		request := func() EnforceRequest {
			req := EnforceRequest{Op: EnforceApply, ID: ids[r.IntN(len(ids))], Expires: w.clock().Add([]time.Duration{time.Minute, 5 * time.Minute, time.Hour}[r.IntN(3)])}
			if r.IntN(4) == 0 {
				req.Op = EnforceRenew
			}
			switch r.IntN(10) {
			case 0, 1:
				req.Kind, req.Src = ActionBlockSource, "203.0.113.7"
			case 2:
				req.Kind, req.Src = ActionBlockSource, "2001:db8:7::/64"
			case 3:
				req.Kind, req.Src, req.Owners = ActionBlockSource, "203.0.113.0/28", []string{"203.0.113.8/32"}
			case 4:
				req.Kind, req.Proto, req.Port, req.RatePerSec, req.Burst = ActionRateLimitPort, "tcp", 8080, 20, 40
			case 5:
				req.Kind, req.Proto, req.Port, req.Allow = ActionRestrictServicePort, "tcp", 11434, []string{"198.51.100.0/24"}
			case 6:
				req.Kind, req.Domains = ActionBlockOOBEgress, []string{"oob.example.com"}
			case 7, 8:
				req = EnforceRequest{Op: EnforceRollback, ID: req.ID}
			case 9:
				req = EnforceRequest{Op: EnforceOff}
			}
			return req
		}
		// ask sends a request to both. fault is what fails on the server of the script.
		ask := func(what string, req EnforceRequest, fault string) {
			t.Helper()
			before := othersRules(s.firewall(t))
			s.fault = fault
			got := s.enforce(t, req)
			s.fault = ""
			if fault != "" {
				sim.refuse = 1
			}
			want, _ := w.Enforce(context.Background(), "web-1", req)
			if got.OK() != want.OK() || got.Op != want.Op || got.ID != want.ID || got.Expires != want.Expires || (got.Rules == 0) != (want.Rules == 0) {
				t.Fatalf("%s: the script says %+v, the simulation %+v", what, got, want)
			}
			if after := othersRules(s.firewall(t)); !reflect.DeepEqual(after, before) {
				t.Fatalf("%s: the rules of others\n%s\nwere\n%s", what, strings.Join(after, "\n"), strings.Join(before, "\n"))
			}
		}
		inEffect := func(rc EnforceReceipt) string {
			var out []string
			for _, a := range rc.Actions {
				out = append(out, fmt.Sprintf("%s %s %s", a.ID, a.State, a.Expires))
			}
			slices.Sort(out)
			return strings.Join(out, ", ")
		}
		for n := range steps {
			req, what := request(), ""
			switch r.IntN(12) {
			case 0, 1:
				d := []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}[r.IntN(3)]
				what = "wait " + d.String()
				w.wait(d)
				s.wait(t, d)
			case 2:
				what = "reboot"
				w.reboot("web-1")
				s.edit(t, func(fw *fakeFirewall) {
					delete(fw.Tables, "inet kyuu")
					for tool, chains := range fw.Chains {
						fw.Chains[tool] = slices.DeleteFunc(chains, func(c *fakeChain) bool { return strings.HasPrefix(c.Name, "KYUU-") })
						for _, c := range fw.Chains[tool] {
							c.Rules = slices.DeleteFunc(c.Rules, func(r fakeRule) bool { return strings.Contains(r.Text, "-j KYUU-") })
						}
					}
				})
			case 3, 4:
				// Somebody deletes a rule of KYUU.
				for _, id := range ids {
					rules := sim.rules[id]
					if rules == nil || w.state(rules) != RulesInEffect {
						continue
					}
					what = "one rule of " + id + " deleted"
					rules.have--
					s.edit(t, func(fw *fakeFirewall) { deleteRule(fw, r, id) })
					break
				}
			case 5:
				// The tools fail. Asked again, the server does it.
				what = fmt.Sprintf("%s %s %s, which fails", req.Op, req.Kind, req.ID)
				if req.Kind == ActionBlockOOBEgress || req.Op == EnforceOff {
					continue // its rules are in several places, and TestEnforceScriptNamesWhatIsLeft has them
				}
				if sim.rules[req.ID] == nil && req.Op == EnforceRollback {
					continue // there is nothing to do that could fail
				}
				fault := "fail:nft -f -"
				if backend == "iptables" {
					fault = "fail:tables-restore"
				}
				ask(what, req, fault)
				ask(what+" and is sent again", req, "")
			default:
				what = fmt.Sprintf("%s %s %s", req.Op, req.Kind, req.ID)
				ask(what, req, "")
			}
			if r.IntN(2) == 0 {
				s.edit(t, func(fw *fakeFirewall) { changeOthers(fw, r, n) })
			}
			if what == "" {
				continue
			}
			want, err := w.Enforce(context.Background(), "web-1", EnforceRequest{Op: EnforceList})
			if err != nil {
				t.Fatal(err)
			}
			if got := s.enforce(t, EnforceRequest{Op: EnforceList}); inEffect(got) != inEffect(want) {
				t.Fatalf("step %d, %s:\nthe script has     %s\nthe simulation has %s", n+1, what, inEffect(got), inEffect(want))
			}
		}
	})
}

// chainsOf returns all chains of a firewall in a fixed order.
func chainsOf(fw *fakeFirewall) []*fakeChain {
	var out []*fakeChain
	for _, tool := range []string{"iptables", "iptables mangle", "ip6tables", "ip6tables mangle"} {
		out = append(out, fw.Chains[tool]...)
	}
	for _, name := range []string{"inet filter", "inet kyuu"} {
		if t := fw.Tables[name]; t != nil {
			out = append(out, t.Chains...)
		}
	}
	return out
}

// deleteRule takes away one rule of an action.
func deleteRule(fw *fakeFirewall, r *rand.Rand, id string) {
	type place struct {
		c *fakeChain
		i int
	}
	var places []place
	for _, c := range chainsOf(fw) {
		for i, rule := range c.Rules {
			if strings.Contains(rule.Text, id) {
				places = append(places, place{c, i})
			}
		}
	}
	p := places[r.IntN(len(places))]
	p.c.Rules = slices.Delete(p.c.Rules, p.i, p.i+1)
}

// changeOthers adds or deletes a rule that is not of KYUU, somewhere among the others.
func changeOthers(fw *fakeFirewall, r *rand.Rand, n int) {
	chains := slices.DeleteFunc(chainsOf(fw), func(c *fakeChain) bool {
		return strings.HasPrefix(c.Name, "KYUU-") || fw.Tables["inet kyuu"] != nil && slices.Contains(fw.Tables["inet kyuu"].Chains, c)
	})
	c := chains[r.IntN(len(chains))]
	i := r.IntN(len(c.Rules) + 1)
	if i < len(c.Rules) && !strings.Contains(c.Rules[i].Text, "KYUU-") && r.IntN(3) == 0 {
		c.Rules = slices.Delete(c.Rules, i, i+1)
		return
	}
	text := fmt.Sprintf("-p tcp --dport %d -j ACCEPT", 9000+n)
	if !strings.HasPrefix(cmp.Or(c.Spec, "policy"), "policy") {
		text = fmt.Sprintf("tcp dport %d accept", 9000+n)
	}
	c.Rules = slices.Insert(c.Rules, i, fakeRule{Handle: fw.next(), Text: text})
}
