package incident

import (
	"slices"
	"testing"
	"time"
)

func TestGroup(t *testing.T) {
	at := func(hours float64) time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(hours * float64(time.Hour)))
	}
	attack := func(id, host, ip string, hours float64) Attack {
		return Attack{ID: id, Host: host, IP: ip, Verified: true, First: at(hours), Last: at(hours)}
	}
	with := func(a Attack, change func(*Attack)) Attack { change(&a); return a }
	const day = 24
	for name, tc := range map[string]struct {
		attacks []Attack
		want    [][]string
		why     []string // of the incident with several attacks
	}{
		"one address on two servers": {
			[]Attack{attack("a", "web", "192.0.2.7", 0), attack("b", "db", "192.0.2.7", 10*day)},
			[][]string{{"b", "a"}}, []string{WhyAddress},
		},
		"the address is only a claim": {
			[]Attack{attack("a", "web", "192.0.2.7", 0), with(attack("b", "db", "192.0.2.7", 10*day), func(a *Attack) { a.Verified = false })},
			[][]string{{"b"}, {"a"}}, nil,
		},
		"one secret from two countries": {
			[]Attack{with(attack("a", "web", "192.0.2.7", 0), func(a *Attack) { a.Decoys = []string{"k1"} }), with(attack("b", "web", "203.0.113.9", 5*day), func(a *Attack) { a.Decoys = []string{"k2", "k1"} })},
			[][]string{{"b", "a"}}, []string{WhyDecoy},
		},
		"one reads, another uses": {
			[]Attack{attack("a", "web", "192.0.2.7", 0), with(attack("b", "db", "203.0.113.9", 3), func(a *Attack) { a.ReadBy = []string{"192.0.2.0/24"} })},
			[][]string{{"b", "a"}}, []string{WhyHanded},
		},
		"neighbours within the hour": {
			[]Attack{attack("a", "web", "192.0.2.7", 0), attack("b", "web", "192.0.2.80", .5)},
			[][]string{{"b", "a"}}, []string{WhyNetwork, WhyTime},
		},
		"only neighbours, only at the same time, only the same browser": {
			[]Attack{
				attack("a", "web", "192.0.2.7", 0), attack("b", "web", "192.0.2.80", 5),
				attack("c", "web", "203.0.113.9", 0.5),
				with(attack("d", "web", "198.51.100.1", 9), func(a *Attack) { a.Tools = []string{"Mozilla/5.0"} }), with(attack("e", "web", "198.51.100.2", 12), func(a *Attack) { a.Tools = []string{"Mozilla/5.0"} }),
			},
			[][]string{{"e"}, {"d"}, {"b"}, {"c"}, {"a"}}, nil,
		},
		"a chain keeps the ID of the first": {
			[]Attack{
				with(attack("c", "db", "203.0.113.9", 40), func(a *Attack) { a.Decoys = []string{"k1"} }),
				with(attack("b", "web", "192.0.2.7", 20), func(a *Attack) { a.Decoys = []string{"k1"} }),
				attack("z", "mail", "192.0.2.7", 0),
			},
			[][]string{{"c", "b", "z"}}, []string{WhyDecoy, WhyAddress},
		},
		"addresses that everybody has behind a proxy": {
			[]Attack{
				attack("a", "web", "127.0.0.1", 0), attack("b", "db", "127.0.0.1", 10*day),
				attack("c", "web", "104.16.0.7", 20*day), attack("d", "db", "104.16.0.7", 30*day), attack("e", "db", "104.16.0.9", 30*day),
			},
			[][]string{{"d"}, {"e"}, {"c"}, {"b"}, {"a"}}, nil,
		},
		"a person took it out": {
			[]Attack{attack("a", "web", "192.0.2.7", 0), with(attack("b", "db", "192.0.2.7", 1), func(a *Attack) { a.Apart = true })},
			[][]string{{"b"}, {"a"}}, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := Group(tc.attacks)
			if len(got) != len(tc.want) {
				t.Fatalf("got %+v", got)
			}
			first := func(id string) time.Time {
				return tc.attacks[slices.IndexFunc(tc.attacks, func(a Attack) bool { return a.ID == id })].First
			}
			for i, in := range got {
				if !slices.Equal(in.Attacks, tc.want[i]) {
					t.Fatalf("got %+v", got)
				}
				for _, id := range in.Attacks {
					if first(id).Before(first(in.ID)) {
						t.Errorf("incident %s began with %s", in.ID, id)
					}
				}
				if len(in.Attacks) > 1 && !slices.Equal(in.Why, tc.why) {
					t.Errorf("why: %v", in.Why)
				}
			}
		})
	}
}
