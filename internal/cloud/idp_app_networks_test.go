package cloud

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// The normal ways in which programs change their address stay silent, and so does everything that KYUU has not watched
// for long enough.
func TestAppSignInFromNewNetwork(t *testing.T) {
	const home, office, thief = "198.51.100.20", "192.0.2.7", "203.0.113.9"
	const day = 24 * time.Hour
	// daily returns four sign-ins on each of the days from..to-1, at an address by day.
	daily := func(app string, from, to int, addr func(day int) string) (out []signInEvent) {
		for d := from; d < to; d++ {
			for h := range 4 {
				e := appEvent(at(time.Duration(d)*day+time.Duration(h*5+1)*time.Hour), addr(d), app, signInSucceeded)
				e.asn = 64500
				out = append(out, e)
			}
		}
		return out
	}
	same := func(addr string) func(int) string { return func(int) string { return addr } }
	stolen := func(app string, d int, change func(*signInEvent)) []signInEvent {
		e := appEvent(at(time.Duration(d)*day+7*time.Hour), thief, app, signInSucceeded)
		e.asn, e.keyID = 64501, "44444444-0000-4000-8000-000000000004"
		if change != nil {
			change(&e)
		}
		return []signInEvent{e}
	}
	steady := daily("billing", 0, 12, same(home))

	for name, tc := range map[string]struct {
		events   []signInEvent
		lookback time.Duration // default 24h
		first    int           // day of the first audit, default 1
		last     int           // day of the last audit, default 12
		want     []string
	}{
		"stolen key":                {events: append(stolen("billing", 11, nil), steady...), want: []string{"MEDIUM billing"}},
		"stolen key, mail of all":   {events: append(stolen("mailer", 11, nil), daily("mailer", 0, 12, same(home))...), want: []string{"HIGH mailer"}},
		"same provider as before":   {events: append(stolen("billing", 11, func(e *signInEvent) { e.asn = 64500 }), steady...), want: []string{"LOW billing"}},
		"reported for a week":       {events: append(stolen("billing", 11, nil), daily("billing", 0, 18, same(home))...), last: 17, want: []string{"MEDIUM billing"}},
		"a week later":              {events: append(stolen("billing", 11, nil), daily("billing", 0, 20, same(home))...), last: 20},
		"first audit":               {events: append(stolen("billing", 11, nil), steady...), lookback: 7 * day, first: 12},
		"watched for five days":     {events: append(stolen("billing", 5, nil), daily("billing", 0, 6, same(home))...), last: 6},
		"runs once a week":          {events: append(stolen("billing", 22, nil), slices.Concat(daily("billing", 0, 1, same(home)), daily("billing", 7, 8, same(home)), daily("billing", 14, 15, same(home)))...), last: 23},
		"hosted runners":            {events: daily("billing", 0, 12, func(d int) string { return fmt.Sprintf("2001:db8:%x::1", d) })},
		"server and hosted runners": {events: append(daily("billing", 0, 12, func(d int) string { return fmt.Sprintf("2001:db8:%x::1", d/2) }), steady...)},
		"tested from two places before": {events: slices.Concat(stolen("billing", 11, nil), steady,
			daily("billing", 2, 3, same(office)), daily("billing", 4, 5, same("2001:db8:5::7")))},
		"server on Azure":          {events: append(stolen("billing", 11, func(e *signInEvent) { e.asn = microsoftASN }), steady...)},
		"federated identity":       {events: append(stolen("billing", 11, func(e *signInEvent) { e.keyless = true }), steady...)},
		"application of Microsoft": {events: append(stolen("billing", 11, func(e *signInEvent) { e.owner = "72f988bf-86f1-41af-91ab-2d7cd011db47" }), steady...)},
		"three programs move": {events: slices.Concat(steady, daily("backup", 0, 12, same(home)), daily("report", 0, 12, same(home)),
			stolen("billing", 11, nil), stolen("backup", 11, nil), stolen("report", 11, nil)), want: []string{"MEDIUM backup +2"}},
	} {
		t.Run(name, func(t *testing.T) {
			lookback, first, last := max(tc.lookback, day), max(tc.first, 1), tc.last
			if last == 0 {
				last = 12
			}
			const target = "entra_id:tenant:sign_in_logs"
			rights := []core.Fact{core.NewFact(CollectorIDEntraApps, "entra_id:tenant:apps", FactKindIdPApp, "mailer",
				map[string]any{"app_id": "mailer", "high_impact_permissions": []string{"Mail.Read"}})}
			var stored []core.Fact
			for d := first; d <= last; d++ {
				now := at(time.Duration(d) * day)
				var seen []signInEvent
				for _, e := range tc.events {
					if e.at.After(now.Add(-lookback)) && !e.at.After(now) {
						seen = append(seen, e)
					}
				}
				stored = TrackAppNetworks(target, appNetworkFacts(CollectorIDEntraSignIns, target, observeAppNetworks(seen, "entra_id", "tenant"), now), stored, rights, now)
			}
			got, err := newNetworkRule.Evaluate(t.Context(), core.NewEvalContext(stored, nil, at(time.Duration(last)*day)))
			if err != nil {
				t.Fatal(err)
			}
			reg := core.NewRegistry()
			if err := RegisterAll(reg); err != nil {
				t.Fatal(err)
			}
			got = remediation.AttachRemediations(reg, got, stored)
			assertSignInCopy(t, got)
			var want []string
			for _, w := range tc.want {
				want = append(want, RuleIdPSPNewNetwork+" "+w)
			}
			wantFindings(t, got, want...)
			for _, f := range got {
				if said := strings.Join(noteTexts(f), " "); !strings.Contains(said, "It signed in with this key: 44444444-0000-4000-8000-000000000004") {
					t.Errorf("notes %q", said)
				}
			}
		})
	}
}
