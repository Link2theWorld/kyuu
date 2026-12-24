package anomaly

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func accessLine(ip string, at time.Time, request string, status int) string {
	return fmt.Sprintf("%s - - [%s] \"%s HTTP/1.1\" %d 64 \"-\" \"Mozilla/5.0 (X11; Linux x86_64)\" host=app.example.test",
		ip, at.Format("02/Jan/2006:15:04:05 -0700"), request, status)
}

// registrations returns the events of n registrations, each from another address, and of somebody else's visit after them.
func registrations(t *testing.T, n int, address func(int) string) []AnomalyEvent {
	t.Helper()
	var lines []string
	at := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	for i := range n {
		lines = append(lines, accessLine(address(i), at, "POST /api/v1/auth/register", 201))
		at = at.Add(5 * time.Second)
	}
	events, _ := runWatcher(t, nil, append(lines, accessLine("203.0.113.9", at.Add(3*time.Minute), "GET /", 200)))
	return events
}

func TestCrowdEvent(t *testing.T) {
	events := registrations(t, 30, func(i int) string { return fmt.Sprintf("2001:db8:4%x:%x::1", i%16, i+1) })
	if len(events) != 1 {
		t.Fatalf("%d events, want one for the crowd: %+v", len(events), events)
	}
	ev := events[0]
	if ev.Category != CategoryDistributedReplay || ev.Severity != core.RiskHigh || ev.SourceCIDR != "2001:db8:40::/44" || ev.SourceIP != "" || !ev.SourceVerified ||
		ev.Hostname != "app.example.test" || !slices.Contains(ev.Signals, signalOneShotSources) || ev.Metadata["claims"] != "20" {
		t.Errorf("event: %+v", ev)
	}
	bundle := BuildEvidenceBundle(events, ev.ObservedAt)
	if !slices.Equal(bundle.SourceCIDRs, []string{"2001:db8:40::/44"}) || len(bundle.SourceIPs)+len(bundle.Paths) != 0 ||
		!strings.Contains(bundle.Summary, "20 addresses") || !strings.Contains(bundle.Summary, "/api/v1/auth/register") {
		t.Errorf("bundle: %+v", bundle)
	}
	other := ev
	other.SourceCIDR = "2001:db8:80::/44"
	if CoalesceKey(ev) == CoalesceKey(other) {
		t.Error("crowds of two networks are taken for one")
	}
}

// Clients from everywhere cannot be blocked, so there is nothing to ask a person.
func TestCrowdFromEverywhere(t *testing.T) {
	events := registrations(t, 60, func(i int) string { return fmt.Sprintf("2001:db8:%x::1", 16*i) })
	if len(events) != 1 || events[0].Severity != core.RiskMedium || events[0].SourceCIDR != "" || events[0].SourceVerified {
		t.Fatalf("events: %+v", events)
	}
}

// One address of many that asked for the same thing did not do enough to be blocked, nor did the network of the last one.
func TestReplayNamesTheNetworkOfAll(t *testing.T) {
	signIns := func(address func(int) string) []AnomalyEvent {
		var lines []string
		for i := range 10 {
			lines = append(lines, accessLine(address(i), time.Date(2026, 4, 20, 14, 0, 9*i, 0, time.UTC), "POST /api/v1/auth/login", 401))
		}
		events, _ := runWatcher(t, nil, lines)
		return events
	}
	for _, tc := range []struct {
		name, want string
		address    func(int) string
	}{
		{"one provider", "2001:db8:40::/44", func(i int) string { return fmt.Sprintf("2001:db8:4%x::1", i) }},
		{"everywhere", "", func(i int) string { return fmt.Sprintf("198.51.%d.7", 100-i) }},
	} {
		events := signIns(tc.address)
		if len(events) == 0 || !slices.Contains(events[len(events)-1].Signals, "distributed_replay") {
			t.Errorf("%s: events %+v", tc.name, events)
			continue
		}
		if got := events[len(events)-1].SourceCIDR; got != tc.want {
			t.Errorf("%s: names %q, want %q", tc.name, got, tc.want)
		}
	}
}
