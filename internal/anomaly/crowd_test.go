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

// crowdLog holds n requests, each from another address, and somebody else's visit after them.
func crowdLog(n int, address func(int) string, request string, status int) []string {
	var lines []string
	at := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	for i := range n {
		lines = append(lines, accessLine(address(i), at, request, status))
		at = at.Add(5 * time.Second)
	}
	return append(lines, accessLine("203.0.113.9", at.Add(3*time.Minute), "GET /", 200))
}

func TestCrowdEvent(t *testing.T) {
	oneProvider := func(i int) string { return fmt.Sprintf("2001:db8:4%x:%x::1", i%16, i+1) }
	events, notices, _ := readLogs(t, nil, crowdLog(30, oneProvider, "POST /api/v1/auth/register", 201))
	if len(events) != 1 || len(notices) != 0 {
		t.Fatalf("%d events, want one for the crowd: %+v, notices %+v", len(events), events, notices)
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

// Clients from everywhere cannot be blocked, so the owner hears about them and nothing waits for an answer.
func TestCrowdFromEverywhere(t *testing.T) {
	everywhere := func(i int) string { return fmt.Sprintf("2001:db8:%x::1", 16*i) }
	events, notices, _ := readLogs(t, nil, crowdLog(60, everywhere, "POST /api/v1/auth/register", 201))
	if len(events) != 0 || len(notices) != 1 {
		t.Fatalf("events %+v, notices %+v", events, notices)
	}
	n := notices[0]
	if n.Rule != core.RuleLiveCrowdClaims || n.Client != "" || n.Hostname != "app.example.test" || n.Evidence["clients"].(int) < 40 ||
		n.Evidence["accepted"] != n.Evidence["clients"] || n.Evidence["request"] != "POST /api/v1/auth/register" {
		t.Errorf("notice: %+v", n)
	}
}

func TestCrowdOfSignInsFromEverywhere(t *testing.T) {
	everywhere := func(i int) string { return fmt.Sprintf("2001:db8:%x::1", 16*i) }
	_, notices, _ := readLogs(t, nil, crowdLog(60, everywhere, "POST /api/v1/auth/login", 401))
	if len(notices) != 1 || notices[0].Rule != core.RuleLiveCrowdSignIns {
		t.Fatalf("notices: %+v", notices)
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
