package anomaly

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

var noon = time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)

func TestSignUpNotices(t *testing.T) {
	signUps := func(n int, every time.Duration, status int) []string {
		var lines []string
		for i := range n {
			at := noon.Add(time.Duration(i) * every)
			lines = append(lines,
				accessLine("203.0.113.8", at, "GET /register", 200),
				accessLine("203.0.113.8", at.Add(9*time.Second), "POST /api/v1/auth/register/check", 200),
				accessLine("203.0.113.8", at.Add(20*time.Second), "POST /api/v1/auth/register", status))
		}
		return lines
	}
	for _, tc := range []struct {
		name  string
		lines []string
		want  []int // accounts
	}{
		{"three people of one office", signUps(3, 5*time.Minute, 201), nil},
		{"one account every eight minutes", signUps(12, 8*time.Minute, 201), []int{5, 6, 7, 8, 9, 10, 11, 12}},
		{"a redirect to the start page", signUps(5, time.Minute, 302), []int{5}},
		{"a form with mistakes", signUps(9, time.Minute, 422), nil},
		{"one account an hour", signUps(12, time.Hour, 201), nil},
	} {
		_, notices, _ := readLogs(t, nil, tc.lines)
		var got []int
		for _, n := range notices {
			// The step before the last one counts apart, and as often.
			if n.Rule != core.RuleLiveSignUps || n.Client != "203.0.113.8" {
				t.Errorf("%s: %+v", tc.name, n)
			} else if n.Evidence["request"] == "POST /api/v1/auth/register" {
				got = append(got, n.Evidence["count"].(int))
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: told about %v accounts, want %v", tc.name, got, tc.want)
		}
	}
}

func TestGatewayChangeNotices(t *testing.T) {
	for _, tc := range []struct {
		name, ip, request string
		status            int
		want              string // what changed
	}{
		{"new key", "203.0.113.8", "POST /key/generate", 200, "key"},
		{"new model", "203.0.113.8", "POST /model/new", 200, "model"},
		{"settings", "203.0.113.8", "POST /config/update", 200, "settings"},
		{"tool server", "2001:db8:1:2::3", "POST /v1/mcp/server", 201, "tool"},
		{"tool with an ID", "203.0.113.8", "POST /api/v1/tools/id/web_search/update", 200, "tool"},
		{"upstream of One API", "203.0.113.8", "PUT /api/channel/", 200, "model"},
		{"code test", "203.0.113.8", "POST /guardrails/test_custom_code", 200, "test"},
		{"other guardrail", "203.0.113.8", "DELETE /guardrails/7f3c", 200, "settings"},

		{"refused", "203.0.113.8", "POST /key/generate", 401, ""},
		{"only looked", "203.0.113.8", "GET /credentials", 200, ""},
		{"from the own network", "10.0.0.8", "POST /key/generate", 200, ""},
		{"from the server itself", "127.0.0.1", "POST /key/generate", 200, ""},
		{"over Tailscale", "100.101.102.103", "POST /key/generate", 200, ""},
		{"behind a proxy that hides the client", "172.68.10.4", "POST /key/generate", 200, ""},
		{"a visitor asks the model", "203.0.113.8", "POST /v1/chat/completions", 200, ""},
		{"a visitor of some other site", "203.0.113.8", "POST /user/new", 201, ""},
	} {
		events, notices, _ := readLogs(t, nil, []string{accessLine(tc.ip, noon, tc.request, tc.status)})
		switch {
		case tc.want == "" && len(notices) != 0, tc.want != "" && len(notices) != 1:
			t.Errorf("%s: notices %+v", tc.name, notices)
		case tc.want != "" && (notices[0].Rule != core.RuleLiveGatewayChange || notices[0].Evidence["change"] != tc.want || notices[0].Hostname != "app.example.test" || !notices[0].At.Equal(noon)):
			t.Errorf("%s: %+v", tc.name, notices[0])
		}
		requireNoEvents(t, events)
	}
	_, notices, _ := readLogs(t, nil, []string{accessLine("2001:db8:1:2::3", noon, "POST /key/generate", 200)})
	if len(notices) != 1 || notices[0].Client != "2001:db8:1:2::/64" {
		t.Errorf("client of an IPv6 address: %+v", notices)
	}
}

func TestAdministratorsChangeTheGateway(t *testing.T) {
	for method, want := range map[string]int{"publickey": 0, "password": 1} { // somebody may have guessed a password
		login := fmt.Sprintf("%s edge-01 sshd[2001]: Accepted %s for alice from 203.0.113.8 port 50100 ssh2", noon.Format(time.RFC3339), method)
		events, notices, _ := readLogs(t, []string{login}, []string{accessLine("203.0.113.8", noon.Add(time.Hour), "POST /key/generate", 200)})
		if len(notices) != want {
			t.Errorf("%s: notices %+v", method, notices)
		}
		requireNoEvents(t, events)
	}
}

// traffic returns perMinute requests in each of the minutes, one address after the other.
func traffic(from time.Time, perMinute ...int) []string {
	var lines []string
	for m, n := range perMinute {
		for i := range n {
			at := from.Add(time.Duration(m)*time.Minute + time.Duration(i)*time.Minute/time.Duration(n))
			lines = append(lines, accessLine(fmt.Sprintf("203.0.113.%d", i%250), at, "GET /", 200))
		}
	}
	return lines
}

func minutes(n, perMinute int) []int { return slices.Repeat([]int{perMinute}, n) }

func TestSurgeNotices(t *testing.T) {
	at := func(m int) time.Time { return noon.Add(time.Duration(m) * time.Minute) }
	flood := func(from time.Time, n int) []string {
		var lines []string
		for i := range n {
			lines = append(lines, accessLine(fmt.Sprintf("2001:db8:%x::1", i), from.Add(time.Duration(i)*5*time.Millisecond), "GET /x", 404))
		}
		return lines
	}
	for _, tc := range []struct {
		name  string
		lines []string
		want  []int // requests in the busiest minute
	}{
		{"three times the usual", slices.Concat(traffic(noon, minutes(20, 60)...), flood(at(20), 2900)), nil},
		{"one minute", slices.Concat(traffic(noon, minutes(20, 60)...), flood(at(20), 3500)), []int{surgeMin}},
		{"nothing known about the usual", slices.Concat(traffic(noon, minutes(8, 60)...), flood(at(8), 3500)), nil},
		{"a site that is busy all day", traffic(noon, append(minutes(20, 1000), 4000)...), nil},
		{"an afternoon that gets busier", traffic(noon, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 600, 900, 1200, 1500, 1500, 1500, 1500, 1500, 2000, 2500, 3000, 3200, 3200), nil},
	} {
		events, notices, _ := readLogs(t, nil, tc.lines)
		var got []int
		for _, n := range notices {
			got = append(got, n.Evidence["requests_per_minute"].(int))
			if n.Rule != core.RuleLiveTrafficSurge || n.Client != "" || n.Evidence["usual_per_minute"] != 60 || n.Evidence["missing_percent"] != 100 || n.Evidence["clients"] != surgeMin {
				t.Errorf("%s: %+v", tc.name, n)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v requests, want %v", tc.name, got, tc.want)
		}
		requireNoEvents(t, events)
	}
}

func TestSurgeNamesItsBusiestClient(t *testing.T) {
	lines := traffic(noon, minutes(20, 60)...)
	for i := range 3500 {
		ip := "198.51.100.9"
		if i%10 == 0 {
			ip = "203.0.113.77"
		}
		lines = append(lines, accessLine(ip, noon.Add(20*time.Minute+time.Duration(i)*5*time.Millisecond), "GET /", 200))
	}
	_, notices, _ := readLogs(t, nil, lines)
	if len(notices) != 1 || notices[0].Client != "198.51.100.9" || notices[0].Evidence["client_percent"] != 90 || notices[0].Evidence["clients"] != 2 {
		t.Fatalf("notices: %+v", notices)
	}
}

func TestSurgeWatch(t *testing.T) {
	type step struct{ minutes, perMinute int }
	for _, tc := range []struct {
		name  string
		steps []step
		began []int // minutes in which a surge began
		peak  int
	}{
		{"it is over and comes back", []step{{30, 100}, {5, 6000}, {60, 100}, {5, 9000}, {30, 100}}, []int{30, 95}, 9000},
		{"it pauses for a while", []step{{30, 100}, {5, 6000}, {8, 100}, {5, 9000}, {30, 100}}, []int{30}, 9000},
		{"after an hour it is what the site has", []step{{30, 100}, {300, 6000}, {30, 100}, {30, 6000}}, []int{30}, 6000},
		{"the log is quiet before", []step{{20, 0}, {3, 4000}}, []int{20}, 4000},
	} {
		var w surgeWatch
		w.start(noon)
		var began []int
		peak, minute := 0, 0
		for _, s := range tc.steps {
			for range s.minutes {
				for i := range s.perMinute {
					before := w.began
					got, news, _ := w.observe(noon.Add(time.Duration(minute)*time.Minute+time.Duration(i)*time.Millisecond), "203.0.113.9", 200, func() tarpit.VisitKind { return tarpit.VisitPage })
					if before == 0 && w.began != 0 {
						began = append(began, minute)
						if !news {
							t.Errorf("%s: minute %d begins a surge without news", tc.name, minute)
						}
					}
					if news {
						peak = got.Requests
					}
				}
				minute++
			}
		}
		if !slices.Equal(began, tc.began) || peak != tc.peak {
			t.Errorf("%s: began in %v with up to %d requests, want %v and %d", tc.name, began, peak, tc.began, tc.peak)
		}
	}
}

// A list of flooders blocks everybody on it, so nobody who only opened the site while it happened may be there.
func TestFloodersAreNotVisitors(t *testing.T) {
	var w surgeWatch
	w.start(noon)
	told := make(map[string]bool)
	see := func(minute, second int, from string, kind tarpit.VisitKind) {
		at := noon.Add(time.Duration(minute)*time.Minute + time.Duration(second)*time.Second)
		if _, _, n := w.observe(at, from, 200, func() tarpit.VisitKind { return kind }); n > 0 {
			told[from] = true
		}
	}
	const known, reader, flooder, asks = "198.51.100.1", "198.51.100.2", "203.0.113.7", "198.51.100.3"
	for minute := range 60 {
		for second := range 60 {
			see(minute, second, known, tarpit.VisitPage)
			if minute < 40 {
				continue
			}
			for i := range 100 {
				see(minute, second, fmt.Sprintf("203.0.%d.%d", 114+i%4, second), tarpit.VisitPage)
			}
			see(minute, second, flooder, tarpit.VisitPage)
			if second%10 == 0 {
				see(minute, second, asks, tarpit.VisitPage)
			}
			kind := tarpit.VisitPage // that a page asks for while it is open
			if minute == 41 && second > 0 && second < 5 {
				kind = tarpit.VisitFile
			}
			if minute > 40 {
				see(minute, second, reader, kind)
			}
		}
	}
	if !told[flooder] || told[known] || told[reader] || told[asks] {
		t.Errorf("flooders: %v", told)
	}
}
