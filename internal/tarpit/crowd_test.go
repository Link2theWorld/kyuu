package tarpit

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type crowdRequest struct {
	after        time.Duration
	method, path string
	status       int
}

type crowdLine struct {
	at     time.Duration
	source string
	req    crowdRequest
}

// come returns the lines of n clients, one every so often. Of the paths, %d becomes the number of the client.
func come(n int, every time.Duration, source func(i int) string, requests ...crowdRequest) []crowdLine {
	var lines []crowdLine
	for i := range n {
		at := time.Duration(i) * every
		for _, req := range requests {
			at += req.after
			if slices.Contains([]byte(req.path), '%') {
				req.path = fmt.Sprintf(req.path, i)
			}
			lines = append(lines, crowdLine{at, source(i), req})
		}
	}
	return lines
}

func crowdsIn(visits ...[]crowdLine) (crowds []Crowd, at []time.Duration) {
	lines := slices.Concat(visits...)
	slices.SortStableFunc(lines, func(a, b crowdLine) int { return int(a.at - b.at) })
	// Somebody else opens a page at the end.
	lines = append(lines, crowdLine{lines[len(lines)-1].at + crowdSettle, "203.0.113.9", crowdRequest{0, "GET", "/", 200}})
	d := NewCadenceDetector(DetectorConfig{ProductionAccessLogMode: true})
	start := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	for _, l := range lines {
		a := d.Observe(ProbeObservation{SourceIP: l.source, Timestamp: start.Add(l.at), Method: l.req.method, Path: l.req.path, StatusCode: l.req.status})
		for _, c := range a.Crowds {
			crowds, at = append(crowds, c), append(at, l.at)
		}
	}
	return crowds, at
}

// phone returns an address of a client in 2001:db8:40::/44, where every client has its own /64.
func phone(i int) string { return fmt.Sprintf("2001:db8:4%x:%x::%x", i%16, i+1, i+7) }

func request(after time.Duration, method, path string, status int) crowdRequest {
	return crowdRequest{after, method, path, status}
}

func TestCrowds(t *testing.T) {
	const s, m = time.Second, time.Minute
	v4 := func(networks int) func(int) string {
		return func(i int) string { return fmt.Sprintf("10.0.%d.%d", i%networks, i/networks+1) }
	}
	register := request(0, "POST", "/api/v1/auth/register", 201)
	for _, tc := range []struct {
		name   string
		lines  [][]crowdLine
		want   string // network of the first crowd
		check  func(c Crowd) bool
		within time.Duration
	}{
		{"an address for every registration", [][]crowdLine{come(60, 10*s, phone, register)}, "2001:db8:40::/44",
			func(c Crowd) bool { return c.Claims == 20 && c.Accepted == 20 && c.Route == "/api/v1/auth/register" }, 6 * m},
		{"with the page and a captcha first", [][]crowdLine{come(60, 10*s, phone, request(0, "GET", "/signup", 200), request(3*s, "GET", "/api/v1/captcha", 200), register)},
			"2001:db8:40::/44", func(c Crowd) bool { return c.Claims == 20 }, 6 * m},
		{"refused", [][]crowdLine{come(60, 10*s, phone, request(0, "POST", "/api/v1/redeem-coupon", 403))}, "2001:db8:40::/44",
			func(c Crowd) bool { return c.Claims == 20 && c.Accepted == 0 && c.Method == "POST" }, 6 * m},
		{"names of an API, one for each address", [][]crowdLine{come(60, 10*s, phone, request(0, "GET", "/api/v1/internal-%d", 404))}, "2001:db8:40::/44",
			func(c Crowd) bool { return c.Guesses == 20 }, 6 * m},
		{"four passwords for each address", [][]crowdLine{come(60, 20*s, phone, slices.Repeat([]crowdRequest{request(4*s, "POST", "/api/v1/auth/login", 401)}, 4)...)},
			"2001:db8:40::/44", func(c Crowd) bool { return c.SignIns == 20 }, 10 * m},
		{"one IPv4 network", [][]crowdLine{come(60, 10*s, v4(1), register)}, "10.0.0.0/24", nil, 6 * m},
		{"three IPv4 networks", [][]crowdLine{come(60, 10*s, v4(3), register)}, "10.0.0.0/22", nil, 6 * m},
		{"ten IPv4 networks", [][]crowdLine{come(60, 10*s, v4(10), register)}, "10.0.0.0/20", nil, 6 * m},
		{"next to customers of the same provider", [][]crowdLine{come(60, 10*s, phone, register),
			come(5, 2*m, func(i int) string { return fmt.Sprintf("2001:db8:4f:f%d::1", i) }, slices.Repeat([]crowdRequest{request(20*s, "GET", "/shop/%d", 200)}, 9)...)},
			"2001:db8:40::/44", func(c Crowd) bool { return c.Visitors > 0 && c.Visitors <= 5 }, 6 * m},
		{"from everywhere", [][]crowdLine{come(90, 10*s, func(i int) string { return fmt.Sprintf("10.%d.%d.1", i, i) }, register)}, "invalid Prefix",
			func(c Crowd) bool { return c.Claims == 40 }, 10 * m},
	} {
		crowds, at := crowdsIn(tc.lines...)
		if len(crowds) == 0 {
			t.Errorf("%s: nothing found", tc.name)
			continue
		}
		if c := crowds[0]; c.Network.String() != tc.want || (tc.check != nil && !tc.check(c)) || at[0] > tc.within {
			t.Errorf("%s: %+v after %s, want %s within %s", tc.name, c, at[0], tc.want, tc.within)
		}
	}
}

// Ordinary clients of one provider are no crowd, however many there are.
func TestPhonesOfOneProvider(t *testing.T) {
	const s = time.Second
	register := request(40*s, "POST", "/api/v1/auth/register", 201)
	home := []crowdRequest{request(s, "GET", "/api/v1/me", 200), request(s, "GET", "/api/v1/home", 200), request(9*s, "GET", "/api/v1/event/seat", 200), request(9*s, "GET", "/api/v1/messages", 200)}
	signIn := request(9*s, "POST", "/api/v1/auth/login", 200)
	wrong := request(9*s, "POST", "/api/v1/auth/login", 401)
	other := func(i int) string { return phone(i + 5000) }
	for name, lines := range map[string][][]crowdLine{
		"an app looks for a new version": {come(300, 10*s, phone, request(0, "GET", "/api/v1/version", 200))},
		"sessions that ended":            {come(300, 10*s, phone, request(0, "POST", "/api/v1/user/refresh", 401))},
		"sessions that ended, forbidden": {come(300, 10*s, phone, request(0, "POST", "/api/v1/user/refresh", 403))},
		"statistics of an app":           {come(300, 10*s, phone, request(0, "POST", "/api/v1/events", 204))},
		"sensors":                        {come(300, 10*s, phone, request(0, "POST", "/api/v1/telemetry", 200))},
		"a link that everybody opens":    {come(300, 10*s, phone, request(0, "GET", "/api/v1/share/spring-sale", 200))},
		"an app that is out of date":     {come(300, 10*s, phone, request(0, "GET", "/api/v1/feed", 404), request(s, "GET", "/api/v1/tips", 404))},
		"dead links of a search engine":  {come(300, 10*s, phone, request(0, "GET", "/2019/%d.html", 404), request(s, "GET", "/favicon.ico", 404))},
		"new members, a third of whom leave at once": {
			come(200, 15*s, phone, append([]crowdRequest{request(0, "GET", "/event", 200), register}, home...)...),
			come(100, 30*s, other, request(0, "GET", "/event", 200), register)},
		"members, a fifth of whom forgot the password": {
			come(240, 15*s, phone, append([]crowdRequest{request(0, "GET", "/login", 200), signIn}, home...)...),
			come(60, 60*s, other, request(0, "GET", "/login", 200), wrong, wrong)},
	} {
		if crowds, _ := crowdsIn(lines...); len(crowds) > 0 {
			t.Errorf("%s: %+v", name, crowds[0])
		}
	}
}

func TestCrowdStateIsBounded(t *testing.T) {
	d := newCrowdDetector()
	start := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	add := func(i int, at time.Duration) {
		d.observe(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(),
			&longHorizonProbe{ts: start.Add(at), method: "POST", normalizedRoute: "/register", statusReturned: 200})
	}
	for i := range 3 * maxCrowdVisits {
		add(i, time.Duration(i)*10*time.Millisecond)
	}
	left := 0
	for _, b := range d.blocks {
		left += len(b.left)
	}
	if len(d.visits) > maxCrowdVisits || len(d.visits) != d.lru.Len() || left > len(d.visits) || left != d.left[aimClaim] || len(d.waiting) > 2*maxCrowdVisits {
		t.Fatalf("%d visits, %d in the list, %d left (%d counted), %d waiting", len(d.visits), d.lru.Len(), left, d.left[aimClaim], len(d.waiting))
	}
	add(0, 3*crowdWindow)
	add(1, 5*crowdWindow)
	if len(d.visits) != 1 || len(d.blocks) != 0 || d.left != [crowdAims]int{} || d.users != [crowdAims]int{} {
		t.Fatalf("after a break: %d visits, %d blocks, left %v, users %v", len(d.visits), len(d.blocks), d.left, d.users)
	}
}
