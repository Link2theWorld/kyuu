package anomaly

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVisitorsOfALog(t *testing.T) {
	const from = "203.0.113.7"
	var lines []string
	at := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	get := func(ip, path string, status int, browser, forwarded string) {
		lines = append(lines, fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" %d 512 "-" "%s" "%s"`,
			ip, at.Format("02/Jan/2006:15:04:05 -0700"), path, status, browser, forwarded))
	}
	every := time.Minute
	page := func(ip, browser, forwarded string) {
		for _, path := range []string{"/posts/1", "/site.css", "/site.js"} {
			get(ip, path, 200, browser, forwarded)
		}
		at = at.Add(every)
	}
	for name, tc := range map[string]struct {
		write func()
		want  []string
	}{
		"three browsers": {func() {
			every = 20 * time.Minute
			for i := range 12 {
				page(from, fmt.Sprintf("Browser/%d", i%3), "-")
			}
		}, []string{from}},
		"a tool with the names of three browsers": {func() {
			for i := range 60 {
				page(from, fmt.Sprintf("Browser/%d", i%3), "-")
				get(from, "/.env", 404, "Browser/1", "-")
			}
		}, nil},
		"three browsers that mostly guess": {func() {
			every = 20 * time.Minute
			for i := range 12 {
				page(from, fmt.Sprintf("Browser/%d", i%3), "-")
				for j := range 5 {
					get(from, fmt.Sprintf("/guess/%d-%d", i, j), 404, "Browser/1", "-")
				}
			}
		}, nil},
		"the browsers of a home": {func() {
			every = 20 * time.Minute
			for i := range 12 {
				page("2001:db8:1:2::"+fmt.Sprint(i%3+1), fmt.Sprintf("Browser/%d", i%3), "-")
			}
		}, []string{"2001:db8:1:2::/64"}},
		"two browsers": {func() {
			every = 20 * time.Minute
			for i := range 12 {
				page(from, fmt.Sprintf("Browser/%d", i%2), "-")
			}
		}, nil},
		"one browser of three visitors": {func() {
			every = time.Hour
			for i := range 4 {
				page(from, "Browser/1", fmt.Sprintf("198.51.100.%d, 192.0.2.1", i%3+1))
			}
		}, []string{from}},
		"visits on different days": {func() {
			for i := range 4 {
				page(from, fmt.Sprintf("Browser/%d", i), "-")
				at = at.Add(15 * time.Hour)
			}
		}, nil},
		"a tool with a new name for each request": {func() {
			for i := range 300 {
				path := []string{"/posts/1", "/site.css", "/posts/2", "/site.js", "/.env"}[i%5]
				get(from, path, 200, fmt.Sprintf("Browser/%d", i), fmt.Sprintf("198.51.100.%d", i%250))
				at = at.Add(time.Second)
			}
		}, nil},
		"visitors among the names of a tool": {func() {
			every = time.Hour
			for i := range 4 {
				page(from, fmt.Sprintf("Browser/%d", i%3), "-")
				for j := range 50 {
					get(from, "/posts/1", 200, fmt.Sprintf("Tool/%d-%d", i, j), "-")
				}
			}
		}, []string{from}},
		"one program all day long": {func() {
			for range 10 * 12 {
				get(from, "/feed", 200, "Reader/1", "-")
				at = at.Add(5 * time.Minute)
			}
		}, []string{from}},
		"a slow scan": {func() {
			for i := range 10 * 12 {
				get(from, fmt.Sprintf("/guess/%d", i), []int{404, 404, 200, 403}[i%4], "Browser/1", "-")
				at = at.Add(5 * time.Minute)
			}
		}, nil},
		"guesses of a password all day long": {func() {
			for range 10 * 12 {
				get(from, "/wp-login.php", 200, "Browser/1", "-")
				at = at.Add(5 * time.Minute)
			}
		}, nil},
		"looks for what every site has": {func() {
			for range 10 * 12 {
				get(from, "/robots.txt", 200, "Bot/1", "-")
				at = at.Add(5 * time.Minute)
			}
		}, nil},
		"a header that a client can write": {func() {
			every = 20 * time.Minute
			for i := range 12 {
				page("198.51.100.1, "+from, fmt.Sprintf("Browser/%d", i%3), "-")
			}
		}, nil},
		"a proxy on the same network": {func() {
			every = 20 * time.Minute
			for i := range 12 {
				page("10.0.0.7", fmt.Sprintf("Browser/%d", i%3), "-")
			}
		}, nil},
		"many addresses, and then a proxy": {func() {
			for i := range maxVisited + 10 {
				get(fmt.Sprintf("10.%d.%d.1", i/250, i%250), "/", 200, "Bot/1", "-")
				get(fmt.Sprintf("2001:db8:%x::1", i), "/", 200, "Bot/1", "-")
			}
			at, every = at.Add(time.Hour), time.Hour
			for i := range 6 {
				page(from, fmt.Sprintf("Browser/%d", i%3), "-")
			}
		}, []string{from}},
	} {
		t.Run(name, func(t *testing.T) {
			lines, every = nil, time.Minute
			tc.write()
			path := filepath.Join(t.TempDir(), "access.log")
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, before := range []bool{false, true} { // whether all of it was there before KYUU began to read
				var got []string
				w, err := NewLogTailWatcher(LogTailWatcherConfig{
					AccessLogPaths: []string{path}, StartAtEnd: before,
					OnVisitors: func(_ context.Context, v Visitors) { got = append(got, v.IP) },
				})
				if err != nil {
					t.Fatal(err)
				}
				if before {
					n, err := w.PollOnce(context.Background())
					if err != nil || n != 0 {
						t.Fatalf("%d events, %v", n, err)
					}
				} else if _, err := w.Drain(context.Background()); err != nil {
					t.Fatal(err)
				}
				if len(got) > 4 {
					t.Errorf("told %d times", len(got))
				}
				if got = slices.Compact(got); !slices.Equal(got, tc.want) {
					t.Errorf("read from the start %v: %v, want %v", !before, got, tc.want)
				}
			}
		})
	}
}

// Caddy writes the headers of a request into its log.
func TestForwardedFor(t *testing.T) {
	for line, want := range map[string]string{
		`{"ts":1765267200,"status":200,"request":{"remote_ip":"203.0.113.7","method":"GET","uri":"/","headers":{"X-Forwarded-For":["198.51.100.9"]}}}`:         "198.51.100.9",
		`{"time":"2026-12-09T08:00:00Z","status":200,"remote_addr":"203.0.113.7","request":"GET / HTTP/1.1","http_x_forwarded_for":"198.51.100.9, 192.0.2.1"}`: "198.51.100.9",
		`203.0.113.7 - - [09/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Browser/1" "2001:db8::9"`:                                                    "2001:db8::9",
		`203.0.113.7 - - [09/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Browser/1" "-"`:                                                              "",
		`203.0.113.7 - - [09/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Browser/1" host=www.example.com`:                                             "",
		`203.0.113.7 - - [09/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Browser/1"`:                                                                  "",
		`203.0.113.7 - - [09/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Browser/1" "999.1.1.1"`:                                                      "",
	} {
		e, ok := new(logFormat).parse(line, time.Now())
		if !ok || e.Forwarded != want {
			t.Errorf("%v %q, want %q: %s", ok, e.Forwarded, want, line)
		}
	}
}
