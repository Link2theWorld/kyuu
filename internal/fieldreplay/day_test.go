package fieldreplay

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// day writes the logs of an ordinary day: people, offices that share an address, crawlers, monitors, programs that poll, an
// owner at work, a restart and a broken release. More people or more days make it longer. A person does not get worse at
// typing passwords: three wrong ones in a row are the most.
type day struct {
	rng    *rand.Rand
	start  time.Time
	access []logLine
	ssh    []logLine
}

type logLine struct {
	at   time.Time
	text string
}

const (
	phoneUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
	page    = "https://" + defaultHost
)

func (d *day) get(at time.Time, ip, ua, method, path string, status int, referer string) {
	if h := at.Sub(d.start); h > 12*time.Hour && h < 12*time.Hour+4*time.Minute {
		status = 502 // the site restarts at noon
	}
	d.access = append(d.access, logLine{at, fmt.Sprintf("%s - - [%s] \"%s %s HTTP/1.1\" %d 512 \"%s\" \"%s\" host=%s",
		ip, at.Format("02/Jan/2006:15:04:05 -0700"), method, path, status, cmp.Or(referer, "-"), ua, defaultHost)})
}

func (d *day) sshd(at time.Time, format string, args ...any) {
	d.ssh = append(d.ssh, logLine{at, fmt.Sprintf("%s %s sshd[%d]: ", at.Format(time.RFC3339), logHost, 3000+len(d.ssh)) + fmt.Sprintf(format, args...)})
}

func (d *day) chance(percent int) bool { return d.rng.IntN(100) < percent }

func (d *day) pause(least, most time.Duration) time.Duration {
	return least + time.Duration(d.rng.Int64N(int64(most-least)))
}

// visit is one person on the site for a few minutes.
func (d *day) visit(at time.Time, ip string) {
	ua := defaultUA
	if d.chance(45) {
		ua = phoneUA
	}
	post := func(n int) string {
		return fmt.Sprintf("/blog/%s-%d", []string{"spring", "server", "travel", "recipe", "notes"}[n%5], n)
	}
	open := func(path string, status int, referer string) {
		d.get(at, ip, ua, "GET", path, status, referer)
		if status != 200 {
			return
		}
		for _, f := range []string{"/assets/site.css", "/assets/app.js", "/assets/logo.svg", "/assets/font.woff2"} {
			d.get(at.Add(d.pause(time.Millisecond, 400*time.Millisecond)), ip, ua, "GET", f, []int{200, 304}[d.rng.IntN(2)], page+path)
		}
		if d.chance(10) { // a post whose pictures are gone
			for i := range d.rng.IntN(6) {
				d.get(at.Add(time.Second), ip, ua, "GET", fmt.Sprintf("/uploads/2019/photo-%d.jpg", d.rng.IntN(400)+i), 404, page+path)
			}
		}
	}
	first := post(d.rng.IntN(60))
	switch {
	case d.chance(40):
		first = "/"
	case d.chance(8): // an old link from somewhere else
		open(fmt.Sprintf("/2018/%02d/old-post-%d", 1+d.rng.IntN(12), d.rng.IntN(80)), 404, "https://www.example.com/links")
		at = at.Add(d.pause(2*time.Second, 9*time.Second))
	}
	open(first, 200, "")
	if d.chance(25) {
		d.get(at.Add(time.Second), ip, ua, "GET", []string{"/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/.well-known/traffic-advice"}[d.rng.IntN(4)], 404, "")
	}
	for range d.rng.IntN(5) {
		at = at.Add(d.pause(4*time.Second, 90*time.Second))
		open(post(d.rng.IntN(60)), 200, page+first)
	}
	if d.chance(6) {
		at = at.Add(d.pause(5*time.Second, 20*time.Second))
		q := []string{"python+time.sleep%282%29", "how+to+union+two+tables+select", "nginx+%22or%22+condition", "what+is+%2Fetc%2Fpasswd", "summer+shoes"}[d.rng.IntN(5)]
		d.get(at, ip, ua, "GET", "/search?q="+q, 200, page+first)
	}
	if !d.chance(30) {
		return
	}
	// A member signs in and works in the app for a while.
	at = at.Add(d.pause(5*time.Second, 40*time.Second))
	open("/login", 200, page+first)
	wrong := 0
	if d.chance(15) {
		wrong = 1 + d.rng.IntN(3)
	}
	for range wrong {
		at = at.Add(d.pause(4*time.Second, 15*time.Second))
		d.get(at, ip, ua, "POST", "/api/v1/auth/login", 401, page+"/login")
	}
	if wrong == 3 && d.chance(50) { // forgot it
		at = at.Add(d.pause(5*time.Second, 20*time.Second))
		d.get(at, ip, ua, "POST", "/api/v1/auth/reset", 200, page+"/login")
		return
	}
	at = at.Add(d.pause(4*time.Second, 15*time.Second))
	d.get(at, ip, ua, "POST", "/api/v1/auth/login", 200, page+"/login")
	for range 3 + d.rng.IntN(25) {
		at = at.Add(d.pause(2*time.Second, 60*time.Second))
		n := d.rng.IntN(500)
		switch d.rng.IntN(12) {
		case 0:
			d.get(at, ip, ua, "POST", "/api/v1/tasks", []int{201, 201, 201, 422}[d.rng.IntN(4)], page+"/app")
		case 1:
			d.get(at, ip, ua, "PUT", fmt.Sprintf("/api/v1/tasks/%d", n), 200, page+"/app")
		case 2:
			d.get(at, ip, ua, "DELETE", fmt.Sprintf("/api/v1/tasks/%d", n), 204, page+"/app")
		case 3:
			d.get(at, ip, ua, "PATCH", fmt.Sprintf("/api/v1/tasks/%d", n), 200, page+"/app")
		case 4:
			status := 200
			if d.chance(8) { // deleted, or shared with somebody else
				status = []int{403, 404}[d.rng.IntN(2)]
			}
			d.get(at, ip, ua, "GET", fmt.Sprintf("/api/v1/projects/%d", n), status, page+"/app")
		default:
			d.get(at, ip, ua, "GET", []string{"/api/v1/me", "/api/v1/tasks", "/api/v1/notifications", "/api/v1/calendar"}[d.rng.IntN(4)], 200, page+"/app")
		}
	}
}

// crawl is a program that returns to pages it knows. Some are gone.
func (d *day) crawl(ip, ua string, pages int) {
	at := d.start.Add(d.pause(0, time.Hour))
	d.get(at, ip, ua, "GET", "/robots.txt", 200, "")
	every := 20 * time.Hour / time.Duration(pages)
	for range pages {
		at = at.Add(d.pause(every/2, every*3/2))
		if d.chance(35) {
			d.get(at, ip, ua, "GET", fmt.Sprintf("/2018/%02d/old-post-%d", 1+d.rng.IntN(12), d.rng.IntN(300)), []int{404, 404, 410, 301}[d.rng.IntN(4)], "")
		} else {
			d.get(at, ip, ua, "GET", fmt.Sprintf("/blog/spring-%d", d.rng.IntN(60)), 200, "")
		}
	}
}

func (d *day) poll(ip, ua, method, path string, status int, every time.Duration) {
	for at := d.start; at.Before(d.start.Add(24 * time.Hour)); at = at.Add(every) {
		d.get(at, ip, ua, method, path, status, "")
	}
}

func (d *day) owner(ip string) {
	for _, h := range []int{8, 14, 21} {
		at := d.start.Add(time.Duration(h)*time.Hour + d.pause(0, 40*time.Minute))
		if d.chance(40) {
			d.sshd(at, "Failed password for alice from %s port %d ssh2", ip, 50000+h)
		}
		d.sshd(at.Add(7*time.Second), "Accepted password for alice from %s port %d ssh2", ip, 50000+h)
		at = at.Add(time.Minute)
		d.get(at, ip, defaultUA, "GET", "/wp-login.php", 200, "")
		if d.chance(30) {
			d.get(at.Add(6*time.Second), ip, defaultUA, "POST", "/wp-login.php", 200, page+"/wp-login.php")
		}
		d.get(at.Add(14*time.Second), ip, defaultUA, "POST", "/wp-login.php", 302, page+"/wp-login.php")
		for i := range 40 {
			at = at.Add(d.pause(2*time.Second, 30*time.Second))
			d.get(at, ip, defaultUA, "POST", "/wp-admin/admin-ajax.php", 200, page+"/wp-admin/")
			if i%8 == 0 {
				d.get(at, ip, defaultUA, "GET", "/wp-admin/post.php", 200, page+"/wp-admin/")
			}
		}
	}
	// The release at three calls routes that the server does not have yet. The owner looks at it, reads the errors and repairs it.
	at := d.start.Add(15 * time.Hour)
	for range 3 {
		d.get(at, ip, defaultUA, "GET", "/app", 200, "")
		for _, r := range []string{"me", "teams", "projects", "usage", "plans", "files", "news", "billing"} {
			at = at.Add(300 * time.Millisecond)
			d.get(at, ip, defaultUA, "GET", "/api/v2/"+r, 404, page+"/app")
		}
		at = at.Add(time.Minute)
	}
	d.sshd(at, "Failed password for alice from %s port 50100 ssh2", ip)
	d.sshd(at.Add(5*time.Second), "Accepted password for alice from %s port 50100 ssh2", ip)
}

func ordinaryDay(seed uint64, people int) *day {
	d := &day{rng: rand.New(rand.NewPCG(seed, 1)), start: time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)}
	clock := func() time.Time { // most people come during the day
		return d.start.Add(time.Duration((d.rng.Float64()+d.rng.Float64())/2*22*float64(time.Hour)) + time.Hour)
	}
	for n := range people {
		d.visit(clock(), fmt.Sprintf("2001:db8:%x::%x", 0x1000+n, 1+d.rng.IntN(9)))
	}
	// Three offices and a mobile network, each behind one address.
	for i, size := range []int{12, 60, 200, 80} {
		morning := d.start.Add(9 * time.Hour)
		for range size * max(1, people/500) {
			d.visit(morning.Add(d.pause(0, 7*time.Hour)), fmt.Sprintf("203.0.113.%d", 10+i))
		}
	}
	d.crawl("198.51.100.10", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", 400)
	d.crawl("198.51.100.11", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", 250)
	d.crawl("198.51.100.12", "Mozilla/5.0 (compatible; ExampleSeoBot/7.0; +https://bot.example.com/)", 900)
	d.poll("198.51.100.20", "ExampleMonitor/1.0", "HEAD", "/", 200, time.Minute)
	d.poll("198.51.100.21", "ExampleReader/5.2", "GET", "/feed.xml", 304, 30*time.Minute)
	d.poll("203.0.113.20", defaultUA, "GET", "/api/v1/status", 200, 20*time.Second) // a page that stays open
	d.poll("203.0.113.21", "ExampleSync/3.1", "PROPFIND", "/dav/files/alice", 207, 5*time.Minute)
	d.owner("203.0.113.30")
	return d
}

func (d *day) logs() rendered {
	join := func(lines []logLine) string {
		slices.SortStableFunc(lines, func(a, b logLine) int { return a.at.Compare(b.at) })
		var b strings.Builder
		for _, l := range lines {
			b.WriteString(l.text + "\n")
		}
		return b.String()
	}
	return rendered{access: join(d.access), ssh: join(d.ssh)}
}

// TestOrdinaryDays must not wake anybody. KYUU_DAYS and KYUU_DAY_PEOPLE make it larger.
func TestOrdinaryDays(t *testing.T) {
	size := func(name string, fallback int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
			return n
		}
		return fallback
	}
	people := size("KYUU_DAY_PEOPLE", 300)
	for i := range size("KYUU_DAYS", 2) {
		t.Run(strconv.Itoa(i+1), func(t *testing.T) {
			d := ordinaryDay(uint64(i+1), people)
			medium := map[string]int{}
			events, notices := replayLogs(t, d.logs())
			for _, n := range notices {
				t.Errorf("%s %s about %s: %v", n.At.Format("15:04:05"), n.Rule, n.Client, n.Evidence)
			}
			for _, ev := range events {
				if ev.Severity.Weight() >= core.RiskHigh.Weight() {
					t.Errorf("%s %s from %s: %v", ev.ObservedAt.Format("15:04:05"), ev.Severity, ev.SourceIP, ev.Signals)
				}
				medium[fmt.Sprintf("%s %v", ev.Severity, ev.Signals)]++
			}
			t.Logf("%d requests, %d SSH lines, events below HIGH: %v", len(d.access), len(d.ssh), medium)
		})
	}
}
