package anomaly

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

var sshTestBase = time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)

// sshLog builds an sshd log. at is the offset from sshTestBase.
type sshLog struct {
	lines []string
	port  int
}

func (l *sshLog) add(at time.Duration, format string, args ...any) {
	l.lines = append(l.lines, sshTestBase.Add(at).Format("2006-01-02T15:04:05.000Z07:00")+" edge-01 sshd-session[101]: "+fmt.Sprintf(format, args...))
}

// failPassword logs one wrong password on a new connection.
func (l *sshLog) failPassword(at time.Duration, ip, user string) {
	l.port++
	l.add(at, "Failed password for %s from %s port %d ssh2", user, ip, 40000+l.port)
}

// offerKeys logs n keys that sshd refused on one new connection, 200 ms apart, and returns the port.
func (l *sshLog) offerKeys(at time.Duration, ip, user string, n int) int {
	l.port++
	for i := 0; i < n; i++ {
		l.add(at+time.Duration(i)*200*time.Millisecond, "Failed publickey for %s from %s port %d ssh2: ED25519 SHA256:key%d", user, ip, 40000+l.port, i)
	}
	return 40000 + l.port
}

// unknownName logs a connection for an account that the server does not have.
func (l *sshLog) unknownName(at time.Duration, ip, user string) {
	l.port++
	l.add(at, "Invalid user %s from %s port %d", user, ip, 40000+l.port)
	l.add(at+500*time.Millisecond, "Connection closed by invalid user %s %s port %d [preauth]", user, ip, 40000+l.port)
}

func (l *sshLog) accept(at time.Duration, ip, user, method string) {
	l.port++
	l.add(at, "Accepted %s for %s from %s port %d ssh2", method, user, ip, 40000+l.port)
}

func bypassProbeLine(at time.Duration, ip string) string {
	b, _ := json.Marshal(map[string]any{
		"time_iso8601": sshTestBase.Add(at).Format(time.RFC3339), "remote_addr": ip, "host": "api.example.test",
		"request_method": "GET", "request_uri": "/api/v1/status", "status": 404, "http_x_original_url": "/admin",
	})
	return string(b)
}

func jwtNoneLine(at time.Duration, ip string) string {
	b, _ := json.Marshal(map[string]any{
		"time_iso8601": sshTestBase.Add(at).Format(time.RFC3339), "remote_addr": ip, "host": "api.example.test",
		"request_method": "POST", "request_uri": "/api/v1/me", "status": 401, "jwt_alg_none": true,
	})
	return string(b)
}

func missingPageLine(at time.Duration, n int) string {
	b, _ := json.Marshal(map[string]any{
		"time_iso8601": sshTestBase.Add(at).Format(time.RFC3339), "remote_addr": testAttacker, "host": "app.example.test",
		"request_method": "GET", "request_uri": fmt.Sprintf("/products/item-%02d", n), "status": 404,
		"http_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
	})
	return string(b)
}

func runWatcher(t *testing.T, sshLines, accessLines []string) ([]AnomalyEvent, *LogTailWatcher) {
	t.Helper()
	events, _, w := readLogs(t, sshLines, accessLines)
	return events, w
}

func readLogs(t *testing.T, sshLines, accessLines []string) ([]AnomalyEvent, []Notice, *LogTailWatcher) {
	t.Helper()
	dir := t.TempDir()
	var events []AnomalyEvent
	var notices []Notice
	cfg := LogTailWatcherConfig{
		Clock:     func() time.Time { return sshTestBase.Add(24 * time.Hour) },
		OnAnomaly: func(_ context.Context, ev AnomalyEvent) { events = append(events, ev) },
		OnNotice:  func(_ context.Context, n Notice) { notices = append(notices, n) },
	}
	write := func(name string, lines []string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if len(sshLines) > 0 {
		cfg.SSHLogPaths = []string{write("auth.log", sshLines)}
	}
	if len(accessLines) > 0 {
		cfg.AccessLogPaths = []string{write("access.log", accessLines)}
	}
	w, err := NewLogTailWatcher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	return events, notices, w
}

func withSignal(events []AnomalyEvent, signal string) []AnomalyEvent {
	var out []AnomalyEvent
	for _, ev := range events {
		if toStringSet(ev.Signals)[signal] {
			out = append(out, ev)
		}
	}
	return out
}

func requireNoEvents(t *testing.T, events []AnomalyEvent) {
	t.Helper()
	for _, ev := range events {
		t.Errorf("unexpected event: %s %s %v %s", ev.Severity, ev.Category, ev.Signals, ev.Summary)
	}
}

func requireOneLogin(t *testing.T, events []AnomalyEvent, account, link string) AnomalyEvent {
	t.Helper()
	got := withSignal(events, signalSSHAuthSuccess)
	if len(got) != 1 {
		t.Fatalf("want one %s event, got %d: %+v", signalSSHAuthSuccess, len(got), got)
	}
	ev := got[0]
	if ev.Severity != core.RiskCritical || ev.Category != CategoryAuthBruteForce || ev.SourceIP != testAttacker {
		t.Fatalf("got %s %s %s", ev.Severity, ev.Category, ev.SourceIP)
	}
	if ev.Metadata[metaSSHAccount] != account || ev.Metadata["ssh_login_link"] != link {
		t.Fatalf("metadata %v, want account %q link %q", ev.Metadata, account, link)
	}
	if !strings.Contains(ev.Summary, `"`+account+`" (`+ev.Metadata[metaSSHMethod]+`)`) {
		t.Fatalf("summary does not name account and method: %q", ev.Summary)
	}
	return ev
}

func TestSSH_SuccessAfterFailures(t *testing.T) {
	t.Run("burst against one account", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 30; i++ {
			l.failPassword(time.Duration(i)*time.Second, testAttacker, "deploy")
		}
		l.accept(31*time.Second, testAttacker, "deploy", "password")
		events, _ := runWatcher(t, l.lines, nil)
		ev := requireOneLogin(t, events, "deploy", sshRunGuessedAccount)
		if toStringSet(ev.Signals)[signalMultiPort] || toStringSet(ev.Signals)[signalMultiStage] {
			t.Fatalf("SSH activity alone reported as a multi-stage chain: %v", ev.Signals)
		}
	})

	t.Run("keyboard-interactive with rsyslog repeats", func(t *testing.T) {
		var l sshLog
		l.add(0, "Failed keyboard-interactive/pam for root from %s port 40001 ssh2", testAttacker)
		l.add(time.Minute, "message repeated 12 times: [ Failed keyboard-interactive/pam for root from %s port 40001 ssh2]", testAttacker)
		l.accept(2*time.Minute, testAttacker, "root", "keyboard-interactive/pam")
		events, _ := runWatcher(t, l.lines, nil)
		requireOneLogin(t, events, "root", sshRunGuessedAccount)
	})

	t.Run("one guess every nine minutes", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 12; i++ {
			l.failPassword(time.Duration(i)*9*time.Minute, testAttacker, "deploy")
		}
		l.accept(110*time.Minute, testAttacker, "deploy", "password")
		events, _ := runWatcher(t, l.lines, nil)
		requireOneLogin(t, events, "deploy", sshRunGuessedAccount)
	})

	t.Run("spray that opens an account at the first try", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 20; i++ {
			l.failPassword(time.Duration(i)*20*time.Second, testAttacker, fmt.Sprintf("user%d", i))
		}
		l.accept(10*time.Minute, testAttacker, "user77", "password")
		events, _ := runWatcher(t, l.lines, nil)
		ev := requireOneLogin(t, events, "user77", sshRunManyAccounts)
		if !toStringSet(ev.Signals)[signalSSHMultiAccount] {
			t.Fatalf("signals %v", ev.Signals)
		}
	})

	t.Run("one stolen key tried on many accounts", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 12; i++ {
			l.offerKeys(time.Duration(i)*5*time.Second, testAttacker, fmt.Sprintf("user%d", i), 1)
		}
		l.accept(2*time.Minute, testAttacker, "git", "publickey")
		events, _ := runWatcher(t, l.lines, nil)
		requireOneLogin(t, events, "git", sshRunSameSource)
	})

	t.Run("signing in to an own account does not reset the run", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 12; i++ {
			at := time.Duration(i) * time.Minute
			l.failPassword(at, testAttacker, "root")
			if i%2 == 1 && i < 9 {
				l.accept(at+10*time.Second, testAttacker, "guest", "password")
			}
		}
		l.accept(13*time.Minute, testAttacker, "root", "password")
		events, _ := runWatcher(t, l.lines, nil)
		requireOneLogin(t, events, "root", sshRunGuessedAccount)
	})

	t.Run("other lines cannot push the run out of memory", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 15; i++ {
			l.failPassword(time.Duration(i)*time.Second, testAttacker, "root")
		}
		for i := 0; i < 3*defaultSSHMaxEventsIP; i++ {
			l.port++
			l.add(time.Minute+time.Duration(i)*100*time.Millisecond, "Connection closed by authenticating user root %s port %d [preauth]", testAttacker, 40000+l.port)
			l.offerKeys(time.Minute+time.Duration(i)*100*time.Millisecond, testAttacker, "root", 1)
		}
		l.accept(5*time.Minute, testAttacker, "root", "password")
		events, _ := runWatcher(t, l.lines, nil)
		requireOneLogin(t, events, "root", sshRunGuessedAccount)
	})
}

func TestSSH_OrdinarySignInsAreQuiet(t *testing.T) {
	cases := map[string]func(l *sshLog){
		"plain login": func(l *sshLog) {
			l.accept(0, testAttacker, "alice", "publickey")
		},
		"three typing errors": func(l *sshLog) {
			port := 40001
			for i := 0; i < 3; i++ {
				l.add(time.Duration(i)*4*time.Second, "Failed password for alice from %s port %d ssh2", testAttacker, port)
			}
			l.add(13*time.Second, "Connection closed by authenticating user alice %s port %d [preauth]", testAttacker, port)
			l.accept(20*time.Second, testAttacker, "alice", "password")
		},
		"two typing errors before each of eight sign-ins": func(l *sshLog) {
			for i := 0; i < 8; i++ {
				at := time.Duration(i) * 14 * time.Minute
				l.failPassword(at, testAttacker, "alice")
				l.failPassword(at+5*time.Second, testAttacker, "alice")
				l.accept(at+10*time.Second, testAttacker, "alice", "password")
			}
		},
		"agent keys, twice in 40 minutes": func(l *sshLog) {
			for _, at := range []time.Duration{0, 40 * time.Minute} {
				l.offerKeys(at, testAttacker, "alice", 4)
				l.accept(at+time.Second, testAttacker, "alice", "publickey")
			}
		},
		"agent keys on separate ports": func(l *sshLog) {
			for _, at := range []time.Duration{0, 40 * time.Minute} {
				for i := 0; i < 4; i++ {
					l.offerKeys(at+time.Duration(i)*200*time.Millisecond, testAttacker, "alice", 1)
				}
				l.accept(at+time.Second, testAttacker, "alice", "publickey")
			}
		},
		"more agent keys than MaxAuthTries, then the right one": func(l *sshLog) {
			for i := 0; i < 3; i++ {
				at := time.Duration(i) * 20 * time.Second
				port := l.offerKeys(at, testAttacker, "alice", 6)
				l.add(at+2*time.Second, "Disconnected from authenticating user alice %s port %d [preauth]", testAttacker, port)
			}
			l.accept(2*time.Minute, testAttacker, "alice", "publickey")
		},
		"agent keys, then typing errors, then the password": func(l *sshLog) {
			port := l.offerKeys(0, testAttacker, "alice", 4)
			for i := 1; i <= 3; i++ {
				l.add(time.Duration(i)*5*time.Second, "Failed password for alice from %s port %d ssh2", testAttacker, port)
			}
			l.accept(20*time.Second, testAttacker, "alice", "password")
		},
		"deploy job that signs in every minute": func(l *sshLog) {
			for i := 0; i < 180; i++ {
				l.accept(time.Duration(i)*time.Minute, testAttacker, "deploy", "publickey")
			}
		},
		"office of twenty people behind one address": func(l *sshLog) {
			for i := 0; i < 20; i++ {
				user, at := fmt.Sprintf("staff%d", i), time.Duration(i)*5*time.Minute
				l.failPassword(at, testAttacker, user)
				l.failPassword(at+5*time.Second, testAttacker, user)
				l.accept(at+10*time.Second, testAttacker, user, "password")
			}
		},
		"monitors that look whether the port answers": func(l *sshLog) {
			for i := 0; i < 180; i++ {
				l.port++
				for _, line := range []string{"Connection reset by %s port %d [preauth]", "Did not receive identification string from %s port %d",
					"banner exchange: Connection from %s port %d: invalid format"} {
					l.add(time.Duration(i)*time.Minute, line, testAttacker, 40000+l.port)
				}
			}
		},
		"three names that the server does not have": func(l *sshLog) {
			for i, user := range []string{"ubuntu", "ec2-user", "debian"} {
				l.unknownName(time.Duration(i)*20*time.Second, testAttacker, user)
			}
		},
		"two wrong passwords, twice": func(l *sshLog) {
			for _, at := range []time.Duration{0, time.Minute} {
				l.failPassword(at, testAttacker, "root")
				l.add(at+4*time.Second, "Failed password for root from %s port %d ssh2", testAttacker, 40000+l.port)
				l.add(at+6*time.Second, "Connection closed by authenticating user root %s port %d [preauth]", testAttacker, 40000+l.port)
			}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			var l sshLog
			build(&l)
			events, w := runWatcher(t, l.lines, nil)
			requireNoEvents(t, events)
			if w.Correlator().HasWebStage(testAttacker, sshTestBase) {
				t.Fatal("an ordinary sign-in left a web or exploit stage behind")
			}
		})
	}
}

// Counting a connection once must not hide key probing or guessing.
func TestSSH_KeyFailuresStillCount(t *testing.T) {
	for name, every := range map[string]time.Duration{"a guess every two minutes": 2 * time.Minute, "a guess every hour": time.Hour} {
		t.Run(name, func(t *testing.T) {
			var l sshLog
			for i := range 12 {
				l.unknownName(time.Duration(i)*every, testAttacker, "admin")
			}
			events, _ := runWatcher(t, l.lines, nil)
			if len(withSignal(events, "ssh_auth_bruteforce")) == 0 || len(withSignal(events, "ssh_adaptive_backoff")) > 0 {
				t.Fatalf("%+v", events)
			}
		})
	}
	t.Run("many refused keys without a login", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 8; i++ {
			l.offerKeys(time.Duration(i)*30*time.Second, testAttacker, "root", 5)
		}
		events, _ := runWatcher(t, l.lines, nil)
		if len(withSignal(events, "ssh_auth_bruteforce")) == 0 {
			t.Fatal("eight connections with five refused keys each raised nothing")
		}
	})
	t.Run("many refused keys on one connection", func(t *testing.T) {
		var l sshLog
		l.offerKeys(0, testAttacker, "root", 20)
		events, _ := runWatcher(t, l.lines, nil)
		if len(withSignal(events, "ssh_auth_bruteforce")) == 0 {
			t.Fatal("twenty refused keys on one connection raised nothing")
		}
	})
	t.Run("many accounts by key", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 8; i++ {
			l.offerKeys(time.Duration(i)*10*time.Second, testAttacker, fmt.Sprintf("user%d", i), 2)
		}
		events, _ := runWatcher(t, l.lines, nil)
		if len(withSignal(events, signalSSHMultiAccount)) == 0 {
			t.Fatal("eight accounts probed by key raised nothing")
		}
	})
	t.Run("password run mixed with refused keys", func(t *testing.T) {
		var l sshLog
		for i := 0; i < 30; i++ {
			at := time.Duration(i) * 3 * time.Second
			l.offerKeys(at, testAttacker, "root", 5)
			l.failPassword(at+2*time.Second, testAttacker, "root")
		}
		l.accept(3*time.Minute, testAttacker, "root", "password")
		events, _ := runWatcher(t, l.lines, nil)
		requireOneLogin(t, events, "root", sshRunGuessedAccount)
	})
}

func TestSSH_MultiAccountAttempt(t *testing.T) {
	var l sshLog
	for i := 0; i < 25; i++ {
		at := time.Duration(i) * 20 * time.Second
		l.port++
		l.add(at, "Invalid user svc%d from %s port %d", i, testAttacker, 40000+l.port)
		l.add(at, "Failed password for invalid user svc%d from %s port %d ssh2", i, testAttacker, 40000+l.port)
	}
	events, w := runWatcher(t, l.lines, nil)
	got := withSignal(events, signalSSHMultiAccount)
	if len(got) == 0 || got[0].Severity.Weight() < core.RiskHigh.Weight() {
		t.Fatalf("events %+v", events)
	}
	if limit := int(8*time.Minute/sshEventRepeatInterval) + 6; len(events) > limit {
		t.Fatalf("50 lines in eight minutes raised %d events, limit %d", len(events), limit)
	}

	// Names of failed attempts leave neither in events nor in the state the watcher keeps.
	raw, _ := json.Marshal(events)
	state := fmt.Sprintf("%+v", *w.sshSources[testAttacker])
	if strings.Contains(string(raw), "svc") || strings.Contains(state, "svc") {
		t.Fatal("a user name from a failed attempt was kept")
	}

	t.Run("a person who does not know the login name", func(t *testing.T) {
		var l sshLog
		for i, user := range []string{"alice", "root", "admin", "ec2-user"} {
			l.offerKeys(time.Duration(i)*10*time.Second, testAttacker, user, 1)
		}
		l.accept(time.Minute, testAttacker, "ubuntu", "publickey")
		events, _ := runWatcher(t, l.lines, nil)
		requireNoEvents(t, events)
	})
}

func TestSSH_StateIsBounded(t *testing.T) {
	var l sshLog
	for i := 0; i < 500; i++ {
		l.failPassword(time.Duration(i)*time.Second, testAttacker, fmt.Sprintf("user%d", i))
		l.accept(time.Duration(i)*time.Second, testAttacker, fmt.Sprintf("real%d", i), "password")
	}
	events, w := runWatcher(t, l.lines, nil)
	win := w.sshSources[testAttacker]
	if len(win.events) > defaultSSHMaxEventsIP || len(win.guesses) > maxSSHGuessesPerSource ||
		len(win.accounts) > maxSSHAccountsPerSource || len(win.logins) > maxSSHLoginsPerSource {
		t.Fatalf("events=%d guesses=%d accounts=%d logins=%d", len(win.events), len(win.guesses), len(win.accounts), len(win.logins))
	}
	if len(withSignal(events, signalSSHAuthSuccess)) == 0 {
		t.Fatal("no login reported")
	}
}

func TestSSH_SharedAddress(t *testing.T) {
	// A job with a stale password fails once a minute while colleagues behind the same address sign in.
	var l sshLog
	l.accept(0, testAttacker, "alice", "publickey")
	for i := 1; i <= 100; i++ {
		l.failPassword(time.Duration(i)*time.Minute, testAttacker, "backup")
	}
	l.accept(60*time.Minute+30*time.Second, testAttacker, "alice", "publickey")
	l.accept(70*time.Minute+30*time.Second, testAttacker, "bob", "publickey")
	l.accept(80*time.Minute+30*time.Second, testAttacker, "carol", "publickey")
	sortLinesByTime(l.lines)

	events, _ := runWatcher(t, l.lines, nil)
	ev := requireOneLogin(t, events, "bob", sshRunSameSource)
	if ev.Confidence >= 90 {
		t.Fatalf("confidence %d for a login tied to the run by address only", ev.Confidence)
	}
}

func sortLinesByTime(lines []string) {
	for i := 1; i < len(lines); i++ {
		for j := i; j > 0 && lines[j][:24] < lines[j-1][:24]; j-- {
			lines[j], lines[j-1] = lines[j-1], lines[j]
		}
	}
}

// A client with IPv6 can take another address of its /64 for every connection.
func TestSSH_AddressesOfOneClient(t *testing.T) {
	var log sshLog
	for i := range 12 {
		log.failPassword(time.Duration(i)*10*time.Second, fmt.Sprintf("2001:db8:1:2::%x", i+1), "root")
	}
	log.accept(3*time.Minute, "2001:db8:1:2::ff", "root", "password")
	log.accept(4*time.Minute, "2001:db8:1:3::1", "admin", "password")
	events, _ := runWatcher(t, log.lines, nil)
	if len(withSignal(events, "ssh_auth_bruteforce")) == 0 {
		t.Errorf("the guesses were not seen: %+v", events)
	}
	logins := withSignal(events, signalSSHAuthSuccess)
	if len(logins) != 1 || logins[0].SourceIP != "2001:db8:1:2::ff" || logins[0].Metadata["ssh_failed_attempts"] != "12" {
		t.Errorf("sign-ins after guesses: %+v", logins)
	}

	log = sshLog{}
	log.accept(time.Hour, "2001:db8:1:2::ff", "deploy", "publickey")
	events, _ = runWatcher(t, log.lines, []string{jwtNoneLine(30*time.Minute, "2001:db8:1:2::1")})
	logins = withSignal(events, signalSSHLoginAfterWeb)
	if len(logins) != 1 || logins[0].SourceIP != "2001:db8:1:2::ff" || !strings.Contains(logins[0].Summary, "from 2001:db8:1:2::ff ") {
		t.Errorf("sign-ins after an attack on the website: %+v", logins)
	}
}

func TestSSH_RepeatedLinesDoNotRepeatEvents(t *testing.T) {
	var l sshLog
	for i := 0; i < 30; i++ {
		l.failPassword(time.Duration(i)*time.Second, testAttacker, "root")
	}
	l.accept(31*time.Second, testAttacker, "root", "password")
	before := len(l.lines)
	for i := 0; i < 600; i++ {
		at := time.Minute + time.Duration(i)*2*time.Second // 20 minutes
		l.failPassword(at, testAttacker, "root")
		if i%50 == 0 {
			l.accept(at, testAttacker, "root", "password")
		}
	}
	first, _ := runWatcher(t, l.lines[:before], nil)
	all, _ := runWatcher(t, l.lines, nil)
	if len(withSignal(all, signalSSHAuthSuccess)) != 1 {
		t.Fatalf("the same account was reported %d times", len(withSignal(all, signalSSHAuthSuccess)))
	}
	if extra, limit := len(all)-len(first), int(20*time.Minute/sshEventRepeatInterval)+2; extra > limit {
		t.Fatalf("600 further lines in 20 minutes raised %d further events, limit %d", extra, limit)
	} else if extra < limit/2 {
		t.Fatalf("an attack that went on for 20 minutes was reported only %d more times", extra)
	}
}

func TestSSH_LoginAfterWebActivity(t *testing.T) {
	login := func(at time.Duration) []string {
		var l sshLog
		l.accept(at, testAttacker, "deploy", "password")
		return l.lines
	}

	t.Run("after a signed-token attack", func(t *testing.T) {
		events, _ := runWatcher(t, login(10*time.Minute), []string{jwtNoneLine(0, testAttacker)})
		got := withSignal(events, signalSSHLoginAfterWeb)
		if len(got) != 1 || got[0].Severity != core.RiskCritical || got[0].Category != CategoryAIPentestAgent {
			t.Fatalf("got %+v", got)
		}
		if got[0].Metadata[metaSSHAccount] != "deploy" || !strings.Contains(got[0].Metadata["prior_web_signals"], "jwt_alg_none_probe") {
			t.Fatalf("metadata %v", got[0].Metadata)
		}
	})

	t.Run("after recon only", func(t *testing.T) {
		events, w := runWatcher(t, login(10*time.Minute), []string{bypassProbeLine(0, testAttacker), bypassProbeLine(time.Minute, testAttacker)})
		got := withSignal(events, signalSSHLoginAfterWeb)
		if len(got) != 1 || got[0].Severity != core.RiskHigh {
			t.Fatalf("got %+v", got)
		}
		// One coalescing group, so the login cannot start a cooldown that suppresses the recon response.
		if web := events[0]; web.Source != SourceAccessLog || CoalesceKey(got[0]) != CoalesceKey(web) {
			t.Fatalf("login grouped as %q, web activity as %q", CoalesceKey(got[0]), CoalesceKey(web))
		}
		// The wake controller correlates every event a second time.
		if again := w.Correlator().Correlate(got[0]); again.Severity != core.RiskHigh || again.Category != got[0].Category {
			t.Fatalf("raised on resubmission to %s %s", again.Severity, again.Category)
		}
	})

	t.Run("after a burst of missing pages", func(t *testing.T) {
		var access []string
		for i := 0; i < 11; i++ {
			access = append(access, missingPageLine(time.Duration(i)*time.Second, i))
		}
		events, _ := runWatcher(t, login(10*time.Minute), access)
		for _, ev := range events {
			if ev.Severity.Weight() >= core.RiskHigh.Weight() {
				t.Fatalf("raised %s %v", ev.Severity, ev.Signals)
			}
		}
		if last := events[len(events)-1]; last.Source != SourceSSHLog || last.Severity != core.RiskMedium {
			t.Fatalf("got %+v", last)
		}
	})

	t.Run("mistyped passwords next to a burst of missing pages", func(t *testing.T) {
		var access []string
		for i := 0; i < 11; i++ {
			access = append(access, missingPageLine(time.Duration(i)*time.Second, i))
		}
		for _, at := range []time.Duration{-10 * time.Minute, 10 * time.Minute} {
			for tries, high := range map[int]bool{4: false, 5: true} {
				var l sshLog
				for i := range tries {
					l.failPassword(at+time.Duration(i)*10*time.Second, testAttacker, "alice")
				}
				events, _ := runWatcher(t, l.lines, access)
				raised := false
				for _, ev := range events {
					raised = raised || ev.Severity.Weight() >= core.RiskHigh.Weight()
				}
				if raised != high {
					t.Errorf("%d wrong passwords at %s: raised %v, want %v", tries, at, raised, high)
				}
			}
		}
	})

	t.Run("agent keys next to a web probe", func(t *testing.T) {
		access := []string{bypassProbeLine(0, testAttacker), bypassProbeLine(time.Minute, testAttacker)}
		session := func(at time.Duration, last string) []string {
			var l sshLog
			port := l.offerKeys(at, testAttacker, "alice", 4)
			l.add(at+time.Second, last, testAttacker, port)
			return l.lines
		}
		for _, at := range []time.Duration{-10 * time.Minute, 10 * time.Minute} {
			events, _ := runWatcher(t, session(at, "Accepted publickey for alice from %s port %d ssh2: ED25519 SHA256:key9"), access)
			if got := withSignal(events, signalMultiPort); len(got) != 0 {
				t.Errorf("keys then a login at %s completed a cross-port chain: %+v", at, got[0])
			}
			events, _ = runWatcher(t, session(at, "Connection closed by authenticating user alice %s port %d [preauth]"), access)
			if len(withSignal(events, signalMultiPort)) == 0 {
				t.Errorf("keys without a login at %s were not correlated", at)
			}
		}
		// The connection that never closes is counted once a second one follows.
		var l sshLog
		l.offerKeys(10*time.Minute, testAttacker, "alice", 1)
		l.offerKeys(11*time.Minute, testAttacker, "alice", 1)
		if events, _ := runWatcher(t, l.lines, access); len(withSignal(events, signalMultiPort)) == 0 {
			t.Error("refused keys on two connections were not correlated")
		}
	})

	t.Run("live order", func(t *testing.T) {
		_, w := runWatcher(t, nil, []string{jwtNoneLine(0, testAttacker)})
		ev, ok := w.processSSHLineLocked(login(10 * time.Minute)[0])
		if !ok || ev.Severity != core.RiskCritical {
			t.Fatalf("ok=%v %+v", ok, ev)
		}
		// Before the web activity, by the clock of a server that writes the time of its own zone.
		_, w = runWatcher(t, nil, []string{jwtNoneLine(30*time.Minute, testAttacker)})
		w.startAtEnd, w.clock = true, func() time.Time { return sshTestBase }
		if ev, ok := w.processSSHLineLocked(sshTestBase.Add(time.Hour).Format("Jan _2 15:04:05") + " edge-01 sshd[101]: Accepted password for deploy from " + testAttacker + " port 40001 ssh2"); ok {
			t.Fatalf("a login before the web activity: %+v", ev)
		}
	})

	quiet := map[string]struct {
		ssh    []string
		access []string
	}{
		"web activity after the login":     {login(0), []string{jwtNoneLine(time.Minute, testAttacker)}},
		"web activity three hours earlier": {login(3 * time.Hour), []string{jwtNoneLine(0, testAttacker)}},
		"web activity from another source": {login(10 * time.Minute), []string{jwtNoneLine(0, "198.51.100.77")}},
		"recon by somebody already signed in": {append(login(0), login(20*time.Minute)...),
			[]string{bypassProbeLine(10*time.Minute, testAttacker)}},
	}
	for name, tc := range quiet {
		t.Run(name, func(t *testing.T) {
			events, _ := runWatcher(t, tc.ssh, tc.access)
			requireNoEvents(t, withSignal(events, signalSSHLoginAfterWeb))
		})
	}

	t.Run("run, login and web stages together", func(t *testing.T) {
		_, w := runWatcher(t, nil, []string{jwtNoneLine(0, testAttacker)})
		var l sshLog
		for i := 0; i < 12; i++ {
			l.failPassword(time.Minute+time.Duration(i)*time.Second, testAttacker, "root")
		}
		l.accept(2*time.Minute, testAttacker, "root", "password")
		var last AnomalyEvent
		for _, line := range l.lines {
			if ev, ok := w.processSSHLineLocked(line); ok {
				last = ev
			}
		}
		set := toStringSet(last.Signals)
		if !set[signalSSHAuthSuccess] || !set[signalMultiPort] || last.Category != CategoryAIPentestAgent || last.Severity != core.RiskCritical {
			t.Fatalf("got %s %s %v", last.Severity, last.Category, last.Signals)
		}
		if !strings.Contains(last.Summary, `"root" (password)`) {
			t.Fatalf("summary lost the account: %q", last.Summary)
		}
	})
}

func TestCorrelator_StageMap(t *testing.T) {
	want := map[killChainStage][]string{
		stageWebRecon:    {"nonexistent_path_probe", "forbidden_diff_fuzz", "path_normalization_probe", "client_bundle_recon_chain"},
		stageAPIAuthFuzz: {"auth_path_variant_sweep", "account_recovery_abuse", "forged_oauth_callback"},
		stageExploitOrCanary: {"auth_success_after_failures", "ssh_auth_success_after_failures", "oob_callback_in_request",
			"offensive_tool_header", "decoy_console_login", "decoy_console_data_read", "decoy_inference_used"},
		stageSSHProbe: {"ssh_multi_account_attempt"},
	}
	for stage, signals := range want {
		for _, s := range signals {
			got := classifyEventStages(AnomalyEvent{Source: SourceAccessLog, Category: CategoryAutomatedScanner, Signals: []string{s}})
			if len(got) != 1 || got[0] != stage {
				t.Errorf("%s -> %v, want %s", s, got, stage)
			}
		}
	}
}

func TestCorrelator_WeakSignalsGainNoStage(t *testing.T) {
	for _, signals := range [][]string{
		{"strix_fixed_ua"}, {"machine_cadence"}, {"machine_cadence", "strix_fixed_ua"}, {"generic_http_client_ua", "machine_cadence"},
	} {
		c := NewMultiStageCorrelator(CorrelatorConfig{})
		c.ObserveSSHProbe(testAttacker, sshTestBase, []string{"ssh_preauth_probe"})
		in := AnomalyEvent{ObservedAt: sshTestBase, Source: SourceAccessLog, Category: CategoryAIPentestAgent,
			Severity: core.RiskMedium, Confidence: 60, SourceIP: testAttacker, Signals: signals}
		if out := c.Correlate(in); out.Severity != core.RiskMedium || out.Confidence != 60 || len(out.Signals) != len(signals) {
			t.Errorf("%v escalated to %s %v", signals, out.Severity, out.Signals)
		}
		if c.HasWebStage(testAttacker, sshTestBase) {
			t.Errorf("%v left a web stage", signals)
		}
	}
	// A real signal next to a weak one keeps its stage.
	if got := classifyEventStages(AnomalyEvent{Signals: []string{"machine_cadence", "low_and_slow_enum"}}); len(got) != 1 || got[0] != stageWebRecon {
		t.Errorf("got %v", got)
	}
}

func TestCorrelator_ForgedOAuthNeedsCorroboration(t *testing.T) {
	event := func(signals ...string) AnomalyEvent {
		return AnomalyEvent{ObservedAt: sshTestBase.Add(time.Minute), Source: SourceAccessLog, Category: CategoryAuthBruteForce,
			Severity: core.RiskMedium, Confidence: 60, SourceIP: testAttacker, Signals: signals}
	}

	// A person whose sign-in is broken, who also mistyped an SSH password.
	c := NewMultiStageCorrelator(CorrelatorConfig{})
	c.ObserveSSHProbe(testAttacker, sshTestBase, []string{"ssh_preauth_probe"})
	if out := c.Correlate(event(signalForgedOAuth)); out.Severity != core.RiskMedium || out.Category != CategoryAuthBruteForce {
		t.Fatalf("broken sign-in escalated to %s %s %v", out.Severity, out.Category, out.Signals)
	}
	if c.HasWebStage(testAttacker, sshTestBase) {
		t.Fatal("broken sign-in recorded as a web stage")
	}
	// And one recon signal, which a broken client can produce.
	c = NewMultiStageCorrelator(CorrelatorConfig{})
	c.Correlate(event("low_and_slow_enum"))
	if out := c.Correlate(event(signalForgedOAuth)); out.Severity != core.RiskMedium {
		t.Fatalf("escalated to %s %v", out.Severity, out.Signals)
	}
	// A second API or auth signal confirms the stage, and the callback shows up in the chain.
	out := c.Correlate(event("jwt_alg_none_probe"))
	if out.Severity.Weight() < core.RiskHigh.Weight() || !toStringSet(out.Signals)[signalForgedOAuth] {
		t.Fatalf("got %s %v", out.Severity, out.Signals)
	}
}

func TestCorrelator_LongHistoryKeepsOwnSignals(t *testing.T) {
	var extra []string
	for i := 0; i < 40; i++ {
		extra = append(extra, fmt.Sprintf("a_signal_%02d", i))
	}
	got := mergeSignals([]string{signalSSHAuthSuccess, signalMultiPort}, extra, maxCorrelatedSignals)
	set := toStringSet(got)
	if len(got) != maxCorrelatedSignals || !set[signalSSHAuthSuccess] || !set[signalMultiPort] {
		t.Fatalf("got %v", got)
	}
}

func TestSSH_KeyLoginsAreHandedOn(t *testing.T) {
	var l sshLog
	for i := range 6 {
		l.failPassword(time.Duration(i)*time.Second, "203.0.113.7", "deploy")
	}
	l.accept(10*time.Second, "203.0.113.7", "deploy", "publickey")
	l.accept(11*time.Second, "203.0.113.8", "root", "password")
	l.accept(12*time.Second, "203.0.113.9", "root", "keyboard-interactive/pam")
	l.offerKeys(13*time.Second, "203.0.113.10", "root", 3)
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, []byte(strings.Join(l.lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := sshTestBase.Add(8 * time.Hour)
	for live, at := range map[bool]time.Time{false: sshTestBase.Add(10 * time.Second), true: read} {
		var got []string
		w, err := NewLogTailWatcher(LogTailWatcherConfig{
			SSHLogPaths: []string{path}, StartAtEnd: live, Clock: func() time.Time { return read },
			OnAnomaly: func(_ context.Context, ev AnomalyEvent) { got = append(got, "anomaly "+ev.SourceIP) },
			OnKeyLogin: func(_ context.Context, k KeyLogin) {
				got = append(got, fmt.Sprintf("%s %s %s %t", k.IP, k.Account, k.Host, k.At.Equal(at)))
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		w.files[0].initialized = true // as if the lines had been written since
		if _, err := w.Drain(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(got) < 2 || got[0] != "203.0.113.7 deploy edge-01 true" || strings.Contains(strings.Join(got[1:], ","), "edge-01") {
			t.Errorf("live %t: %q", live, got)
		}
	}
}
