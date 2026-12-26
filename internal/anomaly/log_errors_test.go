package anomaly

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Drain reads every log it can, and names the others and the logs it did not read to the end.
func TestDrainNamesLogsThatWereNotRead(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	const scan = `203.0.113.7 - - [20/Apr/2026:15:01:00 +0000] "GET /.git/config HTTP/1.1" 404 10 "-" "nuclei"` + "\n"
	for name, content := range map[string]string{
		"access.log": scan,
		"long.log":   strings.ReplaceAll(scan, "nuclei", "Mozilla/5.0") + strings.Repeat("-\n", maxDrainPasses*maxLogLinesPerPoll) + scan,
	} {
		if err := os.WriteFile(path(name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(path("folder.log"), 0o700); err != nil {
		t.Fatal(err)
	}

	events := 0
	w, err := NewLogTailWatcher(LogTailWatcherConfig{
		SSHLogPaths:    []string{path("auth.log"), path("folder.log")},
		AccessLogPaths: []string{path("long.log"), path("access.log")},
		OnAnomaly:      func(context.Context, AnomalyEvent) { events++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := w.Drain(context.Background())
	var unread LogErrors
	if !errors.As(err, &unread) || len(unread) != 3 {
		t.Fatalf("Drain: %v", err)
	}
	if n != 1 || events != 1 {
		t.Errorf("%d events from the readable log, want 1", events)
	}
	want := map[string]error{path("auth.log"): fs.ErrNotExist, path("folder.log"): nil, path("long.log"): ErrLogTooLong}
	for _, e := range unread {
		cause, listed := want[e.Path]
		if !listed || (cause != nil && !errors.Is(e.Err, cause)) || errors.Is(e.Err, ErrLogTooLong) != (cause == ErrLogTooLong) {
			t.Errorf("%s: %v", e.Path, e.Err)
		}
		if !strings.Contains(err.Error(), e.Path) {
			t.Errorf("%q does not name %s", err, e.Path)
		}
	}
}

// A daemon keeps reading the other logs, and says once that it cannot read one, until it can again.
func TestRunReportsAnUnreadLogOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	auth, access := filepath.Join(dir, "auth.log"), filepath.Join(dir, "access.log")
	scan := func(ip string) []byte {
		return []byte(ip + ` - - [20/Apr/2026:15:01:00 +0000] "GET /.git/config HTTP/1.1" 404 10 "-" "nuclei"` + "\n")
	}
	write := func(path string, content []byte) {
		t.Helper()
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(access, scan("203.0.113.7"))

	unread, sources := make(chan string, 100), make(chan string, 100)
	next := func(ch chan string, want string) {
		t.Helper()
		select {
		case got := <-ch:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no %q", want)
		}
	}
	w, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{auth, access},
		PollInterval:   time.Millisecond,
		OnAnomaly:      func(_ context.Context, ev AnomalyEvent) { sources <- ev.SourceIP },
		OnUnread:       func(e LogError) { unread <- e.Path },
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()

	next(unread, auth)
	next(sources, "203.0.113.7")
	write(auth, scan("203.0.113.8"))
	next(sources, "203.0.113.8")
	if err := os.Remove(auth); err != nil {
		t.Fatal(err)
	}
	next(unread, auth)
	cancel()
	if err := <-done; err != nil || len(unread) != 0 {
		t.Fatalf("Run: %v, %d more reports", err, len(unread))
	}
}

// A flood writes thousands of lines between two polls. Run reads on until it is up to date.
func TestRunKeepsUpWithALog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	const page = `198.51.100.4 - - [20/Apr/2026:15:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"` + "\n"
	const scan = `203.0.113.7 - - [20/Apr/2026:15:01:00 +0000] "GET /.git/config HTTP/1.1" 404 10 "-" "nuclei"` + "\n"
	if err := os.WriteFile(path, []byte(strings.Repeat(page, 3*maxLogLinesPerPoll)+scan), 0o600); err != nil {
		t.Fatal(err)
	}
	sources := make(chan string, 1)
	runLogWatcher(t, LogTailWatcherConfig{
		AccessLogPaths: []string{path},
		PollInterval:   time.Hour,
		OnAnomaly:      func(_ context.Context, ev AnomalyEvent) { sources <- ev.SourceIP },
	})
	if got := within(t, sources); got != "203.0.113.7" {
		t.Fatalf("event from %s", got)
	}
}

// Far behind the end of a log, Run leaves lines out, says so, and goes on with what is happening now.
func TestRunLeavesOutWhatItCannotReach(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	scan := func(ip string) string {
		return ip + ` - - [20/Apr/2026:15:01:00 +0000] "GET /.git/config HTTP/1.1" 404 10 "-" "nuclei"` + "\n"
	}
	noise := strings.Repeat("-\n", (maxLogLag+logTail)/2/2)
	if err := os.WriteFile(path, []byte(noise+scan("203.0.113.7")+noise+scan("203.0.113.8")), 0o600); err != nil {
		t.Fatal(err)
	}
	unread, sources := make(chan LogError, 100), make(chan string, 100)
	runLogWatcher(t, LogTailWatcherConfig{
		AccessLogPaths: []string{path},
		PollInterval:   time.Millisecond,
		OnAnomaly:      func(_ context.Context, ev AnomalyEvent) { sources <- ev.SourceIP },
		OnUnread:       func(e LogError) { unread <- e },
	})
	if e := within(t, unread); e.Path != path || !errors.Is(e.Err, ErrLogTooFast) || !strings.Contains(e.Err.Error(), "left out 3") {
		t.Fatalf("report: %v", e)
	}
	if got := within(t, sources); got != "203.0.113.8" {
		t.Fatalf("event from %s", got)
	}
}

func runLogWatcher(t *testing.T, cfg LogTailWatcherConfig) {
	t.Helper()
	w, err := NewLogTailWatcher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
}

func within[T any](t *testing.T, ch chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(20 * time.Second):
		t.Fatal("nothing happened")
		panic("unreachable")
	}
}

func TestTarpitRunReportsAnUnreadSnapshotOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "tarpit.db")
	unread := make(chan error, 100)
	w, err := NewTarpitSnapshotWatcher(TarpitWatcherConfig{DBPath: path, PollInterval: time.Millisecond, OnUnread: func(err error) { unread <- err }})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.PollOnce(ctx); n != 0 || err != nil {
		t.Fatalf("a snapshot that does not exist yet: %d %v", n, err)
	}
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	select {
	case err := <-unread:
		if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), path) {
			t.Errorf("report: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no report")
	}
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; err != nil || len(unread) != 0 {
		t.Fatalf("Run: %v, %d more reports", err, len(unread))
	}
}
