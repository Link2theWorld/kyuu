package anomaly

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadAccessLogTail(t *testing.T) {
	now := time.Date(2026, 4, 20, 16, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "access.log")
	lines := []string{
		`192.0.2.1 - - [20/Apr/2026:15:00:00 +0000] "GET /first HTTP/1.1" 200 10 "-" "curl/8.5.0"`,
		`not a log line`,
		`192.0.2.2 - - [20/Apr/2026:15:01:00 +0000] "GET /` + strings.Repeat("a", maxLogLineBytes) + ` HTTP/1.1" 200 10 "-" "x"`,
		`{"time":"2026-04-20T15:02:00Z","remote_addr":"192.0.2.3","host":"www.example.test","request_method":"GET","request_uri":"/last?q=1","status":200,"http_user_agent":"curl/8.5.0"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(limit int64) []AccessLogSample {
		var got []AccessLogSample
		if err := ReadAccessLogTail(path, limit, now, func(s AccessLogSample) { got = append(got, s) }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := read(4 << 20); len(got) != 2 || got[0].Path != "/first" || got[1].Path != "/last" || got[1].Host != "www.example.test" {
		t.Fatalf("unexpected samples %+v", got)
	}
	// A limit inside the file drops the line it cuts.
	if got := read(int64(len(lines[3]) + 20)); len(got) != 1 || got[0].SourceIP != "192.0.2.3" {
		t.Fatalf("unexpected tail %+v", got)
	}
	if err := ReadAccessLogTail(filepath.Dir(path), 100, now, func(AccessLogSample) {}); err == nil {
		t.Fatal("a directory was accepted")
	}
}
