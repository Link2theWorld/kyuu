package anomaly

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// answerLine is an accessLine with the size of the answer and the name that the client sent.
func answerLine(ip, user string, at time.Time, request string, status, size int) string {
	return fmt.Sprintf("%s - %s [%s] \"%s HTTP/1.1\" %d %d \"-\" \"Mozilla/5.0 (X11; Linux x86_64)\" host=app.example.test",
		ip, user, at.Format("02/Jan/2006:15:04:05 -0700"), request, status, size)
}

// A stranger downloads a file with passwords. The owner hears about it as soon as it is clear that the site does not show a
// page for every name.
func TestSecretFileNotices(t *testing.T) {
	const stranger, visitor = "198.51.100.7", "203.0.113.9"
	at := func(minute int) time.Time { return noon.Add(time.Duration(minute) * time.Minute) }
	refusals := func(minute int) (lines []string) {
		for _, name := range []string{"/old-page", "/jobs", "/team", "/press", "/imprint"} {
			lines = append(lines, answerLine(visitor, "-", at(minute), "GET "+name, 404, 146))
		}
		return lines
	}
	refused := refusals(0)
	for _, tc := range []struct {
		name   string
		lines  []string
		want   []string // "minute client file"
		attack bool
	}{
		{"one file", slices.Concat(refused, []string{answerLine(stranger, "-", at(5), "GET /.env", 200, 733)}), []string{"5 198.51.100.7 /.env"}, false},
		{"clear only later", slices.Concat([]string{answerLine(stranger, "-", at(0), "GET /.env", 200, 733)}, refusals(8)), []string{"0 198.51.100.7 /.env"}, false},
		{"two files", slices.Concat(refused, []string{answerLine(stranger, "-", at(5), "GET /.env", 200, 733), answerLine(stranger, "-", at(6), "GET /.git/config", 200, 281)}),
			[]string{"5 198.51.100.7 /.env", "6 198.51.100.7 /.git/config"}, true},
		{"a name with spaces", slices.Concat(refused, []string{answerLine(stranger, "a b", at(5), "GET /.env", 200, 733)}), []string{"5 198.51.100.7 /.env"}, false},
		{"the whole address in the request", slices.Concat(refused, []string{answerLine(stranger, "-", at(5), "GET http://app.example.test/.env", 200, 733)}), []string{"5 198.51.100.7 /.env"}, false},
		{"a page for every name", []string{answerLine(visitor, "-", at(0), "GET /", 200, 1911), answerLine(stranger, "-", at(5), "GET /.env", 200, 1911), answerLine(stranger, "-", at(6), "GET /.git/config", 200, 1911)}, nil, false},
		{"behind a password", slices.Concat(refused, []string{answerLine(stranger, "-", at(5), "GET /.env", 401, 179), answerLine(stranger, "admin", at(5), "GET /.env", 200, 733)}), nil, false},
	} {
		events, notices, _ := readLogs(t, nil, tc.lines)
		var got []string
		for _, n := range notices {
			if n.Rule != core.RuleLiveSecretServed || n.Hostname != "app.example.test" {
				t.Errorf("%s: %+v", tc.name, n)
			}
			got = append(got, fmt.Sprintf("%v %s %v", n.At.Sub(noon).Minutes(), n.Client, n.Evidence["file"]))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		attack := slices.ContainsFunc(events, func(ev AnomalyEvent) bool {
			return ev.SourceIP == stranger && ev.Category == CategoryExploitAttempt && ev.Severity == core.RiskHigh && slices.Contains(ev.Signals, "secret_files_taken")
		})
		if attack != tc.attack {
			t.Errorf("%s: an attack: %v, want %v: %+v", tc.name, attack, tc.attack, events)
		}
	}
}

func TestAccessLineFields(t *testing.T) {
	const tail = ` "-" "curl/8.5.0"`
	for line, want := range map[string]parsedAccessLog{
		`198.51.100.7 - - [20/Apr/2026:12:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 733` + tail:                     {Path: "/a", Query: "b=1", StatusCode: 200, ResponseBytes: 733},
		`198.51.100.7 - admin [20/Apr/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 733` + tail:                     {Path: "/a", StatusCode: 200, ResponseBytes: 733, HasUser: true},
		`198.51.100.7 - x [y] z [20/Apr/2026:12:00:00 +0000] "GET /a HTTP/1.1" 401 179` + tail:                   {Path: "/a", StatusCode: 401, ResponseBytes: 179, HasUser: true},
		`198.51.100.7 - "" [20/Apr/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 733` + tail:                        {Path: "/a", StatusCode: 200, ResponseBytes: 733},
		`198.51.100.7 - - [20/Apr/2026:12:00:00 +0000] "GET /a HTTP/1.1" 304 -` + tail:                           {Path: "/a", StatusCode: 304},
		`198.51.100.7 - - [20/Apr/2026:12:00:00 +0000] "GET /a HTTP/1.0" 200 733`:                                {Path: "/a", StatusCode: 200, ResponseBytes: 733},
		`198.51.100.7 - - [20/Apr/2026:12:00:00 +0000] "GET http://app.example.test/.env HTTP/1.1" 200 9` + tail: {Path: "/.env", StatusCode: 200, ResponseBytes: 9},

		`{"remote_addr":"198.51.100.7","request_uri":"/a?b=1","status":200,"body_bytes_sent":"733","remote_user":"-"}`:                          {Path: "/a", Query: "b=1", StatusCode: 200, ResponseBytes: 733},
		`{"remote_addr":"198.51.100.7","request_uri":"/a","status":200,"bytes_sent":"900","body_bytes_sent":"733","remote_user":"admin"}`:       {Path: "/a", StatusCode: 200, ResponseBytes: 733, HasUser: true},
		`{"request":{"remote_ip":"198.51.100.7","method":"GET","uri":"/a"},"user_id":"admin","size":733,"status":200,"ts":1776686400.5}`:        {Path: "/a", StatusCode: 200, ResponseBytes: 733, HasUser: true},
		`{"request":{"remote_ip":"198.51.100.7","method":"GET","uri":"/a"},"user_id":"","bytes_read":12,"size":0,"status":304,"ts":1776686400}`: {Path: "/a", StatusCode: 304},
	} {
		got, ok := new(logFormat).parse(line, noon)
		if !ok || got.SourceIP != "198.51.100.7" || got.Path != want.Path || got.Query != want.Query || got.StatusCode != want.StatusCode ||
			got.ResponseBytes != want.ResponseBytes || got.HasUser != want.HasUser {
			t.Errorf("%s:\n%+v", line, got)
		}
	}
}

// The files that KYUU serves itself, to see who opens them, are nobody's passwords.
func TestDecoyFilesAreNotNoticed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	var decoys []string
	var failed error
	var got []string
	w, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{path}, Clock: func() time.Time { return noon.Add(time.Hour) },
		DecoyPaths: func(context.Context) ([]string, error) { return decoys, failed },
		OnNotice:   func(_ context.Context, n Notice) { got = append(got, fmt.Sprint(n.Client, " ", n.Evidence["file"])) },
	})
	if err != nil {
		t.Fatal(err)
	}
	var log []string
	for _, name := range []string{"/old-page", "/jobs", "/team", "/press", "/imprint"} {
		log = append(log, answerLine("203.0.113.9", "-", noon, "GET "+name, 404, 146))
	}
	read := func(line string, want ...string) {
		t.Helper()
		log = append(log, line)
		if err := os.WriteFile(path, []byte(strings.Join(log, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("after %s: %q, want %q", line, got, want)
		}
		got = nil
	}
	decoys = []string{"/.ENV", "/backup.sql"}
	read(answerLine("198.51.100.7", "-", noon, "GET /.env", 200, 733))
	decoys, failed = nil, errors.New("database is locked")
	read(answerLine("198.51.100.8", "-", noon, "GET /.env", 200, 733))
	failed = nil
	read(answerLine("198.51.100.9", "-", noon, "GET /.env", 200, 733), "198.51.100.9 /.env")
}

// Whoever opens the files that the site gives away can be its owner. Nobody gets blocked for that without a person, unless
// the same client does what the owner does not do.
func TestTheOwnerLooksAtSecretFiles(t *testing.T) {
	const client = "198.51.100.7"
	at := func(second int) time.Time { return noon.Add(time.Duration(second) * time.Second) }
	files := []string{answerLine(client, "-", at(60), "GET /.env", 200, 733), answerLine(client, "-", at(61), "GET /.git/config", 200, 281)}
	var scan []string
	for i, name := range []string{"/admin", "/old", "/phpinfo.php", "/test.php", "/server-status", "/console", "/manager", "/jenkins"} {
		scan = append(scan, answerLine(client, "-", at(i), "GET "+name, 404, 146))
	}
	ssh := func(second int, line string) string {
		return at(second).Format("Jan _2 15:04:05") + " web sshd[41]: " + line + " from " + client + " port 50022 ssh2"
	}
	for _, tc := range []struct {
		name        string
		ssh, access []string
		asks        bool
	}{
		{"the files alone", nil, files, true},
		{"and one wrong SSH password", []string{ssh(90, "Failed password for alice")}, files, true},
		{"and a login over SSH", []string{ssh(90, "Accepted publickey for alice")}, files, true},
		{"after a scan", nil, slices.Concat(scan, files), false},
	} {
		events, _, _ := readLogs(t, tc.ssh, tc.access)
		high := slices.DeleteFunc(events, func(ev AnomalyEvent) bool { return ev.Severity.Weight() < core.RiskHigh.Weight() })
		if len(high) == 0 || slices.ContainsFunc(high, func(ev AnomalyEvent) bool { return ev.AskFirst == "" }) == tc.asks {
			t.Errorf("%s: %+v", tc.name, high)
		}
	}
}
