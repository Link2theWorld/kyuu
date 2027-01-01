package upkeep_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/upkeep"
)

func TestNewerRelease(t *testing.T) {
	for _, current := range []string{"dev", "0.13", "v0.13.0-rc1", "", "v12345.0.0", "0.13.0.1"} {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		rel, err := upkeep.NewerRelease(context.Background(), srv.Client(), srv.URL, current)
		srv.Close()
		if rel != nil || err != nil || hits.Load() != 0 {
			t.Fatalf("current %q: rel=%v err=%v hits=%d, want no request and nil", current, rel, err, hits.Load())
		}
	}

	published := "2026-12-20T12:30:00Z"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("User-Agent") != "kyuu" {
			t.Errorf("request: method %s headers %v", r.Method, r.Header)
		}
		_, _ = io.WriteString(w, `[
			{"tag_name":"v0.12.0","draft":true,"body":"## Security"},
			{"tag_name":"v0.11.0","prerelease":true},
			{"tag_name":"v0.10.0","html_url":"https://example.org/fake","published_at":"`+published+`","body":"plain notes"},
			{"tag_name":"v0.9.10","published_at":"`+published+`","body":"### sEcUrItY fIxEs\r\n"},
			{"tag_name":"v0.9.9","published_at":"`+published+`"},
			{"tag_name":"0.20.0"},
			{"tag_name":"v1.2.3.4"},
			{"tag_name":"v12345.0.0"},
			{"tag_name":"v0.9.0"}
		]`)
	}))
	defer srv.Close()

	rel, err := upkeep.NewerRelease(context.Background(), nil, srv.URL, "v0.9.0")
	if err != nil || rel == nil {
		t.Fatalf("NewerRelease: rel=%v err=%v", rel, err)
	}
	if rel.Version != "0.10.0" || rel.URL != "https://github.com/Link2theWorld/kyuu/releases/tag/v0.10.0" || !rel.Security {
		t.Fatalf("release = %+v", rel)
	}
	wantPub, _ := time.Parse(time.RFC3339, published)
	if !rel.Published.Equal(wantPub) {
		t.Fatalf("published = %v, want %v", rel.Published, wantPub)
	}

	// A heading only counts at levels ## to #### and with exact words.
	for body, want := range map[string]bool{
		"## Security":           true,
		"#### security fix ##":  true,
		"# Security":            false,
		"##### Security":        false,
		"## Security policy":    false,
		"## Security more text": false,
		"##Security":            false,
		"Security fixes":        false,
	} {
		bodySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "v0.11.0", "published_at": published, "body": body},
			})
		}))
		got, err := upkeep.NewerRelease(context.Background(), bodySrv.Client(), bodySrv.URL, "0.10.0")
		bodySrv.Close()
		if err != nil || got == nil || got.Security != want {
			t.Errorf("body %q: got %+v err=%v, want Security=%v", body, got, err, want)
		}
	}
}

func TestNewerReleaseErrorsAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limit secret-body-marker", http.StatusForbidden)
	}))
	defer srv.Close()
	rel, err := upkeep.NewerRelease(context.Background(), srv.Client(), srv.URL, "0.9.0")
	if rel != nil || err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "secret-body-marker") {
		t.Fatalf("status error: rel=%v err=%v", rel, err)
	}

	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
	}))
	defer other.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/releases", http.StatusFound)
	}))
	defer redirector.Close()
	if _, err := upkeep.NewerRelease(context.Background(), redirector.Client(), redirector.URL, "0.9.0"); err == nil {
		t.Fatal("redirect to another host was followed")
	}
	if otherHits.Load() != 0 {
		t.Fatalf("other host got %d requests", otherHits.Load())
	}

	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, (4<<20)+1024))
	}))
	defer big.Close()
	if _, err := upkeep.NewerRelease(context.Background(), big.Client(), big.URL, "0.9.0"); err == nil {
		t.Fatal("oversized answer was accepted")
	}
}

func TestAlive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alive.json")
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	a, p, err := upkeep.OpenAlive(path, t0)
	if a == nil || p != nil || err != nil {
		t.Fatalf("first OpenAlive: a=%v p=%v err=%v", a, p, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: info=%v err=%v", info, err)
	}
	if p, err := a.Beat(t0.Add(time.Minute)); p != nil || err != nil {
		t.Fatalf("Beat after 1m: p=%v err=%v", p, err)
	}

	// No Stop: a crash. Downtime >= MinPause is reported.
	b, p, err := upkeep.OpenAlive(path, t0.Add(time.Minute+upkeep.MinPause))
	if err != nil || p == nil || p.Why != upkeep.Crashed || !p.From.Equal(t0.Add(time.Minute)) {
		t.Fatalf("after crash: p=%+v err=%v", p, err)
	}

	// Owner stop: a short restart is no pause, a long stop is Stopped.
	stopAt := t0.Add(time.Hour)
	if err := b.Stop(stopAt); err != nil {
		t.Fatal(err)
	}
	c, p, err := upkeep.OpenAlive(path, stopAt.Add(upkeep.MinPause-time.Second))
	if err != nil || p != nil {
		t.Fatalf("short restart after Stop: p=%+v err=%v", p, err)
	}
	stop2 := stopAt.Add(time.Hour)
	if err := c.Stop(stop2); err != nil {
		t.Fatal(err)
	}
	d, p, err := upkeep.OpenAlive(path, stop2.Add(upkeep.MinPause))
	if err != nil || p == nil || p.Why != upkeep.Stopped {
		t.Fatalf("long stop: p=%+v err=%v", p, err)
	}

	// A long gap between beats of one run is sleep; a clock that went back is none.
	if p, err := d.Beat(stop2.Add(30 * time.Minute)); p == nil || err != nil || p.Why != upkeep.Slept {
		t.Fatalf("sleep Beat: p=%+v err=%v", p, err)
	}
	if p, err := d.Beat(stop2.Add(time.Minute)); p != nil || err != nil {
		t.Fatalf("clock back Beat: p=%+v err=%v", p, err)
	}
	if _, p, err := upkeep.OpenAlive(path, stop2); p != nil || err != nil {
		t.Fatalf("clock back OpenAlive: p=%+v err=%v", p, err)
	}

	// A note that cannot be written, as on a full disk, is no sleep once it can be again.
	lost := filepath.Join(t.TempDir(), "gone", "alive.json")
	f, _, err := upkeep.OpenAlive(lost, t0)
	if f == nil || err == nil {
		t.Fatalf("OpenAlive without its folder: a=%v err=%v", f, err)
	}
	for i := range 20 {
		if p, err := f.Beat(t0.Add(time.Duration(i) * time.Minute)); p != nil || err == nil {
			t.Fatalf("Beat without its folder: p=%+v err=%v", p, err)
		}
	}
	if p, _ := f.Beat(t0.Add(time.Hour)); p == nil || p.Why != upkeep.Slept {
		t.Fatalf("sleep without its folder: p=%+v", p)
	}

	// Damaged and oversized notes are no error and start fresh.
	var e *upkeep.Alive
	for _, content := range []string{"{broken", `{}`, strings.Repeat("x", 1<<20)} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		e, p, err = upkeep.OpenAlive(path, t0)
		if e == nil || p != nil || err != nil {
			t.Fatalf("damaged note (%d bytes): p=%v err=%v", len(content), p, err)
		}
	}

	// Two goroutines beating at once.
	var wg sync.WaitGroup
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				_, _ = e.Beat(t0.Add(time.Duration(g*10+i) * time.Second))
			}
		}(g)
	}
	wg.Wait()
}

func TestPingURLRules(t *testing.T) {
	for _, ok := range []string{
		"https://example.org/ping?token=abc",
		"http://localhost:8080/ping",
		"http://127.0.0.1:8080/ping",
		"http://[::1]:8080/ping",
		"http://nas.local/ping",
		"http://nas.lan/ping",
		"http://nas.internal/ping",
		"http://nas.home.arpa/ping",
	} {
		got, err := upkeep.CheckPingURL(ok)
		if err != nil || got != ok {
			t.Errorf("CheckPingURL(%q) = %q, %v", ok, got, err)
		}
	}

	const marker = "s3cr3tToken"
	for _, bad := range []string{
		"http://example.org/p/" + marker,
		"http://198.51.100.10/p/" + marker,
		"http://203.0.113.5/p?" + marker,
		"https://user:" + marker + "@example.org/p",
		"https://example.org/p#" + marker,
		"https://example.org/" + marker + "\n",
		"https://example.org/" + strings.Repeat(marker, 200),
		"https:///" + marker,
		"ftp://example.org/" + marker,
		"http://127.0.0.1:99999/" + marker,
	} {
		got, err := upkeep.CheckPingURL(bad)
		if err == nil || got != "" || strings.Contains(err.Error(), marker) {
			t.Errorf("CheckPingURL rejected badly for %q: got %q err=%v", bad, got, err)
		}
		if err := upkeep.Ping(context.Background(), nil, bad); err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("Ping accepted %q or leaked it: err=%v", bad, err)
		}
	}
}

func TestPingRequestsRedirectsAndErrors(t *testing.T) {
	const pathSecret = "s3cr3tPathPart"
	var lastUA, lastMethod string
	var lastBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/landed", http.StatusFound)
		case "/landed":
			w.WriteHeader(http.StatusNoContent)
		case "/cross":
			http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "body says "+pathSecret)
		default:
			lastUA, lastMethod = r.Header.Get("User-Agent"), r.Method
			lastBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	if err := upkeep.Ping(context.Background(), nil, srv.URL+"/token/"+pathSecret); err != nil {
		t.Fatal(err)
	}
	if lastMethod != http.MethodGet || lastUA != "kyuu" || len(lastBody) != 0 {
		t.Fatalf("ping request: method=%s ua=%q body=%q", lastMethod, lastUA, lastBody)
	}

	if err := upkeep.Ping(context.Background(), srv.Client(), srv.URL+"/same"); err != nil {
		t.Fatalf("same host and scheme redirect: %v", err)
	}

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("cross-host redirect target was called")
	}))
	defer other.Close()
	err := upkeep.Ping(context.Background(), srv.Client(), srv.URL+"/cross?to="+other.URL+"/"+pathSecret)
	if err == nil || strings.Contains(err.Error(), pathSecret) {
		t.Fatalf("cross-host redirect: err=%v", err)
	}

	err = upkeep.Ping(context.Background(), srv.Client(), srv.URL+"/fail?k="+pathSecret)
	if err == nil || strings.Contains(err.Error(), pathSecret) || strings.Contains(err.Error(), "body says") {
		t.Fatalf("status error leaked: %v", err)
	}

	// A closed loopback port fails without repeating the address.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := fmt.Sprintf("http://%s/%s", ln.Addr().String(), pathSecret)
	ln.Close()
	err = upkeep.Ping(context.Background(), &http.Client{Timeout: 2 * time.Second}, closedAddr)
	if err == nil || strings.Contains(err.Error(), pathSecret) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("network error leaked: %v", err)
	}
}
