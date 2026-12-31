package tarpit

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tarpit that learned from a website answers with the same headers, cookies and error page, and with none of the values
// the site gave to a visitor.
func TestLookOfTheSite(t *testing.T) {
	var given []string // every value that belongs to one visitor
	token := func() string {
		var b [16]byte
		_, _ = rand.Read(b[:])
		s := fmt.Sprintf("%x", b)
		given = append(given, s)
		return s
	}
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.28.3")
		w.Header().Set("X-Request-Id", token())
		w.Header().Set("Content-Security-Policy", "script-src 'nonce-"+token()+"' 'self'")
		if _, err := r.Cookie("shop_session"); err != nil {
			http.SetCookie(w, &http.Cookie{Name: "shop_session", Value: token(), Path: "/", HttpOnly: true, Domain: "127.0.0.1"})
		}
		if r.URL.Path != "/" && r.URL.Path != "/about" {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<h1>Nothing here</h1>"))
			return
		}
		if r.URL.Path == "/about" {
			w.Header().Set("X-Only-Here", "1")
		}
		_, _ = w.Write([]byte(`<p>` + r.URL.Path + `</p><input name="csrf" value="` + token() + `"> <a href="/about">About</a> <a href="/logout">Log out</a> <a href="https://example.com/">Else</a>`))
	}
	mux.HandleFunc("/", page)
	mux.HandleFunc("/logout", func(http.ResponseWriter, *http.Request) { t.Error("opened a link that changes something") })
	site := httptest.NewServer(mux)
	defer site.Close()

	learned, err := LearnLook(context.Background(), site.Client(), site.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(learned)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "look.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	look, err := LoadLook(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range given {
		if strings.Contains(string(raw), v) {
			t.Fatalf("the file holds a value of a visitor: %s", raw)
		}
	}
	e, err := NewEngine(EngineConfig{Isolation: IsolationOptions{AllowUnisolatedDevTest: true}, Seed: "look-test", Look: look, ClientIPHeader: "X-Real-IP"})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(path string, header ...string) *http.Response {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Add(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w.Result()
	}
	a, b := ask("/admin"), ask("/admin/login")
	if a.Header.Get("Server") != "nginx/1.28.3" || a.Header.Get("X-Only-Here") != "" || len(a.Header.Get("X-Request-Id")) != 32 || a.Header.Get("X-Request-Id") == b.Header.Get("X-Request-Id") {
		t.Errorf("headers %v and %v", a.Header, b.Header)
	}
	if csp := a.Header.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "script-src 'nonce-") || !strings.HasSuffix(csp, "' 'self'") || csp == b.Header.Get("Content-Security-Policy") {
		t.Errorf("policy %q", csp)
	}
	if ck := a.Cookies(); len(ck) != 1 || ck[0].Name != "shop_session" || len(ck[0].Value) != 32 || !ck[0].HttpOnly || ck[0].Domain != "" {
		t.Errorf("cookies %+v", ck)
	}
	if ck := ask("/admin", "Cookie", "shop_session=abc").Cookies(); len(ck) != 0 {
		t.Errorf("a second session: %+v", ck)
	}
	read := func(r *http.Response) string {
		body, _ := io.ReadAll(r.Body)
		return string(body)
	}
	for _, at := range []string{"/", "/about"} {
		one, two := read(ask(at)), read(ask(at))
		if !strings.HasPrefix(one, `<p>`+at+`</p><input name="csrf" value="`) || !strings.Contains(one, `"> <a href="/about">About</a>`) || one == two {
			t.Errorf("%s: %s and %s", at, one, two)
		}
	}
	missing := ask("/no-such-page", "X-Real-IP", "192.0.2.1, 198.51.100.9")
	if body := read(missing); missing.StatusCode != http.StatusNotFound || body != "<h1>Nothing here</h1>" {
		t.Errorf("%d %s", missing.StatusCode, body)
	}
	if recs := e.RecentTelemetry(); recs[len(recs)-1].SourceIP != "198.51.100.9" && recs[0].SourceIP != "198.51.100.9" {
		t.Errorf("the client is %+v", recs[len(recs)-1].SourceIP)
	}
}
