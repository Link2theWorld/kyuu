package dashboard_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func TestServersAndSitesTakeNames(t *testing.T) {
	st := openEmptyStore(t)
	ctx := context.Background()
	dns := func(name string) core.Fact {
		return core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "rec:"+name, map[string]any{"name": name, "record_type": "A", "target": "203.0.113.7", "proxied": true})
	}
	facts := slices.Concat(hostFacts("web-1", nil), hostFacts("racknerd-2", nil), []core.Fact{dns("example.org"), dns("shop.example.org"), dns("_dmarc.example.org")})
	if _, err := st.UpsertFacts(ctx, facts); err != nil {
		t.Fatal(err)
	}
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	pictures := filepath.Join(t.TempDir(), "pictures")
	if err := os.Mkdir(pictures, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, text := range map[string]string{filepath.Join(pictures, "example.org.jpg"): "picture", filepath.Join(filepath.Dir(pictures), "secret.org.jpg"): "secret"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := consoleConfig(st, "web-1", "racknerd-2")
	cfg.Ledger, cfg.PicturesDir, cfg.Now = ledger, pictures, func() time.Time { return fixedNow }
	cfg.EnableInteractive, cfg.Console, cfg.Chat = true, &stubConsoleController{}, &stubChat{}
	srv, err := dashboard.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}

	home, _ := serveHome(t, srv, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if len(home.Sites) != 1 || home.Sites[0].ID != "example.org" || !slices.Equal(home.Sites[0].Below, []string{"shop.example.org"}) || home.Sites[0].Picture == 0 {
		t.Fatalf("sites = %+v", home.Sites)
	}
	server := func(home dashboard.HomeResponse, id string) dashboard.HomeServer {
		return home.Servers[slices.IndexFunc(home.Servers, func(s dashboard.HomeServer) bool { return s.ID == id })]
	}
	if got := server(home, "racknerd-2"); got.Provider != "racknerd" || got.ProviderSet {
		t.Errorf("a server with the name of a company = %+v", got)
	}

	const path = "/api/v1/labels"
	for name, tc := range map[string]struct {
		body   string
		change func(*http.Request)
		want   int
	}{
		"another site":              {`{"kind":"server","id":"web-1","name":"a"}`, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, http.StatusForbidden},
		"a server of nowhere":       {`{"kind":"server","id":"web-9","name":"a"}`, nil, http.StatusBadRequest},
		"the name of another":       {`{"kind":"server","id":"web-1","name":"RackNerd-2"}`, nil, http.StatusBadRequest},
		"a company of nowhere":      {`{"kind":"server","id":"web-1","provider":"../key"}`, nil, http.StatusBadRequest},
		"a line that hides another": {`{"kind":"server","id":"web-1","name":"a\u202eb"}`, nil, http.StatusBadRequest},
	} {
		req := postConsole(path, tc.body)
		if tc.change != nil {
			tc.change(req)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s = %d, want %d: %s", name, rec.Code, tc.want, rec.Body)
		}
	}
	if entries, err := ledger.List(); err != nil || len(entries) != 0 {
		t.Fatalf("refused requests left %d ledger entries (%v)", len(entries), err)
	}
	home, _ = serveHome(t, srv, postConsole(path, `{"kind":"server","id":"web-1","name":"  主站  东京 ","provider":"dmit"}`))
	if got := server(home, "web-1"); got.Name != "主站 东京" || got.Provider != "dmit" || !got.ProviderSet {
		t.Errorf("after the change = %+v", got)
	}
	home, _ = serveHome(t, srv, postConsole(path, `{"kind":"site","id":"example.org","name":"Shop"}`))
	if home.Sites[0].Name != "Shop" {
		t.Errorf("sites after the change = %+v", home.Sites)
	}
	home, _ = serveHome(t, srv, postConsole(path, `{"kind":"server","id":"web-1"}`))
	if got := server(home, "web-1"); got.Name != "" || got.Provider != "" {
		t.Errorf("after taking it back = %+v", got)
	}
	if entries, err := ledger.List(); err != nil || len(entries) != 3 || entries[0].Action != "dashboard.asset.label" {
		t.Errorf("ledger = %+v (%v)", entries, err)
	}

	for path, want := range map[string]int{"example.org": http.StatusOK, "other.org": http.StatusNotFound, "..%2Fsecret.org": http.StatusNotFound} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/pictures/"+path))
		if rec.Code != want || strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("picture %s = %d: %s", path, rec.Code, rec.Body)
		}
	}
}
