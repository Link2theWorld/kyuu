package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/nday"
)

func TestStateIntelDirSharedAcrossTargets(t *testing.T) {
	cases := map[string]string{
		filepath.Join(".kyuu", "kyuu.db"):                           filepath.Join(".kyuu", "intel"),
		filepath.Join(".kyuu", "defend", "203-0-113-10", "kyuu.db"): filepath.Join(".kyuu", "intel"),
		filepath.Join("/srv", "state", ".kyuu", "team", "kyuu.db"):  filepath.Join("/srv", "state", ".kyuu", "intel"),
		filepath.Join("/var", "lib", "kyuu", "kyuu.db"):             filepath.Join("/var", "lib", "kyuu", "intel"),
		filepath.Join("data", "kyuu.db"):                            filepath.Join("data", "intel"),
	}
	for dbPath, want := range cases {
		cfg := &core.Config{}
		cfg.Storage.DBPath = dbPath
		if got := StateIntelDir(cfg); got != want {
			t.Fatalf("StateIntelDir(%q) = %q, want %q", dbPath, got, want)
		}
	}
	if got := StateIntelDir(nil); got != filepath.Join(".kyuu", "intel") {
		t.Fatalf("StateIntelDir(nil) = %q", got)
	}
}

func fakeIntelFeeds(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var osvQueries []string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
					Name      string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		results := make([]map[string]any, 0, len(body.Queries))
		for _, q := range body.Queries {
			osvQueries = append(osvQueries, q.Package.Ecosystem+"/"+q.Package.Name+"@"+q.Version)
			if q.Package.Name == "open-webui" {
				results = append(results, map[string]any{"vulns": []map[string]string{{"id": "GHSA-test-owui"}}})
				continue
			}
			results = append(results, map[string]any{})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("/v1/vulns/GHSA-test-owui", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"id":"GHSA-test-owui","aliases":["CVE-2099-0002"],"affected":[{"package":{"ecosystem":"PyPI","name":"open-webui"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.6.5"}]}]}]}`)
	})
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"catalogVersion":"t","dateReleased":"2026-12-08T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2099-0002"}]}`)
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"OK","data":[{"cve":"CVE-2099-0002","epss":"0.31","percentile":"0.97","date":"2026-12-08"}]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &osvQueries
}

func TestRunIntelSyncZeroConfigWatchlistOnly(t *testing.T) {
	srv, queries := fakeIntelFeeds(t)
	t.Chdir(t.TempDir())
	now := time.Date(2026, 12, 9, 6, 0, 0, 0, time.UTC)
	var out bytes.Buffer
	g := GlobalOptions{ConfigPath: DefaultConfigPath, Stdout: &out, Stderr: io.Discard, HTTPClient: srv.Client(), Now: func() time.Time { return now }}

	rep, err := RunIntelSync(context.Background(), g, IntelSyncOptions{OSVAPI: srv.URL, KEVURL: srv.URL + "/kev.json", EPSSAPI: srv.URL + "/epss"})
	if err != nil {
		t.Fatalf("RunIntelSync: %v\n%s", err, out.String())
	}
	if rep.OSVRecords != 1 || rep.KEVEntries != 1 || rep.EPSSScores < 1 {
		t.Fatalf("unexpected report %+v", rep)
	}
	for _, q := range *queries {
		if strings.Contains(q, "@") && !strings.HasSuffix(q, "@") {
			t.Fatalf("watchlist sync sent a package version: %s", q)
		}
	}
	if _, err := os.Stat(filepath.Join(".kyuu", "intel", "osv_sync.json")); err != nil {
		t.Fatalf("sync did not write .kyuu/intel: %v", err)
	}

	out.Reset()
	fr, err := RunIntelStatus(context.Background(), g)
	if err != nil {
		t.Fatalf("RunIntelStatus: %v", err)
	}
	if len(fr.Feeds) != 3 || !strings.Contains(out.String(), "OSV    synced 2026-12-09 06:00 UTC") || strings.Contains(out.String(), "Stale") {
		t.Fatalf("unexpected status output:\n%s", out.String())
	}

	db, cleanup, err := loadIntelDB(nil)
	if err != nil {
		t.Fatalf("loadIntelDB: %v", err)
	}
	defer cleanup()
	if hits := db.MatchPackage(nday.Package{Ecosystem: "PyPI", Name: "open-webui", Version: "0.6.0"}); len(hits) != 1 || !hits[0].KEV {
		t.Fatalf("audits do not see synced intelligence: %+v", hits)
	}
}

func TestRunIntelSyncInventoryNeedsScanResults(t *testing.T) {
	t.Chdir(t.TempDir())
	g := GlobalOptions{ConfigPath: DefaultConfigPath, Stdout: io.Discard, Stderr: io.Discard}
	if _, err := RunIntelSync(context.Background(), g, IntelSyncOptions{Inventory: true}); err == nil || !strings.Contains(err.Error(), "no local scan results") {
		t.Fatalf("expected a no-scan-results error, got %v", err)
	}
}
