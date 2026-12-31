package nday

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testOSVRecord = `{
  "id": "GHSA-test-0001",
  "aliases": ["CVE-2099-0001"],
  "modified": "2026-11-01T00:00:00.123456789Z",
  "summary": "Gateway key disclosure",
  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
  "affected": [{
    "package": {"ecosystem": "PyPI", "name": "litellm"},
    "ranges": [
      {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "9f2c0a1b"}]},
      {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.40.0"}]}
    ],
    "database_specific": {"source": "https://example.invalid"}
  }],
  "database_specific": {"github_reviewed": true, "severity": "CRITICAL", "cwe_ids": ["CWE-200"]}
}`

func newFeedServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var kev304 int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Queries []osvQuery `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		type res struct {
			Vulns         []map[string]string `json:"vulns,omitempty"`
			NextPageToken string              `json:"next_page_token,omitempty"`
		}
		out := struct {
			Results []res `json:"results"`
		}{}
		for _, q := range body.Queries {
			switch {
			case q.Package.Name == "litellm" && q.PageToken == "":
				out.Results = append(out.Results, res{Vulns: []map[string]string{{"id": "GHSA-test-0001", "modified": "2026-11-01T00:00:00.123456Z"}}, NextPageToken: "p2"})
			case q.Package.Name == "litellm" && q.PageToken == "p2":
				out.Results = append(out.Results, res{Vulns: []map[string]string{{"id": "GHSA-test-0002"}}})
			case q.Package.Name == "openssh":
				out.Results = append(out.Results, res{Vulns: []map[string]string{{"id": "DEBIAN-CVE-2099-0010"}}})
			default:
				out.Results = append(out.Results, res{})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/v1/vulns/") {
		case "GHSA-test-0001":
			_, _ = io.WriteString(w, testOSVRecord)
		case "GHSA-test-0002":
			_, _ = io.WriteString(w, `{"id":"GHSA-test-0002","withdrawn":"2026-10-01T00:00:00Z","affected":[]}`)
		case "DEBIAN-CVE-2099-0010":
			_, _ = io.WriteString(w, `{"id":"DEBIAN-CVE-2099-0010","upstream":["CVE-2099-0010"],"affected":[
				{"package":{"ecosystem":"Debian:13","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"ecosystem_specific":{"urgency":"unimportant"}},
				{"package":{"ecosystem":"Debian:14","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"ecosystem_specific":{"urgency":"not yet assigned"}}]}`)
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"kev-v1"` {
			atomic.AddInt32(&kev304, 1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"kev-v1"`)
		_, _ = io.WriteString(w, `{"catalogVersion":"2026.12.08","dateReleased":"2026-12-08T15:00:00.000Z","vulnerabilities":[{"cveID":"CVE-2099-0001","vendorProject":"BerriAI","product":"LiteLLM","vulnerabilityName":"test","requiredAction":"patch","knownRansomwareCampaignUse":"Unknown"}]}`)
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		var data []map[string]string
		for _, cve := range strings.Split(r.URL.Query().Get("cve"), ",") {
			if cve == "CVE-2099-0001" {
				data = append(data, map[string]string{"cve": cve, "epss": "0.420000000", "percentile": "0.990000000", "date": "2026-12-08"})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK", "data": data})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &kev304
}

func TestSyncOfficialWritesOverlaysIntoSyncDir(t *testing.T) {
	srv, kev304 := newFeedServer(t)
	seedDir := filepath.Join("..", "..", "demo", "intel")
	syncDir := filepath.Join(t.TempDir(), "intel")
	clock := func() time.Time { return time.Date(2026, 12, 9, 6, 0, 0, 0, time.UTC) }

	db, err := LoadIntelDB(seedDir)
	if err != nil {
		t.Fatalf("LoadIntelDB: %v", err)
	}
	if err := db.UseSyncDir(syncDir); err != nil {
		t.Fatalf("UseSyncDir: %v", err)
	}
	if got := db.MatchPackage(Package{Ecosystem: "PyPI", Name: "litellm", Version: "1.30.0"}); len(got) != 0 {
		t.Fatalf("seed unexpectedly matched litellm: %+v", got)
	}

	opts := OfficialSyncOptions{
		HTTPClient: srv.Client(),
		OSVAPI:     srv.URL,
		KEVURL:     srv.URL + "/kev.json",
		EPSSAPI:    srv.URL + "/epss",
		Packages:   AIInfraWatchlist,
		Now:        clock,
	}
	rep, err := db.SyncOfficial(context.Background(), opts)
	if err != nil {
		t.Fatalf("SyncOfficial: %v (report %+v)", err, rep)
	}
	if rep.OSVPackages != len(AIInfraWatchlist) || rep.OSVRecords != 1 || rep.OSVWithdrawn != 1 || rep.KEVEntries != 1 || rep.EPSSScores != 1 {
		t.Fatalf("unexpected report %+v", rep)
	}
	for _, f := range []string{"osv_sync.json", "kev_sync.json", "epss_sync.json", "sync_meta.json"} {
		info, statErr := os.Stat(filepath.Join(syncDir, f))
		if statErr != nil {
			t.Fatalf("missing %s in sync dir: %v", f, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, want 0600", f, info.Mode().Perm())
		}
		if _, seedErr := os.Stat(filepath.Join(seedDir, f)); seedErr == nil {
			t.Fatalf("sync wrote %s into the seed directory", f)
		}
	}

	hits := db.MatchPackage(Package{Ecosystem: "PyPI", Name: "litellm", Version: "1.30.0"})
	if len(hits) != 1 || hits[0].CVE != "CVE-2099-0001" || !hits[0].KEV || hits[0].EPSS != 0.42 || hits[0].FixedVersion != "1.40.0" {
		t.Fatalf("synced advisory not applied: %+v", hits)
	}
	if fixed := db.MatchPackage(Package{Ecosystem: "PyPI", Name: "litellm", Version: "1.40.0"}); len(fixed) != 0 {
		t.Fatalf("fixed version still matched (GIT range must be ignored): %+v", fixed)
	}

	fr := db.Freshness()
	if len(fr.Feeds) != 3 || fr.LastSync() != clock() || fr.SyncDir != syncDir || !strings.HasPrefix(fr.KEVReleased, "2026-12-08") {
		t.Fatalf("unexpected freshness %+v", fr)
	}

	// Second run revalidates KEV with its ETag and keeps the catalog.
	rep2, err := db.SyncOfficial(context.Background(), opts)
	if err != nil || !rep2.KEVNotModified || atomic.LoadInt32(kev304) != 1 {
		t.Fatalf("second sync err=%v report=%+v 304s=%d", err, rep2, atomic.LoadInt32(kev304))
	}
	if rep.OSVNew != 1 || rep2.OSVNew != 0 || rep2.OSVRecords != 1 {
		t.Fatalf("a record that did not change was fetched again: %+v, then %+v", rep, rep2)
	}
	if !db.IsKEV("CVE-2099-0001") {
		t.Fatal("KEV entry lost after a 304 revalidation")
	}

	// A fresh process sees the synced data once it layers the same sync directory.
	db2, err := LoadIntelDB(seedDir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := db2.UseSyncDir(syncDir); err != nil {
		t.Fatalf("UseSyncDir reload: %v", err)
	}
	if got := db2.MatchPackage(Package{Ecosystem: "PyPI", Name: "litellm", Version: "1.30.0"}); len(got) != 1 {
		t.Fatalf("synced overlay not persisted: %+v", got)
	}
}

// The rules read the records that the sync wrote.
func TestSyncKeepsWhatDebianCallsUnimportant(t *testing.T) {
	srv, _ := newFeedServer(t)
	db := loadAdvisories(t, "", "")
	if _, err := db.SyncOfficial(context.Background(), OfficialSyncOptions{
		HTTPClient: srv.Client(), OSVAPI: srv.URL, KEVURL: srv.URL + "/kev.json", EPSSAPI: srv.URL + "/epss",
		Packages: []PackageRef{{Ecosystem: "Debian:13", Name: "openssh"}},
	}); err != nil {
		t.Fatal(err)
	}
	for system, want := range map[string]int{"Debian:13": 0, "Debian:14": 1} {
		if got := db.MatchPackage(Package{Ecosystem: system, Name: "openssh-server", Source: "openssh", Version: "1:10.0p1-7"}); len(got) != want {
			t.Errorf("%s: %+v, want %d", system, got, want)
		}
	}
}

func TestSyncOfficialKeepsOtherFeedsWhenOneFails(t *testing.T) {
	srv, _ := newFeedServer(t)
	syncDir := t.TempDir()
	db, err := LoadIntelDB(filepath.Join("..", "..", "demo", "intel"))
	if err != nil {
		t.Fatalf("LoadIntelDB: %v", err)
	}
	if err := db.UseSyncDir(syncDir); err != nil {
		t.Fatalf("UseSyncDir: %v", err)
	}
	rep, err := db.SyncOfficial(context.Background(), OfficialSyncOptions{
		HTTPClient: srv.Client(),
		OSVAPI:     srv.URL,
		KEVURL:     srv.URL + "/missing-kev.json",
		EPSSAPI:    srv.URL + "/epss",
		Packages:   []PackageRef{{Ecosystem: "PyPI", Name: "litellm"}},
	})
	if err == nil || rep.FeedErrors["kev"] == "" {
		t.Fatalf("expected a KEV error, got err=%v report=%+v", err, rep)
	}
	if rep.OSVRecords != 1 || rep.EPSSScores != 1 {
		t.Fatalf("OSV/EPSS should still sync when KEV fails: %+v", rep)
	}
}
