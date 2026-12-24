package nday

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeSyncFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func openSynced(t *testing.T, syncDir string) *IntelDB {
	t.Helper()
	db, err := LoadIntelDB(filepath.Join("..", "..", "demo", "intel"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UseSyncDir(syncDir); err != nil {
		t.Fatal(err)
	}
	return db
}

func failedFeedIDs(db *IntelDB) []string {
	var ids []string
	for _, f := range db.FailedFeeds() {
		ids = append(ids, f.ID)
	}
	return ids
}

func TestFailedFeedsNamesSyncedFilesThatWereNotRead(t *testing.T) {
	dir := t.TempDir()
	if got := failedFeedIDs(openSynced(t, dir)); len(got) != 0 {
		t.Errorf("failed feeds %q before the first sync, want none", got)
	}

	writeSyncFile(t, dir, "osv_sync.json", `{"vulnerabilities": [`)
	writeSyncFile(t, dir, "kev_sync.json", `{"vulnerabilities": [{"cveID": "CVE-2099-0001"}]}`)
	writeSyncFile(t, dir, "sync_meta.json", `{"entries": {
		"kev": {"synced_at": "2026-12-09T06:00:00Z", "count": 1},
		"epss": {"synced_at": "2026-12-09T06:00:00Z", "count": 3}}}`)
	db := openSynced(t, dir)
	if got, want := failedFeedIDs(db), []string{"osv", "epss"}; !slices.Equal(got, want) {
		t.Fatalf("failed feeds %q, want %q: a broken file and a synced one that is gone", got, want)
	}
	if !db.IsKEV("CVE-2099-0001") {
		t.Error("the readable feed was not loaded")
	}
	for i, want := range []string{"osv_sync.json", "epss_sync.json: no such file or directory"} {
		if msg := db.FailedFeeds()[i].Error; !strings.Contains(msg, want) {
			t.Errorf("reason %q, want %q in it", msg, want)
		}
	}
	if fr := db.Freshness(); len(fr.FailedSources) != 2 {
		t.Errorf("freshness lists %d failed feeds, want 2", len(fr.FailedSources))
	}
}

// A server that answers "not modified" to the stored validators must not leave a broken file in place.
func TestSyncOfficialReplacesABrokenKEVFile(t *testing.T) {
	srv, _ := newFeedServer(t)
	dir := t.TempDir()
	opts := OfficialSyncOptions{HTTPClient: srv.Client(), OSVAPI: srv.URL, KEVURL: srv.URL + "/kev.json", EPSSAPI: srv.URL + "/epss", Packages: AIInfraWatchlist}
	if _, err := openSynced(t, dir).SyncOfficial(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	writeSyncFile(t, dir, "kev_sync.json", "{")

	db := openSynced(t, dir)
	rep, err := db.SyncOfficial(context.Background(), opts)
	if err != nil || rep.KEVNotModified || !db.IsKEV("CVE-2099-0001") || len(db.FailedFeeds()) != 0 {
		t.Errorf("after the sync: err %v, not modified %v, KEV loaded %v, failed feeds %q", err, rep.KEVNotModified, db.IsKEV("CVE-2099-0001"), failedFeedIDs(db))
	}
}
