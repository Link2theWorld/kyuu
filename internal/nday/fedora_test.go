package nday

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func init() { syncPause = 0 }

// A page that fails must not count as read: the next sync would only ask for what is new, and the holes on that page
// would never be reported.
func TestFedoraUpdates(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	broken, asked := true, []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("releases") != "F45" {
			http.Error(w, `{"errors": [{"description": "Invalid releases specified: F99"}]}`, http.StatusBadRequest)
			return
		}
		if q.Get("page") == "2" && broken {
			http.Error(w, "later", http.StatusBadGateway)
			return
		}
		if q.Get("page") == "1" {
			asked = append(asked, q.Get("pushed_since"))
		}
		update := map[string]any{"alias": "FEDORA-2026-" + q.Get("page"), "type": "security", "status": "stable", "severity": "urgent", "date_stable": "2026-11-07 01:10:49"}
		if q.Get("page") == "1" {
			update["builds"] = []any{map[string]any{"nvr": "nginx-1.30.6-2.fc45", "epoch": 2, "type": "rpm"}, map[string]any{"nvr": "nginx-mod-vts-0.2.7-3.fc45", "epoch": 0, "type": "rpm"}}
			update["bugs"] = []any{map[string]any{"title": "CVE-2026-15176 nginx: a hole [fedora-all]"}}
		} else {
			update["builds"] = []any{map[string]any{"nvr": "perl-Cache-Cache-2.00-1.fc45", "epoch": 0, "type": "rpm"}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"updates": []any{update}, "pages": 2})
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "fedora_sync.json")
	sync := func(releases ...string) (int, []string, error) {
		_, total, unknown, err := syncFedora(t.Context(), srv.Client(), srv.URL, path, releases, now)
		return total, unknown, err
	}

	if total, _, err := sync("45"); err == nil || total != 1 || len(readFedora(path).CompleteTo) != 0 {
		t.Fatalf("with a page missing: %d updates, %v, complete to %v", total, err, readFedora(path).CompleteTo)
	}
	broken = false
	if total, unknown, err := sync("45", "99"); err != nil || total != 2 || !slices.Equal(unknown, []string{"99"}) {
		t.Fatalf("%d updates, unknown %v, %v", total, unknown, err)
	}
	if _, _, err := sync("45"); err != nil || !slices.Equal(asked, []string{"", "", "2026-12-29"}) {
		t.Fatalf("asked for updates since %q, %v", asked, err)
	}

	db := &IntelDB{byName: map[string][]int{}}
	for i, v := range readFedora(path).Vulnerabilities {
		db.vulns = append(db.vulns, v)
		for _, a := range v.Affected {
			db.byName[comparableName(a.Package.Name)] = append(db.byName[comparableName(a.Package.Name)], i)
		}
	}
	for _, tc := range []struct{ name, version, source, sourceVersion, want string }{
		{"nginx-core", "2:1.30.5-2.fc45", "nginx", "1.30.5-2.fc45", "CVE-2026-15176 9 2:1.30.6-2.fc45"},
		{"nginx-core", "2:1.30.6-2.fc45", "nginx", "1.30.6-2.fc45", ""},
		{"perl-Cache-Cache", "1.08-22.fc45", "perl-Cache-Cache", "1.08-22.fc45", "FEDORA-2026-2 9 2.00-1.fc45"},
	} {
		got := ""
		for _, v := range db.MatchPackage(Package{Ecosystem: "Fedora:45", Name: tc.name, Version: tc.version, Source: tc.source, SourceVersion: tc.sourceVersion}) {
			got += fmt.Sprintf("%s %v %s", holeID(v), v.CVSS, v.FixedVersion)
		}
		if got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.name, tc.version, got, tc.want)
		}
	}
}
