package nday

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Without its advisories, a host has no known holes. The audit says so instead of "no problem".
func TestWhatNobodyLookedUp(t *testing.T) {
	down, answered := false, map[string]bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []osvQuery `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if down {
			http.Error(w, "", http.StatusBadGateway)
			return
		}
		if slices.ContainsFunc(body.Queries, func(q osvQuery) bool { return q.Package.Ecosystem == "Debian:10" }) {
			http.Error(w, `{"code":3,"message":"error in query at index 0: rpc error: code = InvalidArgument desc = invalid ecosystem"}`, http.StatusBadRequest)
			return
		}
		results := []any{}
		for _, q := range body.Queries {
			answered[q.Package.Ecosystem] = true
			vulns := []map[string]string{}
			if q.Package.Name == "openssl" {
				vulns = append(vulns, map[string]string{"id": "DSA-1-1", "modified": "2026-12-01T00:00:00Z"})
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": strings.TrimPrefix(r.URL.Path, "/v1/vulns/"), "modified": "2026-12-01T00:00:00Z"})
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}`))
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"data":[]}`)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var facts []core.Fact
	host := func(id, collector, system string, more map[string]any) {
		data := map[string]any{"name": "openssl", "source": "openssl", "version": "3.0.0-1", "ecosystem": system}
		for k, v := range more {
			data[k] = v
		}
		facts = append(facts, core.NewFact(collector, id, collectors.FactHostPackage, "openssl", data))
	}
	host("debian-12", "ssh", "Debian:12", nil)
	host("debian-10", "ssh", "Debian:10", nil)
	host("ubuntu-20", "ssh", "Ubuntu:20.04", nil)
	host("ubuntu-24", "local", "Ubuntu:24.04", nil)
	host("centos-9", "ssh", "CentOS:9", nil)
	host("windows", "ssh", "", nil)
	host("demo", "fixture", "Ubuntu:24.04", nil)
	host("epel-only", "ssh", "Rocky Linux:9", map[string]any{"third_party": true})
	facts = append(facts,
		core.NewFact("local", "ubuntu-24", collectors.FactRepoDependency, "axios", map[string]any{"ecosystem": "npm", "package": "axios", "version": "1.0.0"}),
		core.NewFact("local", "ubuntu-24", collectors.FactRepoDependency, "nginx", map[string]any{"ecosystem": "Docker", "package": "nginx", "version": "1.25"}))

	db := loadAdvisories(t, "", "")
	state := t.TempDir()
	if err := db.UseSyncDir(state); err != nil {
		t.Fatal(err)
	}
	expect := func(when string, want ...string) {
		t.Helper()
		var got []string
		for _, u := range core.UnreadParts(db.NotCompared(facts, time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))) {
			got = append(got, u.TargetID+" "+u.Part)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", when, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
		}
	}
	sync := func(pkgs []PackageRef) error {
		_, err := db.SyncOfficial(context.Background(), OfficialSyncOptions{
			HTTPClient: srv.Client(), OSVAPI: srv.URL, KEVURL: srv.URL + "/kev", EPSSAPI: srv.URL + "/epss", Packages: pkgs,
		})
		return err
	}

	const later = " yet, run kyuu intel sync --inventory"
	before := []string{
		"centos-9 advisories: none for CentOS 9",
		"debian-10 advisories: none for Debian 10 since 2024-06",
		"debian-10 advisories: not compared with those for Debian 10" + later,
		"debian-12 advisories: not compared with those for Debian 12" + later,
		"ubuntu-20 advisories: none for Ubuntu 20.04 since 2025-05",
		"ubuntu-20 advisories: not compared with those for Ubuntu 20.04" + later,
		"ubuntu-24 advisories: not compared with those for Ubuntu 24.04, npm" + later,
		"windows advisories: none for the programs of this host",
	}
	expect("before the first sync", before...)
	if err := sync(AIInfraWatchlist); err != nil {
		t.Fatal(err)
	}
	expect("after a sync of the packages that KYUU knows itself", before...)
	down = true
	if err := sync(Inventory(facts)); err == nil {
		t.Error("no error although the server is down")
	}
	expect("after a sync that got no answer", before...)

	down = false
	if err := sync(Inventory(facts)); err != nil {
		t.Errorf("a system that OSV does not know fails the sync of the others: %v", err)
	}
	for _, system := range []string{"Debian:12", "Ubuntu:20.04", "Ubuntu:24.04", "npm"} {
		if !answered[system] {
			t.Errorf("no answer for %s, because OSV does not know another system", system)
		}
	}
	after := []string{
		"centos-9 advisories: none for CentOS 9",
		"debian-10 advisories: none for Debian 10",
		"ubuntu-20 advisories: none for Ubuntu 20.04 since 2025-05",
		"windows advisories: none for the programs of this host",
	}
	expect("after a sync", after...)
	if err := sync(AIInfraWatchlist); err != nil {
		t.Fatal(err)
	}
	expect("after one without the packages of the hosts", after...)
}

func TestEndOfFreeUpdates(t *testing.T) {
	for system, last := range map[string]string{
		"Ubuntu:20.04": "2025-05", "Ubuntu:22.04": "2027-05", "Ubuntu:24.04": "2029-05", "Ubuntu:23.10": "2024-07", "Ubuntu:25.04": "2026-01", "Ubuntu:25.10": "2026-07",
		"Debian:11": "2026-08", "Debian:12": "2028-06", "Rocky Linux:8": "2029-05", "AlmaLinux:9": "2032-05",
	} {
		month, err := time.Parse("2006-01", last)
		if err != nil {
			t.Fatal(err)
		}
		if got := updatesEnded(system, month.AddDate(0, 1, -1)); got != "" {
			t.Errorf("%s: over since %s in its last month", system, got)
		}
		if got := updatesEnded(system, month.AddDate(0, 1, 0)); got != last {
			t.Errorf("%s: over since %q, want %q", system, got, last)
		}
	}
	for _, system := range []string{"Ubuntu", "Debian", "Alpine:v3.20", "npm", ""} {
		if got := updatesEnded(system, time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC)); got != "" {
			t.Errorf("%q: over since %s", system, got)
		}
	}
}
