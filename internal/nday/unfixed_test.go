package nday

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

var wantsUnfixed = &core.Config{Upkeep: core.UpkeepConfig{ReportUnfixed: true}}

// Nobody can update away a hole without a fixed version. The owner hears of those that others can use for the worst, and
// only when they asked for it.
func TestUnfixedHolesOnlyCountWhenOthersReachThem(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	listens := func(address string) core.Fact {
		return core.NewFact("ssh", "web", collectors.FactHostSocket, address, map[string]any{"proto": "tcp", "bind_address": address, "port": 80, "process": "nginx"})
	}
	for _, tc := range []struct {
		name, vector, published, address string
		off                              bool
		want                             core.RiskLevel // empty for no finding
	}{
		{"open to the internet", fromAfar, "2026-12-29T00:00:00Z", "0.0.0.0", false, core.RiskCritical},
		{"nobody asked for it", fromAfar, "2026-12-29T00:00:00Z", "0.0.0.0", true, ""},
		{"only inside the server", fromAfar, "2026-12-29T00:00:00Z", "127.0.0.1", false, ""},
		{"not one of the worst", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "2026-12-29T00:00:00Z", "0.0.0.0", false, ""},
		{"only with an account", fromAShell, "2026-12-29T00:00:00Z", "0.0.0.0", false, ""},
		{"the distribution let it be", fromAfar, "2024-12-29T00:00:00Z", "0.0.0.0", false, ""},
	} {
		db := loadAdvisories(t, fmt.Sprintf(`{"id":"DEBIAN-CVE-2026-9","upstream":["CVE-2026-9"],"published":%q,"severity":[{"type":"CVSS_V3","score":%q}],
			"affected":[{"package":{"ecosystem":"Debian:13","name":"nginx"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`, tc.published, tc.vector), "")
		facts := []core.Fact{hostMeta("Debian:13", ""), hostPackage("dpkg", "nginx", "1.26.3-3", map[string]any{"source": "nginx"}), listens(tc.address)}
		cfg := wantsUnfixed
		if tc.off {
			cfg = &core.Config{}
		}
		found := evaluateHostPackages(RuleVulnPackageID, db, core.NewEvalContext(facts, cfg, now), false)
		if tc.want == "" {
			if len(found) != 0 {
				t.Errorf("%s: found %s", tc.name, found[0].Title)
			}
			continue
		}
		if len(found) != 1 || found[0].Severity != tc.want || found[0].Vuln.FixedVersion != "" {
			t.Fatalf("%s: found %+v", tc.name, found)
		}
		if Dropped(found[0], cfg, now) || !Dropped(found[0], &core.Config{}, now) || !Dropped(found[0], cfg, now.Add(2*unfixedFollow)) {
			t.Errorf("%s: a finding that KYUU no longer looks for counts as fixed", tc.name)
		}
	}
}

// Debian follows a hole in the kernel in a record that says so, and names the update in it later. A server that has the
// update is not in the answers for it any more.
func TestUnfixedHoleOfAKernelUntilItsUpdate(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	fixed, asked := false, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		at, events := "2026-12-30T01:00:00Z", `{"introduced":"0"}`
		if fixed {
			at, events = "2026-12-30T02:00:00Z", `{"introduced":"0"},{"fixed":"6.12.123-1"}`
		}
		switch id {
		case "querybatch":
			raw, _ := io.ReadAll(r.Body)
			answer := map[string]any{}
			if strings.Contains(string(raw), "6.12.122-1") {
				answer["vulns"] = []map[string]string{{"id": "DEBIAN-CVE-2026-1", "modified": at}, {"id": "DEBIAN-CVE-2026-2", "modified": at}, {"id": "DEBIAN-CVE-2019-3", "modified": at}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{answer}})
		case "CVE-2026-1":
			_, _ = fmt.Fprintf(w, `{"id":%q,"summary":"tcp: check the length of an option","published":"2026-12-29T00:00:00Z","severity":[{"type":"CVSS_V3","score":%q}]}`, id, fromAfar)
		case "CVE-2026-2":
			_, _ = fmt.Fprintf(w, `{"id":%q,"summary":"ntfs: check a run","published":"2026-12-29T00:00:00Z","severity":[{"type":"CVSS_V3","score":%q}]}`, id, fromAfar)
		case "DEBIAN-CVE-2026-1":
			_, _ = fmt.Fprintf(w, `{"id":%q,"modified":%q,"published":"2026-12-29T00:00:00Z","upstream":[%q],"affected":[{"package":{"ecosystem":"Debian:13","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[%s]}]}]}`,
				id, at, strings.TrimPrefix(id, "DEBIAN-"), events)
		default:
			asked += id + " "
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	db := loadAdvisories(t, "", "")
	before := len(db.vulns)
	audit := func(version string, cfg *core.Config) []core.Finding {
		t.Helper()
		_, _ = db.SyncOfficial(context.Background(), OfficialSyncOptions{
			HTTPClient: srv.Client(), OSVAPI: srv.URL, KEVURL: srv.URL + "/none", EPSSAPI: srv.URL + "/none", Now: func() time.Time { return now },
			Packages: []PackageRef{{Ecosystem: "Debian:13", Name: "linux", Version: version, Kernel: true}}, Unfixed: cfg.Upkeep.ReportUnfixed,
		})
		facts := []core.Fact{hostMeta("Debian:13", "6.12.122+deb13-amd64"), hostPackage("dpkg", "linux-image-6.12.122+deb13-amd64", version, map[string]any{"source": "linux-signed-amd64"}),
			core.NewFact("ssh", "web", collectors.FactHostSocket, "ssh", map[string]any{"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd"})}
		return evaluateHostPackages(RuleVulnPackageID, db, core.NewEvalContext(facts, cfg, now), false)
	}
	if found := audit("6.12.122-1", &core.Config{}); len(found) != 0 || len(db.vulns) != before {
		t.Fatalf("nobody asked for it: %+v, %d records", found, len(db.vulns)-before)
	}
	found := audit("6.12.122-1", wantsUnfixed)
	if len(found) != 1 || found[0].Vuln.CVE != "CVE-2026-1" || found[0].Severity != core.RiskCritical || found[0].Evidence["hole_count"] != 1 {
		t.Fatalf("without an update: %+v", found)
	}
	if strings.Contains(asked, "2019") || strings.Contains(asked, "DEBIAN-CVE-2026-2") {
		t.Errorf("asked for %s", asked)
	}
	fixed = true
	if found = audit("6.12.123-1", wantsUnfixed); len(found) != 0 {
		t.Fatalf("the server has the update: %+v", found)
	}
	if found = audit("6.12.122-1", wantsUnfixed); len(found) != 1 || found[0].Vuln.FixedVersion != "6.12.123-1" {
		t.Fatalf("with an update: %+v", found)
	}
}
