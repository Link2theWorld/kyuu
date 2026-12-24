package nday

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// findingsOn runs the rules for packages on a host.
func findingsOn(t *testing.T, db *IntelDB, facts ...core.Fact) []core.Finding {
	t.Helper()
	reg := core.NewRegistry()
	if err := RegisterAll(reg, db); err != nil {
		t.Fatal(err)
	}
	var out []core.Finding
	for _, r := range reg.Rules() {
		found, err := r.Evaluate(context.Background(), core.NewEvalContext(facts, nil, time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, found...)
	}
	return out
}

func hostMeta(ecosystem, kernel string) core.Fact {
	return core.NewFact("ssh", "web", collectors.FactHostMeta, "web", map[string]any{"host_id": "web", "ecosystem": ecosystem, "kernel": kernel})
}

func hostPackage(manager, name, version string, more map[string]any) core.Fact {
	data := map[string]any{"name": name, "source": name, "version": version, "manager": manager}
	for k, v := range more {
		data[k] = v
	}
	return core.NewFact("ssh", "web", collectors.FactHostPackage, manager+":"+name+":"+version, data)
}

func TestOneFindingForAProgram(t *testing.T) {
	db := loadAdvisories(t, distroRecords, `{"cveID":"CVE-2099-0002"}`)
	source := map[string]any{"source": "openssh", "services": []string{"ssh.service"}}
	meta := hostMeta("Ubuntu:22.04", "")
	meta.Data["package_services_read"] = true
	found := findingsOn(t, db, meta,
		core.NewFact("ssh", "web", collectors.FactHostSocket, "tcp:0.0.0.0:22", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "service": "sshd", "package": "openssh-server"}),
		hostPackage("dpkg", "openssh-client", "1:8.9p1-3", map[string]any{"source": "openssh"}),
		hostPackage("dpkg", "openssh-server", "1:8.9p1-3", source),
		hostPackage("dpkg", "openssh-sftp-server", "1:8.9p1-3", map[string]any{"source": "openssh", "held": true}),
	)
	if len(found) != 1 {
		t.Fatalf("found %d, want 1: %+v", len(found), found)
	}
	f := found[0]
	if f.RuleID != RuleKEVReachableID || f.Asset.ID != "web:pkg:openssh-server" || f.Severity != core.RiskCritical ||
		f.Vuln.CVE != "CVE-2099-0002" || f.Vuln.FixedVersion != "1:8.9p1-3ubuntu0.11" {
		t.Errorf("finding = %s %s %s %+v", f.RuleID, f.Asset.ID, f.Severity, f.Vuln)
	}
	if want := "OpenSSH 1:8.9p1-3 on 0.0.0.0:22 · CVE-2099-0002 +1"; f.Title != want {
		t.Errorf("title = %q, want %q", f.Title, want)
	}
	for key, want := range map[string][]string{
		"holes":    {"CVE-2099-0002", "CVE-2099-0001"},
		"packages": {"openssh-client", "openssh-server", "openssh-sftp-server"},
		"held":     {"openssh-sftp-server"},
		"services": {"ssh.service"},
	} {
		if got := strSliceVal(f.Evidence[key]); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
}

// An update needs to know what else restarts, and whether the host can get the fixed version at all.
func TestWhatTheUpdateDependsOn(t *testing.T) {
	db := loadAdvisories(t, distroRecords, "")
	for _, tc := range []struct {
		name     string
		meta     map[string]any
		pkg      map[string]any
		services any
		offered  any
	}{
		{"an older collector", nil, nil, nil, nil},
		{"no service runs it", map[string]any{"package_services_read": true}, nil, []string{}, nil},
		{"the sources have the fixed version", map[string]any{"package_lists_at": "2026-12-24T06:00:00Z"}, map[string]any{"offered": "1:8.9p1-3ubuntu0.13"}, nil, nil},
		{"the sources have an older version", map[string]any{"package_lists_at": "2026-12-24T06:00:00Z"}, map[string]any{"offered": "1:8.9p1-3ubuntu0.3"}, nil, "1:8.9p1-3ubuntu0.3"},
		{"the sources have nothing newer", map[string]any{"package_lists_at": "2026-12-24T06:00:00Z"}, nil, nil, "1:8.9p1-3"},
		{"the lists are too old to tell", map[string]any{"package_lists_at": "2026-12-20T06:00:00Z"}, nil, nil, nil},
	} {
		meta := hostMeta("Ubuntu:22.04", "")
		maps.Copy(meta.Data, tc.meta)
		pkg := hostPackage("dpkg", "openssh-server", "1:8.9p1-3", map[string]any{"source": "openssh"})
		maps.Copy(pkg.Data, tc.pkg)
		found := findingsOn(t, db, meta, pkg)
		if len(found) != 1 {
			t.Fatalf("%s: found %d, want 1", tc.name, len(found))
		}
		if ev := found[0].Evidence; !reflect.DeepEqual(ev["services"], tc.services) || ev["newest_offered"] != tc.offered {
			t.Errorf("%s: services %v, newest offered %v", tc.name, ev["services"], ev["newest_offered"])
		}
	}
}

// nginx of nginx.org has a lower epoch than the one of Red Hat, and is years newer.
func TestThirdPartyPackages(t *testing.T) {
	db := loadAdvisories(t, `{"id":"RLSA-2099:1","upstream":["CVE-2099-0301"],"affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"nginx"},
		"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:1.20.1-28.el9"}]}]}]}`, "")
	for _, tc := range []struct {
		pkg  core.Fact
		want int
	}{
		{hostPackage("rpm", "nginx", "2:1.20.1-20.el9", map[string]any{"source_version": "1.20.1-20.el9"}), 1},
		{hostPackage("rpm", "nginx", "1:1.26.2-1.el9.ngx", map[string]any{"source_version": "1.26.2-1.el9.ngx", "third_party": true}), 0},
	} {
		if found := findingsOn(t, db, hostMeta("Rocky Linux:9", ""), tc.pkg); len(found) != tc.want {
			t.Errorf("%s: found %d, want %d", tc.pkg.Data["version"], len(found), tc.want)
		}
	}
}

// Nobody can end a hole that has no fixed version, except by closing the port through which attackers use it.
func TestHolesWithoutAFixedVersion(t *testing.T) {
	socket := func(bind string) core.Fact {
		return core.NewFact("ssh", "web", collectors.FactHostSocket, "tcp:"+bind+":22", map[string]any{
			"proto": "tcp", "bind_address": bind, "port": 22, "process": "sshd", "package": "openssh-server"})
	}
	pkg := hostPackage("dpkg", "openssh-server", "1:9.2p1-2+deb12u9", map[string]any{"source": "openssh"})
	const record = `{"id":"DEBIAN-CVE-2099-0003","upstream":["CVE-2099-0003"],"affected":[{"package":{"ecosystem":"Debian:12","name":"openssh"},
		"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	kev := `{"cveID":"CVE-2099-0003"}`
	for _, tc := range []struct {
		name, kev, bind string
		want            int
	}{
		{"nobody uses it", "", "0.0.0.0", 0},
		{"used, not reachable", kev, "127.0.0.1", 0},
		{"used and reachable", kev, "0.0.0.0", 1},
	} {
		if found := findingsOn(t, loadAdvisories(t, record, tc.kev), hostMeta("Debian:12", ""), socket(tc.bind), pkg); len(found) != tc.want {
			t.Errorf("%s: found %d, want %d", tc.name, len(found), tc.want)
		}
	}
}

// The version that ends the holes of the installed one can have a hole of its own.
func TestFixedVersionHasNoKnownHole(t *testing.T) {
	db := loadAdvisories(t, `
		{"id":"GHSA-a","aliases":["CVE-2099-0101"],"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.6.0"}]}]}]},
		{"id":"GHSA-b","aliases":["CVE-2099-0102"],"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]},
		{"id":"GHSA-c","aliases":["CVE-2099-0103"],"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.5.0"},{"fixed":"1.7.4"}]}]}]}`, "")
	found := findingsOn(t, db, core.NewFact("local", "web", collectors.FactRepoDependency, "left", map[string]any{
		"manifest_path": "/srv/app/package.json", "ecosystem": "npm", "package": "left", "version": "1.1.0"}))
	if len(found) != 1 || found[0].Vuln.FixedVersion != "1.7.4" || !slices.Equal(strSliceVal(found[0].Evidence["holes"]), []string{"CVE-2099-0101", "CVE-2099-0102"}) {
		t.Fatalf("found %+v", found)
	}
}

// An update ends what is reported about a dependency. Holes without a fixed version stay out, unless attackers use them.
func TestDependencyHolesThatCanEnd(t *testing.T) {
	const fixable = `{"id":"GHSA-a","aliases":["CVE-2099-0111"],"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]}`
	const open = `{"id":"%s","aliases":["CVE-2099-0112"],"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
	for _, tc := range []struct{ name, id, kev, version, want string }{
		{"old", "GHSA-b", "", "1.1.0", "CVE-2099-0111 fixed in 1.2.0"},
		{"updated", "GHSA-b", "", "1.2.0", ""},
		{"attackers use the hole", "GHSA-b", `{"cveID":"CVE-2099-0112"}`, "1.2.0", "CVE-2099-0112 fixed in "},
		{"an attacker made the package", "MAL-2099-1", "", "1.2.0", "CVE-2099-0112 fixed in "},
	} {
		var got []string
		for _, f := range findingsOn(t, loadAdvisories(t, fixable+","+fmt.Sprintf(open, tc.id), tc.kev), core.NewFact("local", "web", collectors.FactRepoDependency, "left", map[string]any{
			"manifest_path": "/srv/app/package.json", "ecosystem": "npm", "package": "left", "version": tc.version, "tool": "npm", "owner_uid": 1000})) {
			got = append(got, f.Vuln.CVE+" fixed in "+f.Vuln.FixedVersion)
			if f.Evidence["tool"] != "npm" || f.Evidence["owner_uid"] != 1000 {
				t.Errorf("%s: the evidence does not say how it was installed: %v", tc.name, f.Evidence)
			}
			if strings.HasPrefix(tc.id, "MAL-") && f.Severity != core.RiskCritical {
				t.Errorf("%s: severity %s", tc.name, f.Severity)
			}
		}
		if s := strings.Join(got, ", "); s != tc.want {
			t.Errorf("%s: found %q, want %q", tc.name, s, tc.want)
		}
	}
}

// The end of one hole must not turn the others of the same file into new ones.
func TestDependencyKeepsItsAsset(t *testing.T) {
	const hole = `{"id":"GHSA-%[1]s","aliases":["CVE-2099-01%[1]s"],"affected":[{"package":{"ecosystem":"npm","name":"p%[1]s"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]}`
	db := loadAdvisories(t, fmt.Sprintf(hole, "21")+","+fmt.Sprintf(hole, "22"), "")
	for _, version := range []string{"1.1.0", "1.2.0"} {
		var got []string
		for _, f := range findingsOn(t, db,
			core.NewFact("local", "web", collectors.FactRepoDependency, "p21", map[string]any{"manifest_path": "/srv/app/package.json", "ecosystem": "npm", "package": "p21", "version": version}),
			core.NewFact("local", "web", collectors.FactRepoDependency, "p22", map[string]any{"manifest_path": "/srv/app/package.json", "ecosystem": "npm", "package": "p22", "version": "1.1.0"})) {
			got = append(got, f.Asset.ID)
		}
		if !slices.Contains(got, "web:repo:/srv/app/package.json:p22") {
			t.Errorf("p21 %s: %v", version, got)
		}
	}
}

func TestOnlyTheRunningKernelCounts(t *testing.T) {
	db := loadAdvisories(t, `
		{"id":"USN-9002-1","upstream":["CVE-2099-0201"],"affected":[
		 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-50.51"}]}]},
		 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux-aws"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-1020.22"}]}]}]},
		{"id":"DSA-9003-1","upstream":["CVE-2099-0201"],"affected":[
		 {"package":{"ecosystem":"Debian:12","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.119-1"}]}]}]},
		{"id":"RLSA-2099:9004","upstream":["CVE-2099-0201"],"affected":[
		 {"package":{"ecosystem":"Rocky Linux:9","name":"kernel"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:5.14.0-503.14.1.el9_5"}]}]}]}`, "")
	deb := func(name, version, source string) core.Fact {
		return hostPackage("dpkg", name, version, map[string]any{"source": source})
	}
	rpm := func(name, version string) core.Fact {
		return hostPackage("rpm", name, version, map[string]any{"source": "kernel", "source_version": version})
	}
	ubuntu := []core.Fact{
		deb("linux-image-6.8.0-45-generic", "6.8.0-45.45", "linux-signed"), deb("linux-image-6.8.0-41-generic", "6.8.0-41.41", "linux-signed"),
		deb("linux-modules-6.8.0-45-generic", "6.8.0-45.45", "linux"), deb("linux-libc-dev", "6.8.0-45.45", "linux"),
		deb("linux-image-generic", "6.8.0-45.45", "linux-meta"), deb("linux-generic", "6.8.0-45.45", "linux-meta"),
	}
	for _, tc := range []struct {
		name  string
		facts []core.Fact
		fixed string // "" for no finding
		waits string
		names []string
	}{
		{"Ubuntu", append([]core.Fact{hostMeta("Ubuntu:24.04", "6.8.0-45-generic")}, ubuntu...), "6.8.0-50.51", "", []string{"linux-generic", "linux-image-generic"}},
		{"Ubuntu, installed and not started", append([]core.Fact{hostMeta("Ubuntu:24.04", "6.8.0-45-generic"), deb("linux-image-6.8.0-51-generic", "6.8.0-51.52", "linux-signed")}, ubuntu...),
			"6.8.0-50.51", "6.8.0-51.52", []string{"linux-generic", "linux-image-generic"}},
		{"Ubuntu, old kernels left over", append([]core.Fact{hostMeta("Ubuntu:24.04", "6.8.0-51-generic"), deb("linux-image-6.8.0-51-generic", "6.8.0-51.52", "linux-signed")}, ubuntu...), "", "", nil},
		{"Ubuntu, container with the kernel of its host", append([]core.Fact{hostMeta("Ubuntu:24.04", "6.12.5-linuxkit")}, ubuntu...), "", "", nil},
		{"Ubuntu, kernel of a cloud", []core.Fact{hostMeta("Ubuntu:24.04", "6.8.0-1016-aws"), deb("linux-image-6.8.0-1016-aws", "6.8.0-1016.17", "linux-signed-aws"),
			deb("linux-image-aws", "6.8.0-1016.17", "linux-meta-aws")}, "6.8.0-1020.22", "", []string{"linux-image-aws"}},
		{"Debian", []core.Fact{hostMeta("Debian:12", "6.1.0-25-amd64"), deb("linux-image-6.1.0-25-amd64", "6.1.106-3", "linux-signed-amd64"),
			deb("linux-image-amd64", "6.1.106-3", "linux-signed-amd64"), deb("linux-headers-amd64", "6.1.106-3", "linux"), deb("linux-libc-dev", "6.1.106-3", "linux")},
			"6.1.119-1", "", []string{"linux-headers-amd64", "linux-image-amd64"}},
		{"Rocky", []core.Fact{hostMeta("Rocky Linux:9", "5.14.0-427.13.1.el9_4.x86_64"), rpm("kernel-core", "5.14.0-427.13.1.el9_4"), rpm("kernel-modules", "5.14.0-427.13.1.el9_4"),
			rpm("kernel-core", "5.14.0-362.8.1.el9_3"), rpm("kernel-tools", "5.14.0-427.13.1.el9_4")}, "0:5.14.0-503.14.1.el9_5", "", []string{"kernel-core", "kernel-modules", "kernel-tools"}},
	} {
		found := findingsOn(t, db, tc.facts...)
		if tc.fixed == "" {
			if len(found) != 0 {
				t.Errorf("%s: found %s", tc.name, found[0].Title)
			}
			continue
		}
		if len(found) != 1 {
			t.Errorf("%s: found %d, want 1", tc.name, len(found))
			continue
		}
		f := found[0]
		if got, _ := f.Evidence["waits_for_restart"].(string); f.Vuln.FixedVersion != tc.fixed || got != tc.waits || !slices.Equal(strSliceVal(f.Evidence["packages"]), tc.names) {
			t.Errorf("%s: fixed in %s, waits %q, packages %v", tc.name, f.Vuln.FixedVersion, got, f.Evidence["packages"])
		}
	}
}

func TestSyncAsksOnlyWhatOSVKnows(t *testing.T) {
	var asked []string
	fetched := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []osvQuery `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		results := []any{}
		for _, q := range body.Queries {
			asked = append(asked, q.Package.Ecosystem+" "+q.Package.Name+" "+q.Version)
			results = append(results, map[string]any{"vulns": []map[string]string{
				{"id": "DSA-1-1", "modified": "2026-12-01T00:00:00Z"}, {"id": "DEBIAN-CVE-2099-0001", "modified": "2026-12-01T00:00:00Z"},
			}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		fetched[id]++
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "modified": "2026-12-01T00:00:00Z"})
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}`))
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"data":[]}`)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	facts := []core.Fact{
		hostMeta("Debian:12", "6.1.0-25-amd64"),
		hostPackage("dpkg", "linux-image-6.1.0-25-amd64", "6.1.106-3", map[string]any{"source": "linux-signed-amd64"}),
		hostPackage("dpkg", "linux-libc-dev", "6.1.106-3", map[string]any{"source": "linux"}),
		core.NewFact("local", "web", collectors.FactRepoDependency, "nginx", map[string]any{"ecosystem": "Docker", "package": "nginx", "version": "1.25"}),
	}
	db := loadAdvisories(t, "", "")
	opts := OfficialSyncOptions{HTTPClient: srv.Client(), OSVAPI: srv.URL, KEVURL: srv.URL + "/kev", EPSSAPI: srv.URL + "/epss", Packages: Inventory(facts)}
	for run := 1; run <= 2; run++ {
		rep, err := db.SyncOfficial(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if rep.OSVRecords != 1 || !slices.Equal(rep.OSVUnknown, []string{"Docker"}) {
			t.Errorf("run %d: report %+v", run, rep)
		}
	}
	if want := []string{"Debian:12 linux 6.1.106-3"}; !slices.Equal(slices.Compact(asked), want) {
		t.Errorf("asked %q, want %q", asked, want)
	}
	if len(fetched) != 1 || fetched["DSA-1-1"] != 1 {
		t.Errorf("fetched %v, want the advisory of the distribution once", fetched)
	}
}
