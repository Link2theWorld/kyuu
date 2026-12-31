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

// Nobody can end a hole that has no fixed version. One that attackers use is reported all the same.
func TestHolesWithoutAFixedVersion(t *testing.T) {
	socket := func(bind string) core.Fact {
		return hostSocket(bind, 22, "sshd", map[string]any{"package": "openssh-server"})
	}
	pkg := hostPackage("dpkg", "openssh-server", "1:9.2p1-2+deb12u9", map[string]any{"source": "openssh"})
	const open = `{"id":"DEBIAN-CVE-2099-0003","upstream":["CVE-2099-0003"],"affected":[{"package":{"ecosystem":"Debian:12","name":"openssh"},
		"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	const fixable = `,{"id":"DSA-9006-1","upstream":["CVE-2099-0006"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected":[{"package":{"ecosystem":"Debian:12","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.2p1-2+deb12u10"}]}]}]}`
	kev := `{"cveID":"CVE-2099-0003"}`
	for _, tc := range []struct{ name, records, kev, bind, want string }{
		{"nobody uses it", open, "", "0.0.0.0", ""},
		{"used, not reachable", open, kev, "127.0.0.1", "MEDIUM CVE-2099-0003 fixed in , open [CVE-2099-0003]"},
		{"used and reachable", open, kev, "0.0.0.0", "CRITICAL CVE-2099-0003 fixed in , open [CVE-2099-0003]"},
		{"an update ends the others", open + fixable, kev, "127.0.0.1", "HIGH CVE-2099-0003 +1 fixed in 1:9.2p1-2+deb12u10, open [CVE-2099-0003]"},
	} {
		var got []string
		for _, f := range findingsOn(t, loadAdvisories(t, tc.records, tc.kev), hostMeta("Debian:12", ""), socket(tc.bind), pkg) {
			_, holes, _ := strings.Cut(f.Title, " · ")
			got = append(got, fmt.Sprintf("%s %s fixed in %s, open %v", f.Severity, holes, f.Vuln.FixedVersion, f.Evidence["open_holes"]))
		}
		if s := strings.Join(got, "; "); s != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, s, tc.want)
		}
	}
}

// The number of a finding outlives new advisories and updates that do not end it. Otherwise the old number turns up as
// fixed.
func TestNumberOfAProgram(t *testing.T) {
	record := func(id int, fixed string) string {
		return fmt.Sprintf(`{"id":"USN-%[1]d-1","upstream":["CVE-2099-%[1]d"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:%[3]s/I:%[3]s/A:H"}],
			"affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"%[2]s"}]}]}]}`,
			id, fixed, map[bool]string{true: "H", false: "N"}[id > 9100])
	}
	one, two := record(9100, "3.0.13-0ubuntu3.5"), record(9100, "3.0.13-0ubuntu3.5")+","+record(9101, "3.0.13-0ubuntu3.6")
	openssl := func(name, version string, services ...string) core.Fact {
		return hostPackage("dpkg", name, version, map[string]any{"source": "openssl", "services": services})
	}
	numbers := func(records, kev string, facts ...core.Fact) string {
		var out []string
		for _, f := range findingsOn(t, loadAdvisories(t, records, kev), append(facts, hostMeta("Ubuntu:24.04", ""))...) {
			out = append(out, f.Fingerprint)
		}
		return strings.Join(out, " ")
	}
	want := numbers(one, "", openssl("openssl", "3.0.13-0ubuntu3.1"))
	if len(want) != 64 {
		t.Fatalf("numbers = %q, want one", want)
	}
	for name, got := range map[string]string{
		"a worse hole":               numbers(two, "", openssl("openssl", "3.0.13-0ubuntu3.1")),
		"attackers use it":           numbers(one, `{"cveID":"CVE-2099-9100"}`, openssl("openssl", "3.0.13-0ubuntu3.1", "ssh.service")),
		"half of an update":          numbers(two, "", openssl("openssl", "3.0.13-0ubuntu3.5")),
		"another package of it runs": numbers(one, "", openssl("openssl", "3.0.13-0ubuntu3.1"), openssl("libssl3t64", "3.0.13-0ubuntu3.1", "ssh.service")),
		"an update of some packages": numbers(one, "", openssl("openssl", "3.0.13-0ubuntu3.1"), openssl("libssl3t64", "3.0.13-0ubuntu3.2")),
	} {
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// Two copies of a program are two things to update.
func TestNumbersOfTwoPrograms(t *testing.T) {
	db := loadAdvisories(t, `{"id":"GHSA-9","aliases":["CVE-2099-0901"],"affected":[{"package":{"ecosystem":"PyPI","name":"litellm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.60.0"}]}]}]}`, "")
	image := func(name, version string) core.Fact {
		return core.NewFact("ssh", "web", collectors.FactContainerRuntime, name, map[string]any{"name": name, "image": "ghcr.io/berriai/litellm:main-v" + version})
	}
	answers := func(port int, version, container string) core.Fact {
		return hostSocket("0.0.0.0", port, "litellm", map[string]any{"service": "litellm", "version": version, "container": container})
	}
	numbers := func(facts ...core.Fact) map[string]string {
		out := map[string]string{}
		for _, f := range findingsOn(t, db, facts...) {
			out[strVal(f.Evidence["container"])+" "+strVal(f.Evidence["installed_version"])] = f.Fingerprint
		}
		return out
	}

	both := numbers(image("a", "1.55.3"), image("b", "1.55.3"))
	if len(both) != 2 || both["a 1.55.3"] == both["b 1.55.3"] {
		t.Errorf("two containers: %v", both)
	}
	if got := numbers(image("a", "1.56.0"), image("b", "1.60.0")); len(got) != 1 || got["a 1.56.0"] != both["a 1.55.3"] {
		t.Errorf("one of them is updated: %v, want %v", got, both)
	}
	if got := numbers(answers(4000, "1.55.8", "a")); len(got) != 1 || got["a 1.55.8"] != both["a 1.55.3"] {
		t.Errorf("the image does not name its version, the program does: %v, want %v", got, both)
	}

	both = numbers(answers(4000, "1.55.3", ""), answers(4001, "1.56.0", ""))
	if len(both) != 2 || both[" 1.55.3"] == both[" 1.56.0"] {
		t.Errorf("two programs outside of containers: %v", both)
	}
	if got := numbers(answers(4000, "1.55.4", "")); len(got) != 1 || got[" 1.55.4"] != both[" 1.55.3"] {
		t.Errorf("one program alone: %v, want %v", got, both)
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

// Adobe closes holes of its shop with patches that leave the version as it is. The records have the form of osv.dev.
func TestMagentoWithPatches(t *testing.T) {
	const shop = `"package":{"ecosystem":"Packagist","name":"magento/community-edition"}`
	db := loadAdvisories(t, `
		{"id":"GHSA-a","aliases":["CVE-2099-0201"],"affected":[{`+shop+`,"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.4.8-beta1"},{"last_affected":"2.4.8-p5"}]}],"versions":["2.4.8-p5"]}]},
		{"id":"GHSA-b","aliases":["CVE-2099-0202"],"affected":[{`+shop+`,"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.4.8-beta1"},{"fixed":"2.4.8-p3"}]}]}]},
		{"id":"GHSA-c","aliases":["CVE-2099-0203"],"affected":[{`+shop+`,"versions":["2.4.8"]}]}`,
		`{"cveID":"CVE-2099-0203"},{"cveID":"CVE-2099-0201"}`)
	web := core.NewFact("ssh", "web", collectors.FactHostSocket, "443", map[string]any{"proto": "tcp", "bind_address": "0.0.0.0", "port": 443, "process": "nginx"})
	for _, tc := range []struct {
		version string
		patched []string
		want    string
	}{
		{"2.4.8-p5", nil, "CRITICAL Magento Open Source 2.4.8-p5 · CVE-2099-0201 fixed in , patches from Adobe"},
		{"2.4.8-p5", []string{"CVE-2099-0201"}, ""},
		{"2.4.8-p2", nil, "CRITICAL Magento Open Source 2.4.8-p2 · CVE-2099-0201 +1 fixed in 2.4.8-p3, patches from Adobe"},
		{"2.4.8-p2", []string{"CVE-2099-0201"}, "LOW Magento Open Source 2.4.8-p2 · CVE-2099-0202 fixed in 2.4.8-p3, patches from <nil>"},
		{"2.4.9", nil, ""},
		{"2.4.8", []string{"CVE-2099-0201"}, "CRITICAL Magento Open Source 2.4.8 · CVE-2099-0203 +1 fixed in 2.4.8-p3, patches from <nil>"},
	} {
		var got []string
		for _, f := range findingsOn(t, db, web, core.NewFact("ssh", "web", collectors.FactRepoDependency, "m", map[string]any{
			"manifest_path": "/var/www/shop/composer.lock", "ecosystem": "Packagist", "package": "magento/product-community-edition", "version": tc.version,
			"program": "Magento Open Source", "patched": tc.patched})) {
			got = append(got, fmt.Sprintf("%s %s fixed in %s, patches from %v", f.Severity, f.Title, f.Vuln.FixedVersion, f.Evidence["patches_from"]))
			if strings.Contains(f.Explanation, "no fixed version") {
				t.Error(f.Explanation)
			}
		}
		if s := strings.Join(got, "; "); s != tc.want {
			t.Errorf("%s with patches %v:\n got %q\nwant %q", tc.version, tc.patched, s, tc.want)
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

// An update that ends some of the holes leaves the finding what it was.
func TestNumberOfADependency(t *testing.T) {
	const hole = `{"id":"GHSA-%[1]d","aliases":["CVE-2099-%[1]d"],"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.%[1]d.0"}]}]}]}`
	installed := func(manifest, version string) core.Fact {
		return core.NewFact("local", "web", collectors.FactRepoDependency, manifest+version, map[string]any{"manifest_path": manifest, "ecosystem": "npm", "package": "left", "version": version})
	}
	numbers := func(records string, facts ...core.Fact) []string {
		var out []string
		for _, f := range findingsOn(t, loadAdvisories(t, records, ""), facts...) {
			out = append(out, f.Fingerprint)
		}
		return out
	}
	one, two := fmt.Sprintf(hole, 9200), fmt.Sprintf(hole, 9200)+","+fmt.Sprintf(hole, 9300)
	want := numbers(one, installed("/srv/app/package.json", "1.1.0"))
	for name, got := range map[string][]string{
		"another hole":         numbers(two, installed("/srv/app/package.json", "1.1.0")),
		"update that ends one": numbers(two, installed("/srv/app/package.json", "1.9200.0")),
	} {
		if len(want) != 1 || !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	if got := numbers(one, installed("/srv/app/package.json", "1.1.0"), installed("/srv/shop/package.json", "1.1.0")); len(got) != 2 || got[0] == got[1] {
		t.Errorf("two programs: %v", got)
	}
	if got := numbers(one, installed("/srv/app/package.json", "1.1.0"), installed("/srv/app/package.json", "1.2.0")); len(got) != 2 || got[0] == got[1] {
		t.Errorf("two versions in one program: %v", got)
	}
}

func TestOnlyTheRunningKernelCounts(t *testing.T) {
	db := loadAdvisories(t, `
		{"id":"USN-9002-1","upstream":["CVE-2099-0201"],"affected":[
		 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-50.51"}]}]},
		 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux-aws"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-1020.22"}]}]}]},
		{"id":"DSA-9003-1","upstream":["CVE-2099-0201"],"affected":[
		 {"package":{"ecosystem":"Debian:12","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.119-1"}]}]}]},
		{"id":"UBUNTU-CVE-2099-0202","upstream":["CVE-2099-0202"],"affected":[
		 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"linux-aws"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.15.0-1070.76"}]}]},
		 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"linux-aws-6.2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
		 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"linux-aws-6.5"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
		 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"linux-aws-6.8"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-1015.16~22.04.1"}]}]}]},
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
		{"Ubuntu, series that ended", []core.Fact{hostMeta("Ubuntu:22.04", "6.5.0-1024-aws"), deb("linux-image-6.5.0-1024-aws", "6.5.0-1024.24~22.04.1", "linux-signed-aws-6.5"),
			deb("linux-image-aws", "6.5.0.1024.24~22.04.1", "linux-meta-aws-6.5")}, "6.8.0-1015.16~22.04.1", "", []string{"linux-image-aws"}},
		{"Ubuntu, next series installed and not started", []core.Fact{hostMeta("Ubuntu:22.04", "6.5.0-1024-aws"), deb("linux-image-6.5.0-1024-aws", "6.5.0-1024.24~22.04.1", "linux-signed-aws-6.5"),
			deb("linux-image-6.8.0-1021-aws", "6.8.0-1021.23~22.04.1", "linux-signed-aws-6.8"), deb("linux-image-aws", "6.8.0-1021.23~22.04.1", "linux-meta-aws-6.8")},
			"6.8.0-1015.16~22.04.1", "6.8.0-1021.23~22.04.1", []string{"linux-image-aws"}},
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

// Tried on Rocky Linux 9: with OpenSSL 3.5, the sshd of 9.3 says "OpenSSL version mismatch. Built against 30000070, you
// have 305000a0" and lets nobody in, and the sshd of 9.4 starts.
func TestOldSSHDIsUpdatedBeforeOpenSSL(t *testing.T) {
	const record = `{"id":"RLSA-2099:2","summary":"Important: security update","upstream":["CVE-2099-0903"],"affected":[
		{"package":{"ecosystem":"Rocky Linux:%[1]s","name":"%[2]s"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"99:1"}]}]}]}`
	sshd := func(version string, more map[string]any) core.Fact {
		f := hostPackage("rpm", "openssh-server", version, more)
		f.Data["source"] = "openssh"
		return f
	}
	for name, tc := range map[string]struct {
		system  string
		sshd    []core.Fact
		program string
		first   string
		held    []string
	}{
		"9.3":                 {"9", []core.Fact{sshd("8.7p1-34.el9_3.3", nil)}, "openssl", "openssh-server >= 8.7p1-38", nil},
		"9.4":                 {"9", []core.Fact{sshd("8.7p1-38.el9_4.4", nil)}, "openssl", "", nil},
		"held back":           {"9", []core.Fact{sshd("8.7p1-10.el9_0", map[string]any{"held": true})}, "openssl", "openssh-server >= 8.7p1-38", []string{"openssh-server"}},
		"without an sshd":     {"9", nil, "openssl", "", nil},
		"an sshd of others":   {"9", []core.Fact{sshd("8.7p1-34.el9_3.3", map[string]any{"third_party": true})}, "openssl", "", nil},
		"the one of 8":        {"8", []core.Fact{sshd("8.0p1-19.el8_9.2", nil)}, "openssl", "", nil},
		"on another computer": {"9", []core.Fact{core.NewFact("ssh", "db", collectors.FactHostPackage, "x", sshd("8.7p1-34.el9_3.3", nil).Data)}, "openssl", "", nil},
		// On 9.3, the updates of curl, Python, systemd, BIND, Unbound and Ruby bring the new OpenSSL along.
		"another program":          {"9", []core.Fact{sshd("8.7p1-34.el9_3.3", nil)}, "curl", "openssh-server >= 8.7p1-38", nil},
		"the kernel, sshd is held": {"9", []core.Fact{sshd("8.7p1-34.el9_3.3", map[string]any{"held": true})}, "kernel", "openssh-server >= 8.7p1-38", []string{"openssh-server"}},
		"OpenSSH itself":           {"9", []core.Fact{sshd("8.7p1-34.el9_3.3", nil)}, "openssh", "", nil},
	} {
		db := loadAdvisories(t, fmt.Sprintf(record, tc.system, tc.program), "")
		facts := append([]core.Fact{hostMeta("Rocky Linux:"+tc.system, "5.14.0-362.8.1.el9_3.x86_64")}, tc.sshd...)
		found := findingsOn(t, db, append(facts,
			hostPackage("rpm", "openssl-libs", "1:3.0.7-25.el9_3", map[string]any{"source": "openssl"}),
			hostPackage("rpm", "curl", "7.76.1-26.el9_3.3", nil),
			hostPackage("rpm", "kernel-core", "5.14.0-362.8.1.el9_3", map[string]any{"source": "kernel"}))...)
		if len(found) != 1 {
			t.Fatalf("%s: %+v", name, found)
		}
		held, _ := found[0].Evidence["held"].([]string)
		if first := strVal(found[0].Evidence["first"]); first != tc.first || !slices.Equal(held, tc.held) {
			t.Errorf("%s: first %q, held %q, want %q and %q", name, first, held, tc.first, tc.held)
		}
	}
}

// The packages of another stream have higher version numbers. An advisory that does not name its stream, like the
// package of a host whose collector does not read it, can be about any.
func TestModuleStreams(t *testing.T) {
	const record = `{"id":"RLSA-2099:1","summary":"%s","upstream":["CVE-2099-0902"],"affected":[
		{"package":{"ecosystem":"Rocky Linux:8","name":"postgresql"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:16.6-1.module+el8.10.0+22642+1f7d1a5c"}]}]},
		{"package":{"ecosystem":"Red Hat:enterprise_linux:8::appstream","name":"postgresql-server"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:16.6-1.module+el8.10.0+22642+1f7d1a5c"}]}]}]}`
	for _, tc := range []struct {
		system, module, summary string
		found                   int
		unclear                 string
	}{
		{"Rocky Linux:8", "postgresql:16", "Important: postgresql:16 security update", 1, ""},
		{"Rocky Linux:8", "postgresql:13", "Important: postgresql:16 security update", 0, ""},
		{"Rocky Linux:8", "", "Important: postgresql:16 security update", 0, "postgresql"},
		{"Rocky Linux:8", "postgresql:13", "Important: postgresql security update", 0, "postgresql:13"},
		{"Rocky Linux:8", "postgresql:16", "Moderate: python38:3.8 and postgresql:16 security update", 1, ""},
		{"Rocky Linux:8", "postgresql:16", "Moderate: postgresql:16/pgaudit security update", 1, ""},
		{"Red Hat:8", "postgresql:16", "Red Hat Security Advisory: postgresql:16 security update", 1, ""},
		{"Red Hat:8", "postgresql:13", "Red Hat Security Advisory: postgresql:16 security update", 0, ""},
	} {
		db := loadAdvisories(t, fmt.Sprintf(record, tc.summary), "")
		const version = "13.18-1.module+el8.10.0+22643+2a1b2c3d"
		pkg := hostPackage("rpm", "postgresql-server", version, map[string]any{"source": "postgresql", "source_version": version, "module": tc.module, "ecosystem": tc.system})
		if got := findingsOn(t, db, hostMeta(tc.system, ""), pkg); len(got) != tc.found {
			t.Errorf("%s with %q, %s: found %d, want %d", tc.system, tc.module, tc.summary, len(got), tc.found)
		}
		unclear := ""
		for _, part := range core.UnreadParts(db.NotCompared([]core.Fact{pkg}, time.Time{})) {
			if _, names, ok := strings.Cut(part.Part, "module stream unknown for "); ok {
				unclear = names
			}
		}
		if unclear != tc.unclear {
			t.Errorf("%s with %q, %s: unclear %q, want %q", tc.system, tc.module, tc.summary, unclear, tc.unclear)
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
