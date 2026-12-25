package nday

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// loadAdvisories returns the seed intelligence with the records of one OSV file on top.
func loadAdvisories(t *testing.T, records, kev string) *IntelDB {
	t.Helper()
	dir := t.TempDir()
	for name, doc := range map[string]string{
		"osv_sync.json": `{"schema_version":"osv-sync-1","generated_at":"2026-12-24T00:00:00Z","vulnerabilities":[` + records + `]}`,
		"kev_sync.json": `{"dateReleased":"2026-12-24","vulnerabilities":[` + kev + `]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := LoadIntelDB(filepath.Join("..", "..", "demo", "intel"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UseSyncDir(dir); err != nil {
		t.Fatal(err)
	}
	return db
}

// The records have the form in which each distribution publishes them on osv.dev.
const distroRecords = `
{"id":"UBUNTU-CVE-2099-0001","upstream":["CVE-2099-0001"],
 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},{"type":"Ubuntu","score":"high"}],
 "affected":[
  {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh","purl":"pkg:deb/ubuntu/openssh?arch=source&distro=jammy"},
   "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.10"}]}],"versions":["1:8.7p1-2","1:8.9p1-3"]},
  {"package":{"ecosystem":"Ubuntu:Pro:18.04:LTS","name":"openssh","purl":"pkg:deb/ubuntu/openssh?arch=source&distro=esm-infra/bionic"},
   "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:7.6p1-4ubuntu0.7+esm4"}]}]}]},
{"id":"USN-9001-1","upstream":["CVE-2099-0001","CVE-2099-0002","UBUNTU-CVE-2099-0001"],
 "affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh","purl":"pkg:deb/ubuntu/openssh?arch=source&distro=jammy"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.11"}]}]}]},
{"id":"DEBIAN-CVE-2099-0003","upstream":["CVE-2099-0003"],
 "affected":[{"package":{"ecosystem":"Debian:12","name":"openssh","purl":"pkg:deb/debian/openssh?arch=source"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["1:9.2p1-2","1:9.2p1-2+deb12u2"],"ecosystem_specific":{"urgency":"not yet assigned"}}]},
{"id":"DEBIAN-CVE-2099-0010","upstream":["CVE-2099-0010"],
 "affected":[{"package":{"ecosystem":"Debian:12","name":"openssh","purl":"pkg:deb/debian/openssh?arch=source"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["1:9.2p1-2","1:9.2p1-2+deb12u2"],"ecosystem_specific":{"urgency":"unimportant"}},
  {"package":{"ecosystem":"Debian:13","name":"openssh","purl":"pkg:deb/debian/openssh?arch=source"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:10.0p1-8"}]}],"ecosystem_specific":{"urgency":"unimportant"}}]},
{"id":"UBUNTU-CVE-2099-0011","upstream":["CVE-2099-0011"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},{"type":"Ubuntu","score":"negligible"}],
 "affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]},
{"id":"DEBIAN-CVE-2099-0004","upstream":["CVE-2099-0004"],
 "affected":[{"package":{"ecosystem":"Debian:12","name":"postgresql-common","purl":"pkg:deb/debian/postgresql-common?arch=source"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"248+deb12u1"}]}]}]},
{"id":"RLSA-2099:0005","summary":"Important: openssh security update","upstream":["CVE-2099-0005"],
 "affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"openssh","purl":"pkg:rpm/rocky-linux/openssh?distro=rocky-linux-9&epoch=0"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:8.7p1-38.el9_4.4"}]}]}]},
{"id":"RLSA-2099:0006","summary":"Critical: nginx:1.26 security update","upstream":["CVE-2099-0006"],
 "affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"nginx","purl":"pkg:rpm/rocky-linux/nginx?distro=rocky-linux-9&epoch=2"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:1.26.3-9.module+el9.8.0+40194+40adfc1b"}]}]}]},
{"id":"RLSA-2099:0007","summary":"Moderate: perl security update","upstream":["CVE-2099-0007"],
 "affected":[{"package":{"ecosystem":"Rocky Linux:9","name":"perl","purl":"pkg:rpm/rocky-linux/perl?distro=rocky-linux-9&epoch=4"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4:5.32.1-481.1.el9_6"}]}]}]},
{"id":"ALSA-2099:0008","summary":"Important: openssl security update","related":["CVE-2099-0008"],"upstream":["CVE-2099-0008"],
 "affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"openssl-libs","purl":"pkg:rpm/almalinux/openssl-libs"},
  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:3.0.7-28.el9_4"}]}]}]},
{"id":"RHSA-2099:0009","summary":"Red Hat Security Advisory: openssh security update","upstream":["CVE-2099-0009"],
 "affected":[
  {"package":{"ecosystem":"Red Hat:enterprise_linux:9::baseos","name":"openssh-server","purl":"pkg:rpm/redhat/openssh-server"},
   "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:8.7p1-38.el9_4.4"}]}]},
  {"package":{"ecosystem":"Red Hat:enterprise_linux:10.1","name":"openssh-server","purl":"pkg:rpm/redhat/openssh-server"},
   "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:9.9p1-7.el10_1"}]}]}]}`

func TestMatchDistroPackages(t *testing.T) {
	db := loadAdvisories(t, distroRecords, `{"cveID":"CVE-2099-0002"}`)
	for name, tc := range map[string]struct {
		pkg  Package
		want map[string]string // CVE to fixed version
	}{
		"Ubuntu LTS, binary package of the source openssh": {
			pkg:  Package{Ecosystem: "Ubuntu:22.04", Name: "openssh-server", Version: "1:8.9p1-3", Source: "openssh"},
			want: map[string]string{"CVE-2099-0001": "1:8.9p1-3ubuntu0.10", "CVE-2099-0002": "1:8.9p1-3ubuntu0.11"},
		},
		"Ubuntu LTS, half of the fixes installed": {
			pkg:  Package{Ecosystem: "Ubuntu:22.04", Name: "openssh-server", Version: "1:8.9p1-3ubuntu0.10", Source: "openssh"},
			want: map[string]string{"CVE-2099-0002": "1:8.9p1-3ubuntu0.11"},
		},
		"fix that only Ubuntu Pro has": {
			pkg: Package{Ecosystem: "Ubuntu:18.04", Name: "openssh-server", Version: "1:7.6p1-4ubuntu0.7", Source: "openssh"},
		},
		"Debian without a fix": {
			pkg:  Package{Ecosystem: "Debian:12", Name: "openssh-server", Version: "1:9.2p1-2+deb12u2", Source: "openssh"},
			want: map[string]string{"CVE-2024-6387": "1:9.2p1-2+deb12u3", "CVE-2099-0003": ""},
		},
		"Debian, a hole that does not matter there": {
			pkg: Package{Ecosystem: "Debian:13", Name: "openssh-server", Version: "1:10.0p1-7", Source: "openssh"},
		},
		"binary version that differs from the source version": {
			pkg: Package{Ecosystem: "Debian:12", Name: "postgresql", Version: "15+248+deb12u2", Source: "postgresql-common", SourceVersion: "248+deb12u2"},
		},
		"old source version behind a higher binary version": {
			pkg:  Package{Ecosystem: "Debian:12", Name: "postgresql", Version: "15+248", Source: "postgresql-common", SourceVersion: "248"},
			want: map[string]string{"CVE-2099-0004": "248+deb12u1"},
		},
		"Rocky, advisory for the source package": {
			pkg:  Package{Ecosystem: "Rocky Linux:9", Name: "openssh-server", Version: "8.7p1-8.el9", Source: "openssh", SourceVersion: "8.7p1-8.el9"},
			want: map[string]string{"CVE-2099-0005": "0:8.7p1-38.el9_4.4"},
		},
		"Rocky, fixed": {
			pkg: Package{Ecosystem: "Rocky Linux:9", Name: "openssh-server", Version: "9.9p1-7.el9_8", Source: "openssh", SourceVersion: "9.9p1-7.el9_8"},
		},
		"Rocky, package outside of the module": {
			pkg: Package{Ecosystem: "Rocky Linux:9", Name: "nginx", Version: "2:1.20.1-32.el9_9.2", Source: "nginx", SourceVersion: "1.20.1-32.el9_9.2"},
		},
		"Rocky, other module stream": {
			pkg: Package{Ecosystem: "Rocky Linux:9", Name: "nginx", Version: "1:1.24.0-4.module+el9.6.0+31999+10edc144", Source: "nginx", Module: "nginx:1.24"},
		},
		"Rocky, same module stream": {
			pkg:  Package{Ecosystem: "Rocky Linux:9", Name: "nginx", Version: "2:1.26.3-2.module+el9.7.0+40103+2443f6d1", Source: "nginx", Module: "nginx:1.26"},
			want: map[string]string{"CVE-2099-0006": "2:1.26.3-9.module+el9.8.0+40194+40adfc1b"},
		},
		"Rocky, binary package with a version and epoch of its own": {
			pkg: Package{Ecosystem: "Rocky Linux:9", Name: "perl-Errno", Version: "1.30-481.1.el9_6", Source: "perl", SourceVersion: "5.32.1-481.1.el9_6"},
		},
		"AlmaLinux": {
			pkg:  Package{Ecosystem: "AlmaLinux:9", Name: "openssl-libs", Version: "1:3.0.7-6.el9_2", Source: "openssl", SourceVersion: "3.0.7-6.el9_2"},
			want: map[string]string{"CVE-2099-0008": "1:3.0.7-28.el9_4"},
		},
		"Red Hat, repository in the name": {
			pkg:  Package{Ecosystem: "Red Hat:9", Name: "openssh-server", Version: "8.7p1-8.el9", Source: "openssh", SourceVersion: "8.7p1-8.el9"},
			want: map[string]string{"CVE-2099-0009": "0:8.7p1-38.el9_4.4"},
		},
		"Red Hat, minor release in the name": {
			pkg:  Package{Ecosystem: "Red Hat:10", Name: "openssh-server", Version: "9.9p1-3.el10", Source: "openssh", SourceVersion: "9.9p1-3.el10"},
			want: map[string]string{"CVE-2099-0009": "0:9.9p1-7.el10_1"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]string{}
			for _, v := range db.MatchPackage(tc.pkg) {
				got[v.CVE] = v.FixedVersion
				if strings.HasPrefix(v.CVE, "CVE-2099-") && v.KEV != (v.CVE == "CVE-2099-0002") {
					t.Errorf("%s: kev = %v", v.CVE, v.KEV)
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("holes = %v, want %v", got, tc.want)
			}
			for cve, fixed := range tc.want {
				if have, ok := got[cve]; !ok || have != fixed {
					t.Errorf("%s fixed in %q, want %q (all: %v)", cve, have, fixed, got)
				}
			}
		})
	}
}

// The cases are those of rpm itself (tests/rpmvercmp.at).
func TestCompareRPMVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0", "2.0", -1}, {"2.0.1", "2.0", 1}, {"2.0.1a", "2.0.1", 1},
		{"5.5p1", "5.5p2", -1}, {"5.5p10", "5.5p1", 1}, {"10xyz", "10.1xyz", -1}, {"xyz10", "xyz10.1", -1},
		{"xyz.4", "8", -1}, {"xyz.4", "2", -1}, {"5.5p2", "5.6p1", -1}, {"6.0.rc1", "6.0", 1},
		{"10b2", "10a1", 1}, {"1.0aa", "1.0a", 1}, {"10.0001", "10.1", 0}, {"10.0001", "10.0039", -1},
		{"4.999.9", "5.0", -1}, {"20101121", "20101122", -1}, {"2_0", "2.0", 0}, {"a+", "a_", 0},
		{"1.0~rc1", "1.0", -1}, {"1.0~rc1", "1.0~rc2", -1}, {"1.0~rc1~git123", "1.0~rc1", -1},
		{"1.0^", "1.0", 1}, {"1.0^git1", "1.0^git2", -1}, {"1.0^git1", "1.01", -1}, {"1.0^20160101", "1.0.1", -1},
		{"1.0~rc1^git1", "1.0~rc1", 1}, {"1.0^git1~pre", "1.0^git1", -1},
		{"0:8.7p1-38.el9_4.4", "8.7p1-8.el9", 1}, {"1:1.0-1", "9.9-9", 1}, {"3.0.7-28.el9_4", "3.0.7-28.el9", 1},
		{"2.34-290.el9_9", "2.34-290.el9_9.3", -1},
	} {
		if got := CompareRPMVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareRPMVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := CompareRPMVersions(tc.b, tc.a); got != -tc.want {
			t.Errorf("CompareRPMVersions(%q, %q) = %d, want %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

// Version 4 of CVSS calls the harm to the program itself VC, VI and VA. Some advisories have no other score.
func TestScoresOfBothVersions(t *testing.T) {
	for vector, want := range map[string]core.VulnIntel{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    {CVSS: 9.8, Impact: core.ImpactRootOrEscape},
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": {CVSS: 9.8, Impact: core.ImpactRootOrEscape},
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":                    {CVSS: 8.1, Impact: core.ImpactServiceCompromise, Local: true},
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": {CVSS: 8.1, Impact: core.ImpactServiceCompromise, Local: true},
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": {CVSS: 7.5, Impact: core.ImpactDataExposure},
	} {
		db := loadAdvisories(t, `{"id":"DEBIAN-CVE-2099-0501","severity":[{"type":"CVSS","score":"`+vector+`"}],
			"affected":[{"package":{"ecosystem":"Debian:13","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`, "")
		got := db.MatchPackage(Package{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1"})
		if len(got) != 1 || got[0].CVSS != want.CVSS || got[0].Impact != want.Impact || got[0].Local != want.Local {
			t.Errorf("%s: %+v, want %+v", vector, got, want)
		}
	}
}
