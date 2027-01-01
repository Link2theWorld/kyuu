package collectors

import (
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/scripts"
)

func TestParsePackagesSection(t *testing.T) {
	for name, tc := range map[string]struct {
		section string
		want    []PackageEntry
	}{
		"dpkg": {
			section: "manager=dpkg os_id=debian os_version=12\n" +
				"openssh-server\t1:9.2p1-2+deb12u2\tamd64\topenssh\n" +
				"postgresql\t15+248+deb12u1\tall\tpostgresql-common\t248+deb12u1\n" +
				"nginx\t1.22.1-9\tamd64\tnginx\t\thold\n",
			want: []PackageEntry{
				{Name: "openssh-server", Source: "openssh", Version: "1:9.2p1-2+deb12u2", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "postgresql", Source: "postgresql-common", SourceVersion: "248+deb12u1", Version: "15+248+deb12u1", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "nginx", Source: "nginx", Version: "1.22.1-9", Ecosystem: "Debian:12", Manager: "dpkg", Held: true},
			},
		},
		"rpm": {
			section: "manager=rpm os_id=rocky os_version=9.4\n" +
				"openssh-server\t0:8.7p1-38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm\n" +
				"perl-Errno\t0:1.30-481.el9\tx86_64\tperl-5.32.1-481.el9.src.rpm\t(none)\n" +
				"nginx\t1:1.24.0-4.module+el9.5.0+1+10edc144\tx86_64\tnginx-1.24.0-4.module+el9.5.0+1+10edc144.src.rpm\tnginx:1.24:9050020240101000000:9\n" +
				"gpg-pubkey\t0:350d275d-6279464b\t(none)\t(none)\n",
			want: []PackageEntry{
				{Name: "openssh-server", Source: "openssh", SourceVersion: "8.7p1-38.el9", Version: "8.7p1-38.el9", Ecosystem: "Rocky Linux:9", Manager: "rpm"},
				{Name: "perl-Errno", Source: "perl", SourceVersion: "5.32.1-481.el9", Version: "1.30-481.el9", Ecosystem: "Rocky Linux:9", Manager: "rpm"},
				{Name: "nginx", Source: "nginx", SourceVersion: "1.24.0-4.module+el9.5.0+1+10edc144", Version: "1:1.24.0-4.module+el9.5.0+1+10edc144", Ecosystem: "Rocky Linux:9", Manager: "rpm", Module: "nginx:1.24"},
				{Name: "gpg-pubkey", Source: "gpg-pubkey", Version: "350d275d-6279464b", Ecosystem: "Rocky Linux:9", Manager: "rpm"},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := ParsePackagesSection(tc.section, ""); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestParseDpkgStatus(t *testing.T) {
	status := `Package: libssl3
Status: install ok installed
Source: openssl
Version: 3.0.11-1~deb12u2

Package: postgresql
Status: hold ok installed
Source: postgresql-common (248+deb12u1)
Version: 15+248+deb12u1

Package: removed
Status: deinstall ok config-files
Version: 1.0

Package: broken
Status: install ok half-installed
Version: 1.0

Package: never
Status: purge ok not-installed
Version: 1.0
`
	want := []PackageEntry{
		{Name: "libssl3", Source: "openssl", Version: "3.0.11-1~deb12u2", Ecosystem: "Debian:12", Manager: "dpkg"},
		{Name: "postgresql", Source: "postgresql-common", SourceVersion: "248+deb12u1", Version: "15+248+deb12u1", Ecosystem: "Debian:12", Manager: "dpkg", Held: true},
	}
	if got := ParseDpkgStatus(status, "Debian:12"); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// OSV answers a whole batch of questions with an error when one of them names a system it does not know.
func TestCanonicalEcosystemIsTheNameOnOSV(t *testing.T) {
	for _, tc := range []struct{ id, version, want string }{
		{"almalinux", "9.4", "AlmaLinux:9"},
		{"rocky", "9.4", "Rocky Linux:9"},
		{"rhel", "9.4", "Red Hat:9"},
		{"ubuntu", "24.04", "Ubuntu:24.04"},
		{"debian", "12", "Debian:12"},
		{"alpine", "3.20.3", "Alpine:v3.20"},
		{"fedora", "45", "Fedora:45"}, // not on OSV, see nday.DefaultFedoraAPI
	} {
		if got := CanonicalEcosystem(tc.id, tc.version); got != tc.want {
			t.Errorf("CanonicalEcosystem(%q, %q) = %q, want %q", tc.id, tc.version, got, tc.want)
		}
	}
}

// What an update of a package needs to know besides its version: the services that run it, the version that the sources
// offer, and whether the administrator locked it.
func TestPackageFactsOfTheRunningSystem(t *testing.T) {
	facts := func(t *testing.T, output string) (meta map[string]any, packages map[string]map[string]any) {
		t.Helper()
		out, err := ParseCollectorOutput("ssh", core.TargetConfig{ID: "web"}, output)
		if err != nil {
			t.Fatal(err)
		}
		packages = map[string]map[string]any{}
		for _, f := range out {
			switch f.Kind {
			case FactHostMeta:
				meta = f.Data
			case FactHostPackage:
				packages[f.Data["name"].(string)] = f.Data
			}
		}
		return meta, packages
	}

	meta, got := facts(t, `===KYUU_META===
host=web
collected_at=2026-05-02T10:00:00Z
os_id=debian
os_version=12
collector=3
kernel=6.1.0-18-amd64
===KYUU_SECTION:loaded===
app@2.service libc6 libssl3
nginx.service libc6 libssl3 nginx
===KYUU_SECTION:updates===
lists=1777712400
offer	libssl3	3.0.14-1~deb12u2	
offer	postgresql	15+250	250
===KYUU_SECTION:packages===
manager=dpkg os_id=debian os_version=12
libssl3	3.0.11-1~deb12u2	amd64	openssl
nginx	1.22.1-9	amd64	nginx
postgresql	15+248	all	postgresql-common	248
===KYUU_END===
`)
	for name, want := range map[string]map[string]any{
		"libssl3":    {"services": []string{"app@2.service", "nginx.service"}, "offered": "3.0.14-1~deb12u2"},
		"nginx":      {"services": []string{"nginx.service"}, "offered": nil},
		"postgresql": {"services": nil, "offered": "250"},
	} {
		for k, v := range want {
			if !reflect.DeepEqual(got[name][k], v) {
				t.Errorf("%s: %s = %v, want %v", name, k, got[name][k], v)
			}
		}
	}
	for k, want := range map[string]any{"kernel": "6.1.0-18-amd64", "package_services_read": true, "package_lists_at": "2026-05-02T09:00:00Z"} {
		if meta[k] != want {
			t.Errorf("host.meta: %s = %v, want %v", k, meta[k], want)
		}
	}

	meta, got = facts(t, `===KYUU_META===
host=web
os_id=rocky
os_version=9.4
collector=3
===KYUU_SECTION:loaded===
unread|/proc/*/maps|needs root
===KYUU_SECTION:updates===
locked	openssh-server-0:8.7p1-38.el9.*
locked	redis*
locked	nginx-1:1.18*
===KYUU_SECTION:packages===
manager=rpm os_id=rocky os_version=9.4
openssh-server	0:8.7p1-38.el9	x86_64	openssh-8.7p1-38.el9.src.rpm	(none)	Rocky
openssh	0:8.7p1-38.el9	x86_64	openssh-8.7p1-38.el9.src.rpm	(none)	Rocky
redis	0:6.2.7-1.el9	x86_64	redis-6.2.7-1.el9.src.rpm	(none)	Rocky
nginx	1:1.26.2-1.el9.ngx	x86_64	nginx-1.26.2-1.el9.ngx.src.rpm	(none)	NGINX Packaging
glibc	0:2.34-100.el9	x86_64	glibc-2.34-100.el9.src.rpm	(none)	Rocky
gpg-pubkey	0:350d275d-6279464b	(none)	(none)	(none)	(none)
===KYUU_END===
`)
	for name, held := range map[string]any{"openssh-server": true, "openssh": nil, "redis": true, "nginx": nil} {
		if got[name]["held"] != held {
			t.Errorf("%s: held = %v, want %v", name, got[name]["held"], held)
		}
	}
	// Its version says nothing about the holes that the distribution fixed in a package of the same name.
	for name, other := range map[string]any{"nginx": true, "redis": nil, "gpg-pubkey": nil} {
		if got[name]["third_party"] != other {
			t.Errorf("%s: third_party = %v, want %v", name, got[name]["third_party"], other)
		}
	}
	if meta["package_services_read"] != nil || meta["package_lists_at"] != nil {
		t.Errorf("claims to have read what the collector could not: %v", meta)
	}
}

// The distributions kept packages from the time when they went by another name.
func TestPackagesThatOthersBuilt(t *testing.T) {
	for _, tc := range []struct {
		distribution, vendor string
		other                bool
	}{
		{"Rocky Enterprise Software Foundation", "Rocky", false},
		{"Rocky", "Rocky Enterprise Software Foundation", false},
		{"AlmaLinux", "CloudLinux", false},
		{"Red Hat, Inc.", "Red Hat, Inc.", false},
		{"Rocky Enterprise Software Foundation", "(none)", false},
		{"Rocky Enterprise Software Foundation", "Fedora Project", true},
		{"AlmaLinux", "Docker", true},
		{"Fedora Project", "Fedora Project", false},
		{"Fedora Project", "Fedora Copr - user somebody", true},
	} {
		got := ParsePackagesSection("manager=rpm os_id=rocky os_version=8.10\n"+
			"redis\t0:6.2.7-1.el8\tx86_64\tredis-6.2.7-1.el8.src.rpm\t(none)\t"+tc.vendor+"\n"+
			"glibc\t0:2.28-251.el8\tx86_64\tglibc-2.28-251.el8.src.rpm\t(none)\t"+tc.distribution+"\n", "")
		if len(got) != 2 || got[0].ThirdParty != tc.other || got[1].ThirdParty {
			t.Errorf("a package of %q on a host of %q: %+v", tc.vendor, tc.distribution, got)
		}
	}
}

// The files of a container are not those of the packages of its host. Docker itself is a service like others.
func TestFilesThatServicesHaveLoaded(t *testing.T) {
	_, program, found := strings.Cut(scripts.ReadonlyCollect, "/proc/[0-9]*/maps\n    } | awk '")
	program, _, end := strings.Cut(program, "'")
	if !found || !end {
		t.Fatal("no awk program in emit_loaded")
	}
	var in, want strings.Builder
	for pid, p := range []struct{ cgroup, file, unit string }{
		{"0::/init.scope", "/usr/lib/systemd/systemd", ""},
		{"0::/system.slice/docker.service", "/usr/sbin/dockerd", "docker.service"},
		{"0::/system.slice/crio.service", "/usr/bin/crio (deleted)", "crio.service"},
		{"1:name=systemd:/system.slice/nginx.service", "/usr/sbin/nginx", "nginx.service"},
		{"0::/system.slice/system-app.slice/app@2.service", "/opt/my app/server", "app@2.service"},
		{"0::/system.slice/docker-0f3a.scope/system.slice/nginx.service", "/usr/sbin/nginx", ""},
		{"0::/docker/0f3a/system.slice/nginx.service", "/usr/sbin/nginx", ""},
		{"0::/kubepods.slice/kubepods-pod0f3a.slice/cri-containerd-0f3a.scope/system.slice/nginx.service", "/usr/sbin/nginx", ""},
		{"0::/lxc.payload.web/system.slice/nginx.service", "/usr/sbin/nginx", ""},
		{"0::/machine.slice/systemd-nspawn@web.service/payload/system.slice/nginx.service", "/usr/sbin/nginx", ""},
		{"0::/system.slice/shop.service/libpod-payload-0f3a", "/usr/sbin/nginx", ""},
		{"0::/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service", "/usr/bin/dbus-daemon", ""},
	} {
		dir := "/proc/" + strings.Repeat("1", pid+1)
		in.WriteString(dir + "/cgroup:" + p.cgroup + "\n" + dir + "/maps:aaaab0110000-aaaab21d3000 r-xp 00000000 fe:01 42    " + p.file + "\n")
		if p.unit != "" {
			want.WriteString(p.unit + "\t" + strings.TrimSuffix(p.file, " (deleted)") + "\n")
		}
	}
	cmd := exec.Command("awk", program)
	cmd.Stdin = strings.NewReader(in.String())
	got, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	if string(got) != want.String() {
		t.Errorf("got\n%swant\n%s", got, want.String())
	}
}
