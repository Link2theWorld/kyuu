package nday

import (
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func hostSocket(bind string, port int, process string, more map[string]any) core.Fact {
	data := map[string]any{"proto": "tcp", "bind_address": bind, "port": port, "process": process}
	maps.Copy(data, more)
	return core.NewFact("ssh", "web", collectors.FactHostSocket, "tcp:"+bind+":"+process, data)
}

// The code of a library runs in every service that has loaded it, and the kernel runs as long as the host does.
func TestReachOfRunningCode(t *testing.T) {
	const record = `{"id":"DEBIAN-CVE-2099-0401","upstream":["CVE-2099-0401"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:%s/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[
		{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.15-1~deb12u1"}]}]},
		{"package":{"ecosystem":"Debian:12","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.119-1"}]}]}]}`
	const used = `{"cveID":"CVE-2099-0401"}`
	remote, local := loadAdvisories(t, fmt.Sprintf(record, "N"), ""), loadAdvisories(t, fmt.Sprintf(record, "L"), "")
	remoteUsed, localUsed := loadAdvisories(t, fmt.Sprintf(record, "N"), used), loadAdvisories(t, fmt.Sprintf(record, "L"), used)
	library := func(services ...string) core.Fact {
		return hostPackage("dpkg", "libssl3", "3.0.11-1~deb12u1", map[string]any{"source": "openssl", "services": services})
	}
	kernel := hostPackage("dpkg", "linux-image-6.1.0-25-amd64", "6.1.106-3", map[string]any{"source": "linux-signed-amd64"})
	nginx := func(bind string) core.Fact {
		return hostSocket(bind, 443, "nginx", map[string]any{"package": "nginx", "unit": "nginx.service"})
	}
	for _, tc := range []struct {
		name  string
		db    *IntelDB
		facts []core.Fact
		want  string // rule, level and severity
	}{
		{"a public service has loaded it", remote, []core.Fact{library("cron.service", "nginx.service"), nginx("0.0.0.0")}, "nday.vuln_package public_inferred CRITICAL"},
		{"attackers use it", remoteUsed, []core.Fact{library("nginx.service"), nginx("0.0.0.0")}, "nday.kev_reachable public_inferred CRITICAL"},
		{"a service of the host alone has loaded it", remote, []core.Fact{library("nginx.service"), nginx("127.0.0.1")}, "nday.vuln_package local_only HIGH"},
		{"a service without a port has loaded it", remote, []core.Fact{library("cron.service"), nginx("0.0.0.0")}, "nday.vuln_package local_only HIGH"},
		{"nothing has loaded it", remote, []core.Fact{library(), nginx("0.0.0.0")}, "nday.vuln_package installed_not_running LOW"},
		{"only somebody on the host can use the hole", local, []core.Fact{library("nginx.service"), nginx("0.0.0.0")}, "nday.vuln_package public_inferred MEDIUM"},
		{"and attackers do", localUsed, []core.Fact{library("nginx.service"), nginx("0.0.0.0")}, "nday.kev_reachable public_inferred HIGH"},
		{"kernel", local, []core.Fact{kernel}, "nday.vuln_package local_only MEDIUM"},
		{"kernel with a hole that attackers use", localUsed, []core.Fact{kernel}, "nday.kev_reachable local_only HIGH"},
	} {
		found := findingsOn(t, tc.db, append(tc.facts, hostMeta("Debian:12", "6.1.0-25-amd64"))...)
		if len(found) != 1 {
			t.Errorf("%s: found %d, want 1", tc.name, len(found))
			continue
		}
		if f := found[0]; f.RuleID+" "+string(f.Reachability.Level)+" "+string(f.Severity) != tc.want {
			t.Errorf("%s: %s %s %s, want %s", tc.name, f.RuleID, f.Reachability.Level, f.Severity, tc.want)
		}
	}

	f := findingsOn(t, remote, hostMeta("Debian:12", ""), library("nginx.service"), nginx("0.0.0.0"))[0]
	if want := "libssl3 3.0.11-1~deb12u1 on web is loaded by nginx, which listens on 0.0.0.0:443 (public_inferred), and matches CVE-2099-0401 (EPSS 0.0000), fixed in 3.0.15-1~deb12u1."; f.Explanation != want {
		t.Errorf("explanation = %q, want %q", f.Explanation, want)
	}
}

// The collector can only tell from which program a port is, not from which of its packages.
func TestPackageThatStandsForTheProgram(t *testing.T) {
	db := loadAdvisories(t, `{"id":"DSA-9010-1","upstream":["CVE-2099-0410"],"affected":[{"package":{"ecosystem":"Debian:12","name":"nginx"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.22.1-9+deb12u3"}]}]}]}`, "")
	part := func(name string, services ...string) core.Fact {
		return hostPackage("dpkg", name, "1.22.1-9+deb12u1", map[string]any{"source": "nginx", "services": services})
	}
	found := findingsOn(t, db, hostMeta("Debian:12", ""), part("libnginx-mod-http-geoip2", "nginx.service"), part("nginx-common"), part("nginx-light", "nginx.service"),
		hostSocket("0.0.0.0", 80, "nginx", map[string]any{"service": "nginx", "package": "libnginx-mod-http-geoip2", "unit": "nginx.service"}))
	if len(found) != 1 || found[0].Asset.Name != "nginx-light" || found[0].Evidence["port"] != 80 || found[0].Evidence["loaded_by"] != nil {
		t.Errorf("found %+v", found)
	}
}

// The database runs in a container. What the host has of it is a client.
func TestPortsOfContainersAreNotThoseOfTheHost(t *testing.T) {
	db := core.NewFact("ssh", "web", collectors.FactContainerRuntime, "db", map[string]any{"name": "db", "image": "mysql:8.0", "ports": []string{"0.0.0.0:3306->3306/tcp"}})
	inside := map[string]any{"service": "mysql", "container": "db", "published": true, "container_port": 3306}
	for _, tc := range []struct {
		name, manager, pkg, source string
		socket                     core.Fact
		want                       core.ReachabilityLevel
	}{
		{"client of the host", "dpkg", "mysql-client-8.0", "mysql-8.0", hostSocket("0.0.0.0", 3306, "docker-proxy", inside), core.ReachInstalledNotRunning},
		{"library of the host", "dpkg", "libmysqlclient21", "mysql-8.0", hostSocket("0.0.0.0", 3306, "docker-proxy", inside), core.ReachInstalledNotRunning},
		{"container in the network of the host", "rpm", "mysql", "mysql", hostSocket("0.0.0.0", 3306, "mysqld", map[string]any{"service": "mysql", "container": "db"}), core.ReachInstalledNotRunning},
		{"package called like the image", "rpm", "mysql", "mysql", hostSocket("0.0.0.0", 22, "sshd", nil), core.ReachInstalledNotRunning},
		{"server of the host", "dpkg", "mysql-server-8.0", "mysql-8.0", hostSocket("0.0.0.0", 3306, "mysqld", map[string]any{"service": "mysql", "package": "mysql-server-8.0"}), core.ReachPublicInferred},
		{"program of the image", "container_image", "mysql", "", hostSocket("0.0.0.0", 3306, "docker-proxy", inside), core.ReachPublicInferred},
	} {
		pkg := hostPackage(tc.manager, tc.pkg, "8.0.36", map[string]any{"source": tc.source})
		reach, _ := ClassifyPackageReachability("web", pkg, core.NewEvalContext([]core.Fact{db, tc.socket, pkg}, nil, time.Time{}))
		if reach.Level != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, reach.Level, tc.want)
		}
	}
}
