package nday

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	fromAfar   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	fromAShell = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
)

// kernelFeed serves an advisory of Debian about a kernel, which scores nothing, and the records of its holes. asked counts
// the requests by ID.
func kernelFeed(t *testing.T, holes map[string][2]string) (srv *httptest.Server, asked map[string]int) {
	t.Helper()
	asked = map[string]int{}
	var mu sync.Mutex
	var upstream []string
	for id := range holes {
		upstream = append(upstream, `"`+id+`"`)
	}
	slices.Sort(upstream)
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		switch hole, known := holes[id]; {
		case id == "querybatch":
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"DSA-9100-1","modified":"2026-12-30T00:00:00Z"}]}]}`)
		case id == "DSA-9100-1":
			_, _ = fmt.Fprintf(w, `{"id":"DSA-9100-1","modified":"2026-12-30T00:00:00Z","upstream":[%s],"affected":[{"package":{"ecosystem":"Debian:13","name":"linux"},
				"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.12.123-1"}]}]}]}`, strings.Join(upstream, ","))
		case known:
			mu.Lock()
			asked[id]++
			mu.Unlock()
			severity := []map[string]string{}
			if hole[1] != "" {
				severity = append(severity, map[string]string{"type": "CVSS_V3", "score": hole[1]})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "summary": hole[0], "published": "2026-12-29T00:00:00Z", "severity": severity})
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.SetKeepAlivesEnabled(false)
	t.Cleanup(srv.Close)
	return srv, asked
}

// A hole that sounds bad counts for as much as strangers can do with it on this host.
func TestKernelHolesCountByWhatStrangersReach(t *testing.T) {
	listens := func(address string, port int, process string) core.Fact {
		return core.NewFact("ssh", "web", collectors.FactHostSocket, fmt.Sprint(address, port), map[string]any{"proto": "tcp", "bind_address": address, "port": port, "process": process})
	}
	has := func(addresses ...string) core.Fact {
		return core.NewFact("ssh", "web", collectors.FactHostNetwork, "web", map[string]any{"addresses": addresses})
	}
	const (
		confused = "ipv4: ignore ICMP errors for IPv6 sockets that never send IPv4"
		plain    = "tcp: check the length of an option"
	)
	for _, tc := range []struct {
		name, summary, vector string
		facts                 []core.Fact
		want                  core.RiskLevel
		level                 core.ReachabilityLevel
	}{
		{"open to the internet", plain, fromAfar, []core.Fact{listens("0.0.0.0", 22, "sshd")}, core.RiskCritical, core.ReachPublicInferred},
		{"nothing listens", plain, fromAfar, []core.Fact{listens("127.0.0.1", 5432, "postgres")}, core.RiskHigh, core.ReachLocalOnly},
		{"IPv6 for everybody", confused, fromAfar, []core.Fact{listens("::", 22, "sshd"), has("lo ::1/128", "eth0 2606:4700::1/64")}, core.RiskCritical, core.ReachPublicInferred},
		{"IPv6 for neighbours", confused, fromAfar, []core.Fact{listens("::", 22, "sshd"), has("eth0 203.0.113.5/24", "eth0 fe80::1/64")}, core.RiskHigh, core.ReachInternalOnly},
		{"no IPv6", confused, fromAfar, []core.Fact{listens("::", 22, "sshd"), has("lo ::1/128", "eth0 203.0.113.5/24")}, core.RiskMedium, core.ReachLocalOnly},
		{"addresses not read", confused, fromAfar, []core.Fact{listens("::", 22, "sshd")}, core.RiskCritical, core.ReachPublicInferred},
		{"a protocol that few hosts use", "sctp: validate cookie AUTH state before use", fromAfar, []core.Fact{listens("0.0.0.0", 22, "sshd")}, core.RiskMedium, core.ReachLocalOnly},
		{"a tunnel that few hosts have", "ipv4: ip_gre: check the header", fromAfar, []core.Fact{listens("0.0.0.0", 22, "sshd")}, core.RiskMedium, core.ReachLocalOnly},
		{"file sharing, on", "ksmbd: check the length of a request", fromAfar, []core.Fact{listens("0.0.0.0", 445, "")}, core.RiskCritical, core.ReachPublicInferred},
		{"file sharing, by another program", "ksmbd: check the length of a request", fromAfar, []core.Fact{listens("0.0.0.0", 445, "smbd")}, core.RiskMedium, core.ReachLocalOnly},
		{"only with an account", plain, fromAShell, []core.Fact{listens("0.0.0.0", 22, "sshd")}, core.RiskMedium, core.ReachLocalOnly},
		{"nobody has scored it", plain, "", []core.Fact{listens("0.0.0.0", 22, "sshd")}, core.RiskLow, core.ReachLocalOnly},
	} {
		srv, _ := kernelFeed(t, map[string][2]string{"CVE-2026-1": {"mm: a leak", ""}, "CVE-2026-2": {tc.summary, tc.vector}})
		db := loadAdvisories(t, "", "")
		if _, err := db.SyncOfficial(context.Background(), OfficialSyncOptions{
			HTTPClient: srv.Client(), OSVAPI: srv.URL, KEVURL: srv.URL + "/none", EPSSAPI: srv.URL + "/none", Packages: []PackageRef{{Ecosystem: "Debian:13", Name: "linux", Kernel: true}},
		}); err == nil {
			t.Fatal("the other feeds are not there")
		}
		found := findingsOn(t, db, append(tc.facts, hostMeta("Debian:13", "6.12.122+deb13-amd64"),
			hostPackage("dpkg", "linux-image-6.12.122+deb13-amd64", "6.12.122-1", map[string]any{"source": "linux-signed-amd64"}))...)
		if len(found) != 1 {
			t.Fatalf("%s: found %d", tc.name, len(found))
		}
		f := found[0]
		if f.Severity != tc.want || f.Reachability.Level != tc.level {
			t.Errorf("%s: %s, %s, want %s, %s", tc.name, f.Severity, f.Reachability.Level, tc.want, tc.level)
		}
		if tc.vector != "" && f.Vuln.CVE != "CVE-2026-2" {
			t.Errorf("%s: names %s", tc.name, f.Vuln.CVE)
		}
	}
}

// Many holes of a kernel never get a score. KYUU asks again for a while, and not with every sync.
func TestScoresAreAskedForOnce(t *testing.T) {
	srv, asked := kernelFeed(t, map[string][2]string{"CVE-2026-1": {"mm: a leak", ""}, "CVE-2026-2": {"tcp: a hole", fromAfar}})
	db := loadAdvisories(t, "", "")
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	for _, step := range []struct {
		later           time.Duration
		without, scored int
	}{{0, 1, 1}, {time.Hour, 1, 1}, {25 * time.Hour, 2, 1}, {60 * 24 * time.Hour, 2, 1}} {
		_, _ = db.SyncOfficial(context.Background(), OfficialSyncOptions{
			HTTPClient: srv.Client(), OSVAPI: srv.URL, KEVURL: srv.URL + "/none", EPSSAPI: srv.URL + "/none",
			Packages: []PackageRef{{Ecosystem: "Debian:13", Name: "linux", Kernel: true}}, Now: func() time.Time { return now.Add(step.later) },
		})
		if asked["CVE-2026-1"] != step.without || asked["CVE-2026-2"] != step.scored {
			t.Fatalf("after %v: asked %v", step.later, asked)
		}
	}
}

func TestExposedPrograms(t *testing.T) {
	socket := func(address string, port int, process, unit string) core.Fact {
		return core.NewFact("ssh", "web", collectors.FactHostSocket, fmt.Sprint(address, port), map[string]any{"proto": "tcp", "bind_address": address, "port": port, "process": process, "unit": unit})
	}
	facts := []core.Fact{
		hostMeta("Debian:13", "6.12.122+deb13-amd64"),
		hostPackage("dpkg", "linux-image-6.12.122+deb13-amd64", "6.12.122-1", map[string]any{"source": "linux-signed-amd64"}),
		hostPackage("dpkg", "nginx", "1.26.3-3", nil),
		hostPackage("dpkg", "libssl3t64", "3.5.1-1", map[string]any{"source": "openssl", "services": []string{"nginx.service"}}),
		hostPackage("dpkg", "redis-server", "5:8.0.2-3", map[string]any{"source": "redis"}),
		hostPackage("dpkg", "vim", "2:9.1.1230-2", nil),
		socket("0.0.0.0", 443, "nginx", "nginx.service"), socket("127.0.0.1", 6379, "redis-server", "redis-server.service"),
	}
	names := func(refs []PackageRef) (out []string) {
		for _, p := range refs {
			out = append(out, p.Name)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	if got, want := names(Exposed(facts)), []string{"linux", "nginx", "openssl"}; !slices.Equal(got, want) {
		t.Errorf("exposed = %v, want %v", got, want)
	}
	if got := names(Inventory(facts)); len(got) != 5 {
		t.Errorf("inventory = %v", got)
	}
	if got := names(Exposed(facts[:len(facts)-2])); len(got) != 0 {
		t.Errorf("exposed without an open port = %v", got)
	}
}
