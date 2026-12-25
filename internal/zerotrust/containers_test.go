package zerotrust_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// A container is reported when it can take over the host, and not because its processes run as root.
func TestContainersThatControlTheHost(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	container := func(name string, data map[string]any) core.Fact {
		d := map[string]any{"name": name, "image": "example.com/app:1", "user": "", "running_as_root": true}
		for k, v := range data {
			d[k] = v
		}
		return core.NewFact("ssh", "web", "container.runtime", name, d)
	}
	sock := []string{"/var/run/docker.sock"}
	// Another project of the host. Its file has nothing to do with the containers below.
	other := core.NewFact("ssh", "web", "secret.metadata", "s", map[string]any{"location": "/opt/other/compose.yml"})

	for name, tc := range map[string]struct {
		facts []core.Fact
		want  []string // severity, asset and title of each finding
		score int
	}{
		"root, clock and settings to read": {facts: []core.Fact{
			container("redis", nil),
			container("clock", map[string]any{"sensitive_host_mounts": []string{"/etc/localtime"}, "read_only_mounts": []string{"/etc/localtime"}}),
			container("exporter", map[string]any{"sensitive_host_mounts": []string{"/proc", "/sys"}, "read_only_mounts": []string{"/proc", "/sys"}}),
			container("vpn", map[string]any{"dangerous_caps": []string{"NET_ADMIN"}}),
		}, score: 100},
		"programs that run containers": {facts: []core.Fact{
			container("portainer", map[string]any{"image": "portainer/portainer-ce:2.33.6", "sensitive_host_mounts": sock, "docker_sock_mounted": true}),
			container("watchtower", map[string]any{"image": "docker.io/containrrr/watchtower", "sensitive_host_mounts": sock}),
			container("coolify-proxy", map[string]any{"image": "traefik:v3.6", "sensitive_host_mounts": sock, "paas_platform": "coolify"}),
			container("socket-proxy", map[string]any{"image": "tecnativa/docker-socket-proxy:v0.4.1", "sensitive_host_mounts": sock}),
			container("coolify", map[string]any{"image": "ghcr.io/coollabsio/coolify:4.0.0", "sensitive_host_mounts": sock}),
		}, score: 100},
		"programs that run containers, with more than the socket": {facts: []core.Fact{
			container("coolify-proxy", map[string]any{"image": "traefik:v3.6", "sensitive_host_mounts": sock, "privileged": true}),
			container("dind", map[string]any{"image": "docker:28-dind", "privileged": true}),
			container("portainer", map[string]any{"image": "portainer/portainer-ce", "sensitive_host_mounts": append([]string{"/"}, sock...)}),
			container("watchtower", map[string]any{"image": "containrrr/watchtower", "sensitive_host_mounts": sock, "dangerous_caps": []string{"SYS_ADMIN"}}),
		}, want: []string{
			"HIGH web:container:coolify-proxy 1 privileged container · coolify-proxy",
			"HIGH web:container:dind 1 privileged container · dind",
			"HIGH web:container:portainer Container can take over the host through / · portainer",
			"HIGH web:container:watchtower Container can take over the host through SYS_ADMIN · watchtower",
		}},
		"names that anybody can take": {facts: []core.Fact{
			container("coolify-proxy", map[string]any{"sensitive_host_mounts": sock}),
			container("portainer", map[string]any{"image": "evil.example.com/portainer/portainer-ce:2.33.6", "sensitive_host_mounts": sock}),
			container("proxy", map[string]any{"image": "evil.example.com/traefik", "sensitive_host_mounts": sock}),
			container("sentinel", map[string]any{"image": "ghcr.io/example/coollabsio/sentinel", "sensitive_host_mounts": sock}),
		}, want: []string{
			"HIGH web:container:coolify-proxy Container docker.sock mount · coolify-proxy",
			"HIGH web:container:portainer Container docker.sock mount · portainer",
			"HIGH web:container:proxy Container docker.sock mount · proxy",
			"HIGH web:container:sentinel Container docker.sock mount · sentinel",
		}},
		"programs that only read from Docker": {facts: []core.Fact{
			container("proxy", map[string]any{"image": "traefik:v3.6", "sensitive_host_mounts": sock, "read_only_mounts": sock, "compose_path": "/opt/web/compose.yml"}),
			container("logs", map[string]any{"image": "amir20/dozzle:latest", "sensitive_host_mounts": sock, "compose_path": "/opt/web/compose.yml"}),
		}, want: []string{
			"MEDIUM web:container:logs Container docker.sock mount · logs",
			"MEDIUM web:container:proxy Container docker.sock mount · proxy",
		}},
		"unknown program with the socket": {facts: []core.Fact{container("agent", map[string]any{"sensitive_host_mounts": sock})},
			want: []string{"HIGH web:container:agent Container docker.sock mount · agent"}},
		"one Compose file": {facts: []core.Fact{
			container("a", map[string]any{"privileged": true, "compose_path": "/opt/app/compose.yml"}),
			container("b", map[string]any{"dangerous_caps": []string{"SYS_ADMIN"}, "compose_path": "/opt/app/compose.yml"}),
			container("c", map[string]any{"compose_path": "/opt/app/compose.yml"}),
		}, want: []string{"HIGH web:compose:/opt/app/compose.yml 1 privileged container · compose.yml"}, score: 33},
		"directory and capability": {facts: []core.Fact{
			container("backup", map[string]any{"sensitive_host_mounts": []string{"/etc"}, "dangerous_caps": []string{"SYS_ADMIN"}, "compose_path": "/opt/backup/compose.yml"}),
		}, want: []string{"HIGH web:compose:/opt/backup/compose.yml Container can take over the host through /etc, SYS_ADMIN · compose.yml"}},
		"no Compose file": {facts: []core.Fact{other, container("builder", map[string]any{"privileged": true})},
			want: []string{"HIGH web:container:builder 1 privileged container · builder"}},
		"account of an administrator": {facts: []core.Fact{
			core.NewFact("ssh", "web", "host.user", "ops", map[string]any{"username": "ops", "uid": 1000, "home": "/home/ops", "sudo_all": true}),
			container("notes", map[string]any{"running_as_root": false, "uids": []int{1000}, "writable_mounts": []string{"/home/ops/notes"}}),
			container("sync", map[string]any{"running_as_root": false, "uids": []int{1000}, "writable_mounts": []string{"/home/ops"}}),
			container("web", map[string]any{"running_as_root": false, "uids": []int{33}, "writable_mounts": []string{"/home/ops"}}),
		}, want: []string{"HIGH web:container:sync Container can take over the host through /home/ops · sync"}, score: 67},
	} {
		t.Run(name, func(t *testing.T) {
			findings := evaluateAll(t, tc.facts, now)
			var got []string
			for _, f := range findings {
				got = append(got, fmt.Sprintf("%s %s %s", strings.ToUpper(string(f.Severity)), f.Asset.ID, f.Title))
			}
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
			law := lawByID(t, zerotrust.EvaluateZeroTrust(core.NewEvalContext(tc.facts, nil, now), findings), core.LawZT06)
			if law.ResolvedScore() != tc.score {
				t.Errorf("ZT-06 = %d, want %d", law.ResolvedScore(), tc.score)
			}
		})
	}
}

// Who accepted that containers run as root, which an earlier version reported under the same rule, has not accepted
// that one can take over the host.
func TestContainerFindingsHaveTheirOwnNumbers(t *testing.T) {
	number := func(data map[string]any) string {
		d := map[string]any{"name": "app", "image": "example.com/app:1", "user": "", "running_as_root": true, "compose_path": "/opt/app/compose.yml"}
		for k, v := range data {
			d[k] = v
		}
		findings := evaluateAll(t, []core.Fact{core.NewFact("ssh", "web", "container.runtime", "app", d)}, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
		if len(findings) != 1 {
			t.Fatalf("%v: %d findings", data, len(findings))
		}
		return findings[0].Fingerprint
	}
	earlier := func(containers string) string {
		return core.ComputeFingerprint(zerotrust.RuleZT06ContainerPrivilege, "web:compose:/opt/app/compose.yml", containers)
	}
	mounts := func(all ...string) map[string]any { return map[string]any{"writable_mounts": all} }

	seen := map[string]string{earlier(""): "containers running as root"}
	for name, got := range map[string]string{
		"a directory": number(mounts("/etc")), "two directories": number(mounts("/etc", "/root")),
		"a capability": number(map[string]any{"dangerous_caps": []string{"SYS_ADMIN"}}),
		"privileged":   number(map[string]any{"privileged": true}), "privileged with a directory": number(map[string]any{"privileged": true, "writable_mounts": []string{"/etc"}}),
	} {
		if seen[got] != "" {
			t.Errorf("%s: the number of %s", name, seen[got])
		}
		seen[got] = name
	}
	if number(map[string]any{"privileged": true}) != earlier("app") {
		t.Error("a privileged container has another number than before")
	}
	if number(mounts("/etc", "/root")) != number(mounts("/root", "/etc")) {
		t.Error("the order of the directories changes the number")
	}
}
