package collectors

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// writeTree writes files below a new directory. A name that ends in "!" is a file that nobody may read.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root may read every file")
	}
	root := t.TempDir()
	for name, text := range files {
		name, locked := strings.CutSuffix(name, "!")
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if locked {
			if err := os.Chmod(path, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func unreadParts(facts []core.Fact) []string {
	var out []string
	for _, u := range core.UnreadParts(facts) {
		out = append(out, u.Part)
	}
	return out
}

// Files of a host that KYUU may not read are named.
func TestLocalCollectorNamesFilesItMayNotRead(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release":                     "ID=ubuntu\n",
		"etc/passwd":                         "bob:x:1000:1000::/home/bob:/bin/bash\n",
		"etc/sudoers!":                       "bob ALL=(ALL) NOPASSWD: ALL\n",
		"etc/sudoers.d/bob!":                 "bob ALL=(ALL) NOPASSWD: ALL\n",
		"etc/nginx/nginx.conf!":              "http {}\n",
		"home/bob/.ssh/authorized_keys!":     "ssh-ed25519 AAAA bob\n",
		"opt/db/compose.yaml!":               "services: {}\n",
		"opt/db/package.json!":               "{}\n",
		"var/lib/dpkg/status!":               "Package: openssl\n",
		"network/firewall.txt!":              "Status: active\n",
		"data/coolify/applications/a/README": "",
	})
	closed := filepath.Join(root, "data", "coolify", "applications")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })

	want := []string{
		"packages: needs root (/var/lib/dpkg/status)",
		"firewall: needs root (/network/firewall.txt)",
		"sudoers: needs root (/etc/sudoers, /etc/sudoers.d/bob)",
		"accounts: needs root (/home/bob/.ssh/authorized_keys)",
		"proxy: needs root (/etc/nginx/nginx.conf)",
		"containers: needs root (/data/coolify/applications, /opt/db/compose.yaml)",
		"dependencies: needs root (/opt/db/package.json)",
	}
	reg := core.NewRegistry()
	if err := RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	for _, target := range []core.TargetConfig{
		{ID: "web-1", Type: core.TargetTypeLocal, LocalRoot: root},
		{ID: "web-1", Type: core.TargetTypeFixture, FixturePath: root},
	} {
		facts, err := CollectTarget(context.Background(), reg, target)
		if err != nil {
			t.Fatal(err)
		}
		if got := unreadParts(facts); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: not read:\n%s", target.Type, strings.Join(got, "\n"))
		}
		for _, f := range facts {
			if f.Kind == FactHostFirewall && f.Data["unread"] != true {
				t.Errorf("%s: %v", target.Type, f.Data)
			}
		}
	}
}

// A recorded host whose file KYUU may not read or parse is a failure, not an empty host.
func TestFixtureCollectorFailsOnFilesItCannotRead(t *testing.T) {
	outside := WithExternalView(context.Background(), core.ExternalViewConfig{Mode: core.ExternalViewShodanInternetDB})
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"snapshot":              {map[string]string{"host_snapshot.json!": "{}"}, "read host_snapshot.json"},
		"collector output":      {map[string]string{"collector_output.txt!": "x"}, "read collector_output.txt"},
		"outside view":          {map[string]string{"external_view.json!": "{}"}, "read external_view.json"},
		"broken outside view":   {map[string]string{"external_view.json": "{"}, "parse external_view.json"},
		"snapshot, not a file":  {map[string]string{"host_snapshot.json/x": ""}, "read host_snapshot.json"},
		"nothing, but a folder": {map[string]string{"notes/x": ""}, ""},
	} {
		_, err := NewFixtureCollector(nil).Collect(outside, core.TargetConfig{ID: "web-1", FixturePath: writeTree(t, tc.files)})
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Files next to a snapshot complete it. The ones that KYUU may not read are named too.
func TestFixtureCollectorNamesFilesItMayNotRead(t *testing.T) {
	for name, main := range map[string]string{
		"host_snapshot.json":   `{"os":{"id":"ubuntu"}}`,
		"collector_output.txt": "===KYUU_META===\nhost=web-1\ncollector=2\nos_id=ubuntu\n===KYUU_END===\n",
	} {
		root := writeTree(t, map[string]string{name: main, "srv/db/compose.yaml!": "services: {}\n"})
		facts, err := NewFixtureCollector(nil).Collect(context.Background(), core.TargetConfig{ID: "web-1", FixturePath: root})
		if err != nil {
			t.Fatal(err)
		}
		if got := unreadParts(facts); !reflect.DeepEqual(got, []string{"containers: needs root (/srv/db/compose.yaml)"}) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Every account of a host chooses names that the collector prints. One that passes for a marker replaces no section and
// hides none in silence.
func TestMarkersInTheOutput(t *testing.T) {
	const head = "===KYUU_META===\ncollector=3\nos_id=ubuntu\n===KYUU_SECTION:listening_sockets===\n" + liveSSOutput
	const tail = "===KYUU_SECTION:tunnels===\n===KYUU_END===\n\n"
	const twice, early = "===KYUU_SECTION:listening_sockets===\nNetid State\n", "===KYUU_END===\n"
	check := func(name string, facts []core.Fact, err error, want string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got := unreadParts(facts); strings.Join(got, "\n") != want || !slices.Equal(socketPorts(facts), []int{5432}) {
			t.Errorf("%s: not read %q, ports %v", name, got, socketPorts(facts))
		}
	}
	for forged, want := range map[string]string{
		"":    "",
		twice: "listening_sockets: printed more than once (the first one counts)",
		early: "rest of the output: stands after the end (===KYUU_END===)",
	} {
		facts, err := ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-1"}, head+forged+tail)
		check(fmt.Sprintf("%q", forged), facts, err, want)
	}

	useSystemCommands(t, map[string]string{"sh": "cat <<'OUT'\n" + head + twice + tail + "OUT\n", "lastlog": "", "rpm": ""})
	reg := core.NewRegistry()
	if err := RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	facts, err := CollectTarget(context.Background(), reg, core.TargetConfig{ID: "here", Type: core.TargetTypeLocal, LocalRoot: "/"})
	for i, f := range facts {
		if parts, ok := f.Data[core.HostMetaUnread].([]string); ok { // also the files of the computer that the test runs on
			facts[i].Data[core.HostMetaUnread] = slices.DeleteFunc(parts, func(p string) bool { return strings.Contains(p, "needs root") })
		}
	}
	check("on this host", facts, err, "listening_sockets: printed more than once (the first one counts)")
}

func TestCheckHostData(t *testing.T) {
	target := core.TargetConfig{ID: "web-1", Type: core.TargetTypeLocal, LocalRoot: "/srv/tree"}
	fact := func(kind string, data map[string]any) core.Fact {
		return core.NewFact("local", "web-1", kind, "web-1", data)
	}
	meta := fact(FactHostMeta, map[string]any{"os_id": ""})
	firewall := fact(FactHostFirewall, map[string]any{"known": false})
	outside := fact(FactExternalExposure, map[string]any{"open_tcp_ports": []int{22}})
	if err := CheckHostData(target, []core.Fact{meta, firewall, outside}); err == nil || !strings.Contains(err.Error(), "/srv/tree") {
		t.Errorf("nothing read: %v", err)
	}
	for name, extra := range map[string]core.Fact{
		"an operating system": fact(FactHostMeta, map[string]any{"os_id": "ubuntu"}),
		"an account":          fact(FactHostUser, map[string]any{"username": "bob"}),
		"a firewall":          fact(FactHostFirewall, map[string]any{"known": true}),
	} {
		if err := CheckHostData(target, []core.Fact{meta, firewall, extra}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A path in kyuu.yaml that does not exist is named, not passed over. The compose_paths of an SSH target are paths on
// the server.
func TestNoteMissingPaths(t *testing.T) {
	root := writeTree(t, map[string]string{"srv/app/go.mod": "module app\n", "srv/app/compose.yaml": "services: {}\n"})
	here, gone := filepath.Join(root, "srv", "app"), filepath.Join(root, "srv", "ap")
	for name, tc := range map[string]struct {
		target core.TargetConfig
		want   []string
	}{
		"right paths": {core.TargetConfig{
			Type: core.TargetTypeLocal, LocalRoot: root,
			RepoPaths: []string{here, "/srv/app", ""}, ComposePaths: []string{"/srv/app/compose.yaml"},
		}, nil},
		"wrong paths": {core.TargetConfig{
			Type: core.TargetTypeFixture, FixturePath: root,
			RepoPaths: []string{here, "/srv/ap"}, ComposePaths: []string{gone}, ProxyConfigPaths: []string{"/srv/ap/Caddyfile"},
		}, []string{
			"repo_paths: not found on the KYUU host (/srv/ap)",
			"compose_paths: not found on the KYUU host (" + gone + ")",
			"proxy_config_paths: not found on the KYUU host (/srv/ap/Caddyfile)",
		}},
		"SSH target": {core.TargetConfig{
			Type: core.TargetTypeSSH, Host: "192.0.2.10",
			RepoPaths: []string{here, gone}, ComposePaths: []string{gone}, ProxyConfigPaths: []string{gone},
		}, []string{"repo_paths: not found on the KYUU host (" + gone + ")", "proxy_config_paths: not found on the KYUU host (" + gone + ")"}},
	} {
		facts := []core.Fact{core.NewFact("local", "web-1", FactHostMeta, "web-1", map[string]any{"os_id": "ubuntu"})}
		hash := facts[0].ContentHash
		NoteMissingPaths(tc.target, facts)
		if got := unreadParts(facts); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %q", name, got)
		}
		if (facts[0].ContentHash == hash) != (tc.want == nil) {
			t.Errorf("%s: the hash does not follow the unread parts", name)
		}
	}
}
