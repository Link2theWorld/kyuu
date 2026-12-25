package collectors_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"text/template"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// testdata/live holds collector output of three systems on which the same ports were tried from
// another host: 22 and 6379 answered; 6380 (published on 127.0.0.1) and 9000 (refused by ufw or
// firewalld) did not. 6379 and 6390 are containers, published past the firewall by Docker.
func parseLive(t *testing.T, name string) []core.Fact {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "live", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: name}, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

func factsOf(facts []core.Fact, kind string) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, f := range facts {
		if f.Kind == kind {
			out[f.Key] = f.Data
		}
	}
	return out
}

func TestLiveHostPorts(t *testing.T) {
	type port struct {
		open      bool
		container string
		unit      string
	}
	for name, want := range map[string]map[string]port{
		"ubuntu-24.04": {
			"tcp:0.0.0.0:22": {true, "", "ssh.service"}, "tcp:0.0.0.0:6379": {true, "cache", "docker.service"},
			"tcp:0.0.0.0:6390": {true, "app-db-1", "docker.service"}, "tcp:127.0.0.1:6380": {false, "cache-local", "docker.service"},
			"tcp:0.0.0.0:9000": {false, "", ""},
		},
		"debian-12": {
			"tcp:0.0.0.0:22": {true, "", "ssh.service"}, "tcp:0.0.0.0:6379": {true, "cache", "docker.service"},
			"tcp:127.0.0.1:6380": {false, "cache-local", "docker.service"}, "tcp:0.0.0.0:9000": {false, "", ""},
		},
		"rocky-9": {
			"tcp:0.0.0.0:22": {true, "", "sshd.service"}, "tcp:0.0.0.0:6379": {true, "cache", "docker.service"},
			"tcp:127.0.0.1:6380": {false, "cache-local", "docker.service"}, "tcp:0.0.0.0:9000": {false, "", ""},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]port{}
			for _, s := range factsOf(parseLive(t, name), collectors.FactHostSocket) {
				key := fmt.Sprintf("%s:%s:%v", s["proto"], s["bind_address"], s["port"])
				if _, listed := want[key]; !listed {
					continue
				}
				str := func(k string) string { v, _ := s[k].(string); return v }
				got[key] = port{s["firewall_allowed"] == true, str("container"), str("unit")}
				if str("container") != "" && (str("service") != "redis" || str("version") != "") {
					t.Errorf("%s: service %q version %q, want the service of the image and no host package", key, str("service"), str("version"))
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestLiveHostFacts(t *testing.T) {
	ubuntu := parseLive(t, "ubuntu-24.04")
	for name, manager := range map[string]string{"ubuntu-24.04": "ufw", "debian-12": "ufw", "rocky-9": "firewalld"} {
		facts := parseLive(t, name)
		if fw := factsOf(facts, collectors.FactHostFirewall)[name]; fw["manager"] != manager || fw["known"] != true || fw["unread"] != false {
			t.Errorf("%s: firewall %v", name, fw)
		}
		sshd := factsOf(facts, collectors.FactHostSSHD)[name]
		if sshd["password_auth"] != true || sshd["pubkey_auth"] != true || sshd["include_dir"] != true || fmt.Sprint(sshd["ports"]) != "[22]" {
			t.Errorf("%s: sshd %v", name, sshd)
		}
		meta := factsOf(facts, collectors.FactHostMeta)[name]
		if meta["collector_version"] != "2" || meta[core.HostMetaUnread] != nil {
			t.Errorf("%s: meta %v", name, meta)
		}
		if svc := factsOf(facts, collectors.FactHostServices)[name]; svc["init"] != "systemd" {
			t.Errorf("%s: services %v", name, svc)
		}
	}

	containers := factsOf(ubuntu, collectors.FactContainerRuntime)
	db := containers["app-db-1"]
	if db["compose_service"] != "db" || db["compose_dir"] != "/opt/app" || db["privileged"] != true || db["running_as_root"] != false {
		t.Errorf("app-db-1: %v", db)
	}
	if lines := db["compose_lines"].([]string); len(lines) != 9 || lines[0] != "/opt/app/compose.yml:1:services:" ||
		lines[8] != "/opt/app/compose.yml:10:    privileged: true" {
		t.Errorf("compose lines: %q", lines)
	}
	if len(containers) != 3 || len(factsOf(ubuntu, core.FactKindContainerInventory)) != 1 {
		t.Errorf("containers: %v", containers)
	}
	for _, name := range []string{"ubuntu-24.04", "debian-12", "rocky-9"} {
		raw, _ := os.ReadFile(filepath.Join("testdata", "live", name+".txt"))
		if strings.Contains(string(raw), "secret-value") {
			t.Errorf("%s: a container password is in the collector output", name)
		}
	}
	users := factsOf(ubuntu, collectors.FactHostUser)
	if ops := users["ops"]; ops["has_password"] != false || ops["nopasswd"] != true {
		t.Errorf("ops: %v", ops)
	}
}

// What a fix has to leave to a container, and the variables it would lose.
func TestLiveContainerRights(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"}, `===KYUU_META===
host=h
collector=2
===KYUU_SECTION:containers===
engine=docker running=2
confines docker
{"Engine":"docker","Id":"a1","Name":"/gw","Config":{"User":"","Image":"docker.litellm.ai/berriai/litellm:main-stable"},"HostConfig":{"Privileged":true,"NetworkMode":"gw_default","PidMode":"host","CapAdd":["CAP_SYS_ADMIN"]},"Mounts":[{"Type":"bind","Source":"/etc","Destination":"/host/etc","RW":false},{"Type":"bind","Source":"/root","Destination":"/r","RW":true},{"Type":"volume","Source":"/var/lib/docker/volumes/x/_data","Destination":"/data","RW":true}]}
{"Engine":"docker","Id":"b2","Name":"/own","Config":{"User":"","Image":"example.com/own-litellm:1"}}
litellm b2 none
service b2 own.service /etc/containers/systemd/own.container
uid a1 0
uid b2 1000
opt b2 unconfined
user b2 1000 1000 own
user b2 33 33,1000 www
uses a1 /dev/ttyUSB0
uses a1 net:wg0
litellm a1 none
env a1 OPENAI_API_KEY
label a1 com.docker.compose.project=gw
label a1 com.docker.compose.service=gw
label a1 com.docker.compose.project.working_dir=/srv/gw
label a1 com.docker.compose.project.config_files=/srv/gw/compose.yml
label a1 com.docker.compose.project.environment_file=prod.env
compose|/srv/gw/compose.yml|1||services:
compose|/srv/gw/compose.yml|2|db|  db:
compose|/srv/gw/compose.yml|9|gw|  gw:
unset|/srv/gw/compose.yml|gw|OPENAI_API_KEY
unset|/srv/gw/compose.yml|gw|TAG
unset|/srv/gw/compose.yml|db|PORT
unset|/srv/gw/compose.yml||SUFFIX
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	gw := factsOf(facts, collectors.FactContainerRuntime)["gw"]
	for key, want := range map[string]string{
		"uses":                  "[/dev/ttyUSB0 net:wg0]",
		"sensitive_host_mounts": "[/etc /root]",
		"read_only_mounts":      "[/etc]",
		"writable_mounts":       "[/root]",
		"mount_points":          "[/data /host/etc /r]", // in order, which Docker does not keep,
		"pid_mode":              "host",
		"confined":              "true",
		"compose_env_files":     "[prod.env]",
		"compose_lines":         "[/srv/gw/compose.yml:1:services: /srv/gw/compose.yml:9:  gw:]",
		"compose_unset":         "[OPENAI_API_KEY TAG SUFFIX]", // PORT belongs to another service
		"ai_config":             "map[MASTER_KEY:none]",
	} {
		if got := fmt.Sprint(gw[key]); got != want {
			t.Errorf("%s: got %s, want %s", key, got, want)
		}
	}
	if own := factsOf(facts, collectors.FactContainerRuntime)["own"]; own["service_unit"] != "own.service" || own["service_file"] != "/etc/containers/systemd/own.container" || fmt.Sprint(own["uids"]) != "[1000 33]" || own["confined"] != nil {
		t.Errorf("own: %v", own)
	}
}

// LiteLLM takes the key of its settings file, and without one that of its environment.
func TestLiveKeyOfLiteLLM(t *testing.T) {
	for _, tc := range []struct{ lines, key, file string }{
		{"litellm a1 none /app/config.yaml", "none", ""},
		{"env a1 LITELLM_MASTER_KEY\nlitellm a1 none /app/config.yaml", "set", ""},
		{"env a1 LITELLM_MASTER_KEY=default\nlitellm a1 env /app/config.yaml", "default", ""},
		{"env a1 LITELLM_MASTER_KEY=default\nlitellm a1 set /app/config.yaml", "set", ""},
		{"env a1 LITELLM_MASTER_KEY\nlitellm a1 default /app/config.yaml", "default_in_file", "/srv/gw/config.yaml"},
		{"litellm a1 default /app/more/config.yaml", "default_in_file", "/etc/more/config.yaml"},
		{"litellm a1 default /home/config.yaml", "default_in_file", ""}, // a file of the image
		{"env a1 LITELLM_MASTER_KEY=default\nlitellm a1 unread /app/config.yaml", "default", ""},
		{"env a1 LITELLM_MASTER_KEY\nlitellm a1 unread", "unread", ""},
		{"litellm a1 unread", "unread", ""},
	} {
		facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"}, `===KYUU_META===
host=h
collector=2
===KYUU_SECTION:containers===
engine=docker running=1
{"Engine":"docker","Id":"a1","Name":"/gw","Config":{"User":"","Image":"docker.litellm.ai/berriai/litellm:main-stable"},"Mounts":[{"Type":"bind","Source":"/srv/gw/config.yaml","Destination":"/app/config.yaml"},{"Type":"bind","Source":"/etc/more","Destination":"/app/more"}]}
`+tc.lines+"\n===KYUU_END===\n")
		if err != nil {
			t.Fatal(err)
		}
		gw := factsOf(facts, collectors.FactContainerRuntime)["gw"]
		file, _ := gw["ai_settings_file"].(string)
		if got := fmt.Sprint(gw["ai_config"]); got != "map[MASTER_KEY:"+tc.key+"]" || file != tc.file {
			t.Errorf("%s: %s %q", tc.lines, got, file)
		}
	}
}

// Podman puts a format into {{range .}}, and knows the field by the name ID that is Id in its JSON. Docker takes both.
func TestContainerFormatsWorkInPodman(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "kyuu-readonly-collect.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var container struct {
		ID, Name string
		Args     []string
		Config   struct {
			User, Image string
			Env         []string
			Labels      map[string]string
		}
		HostConfig struct {
			Privileged, AutoRemove       bool
			NetworkMode, PidMode, CapAdd string
			SecurityOpt                  []string
			RestartPolicy                struct{ Name string }
		}
		Mounts          []string
		NetworkSettings struct {
			Ports    []string
			Networks map[string]struct{ IPAddress string }
		}
	}
	container.ID, container.Args = "a1", []string{"--port"}
	container.Config.Env, container.Config.Labels = []string{"TZ=UTC"}, map[string]string{"app": "shop"}
	container.NetworkSettings.Networks = map[string]struct{ IPAddress string }{"shop": {"172.18.0.2"}}
	var out strings.Builder
	for _, format := range regexp.MustCompile(`(?m)^    ct_(?:main|more)='(.*)'$`).FindAllSubmatch(script, -1) {
		inspect, err := template.New("inspect").Funcs(template.FuncMap{"json": func(v any) (string, error) {
			raw, err := json.Marshal(v)
			return string(raw), err
		}}).Parse("{{range .}}" + string(format[1]) + "{{end}}")
		if err == nil {
			err = inspect.Execute(&out, []any{container})
		}
		if err != nil {
			t.Error(err)
		}
	}
	for _, want := range []string{`"Id":"a1"`, `"Addresses":["172.18.0.2",""]`, "env a1 TZ=UTC\n", "label a1 app=shop\n", "arg a1 \"--port\"\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
}

// What the collector could not read is listed on host.meta, and a port behind a packet filter that was
// not read counts as reachable.
func TestLiveUnreadSections(t *testing.T) {
	raw := `===KYUU_META===
host=h
collector=2
os_id=ubuntu
os_version=24.04
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511          0.0.0.0:6379      0.0.0.0:*     users:(("redis-server",pid=70,fd=6))
===KYUU_SECTION:firewall===
unread|ufw status verbose|ERROR: You need to be root to run this script
unread|nft list ruleset|Operation not permitted (you must be root)
===KYUU_SECTION:sshd===
unread|sshd -T|needs root
===KYUU_END===
`
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	unread := core.UnreadParts(facts)
	want := []core.UnreadPart{
		{TargetID: "h", Part: "firewall: needs root (ufw status verbose, nft list ruleset)"},
		{TargetID: "h", Part: "sshd: needs root (sshd -T)"},
	}
	if !reflect.DeepEqual(unread, want) {
		t.Errorf("unread %q", unread)
	}
	for _, s := range factsOf(facts, collectors.FactHostSocket) {
		if s["firewall_allowed"] != true {
			t.Errorf("socket %v", s)
		}
	}
	if fw := factsOf(facts, collectors.FactHostFirewall)["h"]; fw["unread"] != true || fw["known"] != false {
		t.Errorf("firewall %v", fw)
	}
}

func TestFirewallNamesTheTablesOfTheFixes(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"}, `===KYUU_META===
host=h
os_id=debian
collector=2
===KYUU_SECTION:firewall===
[nft list ruleset]
table inet kyuu_block_198_51_100_7_4444_tcp {
	chain output {
		type filter hook output priority mangle; policy accept;
		ip daddr 198.51.100.7 tcp dport 4444 reject with tcp reset
	}
}
table ip nat {
}
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	if fw := factsOf(facts, collectors.FactHostFirewall)["h"]; fmt.Sprint(fw["kyuu_tables"]) != "[kyuu_block_198_51_100_7_4444_tcp]" {
		t.Errorf("firewall %v", fw)
	}
}

// The database keeps a fact whose hash stays the same, so the hash has to cover all of it.
func TestHashOfHostMetaCoversTheRunningSystem(t *testing.T) {
	hash := func(sshd string) string {
		facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"},
			"===KYUU_META===\nhost=h\nos_id=ubuntu\nos_version=24.04\ncollector=2\n===KYUU_SECTION:sshd===\n"+sshd+"\n===KYUU_END===\n")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range facts {
			if f.Kind == collectors.FactHostMeta {
				return f.ContentHash
			}
		}
		return ""
	}
	if broken, repaired := hash("unread|sshd -T|/etc/ssh/sshd_config: line 3: Bad configuration option: X"), hash("port 22"); broken == repaired {
		t.Error("a part that could not be read leaves the hash as it is")
	}
}

// A host without an init system that the collector knows differs from one whose services were not read.
func TestServicesOfAHostWithoutAnInitSystem(t *testing.T) {
	for section, want := range map[string]int{
		"":                                      0,
		"===KYUU_SECTION:services===\n":         0,
		"===KYUU_SECTION:services===\ntools=\n": 1,
	} {
		facts, err := collectors.ParseSSHOutput("ssh", core.TargetConfig{ID: "h"}, "===KYUU_META===\nhost=h\ncollector=2\n"+section+"===KYUU_END===\n")
		if got := factsOf(facts, collectors.FactHostServices); err != nil || len(got) != want {
			t.Errorf("%q: %v %v, want %d", section, got, err, want)
		}
	}
}

// The script installed by an earlier release does not print every section.
func TestOldCollectorOnTheHost(t *testing.T) {
	old := "===KYUU_META===\nhost=h\nos_id=ubuntu\nos_version=24.04\n===KYUU_SECTION:passwd===\nroot:x:0:0:root:/root:/bin/bash\n===KYUU_END===\n"
	services := strings.Replace(old, "host=h\n", "host=h\ncollector=2\n", 1)
	files := strings.Replace(services, "===KYUU_END===", "===KYUU_SECTION:app_files===\n===KYUU_END===", 1)
	for name, tc := range map[string]struct {
		raw   string
		want  string
		files bool
	}{
		"before services":          {old, "passwords and keys in files, web servers, services, containers and sshd settings, running kernel", true},
		"before application files": {services, "passwords and keys in files, web servers, running kernel", true},
		"before the kernel":        {files, "running kernel", false},
		"current script":           {strings.Replace(files, "collector=2\n", "collector=3\nkernel=6.8.0-45-generic\n", 1), "", false},
	} {
		facts, err := collectors.ParseSSHOutput("ssh", core.TargetConfig{ID: "h"}, tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, u := range core.UnreadParts(facts) {
			part, why, _ := strings.Cut(u.Part, ": ")
			if why != "the collector installed on the host is older, run kyuu-target-init.sh again" {
				t.Errorf("%s: %s", name, u.Part)
			}
			got = append(got, part)
		}
		if names := strings.Join(got, ", "); names != tc.want || slices.ContainsFunc(facts, core.FilesUncollected) != tc.files {
			t.Errorf("%s: %q, want %q", name, names, tc.want)
		}
	}
}

// Cloud providers translate the public address of a server to the private one of its first interface, so that a service
// on the private address is on the internet.
func TestTranslatedPublicAddress(t *testing.T) {
	private := "[ip -o addr show]\n1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n3: eth1    inet 10.9.0.5/24 brd 10.9.0.255 scope global eth1\n" +
		"[ip route show default]\ndefault via 10.0.0.1 dev eth0\n"
	public := strings.Replace(private, "inet 10.0.0.5/24 brd 10.0.0.255", "inet 203.0.113.10/24 brd 203.0.113.255", 1)
	for name, tc := range map[string]struct {
		target  core.TargetConfig
		network string
		want    []int // the ports of private addresses that strangers reach under another one
	}{
		"logged in to an address the host does not have": {core.TargetConfig{Host: "203.0.113.10"}, private + "[login]\n10.0.0.5\n", []int{443, 6379}},
		"logged in to a name from a public address":      {core.TargetConfig{Host: "vm.example.com"}, private + "[login]\n10.0.0.5\n[established]\n10.0.0.5:22 198.51.100.7\n", []int{443, 6379}},
		"audited on the server, public address known":    {core.TargetConfig{PublicIP: "203.0.113.10"}, private, []int{443, 6379}},
		"two interfaces with a public address each":      {core.TargetConfig{Host: "203.0.113.10"}, private + "[login]\n10.0.0.5\n[established]\n10.9.0.5:5432 198.51.100.8\n", []int{443, 6379, 5432}},

		// The router of a home or an office forwards single ports.
		"a visitor of one port":                       {core.TargetConfig{Host: "10.0.0.5"}, private + "[login]\n10.0.0.5\n[established]\n10.0.0.5:22 10.0.0.9\n10.0.0.5:443 198.51.100.7\n", []int{443}},
		"a visitor of the port for the login":         {core.TargetConfig{Host: "10.0.0.5"}, private + "[login]\n10.0.0.5\n[established]\n10.0.0.5:22 10.0.0.9\n10.0.0.5:22 198.51.100.7\n", nil},
		"audited on the server by somebody logged in": {core.TargetConfig{}, private + "[established]\n10.0.0.5:22 198.51.100.7\n", nil},

		"logged in from the private network":                {core.TargetConfig{Host: "10.0.0.5"}, private + "[login]\n10.0.0.5\n[established]\n10.0.0.5:22 10.0.0.9\n", nil},
		"audited on the server, nothing known":              {core.TargetConfig{}, private, nil},
		"the host connects to others itself":                {core.TargetConfig{}, private + "[established]\n10.0.0.5:40022 198.51.100.7\n", nil},
		"only the port for the login is forwarded":          {core.TargetConfig{Host: "203.0.113.10", SSHPort: 20122}, private + "[login]\n10.0.0.5\n[established]\n10.0.0.5:22 198.51.100.7\n", nil},
		"the interface has the public address":              {core.TargetConfig{Host: "203.0.113.10", PublicIP: "203.0.113.10"}, public + "[login]\n203.0.113.10\n[established]\n203.0.113.10:22 198.51.100.7\n", nil},
		"through a tunnel to a host with a private address": {core.TargetConfig{Host: "100.64.0.5"}, private + "[login]\n100.64.0.5\n[established]\n100.64.0.5:22 100.64.0.9\n", nil},
	} {
		tc.target.ID = "h"
		raw := `===KYUU_META===
host=h
collector=2
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511          0.0.0.0:22        0.0.0.0:*     users:(("sshd",pid=10,fd=3))
tcp   LISTEN 0      511         10.0.0.5:6379      0.0.0.0:*     users:(("redis-server",pid=70,fd=6))
tcp   LISTEN 0      511         10.0.0.5:443       0.0.0.0:*     users:(("nginx",pid=72,fd=6))
tcp   LISTEN 0      511         10.9.0.5:5432      0.0.0.0:*     users:(("postgres",pid=71,fd=6))
===KYUU_SECTION:network===
` + tc.network + "===KYUU_END===\n"
		facts, err := collectors.ParseCollectorOutput("ssh", tc.target, raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range factsOf(facts, collectors.FactHostSocket) {
			bind := s["bind_address"].(string)
			want := slices.Contains(tc.want, s["port"].(int))
			if got := s["behind_nat"] == true; got != want {
				t.Errorf("%s: %s:%v behind_nat = %v, want %v", name, bind, s["port"], got, want)
			}
			if got := core.SocketAddress(s); want && got != "0.0.0.0" || !want && got != bind {
				t.Errorf("%s: strangers find %s:%v at %s", name, bind, s["port"], got)
			}
		}
	}
}

// The script prints only the options it knows, and values only of the variables it knows. These are the ones that say
// whether a service asks for a login.
func TestScriptPrintsSettingsOfServices(t *testing.T) {
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "kyuu-readonly-collect.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(string(script), `split("ENABLE_SIGNUP `)
	if !ok {
		t.Fatal("the list of variables is not in the script")
	}
	list, _, _ = strings.Cut(list, `"`)
	printed := append(strings.Fields(list), "NEO4J_AUTH")
	_, list, ok = strings.Cut(string(script), `split("--requirepass `)
	if !ok {
		t.Fatal("the list of options is not in the script")
	}
	list, _, _ = strings.Cut(list, `"`)
	unused := append(strings.Fields(list), "--requirepass")
	options := slices.Clone(unused)
	for _, s := range core.Services {
		for _, setting := range slices.Concat(s.LoginSettings, s.OpenSettings) {
			name, _, valued := strings.Cut(setting, "=")
			switch option := strings.HasPrefix(name, "-"); {
			case option && !slices.Contains(options, name):
				t.Errorf("%s: the script does not print %s", s.Slug, name)
			case option:
				unused = slices.DeleteFunc(unused, func(o string) bool { return o == name })
			case valued && !slices.Contains(printed, name):
				t.Errorf("%s: the script does not print the value of %s", s.Slug, name)
			}
		}
	}
	if len(unused) > 0 {
		t.Errorf("no service has these options: %v", unused)
	}
}

// Every member of a swarm answers on the published ports of all its services. Older versions of Docker hold the ports
// themselves, newer ones through docker-proxy, and no container shows them.
func TestPortsOfASwarm(t *testing.T) {
	for _, process := range []string{"dockerd", "docker-proxy"} {
		facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-01"}, `===KYUU_META===
host=web-01
collector=2
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096               *:2377            *:*     users:(("dockerd",pid=65,fd=25))
tcp   LISTEN 0      4096               *:7946            *:*     users:(("dockerd",pid=65,fd=30))
tcp   LISTEN 0      4096               *:8080            *:*     users:(("`+process+`",pid=65,fd=42))
tcp   LISTEN 0      4096               *:3307            *:*     users:(("`+process+`",pid=65,fd=43))
tcp   LISTEN 0      4096               *:9200            *:*     users:(("`+process+`",pid=65,fd=44))
===KYUU_SECTION:containers===
engine=docker running=1
swarm shop example/shop:1 *:8080->3000/tcp, *:8443-8444->443-444/tcp

swarm db mysql:8 *:3307->3306/tcp
{"Engine":"docker","Id":"bb2ee64d80a1","Name":"/shop.1.kvvxd31hqx41d9v7kq0fbfp1v","Config":{"Image":"example/shop:1@sha256:25a0"},"HostConfig":{"NetworkMode":"default"},"Mounts":[],"NetworkSettings":{"Ports":{"3000/tcp":null}}}
===KYUU_END===
`)
		if err != nil {
			t.Fatal(err)
		}
		got := map[any]string{}
		for _, s := range factsOf(facts, collectors.FactHostSocket) {
			got[s["port"]] = fmt.Sprint(s["process"], " ", s["service"], " ", s["service_guess"], " ", s["container"], " ", s["container_port"], " ", s["published"])
		}
		want := map[any]string{
			2377: "dockerd docker-api <nil> <nil> <nil> <nil>",
			7946: "dockerd docker-api <nil> <nil> <nil> <nil>",
			8080: "docker-proxy  <nil> shop.1.kvvxd31hqx41d9v7kq0fbfp1v 3000 true",
			8443: "  <nil> shop.1.kvvxd31hqx41d9v7kq0fbfp1v 443 true", // Docker without docker-proxy forwards in the kernel
			8444: "  <nil> shop.1.kvvxd31hqx41d9v7kq0fbfp1v 444 true",
			3307: "docker-proxy mysql <nil> db 3306 true",
			9200: "docker-proxy elasticsearch true <nil> <nil> true",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", process, got, want)
		}
	}
}

// The containers of a user without root rights have a program in front that takes the connections, and ufw filters them
// like those of every other program.
func TestPortsOfRootlessContainers(t *testing.T) {
	for _, process := range []string{"rootlessport", "pasta.avx2", "slirp4netns", "rootlesskit"} {
		facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-01"}, `===KYUU_META===
host=web-01
collector=3
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096               *:5433            *:*     users:(("`+process+`",pid=65,fd=4))
tcp   LISTEN 0      4096               *:8080            *:*     users:(("`+process+`",pid=66,fd=4))
===KYUU_SECTION:firewall===
[ufw status verbose]
Status: active
Default: deny (incoming), allow (outgoing), deny (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
8080/tcp                   ALLOW IN    Anywhere
===KYUU_SECTION:network===
[established]
203.0.113.10:5433 198.51.100.9
===KYUU_SECTION:containers===
engine=podman running=1
{"Engine":"podman","Id":"a1","Name":"db","Config":{"Image":"postgres:16"},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5433"}]}}}
{"Engine":"podman","Id":"a2","Name":"pages","Config":{"Image":"nginx:1"},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}}}
clients a1 5432 10.0.2.100
===KYUU_END===
`)
		if err != nil {
			t.Fatal(err)
		}
		got := map[any]string{}
		for _, s := range factsOf(facts, collectors.FactHostSocket) {
			got[s["port"]] = fmt.Sprint(s["service"], " ", s["container"], " ", s["container_port"], " ", s["firewall_allowed"], " ", s["firewall_specs"], " ", s["published"], " ", s["clients"], " ", s["clients_read"])
		}
		want := map[any]string{
			5433: "postgresql db 5432 false <nil> <nil> [198.51.100.9 via 203.0.113.10] true",
			8080: "nginx pages 80 true [ufw allow 8080/tcp] <nil> <nil> true",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", process, got, want)
		}
	}
}

// Who uses a port is told by the connections of the host, or by those of the container that the kernel passes them on to.
// Where neither shows it, the audit says so: over UDP, in a swarm, and with a collector that did not look.
func TestClientsOfPorts(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-01"}, `===KYUU_META===
host=web-01
collector=3
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096         0.0.0.0:6379      0.0.0.0:*     users:(("docker-proxy",pid=65,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:3306      0.0.0.0:*     users:(("docker-proxy",pid=66,fd=4))
tcp   LISTEN 0      4096               *:9000            *:*     users:(("dockerd",pid=67,fd=42))
tcp   LISTEN 0      4096               *:5432            *:*     users:(("postgres",pid=68,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:9200      0.0.0.0:*     users:(("java",pid=69,fd=4))
udp   UNCONN 0      0            0.0.0.0:53        0.0.0.0:*     users:(("AdGuardHome",pid=70,fd=4))
===KYUU_SECTION:network===
[ip -o addr show]
2: eth0    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
[established]
203.0.113.10:5432 198.51.100.7
[2001:db8::10]:6379 [2001:db8::9]
===KYUU_SECTION:containers===
engine=docker running=1
swarm files minio/minio *:9000->9000/tcp
{"Engine":"docker","Id":"a1","Name":"/cache","Config":{"Image":"redis:7"},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Ports":{"6379/tcp":[{"HostIp":"0.0.0.0","HostPort":"6379"}]}}}
{"Engine":"docker","Id":"a2","Name":"/db","Config":{"Image":"mysql:8"},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Ports":{"3306/tcp":[{"HostIp":"0.0.0.0","HostPort":"3306"}]}}}
{"Engine":"docker","Id":"a3","Name":"/files.1.kvvxd31hqx41d9v7kq0fbfp1v","Config":{"Image":"minio/minio"},"HostConfig":{"NetworkMode":"default"},"Mounts":[],"NetworkSettings":{"Ports":{"9000/tcp":null}}}
{"Engine":"docker","Id":"a4","Name":"/mongo","Config":{"Image":"mongo:7"},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Ports":{"27017/tcp":[{"HostIp":"0.0.0.0","HostPort":"27018"}]}}}
clients a1 6379 198.51.100.9 172.17.0.1 172.17.0.3 0000:0000:0000:0000:0000:FFFF:C633:640B
clients a3 9000 10.0.0.2
clients a4 27017
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[any]string{}
	for _, s := range factsOf(facts, collectors.FactHostSocket) {
		clients, _ := s["clients"].([]string)
		got[s["port"]] = fmt.Sprint(s["clients_read"], " ", strings.Join(clients, ", "))
	}
	want := map[any]string{
		6379:  "true 2001:db8::9 via 2001:db8::10, 198.51.100.9, 172.17.0.3, 198.51.100.11",
		3306:  "<nil> ", // the container did not say
		9000:  "<nil> ", // the swarm puts an address of its own in place of the visitor
		27018: "true ",
		5432:  "true 198.51.100.7 via 203.0.113.10",
		9200:  "true ",
		53:    "<nil> ",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%v\nwant\n%v", got, want)
	}

	// A host without ss tells nothing about connections.
	facts, err = collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-01"}, "===KYUU_META===\nhost=web-01\ncollector=3\n===KYUU_SECTION:listening_sockets===\n"+
		"Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name\ntcp 0 0 0.0.0.0:6379 0.0.0.0:* LISTEN 70/redis-server\n===KYUU_SECTION:network===\n===KYUU_END===\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range factsOf(facts, collectors.FactHostSocket) {
		if s["clients_read"] != nil {
			t.Errorf("without ss: %v", s)
		}
	}
}

// A port that a container engine holds for a container nobody could list is named. Podman shows the containers of a user
// to that user alone.
func TestPortsOfUnseenContainers(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-01"}, `===KYUU_META===
host=web-01
collector=2
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096               *:8080            *:*     users:(("rootlessport",pid=65,fd=42))
tcp   LISTEN 0      4096         0.0.0.0:3000      0.0.0.0:*     users:(("docker-proxy",pid=66,fd=4))
tcp   LISTEN 0      4096            [::]:3000         [::]:*     users:(("docker-proxy",pid=67,fd=4))
udp   UNCONN 0      0            0.0.0.0:5353      0.0.0.0:*     users:(("pasta.avx2",pid=68,fd=4))
tcp   LISTEN 0      4096       127.0.0.1:5000      0.0.0.0:*     users:(("docker-proxy",pid=69,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:9000      0.0.0.0:*     users:(("docker-proxy",pid=70,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:2049      0.0.0.0:*
===KYUU_SECTION:containers===
engine=docker running=1
{"Engine":"docker","Id":"bb2ee64d80a1","Name":"/files","Config":{"Image":"minio/minio"},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Ports":{"9000/tcp":[{"HostIp":"0.0.0.0","HostPort":"9000"}]}}}
engine=podman running=0
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []core.UnreadPart{{TargetID: "web-01", Part: "container ports: the containers behind them are not visible (8080/tcp, 3000/tcp, 5353/udp)"}}
	if got := core.UnreadParts(facts); !reflect.DeepEqual(got, want) {
		t.Errorf("unread %q, want %q", got, want)
	}
}

// A collector of an older version sends the status of ufw and nothing of the kernel. Docker publishes past ufw.
func TestPublishedPortWithTheStatusOfUFWOnly(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-01"}, `===KYUU_META===
host=web-01
os_id=ubuntu
os_version=24.04
===KYUU_SECTION:listening_sockets===
tcp   LISTEN 0      4096         0.0.0.0:6379       0.0.0.0:*    users:(("docker-proxy",pid=2210,fd=4))
tcp   LISTEN 0      511          0.0.0.0:6380       0.0.0.0:*    users:(("redis-server",pid=811,fd=6))
===KYUU_SECTION:firewall===
Status: active
Default: deny (incoming), allow (outgoing), deny (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	open := map[any]any{}
	for _, s := range factsOf(facts, collectors.FactHostSocket) {
		open[s["process"]] = s["firewall_allowed"]
	}
	if want := map[any]any{"docker-proxy": true, "redis-server": false}; !reflect.DeepEqual(open, want) {
		t.Errorf("firewall_allowed %v, want %v", open, want)
	}
}
