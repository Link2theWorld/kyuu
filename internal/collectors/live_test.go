package collectors_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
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
{"Engine":"docker","Id":"a1","Name":"/gw","Config":{"User":"","Image":"docker.litellm.ai/berriai/litellm:main-stable"},"HostConfig":{"Privileged":true,"NetworkMode":"gw_default","CapAdd":["CAP_SYS_ADMIN"]},"Mounts":[{"Type":"bind","Source":"/etc","Destination":"/host/etc","RW":false},{"Type":"bind","Source":"/root","Destination":"/r","RW":true}]}
{"Engine":"docker","Id":"b2","Name":"/own","Config":{"User":"","Image":"example.com/own-litellm:1"}}
litellm b2 none
service b2 own.service /etc/containers/systemd/own.container
uid a1 0
uses a1 /dev/ttyUSB0
uses a1 net:wg0
litellm a1 none
env a1 OPENAI_API_KEY
env a1 AZURE_API_KEY=
label a1 com.docker.compose.project=gw
label a1 com.docker.compose.service=gw
label a1 com.docker.compose.project.working_dir=/srv/gw
label a1 com.docker.compose.project.config_files=/srv/gw/compose.yml
label a1 com.docker.compose.project.environment_file=prod.env
compose|/srv/gw/compose.yml|1||services:
compose|/srv/gw/compose.yml|2|db|  db:
compose|/srv/gw/compose.yml|9|gw|  gw:
unset|/srv/gw/compose.yml|gw|OPENAI_API_KEY|OPENAI_API_KEY
unset|/srv/gw/compose.yml|gw|AZURE_API_KEY|AZURE_API_KEY
unset|/srv/gw/compose.yml|gw|TAG|
unset|/srv/gw/compose.yml|db|PORT|
unset|/srv/gw/compose.yml||SUFFIX|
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
		"compose_env_files":     "[prod.env]",
		"compose_lines":         "[/srv/gw/compose.yml:1:services: /srv/gw/compose.yml:9:  gw:]",
		// AZURE_API_KEY is empty in the container too, and PORT belongs to another service.
		"compose_unset": "[OPENAI_API_KEY TAG SUFFIX]",
		"ai_config":     "map[MASTER_KEY:none]",
	} {
		if got := fmt.Sprint(gw[key]); got != want {
			t.Errorf("%s: got %s, want %s", key, got, want)
		}
	}
	if own := factsOf(facts, collectors.FactContainerRuntime)["own"]; own["service_unit"] != "own.service" || own["service_file"] != "/etc/containers/systemd/own.container" {
		t.Errorf("own: %v", own)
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
			Privileged          bool
			NetworkMode, CapAdd string
			RestartPolicy       struct{ Name string }
		}
		Mounts          []string
		NetworkSettings struct{ Ports []string }
	}
	container.ID, container.Args = "a1", []string{"--port"}
	container.Config.Env, container.Config.Labels = []string{"TZ=UTC"}, map[string]string{"app": "shop"}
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
	for _, want := range []string{`"Id":"a1"`, "env a1 TZ=UTC\n", "label a1 app=shop\n", "arg a1 --port\n"} {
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
	for name, tc := range map[string]struct {
		raw  string
		want int
	}{
		"older script":   {old, 1},
		"current script": {strings.Replace(old, "host=h\n", "host=h\ncollector=2\n", 1), 0},
	} {
		facts, err := collectors.ParseSSHOutput("ssh", core.TargetConfig{ID: "h"}, tc.raw)
		if got := core.UnreadParts(facts); err != nil || len(got) != tc.want {
			t.Errorf("%s: %v %v", name, got, err)
		}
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
