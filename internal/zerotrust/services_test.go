package zerotrust_test

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/website"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// server is the output of the collector script on a server with some programs and containers.
type server struct {
	network    string
	sockets    []string
	services   []string
	containers []string
	docker     []string // further lines about containers: env, arg
	web        []website.WebServer
}

// program adds a process that listens. known holds what the script says about it: unit=, exe=, program=.
func (s *server) program(process, proto, bind string, port int, known string) *server {
	pid := 100 + len(s.sockets)
	s.sockets = append(s.sockets, fmt.Sprintf(`%s LISTEN 0 128 %s:%d 0.0.0.0:* users:(("%s",pid=%d,fd=6))`, proto, bind, port, process, pid))
	s.services = append(s.services, fmt.Sprintf("pid=%d %s", pid, known))
	return s
}

// container adds a container whose ports, inside:outside/protocol, Docker publishes on every address.
func (s *server) container(name, image string, ports ...string) *server {
	var bindings []string
	for _, p := range ports {
		inner, rest, _ := strings.Cut(p, ":")
		outer, proto, _ := strings.Cut(rest, "/")
		proto = cmp.Or(proto, "tcp")
		var port int
		_, _ = fmt.Sscan(outer, &port)
		s.program("docker-proxy", proto, "0.0.0.0", port, "unit=docker.service exe=/usr/bin/docker-proxy")
		bindings = append(bindings, fmt.Sprintf(`"%s/%s":[{"HostIp":"0.0.0.0","HostPort":"%s"}]`, inner, proto, outer))
	}
	s.containers = append(s.containers, fmt.Sprintf(`{"Engine":"docker","Id":"%064x","Name":"/%s","Config":{"User":"1000","Image":"%s"},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Ports":{%s},"Addresses":["172.17.0.%d",""]}}`,
		len(s.containers)+1, name, image, strings.Join(bindings, ","), len(s.containers)+2))
	return s
}

// swarm adds a service of the swarm that the server is a member of.
func (s *server) swarm(service string) *server {
	s.docker = append(s.docker, "swarm "+service)
	return s
}

// mount adds places in the last container where files of the host are.
func (s *server) mount(destinations ...string) *server {
	var mounts []string
	for _, d := range destinations {
		mounts = append(mounts, fmt.Sprintf(`{"Type":"bind","Source":"/srv/x","Destination":"%s"}`, d))
	}
	last := &s.containers[len(s.containers)-1]
	*last = strings.Replace(*last, `"Mounts":[]`, `"Mounts":[`+strings.Join(mounts, ",")+`]`, 1)
	return s
}

// set adds a line about the last container, such as "env NACOS_AUTH_ENABLE=true".
func (s *server) set(kind, value string) *server {
	s.docker = append(s.docker, fmt.Sprintf("%s %064x %s", kind, len(s.containers), value))
	return s
}

func (s *server) findings(t *testing.T) []core.Finding {
	t.Helper()
	lines := []string{"===KYUU_META===", "host=vm", "collector=2", "os_id=ubuntu", "os_version=24.04",
		"===KYUU_SECTION:listening_sockets===", "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
		`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))`}
	lines = append(lines, s.sockets...)
	lines = append(lines, "===KYUU_SECTION:services===", "init=systemd", "tools=sudo,nft,docker")
	lines = append(lines, s.services...)
	lines = append(lines, "===KYUU_SECTION:network===", s.network, "===KYUU_SECTION:containers===", "engine=docker running=1")
	lines = append(append(lines, s.containers...), s.docker...)
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "vm", Host: "203.0.113.10"}, strings.Join(append(lines, "===KYUU_END===", ""), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range s.web {
		facts = append(facts, core.NewFact("ssh", "vm", core.FactKindHostWebServer, w.Kind+w.Container, w.Data()))
	}
	return exposuresIn(t, facts)
}

func exposuresIn(t *testing.T, facts []core.Fact) []core.Finding {
	t.Helper()
	eval := core.NewEvalContext(facts, nil, time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC))
	var out []core.Finding
	for _, r := range zerotrust.DefaultRules() {
		if r.ID() != zerotrust.RuleZT02PublicDatabase && r.ID() != zerotrust.RuleZT02PublicManagementPanel && r.ID() != zerotrust.RuleZT02PrivateCache {
			continue
		}
		found, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, found...)
	}
	return remediation.AttachRemediations(nil, out, facts)
}

func titles(findings []core.Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, string(f.Severity)+" "+f.Title)
	}
	slices.Sort(out)
	return out
}

// Every service of the table that strangers have no business with is one finding, started by hand and in a container,
// and has a fix.
func TestEveryServiceIsReported(t *testing.T) {
	runtimes := map[string]string{"java": "java", "node": "MainThread", "python": "python3", "erlang": "beam.smp", "php": "php", "perl": "perl"}
	for _, svc := range core.Services {
		if svc.Kind == core.ServiceWeb || svc.Kind == core.ServiceSSH {
			continue
		}
		port := 34567
		if len(svc.Ports) > 0 {
			port = svc.Ports[0]
		}
		outside := port
		if svc.Kind == core.ServiceApp && port == 80 {
			outside = 8929
		}
		names := slices.DeleteFunc(append([]string{svc.Slug}, svc.Names...), func(n string) bool { return strings.HasSuffix(n, ".") })
		var servers []*server
		if port == outside {
			process := names[len(names)-1]
			servers = append(servers, new(server).program(process[:min(15, len(process))], "tcp", "0.0.0.0", port, "unit=none exe=/usr/local/bin/x"))
		}
		if runtime := runtimes[svc.Runtime]; runtime != "" && port == outside {
			servers = append(servers, new(server).program(runtime, "tcp", "0.0.0.0", port, "unit=session-3.scope exe=/usr/bin/"+runtime+" program=/srv/"+names[0]+".jar"))
		}
		image := svc.Slug
		if len(svc.Images) > 0 {
			image = svc.Images[0]
		}
		for _, ref := range []string{image, "registry.example.com/mirror/" + image + ":latest"} {
			servers = append(servers, new(server).container("one", ref, fmt.Sprintf("%d:%d", port, outside)))
		}
		for _, s := range servers {
			got := s.findings(t)
			if len(got) != 1 || got[0].Evidence["service"] != svc.Slug || got[0].Evidence["service_guess"] != nil {
				t.Errorf("%s: %v for %v %v", svc.Slug, titles(got), s.sockets, s.containers)
				continue
			}
			want := zerotrust.RuleZT02PublicManagementPanel
			if svc.Kind == core.ServiceDatabase || svc.Kind == core.ServiceStore || svc.Kind == core.ServiceFiles {
				want = zerotrust.RuleZT02PublicDatabase
			}
			if got[0].RuleID != want {
				t.Errorf("%s: rule %s, want %s", svc.Slug, got[0].RuleID, want)
			}
			if len(got[0].Remediation.Commands) == 0 {
				t.Errorf("%s: no commands: %+v", svc.Slug, got[0].Remediation.Before)
			}
		}
	}
}

func TestExposedServices(t *testing.T) {
	cloud := "[ip -o addr show]\n2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n[ip route show default]\ndefault via 10.0.0.1 dev eth0\n[login]\n10.0.0.5"
	for _, tc := range []struct {
		about string
		s     *server
		want  []string
	}{
		{"panels in containers", new(server).container("portainer", "portainer/portainer-ce:lts", "8000:8001", "9443:9443").
			container("coolify", "ghcr.io/coollabsio/coolify:4.0.0", "8080:8000").container("grafana", "grafana/grafana:11.0.0", "3000:3001"), []string{
			"HIGH Coolify 8000 open to the internet", "HIGH Grafana 3001 open to the internet", "HIGH Portainer 9443, 8001 open to the internet",
		}},
		{"two containers with the same service", new(server).container("cache", "redis:7", "6379:6379").container("queue", "redis:7", "6379:6380"), []string{
			"CRITICAL Redis 6379 open to the internet", "CRITICAL Redis 6380 open to the internet",
		}},
		{"a password for the database", new(server).container("cache", "redis:7", "6379:6379").set("arg", "--requirepass"), []string{"HIGH Redis 6379 open to the internet"}},
		{"a version with a login of its own", new(server).container("a", "elasticsearch:7.17.9", "9200:9200").container("b", "elasticsearch:8.15.0", "9200:9201"), []string{
			"CRITICAL Elasticsearch 9200 open to the internet", "HIGH Elasticsearch 9201 open to the internet",
		}},
		{"the login turned off", new(server).container("es", "elasticsearch:8.15.0", "9200:9200").set("env", "xpack.security.enabled=false"), []string{"CRITICAL Elasticsearch 9200 open to the internet"}},
		{"a notebook without a token", new(server).container("lab", "quay.io/jupyter/scipy-notebook", "8888:8888").set("arg", "--ServerApp.token="), []string{"CRITICAL Jupyter 8888 open to the internet · no auth"}},
		{"several ports of one program", new(server).program("beam.smp", "tcp", "0.0.0.0", 25672, "unit=rabbitmq-server.service exe=/usr/lib/erlang/bin/beam.smp").
			program("beam.smp", "tcp", "0.0.0.0", 15672, "unit=rabbitmq-server.service exe=/usr/lib/erlang/bin/beam.smp").program("beam.smp", "tcp", "0.0.0.0", 5672, "unit=rabbitmq-server.service exe=/usr/lib/erlang/bin/beam.smp"), []string{
			"HIGH RabbitMQ 15672, 5672, 25672 open to the internet",
		}},
		{"other ports than usual", new(server).program("php-fpm8.3", "tcp", "0.0.0.0", 9074, "").program("headless_shell", "tcp", "0.0.0.0", 9333, "").program("nginx-ui", "tcp", "0.0.0.0", 9001, ""), []string{
			"CRITICAL Chrome DevTools 9333 open to the internet · no auth", "CRITICAL PHP-FPM 9074 open to the internet · no auth", "HIGH Nginx UI 9001 open to the internet",
		}},
		{"PHP and Nginx UI from their images", new(server).container("fpm", "php:8.3-fpm", "9000:9074").container("ui", "uozi/nginx-ui:latest", "80:8080", "443:8443"), []string{
			"CRITICAL PHP-FPM 9074 open to the internet · no auth", "HIGH Nginx UI 8080 open to the internet",
		}},
		{"over TCP and UDP", new(server).program("memcached", "tcp", "0.0.0.0", 11211, "").program("memcached", "udp", "0.0.0.0", 11211, ""), []string{"CRITICAL Memcached 11211 open to the internet"}},
		{"DNS, over TLS and QUIC too", new(server).container("dns", "adguard/adguardhome", "53:53", "53:53/udp", "853:853/tcp", "853:853/udp", "3000:3000"), []string{"MEDIUM AdGuard Home 53, 853, 3000 open to the internet"}},
		{"the Docker API", new(server).program("dockerd", "tcp", "0.0.0.0", 2375, "unit=docker.service exe=/usr/bin/dockerd"), []string{"CRITICAL Docker API 2375 open to the internet · no auth"}},
		{"the Docker API with certificates", new(server).program("dockerd", "tcp", "0.0.0.0", 2376, "unit=docker.service exe=/usr/bin/dockerd"), []string{"HIGH Docker API 2376 open to the internet"}},
		// Docker itself can hold the published ports of its swarm.
		{"a shop and a database in a swarm", new(server).program("dockerd", "tcp", "*", 7946, "unit=docker.service exe=/usr/bin/dockerd").
			program("dockerd", "tcp", "*", 8080, "unit=docker.service exe=/usr/bin/dockerd").program("dockerd", "tcp", "*", 3307, "unit=docker.service exe=/usr/bin/dockerd").
			swarm("shop example/shop:1 *:8080->3000/tcp").swarm("db mysql:8 *:3307->3306/tcp"), []string{"HIGH MySQL 3307 open to the internet"}},
		{"a swarm whose services are not visible", new(server).program("dockerd", "tcp", "*", 7946, "").program("dockerd", "tcp", "*", 8080, ""), nil},
		{"the Docker API on a port of its own", new(server).program("dockerd", "tcp", "0.0.0.0", 12375, "unit=docker.service exe=/usr/bin/dockerd"), []string{"CRITICAL Docker API 12375 open to the internet · no auth"}},
		{"only the number of the port", new(server).container("search", "example/search", "9200:9200"), []string{"CRITICAL Port 9200 open to the internet · looks like Elasticsearch"}},
		{"BT Panel and the page for its databases", new(server).program("BT-Panel", "tcp", "0.0.0.0", 23456, "unit=bt.service exe=/www/server/panel/pyenv/bin/python3.7").
			program("nginx", "tcp", "0.0.0.0", 888, "unit=bt.service exe=/www/server/nginx/sbin/nginx").program("nginx", "tcp", "0.0.0.0", 80, "unit=bt.service exe=/www/server/nginx/sbin/nginx"), []string{
			"HIGH BT Panel 23456 open to the internet", "HIGH Port 888 open to the internet · looks like phpMyAdmin",
		}},
		{"on the private address of a cloud server", (&server{network: cloud}).program("redis-server", "tcp", "10.0.0.5", 6379, ""), []string{"CRITICAL Redis 6379 open to the internet"}},

		{"pages for everybody", new(server).program("nginx", "tcp", "0.0.0.0", 80, "").program("caddy", "tcp", "0.0.0.0", 443, "").program("traefik", "tcp", "0.0.0.0", 8080, "").
			program("node", "tcp", "0.0.0.0", 3000, "exe=/usr/bin/node program=/srv/shop/server.js").container("shop", "example/shop:1", "3000:3001").container("site", "wordpress:6", "80:8080"), nil},
		{"a website on the ports of websites", new(server).container("git", "gitlab/gitlab-ce:17.0.0", "80:80", "443:443", "22:2222"), nil},
		{"websites next to Nginx UI", new(server).container("ui", "uozi/nginx-ui:latest", "80:80", "443:443"), nil},
		{"a website in the image of PHP", new(server).container("shop", "php:8.3-apache", "80:8080"), nil},
		{"the part of a service that is for everybody", new(server).container("files", "minio/minio", "9000:9000").container("proxy", "jc21/nginx-proxy-manager", "80:80", "443:443").
			program("qbittorrent-nox", "tcp", "0.0.0.0", 41234, "").program("qbittorrent-nox", "udp", "0.0.0.0", 41234, "").program("frps", "tcp", "0.0.0.0", 6000, ""), nil},
		{"figures about a database", new(server).container("metrics", "oliver006/redis_exporter", "9121:9121").program("postgres_export", "tcp", "0.0.0.0", 9187, ""), []string{
			"MEDIUM Prometheus exporter 9121 open to the internet", "MEDIUM Prometheus exporter 9187 open to the internet",
		}},
		{"on the server only", new(server).program("redis-server", "tcp", "127.0.0.1", 6379, "").program("1panel-core", "tcp", "127.0.0.1", 34567, ""), nil},
		{"in a private network", new(server).program("redis-server", "tcp", "10.0.0.5", 6379, ""), nil},
		{"a cache in a private network", new(server).program("memcached", "tcp", "10.0.0.5", 11211, ""), []string{"MEDIUM Memcached 11211 listening on 10.0.0.5"}},
		{"a cache for the host", new(server).program("memcached", "tcp", "127.0.0.1", 11211, ""), nil},
		{"a cache for containers", (&server{network: "[ip -o addr show]\n5: br-1c2d    inet 172.18.0.1/16 brd 172.18.255.255 scope global br-1c2d"}).program("memcached", "tcp", "172.18.0.1", 11211, ""), nil},
		{"a cache with a password", new(server).container("cache", "memcached:1.6", "11211:11211").set("arg", "--enable-sasl"), []string{"HIGH Memcached 11211 open to the internet"}},
	} {
		if got := titles(tc.s.findings(t)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.about, got, tc.want)
		}
	}
}

// That a database has no login is said only when nothing that its container got can be one. The severity does not depend
// on it: without a sign of a login, the audit takes it that there is none.
func TestLoginsOfContainers(t *testing.T) {
	redis := func() *server { return new(server).container("cache", "redis:7", "6379:6379") }
	one := func(image string, port int) *server {
		return new(server).container("one", image, fmt.Sprintf("%d:%d", port, port))
	}
	for _, tc := range []struct {
		about string
		s     *server
		want  string
	}{
		{"nothing", redis(), "CRITICAL false"},
		{"its data and the time zone", redis().mount("/data", "/etc/localtime"), "CRITICAL false"},
		{"variables that have nothing to do with it", redis().set("env", "TZ=").set("env", "REDIS_VERSION"), "CRITICAL false"},
		{"the settings directory of the official image", redis().mount("/usr/local/etc/redis"), "CRITICAL <nil>"},
		{"a settings file next to the data", redis().mount("/data").set("arg", "..."), "CRITICAL <nil>"},
		{"a settings file in the data", redis().mount("/data/redis.conf"), "CRITICAL <nil>"},
		{"an account of its own", redis().set("arg", "--user"), "CRITICAL <nil>"},
		{"a password", redis().set("arg", "--requirepass"), "HIGH true"},
		{"arguments in a variable", one("redis/redis-stack-server:7.4.0-v1", 6379).set("env", "REDIS_ARGS"), "CRITICAL <nil>"},
		{"no password, said openly", one("bitnami/redis:7.4", 6379).set("env", "ALLOW_EMPTY_PASSWORD=yes"), "CRITICAL false"},
		{"MongoDB without", one("mongo:7", 27017).mount("/data/db", "/data/configdb"), "CRITICAL false"},
		{"a command for a shell", one("mongo:7", 27017).set("arg", "-c"), "CRITICAL <nil>"},
		{"a login in a command for a shell", one("mongo:7", 27017).set("arg", "-c").set("arg", "--auth"), "HIGH true"},
		{"Memcached without", one("memcached:1.6", 11211), "CRITICAL false"},
		{"Memcached with", one("memcached:1.6", 11211).set("arg", "-S"), "HIGH true"},
		{"Kafka", one("apache/kafka:3.8.0", 9092).set("env", "KAFKA_SASL_ENABLED_MECHANISMS"), "CRITICAL <nil>"},
		{"ZooKeeper", one("zookeeper:3.9", 2181).set("env", "ZOO_CFG_EXTRA"), "CRITICAL <nil>"},
		{"Cassandra", one("cassandra:5", 9042).set("env", "CASSANDRA_AUTHENTICATOR"), "CRITICAL <nil>"},
		{"Solr", one("solr:9", 8983).set("env", "SOLR_AUTH_TYPE"), "CRITICAL <nil>"},
		{"a program whose logins are not in the table", one("solr:9", 8983), "CRITICAL <nil>"},
		{"accounts in the data", one("quay.io/coreos/etcd:v3.5.0", 2379).mount("/etcd-data"), "CRITICAL <nil>"},
		{"before it asked for one", one("elasticsearch:7.17.9", 9200).set("env", "ES_JAVA_OPTS"), "CRITICAL false"},
		{"since it asks for one", one("elasticsearch:8.15.0", 9200), "HIGH true"},
		{"a version that nobody knows", one("nacos/nacos-server", 8848), "HIGH <nil>"},
		{"in a swarm", new(server).program("docker-proxy", "tcp", "*", 6379, "").swarm("cache redis:7 *:6379->6379/tcp"), "CRITICAL <nil>"},
	} {
		var got []string
		for _, f := range tc.s.findings(t) {
			got = append(got, fmt.Sprint(f.Severity, " ", f.Evidence["auth_enabled"]))
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: got %q, want %q", tc.about, got, tc.want)
		}
	}
}

// A Docker proxy reports the containers apart from the sockets the collector read.
func TestContainersOfADockerProxy(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "vm"}, `===KYUU_META===
host=vm
collector=2
===KYUU_SECTION:listening_sockets===
Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 0.0.0.0:8443 0.0.0.0:* users:(("docker-proxy",pid=9,fd=6))
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	facts = append(facts, core.NewFact("docker_proxy", "vm", "container.runtime", "panel", map[string]any{
		"name": "panel", "image": "portainer/portainer-ce:lts", "ports": []string{"0.0.0.0:8443->9443/tcp"},
	}))
	if got := titles(exposuresIn(t, facts)); !reflect.DeepEqual(got, []string{"HIGH Portainer 8443 open to the internet"}) {
		t.Errorf("%q", got)
	}
}
