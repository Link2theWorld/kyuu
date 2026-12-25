package core

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestServicesAreToldApart(t *testing.T) {
	names, images := map[string]string{}, map[string]string{}
	claim := func(owners map[string]string, what, slug string) {
		if what != strings.ToLower(what) && !strings.HasSuffix(what, ".") {
			t.Errorf("%s: %q has capitals, and names are compared in lower case", slug, what)
		}
		if other := owners[what]; other != "" && other != slug {
			t.Errorf("%q belongs to %s and to %s", what, other, slug)
		}
		owners[what] = slug
	}
	guessed := map[string]Service{}
	for _, s := range Services {
		if s.Slug == "" || s.Display == "" || s.Kind == "" {
			t.Errorf("%+v lacks a slug, a name or a kind", s)
		}
		for _, n := range append([]string{s.Slug}, s.Names...) {
			claim(names, n, s.Slug)
			if len(n) > commLength && !strings.HasSuffix(n, ".") {
				claim(names, n[:commLength], s.Slug)
			}
		}
		for _, n := range append([]string{s.Slug}, s.Images...) {
			claim(images, n, s.Slug)
		}
		for _, p := range append(slices.Clone(s.UDP), s.Public...) {
			if slices.Contains(s.Public, p) == slices.Contains(s.Ports, p) {
				t.Errorf("%s: port %d is for its owner and for strangers, or for nobody", s.Slug, p)
			}
		}
		for _, p := range s.Ports {
			if slices.Contains(commonPorts, p) {
				continue
			}
			// The first service with a port gives a guess its name, so the others with the port have to be of its kind.
			key := fmt.Sprint(p, " ", s.Runtime)
			if first, ok := guessed[key]; ok && first.Kind != s.Kind {
				t.Errorf("port %d can be %s or %s, which are of different kinds: list it in commonPorts", p, first.Slug, s.Slug)
			} else if !ok {
				guessed[key] = s
			}
		}
	}
}

// processOf is what the kernel calls the process of a runtime.
var processOf = map[string]string{"java": "java", "node": "MainThread", "python": "python3", "erlang": "beam.smp", "php": "php8.3", "perl": "perl"}

func TestEveryServiceIsRecognised(t *testing.T) {
	for _, s := range Services {
		is := func(how string, l Listener) {
			t.Helper()
			if got, guess, ok := FindService(l); !ok || guess || got.Slug != s.Slug {
				t.Errorf("%s by its %s (%+v) = %q, guess %v", s.Slug, how, l, got.Slug, guess)
			}
		}
		for _, n := range append([]string{s.Slug}, s.Names...) {
			if strings.HasSuffix(n, ".") {
				is("class", Listener{Process: "java", Exe: "/usr/lib/jvm/java-17/bin/java", Program: n + "Main"})
				continue
			}
			is("process", Listener{Process: n[:min(len(n), commLength)]})
			is("package", Listener{Process: "server", Package: n})
			if s.Kind != ServiceControl {
				is("unit", Listener{Process: "server", Unit: n + ".service"})
				is("unit with an instance", Listener{Process: "server", Unit: n + "@one.service"})
			}
			if process := processOf[s.Runtime]; process != "" {
				is("unit", Listener{Process: process, Unit: n + ".service"})
				is("file", Listener{Process: process, Program: "/opt/app/" + n + "-2.4.1.jar"})
				is("directory", Listener{Process: process, Program: "/srv/" + n + "/server.js"})
				is("home", Listener{Process: process, Program: "/home/ops/" + n + "/server.js"})
				is("own runtime", Listener{Process: process, Exe: "/usr/share/" + n + "/bin/" + process})
			}
		}
		for _, n := range append([]string{s.Slug}, s.Images...) {
			for _, image := range []string{n, "docker.io/" + n + ":latest", "registry.example.com:5000/mirror/" + n + "@sha256:0123"} {
				is("image", Listener{Process: "docker-proxy", Unit: "docker.service", Image: image})
			}
		}
	}
}

func TestFindService(t *testing.T) {
	for _, tc := range []struct {
		about string
		l     Listener
		want  string // "" for none, "?" in front of a guess
	}{
		{"a script the panel starts itself with", Listener{Process: "BT-Panel", Exe: "/www/server/panel/pyenv/bin/python3.7", Unit: "bt.service", Port: 23456}, "bt-panel"},
		{"1Panel 2", Listener{Process: "1panel-core", Unit: "1panel-core.service", Port: 34567}, "1panel"},
		{"the name of the kernel ends after 15 characters", Listener{Process: "clickhouse-serv", Port: 9000}, "clickhouse"},
		{"Elasticsearch brings its own Java", Listener{Process: "java", Exe: "/usr/share/elasticsearch/jdk/bin/java", Port: 9200}, "elasticsearch"},
		{"Kibana brings its own Node.js", Listener{Process: "MainThread", Exe: "/usr/share/kibana/node/glibc-217/bin/node", Port: 5601}, "kibana"},
		{"Kafka started by hand", Listener{Process: "java", Exe: "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", Program: "kafka.Kafka", Port: 9092}, "kafka"},
		{"an archive with a version", Listener{Process: "java", Program: "xxl-job-admin-2.4.1-SNAPSHOT.jar", Port: 8080}, "xxl-job"},
		{"PHP with its version", Listener{Process: "php-fpm8.2", Port: 9000}, "php-fpm"},
		{"an image with its version in the name", Listener{Process: "docker-proxy", Image: "docker.m.daocloud.io/sonatype/nexus3:3.70.0", Port: 8081}, "nexus"},
		{"the socket of systemd", Listener{Process: "cockpit", Unit: "cockpit.service", Port: 9090}, "cockpit"},
		{"RabbitMQ says it only in its unit", Listener{Process: "beam.smp", Exe: "/usr/lib/erlang/erts-14.2/bin/beam.smp", Unit: "rabbitmq-server.service", Port: 5672}, "rabbitmq"},
		{"a folder shared with Python", Listener{Process: "python3", Exe: "/usr/bin/python3.12", Unit: "session-3.scope", Program: "http.server", Port: 8000}, "python-http-server"},
		{"a script in the directory of a user", Listener{Process: "node", Program: "/home/ops/uptime-kuma/server/server.js", Port: 3001}, "uptime-kuma"},

		{"no process known", Listener{Port: 3306}, "?mysql"},
		{"an image nobody knows, by the port inside", Listener{Process: "docker-proxy", Image: "example/db-with-plugins", Port: 5432}, "?postgresql"},
		{"Java on the port of Elasticsearch", Listener{Process: "java", Exe: "/usr/lib/jvm/java-17/bin/java", Port: 9200}, "?elasticsearch"},
		{"the port of a Java program", Listener{Process: "java", Port: 5005}, "?jdwp"},
		{"a relative of Redis", Listener{Process: "pika", Port: 6379}, "?redis"},
		{"over UDP only what answers there", Listener{Proto: "udp", Port: 161}, "?snmpd"},
		{"the page BT Panel opens with its web server", Listener{Process: "nginx", Port: 888}, "?phpmyadmin"},

		{"no guess about a common port", Listener{Port: 8080}, ""},
		{"nor against the runtime", Listener{Process: "python3", Port: 5432}, ""},
		{"nor about a program with a name", Listener{Process: "shop", Port: 9200}, ""},
		{"MySQL does not answer over UDP", Listener{Proto: "udp", Port: 3306}, ""},
		{"a web server in front of Elasticsearch", Listener{Process: "nginx", Port: 9200}, "nginx"},
		{"a user who is called like a service", Listener{Process: "node", Exe: "/home/jenkins/.nvm/versions/node/v22/bin/node", Port: 8080}, ""},
		{"PHP with a web server, in the image of PHP", Listener{Process: "docker-proxy", Image: "php:8.3-apache", Port: 80}, ""},
		{"the web server next to Nginx UI", Listener{Process: "nginx", Image: "uozi/nginx-ui:latest", Port: 8081}, "nginx"},
		{"the unit of the engine says nothing about a container", Listener{Process: "docker-proxy", Unit: "docker.service", Image: "example/shop", Port: 8080}, ""},
		{"an own program in Java", Listener{Process: "java", Program: "/srv/shop-1.0.jar", Unit: "shop.service", Port: 8080}, ""},
		{"an own program that Jenkins started", Listener{Process: "java", Program: "/srv/shop-1.0.jar", Unit: "jenkins.service", Port: 8080}, ""},
		{"an own program under Supervisor", Listener{Process: "shop", Unit: "supervisor.service", Port: 8080}, ""},
		{"an own program in a directory for Docker", Listener{Process: "node", Program: "/opt/docker/shop/redis.js", Port: 8080}, ""},
	} {
		got, guess, ok := FindService(tc.l)
		name := got.Slug
		if guess {
			name = "?" + name
		}
		if name != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %+v = %q, want %q", tc.about, tc.l, name, tc.want)
		}
	}
}

func TestServiceInName(t *testing.T) {
	for name, want := range map[string]string{
		"redis-public": "redis", "n8n-postgres": "postgresql", "prod-mongo-express": "mongo-express", "acme_mysql_1": "mysql",
		"k8s-dashboard": "kubernetes-dashboard", "nginx/1.24.0 (Ubuntu)": "nginx", "Docker/27.3.1 (linux)": "docker-api", "MiniServ/2.105": "webmin",
		"prod-mongo": "mongodb", "mysql8-0": "mysql", "nfs4": "nfs",
		"db.example.com": "", "shop": "", "": "",
		// The names of some processes are words that mean something else in the name of a service.
		"lms-web": "", "lms": "", "sui-node": "", "weed-shop": "", "service-registry": "",
	} {
		if svc, _ := ServiceInName(name); svc.Slug != want {
			t.Errorf("%q: %q, want %q", name, svc.Slug, want)
		}
	}
}

func TestServiceLogin(t *testing.T) {
	for _, tc := range []struct {
		slug, version string
		settings      []string
		asks, known   bool
		risk          RiskLevel
	}{
		{"redis", "7.2", nil, false, false, RiskCritical},
		{"redis", "7.2", []string{"--requirepass"}, true, true, RiskHigh},
		{"postgresql", "16", nil, true, false, RiskHigh},
		{"postgresql", "16", []string{"POSTGRES_PASSWORD", "POSTGRES_HOST_AUTH_METHOD", "POSTGRES_HOST_AUTH_METHOD=trust"}, false, true, RiskCritical},
		{"postgresql", "16", []string{"POSTGRES_HOST_AUTH_METHOD", "POSTGRES_HOST_AUTH_METHOD=md5"}, true, false, RiskHigh},
		{"mysql", "8.4", []string{"MYSQL_ALLOW_EMPTY_PASSWORD", "MYSQL_ALLOW_EMPTY_PASSWORD=yes"}, false, true, RiskCritical},
		{"mysql", "8.4", []string{"MYSQL_ROOT_PASSWORD", "MYSQL_ALLOW_EMPTY_PASSWORD=yes"}, true, true, RiskHigh},
		{"mysql", "8.4", []string{"MYSQL_ALLOW_EMPTY_PASSWORD", "MYSQL_ALLOW_EMPTY_PASSWORD=no"}, true, false, RiskHigh},
		{"mongodb", "7", []string{"MONGO_INITDB_ROOT_USERNAME"}, true, true, RiskHigh},
		{"elasticsearch", "7.17.9", nil, false, false, RiskCritical},
		{"elasticsearch", "8.11.0", nil, true, false, RiskHigh},
		{"elasticsearch", "8.11.0", []string{"xpack.security.enabled=false"}, false, true, RiskCritical},
		{"nacos", "v3.0.1", nil, true, false, RiskHigh},
		{"nacos", "latest", nil, true, false, RiskHigh},
		{"nacos", "v2.3.2", []string{"NACOS_AUTH_ENABLE=true"}, true, true, RiskHigh},
		{"memcached", "latest", nil, false, false, RiskCritical},
		{"docker-api", "", nil, false, false, RiskCritical},
		{"1panel", "", nil, true, false, RiskHigh},
		{"node-exporter", "", nil, false, false, RiskMedium},
		{"home-assistant", "", nil, true, false, RiskMedium},
		{"ollama", "", nil, false, false, RiskHigh},
		{"litellm", "", nil, true, false, RiskCritical},
	} {
		s, _ := ServiceNamed(tc.slug)
		asks, known := s.LoginFrom(tc.settings)
		if !known {
			asks = s.AsksLogin(tc.version)
		}
		if risk := s.Risk(asks, known); asks != tc.asks || known != tc.known || risk != tc.risk {
			t.Errorf("%s %s %v: asks %v, known %v, risk %s, want %v, %v, %s", tc.slug, tc.version, tc.settings, asks, known, risk, tc.asks, tc.known, tc.risk)
		}
	}
}

func TestServicePortsForOwner(t *testing.T) {
	for _, tc := range []struct {
		slug, proto   string
		port, outside int
		want          bool
	}{
		{"nginx", "tcp", 8080, 8080, false},
		{"minio", "tcp", 9000, 9000, false},
		{"minio", "tcp", 9001, 19001, true},
		{"nginx-proxy-manager", "tcp", 443, 443, false},
		{"nginx-proxy-manager", "tcp", 81, 8181, true},
		{"frps", "tcp", 6000, 6000, false},
		{"gitlab", "tcp", 80, 80, false},
		{"gitlab", "tcp", 80, 8929, true},
		{"grafana", "tcp", 3000, 80, true},
		{"docker-api", "tcp", 2377, 2377, false}, // members of a swarm have a certificate
		{"memcached", "udp", 11211, 11211, true},
		{"mysql", "udp", 40000, 40000, false},
		{"php-fpm", "tcp", 9074, 9074, true},
		{"headless-shell", "tcp", 9333, 9333, true},
		{"nginxwebui", "tcp", 8088, 8088, true},
		{"nginx-ui", "tcp", 80, 8080, true},
		{"nginx-ui", "tcp", 80, 80, false}, // where the sites of its owner are
	} {
		s, _ := ServiceNamed(tc.slug)
		if got := s.ForOwner(tc.proto, tc.port, tc.outside); got != tc.want {
			t.Errorf("%s %d/%s, outside %d: %v, want %v", tc.slug, tc.port, tc.proto, tc.outside, got, tc.want)
		}
	}
}

// The page of a service can be the only way its owner gets into the server, and closing its port without a way back
// would lock him out.
func TestPagesThatGetIntoTheServer(t *testing.T) {
	// These have no page, or one on which nobody types a command.
	without := words("docker-api kubernetes portainer-agent x-ui s-ui scrapyd airflow flink spark hadoop ray comfyui aria2 supervisor selenium " +
		"headless-shell php-fpm node-inspector jdwp x11")
	others := words("nginx-ui filebrowser dozzle zabbix lucky-panel home-assistant") // run commands besides their work
	for _, s := range Services {
		want := (s.Kind == ServiceControl || s.Kind == ServiceDesktop) && !slices.Contains(without, s.Slug) || slices.Contains(others, s.Slug)
		if s.Shell != want {
			t.Errorf("%s: Shell is %v, want %v", s.Slug, s.Shell, want)
		}
	}
}
