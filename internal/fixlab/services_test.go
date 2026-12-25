//go:build fixlab

package fixlab

import (
	"fmt"
	"slices"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// A question for the address of www.example.com, and the answer 192.0.2.1.
const (
	dnsQuestion = `\1\2\1\0\0\1\0\0\0\0\0\0\3www\7example\3com\0\0\1\0\1`
	dnsAnswer   = `od -An -tx1 | tr -d " \n" | grep -q c0000201`
)

var (
	onePanel   = service{port: 23456, rule: "zt02.public_management_panel", ask: web("http", 23456, "/", "1Panel"), panel: true}
	btPanel    = service{port: 8888, rule: "zt02.public_management_panel", ask: web("http", 8888, "/", "BT-Panel"), panel: true}
	phpMyAdmin = service{port: 8080, rule: "zt02.public_management_panel", ask: web("http", 8080, "/", "phpMyAdmin on db")}
	dockerAPI  = service{port: 2375, rule: "zt02.public_management_panel", ask: web("http", 2375, "/version", "ApiVersion")}
	proxyPage  = service{port: 81, rule: "zt02.public_management_panel", ask: web("http", 81, "/", "Nginx Proxy Manager")}
	minio      = service{port: 9001, rule: "zt02.public_management_panel", ask: web("http", 9001, "/", "MinIO Console")}
	adGuard    = service{port: 53, rule: "zt02.public_management_panel", also: []int{853, 3000},
		ask: `timeout 5 bash -c 'exec 3<> "/dev/tcp/$0/$1"; printf "\0\41` + dnsQuestion + `" >&3; head -c 51 <&3 | ` + dnsAnswer + `' "$HOST" "${PORT:-53}"`,
		udp: `timeout 5 bash -c 'exec 3<> "/dev/udp/$0/53"; printf "` + dnsQuestion + `" >&3; head -c 49 <&3 | ` + dnsAnswer + `' "$HOST"`}
	memcached = service{port: 11211, rule: "zt02.public_database",
		ask: `timeout 5 bash -c 'exec 3<> "/dev/tcp/$0/11211"; printf "stats\r\nquit\r\n" >&3; grep -aq "STAT version" <&3' "$HOST"`,
		udp: `timeout 5 bash -c 'exec 3<> "/dev/udp/$0/11211"; printf "\0\1\0\0\0\1\0\0stats\r\n" >&3; head -c 200 <&3 | grep -aq "STAT version"' "$HOST"`}
)

func init() {
	port(setup{name: "1panel-ufw", about: "1Panel (stand-in), its port opened in ufw by its installer", skip: noUFW, variant: "ufw", private: true},
		onePanel, ufw("allow OpenSSH", "allow 23456/tcp"), onePanelProgram)
	port(setup{name: "1panel-firewalld", about: "1Panel (stand-in), its port opened in firewalld by its installer", skip: noFirewalld, variant: "firewalld", private: true},
		onePanel, firewalld("--zone=public --add-port=23456/tcp"), onePanelProgram)
	port(setup{name: "bt-panel", about: "BT Panel (stand-in), no firewall", variant: "nft"}, btPanel, btPanelProgram)
	port(setup{name: "phpmyadmin-docker", about: "phpMyAdmin next to a database in Docker Compose (stand-ins), no firewall", variant: "nft", private: true},
		phpMyAdmin, phpMyAdminCompose)
	port(setup{name: "docker-api", about: "Docker API on port 2375, no firewall", variant: "nft"}, dockerAPI, dockerOverTCP)
	port(setup{name: "minio-docker", about: "MinIO in Docker (stand-in), its storage port stays open", variant: "nft", works: staysOpen(9000, "a picture")}, minio, minioContainer)
	port(setup{name: "nginx-proxy-manager-docker", about: "Nginx Proxy Manager in Docker (stand-in), its sites stay open", variant: "nft", private: true, works: staysOpen(80, "a site")},
		proxyPage, proxyManagerContainer)
	port(setup{name: "adguardhome-docker", about: "AdGuard Home in Docker, no firewall", variant: "nft", private: true, before: warnsAboutDNS,
		leaves: []string{"^file srv/adguard/work/"}}, // it writes down who asked for what
		adGuard, adGuardContainer)
	port(setup{name: "memcached-open", about: "Memcached package over TCP and UDP, no firewall", variant: "nft", private: true}, memcached, memcachedPackage)
	port(setup{name: "memcached-ufw", about: "Memcached package over TCP and UDP, ufw allow 11211", skip: noUFW, variant: "ufw", private: true},
		memcached, memcachedPackage, ufw("allow OpenSSH", "allow 11211"))
	port(setup{name: "redis-cloud", about: "Redis package on the private address of a cloud server", variant: "nft", cloud: true}, redis, redisOnPrivateAddress)
	newContainer := []string{`^container cache\.1\.`} // a swarm makes one with every start of the host
	port(setup{name: "redis-swarm-ufw", about: "Redis as a service of a Docker swarm, ufw without a rule for it", skip: noUFW, variant: "nft", leaves: newContainer},
		redis, ufw("allow OpenSSH"), redisInSwarm)
	port(setup{name: "redis-swarm-firewalld", about: "Redis as a service of a Docker swarm, firewalld without a rule for it", skip: noFirewalld, variant: "nft", leaves: newContainer},
		redis, firewalld(), redisInSwarm)
}

// onePanelProgram is a program with the name, the place and the unit that the installer of 1Panel gives it.
func onePanelProgram(h *host) {
	h.root(`
		install "$(readlink -f "$(command -v python3)")" /usr/local/bin/1panel-core
		install -d /opt/1panel && echo 1Panel > /opt/1panel/index.html
		printf '[Unit]\nDescription=1Panel\nAfter=network-online.target\n[Service]\nWorkingDirectory=/opt/1panel\nExecStart=/usr/local/bin/1panel-core -m http.server 23456\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' \
			> /etc/systemd/system/1panel-core.service
		systemctl enable -q --now 1panel-core`)
}

// btPanelProgram is a script with the name, the place and the unit of BT Panel, which is written in Python too.
func btPanelProgram(h *host) {
	h.root(`
		install -d /www/server/panel && cat > /www/server/panel/BT-Panel <<'END'
#!/usr/bin/python3
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"BT-Panel\n")

class Server(ThreadingMixIn, HTTPServer):
    pass

Server(("0.0.0.0", 8888), Page).serve_forever()
END
		chmod 700 /www/server/panel/BT-Panel
		printf '[Unit]\nAfter=network-online.target\n[Service]\nExecStart=/www/server/panel/BT-Panel\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' \
			> /etc/systemd/system/bt.service
		systemctl enable -q --now bt`)
}

// nginxAs gives an image with nginx the names of others, which are large or no longer to be had.
func nginxAs(h *host, names ...string) {
	const image = "nginx:1-alpine"
	h.root("systemctl enable -q --now docker")
	h.load("docker", image)
	for _, n := range names {
		h.root("docker tag " + image + " " + n)
	}
}

// phpMyAdminCompose is the example of phpMyAdmin's image. The page opens only when the database in the other container
// answers. The addresses are fixed because Docker gives them out anew when the host restarts, and its rules name them.
func phpMyAdminCompose(h *host) {
	nginxAs(h, "mariadb:11", "phpmyadmin:5")
	h.root(`
		install -d /srv/phpmyadmin && cd /srv/phpmyadmin && cat > compose.yaml <<'END'
services:
  db:
    image: mariadb:11
    restart: always
    volumes: ["./db.conf:/etc/nginx/conf.d/default.conf:ro"]
    networks: {default: {ipv4_address: 172.30.0.2}}
  phpmyadmin:
    image: phpmyadmin:5
    restart: always
    ports: ["8080:80"]
    volumes: ["./page.conf:/etc/nginx/conf.d/default.conf:ro"]
    networks: {default: {ipv4_address: 172.30.0.3}}
networks:
  default:
    ipam: {config: [{subnet: 172.30.0.0/24}]}
END
		echo 'server { listen 3306; default_type text/plain; return 200 "phpMyAdmin on db\n"; }' > db.conf
		echo 'server { listen 80; location / { proxy_pass http://db:3306; } }' > page.conf
		docker compose up -d --quiet-pull 2>/dev/null`)
}

// dockerOverTCP lets Docker listen the way tutorials for remote development say.
func dockerOverTCP(h *host) {
	h.root(`
		install -d /etc/systemd/system/docker.service.d
		printf '[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n' \
			> /etc/systemd/system/docker.service.d/tcp.conf
		systemctl daemon-reload && systemctl enable -q --now docker`)
}

func redisInSwarm(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", redisImage)
	h.root(fmt.Sprintf("docker swarm init --advertise-addr %s >/dev/null && docker service create -q --name cache --publish 6379:6379 %s", h.v4, redisImage))
}

// pages runs a container with the name of an image that is large. It answers with a text on each of two ports.
func pages(h *host, name, image string, port int, text string, port2 int, text2 string) {
	nginxAs(h, image)
	h.root(fmt.Sprintf(`
		install -d /srv/%[1]s
		printf 'server { listen %%s; default_type text/plain; return 200 "%%s"; }\n' %[3]d '%[4]s' %[5]d '%[6]s' > /srv/%[1]s/default.conf
		docker run -d --name %[1]s --restart always -p %[3]d:%[3]d -p %[5]d:%[5]d -v /srv/%[1]s:/etc/nginx/conf.d:ro %[2]s`, name, image, port, text, port2, text2))
}

func minioContainer(h *host) {
	pages(h, "minio", "minio/minio:RELEASE.2025-04-22T22-12-26Z", 9000, "a picture", 9001, "MinIO Console")
}

func proxyManagerContainer(h *host) {
	pages(h, "proxy", "jc21/nginx-proxy-manager:2", 80, "a site", 81, "Nginx Proxy Manager")
}

// adGuardContainer runs AdGuard Home the way its manual says. It answers for one name itself, as the servers have no
// internet.
func adGuardContainer(h *host) {
	const image = "adguard/adguardhome:v1.0.3"
	h.root("systemctl enable -q --now docker")
	h.load("docker", image)
	h.root(`
		install -d /srv/adguard/conf /srv/adguard/work && cat > /srv/adguard/conf/AdGuardHome.yaml <<'END'
http: {address: "0.0.0.0:3000"}
dns: {bind_hosts: [0.0.0.0], port: 53, upstream_dns: [192.0.2.53], bootstrap_dns: [192.0.2.53]}
tls: {enabled: true, port_https: 0, port_dns_over_tls: 853, port_dns_over_quic: 853, certificate_path: /opt/adguardhome/conf/cert.pem, private_key_path: /opt/adguardhome/conf/key.pem}
filtering: {rewrites: [{domain: www.example.com, answer: 192.0.2.1, enabled: true}]}
schema_version: 28
END
		openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=dns.example.com -keyout /srv/adguard/conf/key.pem -out /srv/adguard/conf/cert.pem 2>/dev/null
		docker run -d --name adguardhome --restart unless-stopped -v /srv/adguard/work:/opt/adguardhome/work -v /srv/adguard/conf:/opt/adguardhome/conf \
			-p 53:53/tcp -p 53:53/udp -p 853:853/tcp -p 853:853/udp -p 3000:3000/tcp ` + image)
}

// warnsAboutDNS checks that the plan says what happens to the devices that ask this server for names.
func warnsAboutDNS(h *host, plan core.RemediationPlan) {
	if !slices.ContainsFunc(plan.Before, func(n core.PlanNote) bool { return n.Code == "dns_cut_off" }) {
		h.t.Fatalf("the plan does not say that devices lose their DNS: %+v", plan.Before)
	}
}

// staysOpen checks that visitors go on getting a page that is meant for them.
func staysOpen(port int, text string) func(h *host) error {
	return func(h *host) error {
		if _, err := h.stranger("HOST=$V4; " + web("http", port, "/", text)); err != nil {
			return fmt.Errorf("a page for visitors on port %d: %w", port, err)
		}
		return nil
	}
}

func memcachedPackage(h *host) {
	h.root(`
		if [ -e /etc/memcached.conf ]; then
			sed -i '/^-l /d' /etc/memcached.conf && printf '%s\n' '-l 0.0.0.0' '-U 11211' >> /etc/memcached.conf
		else
			sed -i 's/^OPTIONS=.*/OPTIONS="-l 0.0.0.0 -U 11211"/' /etc/sysconfig/memcached
		fi
		systemctl enable -q --now memcached`)
}

// redisOnPrivateAddress follows the advice to bind Redis to the private address, which the provider translates.
func redisOnPrivateAddress(h *host) { redisOn(h, "127.0.0.1 "+h.lan) }
