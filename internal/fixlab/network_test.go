//go:build fixlab

package fixlab

import (
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

/* ---------- Inside the private network ---------- */

func init() {
	segment(setup{name: "postgresql", about: "PostgreSQL package, the firewall lets the private network in", variant: "nft"},
		postgres, postgresPackage, letPrivateNetworkIn(5432))
	segment(setup{name: "redis-docker", about: "Redis in Docker, no firewall", variant: "nft", works: betweenContainers},
		redis, redisContainer("docker"))
	segment(setup{name: "in-use", about: "PostgreSQL package, a program on the machine that tries the port uses it", withheld: "segment_in_use"},
		postgres, postgresPackage, usedNearby)
	segment(setup{name: "ssh", about: "The port on which administrators log in", withheld: "ssh_port"},
		service{port: 22, ask: `nc -z -w 3 "$HOST" 22`})
}

// segment adds a setup in which kyuu runs on a machine of the private network that a service there is not meant for.
func segment(s setup, svc service, make ...func(h *host)) {
	s.template, s.rule, s.asset, s.private = remediation.TemplateZT04SegmentNetwork, "zt04.eastwest_unsegmented_service", fmt.Sprintf(":%d", svc.port), true
	s.closes = []string{fmt.Sprintf("%s %d", fromLaptop, svc.port)}
	s.make = func(h *host) {
		if _, err := h.lab.nearby(); err != nil {
			h.t.Fatal(err)
		}
		h.near = true
		h.config = fmt.Sprintf(`zero_trust:
  east_west:
    enabled: true
    source_node: laptop
    targets:
      - {host: %s, port: %d}
`, h.lan, svc.port)
		for _, m := range make {
			m(h)
		}
		h.wait("the service to start", time.Minute, func() error { return svc.answers(h.neighbour, h.lan) })
	}
	s.attack = func(h *host) error { return svc.answers(h.tryLaptop, h.lan) }
	more := s.works
	s.works = func(h *host) error {
		if err := svc.answers(h.neighbour, h.lan); err != nil {
			return fmt.Errorf("from another machine in the private network: %w", err)
		}
		if more != nil {
			return more(h)
		}
		return nil
	}
	setups = append(setups, s)
}

// letPrivateNetworkIn turns on the firewall of the distribution, with a port open to the private network only.
func letPrivateNetworkIn(port int) func(h *host) {
	return func(h *host) {
		if !h.apt() {
			firewalld(fmt.Sprintf(`--add-rich-rule='rule family="ipv4" source address="10.77.0.0/16" port port="%d" protocol="tcp" accept'`, port))(h)
			return
		}
		ufw("allow OpenSSH", fmt.Sprintf("allow from 10.77.0.0/16 to any port %d proto tcp", port))(h)
	}
}

// usedNearby lets a program on the laptop work with PostgreSQL for a few minutes.
func usedNearby(h *host) {
	h.wait("PostgreSQL to start", time.Minute, func() error { return postgres.answers(h.neighbour, h.lan) })
	h.root(`su postgres -c "psql -qc \"SET password_encryption = 'scram-sha-256'; CREATE ROLE app LOGIN PASSWORD 'lab'\""`)
	h.docker("exec", "-d", "-e", "PGPASSWORD=lab", h.lab.admin, "psql", "-h", h.lan, "-U", "app", "-d", "postgres", "-c", "SELECT pg_sleep(300)")
}

/* ---------- To the internet ---------- */

func init() {
	outbound(setup{name: "suspicious-port", about: "A program is connected to port 4444 of an unknown address, no firewall", asset: ":process:updater", variant: "nft"},
		func(h *host) { program(h, h.unknown(), 4444) })
	outbound(setup{name: "container", about: "A container is connected to port 4444 of an unknown address", asset: ":container:jobs", variant: "nft"},
		func(h *host) { container(h, h.unknown(), 4444) })
	outbound(setup{name: "listed-address", about: "A program is connected to an address in egress.malicious_ips, ufw or firewalld", asset: ":process:updater", variant: "nft"},
		func(h *host) {
			if !h.apt() {
				firewalld()(h)
			} else {
				ufw("allow OpenSSH", "allow out 443/tcp")(h)
			}
			program(h, h.unknown(), 443)
			h.config += "  malicious_ips: ['" + h.far + "']\n"
		})
	outbound(setup{name: "listed-ipv6", about: "A program is connected to an IPv6 address in egress.malicious_ips", asset: ":process:updater", variant: "nft"},
		func(h *host) {
			program(h, "2001:db8:77::1:"+h.lastOctet(), 443)
			h.config += "  malicious_ips: ['" + h.far + "']\n"
		})
	outbound(setup{name: "download", about: "A program loaded a script from a bare address, says the log of a proxy", asset: ":process:updater", variant: "nft"},
		func(h *host) {
			program(h, h.unknown(), 8081)
			h.root(fmt.Sprintf(`printf '{"timestamp":"%%s","process":"updater","url":"http://%s:8081/run.sh"}\n' "$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)" > /proxy.log`, h.far))
		})
	outbound(setup{name: "unknown-long", about: "A program stays connected to an unknown address, which its owner then puts into egress.malicious_ips", asset: ":process:updater", variant: "nft",
		withheld: "whose_address", resolve: func(h *host, n core.PlanNote) { h.setting("malicious_ips", n.Args["ip"]) }},
		func(h *host) { program(h, h.unknown(), 443) })
	outbound(setup{name: "payment-provider", about: "A container uses the bare address of a payment provider", asset: ":container:jobs",
		withheld: "whose_address", settles: true, resolve: func(h *host, n core.PlanNote) { h.setting("approved_endpoints", n.Args["address"]) }},
		func(h *host) { container(h, h.unknown(), 443) })
	outbound(setup{name: "administrator", about: "The administrator logs in from an address in egress.malicious_ips", asset: ":process:updater", withheld: "admin_address"},
		func(h *host) {
			h.docker("exec", "-d", h.lab.admin, "nc", "-lk", adminV4, "8443")
			program(h, adminV4, 8443)
			h.config += "  malicious_ips: ['" + h.far + "']\n"
			h.terminal()
		})
}

// outbound adds a setup in which something on the host is connected to the internet. The administrator writes the
// connections into the files that kyuu reads, and runs it on the host.
func outbound(s setup, make func(h *host)) {
	s.template, s.rule = remediation.TemplateBlockOutbound, "egress."
	s.make = func(h *host) {
		h.internet()
		h.local = true
		h.config = "egress:\n  enabled: true\n"
		h.logs = func() { h.root(connections) }
		make(h)
	}
	if !s.settles && s.withheld != "admin_address" {
		s.attack = (*host).heard
	}
	s.works = func(h *host) error {
		// The programs of the host and of its containers need another service on the internet.
		if _, err := h.tryRoot(fmt.Sprintf("timeout 5 bash -c ': < /dev/tcp/%s/443'", strangerV4)); err != nil {
			return fmt.Errorf("to another address: %w", err)
		}
		if h.engine != "" {
			if _, err := h.tryRoot(fmt.Sprintf("docker exec jobs nc -z -w 5 %s 443", strangerV4)); err != nil {
				return fmt.Errorf("from the container to another address: %w", err)
			}
		}
		return nil
	}
	setups = append(setups, s)
}

// connections writes what the host and its containers are connected to into /ss.txt, each for an hour.
const connections = `
ss -tunap | sed 's/$/ duration=3600s/' > /ss.txt
if command -v docker >/dev/null && systemctl is-active -q docker; then
	for c in $(docker ps -q); do
		name=$(docker inspect -f '{{.Name}}' "$c" | tr -d /)
		nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$c")" -n ss -tun | sed "s/\$/ duration=3600s container=$name/" >> /ss.txt
	done
fi
echo '{"type":"dns","query":"www.example.com","answers":["198.51.100.1"]}' > /dns.log`

// internet starts the machines on the internet that answer the programs of a host.
func (h *host) internet() {
	h.t.Helper()
	if err := h.lab.farAway(443, 4444, 8081); err != nil {
		h.t.Fatal(err)
	}
}

// unknown is the address of a machine on the internet that no other host is connected to.
func (h *host) unknown() string { return "198.51.100." + h.lastOctet() }

func (h *host) lastOctet() string { return h.v4[strings.LastIndex(h.v4, ".")+1:] }

// program starts a service that stays connected to a machine on the internet and keeps telling it that it is there.
func program(h *host, addr string, port int) {
	h.far = addr
	h.root(fmt.Sprintf(`
		cat > /usr/local/bin/updater <<'EOF'
#!/bin/bash
while :; do
	exec 3<>/dev/tcp/%s/%d && while echo still here >&3; do sleep 0.5; done
	sleep 1
done
EOF
		chmod 755 /usr/local/bin/updater
		printf '[Service]\nExecStart=/usr/local/bin/updater\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/updater.service
		systemctl enable -q --now updater`, addr, port))
	h.wait("the program to connect", 20*time.Second, func() error {
		_, err := h.tryRoot(fmt.Sprintf("ss -Htn state established dport = :%d | grep -q .", port))
		return err
	})
}

// container is program for a container.
func container(h *host, addr string, port int) {
	h.far = addr
	redisContainer("docker")(h)
	h.root(fmt.Sprintf(`docker run -d --name jobs --restart always %s sh -c 'while :; do while echo still here; do sleep 0.5; done | nc %s %d; sleep 1; done'`,
		redisImage, addr, port))
}

// heard checks that the machine on the internet hears from the host.
func (h *host) heard() error {
	_, err := h.stranger(fmt.Sprintf(`
		heard() { cat /tmp/heard-%s 2>/dev/null | wc -c; }
		before=$(heard)
		for i in 1 2 3 4 5 6 7 8 9 10; do sleep 0.5; if [ "$(heard)" -gt "$before" ]; then exit 0; fi; done
		echo it hears nothing; exit 1`, h.far))
	return err
}

// setting puts a value into the section of kyuu.yaml about outbound connections.
func (h *host) setting(name, value string) {
	h.t.Helper()
	run, dir := h.laptop, "/lab/"
	if h.local {
		run, dir = h.root, "/var/lib/lab/"
	}
	run(fmt.Sprintf(`cd %s%s && sed -i 's/^egress:$/&\n  %s: ["%s"]/' kyuu.yaml && grep -q '%[3]s: ' kyuu.yaml`, dir, h.work, name, value))
}

/* ---------- Routes of a web server ---------- */

func init() {
	// route is a setup in which nginx sends a path of a website on to a program. kyuu reads its settings on the host.
	route := func(s setup, path string) {
		s.make = func(h *host) {
			h.local = true
			h.config = "zero_trust:\n  static_auth:\n    enabled: true\n    paths: [/etc/nginx]\n"
			h.root(fmt.Sprintf(`install -d /srv/app%[1]s; echo answer > /srv/app%[1]sindex.html
				printf '%%s\n' '[Service]' DynamicUser=yes WorkingDirectory=/srv/app 'ExecStart=/usr/bin/python3 -m http.server --bind 127.0.0.1 9100' \
					'[Install]' WantedBy=multi-user.target > /etc/systemd/system/app.service
				cat > /etc/nginx/conf.d/app.conf <<'EOF'
server {
    listen 80;
    server_name app.example.com;
    location / {
        return 204;
    }
    location %[1]s {
        proxy_pass http://127.0.0.1:9100;
    }
}
EOF
				systemctl enable -q --now app nginx`, path))
			h.wait("the website to start", 20*time.Second, func() error { return s.works(h) })
		}
		setups = append(setups, s)
	}
	visit := func(h *host, script string) error {
		_, err := h.stranger("get() { curl -sf --max-time 5 -o /dev/null -H 'Host: app.example.com' \"$@\"; }; to=http://" + h.v4 + "; " + script)
		return err
	}
	route(setup{template: remediation.TemplateRouteLogin, name: "nginx", about: "nginx sends /metrics/ on to a program", rule: "zt05.unauthenticated_admin_route", asset: ":route:", withheld: "route_login",
		attack: func(h *host) error { return visit(h, "get $to/metrics/") },
		works:  func(h *host) error { return visit(h, "get -u ann:lab $to/metrics/") },
		steps: func(h *host, plan core.RemediationPlan) {
			n := noteOf(h, plan.Before, "route_login")
			h.root(fmt.Sprintf(`sed -n %[2]sp %[1]s | grep -q 'location /metrics/'
				echo 'ann:{PLAIN}lab' > /etc/nginx/visitors
				sed -i '%[2]sa auth_basic metrics; auth_basic_user_file /etc/nginx/visitors;' %[1]s
				systemctl reload nginx`, n.Args["file"], n.Args["line"]))
		},
	}, "/metrics/")
	route(setup{template: remediation.TemplateRequestLimit, name: "nginx", about: "nginx sends /api/ on to a program", rule: "zt05.missing_rate_limit", asset: ":ratelimit:", withheld: "request_limit",
		skip:   map[string]string{"ubuntu-22.04": "nginx-light of this release cannot limit requests"},
		attack: func(h *host) error { return visit(h, "for i in $(seq 30); do get $to/api/ || exit 1; done") },
		works: func(h *host) error {
			return visit(h, "for i in 1 2 3 4 5 6; do if get $to/api/; then exit 0; fi; sleep 1; done; exit 1")
		},
		steps: func(h *host, plan core.RemediationPlan) {
			n := noteOf(h, plan.Before, "request_limit")
			h.root(fmt.Sprintf(`sed -n %[2]sp %[1]s | grep -q 'location /api/'
				sed -i -e '1i limit_req_zone $binary_remote_addr zone=visitors:1m rate=2r/s;' -e '%[2]sa limit_req zone=visitors burst=5 nodelay;' %[1]s
				systemctl reload nginx`, n.Args["file"], n.Args["line"]))
		},
	}, "/api/")
}
