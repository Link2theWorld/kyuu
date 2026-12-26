//go:build fixlab

package fixlab

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// service is something that listens on a port. ask is a script that succeeds when it answers at $HOST.
type service struct {
	port int
	rule string
	ask  string
	udp  string // ask over UDP, on the same port
	also []int  // more ports for its owner
	// panel says that its page gives the owner a shell, so he may have no other way in.
	panel bool
}

var (
	redis     = service{port: 6379, rule: "zt02.public_database", ask: `timeout 5 "$(command -v redis-cli || command -v valkey-cli)" -h "$HOST" ping | grep -q PONG`}
	postgres  = service{port: 5432, rule: "zt02.public_database", ask: `pg_isready -q -t 3 -h "$HOST"`}
	mariadb   = service{port: 3306, rule: "zt02.public_database", ask: `mysqladmin --skip-ssl --connect-timeout=3 -h "$HOST" -u app -plab ping | grep -q alive`}
	portainer = service{port: 9443, rule: "zt02.public_management_panel", ask: web("https", 9443, "/api/system/status", "Version"), also: []int{8000}, panel: true}
	ollama    = service{port: 11434, rule: "zt02.ai_service_config", ask: web("http", 11434, "/", "Ollama is running")}
	origin    = service{port: 8443, rule: "network.nonstandard_origin_api_exposed", ask: web("http", 8443, "/", "nginx")}
)

// web is a script that succeeds when a page holds text. $PORT stands for the port where it has another number.
func web(scheme string, port int, path, text string) string {
	return fmt.Sprintf(`case "$HOST" in *:*) HOST="[$HOST]";; esac; curl -sk --max-time 5 "%s://$HOST:${PORT:-%d}%s" | grep -q '%s'`, scheme, port, path, text)
}

// asks returns the scripts that ask the service at an address.
func (s service) asks(addr string) []string {
	out := []string{"HOST=" + addr + "; " + s.ask}
	if s.udp != "" {
		out = append(out, "HOST="+addr+"; "+s.udp)
	}
	return out
}

// answers checks that the service answers all it is asked, on the machine that try runs scripts on.
func (s service) answers(try func(script string) (string, error), addr string) error {
	for _, ask := range s.asks(addr) {
		if _, err := try(ask); err != nil {
			return err
		}
	}
	return nil
}

// port adds a setup for closing the port of a service, which make sets up.
func port(s setup, svc service, make ...func(h *host)) {
	s.template, s.rule, s.asset = remediation.TemplateZT02ClosePort, svc.rule, fmt.Sprintf(":tcp:%d", svc.port)
	s.make = func(h *host) {
		for _, m := range make {
			m(h)
		}
		h.wait("the service to start", time.Minute, func() error { return svc.answers(h.tryRoot, "127.0.0.1") })
	}
	s.attack = func(h *host) error {
		var err error
		for _, addr := range slices.DeleteFunc([]string{h.v4, h.v6}, func(a string) bool { return a == "" }) {
			for _, ask := range svc.asks(addr) {
				if _, err = h.stranger(ask); err == nil {
					return nil
				}
			}
		}
		return err
	}
	for _, p := range append([]int{svc.port}, svc.also...) {
		s.closes = append(s.closes, fmt.Sprintf("%s %d", fromStranger, p), fmt.Sprintf("%s %d", fromStranger6, p))
	}
	more := s.works
	s.works = func(h *host) error {
		if err := svc.answers(h.tryRoot, "127.0.0.1"); err != nil {
			return fmt.Errorf("on the host: %w", err)
		}
		if h.lan != "" {
			if err := svc.answers(h.neighbour, h.lan); err != nil {
				return fmt.Errorf("from the private network: %w", err)
			}
		}
		if h.tunnel != "" {
			if err := svc.answers(h.tryLaptop, h.tunnel); err != nil {
				return fmt.Errorf("over the tunnel: %w", err)
			}
		}
		if more != nil {
			return more(h)
		}
		return nil
	}
	if svc.panel {
		s.before = func(h *host, plan core.RemediationPlan) { overSSH(h, plan, svc) }
	}
	after := s.after
	s.after = func(h *host, plan core.RemediationPlan) {
		overSSH(h, plan, svc)
		if after != nil {
			after(h, plan)
		}
	}
	setups = append(setups, s)
}

func init() {
	port(setup{name: "redis-ufw", about: "Redis package, ufw allow 6379/tcp", skip: noUFW, variant: "ufw", private: true},
		redis, redisPackage, wireGuardLater(ufw("allow OpenSSH", "allow 6379/tcp")))
	port(setup{name: "redis-firewalld", about: "Redis package, port 6379/tcp in firewalld", skip: noFirewalld, variant: "firewalld", private: true},
		redis, redisPackage, wireGuardLater(firewalld("--add-port=6379/tcp")))
	port(setup{name: "redis-open", about: "Redis package, no firewall", variant: "nft", private: true}, redis, redisPackage, wireGuard)
	port(setup{name: "redis-docker-ufw", about: "Redis in Docker, ufw without a rule for it", skip: noUFW, variant: "nft", private: true, works: betweenContainers},
		redis, ufw("allow OpenSSH"), redisContainer("docker"))
	port(setup{name: "redis-docker-firewalld", about: "Redis in Docker, firewalld without a rule for it", skip: noFirewalld, variant: "nft", private: true, works: betweenContainers},
		redis, firewalld(), redisContainer("docker"))
	port(setup{name: "redis-podman", about: "Redis in Podman, no firewall", skip: map[string]string{"apt": "Debian and Ubuntu use Docker"}, variant: "nft", private: true, works: betweenContainers},
		redis, redisContainer("podman"))
	port(setup{name: "redis-podman-rootless", about: "Redis in the Podman of a user who is not root, port 6379/tcp in firewalld", skip: noFirewalld, variant: "firewalld", private: true},
		redis, firewalld("--add-port=6379/tcp"), redisOfUser)
	port(setup{name: "redis-no-nft", about: "Redis package, no firewall, nft not installed", skip: map[string]string{"dnf": "firewalld brings nft"}, variant: "nft",
		leaves: []string{"^file etc/nftables.conf ", "^nft "}}, // the package that the fix installs stays
		redis, func(h *host) { h.root("apt-get purge -y -qq nftables >/dev/null && ! command -v nft") }, redisPackage)
	port(setup{name: "redis-nftables", about: "Redis package, nftables.service, tcp dport 6379 accept", variant: "nft", after: reloadNFTables},
		redis, redisPackage, nftablesService)
	port(setup{name: "redis-in-use", about: "Redis package, no firewall, somebody uses it over the internet", variant: "nft", before: seesTheStranger},
		redis, redisPackage, strangerStays)
	port(setup{name: "redis-docker-in-use", about: "Redis in Docker, no firewall, somebody uses it over the internet", variant: "nft", before: seesTheStranger},
		redis, redisContainer("docker"), strangerStays)
	port(setup{name: "redis-router", about: "Redis package, no firewall, on a server that passes traffic on to a virtual machine of its own", variant: "nft", works: guestAnswers},
		redis, redisPackage, guest)
	port(setup{name: "portainer", about: "Portainer in Docker, installed the way its manual says", variant: "nft", private: true}, portainer, portainerContainer)
	port(setup{name: "origin-ufw", about: "nginx on port 8443 behind Cloudflare, ufw allow 8443/tcp", skip: noUFW, variant: "nft"},
		origin, nginxOrigin, ufw("allow OpenSSH", "allow 8443/tcp"))
	port(setup{name: "origin-open", about: "nginx on port 8443 behind Cloudflare, no firewall", variant: "nft"}, origin, nginxOrigin)
	setups = append(setups, ollamaInPrivateNetwork())
	port(setup{name: "postgresql-ufw-range", about: "PostgreSQL package, ufw allow 5000:6000/tcp", skip: noUFW, variant: "nft", private: true},
		postgres, postgresPackage, ufw("allow OpenSSH", "allow 5000:6000/tcp"))
	port(setup{name: "mariadb-ufw-default-allow", about: "MariaDB package, ufw default allow", skip: noUFW, variant: "nft", private: true},
		mariadb, mariadbPackage, ufw("default allow incoming"))
}

// ufw turns ufw on with the given rules. Its first start by hand leaves out chains that every start of the server
// creates, so it starts a second time.
func ufw(rules ...string) func(h *host) {
	return func(h *host) {
		for _, r := range rules {
			h.root("ufw " + r)
		}
		h.root("ufw --force enable && systemctl restart ufw")
	}
}

// firewalld turns firewalld on with the given options, at runtime and for good.
func firewalld(options ...string) func(h *host) {
	return func(h *host) {
		h.root("systemctl enable -q --now firewalld")
		for _, o := range options {
			h.root(fmt.Sprintf("firewall-cmd -q %[1]s && firewall-cmd -q --permanent %[1]s", o))
		}
	}
}

// wireGuardLater sets up the tunnel after the firewall, which has to let it through.
func wireGuardLater(firewall func(h *host)) func(h *host) {
	return func(h *host) { firewall(h); wireGuard(h) }
}

func redisPackage(h *host) { redisOn(h, "0.0.0.0 ::") }

// redisOn lets what the distribution calls Redis listen on some addresses. Red Hat 10 has Valkey.
func redisOn(h *host, addresses string) {
	h.root(`
		for f in /etc/redis/redis.conf /etc/redis.conf /etc/valkey/valkey.conf; do
			if [ -e "$f" ]; then sed -i 's/^bind .*/bind ` + addresses + `/; s/^protected-mode yes/protected-mode no/' "$f"; fi
		done
		for u in redis-server redis valkey; do
			if [ -e "/usr/lib/systemd/system/$u.service" ]; then systemctl enable -q --now "$u"; exit 0; fi
		done
		exit 1`)
}

func postgresPackage(h *host) {
	h.root(`
		if command -v postgresql-setup >/dev/null; then postgresql-setup --initdb >/dev/null; dir=/var/lib/pgsql/data; else dir=$(echo /etc/postgresql/*/main); fi
		echo "listen_addresses = '*'" >> "$dir/postgresql.conf"
		echo 'host all all all scram-sha-256' >> "$dir/pg_hba.conf"
		systemctl enable -q --now postgresql`)
}

func mariadbPackage(h *host) {
	h.root(`
		for f in /etc/mysql/mariadb.conf.d/50-server.cnf /etc/my.cnf.d/mariadb-server.cnf; do
			# It would ask for the name of a stranger before it answers him, and the lab has no internet.
			if [ -e "$f" ]; then sed -i 's/^#\?bind-address.*/bind-address = 0.0.0.0\nskip-name-resolve/' "$f"; fi
		done
		systemctl enable -q --now mariadb
		"$(command -v mariadb || command -v mysql)" -e "CREATE USER 'app'@'%' IDENTIFIED BY 'lab'"`)
}

// ollamaInPrivateNetwork is a model server without a login of its own, which every machine in the private network uses.
func ollamaInPrivateNetwork() setup {
	return setup{
		template: remediation.TemplateZT02ClosePort, name: "ollama-private", about: "Ollama on the address in the private network",
		rule: ollama.rule, asset: ":tcp:11434", variant: "nft", private: true, closes: []string{fromNeighbour + " 11434"},
		make: func(h *host) {
			// A program with the name of Ollama that gives the same answer.
			h.root(fmt.Sprintf(`
				cp "$(readlink -f "$(command -v python3)")" /usr/local/bin/ollama
				install -d /srv/ollama && echo 'Ollama is running' > /srv/ollama/index.html
				printf '[Unit]\nDescription=Ollama Service\nAfter=network-online.target\n[Service]\nWorkingDirectory=/srv/ollama\nExecStart=/usr/local/bin/ollama -m http.server -b %[1]s 11434\nRestart=always\nRestartSec=3\n[Install]\nWantedBy=default.target\n' \
					> /etc/systemd/system/ollama.service
				systemctl enable -q --now ollama`, h.lan))
			h.wait("the service to start", time.Minute, func() error { return ollama.answers(h.tryRoot, h.lan) })
		},
		attack: func(h *host) error { return ollama.answers(h.neighbour, h.lan) },
		works:  func(h *host) error { return ollama.answers(h.tryRoot, h.lan) },
		after:  func(h *host, plan core.RemediationPlan) { overSSH(h, plan, ollama) },
	}
}

// nftablesService filters with the service of the distribution, whose settings remove every table when they load.
func nftablesService(h *host) {
	h.root(`
		systemctl disable -q --now firewalld 2>/dev/null || true
		if [ -d /etc/sysconfig ]; then file=/etc/sysconfig/nftables.conf; else file=/etc/nftables.conf; fi
		printf '%s\n' 'flush ruleset' 'table inet filter {' '	chain input {' '		type filter hook input priority filter; policy drop;' \
			'		ct state established,related accept' '		iif lo accept' '		meta l4proto { icmp, ipv6-icmp } accept' '		tcp dport { 22, 6379 } accept' '	}' '}' > "$file"
		systemctl enable -q --now nftables`)
}

// reloadNFTables lets the administrator change the filter afterwards.
func reloadNFTables(h *host, _ core.RemediationPlan) {
	for _, how := range []string{"reload", "restart"} {
		h.root("systemctl " + how + " nftables")
		if err := redis.answers(h.stranger, h.v4); err == nil {
			h.t.Fatalf("a stranger can do it again after systemctl %s nftables", how)
		}
	}
}

// strangerStays opens a connection to Redis over the internet that lasts for the audit.
func strangerStays(h *host) {
	h.docker("exec", "-d", h.lab.outer, "sh", "-c", fmt.Sprintf("(echo PING; sleep 120) | timeout 120 nc %s 6379", h.v4))
}

func seesTheStranger(h *host, plan core.RemediationPlan) {
	if !slices.ContainsFunc(plan.Before, func(n core.PlanNote) bool { return n.Code == "clients_cut_off" && n.Args["clients"] == strangerV4 }) {
		h.t.Fatalf("the plan does not say that %s uses the port: %+v", strangerV4, plan.Before)
	}
}

// guestAddresses are the public addresses of the virtual machine on a host.
func guestAddresses(h *host) (v4, v6 string) {
	n := h.v4[strings.LastIndex(h.v4, ".")+1:]
	return "198.51.100." + n, "2001:db8:100::" + n
}

// guest gives the host a machine whose addresses the internet reaches through the host: a network namespace in place of
// a virtual machine, with a Redis for everybody.
func guest(h *host) {
	v4, v6 := guestAddresses(h)
	h.root(fmt.Sprintf(`
		cat > /usr/local/sbin/guest <<'END'
#!/bin/sh -e
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip netns add guest
ip link add guest type veth peer name eth0 netns guest
ip addr add 10.66.0.1/24 dev guest
ip addr add fd66::1/64 dev guest nodad
ip link set guest up
ip -n guest link set eth0 up
ip -n guest addr add %[1]s/32 dev eth0
ip -n guest addr add %[2]s/128 dev eth0 nodad
for gate in 10.66.0.1 fd66::1; do
	ip -n guest route add "$gate" dev eth0
	ip -n guest route add default via "$gate"
done
ip route add %[1]s dev guest
ip route add %[2]s dev guest
END
		chmod 755 /usr/local/sbin/guest
		redis=$(command -v redis-server || command -v valkey-server)
		printf '[Service]\nExecStartPre=/usr/local/sbin/guest\nExecStart=%%s netns exec guest %%s --bind 0.0.0.0 :: --protected-mode no\n[Install]\nWantedBy=multi-user.target\n' \
			"$(command -v ip)" "$redis" > /etc/systemd/system/guest.service
		systemctl enable -q --now guest`, v4, v6))
	if _, err := h.stranger(fmt.Sprintf("ip route replace %s via $V4; ip route replace %s via $V6", v4, v6)); err != nil {
		h.t.Fatal(err)
	}
}

// guestAnswers checks that the machine behind the host goes on answering on the port that the host closes for itself.
func guestAnswers(h *host) error {
	v4, v6 := guestAddresses(h)
	for _, addr := range []string{v4, v6} {
		if err := redis.answers(h.stranger, addr); err != nil {
			return fmt.Errorf("the virtual machine at %s: %w", addr, err)
		}
	}
	return nil
}

func portainerContainer(h *host) {
	const image = "portainer/portainer-ce:lts"
	h.root("systemctl enable -q --now docker")
	h.load("docker", image)
	h.root("docker run -d -p 8000:8000 -p 9443:9443 --name portainer --restart=always -v /var/run/docker.sock:/var/run/docker.sock -v portainer_data:/data " + image)
}

// nginxOrigin serves a site on a port that Cloudflare fetches, and visitors can open without it.
func nginxOrigin(h *host) {
	if err := h.lab.cloudflare(); err != nil {
		h.t.Fatal(err)
	}
	h.cdn = true
	h.config = "offline_facts:\n  paths: [facts.json]\n"
	h.laptop(fmt.Sprintf(`cat > /lab/%s/facts.json <<'EOF'
		{"schema_version": "1.0.0", "collector": "cloudflare.exposure", "target_id": "cloudflare:lab", "facts": [
			{"kind": "cloudflare.dns_record", "key": "www.example.com", "data": {"name": "www.example.com", "type": "A", "content": "%s", "proxied": true}}]}
EOF`, h.work, h.v4))
	h.root(`
		echo 'server { listen 8443; listen [::]:8443; server_name www.example.com; location / { default_type text/plain; return 200 "nginx\n"; } }' > /etc/nginx/conf.d/origin.conf
		systemctl enable -q --now nginx`)
}

const redisImage = "redis:7-alpine"

func redisContainer(engine string) func(h *host) {
	return func(h *host) {
		switch engine {
		case "docker":
			h.root("systemctl enable -q --now docker")
		case "podman":
			h.root("command -v podman >/dev/null || dnf -y -q install --allowerasing podman; systemctl enable -q podman-restart.service")
		}
		h.load(engine, redisImage)
		h.root(fmt.Sprintf("%s run -d --name cache --restart always -p 6379:6379 %s", engine, redisImage))
		h.engine = engine
	}
}

// redisOfUser runs Redis as a service that starts a container of an ordinary user. The home directories of the lab are in
// a container themselves, where Podman cannot keep its layers. Podman 6 takes the driver from the variable only. After a
// restart the lab sets the routes last, and Podman copies them when it starts the container.
func redisOfUser(h *host) {
	h.root("command -v podman >/dev/null || dnf -y -q install --allowerasing podman; useradd -m pod")
	file, err := savedImage(redisImage)
	if err != nil {
		h.t.Fatal(err)
	}
	h.docker("cp", "-q", file, h.name+":/home/pod/redis.tar")
	h.root(fmt.Sprintf(`
		install -d -o pod -g pod /var/lib/containers/pod /home/pod/.config /home/pod/.config/containers
		printf '[storage]\ndriver = "vfs"\ngraphroot = "/var/lib/containers/pod"\n' > /home/pod/.config/containers/storage.conf
		chmod 644 /home/pod/redis.tar && runuser -l pod -c 'STORAGE_DRIVER=vfs podman load -q -i redis.tar' >/dev/null
		printf '[Service]\nUser=pod\nDelegate=yes\nEnvironment=STORAGE_DRIVER=vfs\nExecStart=/bin/sh -c "until ip -6 route show default | grep -q .; do sleep 1; done; exec podman run --rm --replace --name cache -p 6379:6379 %s"\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' \
			> /etc/systemd/system/cache.service
		systemctl enable -q --now cache`, redisImage))
}

// betweenContainers checks that another container of the host reaches Redis in its container.
func betweenContainers(h *host) error {
	_, err := h.tryRoot(fmt.Sprintf(`%[1]s run --rm %[2]s timeout 5 redis-cli -h "$(%[1]s inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cache)" ping | grep -q PONG`,
		h.engine, redisImage))
	if err != nil {
		return fmt.Errorf("from another container: %w", err)
	}
	return nil
}

// overSSH types the command that the plan gives for using the port from the administrator's computer. For a panel the plan
// gives it before the change.
func overSSH(h *host, plan core.RemediationPlan, svc service) {
	h.t.Helper()
	notes, code := plan.After, "over_ssh"
	if svc.panel {
		notes, code = plan.Before, "only_over_ssh"
	}
	i := slices.IndexFunc(notes, func(n core.PlanNote) bool { return n.Code == code })
	if i < 0 {
		h.t.Fatalf("the plan does not say how to go on using the port: %+v", notes)
	}
	command := notes[i].Args["command"]
	m := regexp.MustCompile(fmt.Sprintf(`-L (\d+):[^ ]+:%d `, svc.port)).FindStringSubmatch(command)
	if m == nil {
		h.t.Fatalf("the command does not bring port %d: %s", svc.port, command)
	}
	if n, _ := strconv.Atoi(m[1]); n < 1024 { // the laptop runs scripts as root, who can use every port
		h.t.Fatalf("only an administrator can use port %d: %s", n, command)
	}
	if !slices.ContainsFunc(notes, func(n core.PlanNote) bool {
		return slices.Contains(strings.Split(n.Args["address"], ", "), "127.0.0.1:"+m[1])
	}) {
		h.t.Fatalf("the plan does not name the address 127.0.0.1:%s: %+v", m[1], notes)
	}
	h.forward(command, m[1], "HOST=127.0.0.1 PORT="+m[1]+"; "+svc.ask)
}

// forward types the command that a plan gives for bringing a port to the administrator's computer, and asks there.
func (h *host) forward(command, port, ask string) {
	h.t.Helper()
	defer lock(h.lab.id + "-port-" + port)() // of the laptop, which all hosts share
	command, ok := strings.CutPrefix(command, "ssh ")
	if !ok || !strings.Contains(command, "<user>@") {
		h.t.Fatalf("not a command: %q", command)
	}
	options := strings.Join(slices.DeleteFunc(h.sshArgs(""), func(a string) bool { return a == h.user+"@" }), " ")
	h.laptop(fmt.Sprintf(`
		ssh %s -o ExitOnForwardFailure=yes -N %s & trap "kill $!" EXIT
		for i in 1 2 3 4 5 6 7 8 9 10; do if ( %s ) 2>/dev/null; then exit 0; fi; sleep 0.5; done; exit 1`,
		options, strings.Replace(command, "<user>", h.user, 1), ask))
}
