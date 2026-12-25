//go:build fixlab

package fixlab

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func init() {
	rights := func(s setup, start ...func(h *host)) {
		s.template, s.rule = remediation.TemplateZT06ContainerLeastPrivilege, "zt06.container_privileged_and_docker_sock"
		add(s, start)
	}

	rights(setup{name: "compose-privileged", about: "privileged: true that nothing needs, a database next to it, variables that only the shell of the administrator had",
		asset: ":compose:/opt/shop/compose.yml", variant: "compose", attack: readsTheDisk("docker", "shop-web-1"), works: shopWorks,
		leaves:   []string{`^nft .* 172\.18\.0\.\d`}, // Docker gives the two containers their addresses anew at each start
		withheld: "unset_vars", resolve: writesTheVariables}, composeShop)
	rights(setup{name: "compose-vpn", about: "WireGuard (stand-in image) in a privileged container, through which the administrator logs in",
		asset: ":compose:/opt/vpn/docker-compose.yml", variant: "compose", drops: true, attack: readsTheDisk("docker", "wireguard"), works: vpnWorks}, wireGuardContainer)
	rights(setup{name: "compose-home-assistant", about: "Home Assistant (stand-in image), privileged and in the network of the host, with a USB stick", asset: ":compose:/opt/home/compose.yaml",
		variant: "compose", attack: readsTheDisk("docker", "homeassistant"), works: onHost(homeAssistant)}, homeAssistantContainer)
	rights(setup{name: "compose-backup", about: "Backup with /etc and a file of cron writable and SYS_ADMIN, two Compose files, docker-compose as a program of its own",
		asset: ":compose:/srv/backup/docker-compose.yml", variant: "compose", works: onHost(web("http", 8055, "/passwd", "root:")),
		attack: func(h *host) error {
			_, err := h.tryRoot(`docker exec backup-agent-1 sh -c '(touch /host/etc/cron.d/lab && rm /host/etc/cron.d/lab) || (: >> /report) || (mount -t tmpfs none /mnt && umount /mnt)'`)
			return err
		}}, backupContainer)

	rights(setup{name: "docker-run", about: "docker run --privileged", asset: ":container:builder", attack: readsTheDisk("docker", "builder"), works: onHost(files),
		withheld: "create_again", settles: true, resolve: func(h *host, _ core.PlanNote) {
			h.root("docker rm -f builder >/dev/null; docker run -d --name builder --restart always -e ROOT=/etc -p 8000:8000 example.com/files:1")
		}}, func(h *host) {
		startDocker(h)
		standIn(h, "files", "example.com/files:1")
		h.root("docker run -d --name builder --privileged --restart always -e ROOT=/etc -p 8000:8000 example.com/files:1")
	})
	rights(setup{name: "podman-service", about: "Podman container of a system service (Quadlet), with --privileged", skip: map[string]string{"apt": "Debian and Ubuntu use Docker"},
		asset: ":container:builder", attack: readsTheDisk("podman", "builder"),
		works:    onHost(`exec 3<>/dev/tcp/$HOST/6379; echo PING >&3; read -r -t 5 answer <&3; [ "${answer%?}" = +PONG ]`), // Rocky Linux 10 has no redis-cli
		withheld: "by_service", settles: true, resolve: func(h *host, n core.PlanNote) {
			h.root("sed -i '/--privileged/d' " + n.Args["file"])
			h.terminal().typeCommand(n.Args["command"])
		}}, podmanService)
	rights(setup{name: "traefik", about: "Traefik with the socket of Docker, read-only", asset: ":container:traefik", attack: startsAContainer, works: onHost(site),
		withheld: "uses_docker", settles: true, resolve: socketProxy}, traefikContainer)
	rights(setup{name: "coolify", about: "An application with privileged: true that Coolify deployed", asset: ":compose:/data/coolify/applications/k4o8/docker-compose.yaml",
		attack: readsTheDisk("docker", "app-k4o8"), works: onHost(files), withheld: "by_panel"}, coolifyApplication)
}

// add adds a setup with a service that takes some seconds to answer after its container has started.
func add(s setup, start []func(h *host)) {
	works := s.works
	s.make = func(h *host) {
		for _, f := range start {
			f(h)
		}
		h.wait("the service to start", patience(time.Minute), func() error { return works(h) })
	}
	s.works = func(h *host) error {
		err := works(h)
		for deadline := time.Now().Add(patience(20 * time.Second)); err != nil && time.Now().Before(deadline); err = works(h) {
			time.Sleep(300 * time.Millisecond)
		}
		return err
	}
	setups = append(setups, s)
}

// realPrograms are what stand-ins take the place of, where the lab can start it as well: with FIXLAB_REAL=1, for a run on
// one system. The images are large, and the programs take a while to start.
var realPrograms = map[string]struct{ image, version string }{
	"open-webui": {"ghcr.io/open-webui/open-webui:main-slim", `sed -n 's/^.*"version": "\(.*\)".*/Open WebUI \1/p' /app/package.json | head -n 1`},
	"litellm":    {"ghcr.io/berriai/litellm:main-stable", `echo "LiteLLM ${LITELLM_RELEASE_TAG#v}"`},
}

func real() bool { return os.Getenv("FIXLAB_REAL") != "" }

// patience is how long a service may take to answer after its start: standIn, or minutes for the real programs.
func patience(standIn time.Duration) time.Duration {
	if real() {
		return 5 * time.Minute
	}
	return standIn
}

func startDocker(h *host) { h.root("systemctl enable -q --now docker") }

// standIn gives a program of apps.Dockerfile the name of a real image, for those that are large or need hardware.
func standIn(h *host, app, name string) {
	h.t.Helper()
	if p := realPrograms[app]; real() && p.image != "" {
		h.load("docker", p.image)
		h.root("docker tag " + p.image + " " + name)
		h.real = strings.TrimSpace(h.root(fmt.Sprintf("docker run --rm --entrypoint sh %s -c '%s'", name, strings.ReplaceAll(p.version, "'", `'\''`))))
		return
	}
	image, err := buildImage("apps-"+app, "apps.Dockerfile", app)
	if err != nil {
		h.t.Fatal(err)
	}
	h.load("docker", image)
	h.root("docker tag " + image + " " + name)
}

// project writes the files of a Compose project, and runs a command in its directory.
func project(h *host, dir, up string, files map[string]string) {
	h.t.Helper()
	for name, text := range files {
		h.root(fmt.Sprintf("mkdir -p %[1]s && cat > %[1]s/%[2]s <<'EOF'\n%[3]s\nEOF", dir, name, strings.TrimSpace(text)))
	}
	h.root(fmt.Sprintf("cd %s && %s 2>&1", dir, up))
}

// files is what the stand-in "files" answers with ROOT=/etc.
var files = web("http", 8000, "/passwd", "root:")

// onHost succeeds when a script does on the host.
func onHost(script string) func(h *host) error {
	return func(h *host) error {
		_, err := h.tryRoot("HOST=127.0.0.1; " + script)
		return err
	}
}

// readsTheDisk reads the start of a disk of the host from inside a container.
func readsTheDisk(engine, container string) func(h *host) error {
	return onHost(fmt.Sprintf(`%s exec %s sh -c 'for d in /dev/vd? /dev/sd? /dev/xvd? /dev/nvme?n?; do
		[ -b "$d" ] && dd if="$d" of=/dev/null bs=512 count=1 && exit; done; exit 1' 2>&1`, engine, container))
}

/* ---------- Compose files that give a container too much ---------- */

func composeShop(h *host) {
	startDocker(h)
	standIn(h, "files", "example.com/shop:1")
	h.load("docker", redisImage)
	project(h, "/opt/shop", "TAG=1 PORT=8000 docker compose up -d", map[string]string{"compose.yml": `
services:
  db:
    image: redis:7-alpine
    restart: always
    volumes:
      - data:/data
  web:
    image: example.com/shop:$TAG
    depends_on: [db]
    environment:
      ROOT: /etc
    ports: ["${PORT:-8080}:8000"]
    privileged: true  # does not start without
    restart: always

volumes:
  data:`})
	h.root(`until docker exec shop-db-1 redis-cli set orders 42; do sleep 0.2; done; docker inspect -f '{{.Id}}' shop-db-1 > /root/db`)
}

// writesTheVariables types the command that shows what the container runs with, and writes that into .env.
func writesTheVariables(h *host, n core.PlanNote) {
	h.t.Helper()
	out, _ := h.terminal().typeCommand(n.Args["command"])
	m := regexp.MustCompile(`example\.com/shop:(\d+) .*"HostPort":"(\d+)"`).FindStringSubmatch(out)
	if m == nil || n.Args["names"] != "TAG, PORT" {
		h.t.Fatalf("variables %s, and the container runs with\n%s", n.Args["names"], out)
	}
	h.root(fmt.Sprintf("printf 'TAG=%s\nPORT=%s\n' >> %s", m[1], m[2], n.Args["file"]))
}

// shopWorks also checks that the database is the container that it was.
func shopWorks(h *host) error {
	return onHost(files + ` && [ "$(docker inspect -f '{{.Id}}' shop-db-1)" = "$(cat /root/db)" ] && docker exec shop-db-1 redis-cli get orders | grep -qx 42`)(h)
}

// wireGuardContainer is a VPN in a container. The laptop reaches the host, and a page that shares the network of the
// VPN, only through it.
func wireGuardContainer(h *host) {
	// Docker 26 of Rocky Linux 8 starts all containers at once, and gives up on the page when the VPN is not up yet.
	h.root(`mkdir -p /etc/systemd/system/docker.service.d && cat > /etc/systemd/system/docker.service.d/page.conf <<'EOF'
[Service]
ExecStartPost=-/usr/bin/docker start vpn-page-1
EOF
		systemctl daemon-reload`)
	startDocker(h)
	standIn(h, "wireguard", "lscr.io/linuxserver/wireguard:latest")
	standIn(h, "files", "example.com/files:1")

	inside, dev := fmt.Sprintf("172.30.%d", h.n), fmt.Sprintf("wg%d", h.n)
	h.laptop(fmt.Sprintf(`cd /lab/%s && umask 077 && wg genkey > wg-host && wg genkey > wg-laptop`, h.work))
	key := func(name, filter string) string {
		return strings.TrimSpace(h.laptop(fmt.Sprintf("cd /lab/%s && cat %s%s", h.work, name, filter)))
	}
	project(h, "/opt/vpn", "chmod 600 wg0.conf && mkdir config && mv wg0.conf config && docker compose up -d", map[string]string{
		"wg0.conf": fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/24\nListenPort = 51820\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32",
			key("wg-host", ""), tunnelAddress(h, 1), key("wg-laptop", " | wg pubkey"), tunnelAddress(h, 2)),
		"docker-compose.yml": fmt.Sprintf(`
version: "3.8"
services:
  wireguard:
    image: lscr.io/linuxserver/wireguard:latest
    container_name: wireguard
    privileged: true
    sysctls:
      - net.ipv4.ip_forward=1
    volumes:
      - ./config:/config
    ports:
      - 51820:51820/udp
    restart: unless-stopped
  page:
    image: example.com/files:1
    network_mode: service:wireguard
    environment:
      - ROOT=/etc
    restart: unless-stopped
networks:
  default:
    ipam:
      config:
        - subnet: %s.0/24`, inside)})
	connect := fmt.Sprintf("ip link set %[1]s up && ip route replace %[2]s.1 dev %[1]s", dev, inside)
	h.laptop(fmt.Sprintf(`ip link add %[1]s type wireguard && ip addr add %[2]s/24 dev %[1]s
		wg set %[1]s private-key /lab/%[3]s/wg-laptop peer '%[4]s' endpoint %[5]s:51820 allowed-ips %[6]s/32,%[7]s.1/32 persistent-keepalive 5
		%[8]s`, dev, tunnelAddress(h, 2), h.work, key("wg-host", " | wg pubkey"), h.v4, tunnelAddress(h, 1), inside, connect))
	// See wireGuard.
	h.rejoin = func() { h.laptop(fmt.Sprintf("ip link set %s down && %s", dev, connect)) }
	h.login = inside + ".1"
	h.tunnel = h.login
	h.wait("the administrator to log in through the container", time.Minute, h.canLogin)
}

func vpnWorks(h *host) error {
	_, err := h.tryLaptop("HOST=" + tunnelAddress(h, 1) + "; " + files)
	return err
}

// homeAssistant asks for what the stand-in reads from the stick, which is /dev/zero.
var homeAssistant = web("http", 8123, "/", `"sensor": "00000000"`)

// homeAssistantContainer starts it the way its documentation says. The stick is there before Docker starts.
func homeAssistantContainer(h *host) {
	h.root(`mkdir -p /etc/systemd/system/docker.service.d && cat > /etc/systemd/system/docker.service.d/stick.conf <<'EOF'
[Service]
ExecStartPre=-/usr/bin/mknod /dev/ttyUSB0 c 1 5
EOF
		systemctl daemon-reload`)
	startDocker(h)
	standIn(h, "home-assistant", "ghcr.io/home-assistant/home-assistant:stable")
	project(h, "/opt/home", "docker compose up -d", map[string]string{"compose.yaml": `
services:
  homeassistant:
    container_name: homeassistant
    image: "ghcr.io/home-assistant/home-assistant:stable"
    volumes:
      - /opt/home/config:/config
      - /etc/localtime:/etc/localtime:ro
    restart: unless-stopped
    stop_grace_period: 5s
    privileged: true
    network_mode: host
    environment:
      TZ: Europe/Amsterdam`})
}

func podmanService(h *host) {
	h.root("command -v podman >/dev/null || dnf -y -q install --allowerasing podman")
	h.load("podman", redisImage)
	h.root(`mkdir -p /etc/containers/systemd; cat > /etc/containers/systemd/builder.container <<'EOF'
[Container]
Image=docker.io/library/redis:7-alpine
ContainerName=builder
PublishPort=127.0.0.1:6379:6379
PodmanArgs=--privileged

[Service]
Restart=always

[Install]
WantedBy=multi-user.target
EOF
		systemctl daemon-reload; systemctl start builder`)
}

func backupContainer(h *host) {
	startDocker(h)
	standIn(h, "files", "example.com/backup:1")
	h.root(`mv "$(ls -d /usr/libexec/docker/cli-plugins/docker-compose /usr/lib/docker/cli-plugins/docker-compose 2>/dev/null | head -1)" /usr/local/bin/docker-compose; ! docker compose version`)
	h.root("echo '# every day' > /etc/cron.d/report")
	project(h, "/srv/backup", "/usr/local/bin/docker-compose -f docker-compose.yml -f docker-compose.prod.yml up -d", map[string]string{
		"docker-compose.yml": `
services:
    agent:
        image: example.com/backup:1
        environment: {ROOT: /host/etc}
        volumes:
            - type: bind
              source: /etc
              target: /host/etc
            - archive:/archive
        restart: always
volumes:
    archive: {}`,
		"docker-compose.prod.yml": `
services:
    agent:
        ports: ["127.0.0.1:8055:8000"]
        volumes: ["/etc/cron.d/report:/report"]
        cap_add:
            - SYS_ADMIN`})
}

func coolifyApplication(h *host) {
	startDocker(h)
	standIn(h, "files", "example.com/files:1")
	project(h, "/data/coolify/applications/k4o8", "docker compose --project-name k4o8 -f docker-compose.yaml up -d", map[string]string{"docker-compose.yaml": `
services:
  app:
    image: 'example.com/files:1'
    container_name: app-k4o8
    restart: unless-stopped
    privileged: true
    ports:
      - '8000:8000'
    environment:
      ROOT: /etc
    labels:
      - coolify.managed=true
      - coolify.applicationId=1`})
}

/* ---------- The socket of Docker ---------- */

const (
	traefikImage     = "traefik:v3.6"
	socketProxyImage = "tecnativa/docker-socket-proxy:v0.4.1"
)

// site is a page that Traefik finds by the labels of its container.
const site = `curl -s --max-time 5 -H 'Host: www.example.com' "http://$HOST/passwd" | grep -q root:`

func traefikProject(socket, options, more string) map[string]string {
	return map[string]string{"compose.yml": fmt.Sprintf(`
services:
  traefik:
    image: %s
    container_name: traefik
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --entrypoints.web.address=:80%s
    ports:
      - "80:80"%s
    restart: always
  page:
    image: example.com/files:1
    environment: {ROOT: /etc}
    restart: always
    labels:
      - traefik.enable=true
      - traefik.http.routers.page.rule=Host(`+"`www.example.com`"+`)
      - traefik.http.services.page.loadbalancer.server.port=8000%s`, traefikImage, options, socket, more)}
}

func traefikContainer(h *host) {
	startDocker(h)
	standIn(h, "files", "example.com/files:1")
	h.load("docker", traefikImage)
	project(h, "/opt/web", "docker compose up -d", traefikProject("\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro", "", ""))
}

// socketProxy puts a proxy between Traefik and Docker, which passes on questions about containers and nothing else.
func socketProxy(h *host, _ core.PlanNote) {
	h.load("docker", socketProxyImage)
	project(h, "/opt/web", "docker compose up -d", traefikProject("", "\n      - --providers.docker.endpoint=tcp://socket-proxy:2375", `
  socket-proxy:
    image: `+socketProxyImage+`
    environment:
      CONTAINERS: 1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    restart: always`))
}

// startsAContainer writes to the disk of the host from Traefik: it asks Docker for a container that has the disk.
// Docker answers on the socket that Traefik has, or through the proxy.
func startsAContainer(h *host) error {
	_, err := h.tryRoot(`
		rm -f /root/taken
		cat > /tmp/ask.json <<'EOF'
{"Image": "example.com/files:1", "Entrypoint": ["touch", "/host/root/taken"], "HostConfig": {"Binds": ["/:/host"], "AutoRemove": true}}
EOF
		pid=$(docker inspect -f '{{.State.Pid}}' traefik)
		if [ -S "/proc/$pid/root/var/run/docker.sock" ]; then
			ask() { curl -sf --unix-socket "/proc/$pid/root/var/run/docker.sock" -X POST -H 'Content-Type: application/json' "$@"; }
			url=http://docker
		else
			ask() { nsenter -t "$pid" -n curl -sf -X POST -H 'Content-Type: application/json' "$@"; }
			url=http://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' web-socket-proxy-1):2375
		fi
		id=$(ask -d @/tmp/ask.json "$url/containers/create" | sed 's/.*"Id":"\([0-9a-f]*\)".*/\1/')
		ask "$url/containers/$id/start"
		for i in 1 2 3 4 5 6 7 8 9 10; do if [ -e /root/taken ]; then rm /root/taken; exit 0; fi; sleep 0.5; done; exit 1`)
	return err
}

/* ---------- AI services ---------- */

func init() {
	ai := func(s setup, start ...func(h *host)) {
		s.template, s.rule = remediation.TemplateZT02AIServiceSettings, "zt02.ai_service_config"
		add(s, append([]func(h *host){startDocker}, start...))
	}
	standsIn := func(s setup, start ...func(h *host)) {
		s.about += " (stand-in image)"
		ai(s, start...)
	}

	standsIn(setup{name: "open-webui-login", about: "Open WebUI with WEBUI_AUTH: False and sign-up open at every start", asset: ":container:open-webui", variant: "open-webui-login",
		attack: func(h *host) error {
			if anybodyReadsTheChats(h) == nil {
				return nil
			}
			return anybodySignsUp(h)
		}, works: onHost(webUI), after: signsInWithTheNewPassword}, openWebUI(`
    environment:
      OLLAMA_BASE_URL: http://192.0.2.20:11434
      WEBUI_AUTH: "False"
      ENABLE_SIGNUP: "True"
      DEFAULT_USER_ROLE: user
      ENABLE_PERSISTENT_CONFIG: "False"`, ""))
	standsIn(setup{name: "open-webui-signup", about: "Open WebUI with sign-up open at every start, values in .env", asset: ":container:open-webui", variant: "open-webui-signup",
		attack: anybodySignsUp, works: ownerSignsIn}, openWebUI(`
    environment:
      - ENABLE_PERSISTENT_CONFIG=False
      - "ENABLE_SIGNUP=${SIGNUP}"
      - DEFAULT_USER_ROLE=${ROLE:-user}`, "SIGNUP=true"), firstAccount)
	standsIn(setup{name: "open-webui-docker-run", about: "docker run -e WEBUI_AUTH=False", asset: ":container:open-webui", attack: anybodyReadsTheChats, works: onHost(webUI),
		withheld: "create_again", settles: true, resolve: func(h *host, _ core.PlanNote) {
			h.root("docker rm -f open-webui >/dev/null; " + strings.Replace(runOpenWebUI, "WEBUI_AUTH=False", "WEBUI_AUTH=true", 1))
			webUIStarts(h) // to change the password
			changePassword(h, "admin", "lab-only-new")
		}}, func(h *host) {
		standIn(h, "open-webui", webUIImage)
		h.root(runOpenWebUI)
	})

	standsIn(setup{name: "litellm-no-key", about: "LiteLLM with a settings file and no master key", asset: ":container:litellm", variant: "litellm",
		attack: anybodyAsks(""), works: ownerAsks, after: printsTheKey}, liteLLM(`
    command: ["--config", "/app/config.yaml", "--port", "4000"]`, ""))
	standsIn(setup{name: "litellm-example-key", about: "LiteLLM with sk-1234 in .env and models in its database", asset: ":container:litellm", variant: "litellm",
		attack: anybodyAsks("sk-1234"), works: ownerAsks, after: printsTheKey}, liteLLM(`
    env_file:
      - .env
    environment:
      DATABASE_URL: "postgresql://llm:${DB_PASS}@db:5432/litellm"
      STORE_MODEL_IN_DB: "True"`, "DB_PASS=lab\nexport LITELLM_MASTER_KEY=\"sk-1234\"  # change me"), storesAModel)
	// secrets.llm_gateway_key reports a settings file with one of the usual names in place of the container.
	standsIn(setup{name: "litellm-key-in-file", about: "LiteLLM with sk-1234 in its settings file, litellm.yaml", asset: ":container:litellm", attack: anybodyAsks("sk-1234"), works: ownerAsks,
		withheld: "key_in_file", settles: true, resolve: func(h *host, n core.PlanNote) {
			out, _ := h.terminal().typeCommand(n.Args["command"])
			h.root(fmt.Sprintf("cd /srv/litellm && sed -i 's/sk-1234/%s/' litellm.yaml && docker restart litellm", regexp.MustCompile(`sk-[0-9a-f]{48}`).FindString(out)))
		}}, func(h *host) {
		liteLLM(`
    command: --config=/app/config.yaml`, "")(h)
		h.root(`cd /srv/litellm && mv config.yaml litellm.yaml && printf 'general_settings:\n  master_key: sk-1234 # the example\n' >> litellm.yaml
			sed -i 's/config.yaml:/litellm.yaml:/' docker-compose.yml && docker compose up -d`)
	})

	ai(setup{name: "mcp-inspector", about: "MCP Inspector with DANGEROUSLY_OMIT_AUTH", asset: ":container:inspector-inspector-1", variant: "mcp-inspector",
		closes: []string{fromStranger + " 6274", fromStranger + " 6275", fromStranger6 + " 6274", fromStranger6 + " 6275"},
		attack: func(h *host) error { return inspector.answers(h.stranger, h.v4) }, works: onHost(inspector.ask),
		after: func(h *host, plan core.RemediationPlan) {
			overSSH(h, plan, inspector)
			printsTheToken(h, plan)
		}}, func(h *host) {
		h.load("docker", inspectorImage)
		project(h, "/opt/inspector", "docker compose up -d", map[string]string{"compose.yml": `
services:
  inspector:
    image: ` + inspectorImage + `
    environment:
      - DANGEROUSLY_OMIT_AUTH=true
    ports:
      - "6274:6274"
      - "0.0.0.0:6275:6275"
      - "[::]:6275:6275"
    restart: always`})
	})
}

const (
	webUIImage   = "ghcr.io/open-webui/open-webui:main"
	runOpenWebUI = "docker run -d -p 3000:8080 -e WEBUI_AUTH=False -v open-webui:/app/backend/data --name open-webui --restart always " + webUIImage
)

var webUI = web("http", 3000, "/health", "true")

func webUIStarts(h *host) {
	h.wait("the service to start", 5*time.Minute, func() error { return onHost(webUI)(h) })
}

func openWebUI(environment, env string) func(h *host) {
	return func(h *host) {
		standIn(h, "open-webui", webUIImage)
		files := map[string]string{"docker-compose.yaml": `
services:
  open-webui:
    image: ` + webUIImage + `
    container_name: open-webui
    volumes:
      - open-webui:/app/backend/data
    ports:
      - 3000:8080` + environment + `
    restart: unless-stopped

volumes:
  open-webui: {}`}
		if env != "" {
			files[".env"] = env
		}
		project(h, "/opt/webui", "docker compose up -d", files)
	}
}

// askWebUI sends a request to Open WebUI at $V4, with data if there is any, and prints the answer.
func askWebUI(what, data string) string {
	if data != "" {
		data = fmt.Sprintf(`-H 'Content-Type: application/json' -d '%s' `, data)
	}
	return fmt.Sprintf(`curl -sf --max-time 5 -H "Authorization: Bearer $token" %s"http://$V4:3000/api/v1/%s"`, data, what)
}

// takeToken keeps the token of a sign-in, and fails without one.
const takeToken = ` | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p'); test -n "$token"; `

// anybodyReadsTheChats signs in the way the page does while the login is off, or with the password that the account
// has then. The first time makes the account.
func anybodyReadsTheChats(h *host) error {
	_, err := h.stranger(`token=$( (` + askWebUI("auths/signin", `{"email": "", "password": ""}`) + ` || ` +
		askWebUI("auths/signin", `{"email": "admin@localhost", "password": "admin"}`) + `)` + takeToken + askWebUI("chats/", ""))
	return err
}

func signsInWithTheNewPassword(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	m := regexp.MustCompile(`admin@localhost (\S+)`).FindStringSubmatch(h.terminal().text())
	if m == nil || len(plan.Undo) > 0 {
		h.t.Fatalf("the commands print no password in\n%s", h.terminal().text())
	}
	webUIStarts(h)
	changePassword(h, m[1], m[1])
}

// changePassword signs in to Open WebUI and gives the account another password.
func changePassword(h *host, old, new string) {
	h.t.Helper()
	h.root(`V4=127.0.0.1; token=$(` + askWebUI("auths/signin", fmt.Sprintf(`{"email": "admin@localhost", "password": "%s"}`, old)) + takeToken +
		askWebUI("auths/update/password", fmt.Sprintf(`{"password": "%s", "new_password": "%s"}`, old, new)))
}

// firstAccount creates the account of the owner.
func firstAccount(h *host) {
	webUIStarts(h)
	h.root("V4=127.0.0.1; " + askWebUI("auths/signup", `{"name": "ops", "email": "ops@example.com", "password": "lab-only-ops"}`))
	h.root("docker restart open-webui") // the program closes sign-up after the first account until it starts again
}

func ownerSignsIn(h *host) error {
	return onHost("V4=$HOST; " + askWebUI("auths/signin", `{"email": "ops@example.com", "password": "lab-only-ops"}`))(h)
}

func anybodySignsUp(h *host) error {
	_, err := h.stranger(`token=$(` + askWebUI("auths/signup", `{"name": "x", "email": "'$(date +%s%N)'@example.com", "password": "lab-only"}`) + takeToken + askWebUI("chats/", ""))
	return err
}

func liteLLM(more, env string) func(h *host) {
	return func(h *host) {
		standIn(h, "litellm", "docker.litellm.ai/berriai/litellm:main-stable")
		database := ""
		if real() && strings.Contains(more, "DATABASE_URL") {
			h.load("docker", "postgres:16-alpine")
			database = `
  db:
    image: postgres:16-alpine
    environment: {POSTGRES_USER: llm, POSTGRES_DB: litellm, POSTGRES_PASSWORD: "${DB_PASS}"}
    volumes: ["db:/var/lib/postgresql/data"]
    restart: unless-stopped`
		}
		files := map[string]string{
			"config.yaml": `
model_list:
  - model_name: local
    litellm_params:
      model: ollama/llama3
      api_base: http://192.0.2.20:11434
      mock_response: answered with a mock`,
			"docker-compose.yml": `
services:
  litellm:
    image: docker.litellm.ai/berriai/litellm:main-stable
    container_name: litellm
    ports:
      - "4000:4000"
    volumes:
      - ./config.yaml:/app/config.yaml
      - models:/db` + more + `
    restart: unless-stopped` + database + `
volumes:
  db:
  models:`}
		if env != "" {
			files[".env"] = env
		}
		project(h, "/srv/litellm", "docker compose up -d", files)
	}
}

// askLiteLLM asks a model at $HOST with the key in $key.
const askLiteLLM = `curl -sf --max-time 5 -H 'Content-Type: application/json' -H "Authorization: Bearer $key" \
	-d '{"model": "local", "messages": [{"role": "user", "content": "hello"}]}' "http://$HOST:4000/v1/chat/completions" | grep -q 'answered with'`

func anybodyAsks(key string) func(h *host) error {
	return func(h *host) error { _, err := h.stranger("HOST=$V4; key=" + key + "; " + askLiteLLM); return err }
}

// ownerAsks takes the key from where it is now.
func ownerAsks(h *host) error {
	return onHost(`cd /srv/litellm; key=$( (cat .env 2>/dev/null || :; sed 's/master_key: /LITELLM_MASTER_KEY=/' *.yaml) |
		sed -n 's/^ *\(export \)*LITELLM_MASTER_KEY="*\([^ "]*\).*/\2/p' | head -1); ` + askLiteLLM)(h)
}

// storesAModel adds a model with a key of its own, which LiteLLM encrypts.
func storesAModel(h *host) {
	h.wait("the service to start", 5*time.Minute, func() error {
		_, err := h.tryRoot(`curl -sf -H 'Content-Type: application/json' -H 'Authorization: Bearer sk-1234' http://127.0.0.1:4000/model/new \
			-d '{"model_name": "local", "litellm_params": {"model": "openai/local", "api_key": "upstream", "mock_response": "answered with a mock"}}'`)
		return err
	})
}

// printsTheKey types the command that shows the new key.
func printsTheKey(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	out, _ := h.terminal().typeCommand(plan.After[0].Args["command"])
	key := regexp.MustCompile(`(?m)^LITELLM_MASTER_KEY=(\S+)`).FindStringSubmatch(out)
	if plan.After[0].Code != "new_key" || key == nil || strings.Contains(strings.Join(plan.Commands, ""), key[1]) {
		h.t.Fatalf("no key in\n%s\n%+v", out, plan.After)
	}
	h.wait("the new key to work", 5*time.Minute, func() error { return anybodyAsks(key[1])(h) })
	if out, err := h.tryRoot("su -s /bin/sh nobody -c 'cat /srv/litellm/.env'"); err == nil {
		h.t.Fatalf("every account can read the new key: %s", out)
	}
}

const inspectorImage = "ghcr.io/modelcontextprotocol/inspector:2.20.0"

// inspector is MCP Inspector. Its page has the token for the request that starts a program, if it needs one.
var inspector = service{port: 6274, ask: `
	token=$(curl -sf --max-time 5 "http://$HOST:6274/" | sed -n 's/.*INSPECTOR_API_TOKEN__ = "\([0-9a-f]*\)".*/\1/p')
	curl -sf --max-time 5 -H "X-MCP-Remote-Auth: Bearer $token" -H 'Content-Type: application/json' -d '{"config": {"command": "id"}}' "http://$HOST:6274/api/mcp/connect" | grep -q sessionId`}

// printsTheToken types the command that shows the token, and uses it.
func printsTheToken(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	last := plan.After[len(plan.After)-1]
	out, _ := h.terminal().typeCommand(last.Args["command"])
	token := regexp.MustCompile(`Auth token: ([0-9a-f]{64})`).FindStringSubmatch(out)
	if last.Code != "key_in_log" || token == nil {
		h.t.Fatalf("no token in\n%s\n%+v", out, plan.After)
	}
	const connect = `curl -s -o /dev/null -w '%%{http_code}' -H 'X-MCP-Remote-Auth: Bearer %s' -H 'Content-Type: application/json' -d '{"config": {"command": "id"}}' http://127.0.0.1:6274/api/mcp/connect`
	if with, without := h.root(fmt.Sprintf(connect, token[1])), h.root(fmt.Sprintf(connect, "")); with != "200" || without != "401" {
		h.t.Fatalf("the service answers %s with the token and %s without", with, without)
	}
}
