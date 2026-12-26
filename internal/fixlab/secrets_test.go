//go:build fixlab

package fixlab

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// inUse is what the applications log in to their databases with, and changed what they get when it has to go.
	inUse   = "lab-only-7Qx"
	changed = "lab-only-8Rz"

	// deploy brings the files of an application, shop runs it, and guest has nothing to do with it.
	accounts = `
		for a in deploy guest; do useradd -m -s /bin/bash $a; done
		useradd -r -s "$(command -v nologin)" shop
	`
	phpImage      = "php:8-fpm-alpine"
	postgresImage = "postgres:16-alpine"
	mariadbImage  = "mariadb:11"
	nginxImage    = "nginx:1-alpine"
	caddyImage    = "caddy:2-alpine"
)

func init() {
	add := func(template, rule string, s setup) {
		s.template, s.rule = template, cmp.Or(s.rule, rule)
		make := s.make
		s.make = func(h *host) {
			// As on servers of a provider. The tools for text work with characters there, not with bytes.
			h.root("echo LANG=C.UTF-8 | tee /etc/default/locale > /etc/locale.conf")
			make(h)
			h.wait("the application to start", 2*time.Minute, func() error { return s.works(h) })
			printsNoValues(h)
		}
		setups = append(setups, s)
	}

	env := func(s setup) { add(remediation.TemplateZT01EnvTokenRotate, "secrets.static_env_token", s) }
	env(setup{name: "service", about: ".env with mode 644, service with an account of its own", asset: ":file:/srv/shop/.env", variant: "group",
		make: func(h *host) { shop(h, "/srv/shop", "deploy", "shop") }, attack: guestReads("/srv/shop/.env"), works: shopAnswers})
	env(setup{name: "root", about: ".env with mode 644, service of root", asset: ":file:/opt/shop/.env", variant: "mode",
		make: func(h *host) { shop(h, "/opt/shop", "root", "root") }, attack: guestReads("/opt/shop/.env"), works: shopAnswers})
	env(setup{name: "php", about: ".env with mode 644, nginx and PHP-FPM without idle workers", asset: ":file:/var/www/shop/.env", variant: "group",
		make: func(h *host) { phpShop(h, "/var/www/shop/public") }, attack: guestReads("/var/www/shop/.env"), works: phpAnswers})
	env(setup{name: "releases", about: ".env with mode 644, a link to it in every release of a PHP application", asset: ":file:" + sharedEnv, variant: "group",
		make: func(h *host) { releases(h, "/public") }, attack: guestReads(sharedEnv), works: phpAnswers})
	env(setup{name: "php-docker", about: ".env with mode 644, nginx on the host and PHP-FPM in Docker Compose", asset: ":file:/srv/shop/.env", variant: "group",
		make: phpInDocker, attack: guestReads("/srv/shop/.env"), works: phpAnswers})
	env(setup{name: "two-accounts", about: ".env with mode 644, a service and a cron job with an account each", asset: ":file:/srv/shop/.env",
		withheld: "no_common_group", variant: "group",
		make: func(h *host) {
			shop(h, "/srv/shop", "deploy", "shop")
			h.root(`useradd -r -s "$(command -v nologin)" report
				echo '*/5 * * * * report . /srv/shop/.env && test -n "$REDIS_PASSWORD"' > /etc/cron.d/shop-report`)
		},
		resolve: func(h *host, n core.PlanNote) {
			if !strings.Contains(n.Args["accounts"], "shop (") || !strings.Contains(n.Args["accounts"], "report (") {
				h.t.Fatalf("not the accounts: %+v", n)
			}
			h.root("groupadd shop-env; for a in shop report; do usermod -aG shop-env $a; done; systemctl restart shop")
			h.wait("the application to start", time.Minute, func() error { return shopAnswers(h) })
		},
		attack: guestReads("/srv/shop/.env"),
		works: func(h *host) error {
			if _, err := h.tryRoot(`runuser -u report -- sh -c '. /srv/shop/.env && test "$REDIS_PASSWORD" = ` + inUse + `'`); err != nil {
				return fmt.Errorf("the cron job: %w", err)
			}
			return shopAnswers(h)
		}})
	env(setup{name: "dokploy", about: "Dokploy (stand-in), .env of an application in /etc/dokploy", asset: ":file:" + dokployApp + "/.env", variant: "platform",
		make: dokploy, attack: guestReads(dokployApp + "/.env"), works: dokployWorks})
	const awsKeys = "/home/deploy/.aws/credentials"
	env(setup{name: "cloud-keys", about: "keys of the AWS CLI with mode 644, open home directory", rule: "secrets.credential_file", asset: awsKeys, variant: "mode",
		make: func(h *host) {
			h.root(accounts + "chmod 755 /home/deploy")
			h.as("deploy", "mkdir .aws; printf '[default]\\naws_access_key_id = lab\\naws_secret_access_key = "+inUse+"\\n' > .aws/credentials")
		},
		attack: guestReads(awsKeys),
		works:  func(h *host) error { _, err := h.tryAs("deploy", "grep -q "+inUse+" .aws/credentials"); return err }})
	env(setup{name: "git", about: ".env in a git repository, changed on the server since", rule: "secrets.in_git", asset: ":file:/srv/shop/.env", withheld: "env_in_git",
		make: func(h *host) {
			shop(h, "/srv/shop", "deploy", "shop")
			h.root("install -d -o deploy -g deploy /srv/git")
			h.as("deploy", "cd /srv/shop\n"+intoGit)
			// People change it on the server too, and git does not pull over that.
			h.as("deploy", "echo MODE=production >> /srv/shop/.env")
		},
		attack: guestFindsInHistory, works: shopAnswers, steps: outOfGit})

	compose := func(s setup) {
		add(remediation.TemplateZT01ComposeSecretRotate, "secrets.plaintext_compose_credential", s)
	}
	compose(setup{name: "shared", about: "Compose file with mode 644, administrator in the group docker", asset: ":repo:/opt/shop/docker-compose.yml", variant: "group",
		make: sharedCompose, attack: guestReads("/opt/shop/docker-compose.yml"),
		works: func(h *host) error {
			if _, err := h.tryRoot("runuser -u " + adminUser + " -- docker compose -f /opt/shop/docker-compose.yml config -q"); err != nil {
				return fmt.Errorf("docker compose without sudo: %w", err)
			}
			return countsOrders(h)
		}})
	compose(setup{name: "env-mounted", about: "Compose file in a git repository, container with .env and an account of its own", rule: "secrets.in_git",
		asset: ":repo:/srv/shop/compose.yaml", variant: "env_file", make: envMounted, attack: deployCommits,
		works: func(h *host) error {
			_, err := h.tryRoot("docker exec shop-web-1 grep -qx MODE=production /app/.env")
			return err
		},
		after: commitCompose, leaves: []string{`^file srv/shop/\.git[/ ]`, "^file srv/git/"}})
	compose(setup{name: "git", about: "Compose file and .env in a git repository", rule: "secrets.in_git", asset: ":repo:/srv/shop/compose.yaml",
		withheld: "env_in_git_first", variant: "env_file", make: composeInGit,
		resolve: func(h *host, n core.PlanNote) { h.as("deploy", n.Args["command"]) },
		attack:  deployCommits, works: composeInGitWorks, after: commitCompose,
		leaves: []string{`^file srv/shop/\.git[/ ]`, "^file srv/git/"}})

	site := func(s setup) { add(remediation.TemplateZT01SecretOnWebsite, "secrets.on_website", s) }
	site(setup{name: "nginx", about: "nginx and PHP-FPM, root directory with .env", asset: ":file:/var/www/shop/.env", variant: "nginx",
		make: func(h *host) { phpShop(h, "/var/www/shop") }, attack: strangerDownloads(".env"), works: phpAnswers})
	site(setup{name: "releases", about: "nginx and PHP-FPM, root directory with a link to .env", asset: ":file:" + sharedEnv, variant: "nginx",
		make: func(h *host) { releases(h, "") }, attack: strangerDownloads(".env"), works: phpAnswers})
	site(setup{name: "two-sites", about: "nginx, two websites in one file that have the same root directory", asset: ":file:/var/www/shop/.env", variant: "nginx",
		make: twoSites, attack: strangerDownloads(".env", "www.example.com"), works: func(h *host) error {
			if _, err := h.stranger(visit + "/files/ | grep -qx files"); err != nil {
				return err
			}
			return pagesOpen("www.example.com")(h)
		}})
	site(setup{name: "baota", about: "nginx of BT Panel (stand-in), .env in /www/wwwroot", asset: ":file:/www/wwwroot/shop.example.com/.env", variant: "nginx",
		make: baota, attack: strangerDownloads(".env"), works: pagesOpen()})
	site(setup{name: "1panel", about: "OpenResty of 1Panel (stand-in), .env in the site directory", asset: ":file:/opt/1panel/www/sites/shop.example.com/index/.env", variant: "nginx_container",
		make: onePanelSites, attack: strangerDownloads(".env"), works: pagesOpen()})
	site(setup{name: "own-nginx", about: "nginx that an account runs from its home directory", asset: ":file:/home/deploy/site/.env", withheld: "site_by_hand",
		make: ownNginx, attack: strangerDownloads(".env"), works: pagesOpen(),
		steps: func(h *host, plan core.RemediationPlan) {
			n := noteOf(h, plan.Before, "site_by_hand")
			h.as("deploy", "sed -i '/server_name/r /dev/stdin' "+n.Args["config"]+" <<'EOF'\n"+n.Args["rule"]+"\nEOF\nkill -HUP \"$(cat nginx/pid)\"; sleep 1")
		}})
	site(setup{name: "apache", about: "Apache package, Compose file in /var/www/html", asset: ":repo:/var/www/html/docker-compose.yml", variant: "apache",
		make: apacheSite, attack: strangerDownloads("docker-compose.yml"), works: pagesOpen()})
	site(setup{name: "caddy", about: "Caddy as its package runs it, .env in the site directory", asset: ":file:/srv/shop/.env", variant: "caddy",
		make: caddySite, attack: strangerDownloads(".env"), works: pagesOpen()})
	site(setup{name: "caddy-two-sites", about: "Caddy, two websites in one file that have the same root directory", asset: ":file:/srv/shop/.env", variant: "caddy",
		make: func(h *host) {
			caddySite(h)
			h.root("printf '\\nhttp://www.example.com { # " + gbk + "\\n\\troot * /srv/shop\\n\\tfile_server\\n}' >> /etc/caddy/Caddyfile; systemctl reload caddy")
		},
		attack: strangerDownloads(".env", "www.example.com"), works: pagesOpen("www.example.com")})
	site(setup{name: "caddy-docker", about: "Caddy in Docker Compose, .env in the site directory", asset: ":file:/opt/shop/site/.env", variant: "caddy_container",
		make: caddyInDocker, attack: strangerDownloads(".env"), works: pagesOpen()})

	known := func(s setup) { add(remediation.TemplateZT01DefaultPassword, "secrets.default_password", s) }
	known(setup{name: "compose", about: "PostgreSQL in Docker Compose, password postgres", asset: ":container:shop-db-1", withheld: "default_in_use",
		make: func(h *host) { shopWithDatabase(h, "postgres", "ports: ['5432:5432']", "0600") },
		attack: func(h *host) error {
			_, err := h.stranger(`PGCONNECT_TIMEOUT=5 PGPASSWORD=postgres psql -h "$V4" -U shop -tAc 'select 1'`)
			return err
		},
		works: countsOrders, steps: newPostgresPassword})
	known(setup{name: "run", about: "MariaDB with docker run, password of its manual", asset: ":container:db", withheld: "default_in_use",
		make: mariadbByHand,
		attack: func(h *host) error {
			_, err := h.stranger(`mysql --skip-ssl --connect-timeout=5 -h "$V4" -u root -pmy-secret-pw -e 'select 1'`)
			return err
		},
		// The settings of the container and the database have to agree.
		works: func(h *host) error {
			_, err := h.tryRoot(`docker exec db sh -c 'mariadb -u root -p"$MARIADB_ROOT_PASSWORD" -Ne "select count(*) from shop.orders"' | grep -qx 3`)
			return err
		},
		steps: newMariaDBPassword})
}

// as runs a script on the host as one of its accounts.
func (h *host) as(account, script string) string {
	h.t.Helper()
	out, err := h.tryAs(account, script)
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *host) tryAs(account, script string) (string, error) {
	home := "/home/" + account
	return docker(strings.NewReader("umask 022\n"+script), "exec", "-i", "-u", account, "-e", "HOME="+home, "-w", home, h.name, "sh", "-e")
}

// printsNoValues checks that no password is in what the audit reads over SSH.
func printsNoValues(h *host) {
	h.t.Helper()
	const collector = "/usr/local/bin/kyuu-readonly-collect.sh"
	for _, command := range []string{collector + " --read-protected", "runuser -u kyuu-ro -- " + collector} {
		if line := regexp.MustCompile(`.*only.7Qx.*`).FindString(h.root(command)); line != "" {
			h.t.Fatalf("the collector prints a password: %s", line)
		}
	}
}

func guestReads(file string) func(h *host) error {
	return func(h *host) error {
		_, err := h.tryAs("guest", fmt.Sprintf("grep -q %s %s", inUse, file))
		return err
	}
}

func noteOf(h *host, notes []core.PlanNote, code string) core.PlanNote {
	h.t.Helper()
	i := slices.IndexFunc(notes, func(n core.PlanNote) bool { return n.Code == code })
	if i < 0 {
		h.t.Fatalf("no note %s in %+v", code, notes)
	}
	return notes[i]
}

/* ---------- Applications with a .env file ---------- */

// shopRedis starts Redis with a password. Red Hat 10 has Valkey.
const shopRedis = `
	for f in /etc/redis/redis.conf /etc/redis.conf /etc/valkey/valkey.conf; do
		if [ -e "$f" ]; then printf '\nrequirepass ` + inUse + `\n' >> "$f"; fi
	done
	for u in redis-server redis valkey; do
		if [ -e "/usr/lib/systemd/system/$u.service" ]; then systemctl enable -q --now "$u"; fi
	done
`

// shop is an application that logs in to Redis with the password in its .env file. owner brings its files, and account
// runs it.
func shop(h *host, dir, owner, account string) {
	h.root(accounts + shopRedis + fmt.Sprintf(`
		install -d %[1]s && cd %[1]s
		echo REDIS_PASSWORD=%[2]s > .env
		cat > app.py <<'EOF'
import http.server, socket

class Shop(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        settings = dict(line.strip().split("=", 1) for line in open(".env"))
        with socket.create_connection(("127.0.0.1", 6379), 5) as db:
            db.sendall(("AUTH %%s\r\nPING\r\n" %% settings["REDIS_PASSWORD"]).encode())
            answers = db.makefile("rb")
            ok = answers.readline() == b"+OK\r\n" and answers.readline() == b"+PONG\r\n"
        self.send_response(200 if ok else 500)
        self.end_headers()

http.server.HTTPServer(("127.0.0.1", 8000), Shop).serve_forever()
EOF
		chown -R %[3]s:%[3]s .
		printf '%%s\n' '[Unit]' 'After=network.target' '[Service]' User=%[4]s WorkingDirectory=%[1]s 'ExecStart=/usr/bin/python3 app.py' Restart=always \
			'[Install]' WantedBy=multi-user.target > /etc/systemd/system/shop.service
		systemctl enable -q --now shop`, dir, inUse, owner, account))
}

func shopAnswers(h *host) error {
	_, err := h.tryRoot("curl -sf -o /dev/null http://127.0.0.1:8000/")
	return err
}

// phpShop is an application of PHP in /var/www/shop, with a website that begins in root.
func phpShop(h *host, root string) {
	h.root(accounts + shopRedis + fmt.Sprintf(`
		install -d %[1]s
		echo REDIS_PASSWORD=%[2]s > /var/www/shop/.env
		cat > %[1]s/index.php <<'EOF'
%[3]sEOF
		install -d %[1]s/.well-known/acme-challenge && echo challenge > %[1]s/.well-known/acme-challenge/x
		chown -R deploy:deploy /var/www/shop
		sed -i 's/^pm = .*/pm = ondemand/; s/^;*pm.process_idle_timeout.*/pm.process_idle_timeout = 1s/' $(ls -d /etc/php/*/fpm/pool.d/www.conf /etc/php-fpm.d/www.conf 2>/dev/null)
		systemctl enable -q --now "$(cd /usr/lib/systemd/system && ls php*fpm.service)"
		cat > /etc/nginx/conf.d/shop.conf <<'EOF'
server {
    listen 80;
    listen [::]:80;
    server_name shop.example.com;
    root %[1]s;
    index index.php;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }
    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:SOCKET;
    }
}
EOF
		sed -i "s|SOCKET|$(ls /run/php/php*-fpm.sock /run/php-fpm/www.sock 2>/dev/null | head -n 1)|" /etc/nginx/conf.d/shop.conf
		systemctl enable -q --now nginx`, root, inUse, phpPage("/var/www/shop/.env", "127.0.0.1")))
}

const sharedEnv = "/var/www/shop/shared/.env"

// releases puts the application of phpShop where Capistrano and Deployer have it. The website begins in the directory
// public of the release that runs.
func releases(h *host, public string) {
	phpShop(h, "/var/www/shop/current"+public)
	h.root(`cd /var/www/shop
		sed -i 's|/var/www/shop/.env|/var/www/shop/current/.env|' current` + public + `/index.php
		install -d releases/1 shared; mv current releases/2; mv .env shared/
		for r in 1 2; do ln -s ../../shared/.env releases/$r/.env; done
		ln -s releases/2 current
		chown -hR deploy:deploy .`)
}

// phpPage logs in to Redis with the password in a .env file.
func phpPage(env, db string) string {
	return fmt.Sprintf(`<?php
$env = parse_ini_file('%s');
$db = fsockopen('%s', 6379, $code, $text, 5);
fwrite($db, "AUTH {$env['REDIS_PASSWORD']}\r\nPING\r\n");
echo trim(fgets($db)), trim(fgets($db));
`, env, db)
}

// phpInDocker has PHP in a container that starts as root. Its workers have an account that the host does not know.
func phpInDocker(h *host) {
	h.root(`systemctl enable -q --now docker
		# PHP on the host would be a second program that needs the file.
		if command -v apt-get >/dev/null; then apt-get purge -qq 'php*-fpm' 2>&1; else rpm -e php-fpm; fi`)
	h.load("docker", redisImage)
	h.load("docker", phpImage)
	h.root(accounts + fmt.Sprintf(`
		install -d /srv/shop/public/.well-known/acme-challenge && cd /srv/shop
		echo challenge > public/.well-known/acme-challenge/x
		echo REDIS_PASSWORD=%[1]s > .env
		cat > public/index.php <<'EOF'
%[2]sEOF
		cat > docker-compose.yml <<'EOF'
services:
  db:
    image: %[3]s
    restart: always
    command: redis-server --requirepass ${REDIS_PASSWORD}
  php:
    image: %[4]s
    restart: always
    ports: ["127.0.0.1:9000:9000"]
    volumes: [".:/var/www/html"]
EOF
		chown -R deploy:deploy .
		docker compose up -d 2>&1
		cat > /etc/nginx/conf.d/shop.conf <<'EOF'
server {
    listen 80;
    listen [::]:80;
    server_name shop.example.com;
    root /srv/shop/public;

    location / {
        try_files $uri /index.php;
    }
    location = /index.php {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME /var/www/html/public/index.php;
        fastcgi_pass 127.0.0.1:9000;
    }
}
EOF
		systemctl enable -q --now nginx`, inUse, phpPage("/var/www/html/.env", "db"), redisImage, phpImage))
}

func phpAnswers(h *host) error {
	if _, err := h.tryRoot("curl -sf -H 'Host: shop.example.com' http://127.0.0.1/ | grep -qx '+OK+PONG'"); err != nil {
		return err
	}
	_, err := h.stranger(visit + "/.well-known/acme-challenge/x | grep -qx challenge")
	return err
}

const dokployApp = "/etc/dokploy/compose/shop-1a2b3c/code"

// dokploy has a small container with the name of the platform, whose own image is large.
func dokploy(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", redisImage)
	h.root(accounts + fmt.Sprintf(`
		install -d -m 0777 /etc/dokploy && install -d %[1]s && cd %[1]s
		echo REDIS_PASSWORD=%[2]s > .env
		cat > docker-compose.yml <<'EOF'
services:
  db:
    image: %[3]s
    restart: always
    command: redis-server --requirepass ${REDIS_PASSWORD}
  web:
    image: %[3]s
    restart: always
    command: sleep infinity
    env_file: .env
EOF
		docker compose -p shop-1a2b3c up -d 2>&1
		docker run -d --name dokploy --restart always -v /etc/dokploy:/etc/dokploy %[3]s sleep infinity`, dokployApp, inUse, redisImage))
}

// dokployWorks lets the platform write the file again, and the application log in.
func dokployWorks(h *host) error {
	_, err := h.tryRoot(fmt.Sprintf(`
		docker exec dokploy sh -ec 'cd %s; cp .env .env.new; chmod 644 .env.new; mv .env.new .env'
		docker exec shop-1a2b3c-web-1 sh -c 'redis-cli -h db -a "$REDIS_PASSWORD" --no-auth-warning ping' | grep -qx PONG`, dokployApp))
	return err
}

/* ---------- Repositories ---------- */

// intoGit puts the files of the current directory into a repository. deploy works on them in its home directory.
const intoGit = `
	git config --global user.name deploy; git config --global user.email deploy@example.com; git config --global init.defaultBranch main
	git init -q; git add .; git commit -qm 'First version'
	git clone -q --bare . /srv/git/shop.git
	git remote add origin /srv/git/shop.git; git fetch -q; git branch -q -u origin/main
	git clone -q /srv/git/shop.git ~/shop
`

// guestFindsInHistory logs in to the database with a password from any version of the files.
func guestFindsInHistory(h *host) error {
	_, err := h.tryAs("guest", `
		git config --global safe.directory '*'
		rm -rf copy; git clone -q /srv/git/shop.git copy
		for p in $(git -C copy log -p | sed -n 's/^+REDIS_PASSWORD=//p'); do
			if bash -c 'exec 3<>/dev/tcp/127.0.0.1/6379; printf "AUTH $1\r\n" >&3; head -n 1 <&3' login "$p" | grep -q OK; then exit 0; fi
		done
		exit 1`)
	return err
}

func outOfGit(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	h.as("deploy", "cd ~/shop\n"+noteOf(h, plan.Before, "env_in_git").Args["command"])
	h.as("deploy", "cd /srv/shop\n"+noteOf(h, plan.Before, "env_in_git_pull").Args["command"]+"\ngrep -q MODE=production .env")
	if n := noteOf(h, plan.After, "git_has_another"); n.Args["keys"] != "REDIS_PASSWORD" {
		h.t.Fatalf("not the password that is in the repository: %+v", n)
	}
	h.root(fmt.Sprintf(`
		for f in /srv/shop/.env /etc/redis/redis.conf /etc/redis.conf /etc/valkey/valkey.conf; do if [ -e "$f" ]; then sed -i 's/%s/%s/' "$f"; fi; done
		for u in redis-server redis valkey; do if systemctl is-active -q "$u"; then systemctl restart "$u"; fi; done`, inUse, changed))
	h.wait("the database", time.Minute, func() error { return shopAnswers(h) })
}

// composeInGit has a password with characters that mean something in Compose files and .env files, in every way to
// write it there.
func composeInGit(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", redisImage)
	h.root(accounts + "usermod -aG docker deploy; install -d -o deploy -g deploy /srv/shop /srv/git")
	h.as("deploy", fmt.Sprintf(`
		cd /srv/shop
		cat > compose.yaml <<'EOF'
services:
  db:
    image: %[1]s
    restart: always
    command: ["redis-server", "--requirepass", "lab$$only#7Qx"]
    healthcheck:
      test: ["CMD", "redis-cli", "-a", "lab$$only#7Qx", "ping"]
  web:
    image: %[1]s
    restart: always
    command: sleep infinity
    env_file: .env
    environment:
      - DB_HOST=db
      - "REDIS_PASSWORD=lab$$only#7Qx"
    depends_on: [db]
  mail:
    image: %[1]s
    restart: always
    command: sleep infinity
    environment:
      SMTP_PASS: %[2]s # sends the invoices
      IMAP_PASS: ${MAIL_PASS:-%[2]s}
EOF
		printf MODE=production > .env
		%[3]s
		docker compose up -d 2>&1`, redisImage, inUse, intoGit))
}

// envMounted has a program in a container that reads .env itself, with an account that the host does not know.
func envMounted(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", redisImage)
	h.root(accounts + "usermod -aG docker deploy; install -d -o deploy -g deploy /srv/shop /srv/git")
	h.as("deploy", fmt.Sprintf(`
		cd /srv/shop
		cat > compose.yaml <<'EOF'
services:
  db:
    image: %[1]s
    restart: always
    command: ["redis-server", "--requirepass", "%[2]s"]
  web:
    image: %[1]s
    restart: always
    command: sleep infinity
    user: "1500:1500"
    volumes: ["./.env:/app/.env:ro"]
EOF
		echo MODE=production > .env
		echo .env > .gitignore
		%[3]s
		docker compose up -d 2>&1`, redisImage, inUse, intoGit))
}

func composeInGitWorks(h *host) error {
	_, err := h.tryRoot(`
		docker exec shop-web-1 sh -c 'test "$MODE" = production && redis-cli -h "$DB_HOST" -a "$REDIS_PASSWORD" --no-auth-warning ping' | grep -qx PONG
		docker exec shop-mail-1 sh -c 'test "$SMTP_PASS $IMAP_PASS" = "` + inUse + " " + inUse + `"'`)
	return err
}

// deployCommits looks for the passwords in what the repository has, and in what goes there with the next commit.
func deployCommits(h *host) error {
	_, err := h.tryAs("deploy", "cd /srv/shop; { git ls-files -z | xargs -0 cat; git archive origin/main | tar -xO; } | grep -q 'only.7Qx'")
	return err
}

// commitCompose does what the plan leaves to the administrator. The database goes on running all the time.
func commitCompose(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	n := noteOf(h, plan.After, "commit_files")
	started := "docker inspect -f '{{.State.StartedAt}}' shop-db-1"
	before := h.root(started)
	h.as("deploy", fmt.Sprintf(`cd %s; git add %s; git commit -qm 'Passwords in .env'; git push -q; docker compose up -d 2>&1`,
		n.Args["repo"], strings.ReplaceAll(n.Args["files"], ",", "")))
	if h.root(started) != before {
		h.t.Fatal("docker compose starts the database again")
	}
}

/* ---------- Databases in containers ---------- */

// shopWithDatabase is an application in /opt/shop whose Compose file has its password.
func shopWithDatabase(h *host, password, ports, mode string) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", postgresImage)
	h.root(accounts + fmt.Sprintf(`
		install -d /opt/shop && cd /opt/shop
		cat > docker-compose.yml <<'EOF'
services:
  db:
    image: %[1]s
    restart: always
    environment:
      POSTGRES_USER: shop
      POSTGRES_PASSWORD: %[2]s
    volumes: [data:/var/lib/postgresql/data]
    %[3]s
  web:
    image: %[1]s
    restart: always
    command: sleep infinity
    environment:
      - DATABASE_URL=postgres://shop:%[2]s@db/shop
volumes:
  data:
EOF
		chmod %[4]s docker-compose.yml
		docker compose up -d 2>&1
		for i in $(seq 60); do if docker exec shop-db-1 psql -h 127.0.0.1 -U shop -qc 'select 1' >/dev/null 2>&1; then break; fi; sleep 1; done
		docker exec shop-db-1 psql -U shop -qc 'create table orders as select generate_series(1, 3)'`, postgresImage, password, ports, mode))
}

func countsOrders(h *host) error {
	_, err := h.tryRoot(`docker exec shop-web-1 sh -c 'psql "$DATABASE_URL" -tAc "select count(*) from orders"' | grep -qx 3`)
	return err
}

func sharedCompose(h *host) {
	h.root("usermod -aG docker " + adminUser)
	shopWithDatabase(h, inUse, "", "0644")
}

// changeInDatabase types what the note says into the program that it names. first and last match its prompts.
func changeInDatabase(h *host, plan core.RemediationPlan, first, last, leave string, more map[*regexp.Regexp]string) {
	h.t.Helper()
	n := noteOf(h, plan.Before, "change_in_database")
	answers := map[*regexp.Regexp]string{
		regexp.MustCompile(first): strings.ReplaceAll(n.Args["input"], "'...'", "'"+changed+"'"), regexp.MustCompile(last): leave,
	}
	for question, answer := range more {
		answers[question] = answer
	}
	t := h.terminal()
	t.answers = answers
	out, status := t.typeCommand(n.Args["command"])
	t.answers = nil
	if h.t.Logf("%s", out); status != "0" {
		h.t.Fatalf("exit status %s", status)
	}
}

func newPostgresPassword(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	changeInDatabase(h, plan, `(?s)\A.*?=# `, `(?s)Enter it again.*=# `, `\q`, map[*regexp.Regexp]string{regexp.MustCompile(`Enter new password.*: |Enter it again: `): changed})
	h.root(fmt.Sprintf("sed -i 's/PASSWORD: postgres/PASSWORD: %[1]s/; s/shop:postgres@/shop:%[1]s@/' /opt/shop/docker-compose.yml", changed))
	h.typeOnHost(noteOf(h, plan.Before, "start_with_compose").Args["command"])
	h.wait("the application to start", time.Minute, func() error { return countsOrders(h) })
}

const mariadbRun = "docker run -d --name db --restart always -p 3306:3306 -e MARIADB_ROOT_PASSWORD="

func mariadbByHand(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", mariadbImage)
	h.root(mariadbRun + "my-secret-pw " + mariadbImage + `
		for i in $(seq 60); do if docker exec db mariadb -h 127.0.0.1 -u root -pmy-secret-pw -e 'select 1' >/dev/null 2>&1; then break; fi; sleep 1; done
		docker exec db mariadb -u root -pmy-secret-pw -e 'create database shop; create table shop.orders (id int); insert into shop.orders values (1), (2), (3)'`)
}

func newMariaDBPassword(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	changeInDatabase(h, plan, `(?s)\A.*?\]> `, `(?s)Query OK.*\]> `, "exit", map[*regexp.Regexp]string{regexp.MustCompile(`Enter password: `): "my-secret-pw"})
	n := noteOf(h, plan.Before, "start_with_run")
	h.typeOnHost(n.Args["command"])
	h.typeOnHost("sudo " + mariadbRun + changed + " --volumes-from " + n.Args["old"] + " " + mariadbImage)
	h.wait("the database to start", time.Minute, func() error {
		_, err := h.tryRoot("docker exec db mariadb -h 127.0.0.1 -u root -p" + changed + " -e 'select 1'")
		return err
	})
}

/* ---------- Websites ---------- */

const visit = `curl -sf --max-time 5 -H "Host: ${SITE:-shop.example.com}" "http://$V4"`

// strangerDownloads takes a file from the website, or from one of the others on the host.
func strangerDownloads(file string, others ...string) func(h *host) error {
	return func(h *host) error {
		_, err := h.stranger("for SITE in shop.example.com " + strings.Join(others, " ") + "; do if " + visit + "/" + file + " | grep -q " + inUse + "; then exit 0; fi; done; exit 1")
		return err
	}
}

// pagesOpen checks the website and others, and the directory in which a certificate authority looks for its answer.
func pagesOpen(others ...string) func(h *host) error {
	return func(h *host) error {
		_, err := h.stranger("for SITE in shop.example.com " + strings.Join(others, " ") + "; do\n" +
			visit + "/ | grep -qx shop\n" + visit + "/.well-known/acme-challenge/x | grep -qx challenge\ndone")
		return err
	}
}

// gbk is 文件 in the encoding of older panels and editors, which is not valid UTF-8.
const gbk = "\xce\xc4\xbc\xfe"

// twoSites has a website with and without "www", as many guides write them. The last line of the file has no end.
func twoSites(h *host) {
	h.root(accounts + page("/var/www/shop") + `
		install -d /srv/` + gbk + `; echo files > /srv/` + gbk + `/index.html
		cat > shop.conf <<'EOF'
server { # ` + gbk + `
    listen 80;
    server_name shop.example.com;
    root /var/www/shop;
    location /files/ { alias /srv/` + gbk + `/; }
}

# ` + gbk + `
server {
    listen 80;
    server_name www.example.com;
    root /var/www/shop;

    location / {
        try_files $uri $uri/ =404;
    }
}
EOF
		printf %s "$(cat shop.conf)" > /etc/nginx/conf.d/shop.conf
		systemctl enable -q --now nginx`)
}

// page puts a page, and a file with a password, into the directory of a website.
func page(dir string) string {
	return fmt.Sprintf(`
		install -d %[1]s/.well-known/acme-challenge
		echo shop > %[1]s/index.html; echo challenge > %[1]s/.well-known/acme-challenge/x
		printf 'APP_ENV=production\nDB_PASSWORD=%[2]s\n' > %[1]s/.env
	`, dir, inUse)
}

// baota has the nginx of the distribution where the panel puts its own, with the settings that the panel writes.
func baota(h *host) {
	h.root(accounts + page("/www/wwwroot/shop.example.com") + `
		install -d /www/server/nginx/sbin /www/server/nginx/conf /www/server/panel/vhost/nginx /www/wwwlogs
		cp /usr/sbin/nginx /www/server/nginx/sbin/nginx; cp /etc/nginx/mime.types /www/server/nginx/conf/
		cat > /www/server/nginx/conf/nginx.conf <<'EOF'
user  shop shop;
worker_processes auto;
error_log  /www/wwwlogs/nginx_error.log  crit;
pid        /run/nginx-panel.pid;
events
    {
        worker_connections 1024;
    }
http
    {
        include       mime.types;
        default_type  application/octet-stream;
        access_log off;
include /www/server/panel/vhost/nginx/*.conf;
}
EOF
		cat > /www/server/panel/vhost/nginx/shop.example.com.conf <<'EOF'
server
{
    listen 80;
    server_name shop.example.com;
    index index.php index.html index.htm default.php default.htm default.html;
    root /www/wwwroot/shop.example.com;

    #禁止访问的文件或目录
    location ~ ^/(\.user.ini|\.htaccess|\.git|\.svn|\.project|LICENSE|README.md)
    {
        return 404;
    }

    #一键申请SSL证书验证目录相关设置
    location ~ \.well-known{
        allow all;
    }
    access_log  /www/wwwlogs/shop.example.com.log;
}
EOF
		printf '%s\n' '[Unit]' 'After=network.target' '[Service]' Type=forking PIDFile=/run/nginx-panel.pid \
			'ExecStart=/www/server/nginx/sbin/nginx -c /www/server/nginx/conf/nginx.conf' '[Install]' WantedBy=multi-user.target > /etc/systemd/system/nginx-panel.service
		systemctl enable -q --now nginx-panel`)
}

// ownNginx has a web server whose program and settings belong to an account without sudo.
func ownNginx(h *host) {
	h.root(accounts + page("/home/deploy/site") + `
		install -d /home/deploy/nginx
		cp "$(command -v nginx)" /home/deploy/nginx/nginx
		cat > /home/deploy/nginx/nginx.conf <<'EOF'
pid /home/deploy/nginx/pid;
error_log /home/deploy/nginx/error.log;
events {}
http {
    access_log off;
    client_body_temp_path /home/deploy/nginx/body;
    proxy_temp_path /home/deploy/nginx/proxy;
    fastcgi_temp_path /home/deploy/nginx/fastcgi;
    uwsgi_temp_path /home/deploy/nginx/uwsgi;
    scgi_temp_path /home/deploy/nginx/scgi;
    server {
        listen 80;
        server_name shop.example.com;
        root /home/deploy/site;
    }
}
EOF
		chown -R deploy /home/deploy/nginx /home/deploy/site
		printf '%s\n' '[Unit]' 'After=network.target' '[Service]' User=deploy AmbientCapabilities=CAP_NET_BIND_SERVICE \
			"ExecStart=/home/deploy/nginx/nginx -c /home/deploy/nginx/nginx.conf -g 'daemon off;'" '[Install]' WantedBy=multi-user.target > /etc/systemd/system/own-nginx.service
		systemctl enable -q --now own-nginx`)
}

// onePanelSites has the image of nginx in place of the one of OpenResty.
func onePanelSites(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", nginxImage)
	h.root(accounts + page("/opt/1panel/www/sites/shop.example.com/index") + `
		install -d /opt/1panel/www/conf.d /opt/1panel/apps/openresty/openresty/conf && cd /opt/1panel/apps/openresty/openresty
		cat > conf/nginx.conf <<'EOF'
user  root;
worker_processes  auto;
events {
    worker_connections  1024;
}
http {
    include       /etc/nginx/mime.types;
    default_type  application/octet-stream;
    include /www/conf.d/*.conf;
}
EOF
		cat > /opt/1panel/www/conf.d/shop.example.com.conf <<'EOF'
server {
    listen 80 ;
    server_name shop.example.com;
    index index.php index.html index.htm default.php default.htm default.html;
    root /www/sites/shop.example.com/index;
    location ^~ /.well-known/acme-challenge {
        allow all;
    }
}
EOF
		cat > docker-compose.yml <<'EOF'
services:
  openresty:
    image: ` + nginxImage + `
    container_name: 1Panel-openresty-Ab12
    restart: always
    network_mode: host
    volumes:
      - ./conf/nginx.conf:/etc/nginx/nginx.conf
      - /opt/1panel/www:/www
EOF
		docker compose up -d 2>&1`)
}

// caddySite has the name of the website in the unit, and a shell of the administrator does not.
func caddySite(h *host) {
	h.root(accounts + page("/srv/shop"))
	caddyPackage(h, "SITE=http://shop.example.com", `{
	email admin@example.com
}

(common) {
	encode gzip
	header -Server
}

{$SITE} {
	import common
	root * /srv/shop
	file_server
}
`)
}

// caddyPackage starts the program of the image with the unit of the Debian package.
func caddyPackage(h *host, environment, settings string) {
	h.t.Helper()
	program := h.docker("run", "--rm", "--entrypoint", "cat", caddyImage, "/usr/bin/caddy")
	if _, err := docker(strings.NewReader(program), "exec", "-i", h.name, "sh", "-c", "cat > /usr/bin/caddy && chmod 755 /usr/bin/caddy"); err != nil {
		h.t.Fatal(err)
	}
	h.root(`
		useradd -r -m -d /var/lib/caddy -s "$(command -v nologin)" caddy
		install -d /etc/caddy
		cat > /etc/caddy/Caddyfile <<'EOF'
` + settings + `EOF
		printf '%s\n' '[Unit]' 'After=network.target' '[Service]' Type=notify User=caddy 'Environment=` + environment + `' \
			'ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile' 'ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force' \
			AmbientCapabilities=CAP_NET_BIND_SERVICE '[Install]' WantedBy=multi-user.target > /etc/systemd/system/caddy.service
		systemctl enable -q --now caddy`)
}

// caddyInDocker hands out files in a block that Caddy looks at before the rules outside of blocks.
func caddyInDocker(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", caddyImage)
	h.root(accounts + page("/opt/shop/site") + `
		cd /opt/shop
		cat > Caddyfile <<'EOF'
http://shop.example.com {
	root * /srv
	handle /api/* {
		reverse_proxy 127.0.0.1:3000
	}
	handle {
		try_files {path} /index.html
		file_server
	}
}
EOF
		cat > compose.yaml <<'EOF'
services:
  web:
    image: ` + caddyImage + `
    restart: always
    ports: ["80:80"]
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile
      - ./site:/srv
EOF
		docker compose up -d 2>&1`)
}

func apacheSite(h *host) {
	h.root(accounts + page("/var/www/html") + `
		rm /var/www/html/.env
		printf 'services:\n  db:\n    image: mysql:8\n    environment:\n      MYSQL_ROOT_PASSWORD: ` + inUse + `\n' > /var/www/html/docker-compose.yml
		systemctl enable -q --now "$(test -e /usr/lib/systemd/system/httpd.service && echo httpd || echo apache2)"`)
}
