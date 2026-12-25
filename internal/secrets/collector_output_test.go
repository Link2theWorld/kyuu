//go:build unix

package secrets_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/scripts"
)

// Lines with values, "§" in place of each. People write them in comments, in quotes, several on one line, cut over
// lines, in addresses and as arguments.
var (
	linesOfDotenv = []string{
		"DB_PASSWORD=§", "export API_TOKEN=§", "JWT_SECRET=\"§\"", "JWT_SECRET='§'", "DB_PASSWORD = §", "DB_PASSWORD: §", "DB_PASSWORD:§",
		"# OLD_PASSWORD=§", "  # password: §", "#API_KEY=\"§\"", "; secret = §", "DB_PASSWORD=ok1234 # was §", "DB_PASSWORD=\"ok1234\" §", "DB_PASSWORD='ok1234'# §",
		"A_SECRET=§ B_SECRET=§ C_SECRET=\"§\"", "A_SECRET=§; B_SECRET=§", "export A_TOKEN=§ B_TOKEN='§'",
		"API_TOKEN=\"§", "API_TOKEN='§", "API_TOKEN=§\\", "§", "§\"", "§=", "  §==", "PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----\\n§\\n-----END PRIVATE KEY-----\"",
		"PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----", "§abcdefghijkLMNOP0123456789+/§=", "§pwd==", "  DB_PASSWORD=§", "-----END PRIVATE KEY-----\"",
		"DATABASE_URL=postgres://shop:§@db/shop?sslmode=require&password=§", "postgres://shop:§@db/shop?sslcert=/etc/ssl/x", "postgres://shop:§secret@db/shop?password=abcdefgh",
		"https://user:§@example.com/?token=abcdefgh", "https://user:§token=abcdefgh@example.com/", "https://example.com/§/hook?api_key=abcdefgh",
		"curl -u admin:§ -H \"X-Api-Key: abcdef123\"", "mysql -u root -p§ --admin-token=abcdef123", "the password § secret = abcdefgh", "echo '§' | login --token=abcdefgh",
		"PLAIN=§", "PLAIN=\"§\" # §", "PASSWORD=${OLD:-§}", "PASSWORD=$§",
	}
	linesOfCompose = append([]string{
		"services:", "  db:", "    environment:",
		"      POSTGRES_PASSWORD: §", "      \"PGPASSWORD\": \"§\"", "      ADMIN_PASSWORD: '§'   # before: §", "      # OLD_PASSWORD: §", "      - DB_PASSWORD=§",
		"      - \"API_TOKEN=§\"", "      - 'API_TOKEN=§'  # §", "      - \"API_TOKEN=§", "      API_TOKEN: &token §", "      API_TOKEN: !!str §",
		"    environment: {DB_PASSWORD: §, API_TOKEN: \"§\"}", "    environment: [\"DB_PASSWORD=§\", 'API_TOKEN=§']",
		"    command: [\"redis-server\", \"--requirepass\", \"§\"]", "    command: redis-server --requirepass § --appendonly yes", "    command:",
		"      - --requirepass", "      - §", "      - --requirepass=§", "      - --requirepass", "      - \"§\"", "      - \"--api-key=§\"", "      - -p§",
		"      - postgres://shop:§@db/shop?sslcert=/etc/ssl/x", "      - 'curl -u admin:§ -H \"X-Api-Key: abcdef123\"'", "      - mysql -u root -p§ --admin-token=abcdef123",
		"    command: >", "      sh -c \"PGPASSWORD=§ psql -h db; export TOKEN=§; login --user a:§ --token=abcdefgh\"", "    entrypoint: |", "      password = \"§\"", "      § = token",
		"    labels:", "      - traefik.http.middlewares.auth.basicauth.users=admin:§", "      traefik.http.middlewares.auth.basicauth.users: \"admin:§\"",
		"    healthcheck: { test: [\"CMD\", \"mysqladmin\", \"-p§\", \"ping\"] }", "tokens:", "  sk-§abcdefghijk0123456789:", "    secret: abcdefgh",
	}, linesOfDotenv...)
	// Compose files whose values go on over lines that start as far left as the names, or further. The collector prints
	// the names of variables in them, and a few settings.
	linesOfServices = [][]string{{
		"x-key: \"§", "services:", "  §:", "    environment:", "      §: x\"", "services:", "  app:", "    image: example.com/app:1 # §",
		"    command: \"sh -c '§", "    image: §", "    ports:", "      - §'\"", "    labels: [\"a=§\",", "    \"image: §\", {b: '§", "    image: §'}]", "    description: it's § \"",
		"    environment:", "      PRIVATE_KEY: \"-----BEGIN RSA PRIVATE KEY-----", "      DEK-Info: §", "      §: x # \\\"", "      - §", "      # §", "", "      §abc/+=", "      -----END RSA PRIVATE KEY-----\"",
		"      SETTINGS: '{\"token\": \"§\",", "      \"§\": \"it''s\",", "      §: 1", "      }' # '", "      TEXT: !!str |-", "        §: \"§", "      FOLDED: &text >2", "         \"§", "      ENABLE_SIGNUP: \"§\"", "      §/§: x", "      DB_PASSWORD: pa$§",
		"    privileged: true",
	}, {
		"services:", "  app:", "    entrypoint:", "      - |", "        \"§", "      - >-", "       '§", "    environment:", "      - 'PRIVATE_KEY=-----BEGIN RSA PRIVATE KEY-----", "      §", "      - §", "      - §=x", "      -----END RSA PRIVATE KEY-----'",
		"      - \"TOKEN=§\" # \"", "      - ENABLE_SIGNUP=§", "      - §/§=x", "    privileged: true",
	}, {
		"services:", "  app:", "    environment: {", "      PRIVATE_KEY: \"§\", TOKEN: '§',", "      §: x, SETTINGS: {§: x}", "    }", "    privileged: true",
	}, {
		"services:", "  db:", "    environment:", "      PRIVATE_KEY: \"-----BEGIN RSA PRIVATE KEY-----", "§", "§: x", "  §: x", "    §: x", "-----END RSA PRIVATE KEY-----\"", "      TOKEN: \"§\"", "  app:", "    privileged: true",
	}, {
		"services:", "  app:", "    environment:", "      A: ${A:-§}", "      B: \"§ ${B-x § ${C:-§}} §\"", "      DB_PASSWORD: ${D:?§}", "      E: §$§$$§", "    command: x ${F:-§} x$§", "    labels: [\"a=${G:-§}\", \"§\"]", "    privileged: true",
	}, {
		"x-key: &key §", "x-list: &list [§, \"§\"]", "x-text: &text |", "  privileged: §", "x-env: &env", "  TOKEN: &token \"§\"", "  \"§\": x", "  <<: {TOKEN: §}", "x-base: &base", "  privileged: &flag §", "  environment: {A: §}",
		"  <<: [*env, {B: §}]", "services:", "  db: &db {environment: {TOKEN: §}}", "  app: &app", "    <<: {environment: {A: §}}", "    environment: &all", "      <<: {B: §}", "      A: &a §", "    labels: &labels [§]", "    privileged: true",
	}}
	// What the containers of such files have.
	linesOfBoxes = []string{"has app image=§", "has app command=sh -c § ", "has app A=§", "has app TEXT=§", "§", "set §=§", "has § A=§", "has app port 80/tcp {\"HostIp\":\"§\",\"HostPort\":\"§\"}"}
	linesOfNginx = []string{
		"user www-data;", "http {", "  # password = \"§\"", "  set $password \"§ §\"; set $token '§'; set $secret §;", "  proxy_set_header Authorization \"Basic §\"; # §",
		"  proxy_set_header X-Api-Key", "    \"§\";", "  map $arg_token $known { default 0; \"§\" 1; § 1; root §; server_name §; }",
		"  upstream shop { server 127.0.0.1:3000 weight=1; server http://a:§@192.0.2.7; }",
		"  server {", "    listen 443 ssl; server_name shop.example.com;", "    if ($arg_token != \"§\") { return 403 \"§\"; }", "    if ($uri = /x) { return 302 https://x.example.com/?token=§; }",
		"    location /api/ { proxy_pass http://user:§@127.0.0.1:3000/§?key=§; proxy_set_header Cookie 'a=§; b=§'; }", "    location /b { proxy_pass \"http://shop/?token=§\"; }",
		"    location / { try_files $uri /index.php?key=§; add_header X-Key §; fastcgi_param DB_PASSWORD \"§\"; }",
		"    rewrite ^/old$ https://x.example.com/?token=§ permanent; error_page 404 =200 /x?t=§;", "    auth_basic \"§\"; secure_link_md5 \"$uri §\";",
		"    location /lua { content_by_lua_block { -- don't print §", "      local password = \"§\"", "      user = \"admin\"", "      password = '§'", "      root = \"§\"", "    } }",
		"    location = /last { proxy_pass http://127.0.0.1:4000; }", "  }", "}",
	}
	linesOfApache = []string{
		"# password: §", "SetEnv DB_PASSWORD §", "SetEnv DB_PASSWORD \"§\"", "Define DB_ROOT §", "Define WEB_ROOT /var/www", "RequestHeader set Authorization \"Bearer §\"",
		"<VirtualHost *:80>", "  ServerName shop.example.com", "  DocumentRoot \"/var/www/shop\"", "  RewriteCond %{HTTP:X-Token} \"!^§$\"", "  RewriteCond %{QUERY_STRING} token=§",
		"  RewriteRule ^old$ https://x.example.com/?token=§ [R=301,L,E=PASSWORD:§]", "  RewriteRule ^a$ /b [CO=session:§:.example.com]",
		"  Redirect 301 /x https://user:§@x.example.com/", "  RedirectMatch \"^/y$\" \"https://x.example.com/?t=§\"", "  ProxyPass /api http://user:§@127.0.0.1:3000/ connectiontimeout=5",
		"  <If \"%{HTTP:X-Token} == '§'\">", "    Require all granted", "  </If>", "  Require user §", "  Require env §", "  AuthName \"§\"", "  Header set X-Key \\", "    \"§\"",
		"  Allow from env=§", "</VirtualHost>",
	}
	linesOfCaddy = []string{
		"{", "  email admin@example.com", "  acme_eab {", "    key_id §", "    mac_key §", "  }", "}", "(login) {", "  basicauth { admin § }", "}",
		"shop.example.com, www.example.com {", "  # old password: §", "  basicauth /admin/* {", "    admin §", "  }", "  handle /api/* {", "    reverse_proxy /v1/* http://user:§@127.0.0.1:3000 {",
		"      header_up X-Api-Key \"§\"", "      header_up Authorization \"Bearer §\" # §", "    }", "  }", "  @hook header X-Token §", "  reverse_proxy @hook 127.0.0.1:3001",
		"  respond \"§\" 200", "  respond <<TEXT", "    reverse_proxy §", "    §", "    TEXT", "  redir https://x.example.com/?token=§", "  tls {", "    dns cloudflare §", "  }",
		"  import login §", "  root * /srv/shop", "  vars key §", "  header X-Key §", "  @app {", "    query token=§", "    expression `{header.X-Token} == '§'`", "    not header X-Token §", "    path /app/*", "  }",
		"  @old `{query.token} == '§'`", "  respond @app \"two", "§ lines { §\" 200", "  redir /a https://user:§@x.example.com/", "  rewrite /b /c?token=§", "  try_files {path} /index.php?key=§",
		"  handle_errors {", "    respond \"§\"", "  }", "  route /d {", "    respond `§`", "  }", "  file_server", "}",
	}
	linesOfTraefik = []string{
		"# token: §", "entryPoints:", "  web:", "    address: \":80\"", "certificatesResolvers:", "  main:", "    acme:", "      eab:", "        kid: §", "        hmacEncoded: \"§\"",
		"http:", "  middlewares:", "    login:", "      basicAuth:", "        users:", "          - \"admin:§\"", "    key:", "      headers: {customRequestHeaders: {Authorization: \"Bearer §\"}}",
		"  routers:", "    shop:", "      rule: \"Host(`shop.example.com`) && Headers(`X-Token`, `§`) && Query(`token`, `§`)\" # §", "      entryPoints:", "        - web", "      service: shop",
		"  services:", "    shop:", "      loadBalancer:", "        servers:", "          - url: \"http://user:§@127.0.0.1:3000/?token=§\"", "        healthCheck: {headers: {X-Key: §}}",
	}
	linesOfSudoers = []string{
		"# password §", "Defaults passprompt=\"§\"", "Defaults env_reset # §", "Cmnd_Alias DUMP = /usr/bin/mysqldump -p§", "User_Alias ADMINS = deploy, backup # §", "deploy ALL # § = §", "#1 § = §", "@includedir /etc/sudoers.d # §", "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop # §",
		"backup ALL=(root) NOPASSWD: /usr/bin/mysqldump -uroot -p§ shop, /usr/bin/curl -u admin\\:§ https\\://x.example.com, /usr/bin/env PGPASSWORD\\=§ pg_dump",
		"backup ALL=(root) NOPASSWD: /usr/bin/x --password § --token \"§\" -a §, /usr/bin/x --password=§ --api-key=\"§\"",
	}
	// What sudo -l prints, and files of cron.
	linesOfRights = []string{
		"Matching Defaults entries for u0 on web:", "    env_reset, passprompt=\"§\", env_keep+=\"§\", !authenticate", "", "User u0 may run the following commands on web:", "    (ALL : ALL) ALL",
		"    (root) NOPASSWD: /usr/bin/mysqldump -uroot -p§ shop, /usr/bin/x --password § --token \"§\", /usr/bin/env PGPASSWORD\\=§ pg_dump", "    (u0, u1 : staff) SETENV: /usr/bin/y (§ §)",
	}
	linesOfCron = []string{
		"# password §", "PASSWORD=§", "PASSWORD = §", "* * * * * u0 /usr/bin/x --password §", "* * * * * § /usr/bin/x", "@daily u1 /usr/bin/x -p§", "@daily § -p§", "/usr/bin/x -u root -p § §",
	}
	linesOfKeys = []string{
		"# §", "command=\"/usr/local/bin/backup --token § \\\"§\\\"\",environment=\"API_TOKEN=§\",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB deploy@laptop",
		"API_KEY=sk-§0123456789", "sk-§0123456789 ssh-ed25519", "§ ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB", "sk-§ no-pty,§=\"§\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB", "restrict=\"§\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB", "ssh-rsa §", "ssh-rsa AAAA# §",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB root pw: §", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB root pw LEAK", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB ops@build-7 §",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB ops@192.0.2.7:§", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB 密码 §", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB §abcdefghijk0123456789",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB Generated By Termius", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB 小明的电脑", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB rsa-key-20260102",
	}
	// In addition to those of a .env file, which have the same form.
	linesOfConfig = append([]string{
		"[default]", "aws_secret_access_key = §", "; aws_secret_access_key = §", "model_list:", "  - litellm_params: {api_key: \"§\", x: '§'}", "    api_key: §", "general_settings:", "  master_key: \"§\"",
		"  database_url: postgres://a:§@db/x", "tokens:", "  sk-§abcdefghijk0123456789:", "    secret: abcdefgh", "  0§23456789abcdef0123456789abcdef:", "    secret: abcdefgh",
	}, linesOfDotenv...)
	linesOfJSON = []string{
		"{\"apiKey\": \"§\", \"env\": {\"API_TOKEN\": \"§\", \"X\": \"§\"}, // §", "\"args\": [\"--token\", \"§\", \"postgres://a:§@db/x\"], \"token\": \"a", "§\",",
		"\"tokens\": {\"sk-§abcdefghijk0123456789\": {\"secret\": \"abcdefgh\"}, \"https://a:§@x.example.com/?key=§\": {\"token\": \"abcdefgh\"}},", "\"password\": \"§\\\"§\"}",
	}
	linesOfGit = []string{
		"https://user:§@git.example.com", "# https://user:§@git.example.com", "https://user:§/§@git.example.com", "https://x.example.com/§", "§ https://user:abcdefgh@git.example.com",
	}
	// What docker inspect prints with the format of the script.
	linesOfContainers = []string{
		"env c1 POSTGRES_PASSWORD=§", "env c1 POSTGRES_USER=shop", "env c1 GF_SERVER_HTTP_ADDR=§ §", "env c1 JSON={", "  \"token\": \"§\"", "}",
		"label c1 com.docker.compose.service=db", "label c1 admin.password=§", "label c1 traefik.http.middlewares.auth.basicauth.users=admin:§",
		"label c1 traefik.http.routers.shop.rule=Host(`shop.example.com`) && Headers(`X-Token`, `§`) || Query(`token`, `§`)",
		`arg c1 "--requirepass"`, `arg c1 "§"`, `arg c1 "--requirepass=§"`, `arg c1 "-p§"`, `arg c1 "--§"`, `arg c1 "-a"`, `arg c1 "login '§' \"-c§\" --§"`, `arg c1 "--token=§ --password §"`,
		`arg c1 "set -e\nmongod --auth --keyFile /§\nnats --user '§' --pass=§"`,
		// Settings that turn the login of a service off, next to the same ones with a password.
		`arg c1 "--ServerApp.token="`, `arg c1 "--NotebookApp.token=§"`, `arg c1 "--basic_auth=admin:§"`, `arg c1 "--auth"`, `arg c1 "none"`, `arg c1 "--auth=§"`,
		"env c1 NEO4J_AUTH=none", "env c1 NEO4J_AUTH=neo4j/§",
		"opt c1 seccomp={\"names\": [\"§\"]}", "opt c1 apparmor=§", "opt c1 label=disable",
	}
	// What the firewall tools print, by command. A rule can look for a word in the traffic, too.
	linesOfFirewalls = map[string][]string{
		"ufw": {"Status: active", "", "To                         Action      From", "--                         ------      ----",
			"22/tcp                     ALLOW IN    192.0.2.7                  # office §", "Anywhere on tailscale0     ALLOW IN    Anywhere                   # § \"§\" # §"},
		"firewall-cmd": {"public (active)", "  services: ssh", "  rich rules: ", "\trule family=\"ipv4\" source address=\"192.0.2.7\" port port=\"22\" protocol=\"tcp\" log prefix=\"§ §\" level=\"info\" accept"},
		"nft": {"table inet filter {", "\tcomment \"§\"", "\tset office {", "\t\ttype ipv4_addr", "\t\tcomment \"§ §\"", "\t\telements = { 192.0.2.7 comment \"§\", 192.0.2.8 comment \"§ §\" }", "\t}",
			"\tchain input {", "\t\ttype filter hook input priority filter; policy drop;", "\t\tiifname \"lo\" accept comment \"§\"", "\t\ttcp dport 22 log prefix \"§: \" accept", "\t}", "}", "table ip filter {", "}"},
		"iptables": {"*filter", ":INPUT DROP [0:0]", "-A INPUT -p tcp -m tcp --dport 22 -m comment --comment \"§ \\\"§\\\" §\" -j ACCEPT", "-A INPUT -p tcp -m comment --comment § -m tcp --dport 80 -j ACCEPT",
			"-A INPUT -p udp -m udp --dport 9 -m string --string \"§\" --algo bm --to 65535 -j ACCEPT", "-A INPUT -p udp -m string --hex-string \"|§|\" --algo bm -j ACCEPT",
			"-A INPUT -j LOG --log-prefix \"§ §\" --log-level 7", "-A INPUT -j NFLOG --nflog-prefix § --nflog-group 1", "COMMIT"},
	}
)

// The collector prints names, places and modes. None of the values in the files and the output that it reads may be in
// what it prints.
func TestCollectorPrintsNoValues(t *testing.T) {
	const mark = "LEAK"
	n := 0
	marked := func(lines []string, value string) string {
		text := strings.Join(lines, "\n") + "\n"
		for strings.Contains(text, "§") {
			n++
			text = strings.Replace(text, "§", fmt.Sprintf(value, fmt.Sprintf("%s%d", mark, n)), 1)
		}
		return text
	}
	root := t.TempDir()
	write := func(file, text string) string {
		t.Helper()
		file = filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return file
	}
	for i, value := range []string{"%s", "%ssecretkey"} {
		// The collector prints 64 names of a file, so each file gets some of the lines.
		for part := 0; part*20 < len(linesOfCompose); part++ {
			lines := linesOfCompose[part*20 : min(part*20+20, len(linesOfCompose))]
			write(fmt.Sprintf("srv/v%d/p%d/compose.yml", i, part), marked(lines, value))
			write(fmt.Sprintf("srv/v%d/p%d/.env", i, part), marked(lines, value))
		}
		home := fmt.Sprintf("home/u%d/", i)
		write(home+".aws/credentials", marked(linesOfConfig, value))
		write(home+".kube/config", marked(linesOfCompose, value))
		write(home+"litellm/config.yaml", marked(linesOfConfig, value))
		write(home+".claude.json", marked(linesOfJSON, value))
		write(home+".ssh/authorized_keys", marked(linesOfKeys, value))
		write(home+".git-credentials", marked(linesOfGit, value))
	}
	write("etc/passwd", "root:x:0:0:root:/root:/bin/sh\nu0:$6$"+mark+"$x:1000:1000:"+mark+":/home/u0:/bin/sh\nu1:x:1001:1001::/home/u1:/bin/sh\n")
	write("etc/group", "root:x:0:\nstaff:"+mark+":50:u0,u1\n")
	write("etc/sudoers", marked(linesOfSudoers, "%s"))
	write("etc/sudoers.d/x", marked(linesOfSudoers, "%ssecret"))
	write("etc/nginx/nginx.conf", marked(linesOfNginx, "%s"))
	write("etc/caddy/Caddyfile", marked(linesOfCaddy, "%s"))
	write("etc/traefik/traefik.yml", marked(linesOfTraefik, "%s"))
	write("data/coolify/proxy/dynamic/routes.yml", marked(linesOfTraefik, "pa$$%s"))

	definitions, _, ok := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	if !ok {
		t.Fatal("no is_root in the collector")
	}
	run := func(shell, name, script, file string, want ...string) {
		t.Helper()
		cmd := exec.Command(shell, "-s")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "FILE=" + file}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s, %s: %v\n%s", shell, name, err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, mark) {
				t.Errorf("%s, %s: %s", shell, name, line)
			}
		}
		for _, w := range want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s, %s: no %q", shell, name, w)
			}
		}
	}
	for _, shell := range []string{"/bin/sh", "/bin/dash", "/bin/bash"} {
		if _, err := os.Stat(shell); err != nil {
			continue
		}
		run(shell, "files", "set -- --fixture-root \"$FILE\"\n"+scripts.ReadonlyCollect, root,
			"|DB_PASSWORD|", "|API_TOKEN|", "|inline|uri_pw|DATABASE_URL|", "services.db.environment.POSTGRES_PASSWORD|", "|requirepass|",
			"default.aws_secret_access_key|", "|X-Api-Key|", "|--admin-token|", "/usr/bin/systemctl restart shop", "/usr/bin/mysqldump", "/usr/local/bin/backup",
			"deploy@laptop", "AAAAIB ops@build-7\n", "AAAAIB Generated By Termius\n", "AAAAIB 小明的电脑\n", "AAAAIB rsa-key-20260102\n", "shop.example.com", "reverse_proxy /v1/* http://127.0.0.1:3000", "Host(`shop.example.com`)", "url: \"http://127.0.0.1:3000\"", "server_name shop.example.com")
		run(shell, "containers", definitions+`
			pgrep() { [ "$2" = dockerd ]; }
			podman() { return 1; }
			docker() {
				case "$1 $3" in
					"ps --no-trunc") echo c1 ;;
					*Config.Env*) cat "$FILE" ;;
				esac
			}
			emit_containers`, write("containers", marked(linesOfContainers, "%s")),
			"env c1 POSTGRES_PASSWORD", "env c1 POSTGRES_USER=shop", "Host(`shop.example.com`)", "arg c1 --requirepass\n", "arg c1 -c\n", "arg c1 --auth\n", "arg c1 --keyFile\n", "arg c1 --user\n", "arg c1 --pass\n",
			"arg c1 --ServerApp.token=\n", "arg c1 --NotebookApp.token\n", "arg c1 --basic_auth\n", "arg c1 --auth=none\n", "env c1 NEO4J_AUTH=none\n", "env c1 NEO4J_AUTH\n", "opt c1 unconfined\n")
		for i, lines := range linesOfServices {
			text := marked(lines, "%s")
			if err := yaml.Unmarshal([]byte(text), &map[string]any{}); err != nil {
				t.Fatalf("Compose file %d: %v\n%s", i, err, text)
			}
			file := write(fmt.Sprintf("app%d/compose.yml", i), text)
			write(fmt.Sprintf("app%d/.env", i), marked(linesOfDotenv, "%s"))
			write("boxes", marked(linesOfBoxes, "%s"))
			label := write("labels", "label c1 com.docker.compose.project.config_files="+file+"\nlabel c1 com.docker.compose.project.working_dir="+filepath.Dir(file))
			run(shell, fmt.Sprintf("Compose file %d", i), definitions+"\ndocker() { cat \"${FILE%/*}/boxes\"; }\nemit_compose_files \"$(cat \"$FILE\")\"", label, "|app|    privileged: true\n")
		}
		write("host/etc/shadow", "root:*:1::::::\nu0:$6$"+mark+"$x:1::::::\n")
		// The label of a container names its Compose files, and an image can bring labels.
		run(shell, "a Compose file that is none", definitions+`
			emit_compose_files "label x com.docker.compose.project.config_files=$FILE,$FILE.yml"`,
			strings.TrimSuffix(write("host/etc/shadow.yml", "services:\n  web:\n    image: ${IMAGE}\n"), ".yml"), "|web|IMAGE\n")
		write("host/etc/passwd", "root:x:0:0::/root:/bin/sh\nu0:x:1000:1000:"+mark+":/home/u0:/bin/sh\nu1:x:1001:1001::/home/u1:/bin/sh\n")
		write("host/etc/sudoers", marked(linesOfSudoers, "%s")+"@includedir /etc/sudoers.d\n")
		write("host/etc/sudoers.d/x", marked(linesOfSudoers, "%s"))
		write("host/etc/cron.d/x", marked(linesOfCron, "%s"))
		write("host/etc/crontab", marked(linesOfCron, "%s"))
		run(shell, "accounts", strings.NewReplacer(" /etc/", " \"$FILE\"/etc/", `"/etc/passwd"`, `(ENVIRON["FILE"] "/etc/passwd")`).Replace(definitions)+`
			sudo() { cat "$FILE/rights"; }
			ps() { echo "1000 - x"; }
			journalctl() { echo "1798070400.5 web systemd-logind[1]: New session 5 of user u0."; }
			emit_accounts`, filepath.Dir(write("host/rights", marked(linesOfRights, "%s"))),
			"u0:set:", "sudoers_d|last", "sudo|u0|!authenticate", "sudo|u0|(ALL:ALL) ALL", "sudo|u1|(root) NOPASSWD: /usr/bin/mysqldump ..., /usr/bin/x --password ... --token ...", "cron|u0", "cron|u1", "session|u0|1798070400")
		dir := fmt.Sprintf("tools%d/", n)
		for command, lines := range linesOfFirewalls {
			if err := os.Chmod(write(dir+command, "#!/bin/sh\n[ \"$1\" = -V ] && echo 'iptables v1.8.9 (nf_tables)' || cat <<'END'\n"+marked(lines, "%s")+"END\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("iptables", filepath.Join(root, dir, "iptables-save")); err != nil {
			t.Fatal(err)
		}
		run(shell, "firewall", definitions+"\nPATH=\"$FILE:$PATH\"\nemit_firewall", filepath.Join(root, dir),
			"192.0.2.7", "rule family=\"ipv4\" source address=\"192.0.2.7\" port port=\"22\"", "iifname \"lo\" accept", "elements = { 192.0.2.7 ", ", 192.0.2.8 ",
			"-P INPUT DROP", "--dport 22 -m comment --comment \"...\" -j ACCEPT", "--dport 80 -j ACCEPT", "--algo bm --to 65535 -j ACCEPT", "--log-level 7")
		run(shell, "nginx", definitions+"\nweb_files \"$WEB_AWK_NGINX\" / \"$FILE\" /", write("web/nginx", marked(linesOfNginx, "%s")),
			"\tserver_name\tshop.example.com", "\tlocation\t=\t/last", "\ttry_files\t$uri")
		run(shell, "apache", definitions+"\nweb_files \"$WEB_AWK_APACHE\" / \"$FILE\" /", write("web/apache", marked(linesOfApache, "%s")),
			"\tdocumentroot\t/var/www/shop", "\tdefine\tWEB_ROOT\t/var/www", "\trewriterule\t^old$")
		run(shell, "caddy", definitions+"\nweb_files \"$WEB_AWK_CADDY\" / \"$FILE\" \"\"", write("web/caddy", marked(linesOfCaddy, "%s")),
			"\tsite\tshop.example.com\twww.example.com\t{", "\troot\t*\t/srv/shop", "\tpath\t/app/*", "\ttry_files\t*\t{path}\t/index.php?", "\troute\t/d\t{", "\tfile_server\t*")
	}

	// Values of other forms. Only cred_entries reads the lines with a V, and it prints a digest.
	analyze := func(name, program string, lines []string, want string) {
		for _, value := range []string{"%s", "%sx7Kq", "pa$$%s#1", "two %s words", "sk-%s0123456789abcdefghij", "-%s", "%s|x", "|%s|", "a:%s@b", "x@%s", "%s=x", "%s/x", "'%s'", "\\%s\\", "/%s", "$%s", "${X:-%s}", "jdbc:x?password=%s"} {
			run("/bin/sh", name+" "+value, definitions+"\nawk -v MAXE=9999 -v MAXK=160 -v SQ=\"'\" "+program+" \"$FILE\" | grep -v '^V' || true", write("lines", marked(lines, value)), want)
			want = "" // not every form leaves the line in one piece
		}
	}
	analyze(".env", `-v APP=dotenv "$CRED_AWK_LIB$CRED_AWK_KV"`, linesOfDotenv, "|DB_PASSWORD")
	analyze("Compose", `-v APP=compose_file "$CRED_AWK_LIB$CRED_AWK_KV"`, linesOfCompose, ".POSTGRES_PASSWORD")
	analyze("settings", `"$CRED_AWK_LIB$CRED_AWK_KV"`, linesOfConfig, "|default.aws_secret_access_key")
	analyze("JSON", `"$CRED_AWK_LIB$CRED_AWK_JSON"`, linesOfJSON, "|apiKey")
	analyze("git", `"$CRED_AWK_LIB$CRED_AWK_GIT"`, linesOfGit, "|https://git.example.com")
}
