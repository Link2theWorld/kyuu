//go:build fixlab

package fixlab

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func init() {
	const old = "its nginx is older than 1.19.4"
	tooOld, newer := map[string]string{"rocky-8": old, "ubuntu-22.04": old}, map[string]string{}
	for _, sys := range Systems {
		if tooOld[sys.ID] == "" {
			newer[sys.ID] = "its nginx knows ssl_reject_handshake"
		}
	}
	https := func(s setup) {
		s.template, s.rule, s.asset = remediation.TemplateProxyRejectBareIPTLS, "proxy.missing_ssl_reject_handshake", ":web:"
		s.attack = readsTheNames
		if s.works == nil {
			s.works = func(h *host) error { return opens(h.stranger, "shop", "blog") }
		}
		make := s.make
		s.make = func(h *host) {
			make(h)
			h.wait("the websites to start", time.Minute, func() error { return s.works(h) })
		}
		setups = append(setups, s)
	}
	https(setup{name: "certbot", about: "nginx package, two websites with the settings that Certbot writes",
		make: func(h *host) { h.root(certbotSite("shop", "", "") + certbotSite("blog", "", "") + startNginx) }})
	https(setup{name: "cloudflare", about: "nginx package behind Cloudflare with its origin certificate, website without a name", withheld: "default_unnamed",
		make: siteBehindCloudflare,
		resolve: func(h *host, n core.PlanNote) {
			if n.Args["names"] != "*.example.com, example.com" {
				h.t.Fatalf("not the names: %+v", n)
			}
			h.root(fmt.Sprintf("sed -i '%s,/server_name/s/server_name _;/server_name example.com shop.example.com;/' %s && systemctl reload nginx", n.Args["line"], n.Args["file"]))
		},
		works: func(h *host) error { return opens(h.cloudflare, "shop") }})
	https(setup{name: "chosen", about: "nginx package, one of two websites has default_server", withheld: "default_chosen",
		make: func(h *host) {
			h.root(certbotSite("shop", " default_server", "") + certbotSite("blog", "", "") + startNginx)
		},
		resolve: func(h *host, n core.PlanNote) {
			h.root(fmt.Sprintf("sed -i '%s,/^}/s/ default_server//' %s && systemctl reload nginx", n.Args["line"], n.Args["file"]))
		}})
	turnedAway := func(h *host) {
		h.root(certbotSite("shop", "", "") + certbotSite("blog", "", "") + `
			cat > /etc/nginx/conf.d/00-default.conf <<'EOF'
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_certificate /etc/letsencrypt/live/shop.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;
    include /etc/letsencrypt/options-ssl-nginx.conf;
    return 444;
}
EOF
			` + startNginx)
	}
	https(setup{name: "turned-away", about: "nginx package, default server with return 444 and the certificate of a website", skip: tooOld,
		withheld: "default_turns_away", settles: true, make: turnedAway,
		resolve: func(h *host, n core.PlanNote) {
			h.root(fmt.Sprintf("sed -i '%ss/$/\\n    ssl_reject_handshake on;/' %s && nginx -t -q && systemctl reload nginx", n.Args["line"], n.Args["file"]))
		}})
	https(setup{name: "turned-away-old", about: "nginx before 1.19.4, default server with return 444 and the certificate of a website", skip: newer,
		withheld: "default_certificate", settles: true, make: turnedAway,
		resolve: func(h *host, n core.PlanNote) {
			h.typeOnHost(n.Args["command"])
			h.root(fmt.Sprintf(`sed -i -E 's#(ssl_certificate(_key)?) [^;]*;#\1 %s;#' %s && nginx -t -q && systemctl reload nginx`, n.Args["certificate"], n.Args["file"]))
		}})
	https(setup{name: "deploy", about: "nginx package, the account that deploys may write to conf.d", withheld: "web_others",
		make: func(h *host) {
			h.root(certbotSite("shop", "", "") + certbotSite("blog", "", "") + "useradd -m deploy; chown deploy /etc/nginx/conf.d\n" + startNginx)
		},
		resolve: func(h *host, n core.PlanNote) {
			if n.Args["paths"] != "/etc/nginx/conf.d" {
				h.t.Fatalf("not the directory: %+v", n)
			}
			h.root("chown root " + n.Args["paths"])
		}})
	https(setup{name: "docker", about: "nginx in Docker Compose, settings of its websites from the host", variant: "reject_container", make: nginxCompose})
	https(setup{name: "baota", about: "nginx of BT Panel (stand-in), two websites",
		make: func(h *host) {
			const dir = "/www/server/panel/vhost/nginx"
			baota(h)
			h.root(certbotSite("shop", "", dir) + certbotSite("blog", "", dir) + "rm " + dir + "/shop.example.com.conf && systemctl restart nginx-panel")
		}})

	version := func(s setup) {
		s.template, s.rule, s.asset = remediation.TemplateProxyHideVersion, "proxy.version_shown", ":web:"
		s.attack = func(h *host) error {
			_, err := h.stranger(`curl -s --max-time 5 -o /dev/null -D - "http://$V4/" | grep -iE '^server: (nginx|apache)/[0-9]'`)
			return err
		}
		s.works = func(h *host) error {
			_, err := h.stranger(`curl -sf --max-time 5 "http://$V4/" | grep -qx shop`)
			return err
		}
		make := s.make
		s.make = func(h *host) {
			make(h)
			h.wait("the website to start", time.Minute, func() error { return s.works(h) })
		}
		setups = append(setups, s)
	}
	const onPort80 = `
		install -d /srv/shop; echo shop > /srv/shop/index.html
		rm -f /etc/nginx/sites-enabled/default; sed -i 's/ default_server;/;/' /etc/nginx/nginx.conf
		echo 'server { listen 80 default_server; root /srv/shop; }' > /etc/nginx/conf.d/shop.conf
	`
	version(setup{name: "nginx", about: "nginx package", variant: "nginx",
		skip: map[string]string{"debian-13": "its nginx.conf has server_tokens off", "ubuntu-26.04": "its nginx.conf has server_tokens build, see nginx-line"},
		make: func(h *host) { h.root(onPort80 + startNginx) }})
	version(setup{name: "nginx-line", about: "nginx package, server_tokens build in nginx.conf", variant: "nginx_line",
		make: func(h *host) {
			h.root(onPort80 + `
				if grep -q '^[[:space:]]*server_tokens' /etc/nginx/nginx.conf; then sed -i -E 's/^([[:space:]]*server_tokens) [a-z]+;/\1 build;/' /etc/nginx/nginx.conf
				else sed -i 's/^http {/&\n    server_tokens build;/' /etc/nginx/nginx.conf; fi
				` + startNginx)
		}})
	version(setup{name: "nginx-docker", about: "nginx in Docker, settings of its website from the host", variant: "nginx_container",
		make: func(h *host) {
			h.root("systemctl enable -q --now docker\n" + noPHP)
			h.load("docker", nginxImage)
			h.root(`install -d /srv/web/conf.d /srv/web/page && cd /srv/web && echo shop > page/index.html && echo 'server { listen 80; root /page; }' > conf.d/shop.conf
				docker run -d --name web --restart always -p 80:80 -v /srv/web/conf.d:/etc/nginx/conf.d -v /srv/web/page:/page ` + nginxImage)
		}})
	version(setup{name: "apache", about: "Apache package", variant: "apache",
		make: func(h *host) {
			h.root(`echo shop > /var/www/html/index.html
				systemctl enable -q --now "$(test -e /usr/lib/systemd/system/httpd.service && echo httpd || echo apache2)"`)
		}})
}

const startNginx = "systemctl enable -q --now nginx\n"

// noPHP takes a package off Red Hat that has a file in /etc/nginx/conf.d. When the host has files there, the audit reads
// none of those that a container has in the same directory.
const noPHP = "if command -v rpm >/dev/null; then rpm -e php-fpm; fi\n"

// certbotSite is a script that makes a website with HTTPS the way Certbot leaves it. more stands behind its addresses,
// and its page holds its name.
func certbotSite(name, more, dir string) string {
	return fmt.Sprintf(`
		install -d /srv/%[1]s /etc/letsencrypt/live/%[1]s.example.com && echo %[1]s > /srv/%[1]s/index.html
		openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj /CN=%[1]s.example.com -addext subjectAltName=DNS:%[1]s.example.com \
			-keyout /etc/letsencrypt/live/%[1]s.example.com/privkey.pem -out /etc/letsencrypt/live/%[1]s.example.com/fullchain.pem 2>/dev/null
		cat > /etc/letsencrypt/options-ssl-nginx.conf <<'EOF'
ssl_session_cache shared:le_nginx_SSL:10m;
ssl_session_timeout 1440m;
ssl_session_tickets off;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
EOF
		cat > %[3]s/%[1]s.conf <<'EOF'
server {
    server_name %[1]s.example.com;
    root /srv/%[1]s;

    listen [::]:443 ssl http2%[2]s; # managed by Certbot
    listen 443 ssl http2%[2]s; # managed by Certbot
    ssl_certificate /etc/letsencrypt/live/%[1]s.example.com/fullchain.pem; # managed by Certbot
    ssl_certificate_key /etc/letsencrypt/live/%[1]s.example.com/privkey.pem; # managed by Certbot
    include /etc/letsencrypt/options-ssl-nginx.conf; # managed by Certbot
}
server {
    listen 80;
    listen [::]:80;
    server_name %[1]s.example.com;
    return 301 https://$host$request_uri; # managed by Certbot
}
EOF
	`, name, more, cmp.Or(dir, "/etc/nginx/conf.d"))
}

// readsTheNames opens a TLS connection to the bare address and looks for the name of a website in the certificate.
func readsTheNames(h *host) error {
	_, err := h.stranger(`
		for at in "$V4" "[$V6]"; do
			if openssl s_client -connect "$at:443" -noservername < /dev/null 2> /dev/null | openssl x509 -noout -text 2> /dev/null | grep -q 'example\.com'; then exit 0; fi
		done
		exit 1`)
	return err
}

// opens opens websites by their names from the machine that try runs scripts on: over IPv4 and IPv6, with HTTP/2 and
// both versions of TLS. The second connection of a visitor has to go on where the first one ended, which saves time.
func opens(try func(script string) (string, error), names ...string) error {
	for _, name := range names {
		out, err := try(fmt.Sprintf(`
			site=%s.example.com kept=$(mktemp)
			for at in "$V4" "[$V6]"; do
				for v in 1.2 1.3; do
					got=$(curl -sSk --max-time 5 --tlsv$v --tls-max $v -w '%%{http_version}' --resolve "$site:443:$at" "https://$site/" 2>&1 | tr '\n' ' ')
					if [ "$got" != "${site%%%%.*} 2" ]; then echo "$site at $at with TLS $v: $got"; exit 1; fi
				done
				sleep 0.3 | openssl s_client -connect "$at:443" -servername $site -tls1_2 -sess_out $kept > /dev/null 2>&1
				if ! sleep 0.3 | openssl s_client -connect "$at:443" -servername $site -tls1_2 -sess_in $kept 2> /dev/null | grep -q ^Reused; then
					echo "$site at $at starts every connection anew"; exit 1
				fi
			done`, name))
		if err != nil {
			return fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
		}
	}
	return nil
}

// cloudflare runs a script on a machine of Cloudflare.
func (h *host) cloudflare(script string) (string, error) {
	return docker(strings.NewReader(script), "exec", "-i", "-e", "V4="+h.v4, "-e", "V6="+h.v6, h.lab.edge, "sh", "-e")
}

// siteBehindCloudflare has a certificate that only Cloudflare trusts. By default it is for a name and all below it.
func siteBehindCloudflare(h *host) {
	if err := h.lab.cloudflare(); err != nil {
		h.t.Fatal(err)
	}
	h.cdn = true
	h.root(`
		install -d /srv/shop /etc/ssl/cloudflare && cd /etc/ssl/cloudflare && echo shop > /srv/shop/index.html
		openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj '/O=CloudFlare, Inc./OU=CloudFlare Origin SSL Certificate Authority' -keyout ca.key -out ca.pem 2>/dev/null
		openssl req -newkey rsa:2048 -nodes -subj '/O=CloudFlare, Inc./OU=CloudFlare Origin CA/CN=CloudFlare Origin Certificate' -keyout key.pem -out request.pem 2>/dev/null
		echo 'subjectAltName=DNS:*.example.com,DNS:example.com' > names
		openssl x509 -req -in request.pem -CA ca.pem -CAkey ca.key -CAcreateserial -days 90 -extfile names -out cert.pem 2>/dev/null
		cat > /etc/nginx/conf.d/shop.conf <<'EOF'
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name _;
    ssl_certificate /etc/ssl/cloudflare/cert.pem;
    ssl_certificate_key /etc/ssl/cloudflare/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    root /srv/shop;
}
EOF
		` + startNginx)
}

func nginxCompose(h *host) {
	h.root("systemctl enable -q --now docker; install -d /opt/web/conf.d\n" + noPHP)
	h.load("docker", nginxImage)
	h.root(certbotSite("shop", "", "/opt/web/conf.d") + certbotSite("blog", "", "/opt/web/conf.d") + `
		cd /opt/web && cat > compose.yaml <<'EOF'
services:
  nginx:
    image: ` + nginxImage + `
    restart: always
    ports: ["80:80", "443:443"]
    volumes:
      - ./conf.d:/etc/nginx/conf.d
      - /etc/letsencrypt:/etc/letsencrypt
      - /srv:/srv
EOF
		docker compose up -d 2>&1`)
}
