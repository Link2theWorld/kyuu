//go:build fixlab

package fixlab

import (
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// proxy passes visitors on to the web server of a host.
type proxy struct {
	at   string // its address in the log, or "" for the neighbour in the private network
	pass func(h *host) func(script string) (string, error)
	to   func(h *host) string
	sent string // the headers with which a visitor arrives there
	as   string // the address of the visitor
}

// A visitor gives another address as his own each time.
const visitorV4, forgedV4 = "203.0.113.9", "192.0.2.1"

var (
	byCloudflare = proxy{at: cloudflareV4, as: visitorV4,
		pass: func(h *host) func(string) (string, error) { return h.cloudflare }, to: func(h *host) string { return h.v4 },
		sent: "-H 'CF-Connecting-IP: " + visitorV4 + "' -H 'X-Forwarded-For: " + forgedV4 + "'"}
	byBalancer = proxy{as: visitorV4,
		pass: func(h *host) func(string) (string, error) { return h.neighbour }, to: func(h *host) string { return h.lan },
		sent: "-H 'X-Forwarded-For: " + forgedV4 + ", " + visitorV4 + "'"}
	byFront = proxy{at: "127.0.0.1", as: strangerV4,
		pass: func(h *host) func(string) (string, error) { return h.stranger }, to: func(h *host) string { return h.v4 },
		sent: "-H 'X-Forwarded-For: " + forgedV4 + "'"}
)

func (p proxy) address(h *host) string {
	if p.at != "" {
		return p.at
	}
	at, _ := addresses(h.lab.inner, lanName)
	return at
}

// opened opens the website from a machine, and returns the address that the log has for that.
func opened(h *host, try func(script string) (string, error), at, headers, log string) (string, error) {
	if out, err := try(fmt.Sprintf(`curl -sf --max-time 5 -A 'Mozilla/5.0 (X11)' %s "http://%s/" | grep -qx shop`, headers, at)); err != nil {
		return "", fmt.Errorf("the website does not open: %s %w", out, err)
	}
	out, err := h.tryRoot(fmt.Sprintf(`tail -n 1 %s | sed -E 's/.*"client_ip":"([^"]*)".*/\1/; s/ .*//'`, log))
	return strings.TrimSpace(out), err
}

func init() {
	behind := func(p proxy, log string, s setup) {
		s.template, s.rule, s.asset = remediation.TemplateProxyVisitorAddress, "proxy.visitors_hidden", ":web:"
		s.attack = func(h *host) error {
			if got, err := opened(h, p.pass(h), p.to(h), p.sent, log); err != nil || got != p.address(h) {
				return fmt.Errorf("the log has %q, %v", got, err)
			}
			return nil
		}
		s.works = func(h *host) error {
			if got, err := opened(h, p.pass(h), p.to(h), p.sent, log); err != nil || got != p.address(h) && got != p.as {
				return fmt.Errorf("through the proxy the log has %q, %v", got, err)
			}
			if p.at == byFront.at {
				return nil // nobody else reaches the web server
			}
			got, err := opened(h, h.stranger, h.v4, fmt.Sprintf("-H 'CF-Connecting-IP: %[1]s' -H 'X-Forwarded-For: %[1]s'", forgedV4), log)
			if err != nil || got != strangerV4 {
				return fmt.Errorf("for a stranger the log has %q, %v", got, err)
			}
			return nil
		}
		s.after = func(h *host, _ core.RemediationPlan) {
			h.wait("the address of the visitor in the log", time.Minute, func() error {
				if got, err := opened(h, p.pass(h), p.to(h), p.sent, log); err != nil || got != p.as {
					return fmt.Errorf("the log has %q, %v", got, err)
				}
				return nil
			})
		}
		make := s.make
		s.make = func(h *host) {
			if p.at == byCloudflare.at {
				if err := h.lab.cloudflare(); err != nil {
					h.t.Fatal(err)
				}
				h.cdn = true
			}
			make(h)
			h.wait("the website to start", time.Minute, func() error { return s.works(h) })
			if out, err := p.pass(h)(fmt.Sprintf(`
				for n in $(seq 12); do curl -s --max-time 20 -A "Mozilla/5.0 (X11; browser $n)" %s "http://%s/?[1-10]" > /dev/null; done`, p.sent, p.to(h))); err != nil {
				h.t.Fatal(out, err)
			}
		}
		setups = append(setups, s)
	}

	const nginxLog, apacheLog, caddyLog = "/var/log/nginx/access.log", "$(ls /var/log/apache2/access.log /var/log/httpd/access_log 2>/dev/null)", "/var/log/caddy/access.log"
	const noDefault = "rm -f /etc/nginx/sites-enabled/default; sed -i 's/ default_server;/;/' /etc/nginx/nginx.conf\n"
	nginx := func(h *host) {
		h.root(noDefault + `
			install -d /srv/shop; echo shop > /srv/shop/index.html
			echo 'server { listen 80 default_server; root /srv/shop; }' > /etc/nginx/conf.d/shop.conf
			` + startNginx)
	}
	// front is an nginx on port 80 before another web server on port 8080.
	front := func(header string) string {
		return noDefault + `
			cat > /etc/nginx/conf.d/shop.conf <<'EOF'
server {
    listen 80 default_server;
    location / {
        proxy_set_header Host $host;` + header + `
        proxy_pass http://127.0.0.1:8080;
    }
}
EOF
			` + startNginx
	}
	const tells = "\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"
	apache := func(listen string) string {
		return `
			echo shop > /var/www/html/index.html
			for f in /etc/apache2/ports.conf /etc/httpd/conf/httpd.conf; do if test -e $f; then sed -i 's/^Listen 80$/Listen ` + listen + `/' $f; fi; done
			if test -e /etc/apache2/sites-available/000-default.conf; then sed -i 's/<VirtualHost \*:80>/<VirtualHost *>/' /etc/apache2/sites-available/000-default.conf; fi
			unit=$(test -e /usr/lib/systemd/system/httpd.service && echo httpd || echo apache2)
			systemctl enable -q $unit; systemctl restart $unit
		`
	}
	caddy := func(h *host, settings, site string) {
		h.root("install -d /srv/shop; echo shop > /srv/shop/index.html; install -d -m 777 /var/log/caddy")
		caddyPackage(h, "", settings+`:`+site+`
	root * /srv/shop
	file_server
	log {
		output file /var/log/caddy/access.log
	}
}
`)
	}

	behind(byCloudflare, nginxLog, setup{name: "nginx-cloudflare", about: "nginx package behind Cloudflare", variant: "nginx_cloudflare", make: nginx})
	behind(byBalancer, nginxLog, setup{name: "nginx-balancer", about: "nginx package behind a proxy in the private network", variant: "nginx", private: true, make: nginx})
	behind(byCloudflare, apacheLog, setup{name: "apache-cloudflare", about: "Apache package behind Cloudflare", variant: "apache_cloudflare",
		make: func(h *host) { h.root(apache("80")) }})
	behind(byFront, apacheLog, setup{name: "apache-nginx", about: "Apache package behind nginx on the same server", variant: "apache",
		make: func(h *host) { h.root(apache("127.0.0.1:8080") + front(tells)) }})
	behind(byFront, apacheLog, setup{name: "apache-nginx-silent", about: "Apache package behind nginx on the same server, which does not say who the visitor is",
		withheld: "visitors_front_silent", variant: "apache",
		make: func(h *host) { h.root(apache("127.0.0.1:8080") + front("")) },
		resolve: func(h *host, n core.PlanNote) {
			h.root(fmt.Sprintf("sed -i '%ss/$/\\n        %s/' %s && nginx -t -q && systemctl reload nginx", n.Args["line"], n.Args["rule"], n.Args["file"]))
		}})
	behind(byCloudflare, caddyLog, setup{name: "caddy-cloudflare", about: "Caddy package behind Cloudflare", variant: "caddy_cloudflare",
		make: func(h *host) { caddy(h, "", "80 {") }})
	behind(byFront, caddyLog, setup{name: "caddy-nginx", about: "Caddy package with an email address in its options, behind nginx on the same server", variant: "caddy",
		make: func(h *host) {
			caddy(h, "{\n\temail admin@example.com\n}\n\n", "8080 {\n\tbind 127.0.0.1")
			h.root(front(tells))
		}})
}
