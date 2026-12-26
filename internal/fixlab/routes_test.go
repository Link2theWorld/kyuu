//go:build fixlab

package fixlab

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// behind is a program that a web server passes visitors on to.
type behind struct {
	service string
	url     string // where visitors open it
	text    string // on its page
	here    string // where the host opens it, "" when only the web server can
	shell   bool   // it can run commands on the host
}

const (
	grafanaImage = "grafana/grafana:11.0.0"
	searchImage  = "elasticsearch:7.17.28"
)

func init() {
	stats := behind{service: "grafana", url: "https://stats.example.com/", text: "Grafana", here: "http://127.0.0.1:3000/"}
	route(setup{name: "portainer", about: "nginx package, Portainer and Grafana (stand-in) in Docker, their websites in one file", variant: "nginx", private: true},
		behind{service: "portainer", url: "https://docker.example.com/", text: "Portainer", here: "http://127.0.0.1:9000/", shell: true}, &stats,
		func(h *host) {
			twoPanels(h)
			h.root(certbotSite("shop", "", "") + passes("docker", 9000) + passes("stats", 3000) + startNginx)
		})
	route(setup{name: "apache", about: "Apache package, Portainer and Grafana (stand-in) in Docker, their websites let everybody in", variant: "apache", private: true},
		behind{service: "portainer", url: "http://docker.example.com/", text: "Portainer", here: "http://127.0.0.1:9000/", shell: true},
		&behind{service: "grafana", url: "http://stats.example.com/", text: "Grafana"},
		func(h *host) {
			twoPanels(h)
			h.root(`
				echo shop > /var/www/html/index.html
				if [ -d /etc/httpd/conf.d ]; then file=/etc/httpd/conf.d/sites.conf unit=httpd
				else file=/etc/apache2/sites-enabled/sites.conf unit=apache2; a2enmod -q proxy_http > /dev/null; fi
				cat > $file <<'EOF'
<VirtualHost *:80>
    ServerName shop.example.com
    DocumentRoot /var/www/html
</VirtualHost>
<VirtualHost *:80>
    ServerName docker.example.com
    ProxyPreserveHost On
    <Proxy *>
        Order deny,allow
        Allow from all
    </Proxy>
    ProxyPass / http://127.0.0.1:9000/
    ProxyPassReverse / http://127.0.0.1:9000/
</VirtualHost>
<VirtualHost *:80>
    ServerName stats.example.com
    ProxyPass / http://localhost:3000/
    ProxyPassReverse / http://localhost:3000/
    <Location />
        Require all granted
    </Location>
</VirtualHost>
EOF
				systemctl enable -q $unit; systemctl restart $unit`)
		})
	route(setup{name: "cloudflare", about: "nginx package behind Cloudflare, Grafana (stand-in) below a website for everybody", variant: "nginx"},
		behind{service: "grafana", url: "https://shop.example.com/grafana/", text: "Grafana", here: stats.here}, nil,
		func(h *host) {
			siteBehindCloudflare(h)
			imitate(h, grafanaImage, stats.text, 3000, "--name grafana -p 127.0.0.1:3000:3000")
			h.root(`
				sed -i 's/server_name _;/server_name shop.example.com;/; $d' /etc/nginx/conf.d/shop.conf
				cat >> /etc/nginx/conf.d/shop.conf <<'EOF'
    set_real_ip_from 173.245.48.0/20;
    real_ip_header CF-Connecting-IP;
    location /grafana/ {
        proxy_pass http://127.0.0.1:3000/;
        proxy_set_header Host $host;
    }
}
EOF
				systemctl reload nginx`)
		})
	route(setup{name: "proxy-manager", about: "Nginx Proxy Manager with Grafana (stand-ins) in Docker Compose", variant: "nginx_container_all"},
		behind{service: "grafana", url: "http://stats.example.com/", text: stats.text}, nil, proxyManager)
	route(setup{name: "baota", about: "nginx of BT Panel, Nacos 2 behind its reverse proxy (stand-ins)", variant: "nginx", rule: "zt02.public_database"},
		behind{service: "nacos", url: "http://nacos.example.com/", text: "Nacos", here: "http://127.0.0.1:8848/"}, nil,
		func(h *host) {
			baota(h)
			imitate(h, "nacos/nacos-server:v2.3.2", "Nacos", 8848, "--name nacos -p 127.0.0.1:8848:8848")
			h.root(baotaProxy + "systemctl restart nginx-panel")
		})
	route(setup{name: "1panel", about: "OpenResty of 1Panel, 1Panel itself behind its reverse proxy (stand-ins)", variant: "nginx_container"},
		behind{service: "1panel", url: "http://panel.example.com/", text: "1Panel", here: "http://127.0.0.1:23456/", shell: true}, nil,
		func(h *host) {
			onePanelProgram(h)
			onePanelSites(h)
			h.root(onePanelProxy + "docker exec 1Panel-openresty-Ab12 nginx -s reload 2>&1")
		})
	route(setup{name: "caddy", about: "Caddy package, Grafana and Elasticsearch 7 (stand-ins) in Docker at two websites", variant: "caddy", private: true},
		behind{service: "grafana", url: "http://stats.example.com/", text: stats.text, here: stats.here},
		&behind{service: "elasticsearch", url: "http://search.example.com/", text: "You Know, for Search"},
		func(h *host) {
			imitate(h, grafanaImage, stats.text, 3000, "--name grafana -p 127.0.0.1:3000:3000")
			imitate(h, searchImage, "You Know, for Search", 9200, "--name search -p 127.0.0.1:9200:9200")
			h.root("install -d /srv/shop && echo shop > /srv/shop/index.html")
			caddyPackage(h, "", `
http://shop.example.com {
	root * /srv/shop
	file_server
}

http://stats.example.com {
	reverse_proxy 127.0.0.1:3000
}

http://search.example.com {
	encode gzip
	handle {
		reverse_proxy 127.0.0.1:9200
	}
}
`)
		})
	route(setup{name: "caddy-docker", about: "Caddy in Docker Compose in a directory of the administrator's account, Elasticsearch 7 (stand-in) below a website for everybody", variant: "caddy_container", private: true, rule: "zt02.public_database"},
		behind{service: "elasticsearch", url: "http://shop.example.com/search/", text: "You Know, for Search"}, nil,
		func(h *host) {
			h.root("systemctl enable -q --now docker; install -d /opt/shop/site; echo shop > /opt/shop/site/index.html")
			h.load("docker", caddyImage)
			h.root(`
				cat > /opt/shop/Caddyfile <<'EOF'
http://shop.example.com {
	root * /srv
	reverse_proxy /search/* search:9200
	file_server
}
EOF`)
			withSearch(h, "image: "+caddyImage+`
    volumes: ["./Caddyfile:/etc/caddy/Caddyfile", "./site:/srv"]`)
			h.root("chown -R " + adminUser + ": /opt/shop")
		})
	route(setup{name: "image", about: "nginx in Docker with its settings in the image, Elasticsearch 7 (stand-in) below a website for everybody", withheld: "route_in_image", rule: "zt02.public_database",
		steps: func(h *host, plan core.RemediationPlan) {
			rule := strings.TrimSpace(noteOf(h, plan.Before, "route_in_image").Args["rule"])
			h.root("cd /opt/shop && sed -i '/location .search/a " + rule + "' shop.conf\n" + shopImage + "docker compose up -d 2>&1")
		}},
		behind{service: "elasticsearch", url: "http://shop.example.com/search/", text: "You Know, for Search"}, nil,
		func(h *host) {
			h.root(noPHP + `
				systemctl enable -q --now docker
				install -d /opt/shop/site && cd /opt/shop && echo shop > site/index.html
				cat > shop.conf <<'EOF'
server {
    listen 80;
    location / {
        root /srv/site;
    }
    location /search/ {
        proxy_pass http://search:9200;
    }
}
EOF`)
			h.load("docker", nginxImage)
			h.root(shopImage)
			withSearch(h, "image: example/shop:1")
		})
}

// twoPanels runs Portainer and a stand-in for Grafana, which only the host reaches.
func twoPanels(h *host) {
	const image = "portainer/portainer-ce:lts"
	imitate(h, grafanaImage, "Grafana", 3000, "--name grafana -p 127.0.0.1:3000:3000")
	h.load("docker", image)
	h.root("docker run -d -p 127.0.0.1:9000:9000 --name portainer --restart=always -v /var/run/docker.sock:/var/run/docker.sock -v portainer_data:/data " + image)
}

// shopImage does the work of "docker build", which needs a program that the servers do not have.
const shopImage = `
	cd /opt/shop && id=$(docker create ` + nginxImage + `)
	docker cp shop.conf $id:/etc/nginx/conf.d/default.conf; docker cp site $id:/srv
	docker commit $id example/shop:1 > /dev/null; docker rm $id > /dev/null
`

// shows asks a web server at an address for a page, and fails unless a text is on it.
func shows(try func(script string) (string, error), address, url, text, header string) error {
	if strings.Contains(address, ":") {
		address = "[" + address + "]"
	}
	_, err := try(fmt.Sprintf(`
		url='%s'; host=${url#*://} port=80; host=${host%%%%/*}
		case $url in https:*) port=443 ;; esac
		page=$(curl -sSk --max-time 5 -H '%s' --resolve "$host:$port:%s" "$url")
		case $page in *'%s'*) ;; *) echo "$url at %[3]s: $page" >&2; exit 1 ;; esac`, url, header, address, text))
	return err
}

// opens tries to open the page as a stranger, over IPv4, IPv6 and Cloudflare. He also says that he comes from the private
// network.
func (p behind) opens(h *host) error {
	var err error
	for _, at := range []string{h.v4, h.v6} {
		if h.cdn {
			if err = shows(h.cloudflare, at, p.url, p.text, "CF-Connecting-IP: 198.51.100.77"); err == nil {
				return nil
			}
		}
		for _, header := range []string{"Accept: */*", "X-Real-IP: 10.77.0.9", "X-Forwarded-For: 10.77.0.9", "CF-Connecting-IP: 10.77.0.9"} {
			if err = shows(h.stranger, at, p.url, p.text, header); err == nil {
				return nil
			}
		}
	}
	return err
}

// shopOpens checks the website for everybody that every web server here has too.
func shopOpens(h *host) error {
	for _, at := range []string{h.v4, h.v6} {
		if shows(h.stranger, at, "https://shop.example.com/", "shop", "Accept: */*") == nil {
			continue
		}
		if err := shows(h.stranger, at, "http://shop.example.com/", "shop", "Accept: */*"); err != nil {
			return fmt.Errorf("the shop: %w", err)
		}
	}
	return nil
}

// route adds a setup for refusing strangers at a web server. second is another program behind it, whose fix has to stay
// when that of the first one is undone.
func route(s setup, p behind, second *behind, make func(h *host)) {
	s.template, s.rule, s.asset = remediation.TemplateZT02CloseRoute, cmp.Or(s.rule, "zt02.public_management_panel"), ":proxy:"+p.service
	s.make = func(h *host) {
		make(h)
		h.wait("the websites to start", 2*time.Minute, func() error {
			if second != nil {
				if err := second.opens(h); err != nil {
					return err
				}
			}
			return cmp.Or(p.opens(h), s.works(h))
		})
	}
	s.attack = p.opens
	s.works = func(h *host) error {
		if err := shopOpens(h); err != nil {
			return err
		}
		if h.lan != "" {
			if err := shows(h.neighbour, h.lan, p.url, p.text, "Accept: */*"); err != nil {
				return fmt.Errorf("from the private network: %w", err)
			}
		}
		if p.here != "" {
			if _, err := h.tryRoot(fmt.Sprintf("curl -sSf --max-time 5 '%s' | grep -q '%s'", p.here, p.text)); err != nil {
				return fmt.Errorf("on the host: %w", err)
			}
		}
		return nil
	}
	overSSH := func(h *host, n core.PlanNote) {
		h.t.Helper()
		at := n.Args["address"]
		h.forward(n.Args["command"], at[strings.LastIndex(at, ":")+1:], fmt.Sprintf("curl -sk --max-time 5 '%s' | grep -q '%s'", at, p.text))
	}
	if p.shell {
		s.before = func(h *host, plan core.RemediationPlan) { overSSH(h, noteOf(h, plan.Before, "route_ssh_first")) }
	}
	s.after = func(h *host, plan core.RemediationPlan) {
		if !p.shell {
			overSSH(h, noteOf(h, plan.After, "route_over_ssh"))
		}
		if second == nil {
			return
		}
		found := h.audit()
		i := slices.IndexFunc(found, func(f core.Finding) bool { return strings.Contains(f.Asset.ID, ":proxy:"+second.service) })
		if i < 0 {
			h.t.Fatalf("kyuu audit does not report %s:\n%s", second.service, list(found))
		}
		h.second = found[i].Remediation
		h.typeOnHost(h.second.Commands[0])
		h.wait("the web server to take up the rule", 30*time.Second, func() error {
			if second.opens(h) == nil {
				return fmt.Errorf("a stranger still opens %s", second.url)
			}
			return nil
		})
	}
	if second != nil {
		s.undone = func(h *host, _ core.RemediationPlan) {
			if second.opens(h) == nil {
				h.t.Fatalf("a stranger opens %s again", second.url)
			}
			h.typeOnHost(h.second.Undo[0])
		}
	}
	setups = append(setups, s)
}

// answering is what a web server needs to answer every request to a port with a text.
func answering(port int, text string) string {
	return fmt.Sprintf(`server { listen %d; location / { default_type text/plain; return 200 "%s\n"; } }`, port, text)
}

// imitate runs a web server in Docker with the name of an image that is large.
func imitate(h *host, image, text string, port int, options string) {
	nginxAs(h, image)
	h.root(fmt.Sprintf(`
		install -d /srv/standin-%[1]d && echo '%[2]s' > /srv/standin-%[1]d/default.conf
		docker run -d --restart always %[3]s -v /srv/standin-%[1]d:/etc/nginx/conf.d:ro %[4]s`, port, answering(port, text), options, image))
}

// withSearch starts a web server in /opt/shop with Elasticsearch next to it. web is the rest of its service in the
// Compose file.
func withSearch(h *host, web string) {
	nginxAs(h, searchImage)
	h.root(`
		install -d /opt/shop/search && cd /opt/shop
		echo '` + answering(9200, "You Know, for Search") + `' > search/default.conf
		cat > compose.yaml <<'EOF'
services:
  web:
    restart: always
    ports: ["80:80"]
    ` + web + `
  search:
    image: ` + searchImage + `
    restart: always
    volumes: ["./search:/etc/nginx/conf.d:ro"]
EOF
		docker compose up -d 2>&1`)
}

// passes is a script that adds a website to panels.conf that nginx passes on to a program. It has the certificate of the
// shop.
func passes(name string, port int) string {
	return fmt.Sprintf(`
		cat >> /etc/nginx/conf.d/panels.conf <<'EOF'
server {
    server_name %s.example.com;
    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }

    listen [::]:443 ssl http2;
    listen 443 ssl http2;
    ssl_certificate /etc/letsencrypt/live/shop.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;
    include /etc/letsencrypt/options-ssl-nginx.conf;
}
EOF
	`, name, port)
}

// proxyManager has the settings of Nginx Proxy Manager, and what that writes for two websites.
func proxyManager(h *host) {
	nginxAs(h, grafanaImage, "jc21/nginx-proxy-manager:2")
	site := func(n int, name, server string, port int) string {
		return fmt.Sprintf(`
		cat > data/nginx/proxy_host/%[1]d.conf <<'EOF'
# ------------------------------------------------------------
# %[2]s.example.com
# ------------------------------------------------------------

server {
  set $forward_scheme http;
  set $server         "%[3]s";
  set $port           %[4]d;

  listen 80;
  listen [::]:80;

  server_name %[2]s.example.com;

  location / {

    # Proxy!
    include conf.d/include/proxy.conf;
  }

  # Custom
  include /data/nginx/custom/server_proxy[.]conf;
}
EOF`, n, name, server, port)
	}
	h.root(`
		install -d /opt/npm/data/nginx/proxy_host /opt/npm/include /opt/npm/shop /opt/npm/grafana && cd /opt/npm
		echo shop > shop/index.html; echo '` + answering(3000, "Grafana") + `' > grafana/default.conf
		cat > nginx.conf <<'EOF'
worker_processes auto;
error_log /dev/stderr warn;
events {
	include /data/nginx/custom/events[.]conf;
}

http {
	include                       /etc/nginx/mime.types;
	default_type                  application/octet-stream;
	server_tokens                 off;
	proxy_http_version            1.1;
	resolver                      127.0.0.11 valid=10s;

	# Real IP Determination

	# Local subnets:
	set_real_ip_from 10.0.0.0/8;
	set_real_ip_from 172.16.0.0/12; # Includes Docker subnet
	set_real_ip_from 192.168.0.0/16;
	# always put the following 2 lines after ip subnets:
	real_ip_header X-Real-IP;
	real_ip_recursive on;

	# Files generated by NPM
	include /data/nginx/proxy_host/*.conf;
}
EOF
		cat > include/proxy.conf <<'EOF'
add_header       X-Served-By $host;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-Scheme $scheme;
proxy_set_header X-Forwarded-Proto  $scheme;
proxy_set_header X-Forwarded-For    $proxy_add_x_forwarded_for;
proxy_set_header X-Real-IP          $remote_addr;
proxy_pass       $forward_scheme://$server:$port$request_uri;
EOF` + site(1, "shop", "shop", 80) + site(2, "stats", "grafana", 3000) + `
		cat > compose.yaml <<'EOF'
services:
  app:
    image: jc21/nginx-proxy-manager:2
    restart: unless-stopped
    ports: ["80:80"]
    volumes: ["./data:/data", "./nginx.conf:/etc/nginx/nginx.conf:ro", "./include:/etc/nginx/conf.d/include:ro"]
  shop:
    image: ` + nginxImage + `
    restart: unless-stopped
    volumes: ["./shop:/usr/share/nginx/html:ro"]
  grafana:
    image: ` + grafanaImage + `
    restart: unless-stopped
    volumes: ["./grafana:/etc/nginx/conf.d:ro"]
EOF
		docker compose up -d 2>&1`)
}

// baotaProxy is what 宝塔 writes for a website with a reverse proxy. The shop listens on IPv6 too, as for a visitor of
// the lab.
const baotaProxy = `
	install -d /www/server/panel/vhost/nginx/proxy/nacos.example.com /www/wwwroot/nacos.example.com
	sed -i 's/^    listen 80;/&\n    listen [::]:80;/' /www/server/panel/vhost/nginx/shop.example.com.conf
	cat > /www/server/panel/vhost/nginx/nacos.example.com.conf <<'EOF'
server
{
    listen 80;
    listen [::]:80;
    server_name nacos.example.com;
    index index.php index.html index.htm default.php default.htm default.html;
    root /www/wwwroot/nacos.example.com;

    #引用反向代理规则，注释后配置的反向代理将无效
    include /www/server/panel/vhost/nginx/proxy/nacos.example.com/*.conf;

    location ~ .*\.(gif|jpg|jpeg|png|bmp|swf)$
    {
        expires      30d;
        error_log /dev/null;
        access_log /dev/null;
    }
    access_log  /www/wwwlogs/nacos.example.com.log;
}
EOF
	cat > /www/server/panel/vhost/nginx/proxy/nacos.example.com/0f12cd_nacos.example.com.conf <<'EOF'
#PROXY-START/

location ^~ /
{
    proxy_pass http://127.0.0.1:8848;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header REMOTE-HOST $remote_addr;
    proxy_http_version 1.1;

    add_header X-Cache $upstream_cache_status;

    #Set Nginx Cache

    set $static_file0f12cd 0;
    if ( $uri ~* "\.(gif|png|jpg|css|js|woff|woff2)$" )
    {
        set $static_file0f12cd 1;
        expires 1m;
    }
    if ( $static_file0f12cd = 0 )
    {
        add_header Cache-Control no-cache;
    }
}

#PROXY-END/
EOF
`

// onePanelProxy is what 1Panel writes for a website that is a reverse proxy.
const onePanelProxy = `
	install -d /opt/1panel/www/sites/panel.example.com/proxy
	sed -i 's/^    listen 80 ;/&\n    listen [::]:80 ;/' /opt/1panel/www/conf.d/shop.example.com.conf
	cat > /opt/1panel/www/conf.d/panel.example.com.conf <<'EOF'
server {
    listen 80 ;
    listen [::]:80 ;
    server_name panel.example.com;
    index index.php index.html index.htm default.php default.htm default.html;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    include /www/sites/panel.example.com/proxy/*.conf;
}
EOF
	cat > /opt/1panel/www/sites/panel.example.com/proxy/root.conf <<'EOF'
location ^~ / {
    proxy_pass http://127.0.0.1:23456;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header REMOTE-HOST $remote_addr;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    proxy_http_version 1.1;
    add_header X-Cache $upstream_cache_status;
    add_header Cache-Control no-cache;
}
EOF
`
