package website

import (
	"fmt"
	"strings"
	"testing"
)

// told describes routes in short: the address, the programs, and the line for a rule with the paths it has to name.
func told(routes []Route) string {
	var out []string
	for _, r := range routes {
		at := fmt.Sprintf("%s:%d", r.File[strings.LastIndexByte(r.File, '/')+1:], r.Line)
		if !r.Fits {
			at = "by hand"
		}
		out = append(out, strings.Join(append([]string{r.URL("host"), strings.Join(r.To, " "), at}, r.Match...), " "))
	}
	return strings.Join(out, "\n")
}

func TestRoutesOfNginx(t *testing.T) {
	const main = "http {\n  upstream panel {\n    server 127.0.0.1:9000 weight=5;\n    server 10.0.0.9;\n  }\n" +
		"  geo $remote_addr $allowed { default 0; 10.0.0.0/8 1; }\n  map $http_upgrade $upgrade { default upgrade; }\n  include conf.d/*.conf;\n}\n"
	const head = "server {\n  listen 443 ssl;\n  server_name panel.example.com;\n"
	for name, c := range map[string]struct{ conf, want string }{
		"whole site": {head + "  location / {\n    proxy_set_header Host $host;\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n",
			"https://panel.example.com/ http://127.0.0.1:9000 site.conf:4"},
		"path with a slash, brace on its own line": {head + "  location ^~ /portainer/\n  {\n    proxy_pass http://127.0.0.1:9000/;\n  }\n  location / { root /srv; }\n}\n",
			"https://panel.example.com/portainer/ http://127.0.0.1:9000 site.conf:5"},
		"group of programs": {head + "  location / {\n    proxy_pass http://panel;\n  }\n}\n",
			"https://panel.example.com/ http://127.0.0.1:9000 http://10.0.0.9:80 site.conf:4"},
		"variables of the location": {head + "  location / {\n    set $upstream_app portainer;\n    set $upstream_port 9443;\n    set $upstream_proto https;\n" +
			"    proxy_pass $upstream_proto://$upstream_app:$upstream_port;\n  }\n}\n",
			"https://panel.example.com/ https://portainer:9443 site.conf:4"},
		"variable with the address": {head + "  location / {\n    set $to http://portainer:9000;\n    proxy_pass $to;\n  }\n}\n",
			"https://panel.example.com/ http://portainer:9000 site.conf:4"},
		"where the request says":    {head + "  location / {\n    proxy_pass http://$host:9000;\n  }\n}\n", ""},
		"regular expression":        {head + "  location ~ ^/(portainer|docker)(/.*)?$ {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", "https://panel.example.com/portainer/ http://127.0.0.1:9000 site.conf:4"},
		"named location":            {head + "  location / { try_files $uri @app; }\n  location @app {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", "https://panel.example.com/ http://127.0.0.1:9000 site.conf:5"},
		"exact location beside it":  {head + "  location = / { return 302 /x; }\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", "https://panel.example.com/x http://127.0.0.1:9000 site.conf:5"},
		"on one line":               {head + "  location / { proxy_pass http://127.0.0.1:9000; }\n}\n", "https://panel.example.com/ http://127.0.0.1:9000 by hand"},
		"pages of PHP":              {head + "  location ~ \\.php$ {\n    fastcgi_pass 127.0.0.1:9000;\n  }\n}\n", ""},
		"private networks only":     {head + "  location / {\n    allow 10.0.0.0/8;\n    deny all;\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"private for the server":    {head + "  allow 10.0.0.0/8;\n  deny all;\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"one address refused":       {head + "  deny 198.51.100.7;\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", "https://panel.example.com/ http://127.0.0.1:9000 site.conf:5"},
		"with a password":           {head + "  location / {\n    auth_basic panel;\n    auth_basic_user_file /etc/nginx/users;\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"certificate of the client": {head + "  ssl_verify_client on;\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"list of addresses":         {head + "  location / {\n    if ($allowed = 0) {\n      return 403;\n    }\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"address in a condition":    {head + "  if ( $remote_addr !~ ^10\\. ) { return 444; }\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"other conditions": {head + "  location ^~ / {\n    proxy_pass http://127.0.0.1:9000;\n    set $static 0;\n    if ( $uri ~* \"\\.(gif|png)$\" ) {\n      set $static 1;\n    }\n" +
			"    if ( $static = 0 ) {\n      add_header Cache-Control no-cache;\n    }\n    if ($request_method = TRACE) { return 405; }\n  }\n}\n",
			"https://panel.example.com/ http://127.0.0.1:9000 site.conf:4"},
		"answered before":          {"server {\n  listen 80;\n  server_name panel.example.com;\n  return 301 https://$host$request_uri;\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"for other locations only": {head + "  location /auth {\n    internal;\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n", ""},
		"server without a name":    {"server {\n  listen 8080;\n  location / {\n    proxy_pass http://localhost:9000;\n  }\n}\n", "http://host:8080/ http://localhost:9000 site.conf:3"},
	} {
		t.Run(name, func(t *testing.T) {
			w := front(t, "nginx", "", "/etc/nginx/nginx.conf", main, "/etc/nginx/conf.d/site.conf", c.conf)
			if got := told(w.Routes); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

// Nginx Proxy Manager keeps the address in variables, and passes the requests on in a file for all its websites.
func TestRoutesOfNginxProxyManager(t *testing.T) {
	w := front(t, "nginx", "",
		"/etc/nginx/nginx.conf", "http {\n  set_real_ip_from 10.0.0.0/8;\n  set_real_ip_from 172.16.0.0/12;\n  include /data/nginx/proxy_host/*.conf;\n}\n",
		"/data/nginx/proxy_host/1.conf", "server {\n  set $forward_scheme http;\n  set $server \"portainer\";\n  set $port 9000;\n  listen 80;\n  listen 443 ssl;\n"+
			"  server_name panel.example.com;\n  location / {\n    include conf.d/include/proxy.conf;\n  }\n}\n",
		"/etc/nginx/conf.d/include/proxy.conf", "add_header X-Served-By $host;\nproxy_pass $forward_scheme://$server:$port$request_uri;\n")
	if got, want := told(w.Routes), "https://panel.example.com/ http://portainer:9000 1.conf:8"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := strings.Join(w.Believes, " "); got != "10.0.0.0/8 172.16.0.0/12" {
		t.Error(got)
	}
}

func TestRoutesOfCaddy(t *testing.T) {
	for name, c := range map[string]struct{ conf, want string }{
		"whole site":         {"panel.example.com {\n\tencode gzip\n\treverse_proxy localhost:9000\n}\n", "https://panel.example.com/ http://localhost:9000 Caddyfile:1"},
		"targets in a block": {"panel.example.com {\n\treverse_proxy {\n\t\tto https://10.0.0.5:9443 :9000\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}\n}\n", "https://panel.example.com/ https://10.0.0.5:9443 http://127.0.0.1:9000 Caddyfile:1"},
		"handle":             {"example.com {\n\thandle /portainer/* {\n\t\treverse_proxy portainer:9000\n\t}\n\thandle {\n\t\troot * /srv\n\t\tfile_server\n\t}\n}\n", "https://example.com/portainer/ http://portainer:9000 Caddyfile:2"},
		"handle_path":        {"example.com {\n\thandle_path /portainer/* {\n\t\treverse_proxy portainer:9000\n\t}\n\troot * /srv\n\tfile_server\n}\n", "https://example.com/portainer/ http://portainer:9000 Caddyfile:2"},
		"path beside files":  {"example.com {\n\troot * /srv\n\treverse_proxy /portainer/* portainer:9000\n\tfile_server\n}\n", "https://example.com/portainer/ http://portainer:9000 Caddyfile:1 /portainer/*"},
		"rest beside others": {"example.com {\n\treverse_proxy /api/* app:3000\n\treverse_proxy portainer:9000\n}\n", "https://example.com/api/ http://app:3000 Caddyfile:1 /api/*\nhttps://example.com/ http://portainer:9000 by hand"},
		"one panel in two parts": {"example.com {\n\treverse_proxy /ws/* portainer:9000\n\treverse_proxy portainer:9000\n}\n",
			"https://example.com/ws/ http://portainer:9000 Caddyfile:1 /ws/*\nhttps://example.com/ http://portainer:9000 Caddyfile:1"},
		"names in one website": {"*.example.com {\n\t@panel host panel.example.com\n\thandle @panel {\n\t\treverse_proxy portainer:9000\n\t}\n\thandle {\n\t\tabort\n\t}\n}\n", "https://panel.example.com/ http://portainer:9000 Caddyfile:3"},
		"matcher with a name":  {"example.com {\n\t@panel {\n\t\tpath /portainer/*\n\t\theader X-Me yes\n\t}\n\treverse_proxy @panel portainer:9000\n}\n", ""},
		"snippet":              {"(panel) {\n\treverse_proxy portainer:9000\n}\npanel.example.com {\n\timport panel\n}\n", "https://panel.example.com/ http://portainer:9000 Caddyfile:4"},
		"with a password":      {"panel.example.com {\n\tbasic_auth {\n\t\tme $2a$14$abcdefghijklmnopqrstuv\n\t}\n\treverse_proxy localhost:9000\n}\n", ""},
		"private networks":     {"panel.example.com {\n\t@out not remote_ip 10.0.0.0/8\n\trespond @out 403\n\treverse_proxy localhost:9000\n}\n", ""},
		"private in a handle":  {"panel.example.com {\n\t@in remote_ip private_ranges\n\thandle @in {\n\t\treverse_proxy localhost:9000\n\t}\n\trespond 403\n}\n", ""},
		"answered before":      {"panel.example.com {\n\tredir https://other.example.com{uri}\n\treverse_proxy localhost:9000\n}\n", ""},
		"for the host only":    {"http://localhost:8080 {\n\treverse_proxy localhost:9000\n}\n", "http://localhost:8080/ http://localhost:9000 Caddyfile:1"},
	} {
		t.Run(name, func(t *testing.T) {
			w := front(t, "caddy", "", "/etc/caddy/Caddyfile", c.conf)
			if got := told(w.Routes); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func TestRoutesOfApache(t *testing.T) {
	const main = "ServerRoot /etc/apache2\nListen 80\nListen 443\n<Directory />\n  Require all denied\n</Directory>\nIncludeOptional sites-enabled/*.conf\n"
	site := func(more string) string {
		return "<VirtualHost *:80>\n  ServerName panel.example.com\n" + more + "</VirtualHost>\n"
	}
	const pass = "  ProxyPass / http://127.0.0.1:9000/\n  ProxyPassReverse / http://127.0.0.1:9000/\n"
	const whole = "http://panel.example.com/ http://127.0.0.1:9000 site.conf:1"
	for name, c := range map[string]struct{ conf, want string }{
		"opened to all":        {site("  <Proxy *>\n    Order deny,allow\n    Allow from all\n  </Proxy>\n" + pass), whole},
		"a path, with TLS":     {"<VirtualHost *:8443>\n  SSLEngine on\n  DocumentRoot /srv\n  ProxyPass \"/portainer\" \"http://localhost:9000\" upgrade=websocket\n</VirtualHost>\n", "https://host:8443/portainer http://localhost:9000 site.conf:1"},
		"in a section":         {site("  <Location \"/portainer/\">\n    ProxyPass http://127.0.0.1:9000/\n    Require all granted\n  </Location>\n"), "http://panel.example.com/portainer/ http://127.0.0.1:9000 site.conf:1"},
		"for all websites":     {pass + site(""), "http://panel.example.com/ http://127.0.0.1:9000 site.conf:3"},
		"no websites":          {pass, "http://host/ http://127.0.0.1:9000 apache2.conf:0"},
		"rewrite rules":        {site("  RewriteEngine On\n  RewriteCond %{HTTP:Upgrade} =websocket [NC]\n  RewriteRule /(.*) ws://localhost:9000/$1 [P,L]\n  RewriteRule ^ http://localhost:9000%{REQUEST_URI} [P]\n"), "http://panel.example.com/ ws://localhost:9000 site.conf:1\nhttp://panel.example.com/ http://localhost:9000 site.conf:1"},
		"one part elsewhere":   {site("  ProxyPass /api http://127.0.0.1:3000/\n  ProxyPass /files !\n" + pass + "  ProxyPass / http://127.0.0.1:5000/\n"), "http://panel.example.com/api http://127.0.0.1:3000 site.conf:1\n" + whole},
		"rule for another one": {"<Proxy \"http://127.0.0.1:3000/*\">\n  Require ip 10.0.0.0/8\n</Proxy>\n" + site(pass), "http://panel.example.com/ http://127.0.0.1:9000 site.conf:4"},
		"opened again":         {"<Proxy *>\n  Require ip 10.0.0.0/8\n</Proxy>\n" + site(pass+"  <Location />\n    Require all granted\n  </Location>\n"), "http://panel.example.com/ http://127.0.0.1:9000 site.conf:4"},

		"also with a password": {site(pass) + strings.Replace(site(pass+"  <Location />\n    Require valid-user\n  </Location>\n"), "panel", "office", 1), "http://panel.example.com/ http://127.0.0.1:9000 by hand"},

		// Strangers do not get there.
		"sent to https":        {site("  RewriteEngine On\n  RewriteCond %{SERVER_NAME} =panel.example.com\n  RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]\n" + pass), ""},
		"private networks":     {site(pass + "  <LocationMatch \"^/\">\n    Require ip 10.0.0.0/8\n  </LocationMatch>\n"), ""},
		"private for programs": {"<Proxy \"http://127.0.0.1:9000/*\">\n  Require ip 10.0.0.0/8\n</Proxy>\n" + site(pass), ""},
		"with a password":      {site("  <Proxy *>\n    AuthType Basic\n    <RequireAny>\n      Require valid-user\n    </RequireAny>\n  </Proxy>\n" + pass), ""},
		"with a certificate":   {site("  SSLVerifyClient require\n" + pass), ""},
		"list of addresses":    {site("  RewriteEngine On\n  RewriteCond %{REMOTE_ADDR} !^10\\.\n  RewriteRule ^ - [F]\n" + pass), ""},
		"a header as a key":    {site("  RewriteEngine On\n  RewriteCond %{HTTP:X-Key} !=abc\n  RewriteRule ^ - [F]\n" + pass), ""},
		"a condition":          {site("  <If \"! -R '10.0.0.0/8'\">\n    Require all denied\n  </If>\n" + pass), ""},
		"for a program here":   {site("  ProxyPass / unix:/run/app.sock|http://app/\n"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := front(t, "apache", "", "/etc/apache2/apache2.conf", main, "/etc/apache2/sites-enabled/site.conf", c.conf)
			if got := told(w.Routes); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

// The value of a variable can be a password. It is only read when requests go there.
func TestVariablesOfNginxStayOnTheHost(t *testing.T) {
	got := settings(t, "nginx", "/etc/nginx/nginx.conf", "http {\n  server {\n    set $key hunter2;\n    set $upstream_key hunter3;\n    if ($http_x_key != hunter4) { return 403; }\n"+
		"    location / {\n      set $upstream portainer;\n      proxy_pass http://$upstream:9000;\n    }\n  }\n}\n")
	if strings.Contains(got, "hunter") || !strings.Contains(got, "portainer") {
		t.Error(got)
	}
}
