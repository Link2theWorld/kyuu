package website

import (
	"cmp"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/scripts"
)

// front is a web server as the audit reads it. more are lines of the "web_servers" section besides the settings.
func front(t *testing.T, kind, more string, files ...string) WebServer {
	t.Helper()
	section := reduced(t, kind, files...)
	head, _, _ := strings.Cut(section, "\n")
	fronts := Fronts(Parse(section), head+"|root\n"+more+settings(t, kind, files...))
	if len(fronts) != 1 {
		t.Fatalf("%d web servers", len(fronts))
	}
	w, unread := fronts[0].WebServer()
	if unread != "" {
		t.Fatal(unread)
	}
	return w
}

// settings are configuration files as the collector prints them in the "web_servers" section.
func settings(t *testing.T, kind string, files ...string) string {
	t.Helper()
	var b strings.Builder
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	for i := 0; i < len(files); i += 2 {
		cmd := shtest.Command(t.Context(), t, "sh", definitions+"\nawk -v SQ=\"'\" \"$WEB_MORE_"+strings.ToUpper(kind)+"\"")
		cmd.Stdin = strings.NewReader(files[i+1])
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "conf|%s\n%s", files[i], out)
	}
	return b.String()
}

func TestTLSOfNginx(t *testing.T) {
	const main = "user www-data;\nhttp {\n  gzip on;\n  ssl_protocols TLSv1.2;\n  include /etc/nginx/conf.d/*.conf;\n  include /etc/nginx/sites-enabled/*;\n}\n"
	const certs = "cert|/c/shop.pem|shop.example.com,www.shop.example.com\ncert|/c/blog.pem|*.example.com,example.com|cloudflare\ncert|/c/self.pem|localhost\n"
	site := func(listen, name, more string) string {
		return "server {\n  " + listen + "\n  server_name " + name + ";\n  " + more + "\n}\n"
	}
	shop := site("listen 443 ssl http2;\n  listen [::]:443 ssl http2;", "shop.example.com www.shop.example.com", "ssl_certificate /c/shop.pem;\n  ssl_protocols TLSv1.2 TLSv1.3;")
	for name, c := range map[string]struct {
		conf string
		want []TLSAddress
	}{
		"plain http": {site("listen 80;", "shop.example.com", "root /srv;"), nil},
		"first site": {shop + site("listen 443 ssl http2;", "blog.example.com", "ssl_certificate /c/blog.pem;"), []TLSAddress{
			{Listen: "443", Port: 443, Public: true, Options: []string{"http2"}, File: "/etc/nginx/conf.d/a.conf", Line: 1, Settings: []string{"ssl_protocols TLSv1.2 TLSv1.3"},
				Names: []string{"blog.example.com", "shop.example.com", "www.shop.example.com"}, Certificate: []string{"shop.example.com", "www.shop.example.com"}},
			{Listen: "[::]:443", Port: 443, Public: true, Options: []string{"http2"}, File: "/etc/nginx/conf.d/a.conf", Line: 1, Settings: []string{"ssl_protocols TLSv1.2 TLSv1.3"},
				Names: []string{"shop.example.com", "www.shop.example.com"}, Certificate: []string{"shop.example.com", "www.shop.example.com"}},
		}},
		"chosen": {site("listen *:443 ssl;", "shop.example.com", "ssl_certificate /c/shop.pem;") + site("listen 0.0.0.0:443 ssl default_server;", "_", "ssl_certificate /c/blog.pem;"), []TLSAddress{
			{Listen: "443", Port: 443, Public: true, File: "/etc/nginx/conf.d/a.conf", Line: 6, Chosen: true, Unnamed: true, Names: []string{"shop.example.com"},
				Certificate: []string{"*.example.com", "example.com"}, Origin: true},
		}},
		"turned away after the certificate": {site("listen 443 ssl default_server;", "_", "ssl_certificate /c/shop.pem;\n  return 444;"), []TLSAddress{
			{Listen: "443", Port: 443, Public: true, File: "/etc/nginx/conf.d/a.conf", Line: 1, Chosen: true, Unnamed: true, TurnsAway: true,
				Certificate: []string{"shop.example.com", "www.shop.example.com"}},
		}},
		"refused": {shop + site("listen 443 ssl default_server;", "_", "ssl_reject_handshake on;"), []TLSAddress{
			{Listen: "443", Port: 443, Public: true, Options: []string{"http2"}, File: "/etc/nginx/conf.d/a.conf", Line: 8, Chosen: true, Unnamed: true, Refuses: true,
				Names: []string{"shop.example.com", "www.shop.example.com"}},
			{Listen: "[::]:443", Port: 443, Public: true, Options: []string{"http2"}, File: "/etc/nginx/conf.d/a.conf", Line: 1, Settings: []string{"ssl_protocols TLSv1.2 TLSv1.3"},
				Names: []string{"shop.example.com", "www.shop.example.com"}, Certificate: []string{"shop.example.com", "www.shop.example.com"}},
		}},
		"for the host only": {site("listen 127.0.0.1:8443 ssl;\n  listen 443 quic;", "shop.example.com", "ssl_certificate /c/self.pem;"), []TLSAddress{
			{Listen: "127.0.0.1:8443", Port: 8443, File: "/etc/nginx/conf.d/a.conf", Line: 1, Names: []string{"shop.example.com"}, Certificate: []string{"localhost"}},
		}},
		"one line": {"server { gzip on; listen 443 ssl; server_name shop.example.com; ssl_certificate /c/shop.pem; }\n", []TLSAddress{
			{Listen: "443", Port: 443, Public: true, File: "/etc/nginx/conf.d/a.conf", Line: 1, Names: []string{"shop.example.com"}, Certificate: []string{"shop.example.com", "www.shop.example.com"}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := front(t, "nginx", "version|nginx/1.18.0\n"+certs, "/etc/nginx/nginx.conf", main, "/etc/nginx/conf.d/a.conf", c.conf)
			if !reflect.DeepEqual(w.TLS, c.want) {
				t.Errorf("got  %+v\nwant %+v", w.TLS, c.want)
			}
			if w.Rejects || w.Version != "nginx/1.18.0" || w.Include != "/etc/nginx/conf.d" {
				t.Errorf("%+v", w)
			}
		})
	}
}

func TestNamesThatNoWebsiteHas(t *testing.T) {
	for names, want := range map[string]string{
		"example.com www.example.com":    "*.example.com",
		"example.com *.example.com":      "",
		".example.com":                   "",
		"www.example.com":                "example.com *.example.com",
		`~^(www\.)?example\.com$`:        "*.example.com",
		"example.* *.example.com":        "",
		"EXAMPLE.com a.example.com":      "*.example.com",
		`~^(?<sub>\D+)\.example\.com$ .`: "example.com *.example.com",
	} {
		a := TLSAddress{Names: strings.Fields(names), Certificate: []string{"example.com", "*.example.com", "localhost", "192.0.2.1"}}
		if got := strings.Join(a.Lone(), " "); got != want {
			t.Errorf("%s: %q, want %q", names, got, want)
		}
	}
}

func TestVersionShown(t *testing.T) {
	site := func(more string) string { return "http {\n  " + more + "\n  server {\n    listen 80;\n  }\n}\n" }
	for name, c := range map[string]struct {
		kind, conf string
		shown      bool
		lines      []Line
	}{
		"nginx by itself":      {"nginx", site("gzip on;"), true, nil},
		"off":                  {"nginx", site("server_tokens off;"), false, nil},
		"Ubuntu 26.04":         {"nginx", site("server_tokens build; # Recommended practice is to turn this off"), true, []Line{{"/etc/nginx/nginx.conf", 2, "build", true}}},
		"with something else":  {"nginx", site("gzip on; server_tokens on;"), true, []Line{{"/etc/nginx/nginx.conf", 2, "on", false}}},
		"off for the website":  {"nginx", "http {\n  server {\n    listen 80;\n    server_tokens off;\n  }\n}\n", false, nil},
		"on again in a corner": {"nginx", "http {\n  server_tokens off;\n  server {\n    location /v {\n      server_tokens on;\n    }\n  }\n}\n", true, []Line{{"/etc/nginx/nginx.conf", 5, "on", true}}},
		"no website":           {"nginx", "http {\n  gzip on;\n}\n", false, nil},
		"Apache by itself":     {"apache", "Listen 80\n", true, nil},
		"Debian":               {"apache", "ServerTokens OS\n", true, nil},
		"last one counts":      {"apache", "ServerTokens OS\nServerTokens ProductOnly\n", false, nil},
		"Caddy":                {"caddy", ":80 {\n  respond hi\n}\n", false, nil},
	} {
		main := map[string]string{"nginx": "/etc/nginx/nginx.conf", "apache": "/etc/apache2/apache2.conf", "caddy": "/etc/caddy/Caddyfile"}[c.kind]
		w := front(t, c.kind, "", main, c.conf)
		if w.VersionShown != c.shown || !reflect.DeepEqual(w.VersionLines, c.lines) {
			t.Errorf("%s: %v %+v, want %v %+v", name, w.VersionShown, w.VersionLines, c.shown, c.lines)
		}
	}
}

// Everything that a command runs as root has to be in the hands of root, up to the top directory.
func TestFilesThatOthersCanChange(t *testing.T) {
	dir := t.TempDir()
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	changeable := func(file string) string {
		cmd := shtest.Command(t.Context(), t, "sh", definitions+"\nchangeable \"$FILE\"")
		cmd.Env = append(os.Environ(), "FILE="+file)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if got := changeable("/bin/sh"); got != "" {
		t.Errorf("/bin/sh: %s", got)
	}
	if err := cmp.Or(os.WriteFile(dir+"/nginx", nil, 0o600), os.Chmod(dir+"/nginx", 0o775), os.Chmod(dir, 0o757)); err != nil {
		t.Fatal(err)
	}
	if got := changeable(dir + "/nginx"); !strings.Contains(got, dir+"/nginx\n"+dir+"\n") {
		t.Errorf("a file of another account: %q", got)
	}
}

func TestDirectoryOfOwnSettings(t *testing.T) {
	for conf, want := range map[string]string{
		"http {\n  include mime.types;\n  include conf.d/*.conf;\n}\n":                           "/etc/nginx/conf.d",
		"include /etc/nginx/modules/*.conf;\nhttp {\n  include /etc/nginx/sites-enabled/*;\n}\n": "/etc/nginx/sites-enabled",
		"http {\n  server {\n    include /etc/nginx/default.d/*.conf;\n  }\n}\n":                 "",
		"http {\n  include /etc/nginx/sites/*/site.conf;\n  include /srv/*/conf/*.conf;\n}\n":    "",
		"stream {\n  include /etc/nginx/stream.d/*.conf;\n}\nhttp {\n}\n":                        "",
	} {
		if got := front(t, "nginx", "", "/etc/nginx/nginx.conf", conf).Include; got != want {
			t.Errorf("%q: %q, want %q", conf, got, want)
		}
	}
}

// The settings of a web server can be written by anybody with an account.
func TestWebServerWithoutSense(t *testing.T) {
	words := strings.Fields(`http server { } location upstream geo if return set include listen server_name server_tokens allow deny internal auth_basic proxy_pass
		set_real_ip_from ssl_certificate ssl_protocols ssl_reject_handshake ssl_verify_client servertokens <ifmodule </ifmodule>
		site snippet matcher import handle handle_path route respond reverse_proxy passes basic_auth path host not remote_ip
		/ /x/ @a * a.example.com *.example.com .example.com ~^(?<a>.*)$ ~* ~ = ^~ ( [ $a $remote_addr $a:$b http://$a http://a:1 https://[::1]:9 :9 unix:/x
		443 [::]:443 ssl http2 default_server on off 10.0.0.0/8 ! /c.pem /etc/x.conf`)
	random := rand.New(rand.NewSource(1))
	const server = "server|%s|/x|/etc/x.conf|-|root\nconf|/etc/x.conf\n"
	for _, kind := range []string{"nginx", "apache", "caddy"} {
		begin := map[string]string{"nginx": "1\thttp\t{\n1\tserver\t{\n1\tlisten\t443\tssl\n", "caddy": "1\tsite\ta.example.com\t{\n1\treverse_proxy\t*\n"}[kind]
		for range 30000 {
			lines := begin
			for n := range random.Intn(9) {
				line := []string{strconv.Itoa(n + 1)}
				for range random.Intn(5) {
					line = append(line, words[random.Intn(len(words))])
				}
				lines += strings.Join(line, "\t") + "\n"
			}
			head := fmt.Sprintf(server, kind)
			w, unread := Fronts(Parse(head+lines), head+"1\tpasses\thttp://a:1\ncert|/c.pem|a.example.com,*.example.com\n")[0].WebServer()
			for _, a := range w.TLS {
				a.Lone()
			}
			if unread == "they are not what KYUU expects" {
				t.Fatalf("%s:\n%s", kind, lines)
			}
		}
	}

	// One that takes too much does not keep the others from an answer.
	head := fmt.Sprintf(server, "nginx")
	loop := "1\thttp\t{\n" + strings.Repeat("2\tinclude\t/etc/x.conf\n", 8) + "3\t}\n"
	const site = "1\thttp\t{\n2\tserver\t{\n3\tlisten\t443\tssl\n4\t}\n5\t}\n"
	other := strings.ReplaceAll(head, "/x|", "/y|")
	fronts := Fronts(Parse(head+loop+other+site), head+other)
	if _, unread := fronts[0].WebServer(); unread != "they include themselves" {
		t.Errorf("settings that include themselves: %q", unread)
	}
	if w, unread := fronts[1].WebServer(); unread != "" || len(w.TLS) != 1 {
		t.Errorf("the other web server: %q %+v", unread, w)
	}
}
