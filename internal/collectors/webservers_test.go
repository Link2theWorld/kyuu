package collectors_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/website"
)

func TestWebServers(t *testing.T) {
	const tls = "\nconf|/etc/nginx/nginx.conf\n1\thttp\t{\n2\tinclude\t/etc/nginx/conf.d/*.conf\n3\tserver\t{\n4\tlisten\t443\tssl\n5\tserver_name\tshop.example.com\n6\tother\n7\tother\n8\t}\n9\tserver\t{\n10\tlisten\t443\tssl\n11\tserver_name\tpanel.example.com\n12\tlocation\t/\t{\n13\tproxy_pass\n14\t}\n15\t}\n16\t}"
	const more = "\nversion|nginx/1.24.0\nrejects\nconf|/etc/nginx/nginx.conf\nsum|4038471504\n6\tssl_certificate\t/c/shop.pem\n7\tserver_tokens\tbuild\n13\tproxy_pass\thttp://127.0.0.1:9000\n16\tset_real_ip_from\t10.0.0.0/8\ncert|/c/shop.pem|shop.example.com"
	server := func(container string) string {
		head := "server|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|" + container
		return "===KYUU_SECTION:websites===\n" + head + tls + "\n===KYUU_SECTION:web_servers===\n" + head + "\nothers|/opt/web" + more
	}
	published := strings.Replace(container(), `"Ports":{}`, `"Ports":{"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"8443"}]}`, 1)
	for name, c := range map[string]struct {
		sections        []string
		include, file   string
		port            int
		container, kind string
	}{
		"on the host":                 {[]string{server("-")}, "/etc/nginx/conf.d", "/etc/nginx/nginx.conf", 443, "", "nginx::/etc/nginx/nginx.conf"},
		"in a container":              {[]string{published, server(boxID)}, "/opt/web/conf/conf.d", "/opt/web/conf/nginx.conf", 8443, "web", "nginx:web:/etc/nginx/nginx.conf"},
		"settings inside the image":   {[]string{strings.Replace(published, "/opt/web/conf\",\"Destination\":\"/etc/nginx\"", "/opt/web/conf\",\"Destination\":\"/etc/other\"", 1), server(boxID)}, "", "", 8443, "web", "nginx:web:/etc/nginx/nginx.conf"},
		"a container that is not run": {[]string{server(boxID)}, "", "", 0, "", ""},
	} {
		facts := factsOf(appHost(t, c.sections...), "host.web_server")
		if c.kind == "" {
			if len(facts) > 0 {
				t.Errorf("%s: %v", name, facts)
			}
			continue
		}
		w := website.FromData(facts[c.kind])
		want := website.WebServer{
			Kind: "nginx", Exe: "/usr/sbin/nginx", Conf: "/etc/nginx/nginx.conf", Container: c.container, Version: "nginx/1.24.0", Rejects: true,
			Others: []string{"/opt/web"}, Include: c.include,
			TLS: []website.TLSAddress{{Listen: "443", Port: c.port, Public: true, Names: []string{"panel.example.com", "shop.example.com"}, File: c.file, Line: 3,
				Certificate: []string{"shop.example.com"}}},
			Routes: []website.Route{{Name: "panel.example.com", Port: c.port, TLS: true, Path: "/", Public: true, To: []string{"http://127.0.0.1:9000"},
				File: c.file, Line: 12, Fits: true, Sum: "4038471504"}},
			Believes:     []string{"10.0.0.0/8"},
			VersionShown: true, VersionLines: []website.Line{{File: c.file, Line: 7, Value: "build", Alone: true}},
		}
		if c.container != "" {
			want.Engine = "docker"
		}
		if !reflect.DeepEqual(w, want) {
			t.Errorf("%s\ngot  %+v\nwant %+v", name, w, want)
		}
	}
}
