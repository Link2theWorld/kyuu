package collectors_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

func TestWebServers(t *testing.T) {
	const tls = "\nconf|/etc/nginx/nginx.conf\n1\thttp\t{\n2\tinclude\t/etc/nginx/conf.d/*.conf\n3\tserver\t{\n4\tlisten\t443\tssl\n5\tserver_name\tshop.example.com\n6\tother\n7\tother\n8\t}\n9\tserver\t{\n10\tlisten\t443\tssl\n11\tserver_name\tpanel.example.com\n12\tlocation\t/\t{\n13\tproxy_pass\n14\t}\n15\t}\n16\t}"
	const more = "\nversion|nginx/1.24.0\nrejects\nconf|/etc/nginx/nginx.conf\nsum|4038471504\n6\tssl_certificate\t/c/shop.pem\n7\tserver_tokens\tbuild\n13\tproxy_pass\thttp://127.0.0.1:9000\n16\tset_real_ip_from\t10.0.0.0/8\ncert|/c/shop.pem|shop.example.com"
	server := func(container string) string {
		head := "server|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|" + container + "|root"
		return "===KYUU_SECTION:websites===\n" + head + tls + "\n===KYUU_SECTION:web_servers===\n" + head + "\nothers|/opt/web" + more
	}
	published := strings.NewReplacer(`"NetworkMode":"host"`, `"NetworkMode":"bridge"`, `"Ports":{}`, `"Ports":{"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"8443"}]}`).Replace(container())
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
		"files behind links": {[]string{strings.NewReplacer("conf|/etc/nginx/nginx.conf\n1\t", "conf|/etc/nginx/nginx.conf|/srv/nginx/main.conf|0|root\n1\t", "others|", "link|/etc/nginx/conf.d|/srv/nginx/more\nothers|").Replace(server("-"))},
			"/srv/nginx/more", "/srv/nginx/main.conf", 443, "", "nginx::/etc/nginx/nginx.conf"},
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
				File: c.file, Line: 12, Fits: true, Sum: "4038471504", Silent: true}},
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

// The programs in the directories of websites are packages of Composer. Those of a container go by their place on the host.
func TestShopsAreDependencies(t *testing.T) {
	const found = "\npackage|magento/product-enterprise-edition|2.4.8-p5|/etc/nginx/shop/composer.lock\npackage|magento/product-community-edition|2.4.8-p5|/etc/nginx/shop/composer.lock" +
		"\npackage|guzzlehttp/guzzle|7.4.0|/etc/nginx/shop/composer.lock\npatched|CVE-2099-0001|/etc/nginx/shop\npackage|woocommerce/woocommerce|9.4.2|/srv/wp/woocommerce.php"
	section := func(container string) string {
		return "===KYUU_SECTION:websites===" + strings.Repeat("\nserver|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|"+container+"|root\nconf|/etc/nginx/nginx.conf"+found, 2)
	}
	for name, c := range map[string]struct {
		sections []string
		want     map[string]string
	}{
		"on the host": {[]string{section("-")}, map[string]string{
			"/etc/nginx/shop/composer.lock:magento/product-community-edition@2.4.8-p5": "Adobe Commerce [CVE-2099-0001]",
			"/etc/nginx/shop/composer.lock:guzzlehttp/guzzle@7.4.0":                    "<nil> <nil>",
			"/srv/wp/woocommerce.php:woocommerce/woocommerce@9.4.2":                    "WooCommerce <nil>"}},
		"in a container": {[]string{container(), section(boxID)}, map[string]string{
			"/opt/web/conf/shop/composer.lock:magento/product-community-edition@2.4.8-p5": "Adobe Commerce [CVE-2099-0001]",
			"/opt/web/conf/shop/composer.lock:guzzlehttp/guzzle@7.4.0":                    "<nil> <nil>",
			"web:/srv/wp/woocommerce.php:woocommerce/woocommerce@9.4.2":                   "WooCommerce <nil>"}},
	} {
		got := map[string]string{}
		for key, data := range factsOf(appHost(t, c.sections...), "repo.dependency") {
			got[key] = fmt.Sprint(data["program"], " ", data["patched"])
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s\ngot  %v\nwant %v", name, got, c.want)
		}
	}
}

// What is not known about a web server is named, and nothing is said about it.
func TestWebServersNotRead(t *testing.T) {
	const head = "server|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|"
	const conf = "\nconf|/etc/nginx/nginx.conf\n1\thttp\t{\n2\tserver\t{\n3\t}\n4\t}\n"
	section := func(websites, more string) string {
		return "===KYUU_SECTION:websites===\n" + websites + "\n===KYUU_SECTION:web_servers===\n" + more
	}
	for name, c := range map[string]struct{ section, want string }{
		"all is read":       {section(head+"-|root"+conf, head+"-|root"+conf), ""},
		"the time was over": {section(head+"-|root"+conf, head+"-|root\nunread|the settings of nginx in /etc/nginx/nginx.conf|reading stopped after 15 seconds"), "reading stopped after 15 seconds (the settings of nginx in /etc/nginx/nginx.conf)"},
		"another engine":    {section(head+"?|-", ""), "KYUU does not know its container (the settings of nginx in /etc/nginx/nginx.conf)"},
		"as an account":     {section("unread|the settings of nginx|permission denied", ""), "needs root (the settings of nginx)"},
		"other files":       {section("unread|the .htaccess files|reading stopped after 15 seconds", ""), ""},
	} {
		facts := appHost(t, c.section)
		var got []string
		for _, p := range core.UnreadParts(facts) {
			if part, ok := strings.CutPrefix(p.Part, "web servers: "); ok {
				got = append(got, part)
			}
		}
		if known := len(factsOf(facts, "host.web_server")); strings.Join(got, "; ") != c.want || known != map[bool]int{true: 1}[name == "all is read"] {
			t.Errorf("%s: %d web servers, not read %q, want %q", name, known, got, c.want)
		}
	}
}
