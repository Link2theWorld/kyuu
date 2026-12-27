package website

import (
	"fmt"
	"strings"
	"testing"
)

// Only an address that is certainly not that of a visitor counts as a proxy.
func TestVisitorsBehindAProxy(t *testing.T) {
	colleagues := "log|/var/log/nginx/access.log|300|20\n"
	for i := range 20 {
		colleagues += fmt.Sprintf("from|10.0.0.%d|15|1|0|0\n", i+10)
	}
	log := func(requests, browsers int, from ...string) string {
		out := fmt.Sprintf("gateway|10.0.0.1\nlog|/var/log/nginx/access.log|%d|%d\n", requests, browsers)
		for _, f := range from {
			out += "from|" + f + "\n"
		}
		return out
	}
	for name, c := range map[string]struct{ lines, trusts, want string }{
		"another program":                {log(1000, 90, "127.0.0.1|900|80|0|0", "::1|90|30|0|0", "198.51.100.0|10|1|0|0"), "", "local 127.0.0.1 ::1"},
		"Cloudflare":                     {log(1000, 90, "172.68.10.0|500|40|0|0", "162.158.4.0|480|50|0|0", "198.51.100.0|20|9|0|0"), "", "cloudflare"},
		"a balancer":                     {log(1000, 90, "10.0.0.2|1000|90|0|0"), "", "network 10.0.0.2"},
		"a balancer that sends a header": {log(1000, 90, "10.0.0.2|1000|90|990|10"), "", "network 10.0.0.2"},

		"visitors":                          {log(1000, 90, "198.51.100.0|400|40|0|0", "203.0.113.0|400|40|0|0", "127.0.0.1|200|1|0|0"), "", ""},
		"an office":                         {log(1000, 90, "198.51.100.0|1000|90|0|0"), "", ""},
		"an office behind the router":       {log(1000, 90, "10.0.0.1|1000|90|0|0"), "", ""},
		"an office behind a VPN":            {log(1000, 90, "10.0.0.7|1000|90|0|1000"), "", ""},
		"colleagues":                        {colleagues, "", ""},
		"a program that watches":            {log(1000, 0, "127.0.0.1|1000|0|0|0"), "", ""},
		"one person with several browsers":  {log(1000, 3, "127.0.0.1|1000|3|0|0"), "", ""},
		"a few requests":                    {log(40, 20, "127.0.0.1|40|20|0|0"), "", ""},
		"many visitors come past the proxy": {log(1000, 90, "127.0.0.1|900|80|0|0", "198.51.100.0|100|30|0|0"), "", ""},

		"older lines of a log":        {log(1000, 90, "127.0.0.1|1000|80|0|0"), "127.0.0.1", ""},
		"older lines, Cloudflare":     {log(1000, 90, "172.68.10.0|1000|80|0|0"), "173.245.48.0/20", ""},
		"the server trusts another":   {log(1000, 90, "10.0.0.2|1000|80|0|0"), "10.0.0.3", "network 10.0.0.2"},
		"the server trusts a network": {log(1000, 90, "10.0.0.2|1000|80|0|0"), "10.0.0.0/8", ""},
	} {
		conf := "http {\n  server {\n    listen 80;\n  }\n}\n"
		if c.trusts != "" {
			conf = strings.Replace(conf, "{\n", "{\n  set_real_ip_from "+c.trusts+";\n", 1)
		}
		w := front(t, "nginx", c.lines, "/etc/nginx/nginx.conf", conf)
		got := ""
		if w.Hidden != nil {
			got = strings.TrimSpace(w.Hidden.Kind + " " + strings.Join(w.Hidden.From, " "))
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The next program believes the last address in the header, so that has to be the one that nginx saw.
func TestNginxTellsTheVisitor(t *testing.T) {
	const append, forged = "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", "proxy_set_header X-Forwarded-For $http_x_forwarded_for;"
	for name, c := range map[string]struct {
		server, location string
		tells            bool
	}{
		"in the location":            {"", append, true},
		"in the server":              {append, "", true},
		"another header takes over":  {append, "proxy_set_header Host $host;", false},
		"what the visitor sent":      {"", forged, false},
		"nothing":                    {"", "", false},
		"the location has the word":  {append, forged, false},
		"both headers, both of them": {"", "proxy_set_header Host $host;\n" + append, true},
	} {
		w := front(t, "nginx", "", "/etc/nginx/nginx.conf",
			"http {\n server {\n listen 80;\n "+c.server+"\n location / {\n "+c.location+"\n proxy_pass http://127.0.0.1:9000;\n }\n }\n}\n")
		if len(w.Routes) != 1 || w.Routes[0].Silent == c.tells {
			t.Errorf("%s: %+v", name, w.Routes)
		}
	}
}
