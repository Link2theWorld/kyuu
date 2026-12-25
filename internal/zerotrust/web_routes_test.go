package zerotrust_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// passing adds nginx to a server. Each website is a name and the address that nginx passes it on to.
func (s *server) passing(container string, websites ...string) *server {
	w := website.WebServer{Kind: "nginx", Exe: "/usr/sbin/nginx", Conf: "/etc/nginx/nginx.conf", Container: container}
	if container == "" {
		s.program("nginx", "tcp", "0.0.0.0", 443, "unit=nginx.service exe=/usr/sbin/nginx")
	}
	for i, site := range websites {
		name, to, _ := strings.Cut(site, " ")
		w.Routes = append(w.Routes, website.Route{Name: name, Port: 443, TLS: true, Path: "/", Public: true, To: []string{to},
			File: "/etc/nginx/conf.d/" + name + ".conf", Line: 3 + i, Fits: true})
	}
	s.web = append(s.web, w)
	return s
}

func TestServicesBehindAWebServer(t *testing.T) {
	const network = "[ip -o addr show]\n2: eth0    inet 203.0.113.10/24 scope global eth0\n3: docker0    inet 172.17.0.1/16 scope global docker0"
	on := func() *server { return &server{network: network} }
	private := func(s *server, change func(r *website.Route)) *server { change(&s.web[0].Routes[0]); return s }
	for name, c := range map[string]struct {
		server *server
		want   []string
	}{
		"nothing at the address": {on().container("portainer", "portainer/portainer-ce:2.21.0").passing("", "panel.example.com http://172.17.0.1:80", "docker.example.com http://172.17.0.1:9000"), nil},
		"container without a port of the host": {on().container("portainer", "portainer/portainer-ce:2.21.0").passing("", "docker.example.com http://172.17.0.2:9000"),
			[]string{"HIGH Portainer open to the internet through docker.example.com"}},
		"container with a port for the host": {on().program("grafana", "tcp", "127.0.0.1", 3000, "exe=/usr/share/grafana/bin/grafana").passing("", "stats.example.com http://127.0.0.1:3000"),
			[]string{"HIGH Grafana open to the internet through stats.example.com"}},
		"both in containers": {on().container("web", "nginx:1", "443:443").container("portainer", "portainer/portainer-ce").passing("web", "docker.example.com https://portainer:9443"),
			[]string{"HIGH Portainer open to the internet through docker.example.com"}},
		"from a container to the host": {on().container("web", "nginx:1", "443:443").program("grafana", "tcp", "172.17.0.1", 3000, "").passing("web", "a.example.com http://host.docker.internal:3000", "b.example.com http://172.17.0.1:3000", "c.example.com http://127.0.0.1:3000"),
			[]string{"HIGH Grafana open to the internet through a.example.com"}},
		"database without a login": {on().container("search", "elasticsearch:7.17.28").passing("", "search.example.com http://172.17.0.2:9200"),
			[]string{"CRITICAL Elasticsearch open to the internet through search.example.com"}},
		"database with a login": {on().container("search", "elasticsearch:9.1.0").passing("", "search.example.com http://172.17.0.2:9200"), nil},
		"its login is off": {on().container("search", "elasticsearch:9.1.0").set("env", "xpack.security.enabled=false").passing("", "search.example.com http://172.17.0.2:9200"),
			[]string{"CRITICAL Elasticsearch open to the internet through search.example.com"}},
		"two services": {on().container("portainer", "portainer/portainer-ce").container("board", "grafana/grafana").passing("", "docker.example.com http://172.17.0.2:9000", "stats.example.com http://172.17.0.3:3000"),
			[]string{"HIGH Grafana open to the internet through stats.example.com", "HIGH Portainer open to the internet through docker.example.com"}},
		"something for everybody": {on().container("git", "gitea/gitea").container("shop", "example/shop").passing("", "git.example.com http://172.17.0.2:3000", "grafana.example.com http://172.17.0.3:3000"), nil},
		"a name for what runs elsewhere": {on().passing("", "grafana.example.com http://10.0.0.7:3000", "shop.example.com http://10.0.0.8:3000"),
			[]string{"HIGH Grafana open to the internet through grafana.example.com"}},
		"a port alone":             {on().program("python3", "tcp", "127.0.0.1", 8888, "").passing("", "notes.example.com http://127.0.0.1:8888"), nil},
		"a port and a name":        {on().program("node", "tcp", "127.0.0.1", 3000, "").passing("", "grafana.example.com http://127.0.0.1:3000"), nil},
		"website for the host":     {private(on().container("portainer", "portainer/portainer-ce").passing("", "docker.example.com http://172.17.0.2:9000"), func(r *website.Route) { r.Public = false }), nil},
		"port that nobody reaches": {private(on().container("portainer", "portainer/portainer-ce").passing("", "docker.example.com http://172.17.0.2:9000"), func(r *website.Route) { r.Port = 8443 }), nil},
	} {
		if got := titles(c.server.findings(t)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\ngot  %s\nwant %s", name, strings.Join(got, "\n     "), strings.Join(c.want, "\n     "))
		}
	}
}

// One finding holds every website that passes strangers on to a service.
func TestFindingOfAServiceBehindAWebServer(t *testing.T) {
	s := (&server{}).container("portainer", "portainer/portainer-ce").passing("", "docker.example.com http://172.17.0.2:9000", "panel.example.com http://172.17.0.2:9000")
	found := s.findings(t)
	if len(found) != 1 {
		t.Fatalf("%d findings: %v", len(found), titles(found))
	}
	f := found[0]
	if f.Asset.Type != "proxy_route" || f.Asset.ID != "vm:proxy:portainer:portainer" || f.Remediation.TemplateID != remediation.TemplateZT02CloseRoute ||
		f.Reachability.Detail != "https://docker.example.com/, https://panel.example.com/" {
		t.Errorf("finding = %+v", f)
	}
	want := map[string]any{
		"zt_law": "ZT-02", "service": "portainer", "service_kind": "control", "service_port": 9000, "service_container": "portainer", "service_address": "172.17.0.2",
		"port": 443, "upstream": "http://172.17.0.2:9000", "server": "nginx", "main_config_path": "/etc/nginx/nginx.conf",
	}
	for k, v := range want {
		if !reflect.DeepEqual(f.Evidence[k], v) {
			t.Errorf("%s = %v, want %v", k, f.Evidence[k], v)
		}
	}
	if sites, _ := f.Evidence["websites"].([]any); len(sites) != 2 {
		t.Errorf("websites = %v", f.Evidence["websites"])
	}
}

// What an older collector says about a web server is left out where the audit has read all of its settings.
func TestRoutesAreNotReportedTwice(t *testing.T) {
	route := func(kind string) core.Fact {
		return core.NewFact("ssh", "vm", "host.proxy_route", kind, map[string]any{
			"proxy_kind": kind, "config_path": "/etc/" + kind, "host": "grafana.example.com", "upstream": "http://127.0.0.1:3000", "public": true})
	}
	server := core.NewFact("ssh", "vm", core.FactKindHostWebServer, "nginx", (website.WebServer{Kind: "nginx", Exe: "/usr/sbin/nginx"}).Data())
	var got []string
	for _, f := range exposuresIn(t, []core.Fact{server, route("nginx"), route("traefik")}) {
		got = append(got, f.Asset.ID+" "+f.Remediation.TemplateID)
	}
	if want := []string{"vm:proxy:grafana " + remediation.TemplateZT02CloseRoute}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
