package website

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

// Settings that include themselves, or each other, grow with each round.
func TestSettingsThatIncludeEachOther(t *testing.T) {
	again := func(line string) string {
		var b strings.Builder
		for n := range 8 {
			fmt.Fprintf(&b, "%d\t%s\n", n+2, line)
		}
		return b.String()
	}
	for name, section := range map[string]string{
		"nginx":              "server|nginx|/x|/etc/n.conf|-\nconf|/etc/n.conf\n1\thttp\t{\n" + again("include\t/etc/n.conf") + "11\tserver\t{\n12\troot\t/srv\n13\t}\n14\t}\n",
		"apache":             "server|apache|/x|/etc/a.conf|-\nconf|/etc/a.conf\n" + again("include\t/etc/a.conf") + "11\tdocumentroot\t/srv\n",
		"websites of caddy":  "server|caddy|/x|/etc/Caddyfile|-\nconf|/etc/Caddyfile\n" + again("import\t/etc/Caddyfile") + "11\tsite\ta.example.com\t{\n12\troot\t*\t/srv\n13\tfile_server\t*\n14\t}\n",
		"a website of caddy": "server|caddy|/x|/etc/Caddyfile|-\nconf|/etc/Caddyfile\n1\tsite\ta.example.com\t{\n" + again("import\t/etc/Caddyfile") + "11\troot\t*\t/srv\n12\tfile_server\t*\n13\t}\n",
		"snippets of caddy":  "server|caddy|/x|/etc/Caddyfile|-\nconf|/etc/Caddyfile\n1\tsnippet\ta\t{\n" + again("import\ta") + "10\t}\n11\tsite\ta.example.com\t{\n12\timport\ta\n13\t}\n",
	} {
		done := make(chan string, 1)
		go func() {
			server := Parse(section)[0]
			done <- fmt.Sprintf("%v %s", server.Sites("/srv/.env"), server.Unread())
		}()
		select {
		case got := <-done:
			if got != "[] they include themselves" {
				t.Errorf("%s: %s", name, got)
			}
		case <-time.After(20 * time.Second):
			t.Errorf("%s: no end after 20 seconds", name)
		}
	}
}

// One server that takes too much does not keep the others from an answer.
func TestLimitsOfAServer(t *testing.T) {
	const site = "server|nginx|/x|/etc/n.conf|-\nconf|/etc/n.conf\n1\thttp\t{\n2\tserver\t{\n3\troot\t/srv\n4\t}\n5\t}\n"
	long := strings.Replace(site, "3\t", strings.Repeat("3\tlisten\t80\n", maxDirectives)+"3\t", 1)
	servers := Parse(site + long + site)
	for i, unread := range []string{"", "there are too many of them", ""} {
		if sites := servers[i].Sites("/srv/.env"); servers[i].Unread() != unread || (len(sites) == 1) != (unread == "") {
			t.Errorf("server %d: %v, %q", i, sites, servers[i].Unread())
		}
	}
	servers = Parse(site + site)
	servers[0].spent.time = maxTime
	if sites := servers[0].Sites("/srv/.env"); sites != nil || servers[0].Unread() != "they take too long to work out" {
		t.Errorf("%v, %q", sites, servers[0].Unread())
	}
	servers[1].all.time = forAll * maxTime
	if sites := servers[1].Sites("/srv/.env"); sites != nil || servers[1].Unread() == "" {
		t.Errorf("all together: %v, %q", sites, servers[1].Unread())
	}
	if servers = Parse(strings.Repeat(site, maxServers+5)); len(servers) != maxServers || servers[maxServers-2].Unread() != "" || servers[maxServers-1].Unread() == "" {
		t.Errorf("%d servers", len(servers))
	}
	// Each line is twice as long as the one before.
	var twice strings.Builder
	twice.WriteString("server|apache|/x|/etc/a.conf|-\nconf|/etc/a.conf\n1\tdefine\tA\t" + strings.Repeat("a", 64) + "\n")
	for n := range 20 {
		fmt.Fprintf(&twice, "%d\tdefine\tA\t${A}${A}\n", n+2)
	}
	if server := Parse(twice.String() + "30\tdocumentroot\t/srv\n31\tlisten\t80\n")[0]; server.Sites("/srv/.env") != nil || server.Unread() != "they are too long" {
		t.Errorf("variables that grow: %q", server.Unread())
	}
	many := Parse(strings.Replace(site, "2\tserver\t{\n3\troot\t/srv\n4\t}\n", strings.Repeat("2\tserver\t{\n3\troot\t/srv\n4\t}\n", maxSites+5), 1))[0]
	if got := len(many.Sites("/srv/.env")); got != maxSites {
		t.Errorf("%d websites hand out one file", got)
	}
}

// The settings of a web server can be written by anybody with an account.
func TestSettingsWithoutSense(t *testing.T) {
	words := strings.Fields(`http server { } location if return rewrite root alias try_files allow deny auth_basic internal proxy_pass include listen server_name
		<virtualhost <directory <directorymatch <files <filesmatch <location <ifmodule <requireall </virtualhost> </directory> </ifmodule> documentroot redirect
		redirectmatch proxypass require rewriteengine rewritecond rewriterule allowoverride servername serverroot define
		site bare snippet matcher import handle handle_path route respond file_server hide bind path path_regexp host file not redir
		/srv /srv/ /srv/$host $webroot {$WEB:/srv} / * ** *.env @a a a.example.com 80 [::]:443 all off - ! ~ ~* = ^~ {path} $uri ($uri \.env$ (?!a) ( [ (a) /etc/x.conf`)
	random := rand.New(rand.NewSource(1))
	for _, kind := range []string{"nginx", "apache", "caddy"} {
		for range 60000 {
			var b strings.Builder
			fmt.Fprintf(&b, "server|%s|/x|/etc/x.conf|-\nconf|/etc/x.conf\n", kind)
			begin := map[string]string{"nginx": "1\thttp\t{\n1\tserver\t{\n1\troot\t/srv\n", "caddy": "1\tsite\ta.example.com\t{\n1\troot\t*\t/srv\n"}[kind]
			b.WriteString(begin)
			for n := range random.Intn(8) {
				fmt.Fprint(&b, n+2)
				for range random.Intn(4) {
					b.WriteString("\t" + words[random.Intn(len(words))])
				}
				b.WriteString("\n")
			}
			if kind == "caddy" {
				b.WriteString("99\tfile_server\t*\n")
			}
			server := Parse(b.String())[0]
			server.Sites("/srv/.env")
			server.Roots()
			server.User()
			if server.Unread() == "they are not what KYUU expects" {
				t.Fatalf("%s:\n%s", kind, b.String())
			}
		}
	}
}
