package collectors_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// appHost is a host with the accounts deploy, who owns the applications, api and www-data, which run them, and ops.
func appHost(t *testing.T, sections ...string) []core.Fact {
	t.Helper()
	raw := `===KYUU_META===
host=h
collected_at=2026-12-22T00:00:00Z
os_id=debian
os_version=12
collector=2
===KYUU_SECTION:passwd===
root:x:0:0:root:/root:/bin/bash
operator:x:11:0:operator:/root:/sbin/nologin
deploy:x:1000:1000::/home/deploy:/bin/bash
ops:x:1001:1001::/home/ops:/bin/bash
api:x:990:990::/srv/api:/usr/sbin/nologin
www-data:x:33:33::/var/www:/usr/sbin/nologin
===KYUU_SECTION:group===
root:x:0:
deploy:x:1000:
ops:x:1001:
api:x:990:
www-data:x:33:
web:x:2000:www-data
docker:x:998:ops
` + strings.Join(sections, "\n") + "\n===KYUU_END===\n"
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h", Host: "203.0.113.5"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// appFiles is the section with the .env file of an application of deploy, and more lines. The collector does not open
// a file that other accounts cannot read.
func appFiles(dir, gid, mode string, more ...string) string {
	env := dir + "/.env"
	content := "entry|" + env + "|2|inline|other|DB_PASSWORD|-"
	if strings.HasSuffix(mode, "0") {
		content = "closed|" + env
	}
	return strings.Join(append([]string{
		"===KYUU_SECTION:app_files===",
		"dir|/srv|0755|0|0|64|1",
		"dir|" + dir + "|0755|1000|1000|64|1",
		"file|" + env + "|dotenv|-|" + mode + "|1000|" + gid + "|40|1",
		content,
		"end|" + env,
	}, more...), "\n")
}

func programs(lines ...string) string {
	return "===KYUU_SECTION:programs===\n" + strings.Join(lines, "\n")
}

const boxID = "ed0f46e942521230da5e911ef944e78660b9f64d36b7f8d23427d2591a188371"

// container is the section with a container that has /srv and the settings of its web server from the host. users are
// the accounts of its processes, as "uid groups program".
func container(users ...string) string {
	out := "===KYUU_SECTION:containers===\nengine=docker running=1\n" + `{"Engine":"docker","Id":"` + boxID + `","Name":"/web","Config":{"User":"","Image":"nginx:1"},` +
		`"HostConfig":{"Privileged":false,"NetworkMode":"host"},"Mounts":[{"Type":"bind","Source":"/srv","Destination":"/www","RW":true},{"Type":"bind","Source":"/opt/web/conf","Destination":"/etc/nginx","RW":true}],"NetworkSettings":{"Ports":{}}}` +
		"\nuid " + boxID + " 0"
	for _, u := range users {
		out += "\nuser " + boxID + " " + u
	}
	return out
}

// released is an application that a tool deployed: every release has a link to the one .env file, and "current" leads to
// the release that runs.
func released(gid, mode string, more ...string) string {
	return appFiles("/srv/shop/shared", gid, mode, append([]string{
		"link|/srv/shop/current|/srv/shop/releases/2", "link|/srv/shop/releases/1/.env|/srv/shop/shared/.env", "link|/srv/shop/releases/2/.env|/srv/shop/shared/.env",
	}, more...)...)
}

// releasedSite is a website of nginx on the host, in a directory below the release that runs.
func releasedSite(dir string) string {
	return "===KYUU_SECTION:websites===\nserver|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|-\nconf|/etc/nginx/nginx.conf\n" +
		"1\thttp\t{\n2\tserver\t{\n3\tserver_name\tshop.example.com\n4\troot\t/srv/shop/current" + dir + "\n5\t}\n6\t}\n" +
		"link|/srv/shop/current" + dir + "|/srv/shop/releases/2" + dir
}

// The accounts that work with a file keep it when it is closed to all others.
func TestWhoNeedsAFile(t *testing.T) {
	const compose = "file|/srv/api/compose.yml|compose_file|-|0644|1000|1000|40|1"
	for name, c := range map[string]struct {
		files, programs string
		want            string // the accounts, and the group that lets all of them read the file
	}{
		"nobody at all":           {appFiles("/srv/api", "1000", "0644"), "", "[]  not found"},
		"a service":               {appFiles("/srv/api", "1000", "0644"), programs("program|node|990|990|/srv/api/server.js"), "[api (node)] api"},
		"a service of the owner":  {appFiles("/srv/api", "1000", "0644"), programs("program|node|1000|1000|/srv/api"), "[] "},
		"it works in all of /srv": {appFiles("/srv/api", "1000", "0644"), programs("program|backup|990|990|/srv"), "[]  not found"},
		"it works above the file": {appFiles("/srv/shop/api", "1000", "0644"), programs("program|node|990|990|/srv/shop"), "[api (node)] api"},
		"in the group already":    {appFiles("/srv/api", "2000", "0644"), programs("program|php-fpm8.2|33|33,2000|/srv/api"), "[www-data (php-fpm8.2)] web"},
		// www-data reads the file through its group. With another group it could not.
		"a member would lose it": {appFiles("/srv/api", "2000", "0644"), programs("program|node|990|990|/srv/api", "program|php-fpm8.2|33|33,2000|/"), "[api (node) www-data] "},
		// Red Hat puts accounts that run nothing into the group of root.
		"a member runs nothing": {appFiles("/srv/api", "0", "0644"), programs("program|node|990|990|/srv/api"), "[api (node)] api"},
		"the group cannot read": {appFiles("/srv/api", "2000", "0604"), programs("program|node|990|990|/srv/api"), "[api (node)] api"},
		"two without a group":   {appFiles("/srv/api", "1000", "0644"), programs("program|node|990|990|/srv/api", "program|cron|33|33|/srv/api/report.sh"), "[api (node) www-data (cron)] "},
		// Its first process is root and starts the others.
		"a container":              {appFiles("/srv/api", "1000", "0644"), container("33 33 apache2"), "[www-data (container web)] www-data"},
		"a container of the owner": {appFiles("/srv/api", "1000", "0644"), container("1000 1000 node"), "[] "},
		"in the group in there":    {appFiles("/srv/api", "82", "0644"), container("101 101,82 nginx", "82 82 php-fpm"), "[101 (container web) 82 (container web)] 82"},
		"docker compose":           {appFiles("/srv/api", "1000", "0644", compose, "end|/srv/api/compose.yml"), "", "[ops (docker compose)] docker"},
		"a release with a link":    {released("1000", "0644"), programs("program|node|990|990|/srv/shop/releases/2/server.js"), "[api (node)] api"},
		"PHP of a release":         {released("1000", "0644"), programs("program|php-fpm|33|33|/") + "\n" + releasedSite("/public"), "[www-data (php-fpm)] www-data"},
		"docker compose in a release": {released("1000", "0644", strings.ReplaceAll(compose, "/srv/api", "/srv/shop/releases/2"), "end|/srv/shop/releases/2/compose.yml"), "",
			"[ops (docker compose)] docker"},
		"a container with a link": {released("1000", "0644", "link|/srv/shop/state|/srv/shop/shared"),
			strings.Replace(container("33 33 apache2"), `"Source":"/srv",`, `"Source":"/srv/shop/state",`, 1), "[www-data (container web)] www-data"},
	} {
		for key, d := range factsOf(appHost(t, c.files, c.programs), "secret.app_file") {
			if !strings.HasSuffix(key, "/.env") {
				continue
			}
			users, _ := d["used_by"].([]string)
			group, _ := d["shared_group_name"].(string)
			got := fmt.Sprintf("%v %s", users, group)
			if d["no_user_found"] == true {
				got += " not found"
			}
			if got != c.want {
				t.Errorf("%s: %q, want %q", name, got, c.want)
			}
		}
	}
}

// The passwords of a Compose file move to the .env file beside it. Whoever reads that one has to go on reading it, also
// when it does not read the Compose file.
func TestWhoNeedsTheEnvFile(t *testing.T) {
	const compose = "file|/srv/api/compose.yml|compose_file|-|0644|1000|1000|40|1\nend|/srv/api/compose.yml"
	only := func(file string) string {
		return strings.Replace(container("1500 1500 node"), `"Source":"/srv","Destination":"/www"`, `"Source":"/srv/api/`+file+`","Destination":"/app/`+file+`"`, 1)
	}
	none := "===KYUU_SECTION:app_files===\n" + compose
	for name, c := range map[string]struct {
		files, programs string
		want            string // the accounts, the group that lets all of them read the file, and where it is when it is a link
	}{
		"a container has only the .env file":    {appFiles("/srv/api", "1000", "0644", compose), only(".env"), "[1500 (container web) ops (docker compose)]  <nil>"},
		"a container has only the Compose file": {appFiles("/srv/api", "1000", "0644", compose), only("compose.yml"), "[ops (docker compose)] docker <nil>"},
		"no .env file yet":                      {none, "", "[ops (docker compose)] docker <nil>"},
		"the .env file is a link":               {none + "\nlink|/srv/api/.env|/etc/api/production", "", "[ops (docker compose)] docker /etc/api/production"},
	} {
		d := factsOf(appHost(t, c.files, c.programs), "secret.app_file")["/srv/api/compose.yml"]
		if got := fmt.Sprintf("%v %v %v", d["env_used_by"], d["env_shared_group_name"], d["env_link_path"]); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestContainerThatDockerDeletes(t *testing.T) {
	for section, want := range map[string]any{
		container(): nil,
		strings.Replace(container(), `"Privileged":false`, `"Privileged":false,"AutoRemove":true`, 1): true,
	} {
		if got := factsOf(appHost(t, section), "container.runtime")["web"]["auto_remove"]; got != want {
			t.Errorf("auto_remove is %v, want %v", got, want)
		}
	}
}

func TestDirectoriesOfPlatforms(t *testing.T) {
	const dirs = "\ndir|/data/coolify|0700|9999|0|64|1\n"
	files := strings.Replace(appFiles("/data/coolify/applications/a", "0", "0644"), "\ndir|/srv|", dirs+"dir|/srv|", 1)
	d := factsOf(appHost(t, files, programs("program|node|990|990|/data/coolify/applications/a")), "secret.app_file")["/data/coolify/applications/a/.env"]
	if got := fmt.Sprintf("%v %v %v", d["platform_path"], d["platform_mode"], d["platform_used_by"]); got != "/data/coolify 0700 [node]" {
		t.Errorf("platform %s", got)
	}
	d = factsOf(appHost(t, appFiles("/srv/api", "0", "0644")), "secret.app_file")["/srv/api/.env"]
	if d["platform_path"] != nil {
		t.Errorf("platform of /srv: %v", d["platform_path"])
	}
}

func TestWebsitesThatHandOutAFile(t *testing.T) {
	site := func(user, container, root string) string {
		return "===KYUU_SECTION:websites===\nserver|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|" + container + "\nconf|/etc/nginx/nginx.conf\n" +
			"1\tuser\t" + user + "\n2\thttp\t{\n3\tserver\t{\n4\tlisten\t80\n5\tserver_name\tshop.example.com\n6\troot\t" + root + "\n7\t}\n8\t}"
	}
	const id = boxID
	box := container("101 101 nginx")
	inside := strings.Replace(box, `"NetworkMode":"host"`, `"NetworkMode":"bridge"`, 1)
	apache := func(container, root string) string {
		return "===KYUU_SECTION:websites===\nserver|apache|/usr/sbin/apache2|/etc/apache2/apache2.conf|" + container + "\nconf|/etc/apache2/apache2.conf\n1\tlisten\t80\n2\tdocumentroot\t" + root +
			"\n3\t<directory\t" + root + "\n4\tallowoverride\tall\n5\t</directory>\nhtaccess|/srv/shop/.htaccess\n1\tredirectmatch\t404\t\\.env"
	}
	published := func(address string) string {
		return strings.Replace(inside, `"Ports":{}`, `"Ports":{"80/tcp":[{"HostIp":"`+address+`","HostPort":"8080"}]}`, 1)
	}
	worker := func(groups string) string { return programs("program|nginx|33|" + groups + "|/usr/share/nginx") }
	for name, c := range map[string]struct {
		sections []string
		want     string // address, settings file on the host, container
	}{
		"open file":                             {[]string{appFiles("/srv/shop", "1000", "0644"), site("www-data", "-", "/srv/shop"), worker("33")}, "http://shop.example.com/.env /etc/nginx/nginx.conf:3 <nil>"},
		"closed to the server":                  {[]string{appFiles("/srv/shop", "1000", "0640"), site("www-data", "-", "/srv/shop"), worker("33")}, ""},
		"the server is in the group":            {[]string{appFiles("/srv/shop", "2000", "0640"), site("www-data", "-", "/srv/shop"), worker("33,2000")}, "http://shop.example.com/.env /etc/nginx/nginx.conf:3 <nil>"},
		"the server is root":                    {[]string{appFiles("/srv/shop", "1000", "0600"), site("root", "-", "/srv/shop"), worker("33")}, "http://shop.example.com/.env /etc/nginx/nginx.conf:3 <nil>"},
		"in a container":                        {[]string{appFiles("/srv/shop", "1000", "0644"), box, site("nginx", id, "/www/shop")}, "http://shop.example.com/.env /opt/web/conf/nginx.conf:3 web"},
		"published by the container":            {[]string{appFiles("/srv/shop", "1000", "0644"), published("0.0.0.0"), site("nginx", id, "/www/shop")}, "http://shop.example.com:8080/.env /opt/web/conf/nginx.conf:3 web"},
		"published for the host only":           {[]string{appFiles("/srv/shop", "1000", "0644"), published("127.0.0.1"), site("nginx", id, "/www/shop")}, "http://shop.example.com:8080/.env /opt/web/conf/nginx.conf:3 web not public"},
		"closed to the container":               {[]string{appFiles("/srv/shop", "1000", "0640"), box, site("nginx", id, "/www/shop")}, ""},
		"open to the container":                 {[]string{appFiles("/srv/shop", "101", "0640"), box, site("nginx", id, "/www/shop")}, "http://shop.example.com/.env /opt/web/conf/nginx.conf:3 web"},
		"no port of the container is published": {[]string{appFiles("/srv/shop", "1000", "0644"), inside, site("nginx", id, "/www/shop")}, "http://shop.example.com/.env /opt/web/conf/nginx.conf:3 web not public"},
		"another port is published": {[]string{appFiles("/srv/shop", "1000", "0644"), strings.Replace(published("0.0.0.0"), "80/tcp", "9000/tcp", 1), site("nginx", id, "/www/shop")},
			"http://shop.example.com/.env /opt/web/conf/nginx.conf:3 web not public"},
		"Traefik sends visitors there": {[]string{appFiles("/srv/shop", "1000", "0644"), inside + "\nlabel " + id + " traefik.enable=true\nlabel " + id + " traefik.http.routers.shop.rule=Host(`shop.example.com`)",
			site("nginx", id, "/www/shop")}, "http://shop.example.com/.env /opt/web/conf/nginx.conf:3 web"},
		"in the network of another container": {[]string{appFiles("/srv/shop", "1000", "0644"), strings.Replace(box, `"NetworkMode":"host"`, `"NetworkMode":"container:`+strings.Repeat("a", 64)+`"`, 1) +
			"\n" + `{"Engine":"docker","Id":"` + strings.Repeat("a", 64) + `","Name":"/vpn","Config":{"Image":"vpn:1"},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}}}`,
			site("nginx", id, "/www/shop")}, "http://shop.example.com:8080/.env /opt/web/conf/nginx.conf:3 web"},
		"in a swarm": {[]string{appFiles("/srv/shop", "1000", "0644"), strings.Replace(inside, `"/web"`, `"/shop_web.1.x1y2"`, 1) + "\nswarm shop_web nginx:1 *:8080->80/tcp", site("nginx", id, "/www/shop")},
			"http://shop.example.com:8080/.env /opt/web/conf/nginx.conf:3 shop_web.1.x1y2"},
		"Apache of the host refuses it in the directory": {[]string{appFiles("/srv/shop", "1000", "0644"), apache("-", "/srv/shop")}, ""},
		"Apache of a container does":                     {[]string{appFiles("/srv/shop", "1000", "0644"), box, apache(id, "/www/shop")}, ""},
		"directory of the host only":                     {[]string{appFiles("/srv/shop", "1000", "0644"), box, site("nginx", id, "/srv/shop")}, ""},
		"a release with a link":                          {[]string{released("1000", "0644"), releasedSite("")}, "http://shop.example.com/.env /etc/nginx/nginx.conf:2 <nil>"},
		"a release that is closed":                       {[]string{released("1000", "0640"), releasedSite(""), worker("33")}, ""},
		"above the website":                              {[]string{released("1000", "0644"), releasedSite("/public")}, ""},
		"container that is not running":                  {[]string{appFiles("/srv/shop", "1000", "0644"), site("nginx", id, "/www/shop")}, ""},
	} {
		files := factsOf(appHost(t, c.sections...), "secret.app_file")
		sites, _ := files["/srv/shop/.env"]["websites"].([]any)
		if file := files["/srv/shop/shared/.env"]; file != nil {
			sites, _ = file["websites"].([]any)
		}
		got := ""
		for _, s := range sites {
			s := s.(map[string]any)
			got += fmt.Sprintf("%v %v:%v %v", s["url"], s["config_path"], s["line"], s["container"])
			if s["public"] != true {
				got += " not public"
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Without root, the audit cannot tell who needs a file.
func TestProgramsThatWereNotRead(t *testing.T) {
	const services = "===KYUU_SECTION:services===\ninit=systemd"
	for name, c := range map[string]struct {
		sections []string
		want     bool
	}{
		"read":          {[]string{services, programs("program|node|990|990|/srv/api")}, true},
		"there is none": {[]string{services, programs()}, true},
		"no root":       {[]string{services, programs("unread|the programs that use them|permission denied")}, false},
		"old collector": {[]string{services}, false},
	} {
		if got := factsOf(appHost(t, c.sections...), "host.services")["h"]["programs_read"] == true; got != c.want {
			t.Errorf("%s: programs read %v, want %v", name, got, c.want)
		}
	}
}

// Files that were not opened are listed, up to ten of them.
func TestApplicationFilesNotRead(t *testing.T) {
	var closed []string
	for i := range 12 {
		dir := fmt.Sprintf("/srv/app%02d", i)
		closed = append(closed, "file|"+dir+"/.env|dotenv|-|0600|1000|1000|40|1", "closed|"+dir+"/.env", "end|"+dir+"/.env")
	}
	for name, c := range map[string]struct {
		files, want string
		partial     bool
	}{
		"nothing":  {files: "===KYUU_SECTION:app_files==="},
		"open":     {files: appFiles("/srv/api", "1000", "0644")},
		"closed":   {files: appFiles("/srv/api", "1000", "0644", closed...), want: "closed to other accounts (/srv/app00/.env, /srv/app01/.env, /srv/app02/.env, /srv/app03/.env, /srv/app04/.env, /srv/app05/.env, /srv/app06/.env, /srv/app07/.env, /srv/app08/.env, /srv/app09/.env, 2 more)"},
		"too long": {files: appFiles("/srv/api", "1000", "0644", "unread|.env and Compose files|the search stopped after 20 seconds"), want: "the search stopped after 20 seconds (.env and Compose files)", partial: true},
		"settings that include themselves": {files: appFiles("/srv/api", "1000", "0644") + "\n===KYUU_SECTION:websites===\nserver|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|-\n" +
			"conf|/etc/nginx/nginx.conf\n1\thttp\t{\n2\tinclude\t/etc/nginx/nginx.conf\n3\t}", want: "they include themselves (the settings of nginx in /etc/nginx/nginx.conf)"},
		"a drive that is gone": {files: appFiles("/srv/api", "1000", "0644", "unread|/srv/nas|its drive is not there") + "\n===KYUU_SECTION:credential_files===\nscan|root\nunread|/home/eve|its drive is not there\nunread|/srv/nas|its drive is not there" +
			"\n===KYUU_SECTION:authorized_keys===\nunread|/home/eve/.ssh/authorized_keys|its drive is not there",
			want: "accounts: its drive is not there (/home/eve/.ssh/authorized_keys); its drive is not there (/srv/nas, /home/eve)"},
		"a name that is not text": {files: appFiles("/srv/api", "1000", "0644", "file|/srv/\xcd\xf8/.env|dotenv|-|0644|1000|1000|40|1", "end|/srv/\xcd\xf8/.env"),
			want: "a path with unusual characters (a .env or Compose file)"},
		"a name that reads backwards": {files: appFiles("/srv/api", "1000", "0644", "file|/srv/\u202egnp.x/.env|dotenv|-|0644|1000|1000|40|1", "end|/srv/\u202egnp.x/.env"),
			want: "a path with unusual characters (a .env or Compose file)"},
		"a container of another engine": {files: appFiles("/srv/api", "1000", "0644") + "\n===KYUU_SECTION:websites===\nserver|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|?|-",
			want: "KYUU does not know its container (the settings of nginx in /etc/nginx/nginx.conf)"},
		"the same without files": {files: "===KYUU_SECTION:app_files===\n===KYUU_SECTION:websites===\nserver|nginx|/usr/sbin/nginx|/etc/nginx/nginx.conf|?|-"},
		"as an account": {files: "===KYUU_SECTION:app_files===\nunread|.env and Compose files in directories closed to this account|permission denied\n" +
			"===KYUU_SECTION:websites===\nunread|the settings of nginx|permission denied\n" + programs("unread|the programs that use them|permission denied"),
			want: "needs root (.env and Compose files in directories closed to this account, the settings of nginx, the programs that use them)"},
	} {
		facts := appHost(t, c.files)
		var got []string
		for _, p := range core.UnreadParts(facts) {
			if !strings.HasPrefix(p.Part, core.WebServersPart+": ") {
				got = append(got, strings.TrimPrefix(p.Part, "passwords and keys in files: "))
			}
		}
		if strings.Join(got, "; ") != c.want {
			t.Errorf("%s: not read %q, want %q", name, got, c.want)
		}
		for _, f := range facts {
			if f.Kind == collectors.FactHostMeta && core.FilesUncollected(f) != c.partial {
				t.Errorf("%s: files uncollected %v, want %v", name, !c.partial, c.partial)
			}
		}
	}
}
