package website

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/scripts"
)

// reduced is a section with configuration files as the collector prints them. The .htaccess files are for every Apache.
func reduced(t *testing.T, kind string, files ...string) string {
	t.Helper()
	conf := map[string]string{"nginx": "/etc/nginx/nginx.conf", "apache": "/etc/apache2/apache2.conf", "caddy": "/etc/caddy/Caddyfile"}[kind]
	var b strings.Builder
	fmt.Fprintf(&b, "server|%s|/usr/sbin/x|%s|-\n", kind, conf)
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	for i := 0; i < len(files); i += 2 {
		cmd := shtest.Command(t.Context(), t, "sh", definitions+"\nawk -v SQ=\"'\" \"$WEB_AWK_"+strings.ToUpper(kind)+"\"")
		cmd.Stdin = strings.NewReader(files[i+1])
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s|%s\n%s", map[bool]string{true: "htaccess", false: "conf"}[path.Base(files[i]) == ".htaccess"], files[i], out)
	}
	return b.String()
}

func TestNginx(t *testing.T) {
	const main = "user www-data;\nhttp {\n  log_format x '$request {';\n  include /etc/nginx/sites-enabled/*;\n}\n"
	site := func(body string) string {
		return "server {\n  listen 80;\n  server_name shop.example.com;\n  root /var/www/shop;\n" + body + "\n}\n"
	}
	cases := map[string]struct {
		site, file, want string // want is the address, "" when the file is not handed out
		fits             bool
	}{
		"plain":                {site(""), "/var/www/shop/.env", "http://shop.example.com/.env", true},
		"below the root":       {site(""), "/var/www/shop/api/.env", "http://shop.example.com/api/.env", true},
		"outside of the root":  {site(""), "/var/www/shop2/.env", "", false},
		"public directory":     {"server {\n  root /var/www/shop/public;\n}\n", "/var/www/shop/.env", "", false},
		"php application":      {site("  location / { try_files $uri $uri/ /index.php?$query_string; }\n  location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; }"), "/var/www/shop/.env", "http://shop.example.com/.env", true},
		"all to the program":   {site("  location / { proxy_pass http://127.0.0.1:3000; }"), "/var/www/shop/.env", "", false},
		"static files only":    {site("  location / { try_files /index.html =404; }"), "/var/www/shop/.env", "", false},
		"hidden files refused": {site("  location ~ /\\. { deny all; }"), "/var/www/shop/.env", "", false},
		"as laravel refuses":   {site("  location ~ /\\.(?!well-known).* {\n    deny all;\n  }"), "/var/www/shop/.env", "", false},
		"look-ahead that fits": {site("  location ~ /(?!\\.env).*\\.php$ { deny all; }"), "/var/www/shop/.env", "http://shop.example.com/.env", true},
		"baota": {site("  include enable-php-74.conf;\n  location ~ ^/(\\.user.ini|\\.htaccess|\\.git|\\.svn|\\.project|LICENSE|README.md)\n  {\n    return 404;\n  }\n" +
			"  location ~ \\.well-known{\n    allow all;\n  }"), "/var/www/shop/.env", "http://shop.example.com/.env", true},
		"redirect to https": {"server {\n  root /var/www/shop;\n  return 301 https://$host$request_uri;\n}\n", "/var/www/shop/.env", "", false},
		"https": {"server {\n  listen 443 ssl;\n  listen [::]:443 ssl;\n  server_name .example.com;\n  root /var/www/shop;\n}\n",
			"/var/www/shop/.env", "https://example.com/.env", true},
		"other port":       {"server {\n  listen 127.0.0.1:8080;\n  root /var/www/shop;\n}\n", "/var/www/shop/.env", "http://203.0.113.5:8080/.env", true},
		"alias":            {site("  location /files/ { alias /srv/data/; }"), "/srv/data/a/.env", "http://shop.example.com/files/a/.env", true},
		"root of location": {site("  location /old { root /srv; }"), "/srv/old/.env", "http://shop.example.com/old/.env", true},
		"prefix wins":      {site("  location ^~ /api/ { try_files $uri =404; }"), "/var/www/shop/api/.env", "http://shop.example.com/api/.env", false},
		"exact name wins":  {site("  location = /.env { }"), "/var/www/shop/.env", "http://shop.example.com/.env", false},
		"password":         {site("  auth_basic \"staff\";\n  auth_basic_user_file /etc/nginx/users;"), "/var/www/shop/.env", "", false},
		"own addresses":    {site("  allow 192.0.2.0/24;\n  deny all;"), "/var/www/shop/.env", "", false},
		"condition":        {site("  if ($uri ~ \"^/\\.env\") { return 404; }"), "/var/www/shop/.env", "", false},
		"other condition":  {site("  if ($http_user_agent ~ bot) { return 403; }"), "/var/www/shop/.env", "http://shop.example.com/.env", true},
		"rewritten":        {site("  rewrite ^/(.*)$ /index.php?s=$1 last;"), "/var/www/shop/.env", "", false},
		"one line":         {"server { root /var/www/shop; }\n", "/var/www/shop/.env", "http://203.0.113.5/.env", false},
		"compose file":     {site(""), "/var/www/shop/docker-compose.yml", "http://shop.example.com/docker-compose.yml", true},
		"root of a map":    {"server {\n  root /var/www/$host;\n}\n", "/var/www/shop.example.com/.env", "", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			servers := Parse(reduced(t, "nginx", "/etc/nginx/nginx.conf", main, "/etc/nginx/sites-enabled/shop", c.site))
			if len(servers) != 1 || servers[0].User() != "www-data" {
				t.Fatalf("servers %+v", servers)
			}
			check(t, servers[0].Sites(c.file), c.want, c.fits)
		})
	}
}

// What the settings leave open about a file is said. Rules that refuse the file whatever the rest is do not leave it open.
func TestSettingsThatLeaveItOpen(t *testing.T) {
	const directory, pattern = "a directory of a website has a variable", "KYUU does not know how to read a pattern"
	nginx := func(body string) string {
		return reduced(t, "nginx", "/etc/nginx/nginx.conf", "http {\nserver {\n"+body+"\n}\n}\n")
	}
	apache := func(body string) string {
		return reduced(t, "apache", "/etc/apache2/apache2.conf", "<VirtualHost *:80>\n"+body+"\n</VirtualHost>\n")
	}
	caddy := func(body string) string {
		return reduced(t, "caddy", "/etc/caddy/Caddyfile", "shop.example.com {\n"+body+"\n\tfile_server\n}\n")
	}
	for name, c := range map[string]struct{ section, file, want string }{
		"nginx, by name":              {nginx("root /srv/$host/public;"), "/srv/shop.example.com/public/.env", directory},
		"nginx, by name, deeper":      {nginx("root /srv/$host/public;"), "/srv/shop.example.com/public/api/.env", directory},
		"nginx, beside it":            {nginx("root /srv/$host/public;"), "/srv/shop.example.com/.env", ""},
		"nginx, refused":              {nginx("root /srv/${host};\nlocation ~ /\\. { deny all; }"), "/srv/shop.example.com/.env", ""},
		"nginx, anywhere":             {nginx("root $webroot;"), "/opt/app/.env", directory},
		"nginx, anywhere and refused": {nginx("root $webroot;\nlocation ~ /\\.env { return 404; }"), "/opt/app/.env", ""},
		"nginx, part of the address":  {nginx("location ~ ^/files/(.*)$ { alias /srv/files/$1; }"), "/srv/files/a/.env", directory},
		"nginx, pattern":              {nginx("root /srv;\nlocation ~ (?<=a)b { deny all; }"), "/srv/.env", pattern},
		"nginx, pattern elsewhere":    {nginx("root /srv/shop;\nlocation ~ (?<=a)b { deny all; }"), "/srv/api/.env", ""},
		"Apache, from outside":        {apache("DocumentRoot ${WEB}/public"), "/srv/public/.env", directory},
		"Apache, by name":             {apache("VirtualDocumentRoot /srv/%0"), "/srv/shop.example.com/.env", directory},
		"Apache, refused":             {apache("VirtualDocumentRoot /srv/%1.%2+\nRedirectMatch 404 /\\.env"), "/srv/shop.example.com/.env", ""},
		"Caddy, by name":              {caddy("\troot * /srv/{host}"), "/srv/shop.example.com/.env", directory},
		"Caddy, from outside":         {caddy("\troot * {$WEB:/srv}"), "/srv/.env", directory},
		"Caddy, refused":              {caddy("\troot * /srv/{host}\n\trespond */.env* 404"), "/srv/shop.example.com/.env", ""},
	} {
		s := Parse(c.section)[0]
		if sites := s.Sites(c.file); len(sites) != 0 || s.Unread() != c.want {
			t.Errorf("%s: %+v, not read %q, want %q", name, sites, s.Unread(), c.want)
		}
		if s.Sites("/home/eve/.env"); c.want == "" && s.Unread() != "" {
			t.Errorf("%s: not read %q for a file somewhere else", name, s.Unread())
		}
	}
}

func check(t *testing.T, sites []Site, want string, fits bool) {
	t.Helper()
	got := ""
	if len(sites) > 0 {
		got = sites[0].URL("203.0.113.5")
	}
	if got != want {
		t.Fatalf("handed out as %q, want %q", got, want)
	}
	if want != "" && sites[0].Fits != fits {
		t.Fatalf("a rule helps %v, want %v", sites[0].Fits, fits)
	}
}

// The first word of a line can be a key as well as the arguments.
func TestSecretsOfAConfigurationStayOnTheHost(t *testing.T) {
	const key = "kq8v2m1p9x"
	nginx := "http {\n  map $http_x_key $ok {\n    default 0;\n    \"" + key + "\" 1;\n    " + key + " 1;\n  }\n  server {\n    root /srv;\n" +
		"    proxy_set_header X-Key " + key + ";\n    if ($http_x_key = " + key + ") { return 200 " + key + "; }\n    set $x " + key + ";\n" +
		"    location /api { proxy_pass http://u:" + key + "@127.0.0.1; }\n    location /files/" + key + key + "/ { alias /srv/files/; }\n    auth_basic " + key + ";\n    rewrite ^/a$ /b?k=" + key + " last;\n  }\n}\n"
	apache := "SetEnv KEY " + key + "\nDefine KEY " + key + "\n" + key + " x\n<If \"%{HTTP:X-Key} == '" + key + "'\">\n</If>\n<Macro " + key + ">\n</Macro>\n" +
		"Require expr \"%{HTTP:X-Key} == '" + key + "'\"\nRewriteCond %{HTTP:X-Key} " + key + "\nRewriteRule ^/a$ /b?k=" + key + " [E=KEY:" + key + ",L]\n" +
		"Alias /" + key + key + " /srv/files\nAliasMatch ^/" + key + key + " /srv/files\nProxyPass /hooks/" + key + key + " !\n" +
		"Redirect /a https://example.com/?k=" + key + "\nProxyPass /api http://u:" + key + "@127.0.0.1\n<Location /b>\nProxyPass http://u:" + key + "@127.0.0.1\n</Location>\n"
	caddy := "{\n\temail x@example.com\n\tacme_dns cloudflare " + key + "\n}\n(auth) {\n\tbasic_auth {\n\t\tshop " + key + "\n\t}\n}\nshop.example.com {\n\timport auth " + key + "\n" +
		"\troot * /srv\n\tfile_server\n\theader X-Key " + key + "\n\theader {\n\t\tX-Key " + key + "\n\t\t" + key + " x\n\t}\n\t@app {\n\t\theader X-Key " + key + "\n\t\tquery key=" + key + "\n\t}\n" +
		"\t@one header X-Key " + key + "\n\t@two `{query.key} == '" + key + "'`\n\trespond @app `" + key + "\n" + key + "` 200\n\tredir /a https://example.com/?k=" + key + "\n\trewrite /b /c?k=" + key + "\n" +
		"\trespond /d <<EOF\n" + key + " {\nEOF 200\n\ttry_files {path} /e?k=" + key + "\n\treverse_proxy /f http://u:" + key + "@127.0.0.1 {\n\t\theader_up X-Key " + key + "\n\t}\n\troute /hooks/" + key + key + " {\n\t\trespond 200\n\t}\n}\n"
	for kind, conf := range map[string]string{"nginx": nginx, "apache": apache, "caddy": caddy} {
		if out := reduced(t, kind, "/etc/x.conf", conf); strings.Contains(out, key) {
			t.Errorf("%s: a value is printed:\n%s", kind, out)
		}
	}
}

// A file at an address that nobody is to guess can be downloaded all the same.
func TestHiddenAddresses(t *testing.T) {
	const hidden = "/files/kq8v2m1p9xkq8v2m1p9x/2"
	for name, section := range map[string]string{
		"nginx":  reduced(t, "nginx", "/etc/nginx/nginx.conf", "http {\nserver {\nserver_name shop.example.com;\nlocation "+hidden+" { alias /srv/private; }\n}\n}\n"),
		"apache": reduced(t, "apache", "/etc/apache2/apache2.conf", "ServerName shop.example.com\nAlias "+hidden+" /srv/private\n<Location "+hidden+">\nOptions None\n</Location>\n"),
		"caddy":  reduced(t, "caddy", "/etc/caddy/Caddyfile", "http://shop.example.com {\n\thandle_path "+hidden+"/* {\n\t\troot * /srv/private\n\t\tfile_server\n\t}\n}\n"),
	} {
		t.Run(name, func(t *testing.T) {
			check(t, Parse(section)[0].Sites("/srv/private/.env"), "http://shop.example.com/files/_/2/.env", true)
		})
	}
	refused := reduced(t, "apache", "/etc/apache2/apache2.conf", "Alias "+hidden+" /srv/private\n<Location "+hidden+">\nRequire all denied\n</Location>\n")
	check(t, Parse(refused)[0].Sites("/srv/private/.env"), "", false)
}

func TestCaddy(t *testing.T) {
	site := func(body string) string {
		return "{\n\tadmin off\n}\n\nshop.example.com, www.example.com {\n\troot * /var/www/shop\n" + body + "\n}\n"
	}
	cases := map[string]struct {
		site, file, want string
		fits             bool
	}{
		"plain":               {site("\tfile_server"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"below the root":      {site("\tfile_server browse"), "/var/www/shop/api/.env", "https://shop.example.com/api/.env", true},
		"no file server":      {site("\treverse_proxy 127.0.0.1:3000"), "/var/www/shop/.env", "", false},
		"php application":     {site("\tphp_fastcgi unix//run/php/php.sock {\n\t\tenv KEY x\n\t}\n\tfile_server"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"public directory":    {"shop.example.com {\n\troot /var/www/shop/public\n\tfile_server\n}\n", "/var/www/shop/.env", "", false},
		"plain http":          {"http://shop.example.com {\n\troot * /srv\n\tfile_server\n}\n", "/srv/.env", "http://shop.example.com/.env", true},
		"port alone":          {":8080 {\n\troot * /srv\n\tfile_server\n}\n", "/srv/.env", "http://203.0.113.5:8080/.env", true},
		"address by variable": {"{$DOMAIN:localhost} {\n\troot * /srv\n\tfile_server\n}\n", "/srv/.env", "https://203.0.113.5/.env", true},
		"no braces":           {"shop.example.com\n\nroot * /srv\nfile_server\n", "/srv/.env", "https://shop.example.com/.env", false},
		"two lines of names":  {"shop.example.com,\nwww.example.com {\n\troot * /srv\n\tfile_server\n}\n", "/srv/.env", "https://shop.example.com/.env", true},
		"hidden by name":      {site("\tfile_server {\n\t\thide .env* .git\n\t}"), "/var/www/shop/.env", "", false},
		"other name hidden":   {site("\tfile_server {\n\t\thide .git\n\t}"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"refused":             {site("\t@hidden path */.*\n\trespond @hidden 404\n\tfile_server"), "/var/www/shop/.env", "", false},
		"refused in a block":  {site("\t@hidden {\n\t\tpath */.*\n\t\tnot path /.well-known/*\n\t}\n\terror @hidden 403\n\tfile_server"), "/var/www/shop/.env", "", false},
		"refused by pattern":  {site("\t@hidden path_regexp /\\.\n\tabort @hidden\n\tfile_server"), "/var/www/shop/.env", "", false},
		"refused too late":    {site("\trespond /.env 404\n\thandle {\n\t\tfile_server\n\t}"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"another path":        {site("\thandle /api/* {\n\t\treverse_proxy api:3000\n\t}\n\thandle {\n\t\ttry_files {path} /index.html\n\t\tfile_server\n\t}"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"the longer path":     {site("\thandle {\n\t\tfile_server\n\t}\n\thandle /files/* {\n\t\trespond 404\n\t}"), "/var/www/shop/files/.env", "", false},
		"one page":            {site("\trewrite * /index.html\n\tfile_server"), "/var/www/shop/.env", "", false},
		"tried first":         {site("\ttry_files /index.html {path}\n\tfile_server"), "/var/www/shop/.env", "", false},
		"route":               {site("\troute {\n\t\tfile_server\n\t\trespond /.env 404\n\t}"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"without the prefix":  {site("\thandle_path /files/* {\n\t\troot * /srv/data\n\t\tfile_server\n\t}"), "/srv/data/a/.env", "https://shop.example.com/files/a/.env", true},
		"password":            {site("\tbasicauth {\n\t\tshop x\n\t}\n\tfile_server"), "/var/www/shop/.env", "", false},
		"password elsewhere":  {site("\tbasic_auth /admin/* {\n\t\tshop x\n\t}\n\tfile_server"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"own addresses":       {site("\t@others not remote_ip 192.0.2.0/24\n\trespond @others 403\n\tfile_server"), "/var/www/shop/.env", "", false},
		"some visitors":       {site("\t@bots header User-Agent *bot*\n\trespond @bots 403\n\tfile_server"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
		"by name": {"*.example.com {\n\t@a host a.example.com\n\thandle @a {\n\t\troot * /srv/a\n\t\tfile_server\n\t}\n\t@b host b.example.com\n\thandle @b {\n\t\troot * /srv/b\n\t\tfile_server\n\t}\n}\n",
			"/srv/b/.env", "https://b.example.com/.env", true},
		"snippet": {"(files) {\n\troot * /srv/{args[0]}\n\troot * /srv/shop\n\tfile_server\n}\nshop.example.com {\n\timport files shop\n}\n", "/srv/shop/.env", "", false},
		"plain snippet": {"(files) {\n\tencode gzip\n\tfile_server\n}\nshop.example.com {\n\troot * /srv/shop\n\timport files\n}\n",
			"/srv/shop/.env", "https://shop.example.com/.env", true},
		"something behind the braces": {"shop.example.com { # the shop\n\troot * /srv\n\thandle /api/* { \n\t\treverse_proxy 127.0.0.1:3000\n\t} # api\n\thandle {\t# files\n\t\tfile_server\n\t} \n} # shop\n",
			"/srv/.env", "https://shop.example.com/.env", true},
		"brace on the next line": {"shop.example.com,\nwww.example.com\n\n{\n\troot * /srv\n\tfile_server\n}\n", "/srv/.env", "https://shop.example.com/.env", true},
		"brace in quotes":        {site("\t@old path /old\n\trespond @old \"{\"\n\trespond @old `{`\n\tfile_server"), "/var/www/shop/.env", "https://shop.example.com/.env", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sites := Parse(reduced(t, "caddy", "/etc/caddy/Caddyfile", "import sites/*.caddy\n", "/etc/caddy/sites/shop.caddy", c.site))[0].Sites(c.file)
			check(t, sites, c.want, c.fits)
			if c.want != "" && !sites[0].Public {
				t.Error("not public")
			}
		})
	}
	local := Parse(reduced(t, "caddy", "/etc/caddy/Caddyfile", "localhost {\n\troot * /srv\n\tfile_server\n}\n:8080 {\n\tbind 127.0.0.1\n\troot * /srv\n\tfile_server\n}\n"))[0].Sites("/srv/.env")
	if len(local) != 2 || local[0].Public || local[1].Public || local[1].Line != 5 || local[1].File != "/etc/caddy/Caddyfile" {
		t.Errorf("sites %+v", local)
	}
	// The rule goes below the brace.
	below := Parse(reduced(t, "caddy", "/etc/caddy/Caddyfile", "shop.example.com\n{\n\troot * /srv\n\tfile_server\n}\n"))[0].Sites("/srv/.env")
	if len(below) != 1 || below[0].Line != 2 {
		t.Errorf("sites %+v", below)
	}
}

// Each line of the rule that KYUU adds ends with a comment. The other websites of the file stay in view.
func TestCaddyWithTheRuleOfKYUU(t *testing.T) {
	const mark = " # Added by KYUU, kyuu-1a2b3c4d"
	conf := ""
	for _, name := range []string{"a", "b", "c"} {
		conf += name + ".example.com {\n"
		if name == "a" {
			conf += "    @kyuu-1a2b3c4d path */.env */.env*" + mark + "\n    handle @kyuu-1a2b3c4d {" + mark + "\n        respond 404" + mark + "\n    }" + mark + "\n"
		}
		conf += "\troot * /srv/" + name + "\n\tfile_server\n}\n"
	}
	server := Parse(reduced(t, "caddy", "/etc/caddy/Caddyfile", conf))[0]
	for file, want := range map[string]string{"/srv/a/.env": "", "/srv/b/.env": "https://b.example.com/.env", "/srv/c/.env": "https://c.example.com/.env"} {
		check(t, server.Sites(file), want, true)
	}
}

// A block that never ends, or ends twice, means that the file was not understood.
func TestSettingsWithoutAnEnd(t *testing.T) {
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	for kind, blocks := range map[string][2]string{
		"nginx":  {"http {\n  map $a $b { default 0; }\n  server {\n    root /srv;\n  }\n", "}\n"},
		"apache": {"<VirtualHost *:80>\n  <If \"true\">\n  </If>\n  DocumentRoot /srv\n", "</VirtualHost>\n"},
		"caddy":  {"{\n\tadmin off\n}\nshop.example.com {\n\tlog {\n\t\toutput stdout\n\t}\n\troot * /srv\n", "}\n"},
	} {
		for _, ends := range []int{0, 1, 2} {
			file := filepath.Join(t.TempDir(), "x.conf")
			if err := os.WriteFile(file, []byte(blocks[0]+strings.Repeat(blocks[1], ends)), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := shtest.Command(t.Context(), t, "sh", definitions+"\nws_name="+kind+"; web_files \"$WEB_AWK_"+strings.ToUpper(kind)+"\" '' \"$FILE\" ''")
			cmd.Env = append(os.Environ(), "FILE="+file)
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			unread := "unread|the settings of " + kind + " in " + file + "|its blocks do not match\n"
			if got := strings.Contains(string(out), unread); got != (ends != 1) || !strings.Contains(string(out), "/srv\n") {
				t.Errorf("%s with %d ends:\n%s", kind, ends, out)
			}
		}
	}
	// Caddy also reads a file with one website and no braces.
	if out := reduced(t, "caddy", "/etc/caddy/Caddyfile", "shop.example.com\nroot * /srv\nfile_server\n"); !strings.HasSuffix(out, "\t}\n") {
		t.Errorf("no end in\n%s", out)
	}
}

// A server whose settings are not where the collector looks says so.
func TestSettingsThatAreNotThere(t *testing.T) {
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	out, err := shtest.Command(t.Context(), t, "sh", definitions+"\nws_name=caddy; web_files \"$WEB_AWK_CADDY\" '' /srv/nothing/Caddyfile ''").Output()
	if want := "unread|the settings of caddy in /srv/nothing/Caddyfile|no such file\n"; err != nil || string(out) != want {
		t.Errorf("printed %q, %v, want %q", out, err, want)
	}
}

func TestNginxNamesTheLineOfTheServer(t *testing.T) {
	servers := Parse(reduced(t, "nginx", "/etc/nginx/nginx.conf", "http\n{\n  server\n  {\n    root /srv/a;\n  }\n}\n"))
	sites := servers[0].Sites("/srv/a/.env")
	if len(sites) != 1 || sites[0].File != "/etc/nginx/nginx.conf" || sites[0].Line != 4 || !sites[0].Public {
		t.Fatalf("sites %+v", sites)
	}
}

func TestApache(t *testing.T) {
	const main = `ServerRoot "/etc/apache2"
User ${APACHE_RUN_USER}
<Directory />
  AllowOverride None
  Require all denied
</Directory>
<Directory /var/www/>
  AllowOverride None
  Require all granted
</Directory>
<FilesMatch "^\.ht">
  Require all denied
</FilesMatch>
Listen 80
IncludeOptional sites-enabled/*.conf
`
	host := func(body string) string {
		return "<VirtualHost *:80>\n  ServerName shop.example.com\n  DocumentRoot /var/www/shop\n" + body + "\n</VirtualHost>\n"
	}
	const allow = "<Directory /var/www/shop>\n  AllowOverride All\n</Directory>"
	cases := map[string]struct {
		host, htaccess, file, want string
	}{
		"plain":                 {host(""), "", "/var/www/shop/.env", "http://shop.example.com/.env"},
		"no virtual host":       {"DocumentRoot /var/www/shop\n", "", "/var/www/shop/.env", "http://203.0.113.5/.env"},
		"not granted":           {strings.ReplaceAll(host(""), "/var/www/shop", "/srv/shop"), "", "/srv/shop/.env", ""},
		"refused by name":       {host("<Files \".env\">\n  Require all denied\n</Files>"), "", "/var/www/shop/.env", ""},
		"refused by pattern":    {host("<FilesMatch \"^\\.\">\n  Require all denied\n</FilesMatch>"), "", "/var/www/shop/.env", ""},
		"old style":             {host("<Directory /var/www/shop>\n  Order allow,deny\n  Deny from all\n</Directory>"), "", "/var/www/shop/.env", ""},
		"htaccess refuses":      {host(allow), "<Files .env>\nRequire all denied\n</Files>\n", "/var/www/shop/.env", ""},
		"htaccess ignored":      {host(""), "<Files .env>\nRequire all denied\n</Files>\n", "/var/www/shop/.env", "http://shop.example.com/.env"},
		"front controller":      {host(allow), "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n", "/var/www/shop/.env", "http://shop.example.com/.env"},
		"moved to public":       {host(allow), "RewriteEngine On\nRewriteRule ^(.*)$ public/$1 [L]\n", "/var/www/shop/.env", ""},
		"rewrite forbids":       {host("RewriteEngine On\nRewriteRule /\\.env - [F,L]"), "", "/var/www/shop/.env", ""},
		"redirect match":        {host("RedirectMatch 404 /\\.env"), "", "/var/www/shop/.env", ""},
		"proxied":               {host("ProxyPass / http://127.0.0.1:3000/"), "", "/var/www/shop/.env", ""},
		"part of it proxied":    {host("ProxyPass /api http://127.0.0.1:3000/"), "", "/var/www/shop/.env", "http://shop.example.com/.env"},
		"proxied but for files": {host("ProxyPass /files !\nProxyPass / http://127.0.0.1:3000/"), "", "/var/www/shop/files/.env", "http://shop.example.com/files/.env"},
		"alias":                 {host("Alias /files /var/www/data"), "", "/var/www/data/.env", "http://shop.example.com/files/.env"},
		"no directory at all":   {"<VirtualHost *:80>\n  ServerName shop.example.com\n  Redirect /old /new\n</VirtualHost>\n", "", "/var/www/shop/.env", ""},
		"text behind section":   {host("<Directory /var/www/shop> # shop\n  Require all denied\n</Directory># shop"), "", "/var/www/shop/.env", ""},
		"text behind address":   {strings.Replace(host(""), "*:80>", "*:8080> # shop", 1), "", "/var/www/shop/.env", "http://shop.example.com:8080/.env"},
		"module sections count": {host("<IfModule mod_authz_core.c>\n<Files .env>\nRequire all denied\n</Files>\n</IfModule>"), "", "/var/www/shop/.env", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			section := reduced(t, "apache", "/etc/apache2/apache2.conf", main, "/etc/apache2/sites-enabled/shop.conf", c.host, "/var/www/shop/.htaccess", c.htaccess)
			check(t, Parse(section)[0].Sites(c.file), c.want, true)
		})
	}
}

// The .htaccess files stand behind the last server, whatever that is.
func TestHtaccessBesideAnotherServer(t *testing.T) {
	apache := reduced(t, "apache", "/etc/apache2/apache2.conf", "DocumentRoot /srv\n<Directory /srv>\nAllowOverride All\n</Directory>\n")
	caddy := reduced(t, "caddy", "/etc/caddy/Caddyfile", ":8080 {\n\troot * /srv\n\tfile_server\n}\n")
	servers := Parse(apache + caddy + "htaccess|/srv/.htaccess\n1\tredirectmatch\t404\t\\.env\n")
	if a, c := servers[0].Sites("/srv/.env"), servers[1].Sites("/srv/.env"); len(a) != 0 || len(c) != 1 {
		t.Errorf("Apache %+v, Caddy %+v", a, c)
	}
}

// In the settings of a web server, a blank ends a word and a brace a block. A file can be called what its owner likes.
func TestNamesThatNoRuleCanHide(t *testing.T) {
	servers := map[string]*Server{
		"nginx":  Parse(reduced(t, "nginx", "/etc/nginx/nginx.conf", "http {\n server {\n  server_name shop.example.com;\n  root /srv;\n }\n}\n"))[0],
		"apache": Parse(reduced(t, "apache", "/etc/apache2/apache2.conf", "ServerName shop.example.com\nDocumentRoot /srv\n"))[0],
		"caddy":  Parse(reduced(t, "caddy", "/etc/caddy/Caddyfile", "http://shop.example.com {\n\troot * /srv\n\tfile_server\n}\n"))[0],
	}
	for name, server := range servers {
		for base, fits := range map[string]bool{
			".env": true, "prod-2_b.env": true, "docker-compose.yml": true, ".env (copy)": true,
			"docker-compose (1).yml": false, "a+b.env": false, `\S*) { return 404; } location ~ \S*(b.env`: false, "x\".env": false, "网站.env": false,
		} {
			sites := server.Sites("/srv/" + base)
			if len(sites) != 1 || sites[0].Fits != fits {
				t.Errorf("%s, %s: %+v, want a rule that helps: %v", name, base, sites, fits)
			}
		}
	}
	if got := servers["nginx"].Sites("/srv/docker-compose (1).yml")[0].URL(""); got != "http://shop.example.com/docker-compose%20%281%29.yml" {
		t.Errorf("address %s", got)
	}
}

func TestRoots(t *testing.T) {
	section := reduced(t, "nginx", "/etc/nginx/nginx.conf", "http {\n server {\n root /var/www/shop/current;\n location /f/ {\n alias /srv/f/;\n }\n }\n}\n") +
		"link|/var/www/shop/current|/var/www/shop/releases/5\n"
	server := Parse(section)[0]
	if got := strings.Join(server.Roots(), " "); got != "/srv/f /var/www/shop/releases/5" {
		t.Fatalf("roots %q", got)
	}
	if len(server.Sites("/var/www/shop/releases/5/.env")) != 1 {
		t.Fatal("the link to the release is not followed")
	}
}
