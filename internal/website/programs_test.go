package website

import (
	"path"
	"strings"
	"testing"
)

// The parts of nginx.conf.sample of Magento 2.4 that matter for a script: PHP runs only the ones that are named.
const magentoNginx = `root $MAGE_ROOT/pub;
index index.php;
autoindex off;
location ~* ^/setup($|/) {
    root $MAGE_ROOT;
    location ~ ^/setup/index.php {
        fastcgi_pass   fastcgi_backend;
        fastcgi_param  SCRIPT_FILENAME  $document_root$fastcgi_script_name;
        include        fastcgi_params;
    }
    location ~ ^/setup/(?!pub/). {
        deny all;
    }
}
location / {
    try_files $uri $uri/ /index.php$is_args$args;
}
location /media/ {
    try_files $uri $uri/ /get.php$is_args$args;
    location ~ ^/media/theme_customization/.*\.xml {
        deny all;
    }
    location ~* \.(ico|jpg|jpeg|png|gif|svg|svgz|webp|avif|avifs|js|css|eot|ttf|otf|woff|woff2)$ {
        add_header Cache-Control "public";
        try_files $uri $uri/ /get.php$is_args$args;
    }
}
location /media/customer/ {
    deny all;
}
location ~ ^/(index|get|static|errors/report|errors/404|errors/503|health_check)\.php$ {
    try_files $uri =404;
    fastcgi_pass   fastcgi_backend;
    fastcgi_param  PHP_FLAG  "session.auto_start=off \n suhosin.session.cryptua=off";
    fastcgi_index  index.php;
    fastcgi_param  SCRIPT_FILENAME  $document_root$fastcgi_script_name;
    include        fastcgi_params;
}
location ~* (\.php$|\.phtml$|\.htaccess$|\.htpasswd$|\.git) {
    deny all;
}
`

func TestScriptsInUploads(t *testing.T) {
	const (
		php      = "location ~ \\.php$ {\n    include snippets/fastcgi-php.conf;\n    fastcgi_pass unix:/run/php/php8.2-fpm.sock;\n  }\n"
		snippet  = "fastcgi_split_path_info ^(.+?\\.php)(/.*)$;\ntry_files $fastcgi_script_name =404;\nset $path_info $fastcgi_path_info;\ninclude fastcgi.conf;\n"
		wp       = "/var/www/wp/wp-content/uploads"
		media    = "/var/www/shop/pub/media"
		fpm      = "<IfModule !mod_php8.c>\n<FilesMatch \".+\\.ph(ar|p|tml)$\">\n  SetHandler \"proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost\"\n</FilesMatch>\n</IfModule>\n"
		perms    = "<Directory /var/www/>\n  AllowOverride All\n  Require all granted\n</Directory>\n"
		wpApache = "<VirtualHost *:80>\n  ServerName blog.example.com\n  DocumentRoot /var/www/wp\n</VirtualHost>\n"
		mage     = "<VirtualHost *:80>\n  ServerName shop.example.com\n  DocumentRoot /var/www/shop/pub\n</VirtualHost>\n"
		wpRoot   = "RewriteEngine On\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n"
	)
	nginx := func(body string) []string {
		return []string{"/etc/nginx/nginx.conf", "http {\n  server {\n  listen 80;\n  server_name blog.example.com;\n  root /var/www/wp;\n  " + body + "}\n}\n",
			"/etc/nginx/snippets/fastcgi-php.conf", snippet, "/etc/nginx/fastcgi.conf", "fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;\n"}
	}
	apache := func(site, htaccess, text string) []string {
		return []string{"/etc/apache2/apache2.conf", fpm + perms + site, htaccess, text}
	}
	const refused = "http://blog.example.com/wp-content/uploads"
	for name, c := range map[string]struct {
		kind, dir string
		files     []string
		want      string
	}{
		"Magento with its own settings": {"nginx", media, []string{"/etc/nginx/nginx.conf",
			"http {\n  upstream fastcgi_backend {\n    server unix:/run/php/php-fpm.sock;\n  }\n  server {\n  listen 80;\n  server_name shop.example.com;\n  set $MAGE_ROOT /var/www/shop;\n  include /var/www/shop/nginx.conf.sample;\n  }\n}\n",
			"/var/www/shop/nginx.conf.sample", magentoNginx}, ""},
		"Magento with PHP for every script": {"nginx", media, []string{"/etc/nginx/nginx.conf",
			"http {\n  server {\n  listen 80;\n  server_name shop.example.com;\n  set $MAGE_ROOT /var/www/shop;\n  root $MAGE_ROOT/pub;\n  location ~ \\.php$ {\n    fastcgi_pass fastcgi_backend;\n    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n  }\n  }\n}\n"},
			"http://shop.example.com/media"},
		"var of Magento, outside of the website": {"nginx", "/var/www/shop/var", nginx("root /var/www/shop/pub;\n  " + php), ""},
		"WordPress":                              {"nginx", wp, nginx("location / {\n    try_files $uri $uri/ /index.php?$args;\n  }\n  " + php), refused},
		"refused first":                          {"nginx", wp, nginx("location ~* /(?:uploads|files)/.*\\.php$ {\n    deny all;\n  }\n  " + php), ""},
		"refused too late":                       {"nginx", wp, nginx(php + "  location ~* /(?:uploads|files)/.*\\.php$ {\n    deny all;\n  }\n"), refused},
		"a block for the uploads":                {"nginx", wp, nginx("location ^~ /wp-content/uploads/ {\n  }\n  " + php), ""},
		"refused on a condition":                 {"nginx", wp, nginx("if ($no_scripts) {\n    return 403;\n  }\n  " + php), ""},
		"PHP off in a block":                     {"nginx", wp, nginx("location ~ ^/wp-content/uploads/.*\\.php$ {\n    fastcgi_param PHP_ADMIN_VALUE \"engine=off\";\n    include fastcgi.conf;\n    fastcgi_pass 127.0.0.1:9000;\n  }\n  " + php), ""},
		"another program":                        {"nginx", wp, nginx("location ~ \\.php$ {\n    proxy_pass http://127.0.0.1:8080;\n  }\n"), ""},
		"one script for all":                     {"nginx", wp, nginx("location ~ \\.php$ {\n    fastcgi_param SCRIPT_FILENAME /var/www/wp/index.php;\n    fastcgi_pass 127.0.0.1:9000;\n  }\n"), ""},
		"WordPress on Apache":                    {"apache", wp, apache(wpApache, "/var/www/wp/.htaccess", wpRoot), refused},
		"refused in .htaccess":                   {"apache", wp, apache(wpApache, wp+"/.htaccess", "<FilesMatch \"\\.(php|phtml)$\">\n  Require all denied\n</FilesMatch>\n"), ""},
		"refused by a rewrite":                   {"apache", wp, apache(wpApache, "/var/www/wp/.htaccess", "RewriteEngine On\nRewriteRule ^wp-content/uploads/.*\\.php$ - [F]\n"+wpRoot), ""},
		"PHP off for a directory":                {"apache", wp, apache(wpApache, wp+"/.htaccess", "php_flag engine off\n"), ""},
		"handler taken away":                     {"apache", wp, apache(wpApache, wp+"/.htaccess", "RemoveHandler .php .phtml\n"), ""},
		"without PHP":                            {"apache", wp, []string{"/etc/apache2/apache2.conf", perms + wpApache}, ""},
		"Magento on Apache":                      {"apache", media, apache(mage, "/var/www/shop/pub/media/.htaccess", "Options -Indexes\n<IfModule mod_php.c>\nphp_flag engine 0\n</IfModule>\nAddHandler cgi-script .php .pl .py .jsp .asp .htm .shtml .sh .cgi\nOptions -ExecCGI\n<FilesMatch \".+\\.(ph(p[3457]?|t|tml)|[aj]sp|p[ly]|sh|cgi|shtml?|html?)$\">\nSetHandler default-handler\n</FilesMatch>\n"), ""},
		"Magento without its file":               {"apache", media, apache(mage, "/var/www/shop/pub/.htaccess", "Options +FollowSymLinks\n"), "http://shop.example.com/media"},
		"images of PrestaShop":                   {"apache", wp, apache(wpApache, wp+"/.htaccess", "<IfModule mod_authz_core.c>\n    Require all denied\n    <Files ~ \"(?i)^.*\\.(jpg|jpeg|gif|png)$\">\n        Require all granted\n    </Files>\n</IfModule>\n"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := Parse(reduced(t, c.kind, c.files...) + "upload|" + c.dir + "|a shop\n")[0]
			if len(s.Uploads) != 1 || s.Unread() != "" {
				t.Fatalf("uploads %v, unread %q", s.Uploads, s.Unread())
			}
			sites := s.Runs(c.dir)
			var got []string
			for _, site := range sites {
				got = append(got, site.URL(""))
			}
			if strings.Join(got, " ") != c.want {
				t.Fatalf("scripts run at %q, want %q", got, c.want)
			}
			if c.want == "" {
				return
			}
			// The line that KYUU names ends it.
			rule := sites[0].RefuseScripts()
			file, at := c.files[1], ""
			for i, l := range strings.SplitAfter(file, "\n") {
				if at += l; i+1 == sites[0].Line {
					at += rule + "\n"
				}
			}
			c.files[1] = at
			if got := Parse(reduced(t, c.kind, c.files...))[0].Runs(c.dir); rule == "" || len(got) != 0 {
				t.Errorf("%q in line %d of %s: scripts run at %v", rule, sites[0].Line, path.Base(sites[0].File), got)
			}
		})
	}
}
