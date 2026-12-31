//go:build unix

package website

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/scripts"
)

// What a shop is, which libraries it has and what patches it got is in its files.
func TestProgramsOfWebsites(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const lock = "{\n    \"packages\": [\n        {\n            \"name\": \"magento/product-community-edition\",\n            \"version\": \"2.4.8-p5\",\n            \"require\": {\n                \"php\": \"~8.3.0\"\n            }\n        },\n" +
		"        {\n            \"name\": \"acme/own\",\n            \"version\": \"dev-main\"\n        }\n    ],\n    \"packages-dev\": [\n        {\n            \"name\": \"phpunit/phpunit\",\n            \"version\": \"9.5.0\"\n        }\n    ]\n}\n"
	for file, text := range map[string]string{
		"srv/m2/composer.lock": lock, "srv/m2/vendor/magento/framework/registration.php": "<?php", "srv/m2/pub/media/a.jpg": "",
		"srv/m2/vendor/magento/module-email/Model/AbstractTemplate.php": "<?php\n    public function setTemplateStyles($value)\n",
		"srv/m2/vendor/magento/module-store/etc/config.xml":             "<config/>\n",
		"srv/wp/wp-includes/version.php":                                "<?php", "srv/wp/wp-content/uploads/a.jpg": "",
		"srv/wp/wp-content/plugins/woocommerce/woocommerce.php": "<?php\n/**\n * Plugin Name: WooCommerce\n * Version: 9.4.2\n * Requires PHP: 7.4\n */\n",
		"srv/ps/config/defines.inc.php":                         "<?php", "srv/ps/app/AppKernel.php": "<?php\n    const VERSION = '1.7.8.11';\n    const MAJOR_VERSION = 17;\n",
		"srv/plain/index.html": "",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	cmd := shtest.Command(t.Context(), t, "/bin/sh", definitions+`
		web_programs "$ROOT" nginx "$SETTINGS"`)
	cmd.Env = append(os.Environ(), "ROOT="+root, "SETTINGS=1\tset\t$MAGE_ROOT\t/srv/m2\n2\troot\t$MAGE_ROOT/pub\n3\troot\t/srv/wp\n4\troot\t/srv/ps\n5\troot\t/srv/plain\n6\troot\t$other/x\n7\troot\t/srv/gone")
	out, err := cmd.CombinedOutput()
	want := `package|woocommerce/woocommerce|9.4.2|/srv/wp/wp-content/plugins/woocommerce/woocommerce.php
upload|/srv/wp/wp-content/uploads|WordPress
package|prestashop/prestashop|1.7.8.11|/srv/ps/app/AppKernel.php
package|magento/product-community-edition|2.4.8-p5|/srv/m2/composer.lock
patched|CVE-2026-75650|/srv/m2
upload|/srv/m2/pub/media|Magento
`
	if err != nil || string(out) != want {
		t.Errorf("%v, got\n%s\nwant\n%s", err, out, want)
	}
}

// The account that owns the settings of a container decides what the collector finds there, also while it reads them.
func TestWebServerInAContainer(t *testing.T) {
	const site = "server {\n  listen 443 ssl;\n  ssl_certificate /c/shop.pem;\n  location / {\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n"
	for name, c := range map[string]struct {
		before    string // commands between the two sections. BOX is the root directory of the container.
		want, not []string
	}{
		"a link to a directory": {"", []string{"link|/etc/nginx/conf.d|/data/conf", "conf|/etc/nginx/conf.d/shop.conf\nsum|", "\tproxy_pass\thttp://127.0.0.1:9000", "cert|/c/shop.pem|shop.example.com"}, []string{"unread|", "8000"}},
		"a file that is a link by now": {"mv BOX/data/conf/shop.conf BOX/x; ln -s /x BOX/data/conf/shop.conf",
			[]string{"unread|the settings of nginx in /etc/nginx/nginx.conf|/etc/nginx/conf.d/shop.conf has changed"}, []string{"9000"}},
		"a pipe by now":           {"mv BOX/data/conf/shop.conf BOX/x; mkfifo BOX/data/conf/shop.conf", []string{"|/etc/nginx/conf.d/shop.conf has changed"}, []string{"9000"}},
		"a certificate is a pipe": {"mv BOX/c/shop.pem BOX/x; mkfifo BOX/c/shop.pem", []string{"9000"}, []string{"cert|", "unread|"}},
		"the time is up":          {"web_read() { echo 99.01 1 > $ROOT/uptime; }", []string{"unread|the settings of nginx in /etc/nginx/nginx.conf|reading stopped after 15 seconds"}, []string{"shop.conf"}},
		"the container is gone":   {"mv $ROOT/500 $ROOT/gone", []string{"unread|the settings of nginx in /etc/nginx/nginx.conf|it does not run any more"}, []string{"\nconf|"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(root, "outside")
			for file, text := range map[string]string{
				"uptime": "50.12 80.20\n", "1/comm": "init\n", "500/comm": "nginx\n", "500/cmdline": "nginx\x00", "500/status": "PPid:\t1\nUid:\t0\t0\t0\t0\n",
				"500/cgroup":              "0::/docker/ed0f46e942521230da5e911ef944e78660b9f64d36b7f8d23427d2591a188371\n",
				"500/root/usr/sbin/nginx": "", "500/root/c/shop.pem": "", "500/root/etc/nginx/nginx.conf": "http {\n  include conf.d/*.conf;\n}\n",
				"500/root/data/conf/shop.conf": site, "outside/shop.conf": strings.ReplaceAll(site, "9000", "8000"),
				"bin/docker": "#!/bin/sh\n", "bin/openssl": "#!/bin/sh\n[ -r \"$3\" ] && echo 'Subject: CN = shop.example.com'\n",
			} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, file), []byte(text), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			_ = os.MkdirAll(filepath.Join(root, "1/ns"), 0o755)
			_ = os.MkdirAll(filepath.Join(root, "500/ns"), 0o755)
			for from, to := range map[string]string{"1/ns/pid": "pid:[1]", "500/ns/pid": "pid:[2]", "500/exe": "/usr/sbin/nginx", "500/root/etc/nginx/conf.d": "/data/conf", "500/root/data/conf/other.conf": outside + "/shop.conf"} {
				if err := os.Symlink(to, filepath.Join(root, from)); err != nil {
					t.Fatal(err)
				}
			}
			definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := shtest.Command(ctx, t, "/bin/sh", strings.ReplaceAll(definitions, "/proc/", "$ROOT/")+`
				PATH=$ROOT/bin:$PATH
				is_root() { true; }
				cred_stat() { echo '755|0|0|0|0'; }
				websites=$(emit_websites "")
				`+strings.ReplaceAll(c.before, "BOX", "$ROOT/500/root")+`
				emit_web_servers "$websites"`)
			cmd.Env = []string{"ROOT=" + root}
			out, err := cmd.CombinedOutput()
			got := regexp.MustCompile(`(?m)^server.*\n`).ReplaceAllString(string(out), "")
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("%q is missing in\n%s", w, got)
				}
			}
			for _, w := range c.not {
				if strings.Contains(got, w) {
					t.Errorf("%q is in\n%s", w, got)
				}
			}
		})
	}
}
