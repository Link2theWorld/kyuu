package cloudflare

import (
	"context"
	"errors"
	"testing"
)

// nginx ignores a limit of the http block where a site has its own, so KYUU has to see it however it is written.
func TestOwnLimitOfNginx(t *testing.T) {
	d := &LocalWAFDriver{backend: WAFBackendLocalNginx, cfg: LocalWAFConfig{SnippetDir: "/etc/nginx/kyuu"}}
	for config, want := range map[string]bool{
		"# configuration file /etc/nginx/nginx.conf:\nhttp {\n    limit_req zone=own burst=5;\n}":                                                          true,
		"# configuration file /etc/nginx/nginx.conf:\nserver { location / { limit_req zone=own; root /srv; } }":                                            true,
		"# configuration file /etc/nginx/nginx.conf:\nhttp {\n    # limit_req zone=own;\n    limit_req_zone $binary_remote_addr zone=own:1m rate=5r/s;\n}": false,
		"# configuration file /etc/nginx/nginx.conf:\nhttp {}\n# configuration file /etc/nginx/kyuu/kyuu-waf-lwaf_page_1.limit:\nlimit_req zone=kyuu;":     false,
	} {
		if d.ownLimit(config) != want {
			t.Errorf("not %v: %s", want, config)
		}
	}
}

// The page rule for Caddy uses the ID that Caddy gives a request, which an older one does not have.
func TestPageRuleNeedsANewCaddy(t *testing.T) {
	for version, want := range map[string]bool{"v2.4.6 h1:x=": false, "v2.6.2 h1:x=": true, "2.11.9": true} {
		d := &LocalWAFDriver{backend: WAFBackendLocalCaddy, cfg: LocalWAFConfig{ConfigPath: "/etc/caddy/Caddyfile"},
			runner: &recordingLocalWAFRunner{stub: func(_ string, args ...string) ([]byte, error) {
				if len(args) != 1 || args[0] != "version" {
					return nil, errors.New("unknown flag: --config")
				}
				return []byte(version), nil
			}}}
		if err := d.CheckCrowdRule(context.Background()); (err == nil) != want {
			t.Errorf("%s: %v", version, err)
		}
	}
}
