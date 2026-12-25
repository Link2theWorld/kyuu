package ztv2

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// staticFindings returns the rule, the severity, the file and the line of what the rules report about files.
func staticFindings(t *testing.T, facts []core.Fact) []string {
	t.Helper()
	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	out := []string{}
	for _, r := range DefaultRules() {
		found, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			if strings.HasPrefix(f.RuleID, "zt05.") {
				out = append(out, fmt.Sprintf("%s %s %v:%v", f.RuleID, f.Severity, f.Evidence["config_path"], f.Evidence["line"]))
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestWhichRoutesAndTokensAreReported(t *testing.T) {
	const route, limit, expiry = RuleZT05UnauthAdminRoute + " HIGH", RuleZT05MissingRateLimit + " MEDIUM", RuleZT05MissingTokenExpiry + " HIGH"
	for name, tc := range map[string]struct {
		file, content string
		want          []string
	}{
		"Caddy": {"Caddyfile", "# comment\ngrafana.example.com {\n\treverse_proxy grafana:3000\n}\n", []string{route + " Caddyfile:3"}},
		// The way Authelia and others describe it.
		"Caddy with a snippet that asks": {"Caddyfile", "(auth) {\n\tforward_auth authelia:9091 {\n\t\turi /api/authz/forward-auth\n\t}\n}\ngrafana.example.com {\n\timport auth\n\treverse_proxy grafana:3000\n}\n", nil},
		"Caddy with another snippet":     {"Caddyfile", "(headers) {\n\theader -Server\n}\ngrafana.example.com {\n\timport headers\n\treverse_proxy grafana:3000\n}\n", []string{route + " Caddyfile:6"}},
		// Caddy runs its directives in an order of its own.
		"Caddy asks further down": {"Caddyfile", "grafana.example.com {\n\treverse_proxy grafana:3000\n\tbasic_auth {\n\t\tann HASH\n\t}\n}\n", nil},
		"Caddy at a private address": {"Caddyfile", ":80 {\n\tbind 100.64.0.5\n\thandle /metrics {\n\t\treverse_proxy node:9100\n\t}\n}\n",
			[]string{RuleZT05UnauthAdminRoute + " MEDIUM Caddyfile:4"}},
		// Caddy can only limit requests with a plugin.
		"Caddy in the middle of an edit": {"Caddyfile", ", grafana.example.com {\n\treverse_proxy grafana:3000\n}\n, {\n}\n", []string{route + " Caddyfile:2"}},
		"API behind Caddy":               {"Caddyfile", "example.com {\n\thandle /api/* {\n\t\treverse_proxy api:3000\n\t}\n}\n", nil},

		"nginx":                           {"nginx.conf", "server {\n  server_name example.com;\n  location /metrics {\n    proxy_pass http://127.0.0.1:9100;\n  }\n}\n", []string{route + " nginx.conf:3"}},
		"nginx, API":                      {"nginx.conf", "server {\n  location / {\n    root /var/www;\n  }\n  location /api/ {\n    proxy_pass http://127.0.0.1:3000;\n  }\n}\n", []string{limit + " nginx.conf:5"}},
		"nginx, API at a private address": {"nginx.conf", "server {\n  listen 10.0.0.5:80;\n  location /api/ {\n    proxy_pass http://127.0.0.1:3000;\n  }\n}\n", nil},
		"nginx includes a login":          {"nginx.conf", "server {\n  location /metrics {\n    include snippets/authelia-authrequest.conf;\n    proxy_pass http://127.0.0.1:9100;\n  }\n}\n", nil},
		"nginx refuses all":               {"nginx.conf", "server {\n  location /metrics {\n    deny all;\n    proxy_pass http://127.0.0.1:9100;\n  }\n}\n", nil},
		"nginx refuses strangers in place of a login": {"nginx.conf", "server {\n  auth_basic x;\n  location /metrics {\n    auth_basic off;\n    allow 10.0.0.0/8;\n    deny all;\n    proxy_pass http://127.0.0.1:9100;\n  }\n}\n", nil},

		"Traefik": {"traefik.yml", "http:\n  routers:\n    ops:\n      rule: Host(`grafana.example.com`)\n      service: grafana\n", []string{route + " traefik.yml:4"}},
		"Ingress": {"ingress.yaml", "kind: Service\n---\nkind: Ingress\nmetadata:\n  name: x\nspec:\n  rules:\n    - host: grafana.example.com\n      http:\n        paths:\n          - path: /\n            backend: {service: {name: grafana, port: {number: 3000}}}\n", []string{route + " ingress.yaml:5"}},

		"no end in a setting":         {"app.env.yaml", "a: 1\nJWT_TTL: never\n", []string{expiry + " app.env.yaml:2"}},
		"claims above the call":       {"a.go", "claims := jwt.MapClaims{\n\t\"sub\": id,\n\t\"exp\": end,\n}\n_ = jwt.NewWithClaims(m, claims)\n", nil},
		"payload above the call":      {"a.js", "const payload = { sub, exp: end };\nconst t = jwt.sign(payload, key);\n", nil},
		"options in a variable":       {"a.js", "const t = jwt.sign({ sub }, key, options);\n", nil},
		"claims of another function":  {"a.go", "func sign(claims jwt.Claims) {\n\t_ = jwt.NewWithClaims(m, claims)\n}\n", nil},
		"payload of another function": {"a.js", "function sign(payload) {\n\treturn jwt.sign(payload, key);\n}\n", nil},
		"claims without an end":       {"a.py", "claims = {\"sub\": user}\nreturn jwt.encode(claims, key)\n", []string{expiry + " a.py:2"}},
		"no options":                  {"a.js", "const t = jwt.sign({ sub }, key);\n", []string{expiry + " a.js:1"}},
	} {
		facts, err := NewStaticAuthCollector(StaticAuthCollectorConfig{Files: map[string]string{tc.file: tc.content}}).Collect(context.Background(), core.TargetConfig{ID: "app"})
		if err != nil {
			t.Fatal(err)
		}
		if got := staticFindings(t, facts); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// What the packages of the system and the images of containers bring along is not in the hands of the owner, and a test
// signs what it needs.
func TestStaticAuthReadsWhatTheOwnerWrote(t *testing.T) {
	root := t.TempDir()
	const route = "server { location /metrics { proxy_pass http://127.0.0.1:%d; } }"
	const sign = "_ = jwt.NewWithClaims(m, jwt.MapClaims{\"sub\": %d})"
	for i, file := range []struct{ name, content string }{
		{"etc/nginx/nginx.conf", route}, {"usr/share/doc/nginx.conf", route}, {"var/lib/docker/overlay2/x/diff/etc/nginx.conf", route},
		{"proc/1/nginx.conf", route}, {"srv/shop/login.go", sign}, {"srv/shop/login_test.go", sign},
	} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(file.name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, file.name), []byte(fmt.Sprintf(file.content, 9100+i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	facts, err := NewStaticAuthCollector(StaticAuthCollectorConfig{}).Collect(context.Background(), core.TargetConfig{ID: "app", LocalRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.ToSlash(root)
	want := []string{RuleZT05MissingTokenExpiry + " HIGH " + dir + "/srv/shop/login.go:1", RuleZT05UnauthAdminRoute + " HIGH " + dir + "/etc/nginx/nginx.conf:1"}
	if got := staticFindings(t, facts); !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The facts are those of the collector for Cloudflare.
func TestWhichNamesLeadToManagement(t *testing.T) {
	record := func(name, kind, target string, proxied bool, more ...any) core.Fact {
		data := map[string]any{"zone_name": "example.com", "name": name, "record_type": kind, "target": target, "proxied": proxied}
		for i := 0; i+1 < len(more); i += 2 {
			data[more[i].(string)] = more[i+1]
		}
		return core.NewFact("cloudflare.exposure", "cloudflare", "cloudflare.dns_record", name+kind, data)
	}
	for name, tc := range map[string]struct {
		fact core.Fact
		want bool
	}{
		"web page":                        {record("grafana.example.com", "A", "203.0.113.5", true), true},
		"web page of one environment":     {record("grafana-prod.example.com", "A", "203.0.113.5", false), true},
		"behind Access":                   {record("grafana.example.com", "A", "203.0.113.5", true, "access_protected", true), false},
		"database":                        {record("db.example.com", "A", "203.0.113.5", false), true},
		"SSH":                             {record("ssh.example.com", "A", "203.0.113.5", false), true},
		"database behind the proxy":       {record("db.example.com", "A", "203.0.113.5", true), false},
		"private address":                 {record("db.example.com", "A", "10.0.0.5", false), false},
		"text record":                     {record("grafana.example.com", "TXT", "[TXT_OMITTED]", false), false},
		"proof of the name":               {record("_acme-challenge.grafana.example.com", "CNAME", "x.example.net", false), false},
		"letters that happen to be there": {record("crosshatch.example.com", "A", "203.0.113.5", false), false},
	} {
		cfg := core.DefaultConfig()
		found, err := evaluateCloudflareMgmtExposure(core.NewEvalContext([]core.Fact{tc.fact}, &cfg, time.Now()))
		if err != nil || (len(found) == 1) != tc.want {
			t.Errorf("%s: %d findings, %v", name, len(found), err)
		}
		// A name says nothing about whether the port is open.
		if len(found) == 1 && found[0].Severity != core.RiskHigh {
			t.Errorf("%s: %s", name, found[0].Severity)
		}
	}
}
