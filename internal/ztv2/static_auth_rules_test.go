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

		"Caddy asks for a certificate":      {"Caddyfile", "grafana.example.com {\n\ttls {\n\t\tclient_auth {\n\t\t\ttrust_pool file ca.pem\n\t\t}\n\t}\n\treverse_proxy grafana:3000\n}\n", nil},
		"Caddy refuses strangers":           {"Caddyfile", "grafana.example.com {\n\t@strangers not remote_ip 10.0.0.0/8\n\tabort @strangers\n\treverse_proxy grafana:3000\n}\n", nil},
		"Caddy refuses strangers on a path": {"Caddyfile", "example.com {\n\t@strangers {\n\t\tpath /admin/*\n\t\tnot remote_ip 10.0.0.0/8\n\t}\n\trespond @strangers 403\n\thandle /admin/* {\n\t\treverse_proxy app:3000\n\t}\n\thandle /metrics {\n\t\treverse_proxy app:3000\n\t}\n}\n", []string{route + " Caddyfile:11"}},
		"Caddy refuses some strangers":      {"Caddyfile", "grafana.example.com {\n\t@strangers {\n\t\tnot remote_ip 10.0.0.0/8\n\t\tmethod POST\n\t}\n\tabort @strangers\n\treverse_proxy grafana:3000\n}\n", []string{route + " Caddyfile:7"}},
		"Caddy, matcher of another site":    {"Caddyfile", "a.example.com {\n\t@in remote_ip 10.0.0.0/8\n\thandle @in {\n\t\treverse_proxy grafana:3000\n\t}\n}\ngrafana.example.com {\n\t@in path /x\n\thandle @in {\n\t\treverse_proxy grafana:3000\n\t}\n}\n", []string{route + " Caddyfile:10"}},
		"Caddy lets the office in":          {"Caddyfile", "grafana.example.com {\n\t@office remote_ip 10.0.0.0/8\n\thandle @office {\n\t\treverse_proxy grafana:3000\n\t}\n}\n", nil},
		"Caddy imports a login":             {"Caddyfile", "grafana.example.com {\n\timport /etc/caddy/authelia.caddy\n\treverse_proxy grafana:3000\n}\n", nil},
		"Caddy leads to a login proxy":      {"Caddyfile", "grafana.example.com {\n\treverse_proxy oauth2-proxy:4180\n}\n", nil},
		"login page of an admin area":       {"Caddyfile", "example.com {\n\thandle /admin/login {\n\t\treverse_proxy app:3000\n\t}\n\thandle /admin/static/* {\n\t\treverse_proxy app:3000\n\t}\n\thandle /internal/healthz {\n\t\treverse_proxy app:3000\n\t}\n\thandle /admin/users {\n\t\treverse_proxy app:3000\n\t}\n}\n", []string{route + " Caddyfile:12"}},
		"program that writes a Caddyfile":   {"caddy.go", "const site = `grafana.example.com {\n\treverse_proxy grafana:3000\n}`\n", nil},

		"nginx asks for a certificate":  {"nginx.conf", "server {\n  ssl_verify_client on;\n  location /metrics {\n    proxy_pass http://127.0.0.1:9100;\n  }\n}\n", nil},
		"nginx limits every site":       {"nginx.conf", "http {\n  limit_req_zone $binary_remote_addr zone=all:10m rate=5r/s;\n  limit_req zone=all burst=10;\n  server {\n    location /api/ {\n      proxy_pass http://127.0.0.1:3000;\n    }\n  }\n}\n", nil},
		"nginx has a zone and no limit": {"nginx.conf", "http {\n  limit_req_zone $binary_remote_addr zone=all:10m rate=5r/s;\n  server {\n    location /api/ {\n      proxy_pass http://127.0.0.1:3000;\n    }\n  }\n}\n", []string{limit + " nginx.conf:4"}},

		"Traefik with a chain":         {"traefik.yml", "http:\n  middlewares:\n    default:\n      chain:\n        middlewares: [headers, gate]\n    gate:\n      basicAuth: {users: [a]}\n  routers:\n    ops:\n      rule: Host(`grafana.example.com`)\n      middlewares: [default]\n      service: grafana\n", nil},
		"Traefik sends on to HTTPS":    {"traefik.yml", "http:\n  routers:\n    ops:\n      rule: Host(`grafana.example.com`)\n      entryPoints: [web]\n      middlewares: [redirect-to-https]\n      service: grafana\n", nil},
		"Traefik on HTTPS, redirect":   {"traefik.yml", "http:\n  routers:\n    ops:\n      rule: Host(`grafana.example.com`)\n      entryPoints: [websecure]\n      middlewares: [redirect-to-https]\n      service: grafana\n", []string{route + " traefik.yml:4"}},
		"Ingress for some addresses":   {"ingress.yaml", "kind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/whitelist-source-range: 10.0.0.0/8\nspec:\n  rules:\n    - host: grafana.example.com\n      http:\n        paths:\n          - path: /\n            backend: {service: {name: grafana}}\n", nil},
		"Ingress for all addresses":    {"ingress.yaml", "kind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/whitelist-source-range: 0.0.0.0/0\nspec:\n  rules:\n    - host: grafana.example.com\n      http:\n        paths:\n          - path: /\n            backend: {service: {name: grafana}}\n", []string{route + " ingress.yaml:3"}},
		"Ingress of a private network": {"ingress.yaml", "kind: Ingress\nmetadata:\n  annotations: {}\nspec:\n  ingressClassName: nginx-internal\n  rules:\n    - host: x.example.com\n      http:\n        paths:\n          - path: /api\n            backend: {service: {name: api}}\n", nil},

		"no options, several lines":        {"a.js", "const t = jwt.sign(\n\t{ sub },\n\tkey,\n);\n", []string{expiry + " a.js:1"}},
		"options, several lines":           {"a.js", "const t = jwt.sign(\n\t{ sub },\n\tkey,\n\toptions,\n);\n", nil},
		"options without an end":           {"a.js", "const t = jwt.sign({ sub }, key, { algorithm: 'HS256' });\n", []string{expiry + " a.js:1"}},
		"claims with others in them":       {"a.js", "const t = jwt.sign({ ...claims, sub }, key);\n", nil},
		"claims from a call":               {"a.js", "const t = jwt.sign(claimsOf(user), key);\n", nil},
		"end by its name":                  {"a.js", "const exp = now + 3600;\nconst t = jwt.sign({ sub, exp }, key);\n", nil},
		"end in a comment alone":           {"a.js", "// TODO: exp\nconst t = jwt.sign({ sub }, key);\n", []string{expiry + " a.js:2"}},
		"signing in a comment":             {"a.js", "// const t = jwt.sign({ sub }, key);\n", nil},
		"jwt of a framework":               {"a.js", "const t = fastify.jwt.sign({ sub });\n", nil},
		"end checked":                      {"a.js", "jwt.verify(t, key, { ignoreExpiration: false, complete: true });\n", nil},
		"end not checked":                  {"a.js", "jwt.verify(t, key, { ignoreExpiration: true });\n", []string{expiry + " a.js:1"}},
		"Python checks the end":            {"a.py", "jwt.decode(t, key, options={\"verify_exp\": True, \"verify_aud\": False})\n", nil},
		"claims in Python by name":         {"a.py", "return jwt.encode(dict(sub=user, exp=end), key)\n", nil},
		"session until the browser closes": {".env", "SESSION_MAX_AGE=0\n", nil},
		"end of an invitation":             {"a.yaml", "invite:\n  expiresIn: never\n", nil},
		"plugin that calls an API":         {"a.go", "func f() { plugin.Open(\"x\"); get(\"/api/v1/x\") }\n", nil},
		"API in Go":                        {"a.go", "http.HandleFunc(\"/api/v1/x\", f)\n", []string{limit + " a.go:1"}},
		"API in Go, a word like limit":     {"a.go", "http.Handle(\"/api/v1/x\", split(delimiter)) // TODO: rate limit\n", []string{limit + " a.go:1"}},
		"API in Go with a limit":           {"a.go", "http.Handle(\"/api/v1/x\", throttle(f))\n", nil},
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
		{"proc/1/nginx.conf", route}, {"srv/shop/login.go", sign}, {"srv/shop/login_test.go", sign}, {"srv/shop/testdata/login.go", sign},
		{"etc/nginx/nginx.conf.default", route}, {"etc/nginx/conf.d/example.conf", route}, {"etc/nginx/nginx.conf.example", route}, {"etc/nginx/sites-available/old.conf", route}, {"etc/nginx/sites-enabled/README", ""},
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
	want := []string{RuleZT05MissingTokenExpiry + " HIGH " + dir + "/srv/shop/login.go:1", RuleZT05UnauthAdminRoute + " HIGH " + dir + "/etc/nginx/conf.d/example.conf:1",
		RuleZT05UnauthAdminRoute + " HIGH " + dir + "/etc/nginx/nginx.conf:1"}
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
		"name of Tailscale":               {record("grafana.example.com", "CNAME", "box.tail1234.ts.net", false), false},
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
