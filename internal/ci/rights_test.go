package ci

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The gate goes by the rule of the audit of a server: what lets a container take over its host. What it reads there, and
// the network it shares, does not.
func TestRightsOfContainersInARepository(t *testing.T) {
	compose := func(service string) string { return "services:\n  app:\n    image: example.com/app:1\n" + service }
	pod := func(spec, container string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: shop}\nspec:\n  template:\n    spec:\n" + spec +
			"      containers:\n        - name: app\n          image: example.com/app:1\n" + container
	}
	const disk = "      volumes:\n        - {name: node, hostPath: {path: /etc}}\n"
	for name, tc := range map[string]struct {
		file, manifest string
		want           string // rule, severity and line
		says           string
	}{
		"clock, metrics, data and a VPN": {"compose.yaml", compose("    cap_add: [NET_ADMIN]\n    volumes: [/etc/localtime:/etc/localtime:ro, /proc:/host/proc:ro, /home/me/app:/data]\n"), "", ""},
		"settings of the host": {"compose.yaml", compose("    volumes:\n      - /etc/localtime:/etc/localtime:ro\n      - /etc:/host/etc\n"),
			"ci.container_sensitive_mount HIGH 6", "In compose.yaml, mount these read-only in app, or take them out: /etc"},
		"whole disk": {"compose.yaml", compose("    volumes: [\"/:/host\"]\n"),
			"ci.container_sensitive_mount HIGH 4", "In compose.yaml, take this out of app: volumes: /:…"},
		"socket": {"compose.yaml", compose("    volumes: [/run/podman/podman.sock:/run/podman/podman.sock:ro]\n"),
			"ci.container_docker_sock CRITICAL 4", "app controls Docker through /run/podman/podman.sock"},
		"capability": {"compose.yaml", compose("    cap_add:\n      - NET_ADMIN\n      - SYS_ADMIN\n"),
			"ci.container_dangerous_cap HIGH 6", "In compose.yaml, take this out of app: cap_add: SYS_ADMIN"},
		"capability without root": {"compose.yaml", compose("    user: \"1000\"\n    cap_add: [SYS_ADMIN]\n"), "", ""},
		"full rights": {"compose.yaml", compose("    privileged: true\n"),
			"ci.container_privileged CRITICAL 4", "In compose.yaml, take this out of app: privileged: true If its program needs a device or a capability, give it only that one."},

		"a program that runs containers":  {"compose.yaml", "services:\n  runner:\n    image: docker:28-dind\n    privileged: true\n    volumes: [/var/run/docker.sock:/var/run/docker.sock]\n", "", ""},
		"pod that sets up its node first": {"shop.yaml", strings.Replace(pod("", ""), "      containers:", "      initContainers:\n        - {name: sysctl, image: example.com/sysctl:1, securityContext: {privileged: true}}\n      containers:", 1), "", ""},
		"pod with the keys of the cluster": {"shop.yaml", pod(strings.Replace(disk, "/etc", "/etc/rancher/k3s", 1), "          volumeMounts: [{name: node, mountPath: /k3s, readOnly: true}]\n"),
			"ci.container_sensitive_mount HIGH 8", "In shop.yaml, take this out of shop:app: hostPath: /etc/rancher/k3s"},
		"pod in the network of the node": {"shop.yaml", pod("      hostNetwork: true\n"+disk, "          volumeMounts: [{name: node, mountPath: /host/etc, readOnly: true}]\n"), "", ""},
		"pod with a clock":               {"shop.yaml", pod(disk, "          volumeMounts: [{name: node, mountPath: /etc/localtime, subPath: localtime}]\n"), "", ""},
		"pod with a volume it leaves":    {"shop.yaml", pod(disk, ""), "", ""},
		"pod with settings of the node": {"shop.yaml", pod(disk, "          volumeMounts: [{name: node, mountPath: /host/etc}]\n"),
			"ci.container_sensitive_mount HIGH 8", "In shop.yaml, mount these read-only in shop:app, or take them out: /etc"},
		"pod with a capability": {"shop.yaml", pod("", "          securityContext: {capabilities: {add: [CAP_SYS_ADMIN]}}\n"),
			"ci.container_dangerous_cap HIGH 10", "In shop.yaml, take this out of shop:app: capabilities.add: SYS_ADMIN"},
		"network plugin of a cluster": {"cni.yaml", strings.Replace(pod("      hostPID: true\n"+strings.Replace(disk, "/etc", "/etc/cni/net.d", 1),
			"          securityContext: {privileged: true}\n          volumeMounts: [{name: node, mountPath: /host/cni}]\n"), "Deployment", "DaemonSet", 1), "", ""},
		"pod that measures the node": {"shop.yaml", strings.Replace(pod("      hostPID: true\n", ""), "example.com/app:1", "quay.io/prometheus/node-exporter:v1.9.1", 1), "", ""},
		"pod that sees the programs of the node": {"shop.yaml", pod("      hostPID: true\n", ""),
			"ci.k8s_host_namespace LOW 7", "In shop.yaml, take this out of shop: hostPID: true"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeRepoFile(t, root, tc.file, tc.manifest)
			opts := DefaultGateOptions(root)
			opts.FailOnRootContainer = false
			res, report := evaluate(t, opts)
			var got []string
			for _, f := range res.Findings {
				got = append(got, fmt.Sprint(f.RuleID, " ", f.Severity, " ", f.Evidence["line"]))
				var said []string
				for _, n := range f.Remediation.Before {
					said = append(said, n.Text)
					if n.Code == "" {
						t.Errorf("a note without translation: %s", n.Text)
					}
				}
				if text := strings.Join(said, " "); !strings.Contains(text, tc.says) || len(f.Remediation.Commands) > 0 {
					t.Errorf("plan %q %q, want %q", text, f.Remediation.Commands, tc.says)
				}
			}
			if strings.Join(got, ", ") != tc.want {
				t.Errorf("findings %q, want %q\n%s", got, tc.want, report)
			}
		})
	}
}

// Who a program runs as stands in the file, in the image, or in the stage that a Dockerfile starts from.
func TestContainersThatRunAsRoot(t *testing.T) {
	pod := func(spec string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: shop}\nspec:\n" + spec + "  containers: [{name: app, image: redis}]\n"
	}
	for name, tc := range map[string]struct{ file, content, want string }{
		"an image of a database":       {"compose.yaml", "services:\n  db:\n    image: mysql\n", ""},
		"an image without root":        {"compose.yaml", "services:\n  web:\n    image: docker.io/bitnami/nginx:1.29\n", ""},
		"an image that nobody knows":   {"compose.yaml", "services:\n  web:\n    image: example.com/web:1\n", "Container web allows root execution · compose.yaml"},
		"root in Compose":              {"compose.yaml", "services:\n  web:\n    build: .\n    user: root\n", "Container web runs as root · compose.yaml"},
		"an image built here":          {"compose.yaml", "services:\n  web:\n    build: .\n    image: example.com/web:1\n", ""},
		"the user of an earlier stage": {"Dockerfile", "FROM node:22 AS base\nUSER node\nFROM base AS deps\nRUN npm ci\nFROM base\nCMD [\"node\", \"app.js\"]\n", ""},
		"root in an earlier stage":     {"Dockerfile", "FROM node:22 AS base\nUSER root\nFROM base\n", "Dockerfile runs as USER root · Dockerfile"},
		"a stage that is only copied":  {"Dockerfile", "FROM node:22 AS build\nUSER node\nFROM node:22\nCOPY --from=build /app /app\n", "Dockerfile missing non-root USER · Dockerfile"},
		"a base in a variable":         {"Dockerfile", "ARG BASE=gcr.io/distroless/static-debian12:nonroot\nFROM ${BASE}\n", ""},
		"a container that sets up":     {"shop.yaml", pod("  initContainers: [{name: owner, image: busybox, securityContext: {runAsUser: 0}}]\n"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeRepoFile(t, root, tc.file, tc.content)
			res, _ := evaluate(t, DefaultGateOptions(root))
			var got []string
			for _, f := range res.Findings {
				got = append(got, f.Title)
			}
			if strings.Join(got, ", ") != tc.want {
				t.Errorf("found %q, want %q", got, tc.want)
			}
		})
	}
}

// Such a value is made when the script runs. A key that is written down stays one.
func TestKeyThatACommandMakes(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "setup.sh", strings.Join([]string{
		"LITELLM_MASTER_KEY=sk-$(openssl rand -hex 24)",
		`OPENAI_API_KEY="sk-${SUFFIX}"`,
		"DB_PASSWORD=shop-`openssl rand -hex 8`",
		"GROQ_API_KEY=gsk_" + strings.Repeat("a1B2", 8),
	}, "\n"))
	res, _ := evaluate(t, DefaultGateOptions(root))
	var keys []string
	for _, f := range res.Findings {
		keys = append(keys, f.Evidence["key_name"].(string))
	}
	if !slices.Equal(keys, []string{"GROQ_API_KEY"}) {
		t.Errorf("keys %q, want the one that is written down", keys)
	}
}

// A value that is written to be read opens nothing: a filler, a name, a key for browsers, or the password of a database
// that a pipeline throws away. Beside each stands one that does, and stays reported.
func TestValuesThatAreNoSecrets(t *testing.T) {
	x := strings.Repeat("x", 36)
	for file, tc := range map[string]struct {
		lines []string
		want  string // keys
	}{
		".env.example": {[]string{"DATABASE_URL=postgres://user:password@localhost:5432/shop", "JWT_SECRET=change-me-in-production", "OPENAI_API_KEY=sk-...",
			"STRIPE_SECRET_KEY=sk_test_" + x, "DB_PASSWORD=Tr0ub4dor", "REDIS_URL=redis://app:Tr0ub4dor@db.example.com/0"}, "DB_PASSWORD REDIS_URL"},
		"README.md": {[]string{"password: at least 12 characters", "GITHUB_TOKEN=ghp_" + x, "SLACK_BOT_TOKEN=xoxb-your-bot-token", "  password: process.env.DB_PASSWORD,",
			"-----BEGIN PRIVATE KEY-----", "...", "-----END PRIVATE KEY-----", "SLACK_BOT_TOKEN=xoxb-123456789012-a1b2c3d4e5f6", "ADMIN_PASSWORD=Tr0ub4dor"}, "SLACK_BOT_TOKEN ADMIN_PASSWORD"},
		".github/workflows/test.yml": {[]string{"jobs:", "  test:", "    services:", "      db:", "        image: postgres:17", "        env:", "          POSTGRES_PASSWORD: runner4shop",
			"    env:", "      DATABASE_URL: postgres://postgres:runner4shop@localhost:5432/test", "      STAGING_URL: postgres://postgres:runner4shop@db.example.com:5432/shop",
			"      DEPLOY_PASSWORD: Tr0ub4dor"}, "STAGING_URL DEPLOY_PASSWORD"},
		".gitlab-ci.yml": {[]string{"test:", "  services: ['mysql:8']", "  variables:", "    MYSQL_ROOT_PASSWORD: runner4shop", "    DEPLOY_PASSWORD: Tr0ub4dor"}, "DEPLOY_PASSWORD"},
		"web/.env.production": {[]string{"NEXT_PUBLIC_FIREBASE_API_KEY=AIzaSyA1b2C3d4E5f6", "VITE_MAPBOX_TOKEN=pk.eyJ1Ijoic2hvcCJ9.a1b2c3d4", "STRIPE_API_KEY=pk_live_a1b2c3d4e5f6a1b2c3d4",
			"PASSWORD_RESET_URL=https://example.com/reset", "VITE_GEMINI_API_KEY=AIzaSyA1b2C3d4E5f6", "HOOK_TOKEN=https://example.com/hooks/a1b2c3d4e5f6a1b2c3d4"}, "VITE_GEMINI_API_KEY HOOK_TOKEN"},
		"config.yaml": {[]string{"password: ENC[AES256_GCM,data:p673w==,type:str]", "db_password: !vault |", "adminPasswordKey: admin-password", "passwordSecretName: shop-db",
			"private_key: /etc/ssl/shop.pem", "kpasswd_server: 127.0.0.1:464",
			"smtp_password: changeme", "private_password: Tr0ub4dor"}, "smtp_password private_password"},
		"sealed.yaml":  {[]string{"kind: SealedSecret", "  password: AgBy3i4OJSWKPiTySYZZA9rO43cGDEq", "  admin_password: Tr0ub4dor"}, "admin_password"},
		"package.json": {[]string{`"scripts": {"x": "y",`, `"reset-password": "node reset.js"},`, `"generate-password": "^1.7.1",`, `"npm_password": "Tr0ub4dor"`}, "npm_password"},
		"db.js":        {[]string{"const password = process.env.DB_PASSWORD;", `const dbPassword = "Tr0ub4dor";`}, "dbPassword"},
		"login.vue":    {[]string{"  password: form.password.value,", `  api_token: "a1b2c3d4e5f6"`}, "api_token"},
		"main.tf":      {[]string{"password = random_password.db.result", `master_password = "Tr0ub4dor"`}, "master_password"},
		"names.py": {[]string{`RESET_PASSWORD = "reset_password"`, `API_KEY = "x-api-key"`, `ENV_PASSWORD = "SHOP_PASSWORD"`, `PEM = "-----BEGIN PRIVATE KEY-----"`, "# the end", "",
			"", "", "", ""}, ""},
		"settings.py":       {[]string{`DB_PASSWORD = "password"`, `JWT_SECRET_KEY = "jwt-secret-key"`}, "DB_PASSWORD JWT_SECRET_KEY"},
		"tests/conftest.py": {[]string{`PASSWORD = "password123"`, `DB_PASSWORD = "Tr0ub4dor"`}, "DB_PASSWORD"},
		"server.pem":        {[]string{"-----BEGIN PRIVATE KEY-----", strings.Repeat("a1B2", 16), "-----END PRIVATE KEY-----"}, "PRIVATE_KEY"},
	} {
		t.Run(file, func(t *testing.T) {
			root := t.TempDir()
			writeRepoFile(t, root, file, strings.Join(tc.lines, "\n"))
			opts := DefaultGateOptions(root)
			res, _ := evaluate(t, opts)
			lines := map[string]int{}
			var keys []string
			for _, f := range res.Findings {
				if key, ok := f.Evidence["key_name"].(string); ok {
					keys, lines[key] = append(keys, key), f.Evidence["line"].(int)
				}
			}
			slices.SortFunc(keys, func(a, b string) int { return lines[a] - lines[b] })
			if got := strings.Join(keys, " "); got != tc.want {
				t.Errorf("reported %q, want %q", got, tc.want)
			}
		})
	}
}
