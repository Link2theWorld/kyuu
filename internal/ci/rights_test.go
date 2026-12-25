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
