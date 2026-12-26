//go:build unix

package remediation_test

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/scripts"
)

// The scripts of the plans call docker. In these tests that is the test program, which knows "docker compose config".
func TestMain(m *testing.M) {
	if os.Getenv("KYUU_TEST_AS_COMPOSE") != "" {
		if err := composeConfig(os.Args[1:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// composeConfig prints what the Compose files in args say together, in the form of docker compose config.
func composeConfig(args []string, out io.Writer) error {
	var files []string
	vars := map[string]string{}
	for i, a := range args {
		switch {
		case a == "-f":
			files = append(files, args[i+1])
			if len(files) == 1 && !slices.Contains(args, "--env-file") {
				readVars(filepath.Join(filepath.Dir(files[0]), ".env"), vars)
			}
		case a == "--env-file":
			readVars(args[i+1], vars)
		}
	}
	for _, v := range os.Environ() {
		name, value, _ := strings.Cut(v, "=")
		vars[name] = value
	}
	project, err := readCompose(files, vars)
	if err != nil {
		return err
	}
	services := project["services"].(map[string]any)
	for name, service := range services {
		for _, profile := range profilesOf(service) {
			if args[len(args)-1] == "--profiles" {
				fmt.Fprintln(out, profile)
			} else if !slices.Contains(strings.Split(vars["COMPOSE_PROFILES"], ","), profile) {
				delete(services, name) // as if it was not in the file
			}
		}
	}
	if args[len(args)-1] == "--profiles" {
		return nil
	}
	enc := yaml.NewEncoder(out)
	enc.SetIndent(2)
	return enc.Encode(project)
}

func profilesOf(service any) []string {
	var out []string
	profiles, _ := service.(map[string]any)["profiles"].([]any)
	for _, p := range profiles {
		out = append(out, fmt.Sprint(p))
	}
	return out
}

func readVars(file string, vars map[string]string) {
	raw, _ := os.ReadFile(file)
	for _, m := range regexp.MustCompile(`(?m)^ *(?:export +)?([A-Za-z_][A-Za-z0-9_]*) *= *"?([^"#\n]*)`).FindAllStringSubmatch(string(raw), -1) {
		vars[m[1]] = strings.TrimSpace(m[2])
	}
}

// readCompose joins Compose files into one project the way that Compose does: maps and lists come together, and the
// last file decides about the rest.
func readCompose(files []string, vars map[string]string) (map[string]any, error) {
	services := map[string]any{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Services map[string]map[string]any `yaml:"services"`
		}
		var missing error
		text := regexp.MustCompile(`\$(\$|\{([A-Za-z0-9_]+)(:?[-?])?([^}]*)\}|([A-Za-z0-9_]+))`).ReplaceAllStringFunc(string(raw), func(s string) string {
			name := strings.Trim(s, "${}")
			name, rest, _ := strings.Cut(name, ":")
			name, more, _ := strings.Cut(name, "-")
			value, known := vars[name]
			switch {
			case s == "$$":
				return "$"
			case strings.HasPrefix(rest, "?") && value == "":
				missing = fmt.Errorf("required variable %s is missing a value", name)
			case !known || value == "" && rest != "":
				return cmp.Or(strings.TrimPrefix(rest, "-"), more)
			}
			return value
		})
		if missing != nil {
			return nil, missing
		}
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		for name, service := range doc.Services {
			if services[name] == nil {
				services[name] = map[string]any{}
			}
			if err := joinService(services[name].(map[string]any), service, filepath.Dir(files[0])); err != nil {
				return nil, fmt.Errorf("%s: services.%s.%w", file, name, err)
			}
		}
	}
	return map[string]any{"name": "shop", "services": services}, nil
}

func joinService(into, service map[string]any, dir string) error {
	for key, value := range service {
		switch key {
		case "environment":
			env, _ := into[key].(map[string]any)
			if env == nil {
				env = map[string]any{}
			}
			switch v := value.(type) {
			case []any:
				for _, entry := range v {
					name, set, _ := strings.Cut(fmt.Sprint(entry), "=")
					env[name] = set
				}
			case map[string]any:
				for name, set := range v {
					env[name] = fmt.Sprint(set)
				}
			default:
				return fmt.Errorf("%s must be a mapping", key)
			}
			into[key] = env
		case "cap_add", "devices", "ports", "volumes":
			list, ok := value.([]any)
			if !ok {
				return fmt.Errorf("%s must be a list", key)
			}
			have, _ := into[key].([]any)
			for _, entry := range list {
				if text, ok := entry.(string); ok && (key == "ports" || key == "volumes") {
					entry = longForm(key, text, dir)
				}
				if slices.ContainsFunc(have, func(e any) bool { return reflect.DeepEqual(e, entry) }) {
					return fmt.Errorf("%s: items are equal", key)
				}
				have = append(have, entry)
			}
			into[key] = have
		default:
			into[key] = value
		}
	}
	return nil
}

func longForm(key, entry, dir string) map[string]any {
	parts := strings.Split(entry, ":")
	if key == "volumes" {
		out := map[string]any{"type": "volume", "source": parts[0], "target": parts[1]}
		if strings.HasPrefix(parts[0], ".") {
			parts[0] = filepath.Join(dir, parts[0])
		}
		if strings.HasPrefix(parts[0], "/") {
			out["type"], out["source"] = "bind", filepath.Clean(parts[0])
		}
		if len(parts) > 2 && slices.Contains(strings.Split(parts[2], ","), "ro") {
			out["read_only"] = true
		}
		return out
	}
	target, proto, _ := strings.Cut(parts[len(parts)-1], "/")
	out := map[string]any{"mode": "ingress", "target": target, "published": parts[len(parts)-2], "protocol": cmp.Or(proto, "tcp")}
	if len(parts) > 2 {
		out["host_ip"] = strings.Join(parts[:len(parts)-2], ":")
	}
	return out
}

// project is a Compose project in a directory of its own.
type project struct {
	*testing.T
	dir   string
	files []string // in the order in which Compose reads them
}

// newProject writes files, given as pairs of name and content. All but .env are Compose files.
func newProject(t *testing.T, files ...string) *project {
	t.Helper()
	dir, err := os.MkdirTemp("", "kyuu") // the name of the test has characters that a path of a server does not have
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := &project{T: t, dir: dir}
	for i := 0; i < len(files); i += 2 {
		p.write(files[i], files[i+1])
		if files[i] != ".env" {
			p.files = append(p.files, filepath.Join(dir, files[i]))
		}
	}
	compose := "KYUU_TEST_AS_COMPOSE=1 exec " + os.Args[0]
	if docker := os.Getenv("KYUU_TEST_WITH_COMPOSE"); docker != "" {
		compose = "exec " + docker // the path of a real one
	}
	p.write("bin/docker", `#!/bin/sh
echo "docker $*" >>`+dir+`/calls
case " $* " in
	*" config "*) `+compose+` "$@" ;;
	*" exec "*) if [ -e `+dir+`/refuse ]; then exit 1; fi ;;
	*" ps "*) echo a1 ;;
	*" inspect "*) # it ends as soon as it has lost full rights
		if [ -e `+dir+`/fragile ] && grep -q "^# kyuu-\|# kyuu-.*: privileged" `+dir+`/*.yml; then echo "a1 1 1"; else echo "a1 0 0"; fi ;;
	*" logs "*) echo "Operation not permitted" ;;
esac
`)
	p.write("bin/sleep", "#!/bin/sh\n")
	p.write("bin/systemd-run", "#!/bin/sh\nshift 4\nexec \"$@\"\n")
	p.write("bin/sed", `#!/bin/sh
if [ "$(uname)" = Darwin ] && [ "$1 $2" = "-i --follow-symlinks" ]; then shift 2; set -- -i "" "$@"; fi
exec /usr/bin/sed "$@"
`)
	return p
}

// write writes a file of the project. The tools in bin are in front of those of the system.
func (p *project) write(name, text string) {
	p.Helper()
	file, mode := filepath.Join(p.dir, name), os.FileMode(0o644)
	if strings.HasPrefix(name, "bin/") {
		mode = 0o755
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		p.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), mode); err != nil {
		p.Fatal(err)
	}
}

func (p *project) read(name string) string {
	p.Helper()
	raw, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil && !os.IsNotExist(err) {
		p.Fatal(err)
	}
	return string(raw)
}

// sh runs a script with the tools of the project in front of those of the system.
func (p *project) sh(script string) (string, error) {
	cmd := shtest.Command(p.Context(), p, "/bin/sh", script)
	cmd.Env = []string{"PATH=" + filepath.Join(p.dir, "bin") + ":/usr/bin:/bin", "TMPDIR=" + p.dir}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// audit reads the project the way that an audit does. more is what docker inspect says about the container of the
// service app, as lines of the collector.
func (p *project) audit(more ...string) []core.Fact {
	p.Helper()
	labels := fmt.Sprintf("label a1 com.docker.compose.project=shop\nlabel a1 com.docker.compose.service=app\nlabel a1 com.docker.compose.project.working_dir=%s\nlabel a1 com.docker.compose.project.config_files=%s",
		p.dir, strings.Join(p.files, ","))
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	lines, err := p.sh(definitions + "\nemit_compose_files '" + labels + "'")
	if err != nil {
		p.Fatalf("%v\n%s", err, lines)
	}
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web"}, strings.Join(slices.Concat([]string{
		"===KYUU_META===", "host=web", "collector=2", "os_id=debian", "os_version=12", "===KYUU_SECTION:containers===", "engine=docker running=1",
	}, more, []string{"uid a1 0", labels, lines, "===KYUU_END==="}), "\n"))
	if err != nil {
		p.Fatal(err)
	}
	return append(facts, hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{"sudo", "docker", "compose"}}))
}

// box is what docker inspect and the collector say about the container of the service app.
type box struct {
	image            string // example.com/app:1 when empty
	privileged, host bool
	caps             []string
	mounts           []string // "/etc:/host/etc:ro"
	lines            []string // of the collector: "uses a1 /dev/kvm"
}

func (b box) inspected() []string {
	var caps, mounts []string
	for _, c := range b.caps {
		caps = append(caps, `"`+c+`"`)
	}
	for _, m := range b.mounts {
		parts := strings.Split(m, ":")
		mounts = append(mounts, fmt.Sprintf(`{"Type":"bind","Source":"%s","Destination":"%s","RW":%v}`, parts[0], parts[1], len(parts) < 3))
	}
	network := "shop_default"
	if b.host {
		network = "host"
	}
	return append([]string{fmt.Sprintf(`{"Engine":"docker","Id":"a1","Name":"/app-1","Config":{"User":"","Image":"%s"},"HostConfig":{"Privileged":%v,"NetworkMode":"%s","CapAdd":[%s]},"Mounts":[%s]}`,
		cmp.Or(b.image, "example.com/app:1"), b.privileged, network, strings.Join(caps, ","), strings.Join(mounts, ","))}, b.lines...)
}

// plan is the plan for a finding about the container.
func (p *project) plan(f core.Finding, b box, more ...core.Fact) core.RemediationPlan {
	p.Helper()
	plan := remediation.AttachRemediations(nil, []core.Finding{f}, append(p.audit(b.inspected()...), more...))[0].Remediation
	for _, text := range slices.Concat(plan.Commands, plan.Undo) {
		if strings.Contains(text, "!") {
			p.Errorf("an exclamation mark in\n%s", text)
		}
		if got := core.SanitizeEvidence(map[string]any{"command": text})["command"]; got != text {
			p.Errorf("hidden on the page as %q:\n%s", got, text)
		}
	}
	return plan
}

// change runs a command, with the docker of these tests, without sudo and without what installs the automatic undo.
func (p *project) change(command string) (string, error) {
	p.Helper()
	if _, after, guarded := strings.Cut(command, ".service &&\n  sudo "); guarded {
		command = "sudo " + after
	}
	if !strings.HasPrefix(command, "sudo ") || strings.Count(command, " &&\n  sudo ") < 1 || strings.Contains(command, "systemctl") {
		p.Fatalf("not a change of a Compose file:\n%s", command)
	}
	return p.sh(strings.ReplaceAll(strings.TrimPrefix(command, "sudo "), " &&\n  sudo ", " &&\n  "))
}

func (p *project) mustChange(command string) {
	p.Helper()
	if out, err := p.change(command); err != nil {
		p.Fatalf("%v\n%s\n%s", err, out, command)
	}
}

func (p *project) text() string {
	p.Helper()
	var all []string
	for _, file := range p.files {
		raw, err := os.ReadFile(file)
		if err != nil {
			p.Fatal(err)
		}
		all = append(all, string(raw))
	}
	return strings.Join(all, "---\n")
}

// services is what Compose reads in the files.
func (p *project) services() map[string]any {
	p.Helper()
	vars := map[string]string{}
	readVars(filepath.Join(p.dir, ".env"), vars)
	read, err := readCompose(p.files, vars)
	if err != nil {
		p.Fatalf("%v\n%s", err, p.text())
	}
	return read["services"].(map[string]any)
}

// expect compares the service app with what it has to be, where a key without a value is gone, and the other services
// with those of before.
func (p *project) expect(before map[string]any, want string) {
	p.Helper()
	var changed map[string]any
	if err := yaml.Unmarshal([]byte(want), &changed); err != nil {
		p.Fatal(err)
	}
	all := maps.Clone(before)
	app := maps.Clone(before["app"].(map[string]any))
	for key, value := range changed {
		if app[key] = value; value == nil {
			delete(app, key)
		}
	}
	all["app"] = app
	got, _ := yaml.Marshal(p.services())
	if want, _ := yaml.Marshal(all); string(got) != string(want) {
		p.Errorf("Compose reads\n%s\nwant\n%s\nfrom\n%s", got, want, p.text())
	}
}

// Every change is there after the first run and after the second one, Compose reads what it is for and nothing else
// than before, and the undo gives back the files as they were.
func TestComposeChanges(t *testing.T) {
	const image = "    image: example.com/app:1\n"
	app := func(service string) string { return "services:\n  app:\n" + image + service }
	rights := func(b box) func(p *project) core.RemediationPlan {
		return func(p *project) core.RemediationPlan { return p.plan(rightsFinding("app-1"), b) }
	}
	etc := rights(box{mounts: []string{"/etc:/host/etc"}})
	ai := func(issues ...string) func(p *project) core.RemediationPlan {
		return func(p *project) core.RemediationPlan { return p.plan(aiFinding(issues...), webUIBox) }
	}
	inspector := func(b box, ports ...int) func(p *project) core.RemediationPlan {
		return func(p *project) core.RemediationPlan {
			var facts []core.Fact
			for _, port := range ports {
				for _, bind := range []string{"0.0.0.0", "::"} {
					facts = append(facts, hostFact("host.socket", fmt.Sprint(bind, port), map[string]any{"proto": "tcp", "bind_address": bind, "port": port, "container": "app-1", "published": true}))
				}
			}
			return p.plan(aiFinding("proxy_auth_off"), b, facts...)
		}
	}

	for name, tc := range map[string]struct {
		files []string // the Compose files, and .env in the end
		plan  func(p *project) core.RemediationPlan
		want  string // what changes about the service, as Compose prints it
		notes string
	}{
		"needless flag": {
			files: []string{app("    privileged: true  # does not start without\n")}, plan: rights(box{privileged: true}),
			want: "privileged:", notes: "starts_again",
		},
		"flag for a program that runs containers": {
			files: []string{"services:\n  app:\n    image: portainer/portainer-ce:lts\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"},
			plan:  rights(box{image: "portainer/portainer-ce:lts", privileged: true, mounts: []string{"/var/run/docker.sock:/var/run/docker.sock"}}),
			want:  "privileged:", notes: "starts_again",
		},
		"flag that a variable sets": {
			files: []string{app("    privileged: ${ALL_RIGHTS}\n"), "ALL_RIGHTS=true\n"}, plan: rights(box{privileged: true}),
			want: "privileged:", notes: "starts_again",
		},
		"flag for building the image as well": {
			files: []string{app("    build:\n      context: .\n      privileged: true\n    privileged: true\n")}, plan: rights(box{privileged: true}),
			want: "privileged:", notes: "starts_again",
		},
		"virtual machine": {
			files: []string{app("    network_mode: host\n    privileged: true\n")}, plan: rights(box{privileged: true, host: true, lines: []string{"uses a1 /dev/kvm"}}),
			want: "{privileged: , cap_add: [NET_ADMIN], devices: [/dev/kvm]}", notes: "starts_again,keeps_rights,needs_devices",
		},
		"devices, and lists that are there": {
			files: []string{app("    privileged: true\n    cap_add: [NET_RAW] # ping\n    devices:\n      - /dev/fuse2\n")},
			plan:  rights(box{privileged: true, host: true, lines: []string{"uses a1 /dev/dri/renderD128", "uses a1 /dev/dri/card0", "uses a1 /dev/ttyUSB0"}}),
			want:  "{privileged: , cap_add: [NET_RAW, NET_ADMIN], devices: [/dev/dri, /dev/ttyUSB0, /dev/fuse2]}", notes: "starts_again,keeps_rights,needs_devices",
		},
		"everything at once": {
			files: []string{app("    privileged: true\n    cap_add:\n      - NET_ADMIN\n      - SYS_ADMIN\n    volumes:\n      - /etc:/host/etc\n")},
			plan:  rights(box{privileged: true, caps: []string{"NET_ADMIN", "SYS_ADMIN"}, mounts: []string{"/etc:/host/etc"}}),
			want:  "{privileged: , cap_add: [NET_ADMIN], volumes: [{type: bind, source: /etc, target: /host/etc, read_only: true}]}", notes: "starts_again,read_only",
		},
		"capability in a list": {
			files: []string{app("    cap_add:\n      - CAP_SYS_ADMIN\n      - NET_ADMIN\n")}, plan: rights(box{caps: []string{"CAP_SYS_ADMIN", "NET_ADMIN"}}),
			want: "cap_add: [NET_ADMIN]", notes: "starts_again",
		},
		"all capabilities of a tunnel": {
			files: []string{app("    cap_add: [ALL]\n    devices: [/dev/net/tun]\n")}, plan: rights(box{caps: []string{"ALL"}, lines: []string{"uses a1 net:tun0", "uses a1 /dev/net/tun"}}),
			want: "cap_add: [NET_ADMIN]", notes: "starts_again,cuts_logins,keeps_rights",
		},
		"all capabilities and the one of a tunnel": {
			files: []string{app("    cap_add:\n      - all\n      - NET_ADMIN\n")}, plan: rights(box{caps: []string{"ALL", "NET_ADMIN"}, lines: []string{"uses a1 net:wg0"}}),
			want: "cap_add: [NET_ADMIN]", notes: "starts_again,cuts_logins,keeps_rights",
		},
		"list as deep as its key": {
			files: []string{app("    cap_add:\n    - SYS_ADMIN\n    - NET_ADMIN\n    restart: always\n")}, plan: rights(box{caps: []string{"SYS_ADMIN", "NET_ADMIN"}}),
			want: "cap_add: [NET_ADMIN]", notes: "starts_again",
		},
		"only capability in a list": {
			files: []string{app("    cap_add:\n      - SYS_MODULE\n")}, plan: rights(box{caps: []string{"SYS_MODULE"}}),
			want: "cap_add:", notes: "starts_again",
		},
		"capabilities on one line": {
			files: []string{app("    cap_add: [SYS_ADMIN, NET_ADMIN]\n")}, plan: rights(box{caps: []string{"SYS_ADMIN", "NET_ADMIN"}}),
			want: "cap_add: [NET_ADMIN]", notes: "starts_again",
		},
		"writable files": {
			files: []string{app("    volumes:\n      - /etc/cron.d/report:/report.cron\n      - /root/.ssh/authorized_keys:/root/.ssh/authorized_keys:rw\n      - /home/ops/shop:/shop\n")},
			plan:  rights(box{mounts: []string{"/etc/cron.d/report:/report.cron", "/root/.ssh/authorized_keys:/root/.ssh/authorized_keys", "/home/ops/shop:/shop"}}),
			want: "volumes: [{type: bind, source: /etc/cron.d/report, target: /report.cron, read_only: true}, {type: bind, source: /root/.ssh/authorized_keys, target: /root/.ssh/authorized_keys, read_only: true}, " +
				"{type: bind, source: /home/ops/shop, target: /shop}]", notes: "starts_again,read_only",
		},
		"writable directory": {
			files: []string{app("    volumes:\n      - \"/etc/:/host/etc:rw,rslave\"\n      - data:/data\n") + "volumes:\n  data:\n"}, plan: etc,
			want:  "volumes: [{type: bind, source: /etc, target: /host/etc, read_only: true}, {type: volume, source: data, target: /data}]",
			notes: "starts_again,read_only",
		},
		"writable directory, long form": {
			files: []string{app("    volumes:\n      - type: bind\n        source: /etc\n        target: /host/etc\n")}, plan: etc,
			want: "volumes: [{type: bind, source: /etc, target: /host/etc, read_only: true}]", notes: "starts_again,read_only",
		},
		"writable directory, long form that starts with it": {
			files: []string{app("    volumes:\n      - source: /etc\n        type: bind\n        target: /host/etc\n")}, plan: etc,
			want: "volumes: [{type: bind, source: /etc, target: /host/etc, read_only: true}]", notes: "starts_again,read_only",
		},
		"writable directory next to one that has to stay writable": {
			files: []string{app("    volumes:\n      - type: bind\n        source: /srv/data\n        target: /data\n        read_only: false\n      - type: bind\n        source: /etc\n        target: /host/etc\n        read_only: false\n")},
			plan:  rights(box{mounts: []string{"/etc:/host/etc", "/srv/data:/data"}}),
			want:  "volumes: [{type: bind, source: /srv/data, target: /data, read_only: false}, {type: bind, source: /etc, target: /host/etc, read_only: true}]", notes: "starts_again,read_only",
		},
		"two files": {
			files: []string{app("    cap_add:\n      - NET_RAW\n"), app("    privileged: true\n")}, plan: rights(box{privileged: true, host: true}),
			want: "{privileged: , cap_add: [NET_RAW, NET_ADMIN]}", notes: "starts_again,keeps_rights",
		},
		"template without the flag": {
			files: []string{"x-release: &release a\nvolumes:\n  data:\n    labels:\n      ports: x\nx-common: &common\n  restart: always\n  logging: &log\n    driver: json-file\n" + app("    <<: *common\n    logging: *log\n    privileged: true\n    network_mode: host\n") + "  other:\n    <<: *common\n    image: example.com/other:1\n"},
			plan:  rights(box{privileged: true, host: true}), want: "{privileged: , cap_add: [NET_ADMIN]}", notes: "starts_again,keeps_rights",
		},
		"names that are there more than once": {
			files: []string{"x-app: &x\n  privileged: true\n" + app("    privileged: true\n") + "  other:\n    image: example.com/other:1\n    privileged: true\nvolumes:\n  app:\n    labels:\n      privileged: \"true\"\n"},
			plan:  rights(box{privileged: true}), want: "privileged:", notes: "starts_again",
		},

		"entry of a map": {
			files: []string{app("    environment:\n      \"ENABLE_SIGNUP\": \"True\" # for now\n      TZ: UTC\n")}, plan: ai("signup_open"),
			want: `environment: {ENABLE_SIGNUP: "false", TZ: UTC}`, notes: "starts_again",
		},
		"entry of a list, twice": {
			files: []string{app("    environment:\n      - ENABLE_SIGNUP=False\n      - TZ=UTC\n      - 'ENABLE_SIGNUP=True'\n")}, plan: ai("signup_open"),
			want: `environment: {ENABLE_SIGNUP: "false", TZ: UTC}`, notes: "starts_again",
		},
		"map without it": {
			files: []string{app("    environment:\n      TZ: UTC\n      ENABLE_SIGNUP_PASSWORD_CONFIRMATION: x\n")}, plan: ai("signup_open"),
			want: `environment: {ENABLE_SIGNUP: "false", TZ: UTC, ENABLE_SIGNUP_PASSWORD_CONFIRMATION: x}`, notes: "starts_again",
		},
		"list without it": {
			files: []string{app("    environment:\n    - TZ=UTC\n")}, plan: ai("signup_open"),
			want: `environment: {ENABLE_SIGNUP: "false", TZ: UTC}`, notes: "starts_again",
		},
		"no environment": {
			files: []string{app("")}, plan: ai("signup_open"), want: `environment: {ENABLE_SIGNUP: "false"}`, notes: "starts_again",
		},
		"variable of the build": {
			files: []string{app("    build:\n      context: .\n      args:\n        ENABLE_SIGNUP: \"True\"\n    environment:\n      ENABLE_SIGNUP: \"True\"\n    labels:\n      ENABLE_SIGNUP: x\n")}, plan: ai("signup_open"),
			want: `environment: {ENABLE_SIGNUP: "false"}`, notes: "starts_again",
		},
		"value over several lines": {
			files: []string{app("    environment:\n      BANNER: |\n        ENABLE_SIGNUP: x\n\n        TZ: x\n      ENABLE_SIGNUP: \"True\"\n")}, plan: ai("signup_open"),
			want: `environment: {BANNER: "ENABLE_SIGNUP: x\n\nTZ: x\n", ENABLE_SIGNUP: "false"}`, notes: "starts_again",
		},
		"values in quotes over several lines": {
			files: []string{app("    command: \"sh -c '\n      ENABLE_SIGNUP=x\n      '\"\n    environment:\n      BANNER: \"it's\n        ENABLE_SIGNUP: x\n\n        x\"\n      ENABLE_SIGNUP: 'True' # it's\n")}, plan: ai("signup_open"),
			want: `environment: {BANNER: "it's ENABLE_SIGNUP: x\nx", ENABLE_SIGNUP: "false"}`, notes: "starts_again",
		},
		"override file": {
			files: []string{app("    environment:\n      ENABLE_SIGNUP: \"True\"\n"), app("    environment:\n      - ENABLE_SIGNUP=True\n"), app("    environment:\n      TZ: UTC\n")}, plan: ai("signup_open"),
			want: `environment: {ENABLE_SIGNUP: "false", TZ: UTC}`, notes: "starts_again",
		},
		"service that starts only when it is asked for": {
			files: []string{app("    profiles: [chat]\n    environment:\n      ENABLE_SIGNUP: \"True\"\n")}, plan: ai("signup_open"),
			want: `{profiles: [chat], environment: {ENABLE_SIGNUP: "false"}}`, notes: "starts_again",
		},
		"file of Windows": {
			files: []string{strings.ReplaceAll(app("    environment:\n      ENABLE_SIGNUP: \"True\"\n"), "\n", "\r\n")}, plan: ai("signup_open"),
			want: `environment: {ENABLE_SIGNUP: "false"}`, notes: "starts_again",
		},
		"login and sign-up": {
			files: []string{app("    environment:\n      WEBUI_AUTH: \"False\"\n      ENABLE_SIGNUP: \"True\"\n")}, plan: ai("login_off", "signup_open"),
			want: `environment: {WEBUI_AUTH: "true", ENABLE_SIGNUP: "false"}`, notes: "no_way_back,starts_again",
		},

		"ports in a list": {
			files: []string{app("    environment:\n      - DANGEROUSLY_OMIT_AUTH=true\n    ports:\n      - \"6274:6274\"\n      - 0.0.0.0:6275:6275/tcp\n      - \"53:53/udp\"\n")}, plan: inspector(box{}, 6274, 6275),
			want: `{environment: {DANGEROUSLY_OMIT_AUTH: ""}, ports: [{host_ip: 127.0.0.1, mode: ingress, target: "6274", published: "6274", protocol: tcp},
				{host_ip: 127.0.0.1, mode: ingress, target: "6275", published: "6275", protocol: tcp}, {mode: ingress, target: "53", published: "53", protocol: udp}]}`,
			notes: "starts_programs,host_only,starts_again",
		},
		"one port on both kinds of addresses": {
			files: []string{app("    ports: [\"0.0.0.0:80:6274\", \"[::]:80:6274\"]\n    environment:\n      - DANGEROUSLY_OMIT_AUTH=true\n")}, plan: inspector(box{}, 80),
			want:  `{environment: {DANGEROUSLY_OMIT_AUTH: ""}, ports: [{host_ip: 127.0.0.1, mode: ingress, target: "6274", published: "80", protocol: tcp}]}`,
			notes: "starts_programs,host_only,starts_again",
		},
		"port of this host only": {
			files: []string{app("    ports:\n      - 127.0.0.1:6274:6274\n    environment:\n      - DANGEROUSLY_OMIT_AUTH=true\n")}, plan: inspector(box{}, 6274),
			want: `environment: {DANGEROUSLY_OMIT_AUTH: ""}`, notes: "starts_programs,host_only,starts_again",
		},
		"network of the host": {
			files: []string{app("    network_mode: host\n    environment:\n      - DANGEROUSLY_OMIT_AUTH=true\n")}, plan: inspector(box{host: true}, 6274),
			want: `environment: {DANGEROUSLY_OMIT_AUTH: "", HOST: 127.0.0.1}`, notes: "starts_programs,host_only,starts_again",
		},
		"behind a proxy": {
			files: []string{app("    environment:\n      - DANGEROUSLY_OMIT_AUTH=true\n")}, plan: inspector(box{}),
			want: `environment: {DANGEROUSLY_OMIT_AUTH: ""}`, notes: "starts_programs,starts_again",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var files []string
			for i, text := range tc.files {
				name := fmt.Sprintf("compose.%d.yml", i)
				if !strings.HasPrefix(strings.TrimSpace(text), "services:") && !strings.HasPrefix(text, "x-") {
					name = ".env"
				}
				files = append(files, name, text)
			}
			p := newProject(t, files...)
			before, text := p.services(), p.text()
			plan := tc.plan(p)
			if noteCodes(plan) != tc.notes || len(plan.Commands) != 1 {
				t.Fatalf("notes = %s, want %s\n%+v", noteCodes(plan), tc.notes, plan)
			}
			p.mustChange(plan.Commands[0])
			p.expect(before, tc.want)
			once := p.text()
			p.mustChange(plan.Commands[0])
			if p.text() != once {
				t.Errorf("after the second run\n%s\nafter the first\n%s", p.text(), once)
			}
			if strings.Contains(tc.notes, "no_way_back") {
				return
			}
			p.mustChange(plan.Undo[0])
			if p.text() != text {
				t.Errorf("after the undo\n%s\nwant\n%s", p.text(), text)
			}
		})
	}
}

// webUIBox has the data of Open WebUI in a volume.
var webUIBox = box{mounts: []string{"/srv/webui:/app/backend/data"}}

const webUI = `services:
  app:
    image: example.com/app:1
    environment:
      WEBUI_AUTH: "False"
      ENABLE_SIGNUP: "True"
  db:
    image: example.com/db:1
    environment:
      WEBUI_AUTH: "False"
`

// Files that commands which go line by line would break, or change for more than the service, are left to a person.
func TestComposeFilesForAPerson(t *testing.T) {
	const app = "  app:\n    image: example.com/app:1\n    privileged: true\n"
	for name, text := range map[string]string{
		"text as far left as a name":      app + "    environment:\n      KEY: \"a\n      b\"\n",
		"text as far left as a setting":   app + "    command: 'sh\n    -c true'\n",
		"text at the left in front of it": "  db:\n    environment:\n      KEY: \"a\nb\"\n" + app,
		"copy of another service":         "  db: &db\n    image: example.com/app:1\n    privileged: true\n  app: *db\n",
	} {
		p := newProject(t, "compose.yml", "services:\n"+text)
		if plan := p.plan(rightsFinding("app-1"), box{privileged: true}); len(plan.Commands) > 0 || noteCodes(plan) != "by_hand,leave_out" {
			t.Errorf("%s: %+v", name, plan)
		}
	}
}

// So are settings that a service has from elsewhere as well, where its own line is not the last word, and those that
// other services have from it.
func TestSharedSettingsAreForAPerson(t *testing.T) {
	const (
		image = "    image: example.com/app:1\n"
		app   = "services:\n  app:\n" + image
	)
	flag, admin, etc := box{privileged: true}, box{caps: []string{"SYS_ADMIN"}}, box{mounts: []string{"/etc:/host/etc"}}
	for name, tc := range map[string]struct {
		text string
		box  box
	}{
		"extends":                               {app + "    extends:\n      file: common.yml\n      service: base\n    privileged: true\n", flag},
		"extends on one line":                   {app + "    privileged: true\n    extends: {service: base}\n  base:\n    privileged: true\n", flag},
		"template with the flag":                {"x-base: &base\n  restart: always\n  privileged: true # for all\n" + app + "    <<: *base\n    privileged: true\n", flag},
		"template of a template":                {"x-a: &a\n  privileged: true\nx-b: &b\n  <<: *a\n  restart: always\n" + app + "    <<: *b\n    privileged: true\n", flag},
		"one of two templates":                  {"x-a: &a\n  restart: always\nx-b: &b\n  privileged: true\n" + app + "    <<: [*a, *b]\n    privileged: true\n", flag},
		"templates in a list":                   {"x-a: &a\n  restart: always\nx-b: &b\n  privileged: true\n" + app + "    <<:\n      - *a\n      - *b\n    privileged: true\n", flag},
		"template without a name":               {app + "    <<: {privileged: true}\n    privileged: true\n", flag},
		"template of one on one line":           {"x-a: &a\n  <<: {privileged: true}\n" + app + "    <<: *a\n    privileged: true\n", flag},
		"template in the other file":            {"x-base: &base\n  privileged: true\n" + app + "    <<: *base\n---\n" + app + "    privileged: true\n", flag},
		"template of capabilities":              {"x-base: &base\n  cap_add: [SYS_ADMIN]\n" + app + "    <<: *base\n    cap_add:\n      - SYS_ADMIN\n", admin},
		"template with a new key":               {"x-base: &base\n  cap_add: [NET_RAW]\n" + app + "    <<: *base\n    privileged: true\n    network_mode: host\n", box{privileged: true, host: true}},
		"service that others copy":              {"services:\n  app: &app\n" + image + "    privileged: true\n  worker:\n    <<: *app\n    command: work\n", flag},
		"service that others extend":            {app + "    privileged: true\n  worker:\n    extends: app\n    command: work\n", flag},
		"service that others extend, long form": {app + "    privileged: true\n  worker:\n    extends:\n      service: app\n", flag},
		"list that others copy":                 {app + "    cap_add: &caps\n      - SYS_ADMIN\n  worker:\n    cap_add: *caps\n", admin},
		"copy of another service":               {"services:\n  db: &db\n" + image + "    privileged: true\n  app:\n    <<: *db\n    privileged: true\n", flag},
		"list from a template":                  {"x-caps: &caps\n  - SYS_ADMIN\n" + app + "    cap_add: *caps\n", admin},
		"mount that others copy":                {app + "    volumes:\n      - &etc /etc:/host/etc\n  worker:\n    volumes: [*etc]\n", etc},
	} {
		first, second, two := strings.Cut(tc.text, "---\n")
		files := []string{"compose.yml", first}
		if two {
			files = append(files, "override.yml", second)
		}
		p := newProject(t, files...)
		if plan := p.plan(rightsFinding("app-1"), tc.box); len(plan.Commands) > 0 || !strings.HasPrefix(noteCodes(plan), "by_hand,") || !strings.HasSuffix(noteCodes(plan), ",shared_settings") {
			t.Errorf("%s: %s %d commands", name, noteCodes(plan), len(plan.Commands))
		}
	}
	p := newProject(t, "compose.yml", "services:\n  app:\n    environment: &env\n      WEBUI_AUTH: \"False\"\n  worker:\n    environment: *env\n")
	if plan := p.plan(aiFinding("login_off"), webUIBox); len(plan.Commands) > 0 || noteCodes(plan) != "by_hand,add_options,shared_settings,change_login" {
		t.Errorf("environment that others copy: %s %d commands", noteCodes(plan), len(plan.Commands))
	}
}

// When the change cannot be what it has to be, the files stay as they are, and nothing else happens.
func TestComposeChangesThatFail(t *testing.T) {
	const app = "services:\n  app:\n    image: example.com/app:1\n    environment:\n      WEBUI_AUTH: \"False\"\n"
	for name, tc := range map[string]struct {
		before string            // the Compose file that the audit read
		later  map[string]string // files that somebody wrote since
		says   string
	}{
		"the last step fails":        {before: app, later: map[string]string{"refuse": ""}},
		"the setting is gone":        {before: app, later: map[string]string{"compose.yml": strings.Replace(app, "WEBUI_AUTH", "WEBUI_AUTH_TRUSTED_EMAIL_HEADER", 1)}, says: "has changed since the audit"},
		"the service is another one": {before: app, later: map[string]string{"compose.yml": strings.Replace(app, "  app:", "  web:", 1)}, says: "has changed since the audit"},
		"another file decides":       {before: app, later: map[string]string{"override.yml": app}, says: "Another line decides"},
		"the file is broken":         {before: app, later: map[string]string{"compose.yml": app + "  - x\n"}},
		"the value has another line": {before: strings.Replace(app, "\"False\"\n", ">-\n        False\n", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProject(t, "compose.yml", tc.before, "override.yml", "services:\n  db:\n    image: example.com/db:1\n")
			plan := p.plan(aiFinding("login_off"), webUIBox)
			for name, text := range tc.later {
				p.write(name, text)
			}
			text := p.text()
			out, err := p.change(plan.Commands[0])
			if err == nil || !strings.Contains(out, tc.says) || !strings.HasSuffix(out, "Nothing was changed.\n") {
				t.Errorf("%v\n%s", err, out)
			}
			if p.text() != text {
				t.Errorf("the files are now\n%s", p.text())
			}
			if calls := p.read("calls"); strings.Contains(calls, " exec ") != (name == "the last step fails") {
				t.Errorf("the password changes in\n%s", calls)
			}
			if left, _ := filepath.Glob(filepath.Join(p.dir, "tmp.*")); len(left) > 0 {
				t.Errorf("%v stays", left)
			}
		})
	}
}

// A program that needs more rights than the audit saw gets them back at once.
func TestRightsThatAProgramNeeds(t *testing.T) {
	p := newProject(t, "compose.yml", "services:\n  app:\n    image: example.com/app:1\n    privileged: true\n")
	plan, text := p.plan(rightsFinding("app-1"), box{privileged: true}), p.text()
	p.write("fragile", "")
	out, err := p.change(plan.Commands[0])
	if err == nil || !strings.HasSuffix(out, "Operation not permitted\nThe new settings do not work for: app. The old ones are back.\n") {
		t.Errorf("%v\n%s", err, out)
	}
	if p.text() != text {
		t.Errorf("the file is now\n%s", p.text())
	}
	if up := strings.Count(p.read("calls"), " up -d --no-deps app\n"); up != 2 {
		t.Errorf("the container was created %d times, want 2", up)
	}
}

// One fix does not take back what another one did, and each can be undone on its own.
func TestComposeFixesStandNextToEachOther(t *testing.T) {
	p := newProject(t, "compose.yml", webUI)
	before, text := p.services(), p.text()
	login := p.plan(aiFinding("login_off"), webUIBox)
	p.mustChange(login.Commands[0])
	p.expect(before, `environment: {WEBUI_AUTH: "true", ENABLE_SIGNUP: "True"}`)
	if calls := regexp.MustCompile(` config\n| exec `).FindAllString(p.read("calls"), -1); fmt.Sprintf("%q", calls) != `[" config\n" " config\n" " exec "]` {
		t.Errorf("the password does not change last: %q", calls)
	}
	signup := p.plan(aiFinding("signup_open"), webUIBox)
	p.mustChange(signup.Commands[0])
	p.expect(before, `environment: {WEBUI_AUTH: "true", ENABLE_SIGNUP: "false"}`)
	p.mustChange(signup.Undo[0])
	p.expect(before, `environment: {WEBUI_AUTH: "true", ENABLE_SIGNUP: "True"}`)
	if strings.Contains(p.text(), "ENABLE_SIGNUP: \"false\"") || p.text() == text {
		t.Errorf("after the undo\n%s", p.text())
	}
}

// Open WebUI asks for a login once nobody can use its first password any more, and not before.
func TestNewLoginOfOpenWebUI(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip(err)
	}
	for name, tc := range map[string]struct {
		signin, update int
		answer         string // to the new password
		ok, changed    bool
	}{
		"first password":         {signin: 200, update: 200, answer: "true", ok: true, changed: true},
		"another password":       {signin: 400, ok: true},
		"no way in":              {signin: 403},
		"the change is refused":  {signin: 200, update: 400, answer: `{"detail": "x"}`},
		"the change has no hold": {signin: 200, update: 200, answer: "false"},
	} {
		t.Run(name, func(t *testing.T) {
			var password, proxied string
			webUI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]string
				_ = json.NewDecoder(r.Body).Decode(&body)
				switch {
				case r.URL.Path == "/api/v1/auths/signin" && body["email"] == "admin@localhost" && body["password"] == "admin":
					w.WriteHeader(tc.signin)
					fmt.Fprint(w, `{"token": "t1"}`)
				case r.URL.Path == "/api/v1/auths/update/password" && body["password"] == "admin" && r.Header.Get("Authorization") == "Bearer t1":
					password = body["new_password"]
					w.WriteHeader(tc.update)
					fmt.Fprint(w, tc.answer)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer webUI.Close()
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				proxied = r.URL.String()
				w.WriteHeader(http.StatusForbidden)
			}))
			defer proxy.Close()
			cmd := exec.Command(python, "-c", readScript(t, "new-login.py"))
			cmd.Env = append(os.Environ(), "PORT="+webUI.URL[strings.LastIndex(webUI.URL, ":")+1:], "http_proxy="+proxy.URL, "all_proxy="+proxy.URL, "no_proxy=")
			out, err := cmd.CombinedOutput()
			if proxied != "" {
				t.Errorf("asks the proxy for %s", proxied)
			}
			if tc.changed && string(out) != "admin@localhost "+password+"\n" || (err == nil) != tc.ok || (password != "" && len(password) < 16) {
				t.Errorf("%v, password %q\n%s", err, password, out)
			}
		})
	}
}

func readScript(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("scripts", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The new key of LiteLLM is in the file for variables and nowhere else. The undo gives back the old one.
func TestNewKeyOfLiteLLM(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("needs the tools of Linux")
	}
	const app = "services:\n  app:\n    image: example.com/app:1\n"
	const database = "    environment:\n      DATABASE_URL: postgresql://db/litellm\n      LITELLM_MASTER_KEY: ${LITELLM_MASTER_KEY}\n"
	for name, tc := range map[string]struct {
		compose, env, issue string
		lines               []string
		salt                string
	}{
		"no key":             {compose: app, issue: "no_key"},
		"no key, other vars": {compose: app, env: "TZ=UTC", issue: "no_key"},
		"example key":        {compose: app + "    env_file:\n      - .env\n    environment:\n      TZ: UTC\n", env: "DB=lab\nexport LITELLM_MASTER_KEY=\"sk-1234\"  # change me\nLITELLM_MASTER_KEY_ALIAS=x\n", issue: "default_key"},
		"example key that encrypted a database": {compose: app + database, env: "LITELLM_MASTER_KEY=sk-1234\n", issue: "default_key",
			lines: []string{"env a1 DATABASE_URL", "env a1 LITELLM_MASTER_KEY=default"}, salt: "sk-1234"},
	} {
		t.Run(name, func(t *testing.T) {
			files := []string{"compose.yml", tc.compose}
			if tc.env != "" {
				files = append(files, ".env", tc.env)
			}
			p := newProject(t, files...)
			text := p.text()
			mode := func(want os.FileMode) {
				info, err := os.Stat(filepath.Join(p.dir, ".env"))
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != want {
					t.Errorf(".env has the mode %v, want %v", got, want)
				}
			}
			plan := p.plan(aiFinding(tc.issue), box{lines: tc.lines})
			key := func() string {
				env := p.services()["app"].(map[string]any)["environment"].(map[string]any)
				if got := fmt.Sprint(env["LITELLM_SALT_KEY"]); got != cmp.Or(tc.salt, "<nil>") {
					t.Errorf("salt %s, want %s", got, tc.salt)
				}
				return fmt.Sprint(env["LITELLM_MASTER_KEY"])
			}
			p.mustChange(plan.Commands[0])
			first := key()
			if !regexp.MustCompile(`^sk-[0-9a-f]{48}$`).MatchString(first) || strings.Contains(p.text()+plan.Commands[0], first) {
				t.Errorf("key %s in\n%s\n%s", first, p.text(), p.read(".env"))
			}
			p.mustChange(plan.Commands[0])
			if second := key(); second != first {
				t.Errorf("the second run makes another key: %s, %s", first, second)
			}
			if tc.env == "" {
				mode(0o600)
			} else {
				mode(0o640)
			}
			p.mustChange(plan.Undo[0])
			if tc.env != "" {
				mode(0o644)
			}
			if p.text() != text || strings.TrimSpace(p.read(".env")) != strings.TrimSpace(tc.env) {
				t.Errorf("after the undo\n%s\n%s", p.text(), p.read(".env"))
			}
			if _, err := os.Stat(filepath.Join(p.dir, ".env")); (err == nil) != (tc.env != "") {
				t.Errorf(".env after the undo: %v", err)
			}
		})
	}
}
