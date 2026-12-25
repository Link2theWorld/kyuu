//go:build unix

package remediation_test

import (
	"cmp"
	"fmt"
	"io"
	"maps"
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
	enc := yaml.NewEncoder(out)
	enc.SetIndent(2)
	return enc.Encode(project)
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
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &project{T: t, dir: dir}
	for i := 0; i < len(files); i += 2 {
		file := filepath.Join(dir, files[i])
		if err := os.WriteFile(file, []byte(files[i+1]), 0o644); err != nil {
			t.Fatal(err)
		}
		if files[i] != ".env" {
			p.files = append(p.files, file)
		}
	}
	bin := filepath.Join(dir, "bin")
	for name, text := range map[string]string{
		"docker": "#!/bin/sh\necho \"docker $*\" >>" + dir + "/calls\ncase $* in *\" config\") KYUU_TEST_AS_COMPOSE=1 exec " + os.Args[0] + " \"$@\" ;; esac\n",
	} {
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// sh runs a script with the tools of the project in front of those of the system.
func (p *project) sh(script string) (string, error) {
	cmd := exec.Command("/bin/sh", "-c", script)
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

// inspected is a container in the output of docker inspect.
func inspected(hostConfig, mounts string) string {
	return `{"Engine":"docker","Id":"a1","Name":"/app-1","Config":{"User":"","Image":"example.com/app:1"},"HostConfig":{` + hostConfig + `},"Mounts":[` + mounts + `]}`
}

// plan is the plan for a finding, which has to have commands.
func (p *project) plan(f core.Finding, more ...string) core.RemediationPlan {
	p.Helper()
	plan := remediation.AttachRemediations(nil, []core.Finding{f}, p.audit(more...))[0].Remediation
	if len(plan.Commands) != 1 {
		p.Fatalf("no commands: %+v", plan)
	}
	return plan
}

// change runs what a command does to the files. The rest of it starts containers.
func (p *project) change(command string) (string, error) {
	p.Helper()
	files, _, ok := strings.Cut(command, " &&\n  sudo docker compose -p shop -f ")
	if !ok || !strings.HasSuffix(command, " up -d --no-deps app") {
		p.Fatalf("not a change of a Compose file:\n%s", command)
	}
	return p.sh(strings.ReplaceAll(strings.TrimPrefix(files, "sudo "), " &&\n  sudo ", " &&\n  "))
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

// One fix does not take back what another one did, and each can be undone on its own.
func TestComposeFixesStandNextToEachOther(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("its sed is another one")
	}
	p := newProject(t, "compose.yml", webUI)
	before, text := p.services(), p.text()
	login := p.plan(aiFinding("login_off"), inspected("", ""), "env a1 WEBUI_AUTH=False", "env a1 ENABLE_SIGNUP=True")
	p.mustChange(login.Commands[0])
	p.expect(before, `environment: {WEBUI_AUTH: "true", ENABLE_SIGNUP: "True"}`)
	signup := p.plan(aiFinding("signup_open"), inspected("", ""), "env a1 WEBUI_AUTH=true", "env a1 ENABLE_SIGNUP=True")
	p.mustChange(signup.Commands[0])
	p.expect(before, `environment: {WEBUI_AUTH: "true", ENABLE_SIGNUP: "false"}`)
	p.mustChange(signup.Undo[0])
	p.expect(before, `environment: {WEBUI_AUTH: "true", ENABLE_SIGNUP: "True"}`)
	if strings.Contains(p.text(), "ENABLE_SIGNUP: \"false\"") || p.text() == text {
		t.Errorf("after the undo\n%s", p.text())
	}
}
