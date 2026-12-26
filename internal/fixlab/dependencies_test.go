//go:build fixlab

package fixlab

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// The programs of these setups listen on port 8080 and answer with the version of the package that they use. kyuu reads
// what programs bring along only on the host that it runs on, so it runs there.

func init() {
	dependency("semver 7.3.8", setup{
		name: "npm", about: "npm, a service account without a home, no development packages", variant: "npm", asset: "/srv/web/package.json",
		make: func(h *host) {
			h.root("useradd -r -M -d /nonexistent -s /usr/sbin/nologin web")
			h.program("web", "/srv/web", "/usr/local/bin/node server.js", "node", nodeProgram("7.3.8")+
				"HOME=$(mktemp -d) NODE_ENV=production npm install --no-audit --no-fund")
		},
	})
	dependency("semver 7.3.8", setup{
		name: "pnpm", about: "pnpm, a program of the administrator, version ~7.3.0", variant: "pnpm", asset: "/srv/apps/web/package.json",
		make: func(h *host) {
			h.program(adminUser, "/srv/apps/web", "/usr/local/bin/node server.js", "node", nodeProgram("~7.3.0")+"pnpm install")
		},
		leaves: []string{"home/ops/.cache", "home/ops/.local", "srv/apps/web/node_modules/.modules.yaml", "srv/apps/web/node_modules/.pnpm", "srv/apps/web/package.json", "srv/apps/web/pnpm-lock.yaml"},
	})
	dependency("semver 7.3.8", setup{
		name: "yarn", about: "Yarn 1, everything belongs to root, version ^7.0.0", variant: "yarn", asset: "/opt/web/package.json",
		make: func(h *host) {
			h.program("root", "/opt/web", "/usr/local/bin/node server.js", "node", nodeProgram("7.3.8")+`yarn install
				sed -i 's/"7.3.8"/"^7.0.0"/' package.json && sed -i 's/^semver@7.3.8:/semver@^7.0.0:/' yarn.lock && yarn install --frozen-lockfile`)
		},
		leaves: []string{"usr/local/share/.cache", "opt/web/package.json", "opt/web/yarn.lock", "opt/web/node_modules/.yarn-integrity"},
	})
	dependency("golang.org/x/net v0.17.0", setup{
		name: "go", about: "Go with a vendor directory", variant: "go", asset: "/srv/worker/go.mod",
		make: func(h *host) {
			h.program("root", "/srv/worker", "/srv/worker/worker", "go", `cat > main.go <<'EOF'
package main

import (
	"fmt"
	"net/http"
	"runtime/debug"

	"golang.org/x/net/html"
)

func main() {
	info, _ := debug.ReadBuildInfo()
	panic(http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, d := range info.Deps {
			fmt.Fprintln(w, html.EscapeString(d.Path+" "+d.Version))
		}
	})))
}
EOF
				go mod init example.com/worker && go get golang.org/x/net@v0.17.0 && go mod tidy && go mod vendor && go build -o worker .`)
		},
		leaves: []string{"root/go", "root/.config/go", "srv/worker/go.sum"},
	})
	dependency("idna 2.10", setup{
		name: "pip", about: "pip, a package that needs the old version is updated first, an indented line that goes on in the next one", variant: "pip", asset: "/srv/api/requirements.txt",
		make: func(h *host) {
			h.root("useradd -r -m -d /var/lib/api -s /usr/sbin/nologin api")
			h.program("api", "/srv/api", "/srv/api/.venv/bin/python server.py", "", pythonProgram("requests==2.25.1\n\tidna==2.10 \\\n  ; python_version >= '3'"))
		},
		before: func(h *host, plan core.RemediationPlan) {
			start := h.snapshot()
			if out, status := h.terminal().typeCommand(plan.Commands[0]); status == "0" || !strings.Contains(out, "conflict") {
				h.t.Fatalf("exit status %s in spite of a conflict:\n%s", status, out)
			}
			if diff := changes(start, h.snapshot(), nil); len(diff) > 0 {
				h.t.Fatalf("the conflict leaves:\n%s", strings.Join(diff, "\n"))
			}
			h.inDir("api", "/srv/api", "sed -i 's/^requests==.*/requests==2.27.1/' requirements.txt && .venv/bin/pip install -q -r requirements.txt")
		},
		leaves: []string{"__pycache__"},
	})
	dependency("idna 2.10", setup{
		name: "pip-compile", about: "pip, requirements.txt with checksums", withheld: "dependency_by_hand", asset: "/srv/api/requirements.txt",
		make: func(h *host) {
			h.program("root", "/srv/api", "/srv/api/.venv/bin/python server.py", "", pythonProgram(
				"idna==2.10 --hash=sha256:b97d804b1e9b523befed77c48dacec60e6dcb0b5391d57af6a65a312a90648c0"))
		},
	})
}

// dependency adds a setup in which a program uses a package with a hole, and answers with the given line.
func dependency(old string, s setup) {
	pkg, _, _ := strings.Cut(old, " ")
	s.template, s.rule, s.asset = remediation.TemplateNDAY02UpgradeDependency, "nday.vuln_dependency", ":repo:"+s.asset+":"+pkg
	s.attack = func(h *host) error {
		_, err := h.stranger(fmt.Sprintf(`curl -s --max-time 5 "http://$V4:8080/" | grep -qx '%s'`, old))
		return err
	}
	s.works = func(h *host) error {
		_, err := h.stranger(`curl -sf --max-time 5 "http://$V4:8080/"`)
		return err
	}
	s.after = func(h *host, plan core.RemediationPlan) {
		has := func(code string) int {
			return slices.IndexFunc(plan.After, func(n core.PlanNote) bool { return n.Code == code })
		}
		if has("rebuild_app") >= 0 {
			h.inDir("root", "/srv/worker", "go build -o worker .")
		}
		i := has("restart_app_services")
		if i < 0 {
			h.t.Fatalf("the plan does not name the service: %+v", plan.After)
		}
		h.typeOnHost(plan.After[i].Args["command"])
		h.wait("the program to start", 20*time.Second, func() error { return s.works(h) })
	}
	s.undone = s.after
	setups = append(setups, s)
}

// program installs a program below dir the way its owner would, and starts it as a service.
func (h *host) program(owner, dir, start, tool, install string) {
	h.t.Helper()
	h.local = true
	h.advisories()
	registry, err := h.lab.registry()
	if err != nil {
		h.t.Fatal(err)
	}
	if tool != "" {
		// Outside of /usr/local, where the snapshot would read thousands of files.
		copyTool(h.t, h.lab.id+"-registry:/programs/usr/lib/"+tool, h.name+":/usr/lib/")
		h.root(`if [ -e /usr/lib/go ]; then ln -s /usr/lib/go /usr/local/go; else ln -s /usr/lib/node/bin/* /usr/local/bin/; fi`)
	}
	host, _, _ := strings.Cut(registry, ":") // pip 9 knows no trusted port
	h.root(fmt.Sprintf(`
		printf '[global]\nindex-url = http://%[1]s/pypi/\ntrusted-host = %[5]s\n' > /etc/pip.conf
		[ ! -e /usr/lib/go/go.env ] || sed -i 's|^GOPROXY=.*|GOPROXY=http://%[1]s/go|; s|^GOSUMDB=.*|GOSUMDB=off|' /usr/lib/go/go.env
		mkdir -p %[2]s && chown %[3]s: %[2]s
		printf '[Service]\nUser=%[3]s\nWorkingDirectory=%[2]s\nExecStart=%[4]s\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/shop.service`,
		registry, dir, owner, start, host))
	h.inDir(owner, dir, "echo registry=http://"+registry+"/npm/ > .npmrc\n"+install)
	h.root("systemctl daemon-reload && systemctl enable -q --now shop")
	h.wait("the program to start", 20*time.Second, func() error {
		_, err := h.stranger(`curl -sf --max-time 5 "http://$V4:8080/"`)
		return err
	})
}

// inDir runs a script as an account of the host, in a directory. With sudo the files get the same mode as from the plan:
// on Debian 13, an account with a group of its own lets the group write.
func (h *host) inDir(account, dir, script string) {
	h.t.Helper()
	h.root(fmt.Sprintf("sudo -u %s sh <<'SCRIPT' 2>&1\nset -e; cd %s; export PATH=/usr/local/go/bin:/usr/local/bin:$PATH CI=true\n%s\nSCRIPT", account, dir, script))
}

func copyTool(t *testing.T, from, to string) {
	t.Helper()
	if out, err := exec.Command("sh", "-c", "docker cp "+from+" - | docker cp - "+to).CombinedOutput(); err != nil {
		t.Fatalf("docker cp: %v\n%s", err, out)
	}
}

func nodeProgram(semver string) string {
	return `cat > package.json <<'EOF'
{
  "name": "web",
  "version": "1.0.0",
  "dependencies": {
    "semver": "` + semver + `"
  },
  "devDependencies": {
    "ms": "2.1.2"
  }
}
EOF
cat > server.js <<'EOF'
const { version } = require('semver/package.json')
require('http').createServer((q, s) => s.end('semver ' + version + '\n')).listen(8080)
EOF
`
}

func pythonProgram(requirements string) string {
	return `cat > requirements.txt <<'EOF'
` + requirements + `
EOF
cat > server.py <<'EOF'
import http.server
import idna

class Shop(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"idna " + idna.__version__.encode() + b"\n")

http.server.HTTPServer(("", 8080), Shop).serve_forever()
EOF
python3 -m venv .venv
# Python 3.6 of Red Hat 8 comes with pip 9.
.venv/bin/pip --version | grep -q '^pip 9' && .venv/bin/pip install -q --upgrade pip || true
.venv/bin/pip install -q -r requirements.txt
`
}
