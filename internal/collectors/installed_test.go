package collectors_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// A manifest names a range, and only the lock file or the installed package tells the version that runs.
func TestInstalledVersions(t *testing.T) {
	const npmLock = `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/semver": {"version": "7.3.8"}, "packages/web/node_modules/semver": {"version": "7.4.0"}}}`
	for name, tc := range map[string]struct {
		file  string
		files map[string]string
		want  string // "package version tool", in the order of the manifest
	}{
		"npm": {
			file:  "package.json",
			files: map[string]string{"package.json": `{"dependencies": {"semver": "^7.0.0"}}`, "package-lock.json": npmLock},
			want:  "semver 7.3.8 npm",
		},
		"npm, a lock file of version 1": {
			file:  "package.json",
			files: map[string]string{"package.json": `{"dependencies": {"semver": "^7.0.0"}}`, "package-lock.json": `{"lockfileVersion": 1, "dependencies": {"semver": {"version": "7.3.8"}}}`},
			want:  "semver 7.3.8 npm",
		},
		"npm, a program in a workspace": {
			file:  "packages/web/package.json",
			files: map[string]string{"packages/web/package.json": `{"dependencies": {"semver": "^7.0.0"}}`, "package-lock.json": npmLock},
			want:  "semver 7.4.0 npm",
		},
		"what is installed comes before the lock file": {
			file: "package.json",
			files: map[string]string{
				"package.json": `{"dependencies": {"semver": "^7.0.0"}}`, "package-lock.json": npmLock,
				"node_modules/semver/package.json": `{"name": "semver", "version": "7.3.2"}`,
			},
			want: "semver 7.3.2 npm",
		},
		"pnpm": {
			file: "package.json",
			files: map[string]string{
				"package.json":   `{"dependencies": {"semver": "^7.0.0"}, "optionalDependencies": {"@scope/peer": "~1.0.0"}}`,
				"pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      semver:\n        specifier: ^7.0.0\n        version: 7.3.8\n    optionalDependencies:\n      '@scope/peer':\n        specifier: ~1.0.0\n        version: 1.0.4(react@18.2.0)\n",
			},
			want: "@scope/peer 1.0.4 pnpm, semver 7.3.8 pnpm",
		},
		"pnpm, an old lock file": {
			file:  "package.json",
			files: map[string]string{"package.json": `{"dependencies": {"semver": "^7.0.0"}}`, "pnpm-lock.yaml": "lockfileVersion: 5.4\nspecifiers:\n  semver: ^7.0.0\ndependencies:\n  semver: 7.3.8\n"},
			want:  "semver 7.3.8 pnpm",
		},
		"yarn": {
			file: "package.json",
			files: map[string]string{
				"package.json": `{"dependencies": {"semver": "^7.0.0", "@scope/a": "1.x"}}`,
				"yarn.lock":    "# yarn lockfile v1\n\n\n\"@scope/a@1.x\":\n  version \"1.9.0\"\n\nsemver@^6.0.0:\n  version \"6.3.0\"\n\nsemver@^7.0.0, semver@^7.3.0:\n  version \"7.3.8\"\n  dependencies:\n    lru-cache \"^6.0.0\"\n",
			},
			want: "@scope/a 1.9.0 yarn, semver 7.3.8 yarn",
		},
		"yarn from version 2 on": {
			file:  "package.json",
			files: map[string]string{"package.json": `{"dependencies": {"semver": "^7.0.0"}}`, "yarn.lock": "__metadata:\n  version: 8\n\n\"semver@npm:^7.0.0\":\n  version: 7.3.8\n  resolution: \"semver@npm:7.3.8\"\n"},
			want:  "semver 7.3.8 yarn-berry",
		},
		"bun": {
			file:  "package.json",
			files: map[string]string{"package.json": `{"dependencies": {"semver": "^7.0.0"}}`, "bun.lock": "{\n  \"packages\": {\n    \"semver\": [\"semver@7.3.8\", \"\", {}, \"sha512-x\"],\n  }\n}\n"},
			want:  "semver 7.3.8 bun",
		},
		"only an exact version stands without a lock file": {
			file:  "package.json",
			files: map[string]string{"package.json": `{"dependencies": {"semver": "^7.0.0", "ws": "8.16.0", "x": "file:../x", "y": "npm:ws@8.16.0", "z": "1.x"}}`},
			want:  "ws 8.16.0 npm",
		},
		"pip": {
			file:  "requirements.txt",
			files: map[string]string{"requirements.txt": "requests[socks]==2.30.0 ; python_version >= '3.8'\nurllib3>=1.26\nidna==3.4 \\\n    --hash=sha256:00\n"},
			want:  "requests 2.30.0 pip, idna 3.4 pip",
		},
		"pip with a virtual environment": {
			file: "requirements.txt",
			files: map[string]string{
				"requirements.txt": "requests==2.31.0\nurllib3>=1.26\nzope.interface==5.0\n", "env/pyvenv.cfg": "", "env/bin/pip": "",
				"env/lib/python3.11/site-packages/requests-2.30.0.dist-info/METADATA":      "",
				"env/lib/python3.11/site-packages/urllib3-1.26.16.dist-info/METADATA":      "",
				"env/lib/python3.11/site-packages/zope.interface-5.0.dist-info/METADATA":   "",
				"env/lib/python3.11/site-packages/not_named_here-1.0.dist-info/direct.txt": "",
			},
			want: "requests 2.30.0 pip, urllib3 1.26.16 pip, zope.interface 5.0 pip",
		},
		"Go": {
			file:  "go.mod",
			files: map[string]string{"go.mod": "module example.com/a\n\nrequire golang.org/x/net v0.17.0\n"},
			want:  "golang.org/x/net v0.17.0 go",
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for file, content := range tc.files {
				full := filepath.Join(root, file)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var got []string
			for _, d := range collectors.InstalledDependencies(root, filepath.Join(root, tc.file), "/srv/"+tc.file, tc.files[tc.file]) {
				got = append(got, d.Package+" "+d.Version+" "+d.Tool)
				if d.ManifestPath != "/srv/"+tc.file {
					t.Errorf("manifest = %s", d.ManifestPath)
				}
			}
			if s := strings.Join(got, ", "); s != tc.want {
				t.Errorf("got  %s\nwant %s", s, tc.want)
			}
		})
	}
}

// Of the versions that a manifest allows, the first one that it names.
func TestVersionThatAManifestAllows(t *testing.T) {
	for file, specs := range map[string]map[string]string{
		"package.json": {
			"^1.5.0": "1.5.0", "~1.5": "1.5", ">=1.0.0 <2.0.0": "1.0.0", ">= 1.0.0": "1.0.0", "^1.0.0 || ^2.0.0": "1.0.0", "1.x": "1", "1.2.*": "1.2", "1": "1",
			"1.0.0 - 1.9.9": "1.0.0", "<=1.5.0": "1.5.0", "^1.0.0-rc.1": "1.0.0-rc.1", "v1": "1",
			"*": "", "": "", "latest": "", "<2.0.0": "", ">1.0.0": "", ">1.0.0 <=1.5.0": "1.5.0",
		},
		"requirements.txt": {
			">=2.0": "2.0", ">= 2.0, < 3": "2.0", "<3,>=2.0": "2.0", "~=2.1": "2.1", "==2.*": "2", "<=2.5": "2.5", ">=2.0rc1": "2.0rc1",
			"": "", "<3": "", ">2": "", "!=2.0": "", "!=2.0,>=1.9": "1.9",
		},
	} {
		for spec, want := range specs {
			content := "flask" + spec + "\n"
			if file == "package.json" {
				content = `{"dependencies": {"axios": "` + spec + `"}}`
			}
			root := t.TempDir()
			deps := collectors.Dependencies(root, filepath.Join(root, file), "/srv/"+file, content)
			if len(deps) != 1 || deps[0].Version != "" || deps[0].Allowed() != want {
				t.Errorf("%s with %q: %+v, want %q", file, spec, deps, want)
			}
		}
	}
}

// The fix needs more than the version: what stands in the manifest, and how the program was installed.
func TestInstalledDependencyDetails(t *testing.T) {
	root := t.TempDir()
	for file, content := range map[string]string{
		"web/package.json":                     `{"dependencies": {"semver": "~7.3.0"}, "devDependencies": {"vite": "5"}, "scripts": {"build": "vite build"}}`,
		"web/package-lock.json":                `{"packages": {"node_modules/semver": {"version": "7.3.8"}}}`,
		"web/node_modules/semver/package.json": `{"version": "7.3.8"}`,
		"mono/package.json":                    `{"dependencies": {"semver": "7.3.8"}, "workspaces": ["apps/*"]}`,
		"mono/package-lock.json":               `{}`,
		"mono/apps/a/package.json":             `{"dependencies": {"semver": "7.3.8"}}`,
		"go/go.mod":                            "module example.com/a\nrequire golang.org/x/net v0.17.0\n",
		"go/vendor/modules.txt":                "",
		"py/requirements.txt":                  "Requests[socks] == 2.30.0 ; python_version >= '3.8'\n",
		"py/.venv/pyvenv.cfg":                  "",
		"py/.venv/bin/pip":                     "",
		"py/.venv/lib/python3.11/site-packages/requests-2.30.0.dist-info/METADATA": "",
		"py/.venv/lib/python3.11/site-packages/pip-24.0.dist-info/METADATA":        "",
		"hashed/requirements.txt": "idna==3.4 --hash=sha256:00\n",
		"split/requirements.txt":  "idna==\\\n3.4\n",
		"joined/requirements.txt": "\tidna==3.4 \\\n  ; python_version >= '3.8'\n",
	} {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	one := func(file string) collectors.DependencyEntry {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		deps := collectors.InstalledDependencies(root, filepath.Join(root, file), "/"+file, string(raw))
		if len(deps) != 1 {
			t.Fatalf("%s: %+v", file, deps)
		}
		return deps[0]
	}
	if d := one("web/package.json"); d.Spec != "~7.3.0" || d.Pinned != "" || d.LockFile != "package-lock.json" || !d.WithoutDev || !d.Installed || !d.Builds || d.Workspace {
		t.Errorf("npm: %+v", d)
	}
	for _, file := range []string{"mono/package.json", "mono/apps/a/package.json"} {
		if d := one(file); !d.Workspace || d.Pinned != "7.3.8" || d.Installed || d.Builds {
			t.Errorf("%s: %+v", file, d)
		}
	}
	if d := one("go/go.mod"); !d.Vendored || !d.Builds {
		t.Errorf("Go: %+v", d)
	}
	if d := one("py/requirements.txt"); !d.Installed || d.Spec != "Requests[socks] == 2.30.0" || d.Pinned != "2.30.0" || d.Venv != "/py/.venv" || d.ToolVersion != "24.0" || d.Generated {
		t.Errorf("pip: %+v", d)
	}
	if d := one("hashed/requirements.txt"); !d.Generated || d.Venv != "" {
		t.Errorf("pip with checksums: %+v", d)
	}
	for file, split := range map[string]bool{"split/requirements.txt": true, "joined/requirements.txt": false} {
		if d := one(file); d.Split != split || d.Version != "3.4" {
			t.Errorf("%s: %+v, want split %v", file, d, split)
		}
	}
}

// Files that came with something else are not the programs of this host, and updating them breaks what brought them.
func TestDependencyScanLeavesOut(t *testing.T) {
	const vulnerable = `{"dependencies": {"semver": "7.3.8"}}`
	root := t.TempDir()
	for file, content := range map[string]string{
		"etc/os-release":       "ID=debian\nVERSION_ID=12\n",
		"etc/passwd":           "root:x:0:0::/root:/bin/sh\n",
		"srv/web/package.json": vulnerable,
		"srv/web/node_modules/express/package.json":             vulnerable,
		"srv/api/.venv/pyvenv.cfg":                              "",
		"srv/api/.venv/share/jupyter/lab/static/package.json":   vulnerable,
		"opt/az/lib/python3.12/site-packages/x/package.json":    vulnerable,
		"opt/conda/conda-meta/history":                          "",
		"opt/conda/share/jupyter/lab/static/package.json":       vulnerable,
		"opt/go/pkg/mod/example.com/a@v1.0.0/web/package.json":  vulnerable,
		"opt/go/src/go.mod":                                     "module std\n\ngo 1.24\n\nrequire golang.org/x/net v0.17.0\n",
		"opt/gitlab/embedded/service/gitlab-rails/package.json": vulnerable,
		"var/lib/dpkg/info/gitlab-ee.list":                      "/.\n/opt\n/opt/gitlab/embedded/service/gitlab-rails\n/opt/gitlab/embedded/service/gitlab-rails/package.json\n",
		"var/lib/dpkg/info/unrelated.list":                      "/srv/web/package.json.example\n",
	} {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	facts, err := (&collectors.LocalCollector{}).Collect(context.Background(), core.TargetConfig{ID: "web", LocalRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range facts {
		if f.Kind == collectors.FactRepoDependency {
			got = append(got, f.Key)
		}
	}
	if s := strings.Join(got, "\n"); s != "/srv/web/package.json:semver@7.3.8" {
		t.Errorf("got\n%s", s)
	}
}

// The commands run as the owner of the directory, with a program that this account can start.
func TestDescribeInstallations(t *testing.T) {
	const shop = "/srv/\xc9\xcc\xb5\xea" // a name in another encoding than UTF-8
	root := t.TempDir()
	for file, content := range map[string]string{
		"srv/web/package.json": "{}",
		"srv/webhook/x":        "",
		"srv/api/x":            "",
		"usr/bin/npm":          "",
		"usr/local/go/bin/go":  "",
		"home/ops/.nvm/versions/node/v9.11.2/bin/npm":  "",
		"home/ops/.nvm/versions/node/v20.19.0/bin/npm": "",
		"etc/systemd/system/web.service":               "[Service]\nWorkingDirectory=/srv/web\nExecStart=/usr/bin/node server.js\n",
		"etc/systemd/system/worker.service":            "[Service]\nExecStart=/usr/bin/node /srv/web/worker.js --port 1\n",
		"etc/systemd/system/webhook.service":           "[Service]\nWorkingDirectory=/srv/webhook\n# not /srv/web\n",
		"etc/systemd/system/mirror.service":            "[Service]\nExecStart=/mirror/srv/web/run\n",
		"etc/systemd/system/shop.service":              "[Service]\nExecStart=\"" + shop + "/run\"\n",
	} {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deps := []collectors.DependencyEntry{
		{ManifestPath: "/srv/web/package.json", Tool: "npm"}, {ManifestPath: "/srv/web/go.mod", Tool: "go"}, {ManifestPath: "/srv/api/package.json", Tool: "yarn-berry"},
		{ManifestPath: shop + "/requirements.txt", Tool: "pip", Venv: "/srv/api"}, {ManifestPath: "/requirements.txt", Tool: "pip", Venv: "/srv/api"},
	}
	collectors.DescribeInstallations(root, deps, []collectors.PasswdEntry{{Username: "root"}, {Username: "ops", UID: os.Getuid(), Home: "/home/ops"}})
	if !deps[0].OwnHome {
		t.Errorf("no home: %+v", deps[0])
	}
	for i, want := range []struct{ tool, services string }{
		{"/home/ops/.nvm/versions/node/v20.19.0/bin/npm", "web.service worker.service"},
		{"/usr/local/go/bin/go", "web.service worker.service"},
		{"", ""},
		{"", "shop.service"},
		{"", ""},
	} {
		d := deps[i]
		if d.OwnerUID == nil || *d.OwnerUID != os.Getuid() {
			t.Errorf("%s: owner %v", d.ManifestPath, d.OwnerUID)
		}
		if d.ToolPath != want.tool || strings.Join(d.Services, " ") != want.services {
			t.Errorf("%s: %+v, want %+v", d.ManifestPath, d, want)
		}
	}
}
