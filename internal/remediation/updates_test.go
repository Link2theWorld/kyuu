package remediation_test

import (
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// packageFinding is what the audit reports about nginx, with the given evidence in place of its own.
func packageFinding(evidence map[string]any) core.Finding {
	f := core.Finding{
		RuleID: "nday.vuln_package", Severity: core.RiskHigh,
		Asset: core.Asset{Type: "package", ID: "web:pkg:nginx", Host: "web", Name: "nginx", Scope: core.AssetScopeHost},
		Vuln:  &core.VulnIntel{Package: "nginx", InstalledVersion: "1.22.1-9", FixedVersion: "1.22.1-9+deb12u3", CVE: "CVE-2099-0001"},
		Evidence: map[string]any{
			"package": "nginx", "packages": []string{"nginx", "nginx-common"}, "manager": "dpkg", "fixed_version": "1.22.1-9+deb12u3",
			"services": []string{"nginx.service"}, "port": 443,
		},
	}
	for k, v := range evidence {
		if f.Evidence[k] = v; v == nil {
			delete(f.Evidence, k)
		}
	}
	return f
}

func TestUpgradePackage(t *testing.T) {
	debian, rocky := sshHost("debian", "ufw", nil), sshHost("rocky", "firewalld", nil)
	noSSHD := slices.DeleteFunc(sshHost("rocky", "firewalld", nil), func(f core.Fact) bool { return f.Kind == "host.sshd" })
	for name, tc := range map[string]struct {
		facts    []core.Fact
		evidence map[string]any
		variant  string
		want     []string // in this order
		absent   []string
		before   string
		after    string
	}{
		"apt": {
			facts: debian, variant: "apt",
			want: []string{
				"sudo nginx -t -q &&\n", "sudo sh -c 'apt-get update || true' &&\n", "sudo env DEBIAN_FRONTEND=noninteractive", "--only-upgrade", "--force-confold", " nginx nginx-common &&\n",
				`nginx | head -n 1); dpkg --compare-versions "$v" ge 1.22.1-9+deb12u3 ||`, "sudo nginx -t -q &&\n", "sudo systemctl try-restart nginx.service",
			},
			absent: []string{"sshd"}, before: "no_undo,services_restart",
		},
		"dnf": {
			facts: rocky, variant: "dnf",
			evidence: map[string]any{"manager": "rpm", "packages": []string{"nginx", "nginx-mod-perl"}, "versioned_apart": []string{"nginx-mod-perl"}},
			want: []string{
				"sudo sshd -t &&\n", "sudo nginx -t -q &&\n", "sudo dnf upgrade -y --setopt='*.skip_if_unavailable=1' 'nginx >= 1.22.1-9+deb12u3' nginx-mod-perl &&\n",
				"for p in nginx; do", `--whatprovides "$p >= 1.22.1-9+deb12u3"`, "sudo sshd -t &&\n", "sudo nginx -t -q &&\n", "sudo systemctl try-restart nginx.service",
			},
			absent: []string{"apt-get"}, before: "no_undo,services_restart", after: "second_login",
		},
		"apt, a package that Debian built once more": {
			facts: debian, variant: "apt", evidence: map[string]any{"packages": []string{"nginx"}, "versioned_apart": []string{"nginx"}},
			want: []string{"apt-get install", " nginx &&\n"}, before: "no_undo,services_restart",
		},
		"root without sudo": {
			facts:  append(sshHost("debian", "", nil), hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{"curl"}})),
			absent: []string{"sudo"}, variant: "apt", before: "no_undo,services_restart",
		},
		"sshd": {
			facts: debian, variant: "apt", evidence: map[string]any{"packages": []string{"openssh-client", "openssh-server"}, "services": []string{"ssh.service"}},
			want: []string{
				"sudo mkdir -p -m 755 /run/sshd &&\n", "sudo sshd -t &&\n", "apt-get update",
				"sudo mkdir -p -m 755 /run/sshd &&\n", "sudo sshd -t &&\n", "sudo systemctl try-restart ssh.service",
			}, before: "no_undo,services_restart", after: "second_login",
		},
		"a library that sshd and docker use": {
			facts: debian, variant: "apt",
			evidence: map[string]any{"packages": []string{"libssl3"}, "services": []string{"app@2.service", "docker.service", "ssh.service", "systemd-journald.service"}},
			want:     []string{"sudo sshd -t &&\n", "apt-get install", "sudo sshd -t &&\n", "sudo systemctl try-restart app@2.service ssh.service"},
			before:   "no_undo,services_restart", after: "second_login,restart_for",
		},
		"no service runs it": {
			facts: debian, variant: "apt", evidence: map[string]any{"services": []string{}}, absent: []string{"systemctl"}, before: "no_undo",
		},
		"nobody read the services": {
			facts: debian, variant: "apt", evidence: map[string]any{"services": nil},
			want: []string{"sudo sshd -t &&\n", "apt-get install", "sudo sshd -t"}, absent: []string{"systemctl"}, before: "no_undo", after: "second_login,restart_server",
		},
		"the C library": {
			facts: debian, variant: "apt", evidence: map[string]any{"packages": []string{"libc-bin", "libc6"}, "services": []string{"nginx.service", "ssh.service"}},
			want: []string{"sudo sshd -t &&\n", "apt-get install", "sudo sshd -t"}, absent: []string{"systemctl", "nginx -t"}, before: "no_undo", after: "second_login,restart_server",
		},
		"the kernel": {
			facts: rocky, variant: "dnf-kernel", evidence: map[string]any{"manager": "rpm", "kernel": true, "packages": []string{"kernel-core"}, "services": []string{}},
			want: []string{"sudo sshd -t &&\n", "'kernel-core >= ", "for p in kernel-core; do", "sudo sshd -t"}, absent: []string{"systemctl"}, before: "no_undo", after: "second_login,restart_server",
		},
		"the kernel, on a server without sshd": {
			facts: noSSHD, variant: "dnf-kernel", evidence: map[string]any{"manager": "rpm", "kernel": true, "packages": []string{"kernel-core"}, "services": []string{}},
			want: []string{"'kernel-core >= "}, absent: []string{"sshd"}, before: "no_undo", after: "restart_server",
		},
		"OpenSSL of a Red Hat system, with an old sshd": {
			facts: rocky, variant: "dnf", evidence: map[string]any{
				"manager": "rpm", "packages": []string{"openssl", "openssl-libs"}, "first": "openssh-server >= 8.7p1-38", "services": []string{"auditd.service", "nginx.service", "sshd.service"},
			},
			want: []string{
				"sudo sshd -t &&\n", "sudo dnf upgrade -y --setopt='*.skip_if_unavailable=1' 'openssh-server >= 8.7p1-38' &&\n",
				"'openssl >= 1.22.1-9+deb12u3' 'openssl-libs >= 1.22.1-9+deb12u3' &&\n", "for p in openssl openssl-libs; do", "sudo sshd -t &&\n",
				"sudo systemctl try-restart nginx.service sshd.service",
			},
			absent: []string{"auditd"}, before: "no_undo,sshd_first,services_restart", after: "second_login,restart_for",
		},
		"another program, with an old sshd": {
			facts: rocky, variant: "dnf", evidence: map[string]any{"manager": "rpm", "packages": []string{"curl"}, "first": "openssh-server >= 8.7p1-38", "services": []string{}},
			want:   []string{"sudo sshd -t &&\n", " 'openssh-server >= 8.7p1-38' &&\n", " 'curl >= 1.22.1-9+deb12u3' &&\n", "for p in curl; do", "sudo sshd -t"},
			absent: []string{"systemctl"}, before: "no_undo,sshd_first", after: "second_login",
		},
		"Docker": {
			facts:    append(debian, hostFact("container.runtime", "app", map[string]any{"name": "app", "engine": "docker"})),
			evidence: map[string]any{"packages": []string{"docker.io"}, "services": []string{"docker.service"}},
			want:     []string{"apt-get install", "sudo systemctl daemon-reload &&\n", "sudo systemctl try-restart docker.service"},
			variant:  "apt-containers", before: "no_undo,containers_stop", after: "containers_start",
		},
		"Docker of Fedora": {
			facts:    append(rocky, hostFact("container.runtime", "app", map[string]any{"name": "app", "engine": "docker"})),
			evidence: map[string]any{"manager": "rpm", "packages": []string{"docker-cli", "moby-engine"}, "services": []string{"docker.service"}},
			want:     []string{"sudo systemctl daemon-reload &&\n", "sudo systemctl try-restart docker.service"},
			variant:  "dnf-containers", before: "no_undo,containers_stop", after: "second_login,containers_start",
		},
		"Docker without a container": {
			facts: debian, evidence: map[string]any{"packages": []string{"docker.io"}, "services": []string{"docker.service"}},
			want: []string{"sudo systemctl try-restart docker.service"}, variant: "apt", before: "no_undo,services_restart",
		},
		"containerd, whose containers go on": {
			facts:    append(debian, hostFact("container.runtime", "app", map[string]any{"name": "app", "engine": "docker"})),
			evidence: map[string]any{"packages": []string{"containerd"}, "services": []string{"containerd.service"}},
			want:     []string{"sudo systemctl try-restart containerd.service"}, variant: "apt", before: "no_undo,services_restart",
		},
		"one of the holes has no fixed version": {
			facts: debian, variant: "apt", evidence: map[string]any{"open_holes": []string{"CVE-2099-0002"}, "reachability": "public_inferred"},
			want: []string{"apt-get install"}, before: "no_undo,services_restart,rest_unfixed,close_until_fixed",
		},
		"a unit with a name that a shell reads": {
			facts: debian, variant: "apt", evidence: map[string]any{"services": []string{"a$(id).service"}}, absent: []string{"$(id)"}, before: "no_undo",
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := remediation.AttachRemediations(nil, []core.Finding{packageFinding(tc.evidence)}, tc.facts)[0].Remediation
			if plan.TemplateID != remediation.TemplateNDAY01UpgradePackage || plan.Variant != tc.variant || len(plan.Commands) != 1 || len(plan.Undo) != 0 {
				t.Fatalf("plan = %+v, want the variant %q and no way back", plan, tc.variant)
			}
			inOrder(t, plan.Commands[0], tc.want)
			for _, a := range tc.absent {
				if strings.Contains(plan.Commands[0], a) {
					t.Errorf("%q in\n%s", a, plan.Commands[0])
				}
			}
			after := noteCodes(core.RemediationPlan{Before: plan.After})
			if before := noteCodes(plan); before != tc.before || after != tc.after {
				t.Errorf("notes before %q and after %q, want %q and %q", before, after, tc.before, tc.after)
			}
		})
	}
}

// A command that cannot bring the fixed version, or that would cut off its user, makes way for the reason.
func TestUpgradePackageWithoutCommands(t *testing.T) {
	debian := sshHost("debian", "ufw", nil)
	broken := func(osID string) []core.Fact {
		return append(sshHost(osID, "ufw", nil), hostFact("host.meta", "web", map[string]any{
			"os_id": osID, "os_version": "1", "unread": []string{"sshd: /etc/ssh/sshd_config: line 3: Bad configuration option: PermitRotLogin (sshd -T)"},
		}))
	}
	for name, tc := range map[string]struct {
		facts    []core.Fact
		evidence map[string]any
		fixed    string
		code     string
		text     string
	}{
		"held by apt":                       {debian, map[string]any{"held": []string{"nginx-common"}}, "2", "held_apt", "sudo apt-mark unhold nginx-common"},
		"held by dnf":                       {sshHost("rocky", "firewalld", nil), map[string]any{"manager": "rpm", "held": []string{"nginx"}}, "2", "held_dnf", "versionlock.list"},
		"not in the sources":                {debian, map[string]any{"newest_offered": "1.22.1-9"}, "2", "not_offered", "have 1.22.1-9 at most"},
		"broken sshd":                       {broken("debian"), map[string]any{"packages": []string{"openssh-server"}}, "2", "sshd_broken", "line 3: Bad configuration option"},
		"library of broken sshd":            {broken("debian"), map[string]any{"packages": []string{"libssl3"}, "services": []string{"nginx.service", "ssh.service"}}, "2", "sshd_broken", "line 3: Bad configuration option"},
		"broken sshd, a new kernel":         {broken("debian"), map[string]any{"kernel": true, "packages": []string{"linux-image-amd64"}}, "2", "sshd_broken", "line 3: Bad configuration option"},
		"broken sshd, kernel to be started": {broken("debian"), map[string]any{"kernel": true, "waits_for_restart": "6.1.119-1"}, "2", "sshd_broken", "line 3: Bad configuration option"},
		"broken sshd, dnf":                  {broken("rocky"), map[string]any{"manager": "rpm"}, "2", "sshd_broken", "line 3: Bad configuration option"},
		"nothing with the version": {
			sshHost("rocky", "firewalld", nil), map[string]any{"manager": "rpm", "packages": []string{"device-mapper"}, "versioned_apart": []string{"device-mapper"}}, "2", "update_by_hand", "nginx",
		},
		"kernel not started":     {debian, map[string]any{"kernel": true, "waits_for_restart": "6.1.119-1"}, "2", "kernel_waits", "6.1.119-1"},
		"service in a container": {debian, map[string]any{"manager": "service_version", "container": "llm"}, "2", "image_update", "container llm"},
		"image":                  {debian, map[string]any{"manager": "container_image", "container": "llm"}, "2", "image_update", "container llm"},
		"version of a service":   {debian, map[string]any{"manager": "service_version"}, "2", "update_by_hand", "to 2 or later"},
		"Alpine Linux":           {sshHost("alpine", "", nil), map[string]any{"manager": "apk"}, "2", "update_by_hand", "nginx"},
		"kernel without a meta":  {debian, map[string]any{"kernel": true, "packages": []string{}}, "2", "update_by_hand", "nginx"},
		"odd package name":       {debian, map[string]any{"packages": []string{"nginx --reinstall"}}, "2", "update_by_hand", "nginx"},
		"no host":                {nil, nil, "2", "no_access", "kyuu init"},
	} {
		t.Run(name, func(t *testing.T) {
			f := packageFinding(tc.evidence)
			f.Vuln.FixedVersion = tc.fixed
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, tc.facts)[0].Remediation
			if len(plan.Commands) != 0 || noteCodes(plan) != tc.code || !strings.Contains(plan.Before[0].Text, tc.text) {
				t.Errorf("plan = %+v, want no commands and %s with %q", plan, tc.code, tc.text)
			}
		})
	}
}

// Without a fixed version, the port that attackers use can be closed, but never the one through which the
// administrators log in.
func TestNoFixedVersionYet(t *testing.T) {
	keysOnly := sshHost("debian", "ufw", nil)
	passwords := sshHost("debian", "ufw", nil, hostFact("host.user", "admin", map[string]any{
		"username": "admin", "uid": 1000, "interactive_shell": true, "has_password": true,
	}))
	for _, f := range passwords {
		if f.Kind == "host.sshd" {
			f.Data["password_auth"], f.Data["ports"] = true, []int{22, 2222}
		}
	}
	for name, tc := range map[string]struct {
		facts    []core.Fact
		evidence map[string]any
		want     string
	}{
		"a web server": {keysOnly, map[string]any{"reachability": "public_inferred"}, "no_fix_yet,close_until_fixed"},
		"a web server that only this server reaches": {keysOnly, map[string]any{"reachability": "local_only"}, "no_fix_yet"},
		"a program without a port":                   {keysOnly, map[string]any{"reachability": "local_only", "port": nil}, "no_fix_yet"},
		"the login, with keys only":                  {keysOnly, map[string]any{"reachability": "public_inferred", "port": 22}, "no_fix_yet"},
		"the login, also with passwords":             {passwords, map[string]any{"reachability": "public_inferred", "port": 22}, "no_fix_yet,tighten_login"},
		"the login on another port":                  {passwords, map[string]any{"reachability": "public_inferred", "port": 2222}, "no_fix_yet,tighten_login"},
		"the login on the port of the old settings":  {passwords, map[string]any{"reachability": "public_inferred", "port": 2022, "packages": []string{"openssh-server"}}, "no_fix_yet,tighten_login"},
		"an image whose port is not a login":         {passwords, map[string]any{"reachability": "public_inferred", "port": 8080, "manager": "container_image", "container": "llm"}, "no_fix_yet,close_until_fixed"},
		"a library of a web server":                  {passwords, map[string]any{"reachability": "public_inferred", "loaded_by": "nginx"}, "no_fix_yet"},
	} {
		t.Run(name, func(t *testing.T) {
			f := packageFinding(tc.evidence)
			f.Vuln.FixedVersion = ""
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, tc.facts)[0].Remediation
			if got := noteCodes(plan); len(plan.Commands) != 0 || got != tc.want {
				t.Errorf("notes = %q, want %q (commands %q)", got, tc.want, plan.Commands)
			}
		})
	}
}

// dependencyFinding is what the audit reports about semver in a program of the account web, with the given evidence in
// place of its own.
func dependencyFinding(evidence map[string]any) core.Finding {
	f := core.Finding{
		RuleID: "nday.vuln_dependency", Severity: core.RiskHigh,
		Asset: core.Asset{Type: "dependency", ID: "web:repo:/srv/web/package.json", Host: "web", Name: "semver", Scope: core.AssetScopeRepo},
		Evidence: map[string]any{
			"package": "semver", "installed_version": "7.3.8", "fixed_version": "7.5.2", "osv_id": "GHSA-c2qf-rxjj-qqgw", "manifest_path": "/srv/web/package.json",
			"spec": "7.3.8", "pinned": "7.3.8", "section": "dependencies", "tool": "npm", "tool_path": "/usr/bin/npm", "lock_file": "package-lock.json",
			"installed": true, "without_dev": true, "owner_uid": 990, "own_home": false, "services": []string{"web.service"},
		},
	}
	for k, v := range evidence {
		if f.Evidence[k] = v; v == nil {
			delete(f.Evidence, k)
		}
	}
	return f
}

func dependencyHost(tools ...string) []core.Fact {
	return append(sshHost("debian", "ufw", nil),
		hostFact("host.user", "root", map[string]any{"username": "root", "uid": 0}),
		hostFact("host.user", "web", map[string]any{"username": "web", "uid": 990}),
		hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": append(tools, "curl")}))
}

var pythonEvidence = map[string]any{
	"package": "idna", "installed_version": "3.6", "fixed_version": "3.7", "manifest_path": "/srv/api/requirements.txt", "spec": "idna==3.6", "pinned": "3.6",
	"tool": "pip", "tool_path": nil, "tool_version": "24.0", "venv_path": "/srv/api/.venv", "lock_file": nil, "own_home": true, "services": []string{},
}

func TestUpgradeDependency(t *testing.T) {
	for name, tc := range map[string]struct {
		evidence map[string]any
		without  string // a tool that the host lacks
		variant  string
		command  string
		undo     string
		before   string
		after    string
	}{
		"npm": {
			variant: "npm",
			command: `sudo -u web sh -c 'cd /srv/web && export HOME=$(mktemp -d) && NODE_ENV=production npm install --no-audit --no-fund --save-exact semver@7.5.2'`,
			undo:    `sudo -u web sh -c 'cd /srv/web && export HOME=$(mktemp -d) && NODE_ENV=production npm install --no-audit --no-fund --save-exact semver@7.3.8'`,
			after:   "restart_app_services",
		},
		"npm of a version manager, without a lock file": {
			evidence: map[string]any{
				"tool_path": "/home/web/.nvm/versions/node/v20.19.0/bin/npm", "own_home": true, "spec": "^7.0.0", "pinned": nil, "section": "optionalDependencies",
				"lock_file": nil, "without_dev": nil, "builds": true, "services": []string{},
			},
			variant: "npm",
			command: `sudo -u web sh -c 'cd /srv/web && PATH=/home/web/.nvm/versions/node/v20.19.0/bin:$PATH npm install --no-audit --no-fund --save-prefix=^ --save-optional --no-package-lock semver@7.5.2'`,
			undo:    `sudo -u web sh -c 'cd /srv/web && PATH=/home/web/.nvm/versions/node/v20.19.0/bin:$PATH npm install --no-audit --no-fund --save-prefix=^ --save-optional --no-package-lock semver@7.3.8'`,
			after:   "rebuild_app,restart_app",
		},
		"pnpm": {
			evidence: map[string]any{"tool": "pnpm", "tool_path": "/usr/local/bin/pnpm", "own_home": true, "spec": "~7.3.0", "pinned": nil, "lock_file": "pnpm-lock.yaml"},
			variant:  "pnpm",
			command:  `sudo -u web sh -c 'cd /srv/web && PATH=/usr/local/bin:$PATH pnpm add --save-prefix=~ --prod semver@7.5.2'`,
			undo:     `sudo -u web sh -c 'cd /srv/web && PATH=/usr/local/bin:$PATH pnpm add --save-prefix=~ --prod semver@7.3.8'`,
			after:    "restart_app_services",
		},
		"yarn as root, without sudo": {
			evidence: map[string]any{"tool": "yarn", "tool_path": "/usr/bin/yarn", "own_home": true, "spec": "^7.0.0", "pinned": nil, "lock_file": "yarn.lock", "owner_uid": 0},
			without:  "sudo", variant: "yarn",
			command: `sh -c 'cd /srv/web && NODE_ENV=production yarn upgrade semver@^7.5.2'`,
			undo:    `sh -c 'cd /srv/web && NODE_ENV=production yarn upgrade --exact semver@7.3.8'`,
			after:   "restart_app_services",
		},
		"another account, without sudo": {
			evidence: map[string]any{"own_home": true, "without_dev": nil}, without: "sudo", variant: "npm",
			command: `runuser -s /bin/sh -c 'cd /srv/web && npm install --no-audit --no-fund --save-exact semver@7.5.2' web`,
			undo:    `runuser -s /bin/sh -c 'cd /srv/web && npm install --no-audit --no-fund --save-exact semver@7.3.8' web`,
			after:   "restart_app_services",
		},
		"Go with a vendor directory": {
			evidence: map[string]any{
				"package": "golang.org/x/net", "installed_version": "v0.17.0", "fixed_version": "0.23.0", "manifest_path": "/srv/worker/go.mod", "tool": "go",
				"tool_path": "/usr/local/go/bin/go", "lock_file": nil, "spec": nil, "pinned": nil, "installed": nil, "vendored": true, "builds": true, "owner_uid": 0, "own_home": true,
			},
			variant: "go",
			command: `sudo sh -c 'cd /srv/worker && PATH=/usr/local/go/bin:$PATH go get golang.org/x/net@v0.23.0 && PATH=/usr/local/go/bin:$PATH go mod vendor'`,
			undo:    `sudo sh -c 'cd /srv/worker && PATH=/usr/local/go/bin:$PATH go get golang.org/x/net@v0.17.0 && PATH=/usr/local/go/bin:$PATH go mod vendor'`,
			after:   "rebuild_app,restart_app_services",
		},
		"pip": {
			evidence: pythonEvidence, variant: "pip", before: "undo_dependency,pip_conflict",
			command: `sudo -u web sh -c 'cd /srv/api && sed -E "s/^([[:space:]]*idna==)3\.6([^0-9A-Za-z.]|\$)/\13.7\2/" requirements.txt > requirements.new && ` +
				`{ if grep -Eq "^([[:space:]]*idna==)3\.7([^0-9A-Za-z.]|\$)" requirements.new; then .venv/bin/pip install --disable-pip-version-check -r requirements.new && ` +
				`cp requirements.new requirements.txt; else echo "requirements.txt: idna==3.6 not found"; false; fi; s=$?; rm requirements.new; exit $s; }'`,
			undo: `sudo -u web sh -c 'cd /srv/api && sed -E "s/^([[:space:]]*idna==)3\.7([^0-9A-Za-z.]|\$)/\13.6\2/" requirements.txt > requirements.new && ` +
				`{ if grep -Eq "^([[:space:]]*idna==)3\.6([^0-9A-Za-z.]|\$)" requirements.new; then .venv/bin/pip install --disable-pip-version-check -r requirements.new && ` +
				`cp requirements.new requirements.txt; else echo "requirements.txt: idna==3.7 not found"; false; fi; s=$?; rm requirements.new; exit $s; }'`,
			after: "restart_app",
		},
		"pip with a range": {
			evidence: with(pythonEvidence, map[string]any{"spec": "idna>=3.0,<4", "pinned": nil}), variant: "pip", before: "undo_dependency,pip_conflict",
			command: `sudo -u web sh -c 'cd /srv/api && .venv/bin/pip install --disable-pip-version-check -r requirements.txt '\''idna==3.7'\'''`,
			undo:    `sudo -u web sh -c 'cd /srv/api && .venv/bin/pip install --disable-pip-version-check -r requirements.txt '\''idna==3.6'\'''`,
			after:   "restart_app",
		},
		"one of the holes has no fixed version": {
			evidence: with(pythonEvidence, map[string]any{"spec": "idna>=3.0,<4", "pinned": nil, "open_holes": []string{"CVE-2099-0002"}}), variant: "pip", before: "rest_unfixed,undo_dependency,pip_conflict",
			command: `sudo -u web sh -c 'cd /srv/api && .venv/bin/pip install --disable-pip-version-check -r requirements.txt '\''idna==3.7'\'''`,
			undo:    `sudo -u web sh -c 'cd /srv/api && .venv/bin/pip install --disable-pip-version-check -r requirements.txt '\''idna==3.6'\'''`,
			after:   "restart_app",
		},
		"a new major version": {
			evidence: map[string]any{"package": "axios", "spec": "0.27.2", "pinned": "0.27.2", "installed_version": "0.27.2", "fixed_version": "1.6.0", "own_home": true},
			variant:  "npm", before: "major_change,undo_dependency",
			command: `sudo -u web sh -c 'cd /srv/web && NODE_ENV=production npm install --no-audit --no-fund --save-exact axios@1.6.0'`,
			undo:    `sudo -u web sh -c 'cd /srv/web && NODE_ENV=production npm install --no-audit --no-fund --save-exact axios@0.27.2'`,
			after:   "restart_app_services",
		},
		"a name that looks like a secret": {
			evidence: map[string]any{"package": "jsonwebtoken", "spec": "^8.5.1", "pinned": nil, "installed_version": "8.5.1", "fixed_version": "9.0.0", "own_home": true},
			variant:  "npm", before: "major_change,undo_dependency",
			command: `sudo -u web sh -c 'cd /srv/web && NODE_ENV=production npm install --no-audit --no-fund --save-prefix=^ jsonwebtoken@9.0.0'`,
			undo:    `sudo -u web sh -c 'cd /srv/web && NODE_ENV=production npm install --no-audit --no-fund --save-prefix=^ jsonwebtoken@8.5.1'`,
			after:   "restart_app_services",
		},
	} {
		t.Run(name, func(t *testing.T) {
			tools := []string{"sudo"}
			if tc.without == "sudo" {
				tools = nil
			}
			f := dependencyFinding(tc.evidence)
			f.SetEvidence(f.Evidence) // what a secret could be is taken out
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, dependencyHost(tools...))[0].Remediation
			if plan.TemplateID != remediation.TemplateNDAY02UpgradeDependency || plan.Variant != tc.variant || len(plan.Commands) != 1 || len(plan.Undo) != 1 {
				t.Fatalf("plan = %+v, want the variant %q", plan, tc.variant)
			}
			if plan.Commands[0] != tc.command {
				t.Errorf("commands\n%s\nwant\n%s", plan.Commands[0], tc.command)
			}
			if plan.Undo[0] != tc.undo {
				t.Errorf("undo\n%s\nwant\n%s", plan.Undo[0], tc.undo)
			}
			after := noteCodes(core.RemediationPlan{Before: plan.After})
			if before := noteCodes(plan); before != cmp.Or(tc.before, "undo_dependency") || after != tc.after+",source_too" {
				t.Errorf("notes before %q and after %q", before, after)
			}
		})
	}
}

// What a command cannot do, or what nobody tried, stays with the user.
func TestUpgradeDependencyWithoutCommands(t *testing.T) {
	for name, tc := range map[string]struct {
		evidence map[string]any
		code     string
	}{
		"yarn from version 2 on":         {map[string]any{"tool": "yarn-berry"}, "dependency_by_hand"},
		"bun":                            {map[string]any{"tool": "bun"}, "dependency_by_hand"},
		"a lock file of a workspace":     {map[string]any{"workspace": true}, "dependency_by_hand"},
		"not installed on this host":     {map[string]any{"installed": nil}, "dependency_by_hand"},
		"no package manager":             {map[string]any{"tool_path": nil}, "dependency_by_hand"},
		"an account nobody knows":        {map[string]any{"owner_uid": 4711}, "dependency_by_hand"},
		"files of several accounts":      {map[string]any{"owner_uid": nil}, "dependency_by_hand"},
		"the manifest is ahead":          {map[string]any{"spec": "7.6.0", "pinned": "7.6.0"}, "dependency_by_hand"},
		"a directory that a shell reads": {map[string]any{"manifest_path": "/srv/$(id)/package.json"}, "dependency_by_hand"},
		"a name that a shell reads":      {map[string]any{"package": "a$(id)"}, "dependency_by_hand"},
		"a module in place of another":   {map[string]any{"tool": "go", "tool_path": "/usr/bin/go", "replaced": true}, "dependency_by_hand"},
		"a requirement on two lines":     {with(pythonEvidence, map[string]any{"split": true}), "dependency_by_hand"},
		"requirements with checksums":    {map[string]any{"tool": "pip", "tool_version": "24.0", "venv_path": "/srv/web/.venv", "generated": true}, "dependency_by_hand"},
		"no virtual environment":         {map[string]any{"tool": "pip", "tool_version": nil, "venv_path": nil}, "dependency_by_hand"},
		"pip that ignores conflicts":     {map[string]any{"tool": "pip", "tool_version": "20.2.4", "venv_path": "/srv/web/.venv"}, "dependency_by_hand"},
		"no fixed version":               {map[string]any{"fixed_version": ""}, "no_fixed_dependency"},
		"a package of Composer":          {map[string]any{"tool": "composer", "manifest_path": "/var/www/shop/composer.lock"}, "dependency_by_hand"},
		"a web shop":                     {map[string]any{"tool": "composer", "program": "WooCommerce"}, "update_shop"},
		"a web shop with patches":        {map[string]any{"tool": "composer", "program": "Magento Open Source", "fixed_version": "", "patches_from": "Adobe", "open_holes": []string{"CVE-2099-0001"}}, "vendor_patches"},
		"malicious":                      {map[string]any{"osv_id": "MAL-2099-0001"}, "malicious_package"},
	} {
		t.Run(name, func(t *testing.T) {
			f := dependencyFinding(tc.evidence)
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, dependencyHost("sudo"))[0].Remediation
			if len(plan.Commands) != 0 || noteCodes(plan) != tc.code {
				t.Errorf("plan = %+v, want no commands and %s", plan, tc.code)
			}
		})
	}
	if plan := remediation.AttachRemediations(nil, []core.Finding{dependencyFinding(nil)}, nil)[0].Remediation; noteCodes(plan) != "no_access" {
		t.Errorf("without a host: %+v", plan)
	}
}

func TestUpgradeDependencyInRepository(t *testing.T) {
	for want, evidence := range map[string]map[string]any{
		"npm install --no-audit --no-fund --save-exact semver@7.5.2":               {"manifest_path": "package.json"},
		"cd web/app && npm install --no-audit --no-fund --save-exact semver@7.5.2": {"manifest_path": "web/app/package.json"},
		"": pythonEvidence,
	} {
		plan := remediation.InRepository(dependencyFinding(evidence))
		if got := strings.Join(plan.Commands, "\n"); got != want || len(plan.Undo) != 0 || (want == "") != (noteCodes(plan) == "dependency_by_hand") {
			t.Errorf("%v: %+v, want %q", evidence, plan, want)
		}
	}
}

// The pip in this test stands for one that finds a conflict, or none. The command never succeeds without the change.
func TestRequirementsChangeOnlyWithTheirPackages(t *testing.T) {
	const before = "requests==2.31.0\n\t idna==3.6 ; python_version >= \"3.9\"\nidna==3.65; python_version < \"3.9\"\nidna-ssl==3.6\n"
	const after = "requests==2.31.0\n\t idna==3.7 ; python_version >= \"3.9\"\nidna==3.65; python_version < \"3.9\"\nidna-ssl==3.6\n"
	const other = "requests==2.31.0\nidna==3.5\nidna-ssl==3.6\n"
	for name, tc := range map[string]struct {
		have, pip, want string
		fails           bool
	}{
		"the packages fit":       {before, "exit 0", after, false},
		"a conflict":             {before, "exit 1", before, true},
		"the command once more":  {after, "exit 0", after, false},
		"somebody was faster":    {other, "exit 0", other, true},
		"a line that continues":  {"idna==\\\n3.6\n", "exit 0", "idna==\\\n3.6\n", true},
		"nothing but the change": {"idna==3.6", "exit 0", "idna==3.7", false},
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "requirements.txt")
		if err := os.MkdirAll(filepath.Join(dir, ".venv", "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".venv", "bin", "pip"), []byte("#!/bin/sh\ntest -s requirements.new || exit 3\n"+tc.pip+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(tc.have), 0o644); err != nil {
			t.Fatal(err)
		}
		plan := remediation.AttachRemediations(nil, []core.Finding{dependencyFinding(pythonEvidence)}, dependencyHost("sudo"))[0].Remediation
		line := strings.NewReplacer("sudo -u web ", "", "cd /srv/api", "cd "+dir).Replace(plan.Commands[0])
		out, err := exec.Command("sh", "-c", line).CombinedOutput()
		if raw, _ := os.ReadFile(file); string(raw) != tc.want || (err != nil) != tc.fails {
			t.Errorf("%s: %v\n%s\nrequirements.txt:\n%s", name, err, out, raw)
		}
		if _, err := os.Stat(filepath.Join(dir, "requirements.new")); err == nil {
			t.Errorf("%s: requirements.new stays behind", name)
		}
	}
}
