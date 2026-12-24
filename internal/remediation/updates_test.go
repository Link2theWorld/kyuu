package remediation_test

import (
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
				`nginx | head -n 1); dpkg --compare-versions "$v" ge 1.22.1-9+deb12u3 ||`, "sudo systemctl try-restart nginx.service",
			},
			absent: []string{"sshd"}, before: "no_undo,services_restart",
		},
		"dnf": {
			facts: rocky, variant: "dnf",
			evidence: map[string]any{"manager": "rpm", "packages": []string{"nginx", "nginx-mod-perl"}, "versioned_apart": []string{"nginx-mod-perl"}},
			want:     []string{"sudo nginx -t -q &&\n", "sudo dnf upgrade -y --setopt='*.skip_if_unavailable=1' 'nginx >= 1.22.1-9+deb12u3' nginx-mod-perl &&\n", "sudo systemctl try-restart nginx.service"},
			absent:   []string{"apt-get"}, before: "no_undo,services_restart",
		},
		"root without sudo": {
			facts:  append(sshHost("debian", "", nil), hostFact("host.services", "web", map[string]any{"init": "systemd", "tools": []string{"curl"}})),
			absent: []string{"sudo"}, variant: "apt", before: "no_undo,services_restart",
		},
		"sshd": {
			facts: debian, variant: "apt", evidence: map[string]any{"packages": []string{"openssh-client", "openssh-server"}, "services": []string{"ssh.service"}},
			want: []string{"sudo sshd -t &&\n", "apt-get update", "sudo systemctl try-restart ssh.service"}, before: "no_undo,services_restart", after: "second_login",
		},
		"a library that sshd and docker use": {
			facts: debian, variant: "apt",
			evidence: map[string]any{"packages": []string{"libssl3"}, "services": []string{"app@2.service", "docker.service", "ssh.service", "systemd-journald.service"}},
			want:     []string{"sudo sshd -t &&\n", "sudo systemctl try-restart app@2.service ssh.service"}, before: "no_undo,services_restart", after: "restart_for",
		},
		"no service runs it": {
			facts: debian, variant: "apt", evidence: map[string]any{"services": []string{}}, absent: []string{"systemctl"}, before: "no_undo",
		},
		"nobody read the services": {
			facts: debian, variant: "apt", evidence: map[string]any{"services": nil}, absent: []string{"systemctl"}, before: "no_undo", after: "restart_server",
		},
		"the C library": {
			facts: debian, variant: "apt", evidence: map[string]any{"packages": []string{"libc-bin", "libc6"}, "services": []string{"nginx.service", "ssh.service"}},
			absent: []string{"systemctl"}, before: "no_undo", after: "restart_server",
		},
		"the kernel": {
			facts: rocky, variant: "dnf-kernel", evidence: map[string]any{"manager": "rpm", "kernel": true, "packages": []string{"kernel-core"}, "services": []string{}},
			want: []string{"'kernel-core >= "}, absent: []string{"systemctl"}, before: "no_undo", after: "restart_server",
		},
		"Docker itself": {
			facts:    append(debian, hostFact("container.runtime", "app", map[string]any{"name": "app", "engine": "docker"})),
			evidence: map[string]any{"packages": []string{"docker.io"}, "services": []string{"docker.service"}},
			variant:  "apt-containers", absent: []string{"systemctl"}, before: "no_undo,containers_stop", after: "containers_start",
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
	broken := append(sshHost("debian", "ufw", nil), hostFact("host.meta", "web", map[string]any{
		"os_id": "debian", "os_version": "12", "unread": []string{"sshd: /etc/ssh/sshd_config: line 3: Bad configuration option: PermitRotLogin (sshd -T)"},
	}))
	for name, tc := range map[string]struct {
		facts    []core.Fact
		evidence map[string]any
		fixed    string
		code     string
		text     string
	}{
		"held by apt":           {debian, map[string]any{"held": []string{"nginx-common"}}, "2", "held_apt", "sudo apt-mark unhold nginx-common"},
		"held by dnf":           {sshHost("rocky", "firewalld", nil), map[string]any{"manager": "rpm", "held": []string{"nginx"}}, "2", "held_dnf", "versionlock.list"},
		"not in the sources":    {debian, map[string]any{"newest_offered": "1.22.1-9"}, "2", "not_offered", "have 1.22.1-9 at most"},
		"broken sshd":           {broken, map[string]any{"packages": []string{"openssh-server"}}, "2", "sshd_broken", "line 3: Bad configuration option"},
		"kernel not started":    {debian, map[string]any{"kernel": true, "waits_for_restart": "6.1.119-1"}, "2", "kernel_waits", "6.1.119-1"},
		"no fixed version":      {debian, nil, "", "no_fix_yet", "port 443"},
		"image":                 {debian, map[string]any{"manager": "container_image", "container": "llm"}, "2", "image_update", "container llm"},
		"version of a service":  {debian, map[string]any{"manager": "service_version"}, "2", "update_by_hand", "to 2 or later"},
		"Alpine Linux":          {sshHost("alpine", "", nil), map[string]any{"manager": "apk"}, "2", "update_by_hand", "nginx"},
		"kernel without a meta": {debian, map[string]any{"kernel": true, "packages": []string{}}, "2", "update_by_hand", "nginx"},
		"odd package name":      {debian, map[string]any{"packages": []string{"nginx --reinstall"}}, "2", "update_by_hand", "nginx"},
		"no host":               {nil, nil, "2", "no_access", "kyuu init"},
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
