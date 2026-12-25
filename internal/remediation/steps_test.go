package remediation_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// v071 is what the collector of v0.7.1 prints on Debian 12, shortened. It has no part on services and sshd.
const v071 = `===KYUU_META===
host=web
collected_at=2026-12-24T18:52:38Z
os_id=debian
os_version=12
===KYUU_SECTION:passwd===
root:x:0:0:root:/root:/bin/bash
ops:x:1000:1000::/home/ops:/bin/bash
test:x:1001:1001::/home/test:/bin/bash
===KYUU_SECTION:group===
sudo:x:27:ops
===KYUU_SECTION:sudoers===
[/etc/sudoers]
%sudo	ALL=(ALL:ALL) ALL
[/etc/sudoers.d/ops]
ops ALL=(ALL) NOPASSWD:ALL
===KYUU_SECTION:authorized_keys===
[user=ops path=/home/ops/.ssh/authorized_keys]
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO1DyPDo/9xwT5LZNAwvH6Dn23DH8lM3CCMlJ/VH+dVx ops
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=54,fd=3))
tcp   LISTEN 0      511          0.0.0.0:6379      0.0.0.0:*    users:(("redis-server",pid=70,fd=6))
===KYUU_SECTION:firewall===
Status: inactive
===KYUU_SECTION:tunnels===
tailscale interface=tailscale0 ipv4=100.101.102.103/32
===KYUU_END===
`

// A fix says that the host has no systemd only when the audit read that, and what to do when it did not.
func TestFixesOnAHostWhoseServicesWereNotRead(t *testing.T) {
	services := func(content string) string {
		return strings.NewReplacer("host=web\n", "host=web\ncollector=2\n", "===KYUU_END===", content+`===KYUU_SECTION:sshd===
[sshd -T]
port 22
passwordauthentication yes
pubkeyauthentication yes
===KYUU_END===`).Replace(v071)
	}
	for name, tc := range map[string]struct {
		output string
		plans  int
		note   string
	}{
		"collector of v0.7.1":      {v071, 5, "old_collector"}, // it does not tell whether sshd takes passwords
		"part on services missing": {services(""), 6, "services_unread"},
		"part on services empty":   {services("===KYUU_SECTION:services===\n"), 6, "services_unread"},
		"OpenRC":                   {services("===KYUU_SECTION:services===\ninit=openrc\ntools=sudo\n"), 6, "need_systemd"},
		"no init system":           {services("===KYUU_SECTION:services===\ntools=sudo\npath=/etc/ssh/sshd_config\n"), 6, "need_systemd"},
	} {
		t.Run(name, func(t *testing.T) {
			plans := plansFor(t, tc.output)
			if len(plans) != tc.plans {
				t.Errorf("%d plans, want %d: %+v", len(plans), tc.plans, plans)
			}
			for _, plan := range plans {
				if len(plan.Commands) != 0 || noteCodes(plan) != tc.note {
					t.Errorf("%s = %q %q, want %s and no commands", plan.TemplateID, noteCodes(plan), plan.Commands, tc.note)
				}
			}
		})
	}
}

// ufw closes a port that one of its rules opened, on every init system. An old collector does not tell who uses the port.
func TestAnOldCollectorIsEnoughToCloseAPortWithUFW(t *testing.T) {
	active := strings.Replace(v071, "Status: inactive\n", `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
6379/tcp                   ALLOW IN    Anywhere
`, 1)
	for _, plan := range plansFor(t, active) {
		if plan.TemplateID == remediation.TemplateZT02ClosePort {
			if len(plan.Commands) != 1 || !strings.Contains(plan.Commands[0], "ufw delete allow 6379/tcp") || noteCodes(plan) != "users_cut_off" {
				t.Errorf("plan = %+v, want the commands of ufw", plan)
			}
			return
		}
	}
	t.Error("no finding for the open port")
}

// Without the confirmation the problem comes back, though the audit in between does not find it.
func TestAChangeThatNobodyConfirmed(t *testing.T) {
	output := strings.Replace(v071, "===KYUU_END===", `===KYUU_SECTION:services===
init=systemd
tools=sudo
path=/etc/ssh/sshd_config
path=/etc/systemd/system/kyuu-undo-ssh-keys.service
path=/etc/systemd/system/kyuu-undo-close-6379.service
path=/etc/systemd/system/kyuu-undo-x$(id).service
===KYUU_END===`, 1)
	var got []string
	for _, plan := range plansFor(t, output) {
		if plan.TemplateID != remediation.TemplateKeepChange {
			continue
		}
		if noteCodes(plan) != "log_in_again" || len(plan.Undo) > 0 {
			t.Errorf("plan = %+v", plan)
		}
		got = append(got, plan.Commands...)
	}
	want := []string{}
	for _, unit := range []string{"kyuu-undo-close-6379", "kyuu-undo-ssh-keys"} {
		want = append(want, fmt.Sprintf("sudo systemctl stop %[1]s.timer &&\n  sudo systemctl disable --quiet %[1]s &&\n  sudo rm /etc/systemd/system/%[1]s.service", unit))
	}
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("commands = %q\nwant %q", got, want)
	}
}

// plansFor returns the fixes for what the audit finds in the output of a collector.
func plansFor(t *testing.T, output string) []core.RemediationPlan {
	t.Helper()
	facts, err := collectors.ParseSSHOutput("ssh", core.TargetConfig{ID: "web", Host: "203.0.113.10"}, output)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	findings, err := evaluateZeroTrust(facts, now)
	if err != nil {
		t.Fatal(err)
	}
	known := &core.Config{Trust: core.TrustConfig{TrustedSSHKeyFingerprints: []string{"SHA256:known"}}}
	for _, r := range identity.DefaultRules() {
		found, err := r.Evaluate(context.Background(), core.NewEvalContext(facts, known, now))
		if err != nil {
			t.Fatal(err)
		}
		findings = append(findings, found...)
	}
	var plans []core.RemediationPlan
	for _, f := range remediation.AttachRemediations(nil, findings, facts) {
		plans = append(plans, f.Remediation)
	}
	return plans
}
