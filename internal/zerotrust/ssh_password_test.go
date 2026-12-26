package zerotrust_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// The finding is about who gets in with a password alone, not about the setting by itself.
func TestSSHPasswordLogin(t *testing.T) {
	type data = map[string]any
	ops := data{"username": "ops", "uid": 1000, "interactive_shell": true, "has_password": true, "groups": []string{"sudo"}}
	with := func(base data, more data) data {
		out := data{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	root := with(ops, data{"username": "root", "uid": 0, "groups": []string{"root"}})
	for name, tc := range map[string]struct {
		sshd     data
		users    []data
		tunnel   bool // sshd answers in the tunnel only
		want     string
		severity core.RiskLevel // of the finding about the open port
	}{
		"password of an administrator": {users: []data{ops}, want: "HIGH [ops]", severity: core.RiskMedium},
		"passwords off":                {sshd: data{"password_auth": false}, users: []data{ops}, severity: core.RiskLow},
		"password after a key":         {sshd: data{"authenticationmethods": "publickey,password"}, users: []data{ops}, severity: core.RiskLow},
		"password as another way in":   {sshd: data{"authenticationmethods": "publickey,password password"}, users: []data{ops}, want: "HIGH [ops]", severity: core.RiskMedium},
		"nobody has a password":        {users: []data{with(ops, data{"has_password": false})}, severity: core.RiskMedium},
		"password states not read":     {users: []data{{"username": "ops", "uid": 1000, "interactive_shell": true}}, want: "HIGH []", severity: core.RiskMedium},
		"no shell":                     {users: []data{with(ops, data{"interactive_shell": false})}, severity: core.RiskMedium},
		"not in AllowUsers":            {sshd: data{"allowusers": "deploy"}, users: []data{ops}, severity: core.RiskMedium},
		"root needs a key":             {sshd: data{"root_login": "without-password"}, users: []data{root}, severity: core.RiskMedium},
		"root with a password":         {sshd: data{"root_login": "yes"}, users: []data{root, ops}, want: "HIGH [root ops]", severity: core.RiskMedium},
		"empty password allowed":       {sshd: data{"empty_password": true}, users: []data{with(ops, data{"has_password": false, "empty_password": true})}, want: "CRITICAL [ops]", severity: core.RiskMedium},
		"empty password refused":       {users: []data{with(ops, data{"has_password": false, "empty_password": true})}, severity: core.RiskMedium},
		"only in the tunnel":           {users: []data{ops}, tunnel: true},
	} {
		t.Run(name, func(t *testing.T) {
			bind := "0.0.0.0"
			if tc.tunnel {
				bind = "100.101.102.103"
			}
			facts := []core.Fact{
				core.NewFact("ssh", "web", "host.meta", "web", data{"os_id": "ubuntu"}),
				core.NewFact("ssh", "web", "host.sshd", "web", with(data{"ports": []int{22}, "password_auth": true, "pubkey_auth": true, "root_login": "without-password"}, tc.sshd)),
				core.NewFact("ssh", "web", "host.socket", "ssh", data{"proto": "tcp", "bind_address": bind, "port": 22, "process": "sshd", "firewall_allowed": true}),
				core.NewFact("ssh", "web", "host.tunnel", "ts", data{"kind": "tailscale", "interface": "tailscale0", "addresses": []string{"100.101.102.103/32"}, "active": true}),
			}
			for _, u := range tc.users {
				facts = append(facts, core.NewFact("ssh", "web", "host.user", u["username"].(string), u))
			}
			got, open := "", core.RiskLevel("")
			for _, r := range zerotrust.DefaultRules() {
				if id := r.ID(); id != zerotrust.RuleZT02SSHPasswordLogin && id != zerotrust.RuleZT02PublicSSH {
					continue
				}
				findings, err := r.Evaluate(t.Context(), core.NewEvalContext(facts, nil, time.Now()))
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range findings {
					if f.RuleID == zerotrust.RuleZT02PublicSSH {
						open = f.Severity
					} else {
						got += fmt.Sprintf("%s %v", f.Severity, f.Evidence["accounts"])
					}
				}
			}
			if got != tc.want || open != tc.severity {
				t.Errorf("password login %q, want %q; open port %q, want %q", got, tc.want, open, tc.severity)
			}
		})
	}
}
