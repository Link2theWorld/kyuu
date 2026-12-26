package app

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// The firewall of a server stops nobody who comes through a proxy, and the address of the proxy is never blocked.
func TestAttackThroughAProxy(t *testing.T) {
	const visitor = "198.51.100.44"
	for name, tc := range map[string]struct {
		source, site, peer string
		through            anomaly.Through
		rules              bool // KYUU can write rules of the website

		firewall, website, told bool
	}{
		"straight to the server":           {source: visitor, site: "shop.example.com", rules: true, firewall: true, website: true},
		"the proxy in place of the client": {source: "10.0.0.2", site: "shop.example.com", through: anomaly.ThroughHidden, rules: true, told: true},
		"Cloudflare in his place":          {source: "104.16.0.9", through: anomaly.ThroughHidden, told: true},
		"by Cloudflare":                    {source: visitor, through: anomaly.ThroughCloudflare, peer: "104.16.0.9", rules: true, website: true},
		"by Cloudflare, without rules":     {source: visitor, through: anomaly.ThroughCloudflare, peer: "104.16.0.9", told: true},
		"by a balancer, without rules":     {source: visitor, through: anomaly.ThroughProxy, peer: "10.0.0.2", told: true},
		"by a container of the server":     {source: visitor, through: anomaly.ThroughProxy, peer: "172.18.0.5", firewall: true},
		"Cloudflare answers for the site":  {source: visitor, site: "blog.example.com", told: true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			host := &recordingHostChannel{available: map[string]bool{"host-01": true}}
			lab := newWakeLab(t, core.AutoDefenseModeAuto, func(o *AutoDefenseServiceConfig) {
				o.Config.Targets[0].Type = "local"
				o.HotDeployOptions = HotDeployOptions{Host: host}
				if tc.rules {
					o.Config.Enforcement.LocalWAF = core.LocalWAFConfig{Enabled: true, Engine: "nginx", SnippetDir: filepath.Join(t.TempDir(), "waf")}
					o.Policy.WAFBackend, o.HotDeployOptions.LocalWAFRunner = "local_nginx", testAppLocalWAFRunner{}
				}
				if _, err := o.Store.UpsertFacts(ctx, []core.Fact{
					core.NewFact("ssh", "host-01", "host.meta", "host-01", map[string]any{"os_id": "debian"}),
					core.NewFact("ssh", "host-01", "host.network", "host-01", map[string]any{"addresses": []string{"br-1 172.18.0.1/16"}}),
				}); err != nil {
					t.Fatal(err)
				}
			})
			lab.svc.noteCloudflare("host-01", "https://blog.example.com/", netip.MustParseAddr("104.16.0.1"))
			lab.svc.noteCloudflare("host-01", "https://shop.example.com/", netip.MustParseAddr("192.0.2.11"))
			ev := scanOf(lab.clock(), tc.source, "/.env")
			ev.Through, ev.Peer, ev.Hostname = tc.through, tc.peer, tc.site
			rec, err := lab.svc.SubmitAndWait(ctx, ev)
			if err != nil || rec.Result == nil {
				t.Fatalf("%+v %v", rec, err)
			}
			if got := len(host.rules["host-01"]) > 0; got != tc.firewall {
				t.Errorf("firewall %v, want %v: %v", got, tc.firewall, host.rules)
			}
			if got := rec.Result.WAFActionsCount > 0; got != tc.website {
				t.Errorf("rule of the website %v, want %v", got, tc.website)
			}
			if told := len(lab.svc.untold) > 0; told != tc.told {
				t.Errorf("told %v, want %v", told, tc.told)
			}
		})
	}
}
