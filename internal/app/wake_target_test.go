package app

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// twoServers registers mail-01 and web-01 and stores what an audit saw on them.
func twoServers(t *testing.T) (string, *core.Config) {
	t.Helper()
	cfgPath, cfg := newPartialAuditConfig(t,
		core.TargetConfig{ID: "mail-01", Type: core.TargetTypeSSH, Host: "203.0.113.200"},
		core.TargetConfig{ID: "web-01", Type: core.TargetTypeSSH, Host: "10.0.0.7", PublicIP: "203.0.113.201"})
	savePartialAuditConfig(t, cfgPath, &cfg)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fact := func(server, kind, key, field, names string) core.Fact {
		return core.NewFact("ssh", server, kind, key, map[string]any{field: names})
	}
	if _, err := st.UpsertFacts(context.Background(), []core.Fact{
		fact("mail-01", collectors.FactHostMeta, "mail-01", "hostname", "mail"),
		fact("web-01", collectors.FactHostMeta, "web-01", "hostname", "edge.example.test"),
		fact("web-01", collectors.FactHostProxyRoute, "site", "host", "www.example.test example.test"),
		fact("web-01", collectors.FactHostProxyRoute, "shops", "host", "*.shop.example.test"),
		fact("web-01", collectors.FactHostProxyRoute, "both", "host", "both.example.test"),
		fact("mail-01", collectors.FactHostProxyRoute, "both", "host", "both.example.test"),
		fact("gone-01", collectors.FactHostProxyRoute, "old", "host", "old.example.test"),
	}); err != nil {
		t.Fatal(err)
	}
	return cfgPath, &cfg
}

func TestWakeTarget(t *testing.T) {
	_, cfg := twoServers(t)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := &AutoDefenseService{cfg: cfg, st: st}
	site := func(name string) anomaly.AnomalyEvent {
		return anomaly.AnomalyEvent{Hostname: name, Severity: core.RiskHigh}
	}
	sshd := func(host string) anomaly.AnomalyEvent {
		return anomaly.AnomalyEvent{Metadata: map[string]string{anomaly.MetaLogHost: host}, Severity: core.RiskCritical}
	}
	for _, tc := range []struct {
		name   string
		events []anomaly.AnomalyEvent
		want   string
	}{
		{"ID", []anomaly.AnomalyEvent{{TargetID: "web-01"}}, "web-01"},
		{"public address", []anomaly.AnomalyEvent{{TargetID: "203.0.113.201"}}, "web-01"},
		{"site", []anomaly.AnomalyEvent{site("Example.test")}, "web-01"},
		{"site with a port", []anomaly.AnomalyEvent{site("www.example.test:8443")}, "web-01"},
		{"site of a wildcard", []anomaly.AnomalyEvent{site("a.shop.example.test")}, "web-01"},
		{"address as the site", []anomaly.AnomalyEvent{site("203.0.113.201")}, "web-01"},
		{"writer of the sshd line", []anomaly.AnomalyEvent{sshd("edge")}, "web-01"},
		{"the worst event decides", []anomaly.AnomalyEvent{sshd("edge"), site("203.0.113.200")}, "web-01"},
		{"site on two servers", []anomaly.AnomalyEvent{site("both.example.test")}, "mail-01"},
		{"site of a server that is no longer registered", []anomaly.AnomalyEvent{site("old.example.test")}, "mail-01"},
		{"unknown site", []anomaly.AnomalyEvent{site("other.example.test")}, "mail-01"},
		{"no name", []anomaly.AnomalyEvent{{}}, "mail-01"},
		{"target that is not registered", []anomaly.AnomalyEvent{{TargetID: "lab-7"}}, "lab-7"},
	} {
		bundle := anomaly.AnomalyEvidenceBundle{Events: tc.events, TargetID: tc.events[0].TargetID, Hostname: tc.events[0].Hostname}
		if got := svc.resolveWakeTarget(context.Background(), bundle); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	// Logs that name no known server are those of this computer.
	cfg.Targets = append(cfg.Targets, core.TargetConfig{ID: "here", Type: core.TargetTypeLocal})
	if got := svc.resolveWakeTarget(context.Background(), anomaly.AnomalyEvidenceBundle{Hostname: "other.example.test"}); got != "here" {
		t.Errorf("unknown site with a local target: %s", got)
	}
}

// kyuu wake without --target blocks on the server that the site of the log is on.
func TestWakeFindsTheServerOfALog(t *testing.T) {
	cfgPath, _ := twoServers(t)
	access := filepath.Join(t.TempDir(), "access.log")
	line := `203.0.113.7 - - [20/Apr/2026:15:01:00 +0000] "GET /.env HTTP/1.1" 404 10 "-" "artex-worker/1.0" host=www.example.test` + "\n"
	if err := os.WriteFile(access, []byte(line+line+line), 0o600); err != nil {
		t.Fatal(err)
	}
	host := &recordingHostChannel{available: map[string]bool{"mail-01": true, "web-01": true}}
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.HTTPClient = &http.Client{Transport: anySite{}}
	res, err := RunWake(context.Background(), g, WakeOptions{
		Mode: core.AutoDefenseModeAuto, AllowFirewallHotDeploy: true, FromAccessLogs: []string{access},
		ExplicitConfig: true, Quiet: true, HotDeployOptions: HotDeployOptions{Host: host},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Report.FirewallActions) != 1 || res.Report.FirewallActions[0].TargetID != "web-01" ||
		!slices.ContainsFunc(host.requests(), func(r string) bool {
			return r == "web-01 apply "+res.Report.FirewallActions[0].ActionID+" block_source 203.0.113.7"
		}) {
		t.Errorf("actions %+v, requests %q", res.Report.FirewallActions, host.requests())
	}
}
