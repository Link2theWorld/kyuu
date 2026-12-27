package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// anySite answers for every site with 404, so that a test does not look for it in the real network.
type anySite struct{}

func (anySite) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: req}, nil
}

func siteFact(server, kind, key string, data map[string]any) core.Fact {
	return core.NewFact("test", server, kind, key, data)
}

func TestSitesOfAServer(t *testing.T) {
	cfg := enforceTestConfig(t, t.TempDir(), core.TargetConfig{ID: "web-1", Type: core.TargetTypeSSH, Host: "198.51.100.10"},
		core.TargetConfig{ID: "web-2", Type: core.TargetTypeSSH, Host: "198.51.100.20"})
	rt, err := newEnforcementRuntime(GlobalOptions{}, &cfg, enforcementOptions{NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	route := func(server, host, listen string) core.Fact {
		return siteFact(server, collectors.FactHostProxyRoute, host+listen, map[string]any{"host": host, "listen": listen})
	}
	if _, err := rt.store.UpsertFacts(context.Background(), []core.Fact{
		route("web-1", "shop.example.com www.example.com *.example.com ~^x _", "443 ssl http2"),
		route("web-1", "admin.example.com", "[::]:8443 ssl"),
		route("web-1", "localhost", "127.0.0.1:8080"),
		route("web-1", "https://blog.example.com:8080", ":8080"),
		route("198.51.100.10", "shop.example.com", "80"),
		route("web-2", "other.example.com", ""),
		siteFact("web-1", collectors.FactHostTunnel, "t", map[string]any{"hostname": "notes.example.com"}),
	}); err != nil {
		t.Fatal(err)
	}
	got := siteCheck{store: rt.store, targets: cfg.Targets}.sites(context.Background(), "web-1")
	slices.Sort(got)
	want := []string{
		"http://blog.example.com:8080/", "http://shop.example.com/", "http://www.example.com/", "https://admin.example.com:8443/",
		"https://notes.example.com/", "https://shop.example.com/", "https://www.example.com/",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

func TestRequestSites(t *testing.T) {
	cfg := enforceTestConfig(t, t.TempDir(), core.TargetConfig{ID: "web-1", Type: core.TargetTypeSSH, Host: "198.51.100.10"})
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.Split(r.Host, ".")[0] {
		case "moved":
			http.Redirect(w, r, "https://elsewhere.example.com/", http.StatusMovedPermanently)
		case "broken":
			w.WriteHeader(http.StatusBadGateway)
		case "slow":
			<-hang
		}
	}))
	defer srv.Close()
	defer close(hang)
	to, _ := url.Parse(srv.URL)
	rt, err := newEnforcementRuntime(GlobalOptions{}, &cfg, enforcementOptions{NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	var facts []core.Fact
	for _, name := range []string{"fine", "moved", "broken", "slow"} {
		facts = append(facts, siteFact("web-1", collectors.FactHostProxyRoute, name, map[string]any{"host": name + ".example.com", "listen": "8080"}))
	}
	if _, err := rt.store.UpsertFacts(context.Background(), facts); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	got := siteCheck{rt.store, cfg.Targets, &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(to)}}, nil}.request(ctx, "web-1")
	for name, want := range map[string]int{"fine": 200, "moved": 301, "broken": 502, "slow": 0} {
		if s, ok := got["http://"+name+".example.com:8080/"]; !ok || s != want {
			t.Errorf("%s: %d, want %d", name, s, want)
		}
	}
	if len(got) != 4 {
		t.Errorf("%v", got)
	}
}

// The automatic defence has an enforcer of its own. Its trials look at the sites too.
func TestAutomaticDefenceLooksAtTheSites(t *testing.T) {
	cfg := enforceTestConfig(t, t.TempDir(), core.TargetConfig{ID: "web-1", Type: core.TargetTypeSSH, Host: "198.51.100.10"})
	rt, err := NewHotDeployRuntime(GlobalOptions{HTTPClient: &http.Client{Transport: anySite{}}}, &cfg, HotDeployOptions{
		Mode: containment.ModeAuto, AllowFirewallHotDeploy: true, Host: &recordingHostChannel{available: map[string]bool{"web-1": true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	if _, err := rt.ownedStore.UpsertFacts(ctx, []core.Fact{
		siteFact("web-1", collectors.FactHostProxyRoute, "shop", map[string]any{"host": "shop.example.com", "listen": "8080"}),
	}); err != nil {
		t.Fatal(err)
	}
	res, err := rt.Controller.HotDeployFirewallRule(ctx, containment.FirewallHotDeployRequest{
		TargetID: "web-1", Kind: containment.ActionBlockSource, Source: "203.0.113.7", Severity: core.RiskHigh, Confirmed: true,
		TTL: time.Hour, Actor: cloudflare.AutoDefenseApproverID,
	})
	if err != nil || res.Status != "applied" {
		t.Fatalf("%+v %v", res, err)
	}
	rec, err := rt.ownedStore.GetEnforcementRecord(ctx, res.ActionID)
	if err != nil || rec.Trial == nil || rec.Trial.Before["http://shop.example.com:8080/"] != "404" || rec.Trial.After["http://shop.example.com:8080/"] != "404" {
		t.Fatalf("%v %+v", err, rec.Trial)
	}
}
