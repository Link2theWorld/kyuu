package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// What an audit finds is stored and sent before an AI is asked about it. The explanations come when there are some, and go
// when the facts change.
func TestNoResultWaitsForTheAI(t *testing.T) {
	var answers atomic.Bool
	var asked, told atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/kyuu" {
			told.Add(1)
			return
		}
		if asked.Add(1); told.Load() == 0 {
			t.Error("the AI is asked before the message is out")
		}
		if !answers.Load() {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"m","message":{"role":"assistant","content":"{\"template_id\":\"ZT-02/close-port\",\"explanation\":\"Said by the AI.\"}"},"done":true}`)
	}))
	defer srv.Close()

	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-02"))
	cfg.LLM = core.LLMConfig{Provider: "ollama", BaseURL: srv.URL, Model: "m"}
	cfg.Notifiers.Channels = []core.NotifierChannelConfig{{ID: "ntfy", Type: "ntfy", Enabled: true, Endpoint: srv.URL, Options: map[string]string{"topic": "kyuu"}}}
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.NoLLM, g.HTTPClient = false, &http.Client{Timeout: 200 * time.Millisecond}
	audit := func(opts AuditOptions) *core.AuditReport {
		t.Helper()
		opts.OnlyNew, opts.Quiet = true, true
		rep, err := RunAuditWithConfig(t.Context(), g, &cfg, opts)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	if rep := audit(AuditOptions{}); told.Load() != 1 || asked.Load() != 2 || len(rep.Findings) < 5 {
		t.Fatalf("%d messages, the AI was asked %d times about %d findings", told.Load(), asked.Load(), len(rep.Findings))
	}
	if audit(AuditOptions{Unexplained: true}); asked.Load() != 2 {
		t.Error("the audits of kyuu serve wait for the AI")
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	answers.Store(true)
	client, err := llm.NewClient(cfg.LLM, nil, g.HTTPClient)
	if err != nil {
		t.Fatal(err)
	}
	changed := 0
	later := &lateExplainer{ctx: t.Context(), ai: llm.NewExplainer(llm.ExplainerConfig{LLM: cfg.LLM, Client: client, Store: st, AllowedTemplateIDs: []string{"ZT-02/close-port"}}), st: st, now: g.nowUTC, changed: func() { changed++ }}
	later.start()
	later.wait()
	explained := func() (n int) {
		t.Helper()
		found, err := st.ListFindings(t.Context(), store.FindingFilter{ActiveOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			if strings.Contains(f.AIExplanation, "Said by the AI") {
				n++
			}
		}
		return n
	}
	all := explained()
	if all < 5 || changed != 1 {
		t.Fatalf("%d findings are explained, %d changes", all, changed)
	}
	before := asked.Load()
	audit(AuditOptions{Unexplained: true})
	later.start()
	later.wait()
	if asked.Load() != before || explained() != all {
		t.Errorf("the AI was asked again %d times about the same facts, %d of %d are explained", asked.Load()-before, explained(), all)
	}

	found, err := st.ListFindings(t.Context(), store.FindingFilter{ActiveOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	f := found[0]
	f.Title, f.AIExplanation = f.Title+" and more", ""
	if _, err := st.UpsertRunFindings(t.Context(), []core.Finding{f}, store.Run{Kind: store.RunAudit, Time: g.nowUTC(), Keep: func(core.Finding, time.Time) bool { return true }, Recalled: true}); err != nil {
		t.Fatal(err)
	}
	if explained() != all-1 {
		t.Error("what the AI said about other facts is still there")
	}
}

// kyuu serve starts often. A start does not repeat what the owner got, not even the findings that a message only counted.
func TestRegularAuditsRepeatNothing(t *testing.T) {
	works := true
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !works {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		got = append(got, string(body))
	}))
	defer srv.Close()
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-02"))
	cfg.Notifiers.Channels = []core.NotifierChannelConfig{{ID: "ntfy", Type: "ntfy", Enabled: true, Endpoint: srv.URL, Options: map[string]string{"topic": "kyuu"}}}
	savePartialAuditConfig(t, cfgPath, &cfg)
	var extra []core.Finding
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.ExtraPlugins = func(reg *core.Registry) error {
		return reg.RegisterRule(core.RuleFunc{RuleID: "test.in", ModuleName: "test", Fn: func(context.Context, core.EvalContext) ([]core.Finding, error) { return slices.Clone(extra), nil }})
	}
	audit := func(ctx context.Context) []string {
		t.Helper()
		got = nil
		if _, err := RunAuditWithConfig(ctx, g, &cfg, AuditOptions{OnlyNew: true, Quiet: true, CountTold: true, NotSent: func(error) {}}); err != nil {
			t.Fatal(err)
		}
		return got
	}

	works = false
	audit(t.Context())
	works = true
	if first := audit(t.Context()); len(first) != 1 || !strings.Contains(first[0], "\n+") {
		t.Fatalf("after a message that did not get through, the channel got %q", first)
	}
	if again := audit(t.Context()); len(again) != 0 {
		t.Fatalf("the next start sent %q", again)
	}
	cfg.Targets = append(cfg.Targets, demoFixtureTarget(t, "host-01"))
	if more := audit(t.Context()); len(more) != 1 || !strings.Contains(more[0], "host-01") {
		t.Fatalf("a server with new findings sent %q", more)
	}

	// A count is not enough for what is urgent, and no message is cut because it names too much.
	for i := range 40 {
		f := core.Finding{
			Fingerprint: core.ComputeFingerprint("test.in", "host-02", fmt.Sprint(i)), RuleID: "test.in", Module: "test", Title: fmt.Sprintf("Case %02d", i), Severity: core.RiskIntrusion,
			Asset: core.Asset{ID: "host-02", Host: "host-02"}, Status: core.StatusNew,
		}
		if i >= 7 {
			f.Severity = core.RiskCritical
		}
		if i >= 14 {
			f.Title, f.Reachability = f.Title+strings.Repeat(" x", 30), core.Reachability{Level: core.ReachPublicVerified}
			f.Vuln = &core.VulnIntel{CVE: fmt.Sprintf("CVE-2026-%05d", i), KEV: true, Package: "openssl", InstalledVersion: "1.0", FixedVersion: "1.1"}
		}
		extra = append(extra, f)
	}
	var said []string
	for range 7 {
		said = append(said, audit(t.Context())...)
	}
	all := strings.Join(said, "")
	for _, f := range extra {
		if !strings.Contains(all, f.Title[:7]) {
			t.Errorf("nobody heard of %s: %q", f.Title, all)
		}
	}
	if again := audit(t.Context()); len(again) != 0 {
		t.Fatalf("the next start sent %q", again)
	}
}

// Cloudflare that takes requests and never answers holds up neither the console nor the end of kyuu serve.
func TestServeWithACloudflareThatHangs(t *testing.T) {
	asked := make(chan string, 100)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- r.URL.Path
		<-r.Context().Done()
	}))
	defer srv.Close()
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	zone := strings.Repeat("0", 32)
	cfg.Cloudflare = core.CloudflareConfig{Enabled: true, APIBaseURL: srv.URL, ReadOnlyTokenVaultRef: "cf_read", ZoneIDs: []string{zone},
		WAF: core.CloudflareWAF{Enabled: true, ZoneID: zone, WAFTokenVaultRef: "cf_waf", AllowedApprovers: []string{"owner"}}}
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	g.HTTPClient = &http.Client{} // waits for as long as KYUU does
	vault := openTestVault(t, g)
	for _, ref := range []string{"cf_read", "cf_waf"} {
		if err := vault.Set(ref, "synthetic-"+ref); err != nil {
			t.Fatal(err)
		}
	}
	s := serveConsole(t, g, ServeOptions{})
	s.wait("the look for old rules, and the audit", func() bool { return len(asked) >= 2 })
	if home := s.home(); home.Audit != "running" {
		t.Errorf("audit %q", home.Audit)
	}
	s.stop()
	select {
	case <-s.done:
	case <-time.After(20 * time.Second):
		t.Error("kyuu serve does not end")
	}
}

// The home page needs the lock of the settings, also while KYUU has a token checked.
func TestThePageDoesNotWaitForACheckOfTokens(t *testing.T) {
	asked := make(chan struct{}, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	cfgPath, cfg := newPartialAuditConfig(t)
	cfg.Cloudflare.APIBaseURL = srv.URL
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	desk := &cloudflareDesk{setupDesk: &setupDesk{key: &vaultKey{g: g}, g: g, cfg: &cfg}}
	ctx, cancel := context.WithCancel(t.Context())
	saved := make(chan error, 1)
	go func() {
		saved <- desk.SaveCloudflare(ctx, dashboard.CloudflareSaveRequest{ReadToken: "synthetic-token", ZoneIDs: []string{strings.Repeat("0", 32)}})
	}()
	<-asked
	drawn := make(chan struct{})
	go func() {
		desk.CloudflareSetup()
		close(drawn)
	}()
	select {
	case <-drawn:
	case <-time.After(5 * time.Second):
		t.Error("the page waits for Cloudflare")
	}
	cancel()
	if err := <-saved; err == nil {
		t.Error("a token that nobody checked is saved")
	}
}
