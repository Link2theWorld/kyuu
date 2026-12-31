package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// What an audit finds is stored and sent before an AI is asked about it. The explanations come when there are some, and go
// when the facts change.
func TestNoResultWaitsForTheAI(t *testing.T) {
	var mu sync.Mutex
	hangs, asked, told := true, 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		if r.URL.Path == "/kyuu" {
			told++
			mu.Unlock()
			return
		}
		if asked++; told == 0 {
			t.Error("the AI is asked before the message is out")
		}
		wait := hangs
		mu.Unlock()
		if wait {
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

	if rep := audit(AuditOptions{}); told != 1 || asked != 2 || len(rep.Findings) < 5 {
		t.Fatalf("%d messages, the AI was asked %d times about %d findings", told, asked, len(rep.Findings))
	}
	if audit(AuditOptions{Unexplained: true}); asked != 2 {
		t.Error("the audits of kyuu serve wait for the AI")
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	hangs = false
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
	before := asked
	audit(AuditOptions{Unexplained: true})
	later.start()
	later.wait()
	if asked != before || explained() != all {
		t.Errorf("the AI was asked again %d times about the same facts, %d of %d are explained", asked-before, explained(), all)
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
