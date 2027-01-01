package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// A scheduled audit sends only news. A source that stops being read is news, once.
func TestOnlyNewNotifiesOnceWhenASourceFails(t *testing.T) {
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = append(sent, string(body))
	}))
	defer srv.Close()

	readable, missing := demoFixtureTarget(t, "host-02"), missingTarget(t, "host-02")
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), readable)
	cfg.Notifiers.Channels = []core.NotifierChannelConfig{{
		ID: "ntfy", Type: "ntfy", Enabled: true, Endpoint: srv.URL, Options: map[string]string{"topic": "kyuu"},
	}}
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	audit := func(target core.TargetConfig) []string {
		t.Helper()
		sent = nil
		cfg.Targets[1] = target
		var partial *PartialAuditError
		if _, err := RunAuditWithConfig(context.Background(), g, &cfg, AuditOptions{OnlyNew: true, Quiet: true}); err != nil && !errors.As(err, &partial) {
			t.Fatal(err)
		}
		return sent
	}

	rounds := 0
	for len(audit(readable)) > 0 {
		if rounds++; rounds > 10 {
			t.Fatal("audits without news keep sending")
		}
	}
	if got := audit(missing); len(got) != 1 || !strings.Contains(got[0], "Source failed · target host-02 · ") {
		t.Fatalf("audit that missed host-02 sent %q", got)
	}
	if got := audit(missing); len(got) != 0 {
		t.Fatalf("audit that missed host-02 again sent %q", got)
	}
	if got := audit(readable); len(got) != 0 {
		t.Fatalf("audit that read host-02 again sent %q", got)
	}
	if got := audit(missing); len(got) != 1 {
		t.Fatalf("audit that lost host-02 a second time sent %q", got)
	}
}

// A channel that is broken neither repeats what the others got nor fails the audit, and an old intrusion is no news.
func TestABrokenChannelRepeatsNothing(t *testing.T) {
	status, asked := http.StatusOK, 0
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/broken" {
			asked++
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if w.WriteHeader(status); status == http.StatusOK {
			got = append(got, string(body))
		}
	}))
	defer srv.Close()

	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-02"))
	for _, topic := range []string{"broken", "fine"} {
		cfg.Notifiers.Channels = append(cfg.Notifiers.Channels, core.NotifierChannelConfig{ID: topic, Type: "ntfy", Enabled: true, Endpoint: srv.URL, Options: map[string]string{"topic": topic}})
	}
	cfg.Notifiers.Channels[1].Only = &core.NotifyOnly{Urgent: true}
	savePartialAuditConfig(t, cfgPath, &cfg)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrapEvent(t.Context(), core.TrapTriggerEvent{ID: "used", TokenID: "tok", Tier: core.TrapTierInternal, SourceIP: "203.0.113.7", TriggeredAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	failed := 0
	audit := func() {
		t.Helper()
		if _, err := RunAuditWithConfig(t.Context(), partialAuditGlobals(cfgPath, io.Discard), &cfg, AuditOptions{OnlyNew: true, Quiet: true, NotSent: func(error) { failed++ }}); err != nil {
			t.Fatal(err)
		}
	}

	status = http.StatusInternalServerError
	audit()
	status = http.StatusOK
	for range 4 {
		audit()
	}
	if len(got) != 1 || !strings.Contains(got[0], "CRITICAL") {
		t.Errorf("the channel that works got %q", got)
	}
	if asked != 5 || failed != 5 {
		t.Errorf("the broken channel was tried %d times and failed %d times: it has not heard of the rest yet", asked, failed)
	}
	cfg.Notifiers.Channels = cfg.Notifiers.Channels[1:]
	cfg.Notifiers.Channels[0].Only = nil
	for audit(); len(got) > 1; audit() {
		got = got[1:]
		if failed++; failed > 20 {
			t.Fatal("an old intrusion is sent again and again")
		}
	}
}
