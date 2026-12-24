package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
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
