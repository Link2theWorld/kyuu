package app

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// An answer from stored results says which sources those results miss.
func TestAskNamesWhatTheAuditMissed(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), missingTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	ask := func(query string) (llm.AskResult, error) {
		t.Helper()
		out.Reset()
		res, err := RunAsk(context.Background(), g, AskOptions{Query: query})
		if vErr := ui.ValidateCopy(out.String()); vErr != nil {
			t.Errorf("%s: %v\n%s", query, vErr, out.String())
		}
		return res, err
	}

	if _, err := ask("critical findings"); err == nil || !strings.Contains(err.Error(), "run kyuu audit first") || strings.Contains(out.String(), "No matching findings") {
		t.Fatalf("before the first audit: %v\n%s", err, out.String())
	}

	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	requirePartial(t, rep, err)
	// web-3 joins after the audit.
	cfg.Targets = append(cfg.Targets, demoFixtureTarget(t, "web-3"))
	savePartialAuditConfig(t, cfgPath, &cfg)

	const none = " No matching findings in what was checked\n"
	for _, tc := range []struct {
		query, summary string
		missed         []string
	}{
		{"critical findings", none, []string{"host-02", "web-3"}},
		{"high findings", " Query · 2 findings\n", []string{"host-02", "web-3"}},
		{"findings on host-02", none, []string{"host-02"}},
		{"findings on web-3", none, []string{"web-3"}},
		{"findings on host-09", none, []string{"host-09"}},
		{"high findings on host-01", " Query · 2 findings\n", nil},
	} {
		res, err := ask(tc.query)
		var missed []string
		for _, f := range res.FailedSources {
			missed = append(missed, f.ID)
			if !strings.Contains(out.String(), " Source failed · target "+f.ID+" · ") {
				t.Errorf("%s: no line for %s\n%s", tc.query, f.ID, out.String())
			}
		}
		if !reflect.DeepEqual(missed, tc.missed) || !strings.HasPrefix(out.String(), tc.summary) {
			t.Errorf("%s: missed %q\n%s", tc.query, missed, out.String())
		}
		var partial *PartialAuditError
		if got := errors.As(err, &partial); got != (tc.missed != nil) {
			t.Errorf("%s: error %v", tc.query, err)
		}
	}
}
