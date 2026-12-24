package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tui"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func failedIDs(failed []core.SourceFailure) []string {
	var ids []string
	for _, f := range failed {
		ids = append(ids, f.ID)
	}
	return ids
}

func TestTUINamesWhatTheAuditMissed(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), missingTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	render := func(opts TUIOptions) (string, error) {
		t.Helper()
		out.Reset()
		_, err := RunTUI(context.Background(), g, opts)
		if err == nil {
			t.Errorf("%+v reported success", opts)
		}
		return out.String(), err
	}

	frame, err := render(TUIOptions{Snapshot: true})
	if err == nil || !strings.Contains(err.Error(), "run kyuu audit first") || !strings.Contains(frame, "Hosts: 0 ") || !strings.Contains(frame, "No audit results") || strings.Contains(frame, "No active findings") {
		t.Errorf("before the first audit: %v\n%s", err, frame)
	}

	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	partial := requirePartial(t, rep, err)

	frame, err = render(TUIOptions{Snapshot: true})
	var got *PartialAuditError
	if !errors.As(err, &got) || !strings.Contains(frame, "Hosts: 1 ") || !strings.Contains(frame, "Source failed · target host-02 · ") {
		t.Errorf("after a partial audit: %v\n%s", err, frame)
	}
	for line := range strings.SplitSeq(frame, "\n") {
		if err := ui.ValidateCopy(line); err != nil {
			t.Errorf("%v: %q", err, line)
		}
	}

	missing := filepath.Join(t.TempDir(), "tarpit.db")
	if frame, err := render(TUIOptions{Snapshot: true, TarpitDBPath: missing}); !strings.Contains(frame, "Source failed · tarpit snapshot ") || !strings.Contains(err.Error(), "tarpit snapshot "+missing+": ") {
		t.Errorf("missing tarpit snapshot: %v\n%s", err, frame)
	}

	raw, err := render(TUIOptions{JSON: true})
	var snap tui.Snapshot
	if jErr := json.Unmarshal([]byte(raw), &snap); jErr != nil {
		t.Fatalf("%v\n%s", jErr, raw)
	}
	if !errors.As(err, &got) || !snap.Audited || snap.HostsScanned != 1 || !reflect.DeepEqual(snap.FailedSources, partial.Failed) {
		t.Errorf("--json: %v, %d hosts, %+v", err, snap.HostsScanned, snap.FailedSources)
	}
}

func TestChatStatusNamesWhatTheAuditMissed(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), missingTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	status := func() *core.AuditReport {
		t.Helper()
		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		rep, err := buildStoredStatusReport(ctx, st, &cfg, g.nowUTC())
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	if rep := status(); rep.TargetsScanned != 0 || !reflect.DeepEqual(failedIDs(rep.FailedSources), []string{"host-01", "host-02"}) {
		t.Errorf("before the first audit: %d hosts, failed %+v", rep.TargetsScanned, rep.FailedSources)
	}
	audit, err := RunAudit(ctx, g, AuditOptions{NoNotify: true, Quiet: true})
	partial := requirePartial(t, audit, err)
	if rep := status(); rep.TargetsScanned != 1 || !reflect.DeepEqual(rep.FailedSources, partial.Failed) {
		t.Errorf("after a partial audit: %d hosts, failed %+v", rep.TargetsScanned, rep.FailedSources)
	}
}
