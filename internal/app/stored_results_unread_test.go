package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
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

// The results of a host stay stored when a later audit cannot read it. Views of stored results give the
// score and the host count of the last audit, not of the one before.
func TestStoredViewsScoreOnlyWhatTheLastAuditRead(t *testing.T) {
	ctx := context.Background()
	snapshot := filepath.Join(t.TempDir(), "web-9.json")
	if err := os.WriteFile(snapshot, []byte(`{"target_id":"web-9","facts":[
		{"kind":"host.meta","key":"meta","data":{"hostname":"web-9","os_id":"debian"}},
		{"kind":"host.user","key":"root","data":{"username":"root","uid":0}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), demoFixtureTarget(t, "host-02"))
	cfg.OfflineFacts.Paths = []string{snapshot}
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)

	for _, round := range []struct {
		name   string
		lose   func()
		hosts  int
		failed int
	}{
		{"every source answers", func() {}, 3, 0},
		{"one host is lost", func() { cfg.Targets[1].FixturePath += "-missing" }, 2, 1},
		{"the snapshot is lost", func() { cfg.OfflineFacts.Paths[0] += "-missing" }, 1, 2},
		{"every source is lost", func() { cfg.Targets[0].FixturePath += "-missing" }, 0, 3},
	} {
		round.lose()
		savePartialAuditConfig(t, cfgPath, &cfg)
		rep, err := RunAudit(ctx, g, AuditOptions{NoNotify: true, Quiet: true})
		if rep == nil || len(rep.FailedSources) != round.failed {
			t.Fatalf("%s: %v", round.name, err)
		}
		want := rep.ZeroTrust.Summary()

		snap, err := BuildTUISnapshot(ctx, g, TUIOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := snap.ZeroTrust.Summary(); got != want || snap.HostsScanned != round.hosts {
			t.Errorf("%s: the terminal console shows %s of %d hosts, want %s of %d", round.name, got, snap.HostsScanned, want, round.hosts)
		}

		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		status, err := buildStoredStatusReport(ctx, st, &cfg, g.nowUTC())
		st.Close()
		if err != nil {
			t.Fatal(err)
		}
		if got := status.ZeroTrust.Summary(); got != want || status.TargetsScanned != round.hosts {
			t.Errorf("%s: chat shows %s of %d hosts, want %s of %d", round.name, got, status.TargetsScanned, want, round.hosts)
		}
	}
}

// A mission shares the store with the audit. The views of stored results name its target when nothing of it
// was read, until a mission reads it or an audit leaves it out.
func TestStoredViewsNameTheTargetAMissionMissed(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.NoLLM, g.Passphrase = true, "pass"
	if _, err := RunAudit(ctx, g, AuditOptions{NoNotify: true, Quiet: true}); err != nil {
		t.Fatal(err)
	}
	login := func(stdout string, err error) target.SSHRunner {
		return target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
			return target.SSHExecResult{Stdout: stdout}, err
		})
	}
	const noPorts = "===KYUU_META===\nhost=h\ncollector=2\nos_id=ubuntu\nos_version=24.04\n===KYUU_SECTION:listening_sockets===\n"
	const ports = noPorts + "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	const end = "===KYUU_END===\n"

	for _, mission := range []struct {
		name   string
		opts   DefendOptions
		hosts  int
		reason string // of the failed source, "" for none
	}{
		{"no answer", DefendOptions{Target: "192.0.2.10", L0Collector: quietL0(nil, nil)}, 1, "no answer from 192.0.2.10"},
		{"an answer", DefendOptions{Target: "192.0.2.10", L0Collector: quietL0([]int{22}, nil)}, 2, ""},
		{"login refused", DefendOptions{Target: "root@192.0.2.10", L0Collector: quietL0([]int{22}, nil), SSHRunner: login("", errors.New("connection refused"))}, 2, "connection refused"},
		{"login without ports", DefendOptions{Target: "root@192.0.2.10", L0Collector: quietL0([]int{22}, nil), SSHRunner: login(noPorts+end, nil)}, 3, core.ErrSocketsNotRead.Error()},
		{"login, no outside answer", DefendOptions{Target: "root@192.0.2.10", L0Collector: quietL0(nil, nil), SSHRunner: login(ports+end, nil)}, 3, ""},
	} {
		mission.opts.ExplicitConfig, mission.opts.Quiet = true, true
		res, err := RunDefend(ctx, g, mission.opts)
		if res == nil {
			t.Fatalf("%s: %v", mission.name, err)
		}
		snap, err := BuildTUISnapshot(ctx, g, TUIOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if snap.HostsScanned != mission.hosts {
			t.Errorf("%s: %d hosts, want %d", mission.name, snap.HostsScanned, mission.hosts)
		}
		id := res.Report.Target.TargetID
		switch failed := snap.FailedSources; {
		case mission.reason == "" && len(failed) > 0:
			t.Errorf("%s: failed %+v", mission.name, failed)
		case mission.reason != "" && (len(failed) != 1 || failed[0].ID != id || !strings.Contains(failed[0].Error, mission.reason)):
			t.Errorf("%s: failed %+v, want %s with %q", mission.name, failed, id, mission.reason)
		}
	}

	if _, err := RunDefend(ctx, g, DefendOptions{Target: "192.0.2.10", L0Collector: quietL0(nil, nil), ExplicitConfig: true, Quiet: true}); err == nil {
		t.Error("a mission without an answer reported success")
	}
	if _, err := RunAudit(ctx, g, AuditOptions{NoNotify: true, Quiet: true}); err != nil {
		t.Fatal(err)
	}
	snap, err := BuildTUISnapshot(ctx, g, TUIOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if snap.HostsScanned != 1 || len(snap.FailedSources) != 0 {
		t.Errorf("after an audit of host-01: %d hosts, failed %+v", snap.HostsScanned, snap.FailedSources)
	}
}
