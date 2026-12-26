package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/exporters"
)

func TestAuditExportsSayWhatWasNotRead(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"),
		core.TargetConfig{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: filepath.Join(t.TempDir(), "missing")})
	dir := t.TempDir()
	opts := AuditOptions{NoNotify: true, ExportJSONLPath: filepath.Join(dir, "findings.jsonl"), ExportSARIFPath: filepath.Join(dir, "findings.sarif")}
	rep, err := RunAuditWithConfig(context.Background(), partialAuditGlobals(cfgPath, io.Discard), &cfg, opts)
	requirePartial(t, rep, err)

	raw, err := os.ReadFile(opts.ExportJSONLPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var last struct {
		FailedSources []core.SourceFailure `json:"failed_sources"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil || !slices.Equal(failedIDs(last.FailedSources), []string{"host-02"}) {
		t.Errorf("last JSONL record %s (%v), want host-02 as a failed source", lines[len(lines)-1], err)
	}
	if findings, err := exporters.ReadFindingsJSONL(bytes.NewReader(raw)); err != nil || len(findings) != len(rep.Findings) {
		t.Errorf("%d findings read back (%v), want %d", len(findings), err, len(rep.Findings))
	}

	// SARIF goes to a code host, so it counts the hosts without naming them.
	raw, err = os.ReadFile(opts.ExportSARIFPath)
	if err != nil {
		t.Fatal(err)
	}
	var sarif exporters.SARIFLog
	if err := json.Unmarshal(raw, &sarif); err != nil {
		t.Fatal(err)
	}
	runs := sarif.Runs[0].Invocations
	if len(runs) != 1 || runs[0].ExecutionSuccessful || len(runs[0].ToolExecutionNotifications) == 0 || runs[0].ToolExecutionNotifications[0].Message.Text != "sources failed 1" {
		t.Errorf("SARIF invocations %+v, want one unsuccessful run", runs)
	}
	if strings.Contains(string(raw), "host-02") {
		t.Errorf("SARIF names a host:\n%s", raw)
	}
}

func TestStreamEndsWithWhatFailed(t *testing.T) {
	good, missing := demoFixtureTarget(t, "host-01"), missingTarget(t, "host-02")
	cfgPath, cfg := newPartialAuditConfig(t)
	audit := func(targets ...core.TargetConfig) func(GlobalOptions) error {
		return func(g GlobalOptions) error {
			cfg.Targets = targets
			_, err := RunAuditWithConfig(context.Background(), g, &cfg, AuditOptions{NoNotify: true, StreamJSONL: true})
			return err
		}
	}
	defend := func(dir string) func(GlobalOptions) error {
		return func(g GlobalOptions) error {
			_, err := RunDefend(context.Background(), g, DefendOptions{Target: dir, StateDir: t.TempDir(), StreamJSONL: true})
			return err
		}
	}
	savePartialAuditConfig(t, cfgPath, &cfg)
	for want, run := range map[string]func(GlobalOptions) error{
		"Audit complete · ":                                audit(good),
		"Audit incomplete · sources failed 1 · ":           audit(good, missing),
		"Defense mission complete · ":                      defend(good.FixturePath),
		"Defense mission incomplete · sources failed 1 · ": defend(t.TempDir()), // without a host in it
	} {
		var out bytes.Buffer
		if err := run(partialAuditGlobals(cfgPath, &out)); (err != nil) != strings.Contains(want, "incomplete") {
			t.Errorf("%s: %v", want, err)
		}
		var last StreamEvent
		sc := bufio.NewScanner(&out)
		sc.Buffer(nil, 4<<20)
		for sc.Scan() {
			last = StreamEvent{}
			if err := json.Unmarshal(sc.Bytes(), &last); err != nil {
				t.Fatal(err)
			}
		}
		if last.Event != "result" || !strings.HasPrefix(last.Summary, want) {
			t.Errorf("last frame %q %q, want %q", last.Event, last.Summary, want)
		}
	}
}
