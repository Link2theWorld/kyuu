package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const scannerLogLines = `203.0.113.7 - - [20/Apr/2026:15:01:00 +0000] "GET /.git/config HTTP/1.1" 404 10 "-" "nuclei"
203.0.113.7 - - [20/Apr/2026:15:01:01 +0000] "GET /.env HTTP/1.1" 404 10 "-" "nuclei"
`

// A wake acts on the sources that it could read, and names the others.
func TestWakeNamesSourcesItCouldNotRead(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	dir := t.TempDir()
	access, auth, snapshot := filepath.Join(dir, "access.log"), filepath.Join(dir, "auth.log"), filepath.Join(dir, "tarpit.db")
	if err := os.WriteFile(access, []byte(scannerLogLines), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	wake := func(opts WakeOptions) (*WakeCommandResult, string, error) {
		t.Helper()
		out.Reset()
		opts.Target, opts.ExplicitConfig = "host-01", true
		res, err := RunWake(context.Background(), partialAuditGlobals(cfgPath, &out), opts)
		return res, out.String(), err
	}

	res, text, err := wake(WakeOptions{FromAccessLogs: []string{access}, FromSSHLogs: []string{auth}, FromTarpitDB: snapshot})
	var partial *PartialAuditError
	if !errors.As(err, &partial) || res == nil || !reflect.DeepEqual(failedIDs(partial.Failed), []string{snapshot, auth}) {
		t.Fatalf("wake: %v", err)
	}
	if len(res.Record.Bundle.SourceIPs) != 1 || !reflect.DeepEqual(res.FailedSources, partial.Failed) {
		t.Errorf("sources %v, failed %+v", res.Record.Bundle.SourceIPs, res.FailedSources)
	}
	for _, want := range []string{" Source failed · log " + auth + " · ", " Source failed · tarpit snapshot " + snapshot + " · ", "no such file or directory"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if err := ui.ValidateCopy(text); err != nil {
		t.Errorf("%v\n%s", err, text)
	}

	_, raw, err := wake(WakeOptions{FromAccessLogs: []string{access}, FromSSHLogs: []string{auth}, JSON: true})
	var got WakeCommandResult
	if jErr := json.Unmarshal([]byte(raw), &got); jErr != nil || !errors.As(err, &partial) || !reflect.DeepEqual(got.FailedSources, partial.Failed) {
		t.Errorf("--json: %v, %v, failed %+v", err, jErr, got.FailedSources)
	}

	res, _, err = wake(WakeOptions{FromSSHLogs: []string{auth}})
	if res != nil || !errors.As(err, &partial) || !strings.Contains(err.Error(), "wake incomplete: log "+auth+": ") {
		t.Errorf("no readable source: %v", err)
	}
}

func TestWakeListsTheUnreadRestOfASource(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	dir := t.TempDir()
	access, snapshot := filepath.Join(dir, "access.log"), filepath.Join(dir, "tarpit.db")
	if err := os.WriteFile(access, []byte(scannerLogLines+strings.Repeat("-\n", 1<<18)), 0o600); err != nil {
		t.Fatal(err)
	}
	probes, err := tarpit.OpenSQLiteTelemetryStore(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer probes.Close()
	for i := range maxWakeTarpitRows + 1 {
		if err := probes.RecordTelemetry(context.Background(), tarpit.TelemetryRecord{
			ID: fmt.Sprintf("rec-%d", i), RecordedAt: time.Date(2026, 4, 20, 15, 0, i, 0, time.UTC), ExpiresAt: time.Now().Add(time.Hour),
			SourceIP: "198.51.100.1", Method: "GET", Path: "/robots.txt", Classification: tarpit.LabelBackgroundProbe,
		}); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	res, err := RunWake(context.Background(), partialAuditGlobals(cfgPath, &out), WakeOptions{
		Target: "host-01", ExplicitConfig: true, FromAccessLogs: []string{access}, FromTarpitDB: snapshot,
	})
	if err != nil {
		t.Fatal(err)
	}
	var unread []string
	for _, u := range res.Unread {
		unread = append(unread, u.TargetID)
		if !strings.Contains(out.String(), " Not read · "+u.TargetID+" · "+u.Part+"\n") {
			t.Errorf("%+v is not in\n%s", u, out.String())
		}
	}
	if !reflect.DeepEqual(unread, []string{snapshot, access}) {
		t.Errorf("not read: %+v", res.Unread)
	}
}

// A wake answers an anomaly and does not look at the host.
func TestWakeDoesNotRateTheHost(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	if _, err := RunWake(context.Background(), partialAuditGlobals(cfgPath, &out), WakeOptions{
		Target: "host-01", ExplicitConfig: true, SourceIP: "203.0.113.9", Signals: []string{"path_probe"},
	}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, claim := range []string{"0 facts", "Zero trust", "Ranked findings"} {
		if strings.Contains(text, claim) {
			t.Errorf("%q in\n%s", claim, text)
		}
	}
	if !strings.Contains(text, "Host state    not checked\n") {
		t.Errorf("wake output:\n%s", text)
	}
}

func TestServeLogsAnomalySourcesItCannotRead(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t)
	savePartialAuditConfig(t, cfgPath, &cfg)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled = true
	missing, snapshot := filepath.Join(t.TempDir(), "access.log"), filepath.Join(t.TempDir(), "tarpit.db")
	lines := make(chan string, 10)
	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: partialAuditGlobals(cfgPath, io.Discard), Config: &cfg, Store: st, Ledger: ledger, Policy: policy,
		AccessLogPaths: []string{missing}, TarpitSnapshotPath: snapshot, Out: func(line string) { lines <- line },
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.Start(context.Background())
	defer func() { _ = svc.Stop(context.Background()) }()
	want := map[string]bool{" KYUU serve · source failed · log " + missing: true, " KYUU serve · source failed · tarpit snapshot " + snapshot: true}
	for range 2 {
		select {
		case line := <-lines:
			source, reason, _ := strings.Cut(line, ": ")
			source = strings.TrimSuffix(strings.TrimSuffix(source, " · stat "+snapshot), " · lstat "+missing)
			if !want[source] || reason != "no such file or directory" {
				t.Errorf("line %q", line)
			}
			delete(want, source)
		case <-time.After(10 * time.Second):
			t.Fatalf("no line for %v", want)
		}
	}
}
