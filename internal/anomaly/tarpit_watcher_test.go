package anomaly

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

func TestTarpitSnapshotWatcherMonotonicPolling(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tarpit.db")

	var seen []AnomalyEvent
	watcher, err := NewTarpitSnapshotWatcher(TarpitWatcherConfig{
		DBPath:       dbPath,
		PollInterval: 20 * time.Millisecond,
		BatchLimit:   2, // small batch to exercise multi-page watermark loop
		OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
			seen = append(seen, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewTarpitSnapshotWatcher: %v", err)
	}

	// Missing DB before tarpit starts must return (0, nil).
	n, err := watcher.PollOnce(ctx)
	if err != nil || n != 0 {
		t.Fatalf("expected (0, nil) on missing DB, got (%d, %v)", n, err)
	}

	store, err := tarpit.OpenSQLiteTelemetryStore(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteTelemetryStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	base := time.Date(2026, 4, 20, 15, 0, 0, 0, time.UTC)
	records := []tarpit.TelemetryRecord{
		{
			ID:             "rec-1",
			RecordedAt:     base,
			SourceIP:       "198.51.100.1",
			Method:         "GET",
			Path:           "/robots.txt",
			Classification: tarpit.LabelBackgroundProbe,
			Headers:        map[string]string{"User-Agent": "Mozilla/5.0"},
		},
		{
			ID:             "rec-2",
			RecordedAt:     base.Add(1 * time.Second),
			SourceIP:       "203.0.113.40",
			Method:         "POST",
			Path:           "/graphql",
			Classification: tarpit.LabelExperimentalAgentSuspected,
			AgentScore:     88,
			Signals:        []string{"artex_framework_ua", "artex_autonomous_probe"},
			Headers:        map[string]string{"User-Agent": "Artex-Agent/1.0"},
		},
		{
			ID:             "rec-3",
			RecordedAt:     base.Add(1 * time.Second), // same timestamp, lexicographically higher ID
			SourceIP:       "203.0.113.41",
			Method:         "GET",
			Path:           "/api?url=http://169.254.169.254/latest/meta-data/",
			Classification: tarpit.LabelBackgroundProbe,
			Headers:        map[string]string{"User-Agent": "curl/8.0"},
		},
	}
	for _, r := range records {
		if r.ExpiresAt.IsZero() {
			r.ExpiresAt = r.RecordedAt.Add(24 * time.Hour)
		}
		if err := store.RecordTelemetry(ctx, r); err != nil {
			t.Fatalf("store.RecordTelemetry(%s): %v", r.ID, err)
		}
	}

	// Poll 1: should emit rec-2 (ARTEX) and rec-3 (exploit), skipping benign rec-1.
	n, err = watcher.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce 1: %v", err)
	}
	if n != 2 || len(seen) != 2 {
		t.Fatalf("expected 2 anomalies on first poll, got n=%d seen=%d", n, len(seen))
	}
	if seen[0].Category != CategoryArtexAgent || seen[1].Category != CategoryExploitAttempt {
		t.Fatalf("unexpected anomaly categories: %s, %s", seen[0].Category, seen[1].Category)
	}

	// Poll 2 with no new writes: must emit 0 (no duplicate re-reads).
	n, err = watcher.PollOnce(ctx)
	if err != nil || n != 0 {
		t.Fatalf("expected (0, nil) on second poll, got (%d, %v)", n, err)
	}

	// Write a 4th record after the watermark and poll again.
	if err := store.RecordTelemetry(ctx, tarpit.TelemetryRecord{
		ID:             "rec-4",
		RecordedAt:     base.Add(5 * time.Second),
		ExpiresAt:      base.Add(24 * time.Hour),
		SourceIP:       "203.0.113.42",
		Method:         "POST",
		Path:           "/login",
		Classification: tarpit.LabelAutomatedScanner,
		ScannerScore:   60,
		Signals:        []string{"auth_bruteforce_burst"},
	}); err != nil {
		t.Fatalf("store.RecordTelemetry(rec-4): %v", err)
	}

	n, err = watcher.PollOnce(ctx)
	if err != nil || n != 1 || len(seen) != 3 {
		t.Fatalf("expected 1 new anomaly on third poll, got n=%d total=%d err=%v", n, len(seen), err)
	}
	if seen[2].Category != CategoryAuthBruteForce || seen[2].Severity != core.RiskHigh {
		t.Fatalf("unexpected 3rd anomaly: %+v", seen[2])
	}
}
