package anomaly

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

// TarpitSnapshotWatcher polls a read-only isolated `kyuu tarpit` SQLite telemetry snapshot
// using a monotonic (recorded_at, id) watermark cursor. This lets `kyuu serve` react to ARTEX,
// AI-agent, exploit, and distributed-replay probes while the tarpit container keeps zero egress.
type TarpitSnapshotWatcher struct {
	path         string
	pollInterval time.Duration
	batchLimit   int
	onAnomaly    func(context.Context, AnomalyEvent)
	onUnread     func(error)

	mu            sync.Mutex
	lastTimestamp time.Time
	lastID        string
}

// TarpitWatcherConfig configures TarpitSnapshotWatcher.
type TarpitWatcherConfig struct {
	DBPath        string
	PollInterval  time.Duration
	StartAfter    time.Time // optional watermark seed so restarts skip stale history
	BatchLimit    int
	OnAnomaly     func(context.Context, AnomalyEvent)
	OnUnread      func(error) // Run found that it cannot read the snapshot; not repeated until it could read it again
}

// NewTarpitSnapshotWatcher creates a read-only tarpit snapshot poller.
func NewTarpitSnapshotWatcher(cfg TarpitWatcherConfig) (*TarpitSnapshotWatcher, error) {
	p := strings.TrimSpace(cfg.DBPath)
	if p == "" {
		return nil, errors.New("anomaly: tarpit snapshot DB path is required")
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	limit := cfg.BatchLimit
	if limit <= 0 || limit > 2000 {
		limit = 256
	}
	return &TarpitSnapshotWatcher{
		path:          p,
		pollInterval:  interval,
		batchLimit:    limit,
		onAnomaly:     cfg.OnAnomaly,
		onUnread:      cfg.OnUnread,
		lastTimestamp: cfg.StartAfter.UTC(),
	}, nil
}

// PollOnce reads all telemetry records strictly after the current watermark, emits scored AnomalyEvents,
// and advances the watermark. Missing snapshot files return (0, nil) so daemons start cleanly before
// the tarpit container creates its database.
func (w *TarpitSnapshotWatcher) PollOnce(ctx context.Context) (int, error) {
	emitted, err := w.poll(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return emitted, nil
	}
	return emitted, err
}

func (w *TarpitSnapshotWatcher) poll(ctx context.Context) (int, error) {
	if _, err := os.Stat(w.path); err != nil {
		return 0, err
	}

	emitted := 0
	for {
		w.mu.Lock()
		afterTS, afterID := w.lastTimestamp, w.lastID
		w.mu.Unlock()

		records, err := tarpit.ReadTelemetrySince(ctx, w.path, afterTS, afterID, w.batchLimit)
		if err != nil {
			return emitted, err
		}
		if len(records) == 0 {
			return emitted, nil
		}

		for _, rec := range records {
			if ev, ok := FromTarpitObservation(rec, nil); ok {
				emitted++
				if w.onAnomaly != nil {
					w.onAnomaly(ctx, ev)
				}
			}
		}

		last := records[len(records)-1]
		w.mu.Lock()
		w.lastTimestamp = last.RecordedAt.UTC()
		w.lastID = last.ID
		w.mu.Unlock()

		if len(records) < w.batchLimit {
			return emitted, nil
		}
	}
}

// Run continuously polls the tarpit SQLite snapshot until ctx is canceled.
func (w *TarpitSnapshotWatcher) Run(ctx context.Context) error {
	failing := false
	poll := func() {
		_, err := w.poll(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !failing && w.onUnread != nil {
			w.onUnread(err)
		}
		failing = err != nil
	}
	poll()
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			poll()
		}
	}
}
