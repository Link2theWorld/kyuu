package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// unsentAlertsMigrationVersion is outside the sequential range, like honeypotsMigrationVersion.
const unsentAlertsMigrationVersion = 1090

const (
	unsentAlertsKept = 7 * 24 * time.Hour // since the use of the decoy
	unsentAlertsAt   = 20                 // once
)

func init() {
	migrations = append(migrations, migration{
		version: unsentAlertsMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS unsent_alerts (
	decoy    TEXT NOT NULL,
	source   TEXT NOT NULL,
	alert    TEXT NOT NULL,
	used_at  TEXT NOT NULL,
	tried_at TEXT NOT NULL,
	PRIMARY KEY (decoy, source)
);
`,
	})
}

// HoldAlert keeps the latest alert about source at a private decoy until DropAlert, as nobody got it yet.
func (s *Store) HoldAlert(ctx context.Context, decoy, source string, alert core.IntrusionAlert, triedAt time.Time) error {
	raw, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO unsent_alerts (decoy, source, alert, used_at, tried_at) VALUES (?, ?, ?, ?, ?)`,
		decoy, source, string(raw), formatTime(alert.Event.TriggeredAt), formatTime(triedAt)); err != nil {
		return fmt.Errorf("store: hold alert: %w", err)
	}
	return nil
}

// DropAlert forgets the alert that HoldAlert kept.
func (s *Store) DropAlert(ctx context.Context, decoy, source string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM unsent_alerts WHERE decoy = ? AND source = ?`, decoy, source); err != nil {
		return fmt.Errorf("store: drop alert: %w", err)
	}
	return nil
}

// DropAlerts forgets all alerts that HoldAlert kept.
func (s *Store) DropAlerts(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM unsent_alerts`); err != nil {
		return fmt.Errorf("store: drop alerts: %w", err)
	}
	return nil
}

// AlertsGetThrough notes whether a channel took the last message. While none does, alerts rest longer.
func (s *Store) AlertsGetThrough(yes bool) { s.alertsRefused.Store(!yes) }

// UnsentAlerts returns alerts that nobody tried to send for a while, the latest first, for the caller to try now. No other
// process gets the same ones before another while. While none gets through, an old alert rests longer, for half of its age and
// at most a day, since a channel can take each one and still answer with an error.
func (s *Store) UnsentAlerts(ctx context.Context, now time.Time, while time.Duration) ([]core.IntrusionAlert, error) {
	before := formatTime(now.Add(-while))
	type held struct{ decoy, source, alert string }
	var due []held
	rows, err := s.db.QueryContext(ctx, `SELECT decoy, source, alert FROM unsent_alerts WHERE tried_at <= ? AND used_at >= ?
		AND (NOT ? OR julianday(?) - julianday(tried_at) >= min(1, (julianday(tried_at) - julianday(used_at)) / 2)) ORDER BY used_at DESC LIMIT ?`,
		before, formatTime(now.Add(-unsentAlertsKept)), s.alertsRefused.Load(), formatTime(now), unsentAlertsAt)
	if err != nil {
		return nil, fmt.Errorf("store: list unsent alerts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var h held
		if err := rows.Scan(&h.decoy, &h.source, &h.alert); err != nil {
			return nil, err
		}
		due = append(due, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close() // it has the only connection
	var out []core.IntrusionAlert
	for _, h := range due {
		res, err := s.db.ExecContext(ctx, `UPDATE unsent_alerts SET tried_at = ? WHERE decoy = ? AND source = ? AND tried_at <= ?`, formatTime(now), h.decoy, h.source, before)
		if err != nil {
			return out, fmt.Errorf("store: take unsent alert: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			continue
		}
		var alert core.IntrusionAlert
		if err := json.Unmarshal([]byte(h.alert), &alert); err != nil {
			return out, err
		}
		out = append(out, alert)
	}
	return out, nil
}
