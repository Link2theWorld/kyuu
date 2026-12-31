package store

import (
	"context"
	"fmt"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// loginDecoysMigrationVersion is outside the sequential range, like enforcementMigrationVersion.
const loginDecoysMigrationVersion = 1100

func init() {
	migrations = append(migrations, migration{
		version: loginDecoysMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS login_decoys (
	trap_id        TEXT PRIMARY KEY,
	server         TEXT NOT NULL,
	points_to      TEXT NOT NULL,
	name_sha256    TEXT NOT NULL,
	file           TEXT NOT NULL,
	content_sha256 TEXT NOT NULL,
	state          TEXT NOT NULL,
	made_at        TEXT NOT NULL,
	placed_at      TEXT NOT NULL DEFAULT '',
	retired_at     TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS login_watch (
	server     TEXT PRIMARY KEY,
	login      TEXT NOT NULL DEFAULT '',
	key_file   TEXT NOT NULL DEFAULT '',
	watched    INTEGER NOT NULL DEFAULT 0,
	read_until INTEGER NOT NULL DEFAULT 0, -- in seconds, by the clock of the server
	read_at    TEXT NOT NULL DEFAULT '',
	cut_at     TEXT NOT NULL DEFAULT '',
	tested_at  TEXT NOT NULL DEFAULT '',
	error      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS login_uses (
	trap_id TEXT NOT NULL,
	seen_on TEXT NOT NULL,
	source  TEXT NOT NULL,
	last    INTEGER NOT NULL, -- in seconds, by the clock of the server
	PRIMARY KEY (trap_id, seen_on, source)
);
`,
	})
}

func formatTimeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

func parseTimeOrZero(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return parseTime(s)
}

// SaveLoginDecoy adds a decoy together with the trap that its use triggers. The trap is not active before the decoy is placed.
func (s *Store) SaveLoginDecoy(ctx context.Context, d core.LoginDecoy, trap core.IssuedTrap) error {
	trap.ID, trap.Active = d.TrapID, d.State == core.LoginDecoyPlaced
	if err := s.SaveTrap(ctx, trap); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO login_decoys (trap_id, server, points_to, name_sha256, file, content_sha256, state, made_at, placed_at, retired_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.TrapID, d.Server, d.PointsTo, d.NameSum, d.File, d.ContentSum, d.State,
		formatTime(d.MadeAt), formatTimeOrEmpty(d.PlacedAt), formatTimeOrEmpty(d.RetiredAt))
	if err != nil {
		return fmt.Errorf("store: save login decoy: %w", err)
	}
	return nil
}

// LoginDecoys lists all decoys, the oldest first. Those that were taken away are among them.
func (s *Store) LoginDecoys(ctx context.Context) ([]core.LoginDecoy, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT trap_id, server, points_to, name_sha256, file, content_sha256, state, made_at, placed_at, retired_at
FROM login_decoys ORDER BY made_at, trap_id`)
	if err != nil {
		return nil, fmt.Errorf("store: list login decoys: %w", err)
	}
	defer rows.Close()
	var out []core.LoginDecoy
	for rows.Next() {
		var d core.LoginDecoy
		var made, placed, retired string
		if err := rows.Scan(&d.TrapID, &d.Server, &d.PointsTo, &d.NameSum, &d.File, &d.ContentSum, &d.State, &made, &placed, &retired); err != nil {
			return nil, err
		}
		if d.MadeAt, err = parseTime(made); err != nil {
			return nil, err
		}
		if d.PlacedAt, err = parseTimeOrZero(placed); err != nil {
			return nil, err
		}
		if d.RetiredAt, err = parseTimeOrZero(retired); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetLoginDecoyState says that a decoy was placed or retired at a time. One that is retired already stays that.
func (s *Store) SetLoginDecoyState(ctx context.Context, trapID, state string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
UPDATE login_decoys SET state = ?1,
	placed_at = CASE ?1 WHEN 'placed' THEN ?2 ELSE placed_at END,
	retired_at = CASE ?1 WHEN 'retired' THEN ?2 ELSE retired_at END
WHERE trap_id = ?3 AND state <> 'retired'`, state, formatTime(at), trapID); err != nil {
		return fmt.Errorf("store: set login decoy state: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE traps SET active = EXISTS (SELECT 1 FROM login_decoys WHERE trap_id = ?1 AND state = 'placed') WHERE id = ?1`, trapID); err != nil {
		return err
	}
	return tx.Commit()
}

// RepointLoginDecoys says that the decoys for a server name an address that it no longer has.
func (s *Store) RepointLoginDecoys(ctx context.Context, server, address string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE login_decoys SET points_to = ? WHERE points_to = ? AND state <> 'retired'`, address, server)
	return err
}

// CarryLoginDecoys writes what another database knows about decoys and about the servers with their logins over what s
// knows. How far the logins were read stays: whatever CarryLoginUses did not bring is read and told again.
func (s *Store) CarryLoginDecoys(ctx context.Context, decoys []core.LoginDecoy, traps map[string]core.IssuedTrap, watches []core.LoginWatch) error {
	for _, d := range decoys {
		trap := traps[d.TrapID]
		trap.Active = d.State == core.LoginDecoyPlaced
		if err := s.SaveTrap(ctx, trap); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `
INSERT INTO login_decoys (trap_id, server, points_to, name_sha256, file, content_sha256, state, made_at, placed_at, retired_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(trap_id) DO UPDATE SET server = excluded.server, points_to = excluded.points_to, state = excluded.state,
	placed_at = excluded.placed_at, retired_at = excluded.retired_at`,
			d.TrapID, d.Server, d.PointsTo, d.NameSum, d.File, d.ContentSum, d.State,
			formatTime(d.MadeAt), formatTimeOrEmpty(d.PlacedAt), formatTimeOrEmpty(d.RetiredAt)); err != nil {
			return fmt.Errorf("store: carry login decoy: %w", err)
		}
	}
	for _, w := range watches {
		if _, err := s.db.ExecContext(ctx, `
INSERT INTO login_watch (server, login, key_file, watched, cut_at, tested_at) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(server) DO UPDATE SET login = excluded.login, key_file = excluded.key_file, watched = excluded.watched,
	cut_at = excluded.cut_at, tested_at = excluded.tested_at, error = ''`,
			w.Server, w.Login, w.KeyFile, w.Watched, formatTimeOrEmpty(w.CutAt), formatTimeOrEmpty(w.TestedAt)); err != nil {
			return fmt.Errorf("store: carry login watch: %w", err)
		}
	}
	return nil
}

// CarryLoginUses takes the uses of the decoys that KYUU told about, with their events, from another database. named gives the
// ID that a server of the other one has in s.
func (s *Store) CarryLoginUses(ctx context.Context, from *Store, decoys []core.LoginDecoy, named func(string) string) error {
	verified, err := from.VerifiedTrapEvents(ctx)
	if err != nil {
		return err
	}
	for _, d := range decoys {
		events, err := from.ListTrapEvents(ctx, TrapEventFilter{TrapID: d.TrapID})
		if err != nil || len(events) == 0 {
			if err != nil {
				return err
			}
			continue
		}
		known, err := s.ListTrapEvents(ctx, TrapEventFilter{TrapID: d.TrapID})
		if err != nil {
			return err
		}
		has := make(map[string]bool, len(known))
		for _, ev := range known {
			has[ev.ID] = true
		}
		told := make(map[string]bool, len(events))
		for _, ev := range events {
			told[ev.Headers[core.LoginSeenOnHeader]+" "+ev.SourceIP] = true
			if has[ev.ID] {
				continue
			}
			ev.Host, ev.SourceVerified = named(ev.Host), verified[ev.ID]
			for _, h := range []string{core.LoginSeenOnHeader, core.LoginFromServerHeader} {
				if ev.Headers[h] != "" {
					ev.Headers[h] = named(ev.Headers[h])
				}
			}
			if err := s.RecordTrapEvent(ctx, ev); err != nil {
				return fmt.Errorf("store: carry login use: %w", err)
			}
		}
		rows, err := from.loginUses(ctx, d.TrapID)
		if err != nil {
			return err
		}
		for _, u := range rows {
			if !told[u.seenOn+" "+u.source] {
				continue
			}
			if err := s.MarkLoginUse(ctx, d.TrapID, named(u.seenOn), u.source, u.last); err != nil {
				return err
			}
		}
	}
	return nil
}

type loginUse struct {
	seenOn, source string
	last           time.Time
}

func (s *Store) loginUses(ctx context.Context, trapID string) ([]loginUse, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seen_on, source, last FROM login_uses WHERE trap_id = ?`, trapID)
	if err != nil {
		return nil, fmt.Errorf("store: list login uses: %w", err)
	}
	defer rows.Close()
	var out []loginUse
	for rows.Next() {
		var u loginUse
		var last int64
		if err := rows.Scan(&u.seenOn, &u.source, &last); err != nil {
			return nil, err
		}
		u.last = time.Unix(last, 0)
		out = append(out, u)
	}
	return out, rows.Err()
}

// LoginWatches returns what is known about the logins of each server, by its ID.
func (s *Store) LoginWatches(ctx context.Context) (map[string]core.LoginWatch, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT server, login, key_file, watched, read_until, read_at, cut_at, tested_at, error FROM login_watch`)
	if err != nil {
		return nil, fmt.Errorf("store: list login watches: %w", err)
	}
	defer rows.Close()
	out := map[string]core.LoginWatch{}
	for rows.Next() {
		var w core.LoginWatch
		var until int64
		var read, cut, tested string
		if err := rows.Scan(&w.Server, &w.Login, &w.KeyFile, &w.Watched, &until, &read, &cut, &tested, &w.Error); err != nil {
			return nil, err
		}
		if until > 0 {
			w.ReadUntil = time.Unix(until, 0).UTC()
		}
		if w.ReadAt, err = parseTimeOrZero(read); err != nil {
			return nil, err
		}
		if w.CutAt, err = parseTimeOrZero(cut); err != nil {
			return nil, err
		}
		if w.TestedAt, err = parseTimeOrZero(tested); err != nil {
			return nil, err
		}
		out[w.Server] = w
	}
	return out, rows.Err()
}

// SaveLoginWay keeps the account and the key file with which the person logged in to a server.
func (s *Store) SaveLoginWay(ctx context.Context, server, login, keyFile string) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO login_watch (server, login, key_file) VALUES (?, ?, ?)
ON CONFLICT(server) DO UPDATE SET login = excluded.login, key_file = excluded.key_file`, server, login, keyFile)
	if err != nil {
		return fmt.Errorf("store: save login way: %w", err)
	}
	return nil
}

// WatchLogins says that a server has the script that reads its logins.
func (s *Store) WatchLogins(ctx context.Context, server string) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO login_watch (server, watched) VALUES (?, 1) ON CONFLICT(server) DO UPDATE SET watched = 1, error = ''`, server)
	if err != nil {
		return fmt.Errorf("store: watch logins: %w", err)
	}
	return nil
}

// SaveLoginTest says when KYUU tried a login at a server itself.
func (s *Store) SaveLoginTest(ctx context.Context, server string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO login_watch (server, tested_at) VALUES (?, ?) ON CONFLICT(server) DO UPDATE SET tested_at = excluded.tested_at`, server, formatTimeOrEmpty(at))
	if err != nil {
		return fmt.Errorf("store: save login test: %w", err)
	}
	return nil
}

// ForgetLogins drops what is known about a server that was removed.
func (s *Store) ForgetLogins(ctx context.Context, server string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_watch WHERE server = ?`, server)
	return err
}

// SaveLoginRead keeps the outcome of a reading: how far it came, or w.Error, and then the last good reading stays.
func (s *Store) SaveLoginRead(ctx context.Context, w core.LoginWatch) error {
	var err error
	if w.Error != "" {
		_, err = s.db.ExecContext(ctx, `UPDATE login_watch SET error = ? WHERE server = ?`, w.Error, w.Server)
	} else {
		_, err = s.db.ExecContext(ctx, `UPDATE login_watch SET error = '', read_until = ?, read_at = ?, cut_at = ? WHERE server = ?`,
			w.ReadUntil.Unix(), formatTime(w.ReadAt), formatTimeOrEmpty(w.CutAt), w.Server)
	}
	if err != nil {
		return fmt.Errorf("store: save login read: %w", err)
	}
	return nil
}

// SeenLoginUse reports whether KYUU already told about the use of a decoy from source that a server logged at last. A
// server that was removed and added again has a new ID and the same log, so the same second counts on any server.
func (s *Store) SeenLoginUse(ctx context.Context, trapID, seenOn, source string, last time.Time) (bool, error) {
	var seen bool
	err := s.db.QueryRowContext(ctx, `
SELECT EXISTS (SELECT 1 FROM login_uses WHERE trap_id = ?1 AND source = ?2 AND (last = ?4 OR seen_on = ?3 AND last > ?4))`,
		trapID, source, seenOn, last.Unix()).Scan(&seen)
	return seen, err
}

// MarkLoginUse remembers that KYUU told about a use.
func (s *Store) MarkLoginUse(ctx context.Context, trapID, seenOn, source string, last time.Time) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO login_uses (trap_id, seen_on, source, last) VALUES (?, ?, ?, ?)
ON CONFLICT(trap_id, seen_on, source) DO UPDATE SET last = max(last, excluded.last)`, trapID, seenOn, source, last.Unix())
	if err != nil {
		return fmt.Errorf("store: mark login use: %w", err)
	}
	return nil
}

// PruneLoginUses forgets the uses before a time that no reading reaches any more.
func (s *Store) PruneLoginUses(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_uses WHERE last < ?`, before.Unix())
	return err
}
