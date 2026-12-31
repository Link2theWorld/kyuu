package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrInUse says that another process or an audit reads the database. Its file gets smaller once that has ended.
var ErrInUse = errors.New("store: the database is in use")

// NoRoomError says that the disk has no room for the second copy that Compact needs for a moment.
type NoRoomError struct{ Need int64 } // bytes that are missing, or 0 when nobody can tell

func (e *NoRoomError) Error() string {
	return fmt.Sprintf("store: not enough free space to compact the database, %d bytes are missing", e.Need)
}

const (
	worthCompact   = 1 << 20
	usualLog       = 16 << 20 // SQLite keeps some MB of it at all times
	compactMargin  = 64 << 20
	compactTimeout = 2 * time.Minute
)

// Gaps returns about how much Compact would give back to the disk.
func (s *Store) Gaps(ctx context.Context) (int64, error) {
	_, free, page, err := s.pages(ctx)
	if err != nil {
		return 0, err
	}
	gaps := free * page
	// When somebody began to read during a Compact, the gaps are in the log.
	if log := sizeOf(s.file() + "-wal"); log > usualLog {
		gaps += log
	}
	if gaps < worthCompact {
		return 0, nil
	}
	return gaps, nil
}

// Compact gives the disk back what was deleted, and returns how much smaller the files are. For a moment it needs twice
// the space of what stays: SQLite writes that into a temporary file and into its log.
func (s *Store) Compact(ctx context.Context) (int64, error) {
	return s.compact(ctx, func() (int64, error) {
		disk, err := DiskOf(filepath.Dir(s.file()))
		return disk.Free, err
	})
}

func (s *Store) compact(ctx context.Context, room func() (int64, error)) (int64, error) {
	before := s.onDisk()
	if err := s.emptyLog(ctx); err != nil { // with a reader, the files would only grow
		return 0, err
	}
	pages, free, page, err := s.pages(ctx)
	if err != nil {
		return 0, err
	}
	if free*page < worthCompact {
		return max(0, before-s.onDisk()), nil
	}
	// A disk that does not say what it has left is tried.
	if left, err := room(); err == nil {
		if need := 2*(pages-free)*page + compactMargin - left; need > 0 {
			return max(0, before-s.onDisk()), &NoRoomError{need}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, compactTimeout)
	defer cancel()
	switch _, err := s.db.ExecContext(ctx, `VACUUM`); {
	case isBusy(err):
		return 0, ErrInUse
	case isCode(err, sqliteFull):
		return 0, &NoRoomError{}
	case err != nil:
		return 0, err
	}
	err = s.emptyLog(ctx)
	return max(0, before-s.onDisk()), err
}

// emptyLog moves the log into the database file, which only then gets smaller. SQLite reports a database that is in use as a
// value, not as an error.
func (s *Store) emptyLog(ctx context.Context) error {
	var busy, pages, moved int
	err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &pages, &moved)
	if busy != 0 || isBusy(err) {
		return ErrInUse
	}
	return err
}

func (s *Store) pages(ctx context.Context) (all, free, size int64, err error) {
	for _, x := range []struct {
		query string
		to    *int64
	}{{`PRAGMA page_count`, &all}, {`PRAGMA freelist_count`, &free}, {`PRAGMA page_size`, &size}} {
		if err := s.db.QueryRowContext(ctx, x.query).Scan(x.to); err != nil {
			return 0, 0, 0, err
		}
	}
	return all, free, size, nil
}

// file is the path of the database without its options.
func (s *Store) file() string {
	name, _, _ := strings.Cut(strings.TrimPrefix(s.path, "file:"), "?")
	return name
}

func (s *Store) onDisk() int64 { return sizeOf(s.file()) + sizeOf(s.file()+"-wal") }

func sizeOf(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}
