package upkeep

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Why string

const (
	Stopped Why = "stopped" // its owner ended it
	Crashed Why = "crashed" // it ended without saying so: a crash, a power cut
	Slept   Why = "slept"   // the computer slept while it ran
)

// Pause is a time in which KYUU watched nothing.
type Pause struct {
	From, To time.Time
	Why      Why
}

const (
	MinPause = 10 * time.Minute // a restart or an update is no pause

	maxAliveBytes = 16 << 10
)

type aliveNote struct {
	Last    time.Time `json:"last"`
	Stopped bool      `json:"stopped"`
}

// Alive keeps the note of the run it belongs to.
type Alive struct {
	mu   sync.Mutex
	path string
	last time.Time
}

// OpenAlive reads the note of the last run and begins that of this one. The pause is nil when there was none. An error is
// about the note, as on a full disk: the next beat tries again.
func OpenAlive(path string, now time.Time) (*Alive, *Pause, error) {
	// Wall time only: a Mac's monotonic clock stands still in sleep.
	now = now.Round(0)
	var pause *Pause
	if note, ok := readAliveNote(path); ok {
		from := note.Last.Round(0)
		if now.Sub(from) >= MinPause {
			why := Crashed
			if note.Stopped {
				why = Stopped
			}
			pause = &Pause{From: from, To: now, Why: why}
		}
	}
	return &Alive{path: path, last: now}, pause, writeAliveNote(path, aliveNote{Last: now})
}

// Beat notes that KYUU runs. It returns a pause when the last beat of this run was too long ago, also when it cannot
// write the note.
func (a *Alive) Beat(now time.Time) (*Pause, error) {
	now = now.Round(0)
	a.mu.Lock()
	defer a.mu.Unlock()
	var pause *Pause
	if now.Sub(a.last) >= MinPause {
		// KYUU itself was running, so the computer slept or was suspended.
		pause = &Pause{From: a.last, To: now, Why: Slept}
	}
	a.last = now
	return pause, writeAliveNote(a.path, aliveNote{Last: now})
}

// Stop notes that its owner ended it.
func (a *Alive) Stop(now time.Time) error {
	now = now.Round(0)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := writeAliveNote(a.path, aliveNote{Last: now, Stopped: true}); err != nil {
		return err
	}
	a.last = now
	return nil
}

func readAliveNote(path string) (aliveNote, bool) {
	f, err := os.Open(path)
	if err != nil {
		return aliveNote{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxAliveBytes+1))
	if err != nil || len(data) > maxAliveBytes {
		return aliveNote{}, false
	}
	var note aliveNote
	if err := json.Unmarshal(data, &note); err != nil || note.Last.IsZero() {
		return aliveNote{}, false
	}
	return note, true
}

func writeAliveNote(path string, note aliveNote) error {
	data, err := json.Marshal(note)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kyuu-alive-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
