package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// fillFacts stores n facts of about 4 KB, last seen at a time.
func fillFacts(t *testing.T, st *Store, n int, at time.Time) {
	t.Helper()
	facts := make([]core.Fact, n)
	for i := range facts {
		facts[i] = core.Fact{Collector: "ssh", TargetID: "web-1", Kind: "host.package", Key: fmt.Sprint(at.Unix(), " ", i), CollectedAt: at, Data: map[string]any{"text": strings.Repeat("x", 4000)}}
	}
	if _, err := st.UpsertFacts(t.Context(), facts); err != nil {
		t.Fatal(err)
	}
}

// What the page announces is what then goes, and until then nothing does.
func TestWouldPruneDeletesNothing(t *testing.T) {
	st, now := openEmpty(t), time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	fillFacts(t, st, 30, now.Add(-60*24*time.Hour))
	fillFacts(t, st, 10, now)
	left := func() int {
		facts, err := st.ListFacts(t.Context(), "", "")
		if err != nil {
			t.Fatal(err)
		}
		return len(facts)
	}
	would, err := st.WouldPrune(t.Context(), 30, now)
	if err != nil || would.FactsDeleted != 30 || left() != 40 {
		t.Fatalf("would = %+v, %d facts are left, err=%v", would, left(), err)
	}
	if did, err := st.PruneRetention(t.Context(), 30, now); err != nil || did != would || left() != 10 {
		t.Errorf("did = %+v, %d facts are left, err=%v", did, left(), err)
	}
}

// Compact leaves the database alone on a disk without room, says when somebody else reads it, and loses nothing.
func TestCompact(t *testing.T) {
	st, now := openEmpty(t), time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	fillFacts(t, st, 30, now)
	if _, err := st.db.Exec(`CREATE TABLE filler (n INTEGER, x BLOB)`); err != nil {
		t.Fatal(err)
	}
	for i := range 30 {
		if _, err := st.db.Exec(`INSERT INTO filler VALUES (?, randomblob(1 << 20))`, i); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`DELETE FROM filler WHERE n >= 20`); err != nil {
		t.Fatal(err)
	}
	gaps, err := st.Gaps(t.Context())
	if err != nil || gaps < 9<<20 {
		t.Fatalf("gaps = %d, err=%v", gaps, err)
	}
	noRoom, big := &NoRoomError{}, st.onDisk()
	if _, err := st.compact(t.Context(), func() (int64, error) { return 1 << 20, nil }); !errors.As(err, &noRoom) || noRoom.Need < compactMargin-1<<20 {
		t.Fatalf("on a full disk: %v", err)
	}

	if _, err := st.db.Exec(`PRAGMA busy_timeout = 50`); err != nil {
		t.Fatal(err)
	}
	other, err := Open(st.path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	rows, err := other.db.Query(`SELECT id FROM facts`)
	if err != nil || !rows.Next() {
		t.Fatal("nothing to read", err)
	}
	if _, err := st.Compact(t.Context()); !errors.Is(err, ErrInUse) {
		t.Errorf("while another one reads: %v", err)
	}
	if _, err := st.db.Exec(`VACUUM`); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	if left, err := st.Gaps(t.Context()); err != nil || left < gaps {
		t.Errorf("%d of %d can still go, err=%v", left, gaps, err)
	}

	freed, err := st.Compact(t.Context())
	if err != nil || freed < gaps/2 || st.onDisk() > big-gaps/2 {
		t.Errorf("freed %d of %d, %d on the disk, err=%v", freed, gaps, st.onDisk(), err)
	}
	if facts, err := st.ListFacts(t.Context(), "", ""); err != nil || len(facts) != 30 {
		t.Errorf("%d facts are left, err=%v", len(facts), err)
	}
}
