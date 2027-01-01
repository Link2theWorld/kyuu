package traps

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// A decoy that somebody touches while the disk is full is on record once there is room.
func TestATouchOnAFullDiskIsStoredLater(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, err := NewReceiver(ReceiverConfig{Store: st, HMACSecret: []byte("kyuu-test-hmac-secret-32-bytes-ok")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`PRAGMA max_page_count = 1`); err != nil { // the pages it has, and no more
		t.Fatal(err)
	}
	const touches = 300 // the free room in the last page takes some
	now := time.Now().UTC()
	for i := range touches {
		rec.record(t.Context(), core.TrapTriggerEvent{ID: newEventID("tok", "198.51.100.7", now.Add(time.Duration(i))), TokenID: "tok", SourceIP: "198.51.100.7", TriggeredAt: now})
	}
	stored := func() int {
		var n int
		if err := st.DB().QueryRow(`SELECT COUNT(*) FROM trap_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := stored(); n == touches {
		t.Fatal("the disk was not full")
	}
	if _, err := st.DB().Exec(`PRAGMA max_page_count = 100000`); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); stored() < touches; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d of %d are on record", stored(), touches)
		}
	}
}
