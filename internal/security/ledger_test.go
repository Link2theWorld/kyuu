package security

import (
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

// `kyuu serve` and a command on the terminal each open the ledger.
func TestLedgerOfTwoProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	const processes, entries = 4, 25
	var wg sync.WaitGroup
	for p := range processes {
		l, err := OpenLedger(path)
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			for i := range entries {
				if _, err := l.Append("test.entry", "process "+strconv.Itoa(p), strconv.Itoa(i), nil); err != nil {
					t.Errorf("process %d, entry %d: %v", p, i, err)
					return
				}
				if _, err := l.List(); err != nil {
					t.Errorf("process %d reads: %v", p, err)
					return
				}
			}
		})
	}
	wg.Wait()
	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := l.List(); err != nil || len(got) != processes*entries {
		t.Fatalf("%d entries, %v; want %d", len(got), err, processes*entries)
	}
}
