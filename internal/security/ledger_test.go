package security

import (
	"os"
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

// A full disk or a power cut leaves a part of the last entry. Every command opens the ledger, `kyuu enforce off` too.
func TestLedgerGoesOnAfterAnUnfinishedEntry(t *testing.T) {
	for _, cut := range []int{1, 40} {
		path := filepath.Join(t.TempDir(), "ledger.jsonl")
		l, err := OpenLedger(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"first", "unfinished"} {
			if _, err := l.Append("test.entry", "", target, nil); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw[:len(raw)-cut], 0o600); err != nil {
			t.Fatal(err)
		}
		if l, err = OpenLedger(path); err != nil {
			t.Errorf("%d bytes are missing: %v", cut, err)
			continue
		}
		if _, err := l.Append("test.entry", "", "next", nil); err != nil {
			t.Errorf("%d bytes are missing: %v", cut, err)
		}
		if got, err := l.List(); err != nil || len(got) != 2 || got[1].Target != "next" {
			t.Errorf("%d bytes are missing: %+v, %v", cut, got, err)
		}
	}
}
