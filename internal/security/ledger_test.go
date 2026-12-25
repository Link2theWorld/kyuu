package security

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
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

// Parts of a request reach the ledger. An entry that does not read back as it was written ends the chain.
func TestLedgerReadsEveryEntryBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	for name, text := range map[string]string{
		"not UTF-8":  "act\xff",
		"half":       "act\xe4\xb8",
		"surrogate":  "\xed\xa0\x80",
		"controls":   "a\x00b\u2028c\r\n",
		"very long":  strings.Repeat("<", 400<<10),
		"long runes": strings.Repeat("中", 8<<10),
	} {
		l, err := OpenLedger(path)
		if err != nil {
			t.Fatalf("before %s: %v", name, err)
		}
		written, err := l.Append("test.entry", text, text, map[string]string{"key": text, text: "value"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := l.List()
		if err != nil {
			t.Fatalf("after %s: %v", name, err)
		}
		if last := got[len(got)-1]; !reflect.DeepEqual(last, written) || len(last.Target) > 9<<10 {
			t.Errorf("%s: read %.80v\nwrote %.80v", name, last, written)
		}
	}
}

// With a broken ledger, blocks and rules can still be taken away, and nothing can be added.
func TestBrokenLedgerRecordsRemovalsBeside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l := OpenLedgerForRemoval(path)
	for _, target := range []string{"first", "second", "third"} {
		if _, err := l.AppendRemoval("test.entry", "", target, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(l.RecoveryPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an intact ledger has a file beside it: %v", err)
	}
	intact, err := l.List()
	if err != nil || len(intact) != 3 {
		t.Fatalf("%+v, %v", intact, err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("second"), []byte("edited"), 1)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedger(path); !errors.Is(err, ErrLedgerTampered) {
		t.Fatalf("OpenLedger: %v", err)
	}
	// Two processes, the first of which took two rules away.
	for _, target := range []string{"rule 1", "rule 2", "rule 3"} {
		if target != "rule 2" {
			l = OpenLedgerForRemoval(path)
		}
		if err := l.Verify(); !errors.Is(err, ErrLedgerTampered) {
			t.Fatalf("Verify: %v", err)
		}
		if _, err := l.Append("test.applied", "", target, nil); !errors.Is(err, ErrLedgerTampered) {
			t.Fatalf("Append: %v", err)
		}
		if _, err := l.AppendRemoval("test.removed", "", target, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
		t.Errorf("the broken ledger was changed: %v", err)
	}
	beside, err := OpenLedger(l.RecoveryPath())
	if err != nil {
		t.Fatal(err)
	}
	got, err := beside.List()
	if err != nil || len(got) != 4 || got[1].Target != "rule 1" || got[3].Target != "rule 3" {
		t.Fatalf("%+v, %v", got, err)
	}
	sum := sha256.Sum256(raw)
	if d := got[0].Details; got[0].Action != LedgerActionChainBroken || d["line"] != "2" || d["last_seq"] != "1" ||
		d["last_hash"] != intact[0].Hash || d["bytes"] != strconv.Itoa(len(raw)) || d["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("the break is described as %+v", got[0])
	}
}
