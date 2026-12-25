package security

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GenesisPrevHash is the canonical prev_hash anchor for the first entry (Seq == 1) in an Audit Ledger.
const GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// ErrLedgerTampered is returned when any modification, deletion, reordering, or corruption is detected in the hash chain.
var ErrLedgerTampered = errors.New("security: audit ledger integrity violation detected")

// LedgerEntry represents one immutable record in the append-only SHA-256 hash-chain Audit Ledger.
type LedgerEntry struct {
	Seq       uint64            `json:"seq"`
	Timestamp time.Time         `json:"timestamp"`
	Action    string            `json:"action"`
	Actor     string            `json:"actor"`
	Target    string            `json:"target,omitempty"`
	Details   map[string]string `json:"details,omitempty"`
	PrevHash  string            `json:"prev_hash"`
	Hash      string            `json:"hash"`
}

// ComputeEntryHash computes the deterministic SHA-256 digest over all fields of e (excluding e.Hash).
func ComputeEntryHash(e LedgerEntry) string {
	h := sha256.New()
	writeField := func(s string) {
		h.Write([]byte(strconv.Itoa(len(s))))
		h.Write([]byte{':'})
		h.Write([]byte(s))
		h.Write([]byte{0})
	}

	writeField(strconv.FormatUint(e.Seq, 10))
	writeField(e.Timestamp.UTC().Format(time.RFC3339Nano))
	writeField(e.Action)
	writeField(e.Actor)
	writeField(e.Target)
	writeField(e.PrevHash)

	keys := make([]string, 0, len(e.Details))
	for k := range e.Details {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeField(strconv.Itoa(len(keys)))
	for _, k := range keys {
		writeField(k)
		writeField(e.Details[k])
	}

	return hex.EncodeToString(h.Sum(nil))
}

// Ledger manages an append-only JSONL SHA-256 hash-chain audit log on disk.
type Ledger struct {
	mu   sync.Mutex
	path string
}

// OpenLedger opens or initializes an Audit Ledger at path and verifies any pre-existing chain.
func OpenLedger(path string) (*Ledger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("security: ledger path cannot be empty")
	}
	l := &Ledger{path: path}
	if err := l.Verify(); err != nil {
		return nil, err
	}
	return l, nil
}

// ledgerLockWait bounds the wait for another process that writes the ledger.
const ledgerLockWait = 10 * time.Second

// open opens the ledger file and locks it against other processes until it is closed: two that append at the same time
// would both continue the same entry, and no later one could be added.
func (l *Ledger) open(flag int) (*os.File, error) {
	f, err := os.OpenFile(l.path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f, flag != os.O_RDONLY, ledgerLockWait); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("security: lock %s: %w", l.path, err)
	}
	return f, nil
}

// maxLedgerText bounds one text of an entry.
const maxLedgerText = 8 << 10

// ledgerText returns s as it reads back from JSON, cut to maxLedgerText.
func ledgerText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxLedgerText {
		return s
	}
	return strings.ToValidUTF8(s[:maxLedgerText], "") + fmt.Sprintf("... (%d bytes)", len(s))
}

// Append verifies existing chain integrity, appends a new hash-chained entry, and fsyncs it to disk.
func (l *Ledger) Append(action, actor, target string, details map[string]string) (LedgerEntry, error) {
	if strings.TrimSpace(action) == "" {
		return LedgerEntry{}, errors.New("security: ledger action is required")
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return LedgerEntry{}, err
	}
	f, err := l.open(os.O_CREATE | os.O_RDWR | os.O_APPEND)
	if err != nil {
		return LedgerEntry{}, err
	}
	defer f.Close()
	entries, end, err := readAndVerify(f)
	if err != nil {
		return LedgerEntry{}, err
	}
	if info, err := f.Stat(); err != nil {
		return LedgerEntry{}, err
	} else if info.Size() > end {
		if err := os.Truncate(l.path, end); err != nil { // f only appends, and Windows does not cut a file through it
			return LedgerEntry{}, err
		}
	}

	prevHash := GenesisPrevHash
	nextSeq := uint64(1)
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		prevHash = last.Hash
		nextSeq = last.Seq + 1
	}

	var copiedDetails map[string]string
	if len(details) > 0 {
		copiedDetails = make(map[string]string, len(details))
		for k, v := range details {
			copiedDetails[ledgerText(k)] = ledgerText(v)
		}
	}

	entry := LedgerEntry{
		Seq:       nextSeq,
		Timestamp: time.Now().UTC(),
		Action:    ledgerText(strings.TrimSpace(action)),
		Actor:     ledgerText(strings.TrimSpace(actor)),
		Target:    ledgerText(strings.TrimSpace(target)),
		Details:   copiedDetails,
		PrevHash:  prevHash,
	}
	entry.Hash = ComputeEntryHash(entry)

	line, err := json.Marshal(entry)
	if err != nil {
		return LedgerEntry{}, err
	}
	// An entry that reads back differently would end the chain.
	var written LedgerEntry
	if err := json.Unmarshal(line, &written); err != nil {
		return LedgerEntry{}, err
	}
	if ComputeEntryHash(written) != entry.Hash {
		return LedgerEntry{}, fmt.Errorf("security: ledger entry %q does not read back as it was written", entry.Action)
	}
	line = append(line, '\n')

	if _, err := f.Write(line); err != nil {
		return LedgerEntry{}, err
	}
	if err := f.Sync(); err != nil {
		return LedgerEntry{}, err
	}
	return written, nil
}

// List reads all ledger entries from disk and verifies hash-chain integrity before returning them.
func (l *Ledger) List() ([]LedgerEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.readAndVerifyLocked()
}

// Verify checks the entire on-disk Audit Ledger from genesis, detecting any field edit, deletion, insertion, or corruption.
func (l *Ledger) Verify() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.readAndVerifyLocked()
	return err
}

// VerifyExpectingHead verifies the chain AND checks that the latest sequence number and head hash match an external checkpoint,
// catching even tail truncation when a checkpoint is tracked.
func (l *Ledger) VerifyExpectingHead(expectedSeq uint64, expectedHeadHash string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries, err := l.readAndVerifyLocked()
	if err != nil {
		return err
	}
	if expectedSeq == 0 {
		if len(entries) != 0 {
			return fmt.Errorf("%w: expected empty ledger, found %d entries", ErrLedgerTampered, len(entries))
		}
		return nil
	}
	if len(entries) == 0 {
		return fmt.Errorf("%w: ledger truncated to empty, expected seq %d", ErrLedgerTampered, expectedSeq)
	}
	last := entries[len(entries)-1]
	if last.Seq != expectedSeq || last.Hash != expectedHeadHash {
		return fmt.Errorf("%w: head mismatch (got seq=%d hash=%s, want seq=%d hash=%s)",
			ErrLedgerTampered, last.Seq, last.Hash, expectedSeq, expectedHeadHash)
	}
	return nil
}

func (l *Ledger) readAndVerifyLocked() ([]LedgerEntry, error) {
	f, err := l.open(os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, _, err := readAndVerify(f)
	return entries, err
}

// readAndVerify returns the entries and where the last one ends. Its line break finishes an entry: what a full disk or a
// power cut left of another one behind that is no entry, and gives way to the next.
func readAndVerify(f *os.File) ([]LedgerEntry, int64, error) {
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, 0, err
	}
	raw = raw[:bytes.LastIndexByte(raw, '\n')+1]
	end := int64(len(raw))
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, end, nil
	}

	var entries []LedgerEntry
	expectedSeq := uint64(1)
	expectedPrev := GenesisPrevHash
	for lineNum := 1; len(raw) > 0; lineNum++ {
		var line []byte
		line, raw, _ = bytes.Cut(raw, []byte{'\n'})
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			return nil, 0, fmt.Errorf("%w: unexpected blank line at line %d", ErrLedgerTampered, lineNum)
		}
		var entry LedgerEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			return nil, 0, fmt.Errorf("%w: malformed entry at line %d: %v", ErrLedgerTampered, lineNum, err)
		}
		if entry.Seq != expectedSeq {
			return nil, 0, fmt.Errorf("%w: sequence discontinuity at line %d (got seq=%d, expected seq=%d)",
				ErrLedgerTampered, lineNum, entry.Seq, expectedSeq)
		}
		if entry.PrevHash != expectedPrev {
			return nil, 0, fmt.Errorf("%w: broken prev_hash link at seq %d (got %s, expected %s)",
				ErrLedgerTampered, entry.Seq, entry.PrevHash, expectedPrev)
		}
		computed := ComputeEntryHash(entry)
		if entry.Hash != computed {
			return nil, 0, fmt.Errorf("%w: hash mismatch at seq %d (got %s, computed %s)",
				ErrLedgerTampered, entry.Seq, entry.Hash, computed)
		}
		entries = append(entries, entry)
		expectedSeq++
		expectedPrev = entry.Hash
	}
	return entries, end, nil
}
