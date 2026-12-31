package upkeep

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func packed(t *testing.T, items ...Item) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Pack(&out, "correct horse", time.Unix(1_800_000_000, 0), items); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// A backup holds the keys to the servers of its owner: only the right password opens it, and one that is not whole is refused.
func TestBackupOpensWholeOrNotAtAll(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789abcdef-kyuu"), 40_000)
	file := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(file, big, 0o600); err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 5*pieceSize) // does not shrink, so the backup has several pieces
	for i, x := 0, uint32(1); i < len(noise); i++ {
		x = x*1664525 + 1013904223
		noise[i] = byte(x >> 24)
	}
	raw := packed(t, Item{Name: "secrets.json", Data: []byte(`{"key":"secret-value"}`)}, Item{Name: "state/a/log", Path: file}, Item{Name: "noise", Data: noise})
	if bytes.Contains(raw, []byte("secret")) {
		t.Fatal("the backup shows what is in it")
	}

	dir := t.TempDir()
	held, err := Unpack(bytes.NewReader(raw), "correct horse", dir, "secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); err == nil || string(held["secrets.json"]) != `{"key":"secret-value"}` {
		t.Errorf("the secrets are on the disk, or not here: %q", held)
	}
	for name, want := range map[string][]byte{"state/a/log": big, "noise": noise} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes, %v; want %d", name, len(got), err, len(want))
		}
	}

	if _, err := Unpack(bytes.NewReader(raw), "wrong", t.TempDir()); !errors.Is(err, ErrPassword) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := Unpack(strings.NewReader("PK\x03\x04 something else"), "correct horse", t.TempDir()); !errors.Is(err, ErrNotBackup) {
		t.Errorf("another file: %v", err)
	}
	head := bytes.IndexByte(raw, '\n') + 1
	piece := pieceSize + 16
	swapped := bytes.Clone(raw)
	copy(swapped[head+piece:], raw[head+2*piece:head+3*piece])
	copy(swapped[head+2*piece:], raw[head+piece:head+2*piece])
	for name, bad := range map[string][]byte{
		"cut between two pieces": raw[:head+2*piece],
		"cut inside a piece":     raw[:len(raw)-7],
		"with two swapped":       swapped,
		"with more at its end":   append(bytes.Clone(raw), 'x'),
	} {
		if _, err := Unpack(bytes.NewReader(bad), "correct horse", t.TempDir()); !errors.Is(err, ErrDamaged) {
			t.Errorf("a backup %s: %v", name, err)
		}
	}
}

func TestBackupStaysInItsFolder(t *testing.T) {
	for _, name := range []string{"../out", "/etc/out", "a/../../out"} {
		dir := filepath.Join(t.TempDir(), "in")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Unpack(bytes.NewReader(packed(t, Item{Name: name, Data: []byte("x")})), "correct horse", dir); err == nil {
			t.Errorf("%s was unpacked", name)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "out")); err == nil {
			t.Errorf("%s got out", name)
		}
	}
}
