package tui_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Link2theWorld/kyuu/internal/tui"
)

// The reproduction from issue #67.
func TestReadKeyArrowInTwoReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := bufio.NewReaderSize(io.MultiReader(bytes.NewReader([]byte{0x1b}), bytes.NewReader([]byte("[A"))), 256)
		if ev, err := tui.ReadKey(r); err != nil || ev.Kind != tui.KeyUp {
			t.Errorf("first key = %+v, %v; want KeyUp", ev, err)
		}
		if ev, err := tui.ReadKey(r); err != io.EOF {
			t.Errorf("second key = %+v, %v; want none", ev, err)
		}
	})
}

// press is input that arrives some time after the input before it.
type press struct {
	after time.Duration
	bytes string
}

// readKeys decodes input that arrives over time on a reader that blocks, as a terminal does. The clock is
// simulated. It returns the keys and when each was reported.
func readKeys(t *testing.T, input ...press) (keys []tui.KeyEvent, at []time.Duration) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		pr, pw := io.Pipe()
		go func() {
			defer func() { _ = pw.Close() }()
			for _, p := range input {
				time.Sleep(p.after)
				_, _ = io.WriteString(pw, p.bytes)
			}
		}()
		r := bufio.NewReaderSize(pr, 256)
		for {
			ev, err := tui.ReadKey(r)
			if err != nil {
				if err != io.EOF {
					t.Errorf("ReadKey: %v", err)
				}
				return
			}
			keys, at = append(keys, ev), append(at, time.Since(start))
		}
	})
	return keys, at
}

func typed(text string) []tui.KeyEvent {
	var out []tui.KeyEvent
	for _, r := range text {
		out = append(out, tui.KeyEvent{Kind: tui.KeyRune, Rune: r})
	}
	return out
}

func TestReadKeySequencesInParts(t *testing.T) {
	const gap = 20 * time.Millisecond
	for seq, want := range map[string]tui.KeyKind{
		"\x1b[A": tui.KeyUp, "\x1b[B": tui.KeyDown, "\x1b[C": tui.KeyRight, "\x1b[D": tui.KeyLeft,
		"\x1b[H": tui.KeyHome, "\x1b[F": tui.KeyEnd, "\x1b[Z": tui.KeyShiftTab,
		"\x1b[1~": tui.KeyHome, "\x1b[4~": tui.KeyEnd, "\x1b[5~": tui.KeyPgUp, "\x1b[6~": tui.KeyPgDn,
		"\x1bOA": tui.KeyUp, "\x1bOB": tui.KeyDown, "\x1bOC": tui.KeyRight, "\x1bOD": tui.KeyLeft,
		"\x1bOH": tui.KeyHome, "\x1bOF": tui.KeyEnd,
		// With Ctrl or Shift.
		"\x1b[1;5A": tui.KeyUp, "\x1bO5B": tui.KeyDown, "\x1b[1;2H": tui.KeyHome, "\x1b[5;5~": tui.KeyPgUp,
		// Delete, F1 and F5 have no use here.
		"\x1b[3~": tui.KeyEsc, "\x1bOP": tui.KeyEsc, "\x1b[15~": tui.KeyEsc,
	} {
		// Whole, cut once at each place, and byte by byte. A letter follows, to show what is left over.
		ways := [][]string{{seq}, strings.Split(seq, "")}
		for i := 1; i < len(seq); i++ {
			ways = append(ways, []string{seq[:i], seq[i:]})
		}
		for _, parts := range ways {
			t.Run(fmt.Sprintf("%q", parts), func(t *testing.T) {
				var input []press
				for _, p := range parts {
					input = append(input, press{gap, p})
				}
				got, _ := readKeys(t, append(input, press{time.Second, "x"})...)
				if all := append([]tui.KeyEvent{{Kind: want}}, typed("x")...); !slices.Equal(got, all) {
					t.Errorf("keys = %+v, want %+v", got, all)
				}
			})
		}
	}
}

func TestReadKeyEscOnItsOwn(t *testing.T) {
	esc := tui.KeyEvent{Kind: tui.KeyEsc}
	for _, tc := range []struct {
		name  string
		input []press
		want  []tui.KeyEvent
	}{
		{"then a letter", []press{{0, "\x1b"}, {time.Second, "x"}}, append([]tui.KeyEvent{esc}, typed("x")...)},
		{"then a quick letter", []press{{0, "\x1b"}, {10 * time.Millisecond, "x"}}, append([]tui.KeyEvent{esc}, typed("x")...)},
		{"then a character of several bytes", []press{{0, "\x1b"}, {time.Second, "é"}}, append([]tui.KeyEvent{esc}, typed("é")...)},
		{"then typed text that looks like an arrow key", []press{{0, "\x1b"}, {time.Second, "["}, {time.Second, "A"}}, append([]tui.KeyEvent{esc}, typed("[A")...)},
		{"three times", []press{{0, "\x1b"}, {time.Second, "\x1b"}, {time.Second, "\x1b"}, {time.Second, "\x1b[A"}}, []tui.KeyEvent{esc, esc, esc, {Kind: tui.KeyUp}}},
		{"then an arrow key", []press{{0, "\x1b"}, {time.Second, "\x1b"}, {20 * time.Millisecond, "[A"}}, []tui.KeyEvent{esc, {Kind: tui.KeyUp}}},
		{"at the end of the input", []press{{0, "\x1b"}}, []tui.KeyEvent{esc}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, at := readKeys(t, tc.input...)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("keys = %+v, want %+v", got, tc.want)
			}
			if at[0] > 100*time.Millisecond {
				t.Errorf("Esc was reported after %v", at[0])
			}
		})
	}
}

// A sequence can stop halfway: Alt+[ sends its first two bytes. The next key must still work.
func TestReadKeyUnfinishedSequence(t *testing.T) {
	esc := tui.KeyEvent{Kind: tui.KeyEsc}
	for _, tc := range []struct {
		name  string
		input []press
		want  []tui.KeyEvent
	}{
		{"then a letter", []press{{0, "\x1b["}, {2 * time.Second, "q"}}, append([]tui.KeyEvent{esc}, typed("q")...)},
		{"then Ctrl+C", []press{{0, "\x1b["}, {20 * time.Millisecond, "\x03"}}, []tui.KeyEvent{esc, {Kind: tui.KeyCtrlC}}},
		{"then an arrow key", []press{{0, "\x1b[1;"}, {20 * time.Millisecond, "\x1b[A"}}, []tui.KeyEvent{esc, {Kind: tui.KeyUp}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := readKeys(t, tc.input...); !slices.Equal(got, tc.want) {
				t.Errorf("keys = %+v, want %+v", got, tc.want)
			}
		})
	}
}
