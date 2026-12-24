package tui

import (
	"bufio"
	"bytes"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

// KeyKind identifies normalized keyboard inputs decoded from raw terminal bytes.
type KeyKind int

const (
	KeyNone KeyKind = iota
	KeyRune
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyEnter
	KeyEsc
	KeyBackspace
	KeyTab
	KeyShiftTab
	KeyPgUp
	KeyPgDn
	KeyHome
	KeyEnd
	KeyCtrlC
)

// KeyEvent represents a single normalized keyboard press.
type KeyEvent struct {
	Kind KeyKind
	Rune rune
}

// A terminal can deliver the bytes of one key in several reads. These are the longest waits for the next byte.
const (
	escapeWait   = 50 * time.Millisecond  // after Esc, which is also a key on its own
	sequenceWait = 500 * time.Millisecond // inside a sequence
)

// lateReads holds the reads that were still blocked when ReadKey stopped waiting for them. A blocked read cannot be
// cancelled, so the next ReadKey on the same reader lets it finish first.
var lateReads sync.Map // *bufio.Reader -> chan error

// ReadKey reads and decodes the next KeyEvent from r. After it returns KeyEsc, a read of r can still be running, so
// use only ReadKey on r.
func ReadKey(r *bufio.Reader) (KeyEvent, error) {
	if late, ok := lateReads.LoadAndDelete(r); ok {
		if err := <-late.(chan error); err != nil {
			return KeyEvent{}, err
		}
	}
	b, err := r.ReadByte()
	if err != nil {
		return KeyEvent{}, err
	}
	switch b {
	case 0x03:
		return KeyEvent{Kind: KeyCtrlC}, nil
	case '\r', '\n':
		return KeyEvent{Kind: KeyEnter}, nil
	case '\t':
		return KeyEvent{Kind: KeyTab}, nil
	case 0x7f, 0x08:
		return KeyEvent{Kind: KeyBackspace}, nil
	case 0x1b:
		return decodeEscapeSeq(r)
	}

	if b < 0x80 {
		return KeyEvent{Kind: KeyRune, Rune: rune(b)}, nil
	}
	// Multi-byte UTF-8 rune.
	if err := r.UnreadByte(); err != nil {
		return KeyEvent{}, err
	}
	rn, _, err := r.ReadRune()
	if err != nil {
		return KeyEvent{}, err
	}
	if rn == utf8.RuneError {
		return KeyEvent{Kind: KeyNone}, nil
	}
	return KeyEvent{Kind: KeyRune, Rune: rn}, nil
}

// nextByte returns the next byte from r, or false when none arrives in time.
func nextByte(r *bufio.Reader, wait time.Duration) (byte, bool) {
	if r.Buffered() == 0 {
		read := make(chan error, 1)
		go func() {
			_, err := r.Peek(1)
			read <- err
		}()
		select {
		case err := <-read:
			if err != nil {
				return 0, false
			}
		case <-time.After(wait):
			lateReads.Store(r, read)
			return 0, false
		}
	}
	b, err := r.ReadByte()
	return b, err == nil
}

// decodeEscapeSeq decodes the bytes after Esc. A byte that cannot belong to the same key stays in r.
func decodeEscapeSeq(r *bufio.Reader) (KeyEvent, error) {
	next, ok := nextByte(r, escapeWait)
	if !ok {
		return KeyEvent{Kind: KeyEsc}, nil
	}
	if next != '[' && next != 'O' {
		_ = r.UnreadByte()
		return KeyEvent{Kind: KeyEsc}, nil
	}

	// Parameters come before the byte that names the key: \x1b[5~ is PgUp and \x1b[1;5A is Ctrl+Up.
	var params []byte
	code, ok := nextByte(r, sequenceWait)
	for ok && code >= 0x20 && code <= 0x3f {
		params = append(params, code)
		code, ok = nextByte(r, sequenceWait)
	}
	if ok && (code < 0x40 || code > 0x7e) {
		_ = r.UnreadByte()
	}

	switch code {
	case 'A':
		return KeyEvent{Kind: KeyUp}, nil
	case 'B':
		return KeyEvent{Kind: KeyDown}, nil
	case 'C':
		return KeyEvent{Kind: KeyRight}, nil
	case 'D':
		return KeyEvent{Kind: KeyLeft}, nil
	case 'Z':
		return KeyEvent{Kind: KeyShiftTab}, nil
	case 'H':
		return KeyEvent{Kind: KeyHome}, nil
	case 'F':
		return KeyEvent{Kind: KeyEnd}, nil
	case '~':
		number, _, _ := bytes.Cut(params, []byte(";"))
		switch string(number) {
		case "1":
			return KeyEvent{Kind: KeyHome}, nil
		case "4":
			return KeyEvent{Kind: KeyEnd}, nil
		case "5":
			return KeyEvent{Kind: KeyPgUp}, nil
		case "6":
			return KeyEvent{Kind: KeyPgDn}, nil
		}
	}
	return KeyEvent{Kind: KeyEsc}, nil
}

// DecodeKeys decodes an entire byte slice of scripted terminal input into KeyEvents (for headless tests).
func DecodeKeys(raw []byte) []KeyEvent {
	br := bufio.NewReaderSize(bytes.NewReader(raw), len(raw)+16)
	var out []KeyEvent
	for {
		ev, err := ReadKey(br)
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		if ev.Kind != KeyNone {
			out = append(out, ev)
		}
	}
	return out
}
