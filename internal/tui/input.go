package tui

import (
	"bufio"
	"bytes"
	"io"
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

// ReadKey reads and decodes the next KeyEvent from r.
func ReadKey(r *bufio.Reader) (KeyEvent, error) {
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

func decodeEscapeSeq(r *bufio.Reader) (KeyEvent, error) {
	if r.Buffered() == 0 {
		return KeyEvent{Kind: KeyEsc}, nil
	}
	next, err := r.ReadByte()
	if err != nil {
		return KeyEvent{Kind: KeyEsc}, nil
	}
	if next != '[' && next != 'O' {
		_ = r.UnreadByte()
		return KeyEvent{Kind: KeyEsc}, nil
	}
	code, err := r.ReadByte()
	if err != nil {
		return KeyEvent{Kind: KeyEsc}, nil
	}
	if next == 'O' {
		switch code {
		case 'A':
			return KeyEvent{Kind: KeyUp}, nil
		case 'B':
			return KeyEvent{Kind: KeyDown}, nil
		case 'C':
			return KeyEvent{Kind: KeyRight}, nil
		case 'D':
			return KeyEvent{Kind: KeyLeft}, nil
		case 'H':
			return KeyEvent{Kind: KeyHome}, nil
		case 'F':
			return KeyEvent{Kind: KeyEnd}, nil
		default:
			return KeyEvent{Kind: KeyEsc}, nil
		}
	}

	// CSI sequence: \x1b[...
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
	case '1', '4', '5', '6':
		// Consume optional trailing '~' (e.g. \x1b[5~ PgUp, \x1b[6~ PgDn).
		if r.Buffered() > 0 {
			if tilde, err := r.ReadByte(); err == nil && tilde != '~' {
				_ = r.UnreadByte()
			}
		}
		switch code {
		case '1':
			return KeyEvent{Kind: KeyHome}, nil
		case '4':
			return KeyEvent{Kind: KeyEnd}, nil
		case '5':
			return KeyEvent{Kind: KeyPgUp}, nil
		case '6':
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
