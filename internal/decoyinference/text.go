package decoyinference

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SafeText returns s with every character that can move a terminal cursor, reorder text, or hide text
// written as an escape: control characters (C0, DEL, C1), bidirectional and zero-width characters, tag
// characters, and invalid UTF-8. With multiline set, line feeds and tabs are kept. maxRunes bounds the
// result (0 keeps everything).
func SafeText(s string, maxRunes int, multiline bool) string {
	var b strings.Builder
	count := 0
	for i := 0; i < len(s); {
		if maxRunes > 0 && count >= maxRunes {
			b.WriteString("...")
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
			size = 1
		case r == '\n' || r == '\t':
			if multiline {
				b.WriteRune(r)
			} else {
				b.WriteByte(' ')
			}
		case r == '\r':
			if !multiline {
				b.WriteByte(' ')
			} else {
				b.WriteString(`\r`)
			}
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02x`, r)
		case isHiddenRune(r):
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
		i += size
		count++
	}
	return b.String()
}

func isHiddenRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) ||
		(r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0000 && r <= 0xE0FFF)
}

// splitTokens cuts text into pieces close to byte-pair tokens: a word with its leading space, digits in
// groups of three, punctuation, and one piece per CJK character. The pieces joined give text again. It
// serves token counts and stream chunks; it is an estimate, not a tokenizer.
func splitTokens(text string) []string {
	var out []string
	for i := 0; i < len(text); {
		start := i
		if text[i] == ' ' && i+1 < len(text) && text[i+1] != ' ' {
			i++
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		switch {
		case r < utf8.RuneSelf && isASCIILetter(byte(r)):
			for n := 0; n < maxWordPiece && i < len(text) && isASCIILetter(text[i]); n++ {
				i++
			}
		case r >= '0' && r <= '9':
			for n := 0; n < 3 && i < len(text) && text[i] >= '0' && text[i] <= '9'; n++ {
				i++
			}
		case r < utf8.RuneSelf:
			c := text[i]
			for n := 0; n < 4 && i < len(text) && text[i] == c; n++ {
				i++
			}
		case unicode.IsLetter(r) && r < 0x2E80:
			for n := 0; n < 4 && i < len(text); n++ {
				next, w := utf8.DecodeRuneInString(text[i:])
				if next < utf8.RuneSelf || !unicode.IsLetter(next) {
					break
				}
				i += w
			}
		default:
			i += size
		}
		out = append(out, text[start:i])
	}
	return out
}

// maxWordPiece is the longest piece of a word: common English words of up to 9 letters are one token.
const maxWordPiece = 9

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// countTokens estimates the tokens of text without keeping the pieces.
func countTokens(text string) int {
	const sample = 64 << 10
	if len(text) <= sample {
		return len(splitTokens(text))
	}
	cut := sample
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return int(float64(len(splitTokens(text[:cut]))) * float64(len(text)) / float64(cut))
}
