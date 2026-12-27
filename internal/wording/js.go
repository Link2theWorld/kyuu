package wording

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var constPattern = regexp.MustCompile(`(?m)^(?:export )?const (\w+) = ([\[{'"])`)

// constants reads the tables of a console module: constants at the start of a line whose value is made of objects, lists,
// strings and the names of other tables. It is no JavaScript interpreter. The error names the constants that it left out.
func constants(src string) (map[string]any, error) {
	out := make(map[string]any)
	var left []error
	for _, m := range constPattern.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		r := &literal{src: src, at: m[4], known: out}
		v, err := r.value()
		if err != nil {
			left = append(left, fmt.Errorf("%s: %w", name, err))
			continue
		}
		out[name] = v
	}
	return out, errors.Join(left...)
}

// literal reads one value of a JavaScript source.
type literal struct {
	src   string
	at    int
	known map[string]any
}

func (r *literal) fail(what string) error {
	return fmt.Errorf("line %d: %s", 1+strings.Count(r.src[:min(r.at, len(r.src))], "\n"), what)
}

// next skips blanks and comments and returns the character that follows, or 0 at the end.
func (r *literal) next() byte {
	for r.at < len(r.src) {
		switch rest := r.src[r.at:]; {
		case strings.HasPrefix(rest, "//"):
			r.skip(rest, "\n")
		case strings.HasPrefix(rest, "/*"):
			r.skip(rest, "*/")
		case strings.ContainsRune(" \t\r\n", rune(rest[0])):
			r.at++
		default:
			return rest[0]
		}
	}
	return 0
}

func (r *literal) skip(rest, end string) {
	if i := strings.Index(rest, end); i >= 0 {
		r.at += i + len(end)
	} else {
		r.at = len(r.src)
	}
}

func (r *literal) word() string {
	start := r.at
	for r.at < len(r.src) && (r.src[r.at] == '_' || r.src[r.at] == '$' || r.src[r.at] >= '0' && r.src[r.at] <= '9' ||
		r.src[r.at]|0x20 >= 'a' && r.src[r.at]|0x20 <= 'z') {
		r.at++
	}
	return r.src[start:r.at]
}

func (r *literal) value() (any, error) {
	switch c := r.next(); c {
	case '\'', '"':
		return r.text(c)
	case '[':
		var list []any
		for r.at++; r.next() != ']'; {
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			if err := r.comma(']'); err != nil {
				return nil, err
			}
		}
		r.at++
		return list, nil
	case '{':
		object := make(map[string]any)
		for r.at++; r.next() != '}'; {
			var key string
			if q := r.next(); q == '\'' || q == '"' {
				var err error
				if key, err = r.text(q); err != nil {
					return nil, err
				}
			} else if key = r.word(); key == "" {
				return nil, r.fail("no key")
			}
			if r.next() != ':' {
				return nil, r.fail("no colon")
			}
			r.at++
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			object[key] = v
			if err := r.comma('}'); err != nil {
				return nil, err
			}
		}
		r.at++
		return object, nil
	}
	name := r.word()
	if v, ok := r.known[name]; ok {
		return v, nil
	}
	return nil, r.fail("unknown value " + strconv.Quote(name))
}

func (r *literal) comma(end byte) error {
	switch r.next() {
	case ',':
		r.at++
	case end:
	default:
		return r.fail("no comma")
	}
	return nil
}

func (r *literal) text(quote byte) (string, error) {
	var b strings.Builder
	for r.at++; r.at < len(r.src); {
		switch c := r.src[r.at]; c {
		case quote:
			r.at++
			return b.String(), nil
		case '\n':
			return "", r.fail("text without an end")
		case '\\':
			if r.src[r.at+1:] == "" {
				return "", r.fail("text without an end")
			}
			if next := r.src[r.at+1]; next == quote || next == '\'' || next == '"' {
				b.WriteByte(next)
				r.at += 2
				continue
			}
			char, _, tail, err := strconv.UnquoteChar(r.src[r.at:], quote)
			if err != nil {
				return "", r.fail("unknown escape")
			}
			b.WriteRune(char)
			r.at = len(r.src) - len(tail)
		default:
			_, size := utf8.DecodeRuneInString(r.src[r.at:])
			b.WriteString(r.src[r.at : r.at+size])
			r.at += size
		}
	}
	return "", r.fail("text without an end")
}
