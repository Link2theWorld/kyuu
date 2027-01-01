// Package wording holds what KYUU says in messages, in the four languages of the console. Titles of findings, notes and
// what a source did come from the copy tables of the console, so that a message and the page say the same.
package wording

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard/assets"
)

// Lang is a language of messages: its column in the copy tables, which is [zh, en, ko, ja].
type Lang int

const (
	Chinese Lang = iota
	English
	Korean
	Japanese
)

// Langs lists them in the order of the tables.
var Langs = []Lang{Chinese, English, Korean, Japanese}

// Every returns what f says in each of them, as a row of the tables.
func Every(f func(Lang) string) (row [4]string) {
	for _, l := range Langs {
		row[l] = f(l)
	}
	return row
}

// Of returns the language that notifiers.language names, and English for anything else.
func Of(tag string) Lang {
	switch core.MessageLanguage(tag) {
	case "zh-CN":
		return Chinese
	case "ko":
		return Korean
	case "ja":
		return Japanese
	}
	return English
}

// Code is the name of the language as the page sends it.
func (l Lang) Code() string {
	return map[Lang]string{Chinese: "zh", Korean: "ko", Japanese: "ja"}[l]
}

// Vars are the values for the {names} in a text.
type Vars map[string]any

var varPattern = regexp.MustCompile(`\{(\w+)\}`)

// fill replaces each {name} once, so a value from an attacker cannot name another.
func fill(text string, value func(name string) string) string {
	return varPattern.ReplaceAllStringFunc(text, func(m string) string { return value(m[1 : len(m)-1]) })
}

// of returns a value. That of s is the plural ending of English, by n.
func (v Vars) of(name string) string {
	if name == "s" && v.of("n") != "1" {
		return "s"
	}
	if val, ok := v[name]; ok {
		return fmt.Sprint(val)
	}
	return ""
}

// Say returns the text for key from the table of messages.
func (l Lang) Say(key string, v Vars) string {
	return l.settle(fill(messages()[key][l], v.of))
}

var (
	koreanObject  = regexp.MustCompile(`([가-힣0-9])을\(를\)`)
	japaneseSpace = regexp.MustCompile(`([\p{Han}\p{Hiragana}\p{Katakana}ー]) (を|の|に|で|へ)`)
)

// settle makes a text fit the values in it: the Korean particle goes by the sound before it, and Japanese has a space only
// next to other letters.
func (l Lang) settle(text string) string {
	switch l {
	case Korean:
		return koreanObject.ReplaceAllStringFunc(text, func(m string) string {
			last := []rune(m)[0]
			if last >= '가' && (last-'가')%28 == 0 || strings.ContainsRune("2459", last) {
				return string(last) + "를"
			}
			return string(last) + "을"
		})
	case Japanese:
		return japaneseSpace.ReplaceAllString(text, "$1$2")
	}
	return text
}

// Console returns the text that the console has for key in i18n.js, or nothing.
func (l Lang) Console(key string, v Vars) string { return l.from("i18n.js", "T", key, v) }

// Blocking returns the text that the console has for key in blocking.js, or nothing.
func (l Lang) Blocking(key string, v Vars) string { return l.from("blocking.js", "T", key, v) }

// Note returns the sentence for a note of a fix.
func (l Lang) Note(n core.PlanNote) string {
	row := column(table("notes.js", "NOTES")[n.Code], l)
	if row == "" {
		return n.Text
	}
	return fill(row, func(name string) string {
		if at, err := time.Parse(time.RFC3339, n.Args[name]); err == nil && name == "time" {
			return core.ClockTime(at)
		}
		return n.Args[name]
	})
}

func (l Lang) from(file, name, key string, v Vars) string {
	return fill(column(table(file, name)[key], l), v.of)
}

// List joins the parts of a list as the language does.
func (l Lang) List(parts []string) string {
	if l == Chinese || l == Japanese {
		return strings.Join(parts, "、")
	}
	return strings.Join(parts, ", ")
}

// Label puts the name of a value before it.
func (l Lang) Label(name, value string) string {
	if l == Chinese {
		return name + "：" + value
	}
	return name + ": " + value
}

// Join puts parts on one line. Those that are empty are left out, and a full stop before the next part too.
func Join(parts ...string) string {
	parts = slices.DeleteFunc(slices.Clone(parts), func(s string) bool { return s == "" })
	for i := range parts[:max(0, len(parts)-1)] {
		parts[i] = strings.TrimRight(parts[i], "。.")
	}
	return strings.Join(parts, " · ")
}

// column returns the text of a row [zh, en, ko, ja] in one language.
func column(row any, l Lang) string {
	if list, ok := row.([]any); ok && int(l) < len(list) {
		text, _ := list[l].(string)
		return text
	}
	return ""
}

var consoleTables = sync.OnceValues(func() (map[string]map[string]any, error) {
	out, left := make(map[string]map[string]any), []error(nil)
	for _, file := range []string{"i18n.js", "alerts.js", "notes.js", "blocking.js"} {
		src, err := assets.FS.ReadFile(file)
		if err == nil {
			out[file], err = constants(string(src))
		}
		if err != nil {
			left = append(left, fmt.Errorf("%s: %w", file, err))
		}
	}
	return out, errors.Join(left...)
})

func table(file, name string) map[string]any {
	tables, _ := consoleTables() // a test compares them with what a browser reads
	t, _ := tables[file][name].(map[string]any)
	return t
}
