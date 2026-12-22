package collectors

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Windows collector output (format kyuu-windows/1, scripts/kyuu-windows-collect.ps1).
//
// The output is untrusted: it comes from a host that may be compromised. Records are
// "|"-separated lines whose fields are percent-encoded, so a collected value can never
// span lines or forge a section marker. The parser still bounds every section, record and
// field, ignores unknown and repeated sections, and escapes control and format characters.

// Windows collector section names.
const (
	WinSectionListening   = "win_listening"
	WinSectionNetwork     = "win_network"
	WinSectionUsers       = "win_users"
	WinSectionServices    = "win_services"
	WinSectionTasks       = "win_tasks"
	WinSectionSoftware    = "win_software"
	WinSectionFirewall    = "win_firewall"
	WinSectionRDP         = "win_rdp"
	WinSectionSMB         = "win_smb"
	WinSectionWinRM       = "win_winrm"
	WinSectionDefender    = "win_defender"
	WinSectionCredentials = "win_credential_files"
	WinSectionWebFiles    = "win_web_files"
	WinSectionACL         = "win_acl"
)

// WindowsSections lists the sections of kyuu-windows/1 in output order.
var WindowsSections = []string{
	WinSectionListening, WinSectionNetwork, WinSectionUsers, WinSectionServices, WinSectionTasks,
	WinSectionSoftware, WinSectionFirewall, WinSectionRDP, WinSectionSMB, WinSectionWinRM,
	WinSectionDefender, WinSectionCredentials, WinSectionWebFiles, WinSectionACL,
}

const (
	winMarkerMeta      = "===KYUU_META==="
	winMarkerEnd       = "===KYUU_END==="
	winMarkerSection   = "===KYUU_SECTION:"
	winMaxLineBytes    = 64 << 10
	winMaxFieldBytes   = 8 << 10
	winMaxFields       = 32
	winMaxRecords      = 20000
	winMaxMetaKeys     = 64
	winMaxTextRunes    = 512
	winMaxPathRunes    = 1024
	winMaxCommandRunes = 2048
)

// winRec is one decoded record: a tag and its fields.
type winRec struct {
	tag    string
	fields []string
}

// f returns field i, or "" when absent.
func (r winRec) f(i int) string {
	if i < 0 || i >= len(r.fields) {
		return ""
	}
	return r.fields[i]
}

type winSection struct {
	name      string
	records   []winRec
	state     string // ok, partial, denied, unavailable, error; "" when the status record is missing
	detail    string
	truncated bool
}

func (s *winSection) recs(tag string) []winRec {
	if s == nil {
		return nil
	}
	var out []winRec
	for _, r := range s.records {
		if r.tag == tag {
			out = append(out, r)
		}
	}
	return out
}

// kv returns the "kv" records of a section as a map (first value wins).
func (s *winSection) kv() map[string]string {
	out := make(map[string]string)
	for _, r := range s.recs("kv") {
		k := r.f(0)
		if _, dup := out[k]; k != "" && !dup {
			out[k] = r.f(1)
		}
	}
	return out
}

type windowsSnapshot struct {
	meta      map[string]string
	sections  map[string]*winSection
	complete  bool
	duplicate []string
	unknown   []string
	dropped   int // malformed or oversized lines
}

func (w *windowsSnapshot) section(name string) *winSection {
	if w == nil {
		return nil
	}
	return w.sections[name]
}

var knownWindowsSections = func() map[string]bool {
	m := make(map[string]bool, len(WindowsSections))
	for _, s := range WindowsSections {
		m[s] = true
	}
	return m
}()

// isWindowsCollectorOutput reports whether raw comes from the Windows collector: the META
// block declares format kyuu-windows/1 (or os_id=windows).
func isWindowsCollectorOutput(raw string) bool {
	i := strings.Index(raw, winMarkerMeta)
	if i < 0 {
		return false
	}
	rest := raw[i+len(winMarkerMeta):]
	if j := strings.Index(rest, "\n==="); j >= 0 {
		rest = rest[:j]
	}
	if len(rest) > 64<<10 {
		rest = rest[:64<<10]
	}
	for _, line := range strings.Split(rest, "\n") {
		line = strings.TrimSpace(line)
		if line == "format="+WindowsOutputFormat || line == "os_id=windows" {
			return true
		}
	}
	return false
}

// parseWindowsOutput splits and decodes Windows collector output. Content before the META
// marker and after the END marker is ignored.
func parseWindowsOutput(raw string) (*windowsSnapshot, error) {
	snap := &windowsSnapshot{meta: make(map[string]string), sections: make(map[string]*winSection)}
	lines := strings.Split(raw, "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == winMarkerMeta {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, ErrMalformedCollectorOutput
	}
	inMeta := true
	var cur *winSection
	seen := make(map[string]bool)
	for _, rawLine := range lines[start+1:] {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == winMarkerEnd {
			snap.complete = true
			break
		}
		if strings.HasPrefix(trimmed, winMarkerSection) && strings.HasSuffix(trimmed, "===") && len(trimmed) > len(winMarkerSection)+3 {
			inMeta = false
			name := trimmed[len(winMarkerSection) : len(trimmed)-3]
			switch {
			case !knownWindowsSections[name]:
				snap.unknown = appendLimited(snap.unknown, cleanWindowsText(name, 64), 16)
				cur = nil
			case seen[name]:
				snap.duplicate = appendLimited(snap.duplicate, name, 16)
				cur = nil
			default:
				seen[name] = true
				cur = &winSection{name: name}
				snap.sections[name] = cur
			}
			continue
		}
		if trimmed == "" {
			continue
		}
		if len(line) > winMaxLineBytes {
			snap.dropped++
			if cur != nil {
				cur.truncated = true
			}
			continue
		}
		if inMeta {
			k, v, ok := strings.Cut(line, "=")
			if !ok || !isWindowsToken(k) || len(snap.meta) >= winMaxMetaKeys {
				snap.dropped++
				continue
			}
			if _, dup := snap.meta[k]; !dup {
				snap.meta[k] = decodeWindowsField(v)
			}
			continue
		}
		if cur == nil {
			continue
		}
		rec, ok := decodeWindowsRecord(line)
		if !ok {
			snap.dropped++
			continue
		}
		if rec.tag == "status" {
			if cur.state == "" {
				cur.state = cleanToken(rec.f(0), 16)
				cur.detail = cleanWindowsText(rec.f(1), 200)
			}
			continue
		}
		if len(cur.records) >= winMaxRecords {
			cur.truncated = true
			continue
		}
		cur.records = append(cur.records, rec)
	}
	return snap, nil
}

func appendLimited(list []string, v string, max int) []string {
	if len(list) >= max {
		return list
	}
	return append(list, v)
}

func decodeWindowsRecord(line string) (winRec, bool) {
	parts := strings.Split(line, "|")
	if len(parts) == 0 || !isWindowsToken(parts[0]) || len(parts)-1 > winMaxFields {
		return winRec{}, false
	}
	rec := winRec{tag: parts[0], fields: make([]string, 0, len(parts)-1)}
	for _, p := range parts[1:] {
		if len(p) > winMaxFieldBytes*3 {
			return winRec{}, false
		}
		v := decodeWindowsField(p)
		if len(v) > winMaxFieldBytes {
			return winRec{}, false
		}
		rec.fields = append(rec.fields, v)
	}
	return rec, true
}

// isWindowsToken accepts record tags and META keys: [a-z][a-z0-9_]{0,47}.
func isWindowsToken(s string) bool {
	if s == "" || len(s) > 48 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// decodeWindowsField reverses the collector's percent-encoding. Malformed escapes are kept
// literally and invalid UTF-8 is replaced, so the result is always valid UTF-8.
func decodeWindowsField(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return strings.ToValidUTF8(s, "�")
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			if hi, ok := unhex(s[i+1]); ok {
				if lo, ok := unhex(s[i+2]); ok {
					b = append(b, hi<<4|lo)
					i += 2
					continue
				}
			}
		}
		b = append(b, c)
	}
	return strings.ToValidUTF8(string(b), "�")
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// cleanWindowsText makes a collected value safe to store and display: C1 controls and
// Unicode format characters (bidi overrides, zero-width) are escaped, then
// core.SanitizeUntrustedText escapes C0 controls and truncates.
func cleanWindowsText(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	needs := false
	for _, r := range s {
		if (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			needs = true
			break
		}
	}
	if needs {
		var b strings.Builder
		for _, r := range s {
			if (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
				fmt.Fprintf(&b, `\u%04x`, r)
				continue
			}
			b.WriteRune(r)
		}
		s = b.String()
	}
	return core.SanitizeUntrustedText(s, max)
}

// cleanToken keeps [a-z0-9_-] (lowercased) up to max bytes.
func cleanToken(s string, max int) string {
	var b strings.Builder
	for _, c := range strings.ToLower(strings.TrimSpace(s)) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
			b.WriteRune(c)
			if b.Len() >= max {
				break
			}
		}
	}
	return b.String()
}

// winBool parses PowerShell boolean and registry DWORD text. ok is false for empty or
// unrecognized input.
func winBool(s string) (v bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes", "enabled", "on":
		return true, true
	case "false", "0", "no", "disabled", "off":
		return false, true
	}
	return false, false
}

// winInt parses a decimal integer; ok is false for empty or invalid input.
func winInt(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 18 {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}

// winList splits a ";"-joined collector list, dropping empty items.
func winList(s string, maxItems, maxRunes int) []string {
	if strings.TrimSpace(s) == "" {
		return []string{}
	}
	var out []string
	for _, item := range strings.Split(s, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		out = append(out, cleanWindowsText(item, maxRunes))
		if len(out) >= maxItems {
			break
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}
