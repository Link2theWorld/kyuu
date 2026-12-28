package credfile

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The functions in this file mirror the awk programs embedded in
// scripts/kyuu-readonly-collect.sh (CRED_AWK_*). Keep both in sync: parity tests run
// the script and compare its output with Analyze on the same files.

var (
	sanitizeRe     = regexp.MustCompile(`[^A-Za-z0-9_.@/:-]+`)
	uriPasswordRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://(?:\$\{[^}]*\}|\$[^/@:{]|[^/@:$])*:((?:\$\{[^}]*\}|\$[^/@{]|[^/@$])+)@`)
	dbPasswordRe   = regexp.MustCompile(`(?i)(?:^|[?&; \t])(?:password|passwd|pwd)=([^?&; \t]+)`)
	defaultRe      = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^{}]+|\$\{[^{}]*\})\}$`)
	nothingRe      = regexp.MustCompile(`^(?:(?i:null|none|nil|true|false|~|undefined)|[*•]+)?$`)
	variableRe     = regexp.MustCompile(`^\$(?:[A-Za-z_]+$|[A-Z_][A-Z0-9_]*(?:[^A-Za-z0-9_]|$))`)
	pathRe         = regexp.MustCompile(`^/(?:[a-z_-]*(?:\.[a-z0-9.]+)?/?$|[A-Za-z0-9._@:,(){} $~-]+/[A-Za-z0-9._@:,(){} $~/-]+$)`)
	digitsRe       = regexp.MustCompile(`^[0-9]+$`)
	githubPrefixRe = regexp.MustCompile(`^gh[pousr]_`)
	slackPrefixRe  = regexp.MustCompile(`^xox[abprs]-`)
	awsKeyIDRe     = regexp.MustCompile(`^A[KS]IA[A-Z0-9]+$`)
	blockScalarRe  = regexp.MustCompile(`^[|>][-+0-9]*$`)
	addressRe      = regexp.MustCompile(`(?s)[?=]|://.*@`)
	longWordRe     = regexp.MustCompile(`[A-Za-z0-9]{20,}`)
	mixedWordRe    = regexp.MustCompile(`[0-9][A-Za-z]|[A-Za-z][0-9]`)
	lastNameRe     = regexp.MustCompile(`[A-Za-z0-9_.-]+$`)
	setsNameRe     = regexp.MustCompile(`(^|[ \t;&(\x22\x27])(export|env|set)[ \t]+[^ \t]*$`)
	schemeRe       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
	pemBeginRe     = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	gatewayRe      = regexp.MustCompile(`(?m)^(model_list|litellm_settings|general_settings|router_settings):`)
)

// OpenSSH private key blobs start with "openssh-key-v1\0" followed by the cipher and KDF
// names; the 40-character base64 prefix below encodes cipher "none" and KDF "non(e)".
const (
	opensshMagicB64       = "b3BlbnNzaC1rZXktdjE"
	opensshUnencryptedB64 = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9u"
)

var (
	nameExcludeSuffixes = strings.Fields("id ids type uri url urls file path name names expiry expiresat expiresin expireson expires expiration scope scopes hint endpoint enabled count length region user username email version fingerprint kind mode prefix helper format command env var age ttl lifetime seconds minutes hours days limit timeout interval duration secure httponly samesite domain issuer audience algorithm header provider tokenizer users")
	nameIncludeTokens   = strings.Fields("token secret passw apikey privatekey accesskey masterkey keydata credential passphrase authorization bearer cookie sessionkey")
)

// IsGatewayConfig reports whether YAML content looks like an LLM gateway (LiteLLM-style) config.
func IsGatewayConfig(content []byte) bool {
	if len(content) > MaxParseBytes {
		content = content[:MaxParseBytes]
	}
	return gatewayRe.Match(content)
}

// Analyze extracts metadata entries from file content in the given parse mode.
func Analyze(mode string, content []byte) []Entry {
	if len(content) > MaxParseBytes {
		content = content[:MaxParseBytes]
	}
	switch mode {
	case ModeJSON:
		return analyzeJSON(content)
	case ModeKV:
		return analyzeKV(content)
	case ModeGitCred:
		return analyzeGitCred(content)
	case ModePEM:
		return analyzePEM(content)
	}
	return nil
}

// sanitizeName mirrors awk san(): collapse runs of characters outside [A-Za-z0-9_.@/:-] into "_".
func sanitizeName(s string) string {
	return sanitizeRe.ReplaceAllString(s, "_")
}

// hiddenName mirrors awk hidden(): a name can be a key itself, or an address with a password.
func hiddenName(s string) bool {
	return valueKind(s) != ValueOther || addressRe.MatchString(s) || random(s)
}

// random mirrors awk random(): a word of 20 letters and digits or more is a key, not a name.
func random(s string) bool {
	return slices.ContainsFunc(longWordRe.FindAllString(s, -1), mixedWordRe.MatchString)
}

// sanitizeComponent mirrors awk sanc().
func sanitizeComponent(s string) string {
	if hiddenName(s) {
		return "_"
	}
	return truncate(sanitizeName(s), MaxComponentLen)
}

// lastName mirrors awk lastname(): what stands before "=" or ":" is a name, or a command or an address that ends with
// one. The rest can hold passwords.
func lastName(k, v string) string {
	at := lastNameRe.FindStringIndex(k)
	if at == nil || at[0] > 0 && strings.Contains(k, "://") && strings.Contains(v, "@") {
		return ""
	}
	if at[0] == 0 {
		return k
	}
	w, c := k[at[0]:], k[at[0]-1]
	if strings.IndexByte("\"'`?&;,{([", c) >= 0 || (c == ' ' || c == '\t') && (w[0] == '-' || setsNameRe.MatchString(k)) {
		return w
	}
	return ""
}

// normalizeName lowercases and keeps only [a-z0-9].
func normalizeName(k string) string {
	var b strings.Builder
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// SensitiveName mirrors awk sens(): reports whether a key name denotes a secret value.
func SensitiveName(k string) bool {
	n := normalizeName(k)
	if n == "" {
		return false
	}
	for _, suf := range nameExcludeSuffixes {
		if strings.HasSuffix(n, suf) {
			return false
		}
	}
	for _, tok := range nameIncludeTokens {
		if strings.Contains(n, tok) {
			return true
		}
	}
	return len(n) > 3 && strings.HasSuffix(n, "key") && !strings.HasSuffix(n, "publickey")
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.ToLower(s[:len(prefix)]) == prefix
}

// classifyValue mirrors awk cls(): returns the status ("" to skip) and the value to fingerprint.
func classifyValue(v string) (string, string) {
	if hasPrefixFold(v, "bearer ") {
		v = strings.TrimLeft(v[7:], " \t")
	} else if hasPrefixFold(v, "basic ") || hasPrefixFold(v, "token ") {
		v = strings.TrimLeft(v[6:], " \t")
	}
	d := unwrap(v)
	if refers(d) {
		return StatusRef, v
	}
	if nothing(d) || len(d) < 6 {
		if d != v {
			return StatusRef, v
		}
		return "", v
	}
	return StatusInline, d
}

// unwrap mirrors awk unwrap(): the default of a variable is a value that stands in the file.
func unwrap(v string) string {
	for {
		m := defaultRe.FindStringSubmatch(v)
		if m == nil {
			return v
		}
		v = m[1]
	}
}

// nothing mirrors awk nothing().
func nothing(v string) bool {
	return nothingRe.MatchString(v) || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "[REDACTED")
}

// refers mirrors awk refers(): what says where the value is. Passwords begin with "/" and "$", too.
func refers(v string) bool {
	for _, begin := range []string{"${", "$(", "{{", "./", "~/", "os.environ/"} {
		if strings.HasPrefix(v, begin) {
			return true
		}
	}
	return variableRe.MatchString(v) || IsPath(v)
}

// IsPath reports whether a value is the path of a file and not a password that begins with "/".
func IsPath(v string) bool { return pathRe.MatchString(v) && !random(v) }

// IsRandom reports whether a value has a long word of letters and digits, as a key has.
func IsRandom(v string) bool { return random(v) }

// within mirrors awk within(): the password in an address, or in the words that open the connection to a database.
func within(v string) string {
	if m := uriPasswordRe.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	if m := dbPasswordRe.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}

// valueKind mirrors awk vk().
func valueKind(v string) string {
	password := unwrap(within(v))
	switch {
	case !nothing(password) && !refers(password):
		return ValueURIUserinfo
	case strings.HasPrefix(v, "-----BEGIN"):
		return ValuePEM
	case strings.HasPrefix(v, "sk-"):
		return ValueSK
	case githubPrefixRe.MatchString(v) || strings.HasPrefix(v, "github_pat_"):
		return ValueGitHub
	case slackPrefixRe.MatchString(v):
		return ValueSlack
	case len(v) == 20 && awsKeyIDRe.MatchString(v):
		return ValueAWSKeyID
	case strings.HasPrefix(v, "AIza"):
		return ValueGoogleAPI
	case strings.HasPrefix(v, "eyJ") && strings.Contains(v, "."):
		return ValueJWT
	}
	return ValueOther
}

type entrySink struct {
	out  []Entry
	stop bool
}

// candidate mirrors awk cand(). It returns false once the entry cap is reached.
func (s *entrySink) candidate(path, nearestKey, raw string, line int) bool {
	if s.stop {
		return false
	}
	if strings.Contains(raw, "\n") {
		return true
	}
	status, v := classifyValue(raw)
	if status == "" || status == StatusInline && digitsRe.MatchString(v) && strings.Contains(normalizeName(nearestKey), "tokens") {
		return true
	}
	if !SensitiveName(nearestKey) {
		if status != StatusInline {
			return true
		}
		switch valueKind(v) {
		case ValueURIUserinfo:
		case ValuePEM, ValueSK, ValueGitHub, ValueSlack, ValueAWSKeyID, ValueGoogleAPI:
			if len(v) < 20 {
				return true
			}
		default:
			return true
		}
	}
	if len(s.out) >= MaxEntriesPerFile {
		s.stop = true
		return false
	}
	e := Entry{KeyName: path, Line: line, Status: status}
	if status == StatusInline {
		e.ValueKind = valueKind(v)
		e.Fingerprint = Fingerprint([]byte(v))
	}
	s.out = append(s.out, e)
	return true
}

func joinComponent(p, c string) string {
	switch {
	case c == "":
		return p
	case strings.HasPrefix(c, "["):
		return p + c
	case p == "":
		return c
	}
	return p + "." + c
}

// analyzeJSON mirrors CRED_AWK_JSON: a streaming tokenizer that tracks the key path and
// inspects string leaves. Raw string contents (escapes kept) are fingerprinted.
func analyzeJSON(b []byte) []Entry {
	var (
		sink  entrySink
		ft    []byte   // frame types: 'o' object, 'a' array
		fn    []string // frame names (path components)
		fi    []int    // array indexes
		ck    string   // current object key
		pend  bool
		ptok  string
		pline int
		line  = 1
	)
	comp := func() string {
		if d := len(ft); d > 0 && ft[d-1] == 'a' {
			return "[" + strconv.Itoa(fi[d-1]) + "]"
		}
		return ck
	}
	nearest := func(leaf string) string {
		if !strings.HasPrefix(leaf, "[") {
			return leaf
		}
		for k := len(fn) - 1; k >= 0; k-- {
			if fn[k] != "" && !strings.HasPrefix(fn[k], "[") {
				return fn[k]
			}
		}
		return ""
	}
	emit := func() bool {
		leaf := comp()
		p := ""
		for _, c := range fn {
			p = joinComponent(p, c)
		}
		p = truncate(joinComponent(p, leaf), MaxKeyNameLen)
		return sink.candidate(p, nearest(leaf), ptok, pline)
	}

	for i := 0; i < len(b); i++ {
		c := b[i]
		switch c {
		case '\n':
			line++
		case '"':
			j := i + 1
			for j < len(b) && b[j] != '"' {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			if j > len(b) {
				// Unterminated string ending in an escape: dropped (same as the awk mirror).
				i = len(b)
				continue
			}
			// An unterminated string at EOF (j == len(b)) still counts as a token, as in awk.
			tok := string(b[i+1 : j])
			pend, ptok, pline = true, tok, line
			line += strings.Count(tok, "\n")
			i = j
		case '{', '[', '}', ']', ',', ':':
			if pend {
				pend = false
				if c == ':' {
					ck = sanitizeComponent(ptok)
					continue
				}
				if !emit() {
					return sink.out
				}
			}
			switch c {
			case '{', '[':
				name := ""
				if len(ft) > 0 {
					name = comp()
				}
				t := byte('o')
				if c == '[' {
					t = 'a'
				}
				ft, fn, fi = append(ft, t), append(fn, name), append(fi, 0)
				ck = ""
			case '}', ']':
				if d := len(ft); d > 0 {
					ft, fn, fi = ft[:d-1], fn[:d-1], fi[:d-1]
				}
			case ',':
				if d := len(ft); d > 0 && ft[d-1] == 'a' {
					fi[d-1]++
				} else {
					ck = ""
				}
			}
		}
	}
	if pend {
		emit()
	}
	return sink.out
}

// analyzeKV mirrors CRED_AWK_KV: INI sections, "key = value", and indentation-based
// YAML mappings (list items add no path component).
func analyzeKV(b []byte) []Entry {
	type frame struct {
		key string
		ind int
	}
	var (
		sink  entrySink
		stack []frame
		sect  string
	)
	lines := strings.Split(string(b), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for idx, raw := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(raw, "\r")
		t := strings.TrimLeft(line, " \t")
		if t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		ind := len(line) - len(t)
		tt := strings.TrimRight(t, " \t")
		if t[0] == '[' && strings.HasSuffix(tt, "]") && len(tt) >= 2 {
			// In YAML it is a list, which has quotes or commas or stands below its key.
			if ind > 0 || strings.ContainsAny(tt, `",'`) {
				continue
			}
			sect = sanitizeComponent(strings.Trim(tt[1:len(tt)-1], " \t"))
			stack = stack[:0]
			continue
		}
		if t[0] == '-' && (len(t) == 1 || t[1] == ' ' || t[1] == '\t') {
			r := t[1:]
			r2 := strings.TrimLeft(r, " \t")
			ind = ind + 1 + len(r) - len(r2)
			t = r2
			if t == "" {
				continue
			}
		}
		pe := strings.IndexByte(t, '=') + 1
		pc := 0
		for off := 0; ; {
			j := strings.IndexByte(t[off:], ':')
			if j < 0 {
				break
			}
			pos := off + j
			if pos+1 >= len(t) || t[pos+1] == ' ' || t[pos+1] == '\t' {
				pc = pos + 1
				break
			}
			off = pos + 1
		}
		var sep int
		switch {
		case pc > 0 && (pe == 0 || pc < pe):
			sep = pc
		case pe > 0:
			sep = pe
		default:
			continue
		}
		k := strings.Trim(t[:sep-1], " \t")
		v := strings.Trim(t[sep:], " \t")
		if len(k) >= 2 && (k[0] == '"' || k[0] == '\'') && k[len(k)-1] == k[0] {
			k = k[1 : len(k)-1]
		}
		for len(stack) > 0 && stack[len(stack)-1].ind >= ind {
			stack = stack[:len(stack)-1]
		}
		if k = lastName(k, v); k == "" {
			continue
		}
		k = sanitizeComponent(k)
		if v == "" && sep == pc || blockScalarRe.MatchString(v) {
			stack = append(stack, frame{key: k, ind: ind})
			continue
		}
		if v == "" {
			continue
		}
		if v[0] == '"' || v[0] == '\'' {
			r := v[1:]
			if j := strings.IndexByte(r, v[0]); j >= 0 {
				v = r[:j]
			} else {
				v = r
			}
		} else {
			if j := strings.Index(v, " #"); j >= 0 {
				v = v[:j]
			}
			if j := strings.Index(v, "\t#"); j >= 0 {
				v = v[:j]
			}
			v = strings.TrimRight(v, " \t")
		}
		p := sect
		for _, f := range stack {
			p = joinComponent(p, f.key)
		}
		p = truncate(joinComponent(p, k), MaxKeyNameLen)
		if !sink.candidate(p, k, v, lineNo) {
			break
		}
	}
	return sink.out
}

// analyzeGitCred mirrors CRED_AWK_GIT for git-credential-store files.
func analyzeGitCred(b []byte) []Entry {
	var sink entrySink
	lines := strings.Split(string(b), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for idx, raw := range lines {
		line := strings.Trim(strings.TrimSuffix(raw, "\r"), " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		j := strings.Index(line, "://")
		if j <= 0 {
			continue
		}
		scheme, rest := line[:j], line[j+3:]
		if !schemeRe.MatchString(scheme) {
			continue
		}
		hp, path, _ := strings.Cut(rest, "/")
		at := strings.LastIndexByte(hp, '@')
		if at < 0 {
			continue
		}
		ui, host := hp[:at], hp[at+1:]
		// With an "@" after the "/", what looks like the host can be a part of the password.
		if strings.Contains(path, "@") {
			host = "_"
		}
		c := strings.IndexByte(ui, ':')
		if c < 0 {
			continue
		}
		pw := ui[c+1:]
		if pw == "" {
			continue
		}
		if len(sink.out) >= MaxEntriesPerFile {
			break
		}
		sink.out = append(sink.out, Entry{
			KeyName:     truncate(sanitizeName(scheme+"://"+host), MaxKeyNameLen),
			Line:        idx + 1,
			Status:      StatusInline,
			ValueKind:   valueKind(pw),
			Fingerprint: Fingerprint([]byte(pw)),
		})
	}
	return sink.out
}

// analyzePEM mirrors CRED_AWK_PEM: one entry for the first private key block. The
// fingerprint covers the whole (bounded) file.
func analyzePEM(b []byte) []Entry {
	lines := strings.Split(string(b), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, l := range lines {
		if !pemBeginRe.MatchString(l) {
			continue
		}
		enc := strings.Contains(l, "ENCRYPTED")
		openssh := strings.Contains(l, "OPENSSH")
		if i+1 < len(lines) {
			next := strings.TrimSuffix(lines[i+1], "\r")
			if strings.HasPrefix(next, "Proc-Type:") && strings.Contains(next, "ENCRYPTED") {
				enc = true
			}
			if openssh && strings.HasPrefix(next, opensshMagicB64) && !strings.HasPrefix(next, opensshUnencryptedB64) {
				enc = true
			}
		}
		status := StatusInline
		if enc {
			status = StatusEncrypted
		}
		return []Entry{{
			KeyName:     "private_key",
			Line:        i + 1,
			Status:      status,
			ValueKind:   ValuePEM,
			Fingerprint: Fingerprint(b),
		}}
	}
	return nil
}
