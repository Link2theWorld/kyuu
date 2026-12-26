package hostfw

import (
	"strconv"
	"strings"
)

type tokenKind uint8

const (
	tokWord tokenKind = iota
	tokString
	tokPunct // { } , ; ( )
	tokNewline
)

type token struct {
	kind tokenKind
	text string
}

func (t token) is(s string) bool { return t.kind != tokString && t.text == s }

// lexNFT splits the output of nft list ruleset into tokens.
func lexNFT(text string) []token {
	var out []token
	for i := 0; i < len(text); {
		switch ch := text[i]; {
		case ch == '\n':
			out = append(out, token{tokNewline, "\n"})
			i++
		case ch == ' ' || ch == '\t' || ch == '\r':
			i++
		case ch == '\\' && i+1 < len(text) && text[i+1] == '\n':
			i += 2
		case ch == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case ch == '"':
			end := strings.IndexByte(text[i+1:], '"')
			if end < 0 {
				return append(out, token{tokString, text[i+1:]})
			}
			out = append(out, token{tokString, text[i+1 : i+1+end]})
			i += end + 2
		case strings.IndexByte("{},;()", ch) >= 0:
			out = append(out, token{tokPunct, string(ch)})
			i++
		default:
			j := i
			for j < len(text) && strings.IndexByte(" \t\r\n{},;()\"", text[j]) < 0 {
				j++
			}
			out = append(out, token{tokWord, text[i:j]})
			i = j
		}
	}
	return out
}

type tokenStream struct {
	toks []token
	pos  int
	// setsMark is true once an expression assigned the packet mark.
	setsMark bool
}

var endToken = token{kind: tokNewline}

func (s *tokenStream) peek() token {
	if s.pos < len(s.toks) {
		return s.toks[s.pos]
	}
	return endToken
}

func (s *tokenStream) next() token {
	t := s.peek()
	s.pos++
	return t
}

func (s *tokenStream) eof() bool { return s.pos >= len(s.toks) }

func (s *tokenStream) accept(text string) bool {
	if !s.eof() && s.peek().is(text) {
		s.pos++
		return true
	}
	return false
}

func (s *tokenStream) skipNewlines() {
	for !s.eof() && s.peek().kind == tokNewline {
		s.pos++
	}
}

// skipBlock skips a balanced block; the opening brace is the next token.
func (s *tokenStream) skipBlock() {
	depth := 0
	for !s.eof() {
		switch t := s.next(); {
		case t.is("{"):
			depth++
		case t.is("}"):
			depth--
			if depth <= 0 {
				return
			}
		}
	}
}

// statement returns the tokens up to the end of the line or a semicolon. Braces span lines.
func (s *tokenStream) statement() []token {
	start, depth := s.pos, 0
	for !s.eof() {
		t := s.peek()
		switch {
		case t.is("{"):
			depth++
		case t.is("}"):
			if depth == 0 {
				return s.toks[start:s.pos]
			}
			depth--
		case depth == 0 && (t.kind == tokNewline || t.is(";")):
			out := s.toks[start:s.pos]
			s.pos++
			return out
		}
		s.pos++
	}
	return s.toks[start:s.pos]
}

// parseNFT parses the output of nft list ruleset. Tables of families that do not carry the host's IP
// traffic are left out.
func parseNFT(text string) []*table {
	s := &tokenStream{toks: lexNFT(text)}
	var out []*table
	for !s.eof() {
		if !s.accept("table") {
			s.pos++
			continue
		}
		var words []string
		for !s.eof() && !s.peek().is("{") && s.peek().kind != tokNewline {
			words = append(words, s.next().text)
		}
		if !s.peek().is("{") || len(words) == 0 {
			continue
		}
		fam, name := famIPv4, words[len(words)-1]
		if len(words) > 1 {
			switch words[0] {
			case "ip":
			case "ip6":
				fam = famIPv6
			case "inet":
				fam = famInet
			default:
				s.skipBlock()
				continue
			}
		}
		s.next()
		out = append(out, s.table(fam, name))
	}
	return out
}

func (s *tokenStream) table(fam family, name string) *table {
	t := newTable(fam, name)
	for !s.eof() {
		s.skipNewlines()
		switch {
		case s.eof():
			return t
		case s.accept("}"):
			return t
		case s.peek().is("chain"), s.peek().is("set"), s.peek().is("map"):
			kind, item := s.next().text, s.next().text
			if !s.peek().is("{") {
				continue
			}
			s.next()
			if kind == "chain" {
				s.chain(t.chain(item))
			} else {
				t.sets[item] = s.set()
			}
		default:
			if len(s.statement()) == 0 && !s.eof() && !s.peek().is("}") && s.peek().kind != tokNewline {
				s.pos++
			}
		}
	}
	return t
}

func (s *tokenStream) set() *set {
	out := &set{}
	for !s.eof() {
		s.skipNewlines()
		if s.eof() || s.accept("}") {
			return out
		}
		if s.accept("elements") {
			s.accept("=")
			if s.accept("{") {
				out.elems = s.elements()
			}
			continue
		}
		stmt := s.statement()
		if len(stmt) > 0 && stmt[0].is("flags") {
			for _, t := range stmt {
				if t.is("dynamic") || t.is("timeout") {
					out.dynamic = true
				}
			}
		}
		if len(stmt) == 0 && !s.eof() && !s.peek().is("}") {
			s.pos++
		}
	}
	return out
}

// elements parses the elements of a set or map up to the closing brace.
func (s *tokenStream) elements() []element {
	var out []element
	var cur element
	flush := func() {
		if len(cur.parts) > 0 {
			out = append(out, cur)
		}
		cur = element{}
	}
	expectPart, options := true, false
	for !s.eof() {
		t := s.next()
		switch {
		case t.kind == tokNewline:
		case t.is("}"):
			flush()
			return out
		case t.is(","):
			flush()
			expectPart, options = true, false
		case t.is("."):
			expectPart = true
		case t.is(":"):
			options = true
			s.skipNewlines()
			switch v := s.next(); v.text {
			case "accept", "continue":
				cur.verdict = verdictAccept
				if v.text == "continue" {
					cur.verdict = verdictNone
				}
			case "drop", "reject":
				cur.verdict = verdictDrop
			case "return":
				cur.verdict = verdictReturn
			case "jump", "goto":
				cur.verdict = verdictJump
				if v.text == "goto" {
					cur.verdict = verdictGoto
				}
				cur.target = s.next().text
			default:
				cur.target = v.text
				for s.accept(".") {
					cur.target += ":" + s.next().text
				}
			}
		case t.is("{"):
			s.pos--
			s.skipBlock()
		case expectPart && !options:
			cur.parts = append(cur.parts, t.text)
			expectPart = false
		}
	}
	flush()
	return out
}

func (s *tokenStream) chain(c *chain) {
	for !s.eof() {
		s.skipNewlines()
		if s.eof() || s.accept("}") {
			return
		}
		stmt := s.statement()
		if len(stmt) == 0 {
			if !s.eof() && !s.peek().is("}") {
				s.pos++
			}
			continue
		}
		switch {
		case stmt[0].is("type"):
			parseChainHook(c, stmt)
		case stmt[0].is("policy"):
			c.drop = len(stmt) > 1 && stmt[1].is("drop")
		case stmt[0].is("comment"), stmt[0].is("flags"), stmt[0].is("devices"):
		default:
			if r, ok := parseNFTRule(stmt); ok {
				c.rules = append(c.rules, r)
			}
		}
	}
}

func parseChainHook(c *chain, stmt []token) {
	if len(stmt) > 1 {
		c.kind = stmt[1].text
	}
	for i := 2; i < len(stmt); i++ {
		switch {
		case stmt[i].is("hook") && i+1 < len(stmt):
			c.hook = stmt[i+1].text
		case stmt[i].is("priority"):
			c.priority = parsePriority(stmt[i+1:])
			return
		}
	}
}

var priorityNames = map[string]int{"raw": -300, "mangle": -150, "dstnat": -100, "filter": 0, "security": 50, "srcnat": 100}

func parsePriority(toks []token) int {
	sum, sign := 0, 1
	for _, t := range toks {
		switch {
		case t.is("+"):
			sign = 1
		case t.is("-"):
			sign = -1
		default:
			if v, ok := priorityNames[t.text]; ok {
				sum += v
			} else if n, err := strconv.Atoi(t.text); err == nil {
				sum += sign * n
			}
			sign = 1
		}
	}
	return sum
}

var never = match{sels: []selector{selNever}, elems: []element{{parts: []string{""}}}}
var unmodeled = match{sels: []selector{selUnknown}}

// parseNFTRule parses one rule of a chain. Expressions that are not modeled make the rule
// conditional, so its verdict counts as possible but not certain.
func parseNFTRule(toks []token) (rule, bool) {
	s := &tokenStream{toks: toks}
	r, ok := s.rule()
	r.setsMark = s.setsMark
	return r, ok || r.setsMark
}

func (s *tokenStream) rule() (rule, bool) {
	r := rule{text: ruleText(s.toks)}
	for !s.eof() {
		t := s.peek()
		if t.kind == tokString {
			s.pos++
			continue
		}
		switch t.text {
		case "counter":
			s.pos++
			for _, kw := range []string{"packets", "bytes", "name"} {
				if s.accept(kw) {
					s.pos++
				}
			}
		case "log":
			s.pos++
			s.skipOptions("prefix", "level", "group", "snaplen", "queue-threshold", "flags")
		case "limit", "quota":
			s.pos++
			s.skipUntilStatement()
			r.matches = append(r.matches, unmodeled)
		case "comment":
			s.pos += 2
		case "notrack", "continue":
			s.pos++
		case "accept":
			r.verdict = verdictAccept
			return r, true
		case "drop", "reject":
			r.verdict = verdictDrop
			return r, true
		case "return":
			r.verdict = verdictReturn
			return r, true
		case "jump", "goto":
			s.pos++
			r.verdict, r.target = verdictJump, s.next().text
			if t.text == "goto" {
				r.verdict = verdictGoto
			}
			return r, true
		case "queue", "tproxy":
			// A program decides; accepting is possible.
			r.verdict, r.partial = verdictAccept, true
			return r, true
		case "masquerade", "snat":
			r.verdict = verdictAccept
			return r, true
		case "dnat":
			s.pos++
			r.verdict, r.target = verdictDNAT, s.natTarget()
			return r, true
		case "redirect":
			s.pos++
			r.verdict, r.target = verdictRedirect, s.natTarget()
			return r, true
		case "add", "update", "delete", "meter", "flow":
			s.pos++
			limited := s.skipUntilStatement()
			if limited || t.text == "meter" {
				r.matches = append(r.matches, unmodeled)
			}
		case "xt":
			s.pos++
			kind := s.next().text
			name := s.next().text
			switch {
			case kind == "match":
				r.matches = append(r.matches, unmodeled)
			case name == "REJECT" || name == "DROP" || name == "TARPIT":
				r.verdict = verdictDrop
				return r, true
			case name == "DNAT" || name == "REDIRECT" || name == "NETMAP" || name == "NFQUEUE" || name == "TPROXY":
				r.verdict, r.partial = verdictAccept, true
				return r, true
			}
		default:
			m, vm, ok := s.expression()
			if !ok {
				r.matches = append(r.matches, unmodeled)
				s.pos++
				s.skipUntilStatement()
				continue
			}
			if vm != nil {
				r.vmap = vm
				return r, true
			}
			if m != nil {
				r.matches = append(r.matches, *m)
			}
		}
	}
	// A rule without a verdict counts or marks packets only.
	return r, false
}

func (s *tokenStream) skipOptions(keys ...string) {
	for !s.eof() {
		found := false
		for _, k := range keys {
			if s.accept(k) {
				s.pos++
				for s.accept(",") {
					s.pos++
				}
				found = true
			}
		}
		if !found {
			return
		}
	}
}

// natTarget returns the address and port after "to", or "" when a map picks them.
func (s *tokenStream) natTarget() string {
	for !s.eof() && !s.peek().is("to") {
		s.pos++
	}
	if !s.accept("to") || s.eof() {
		return ""
	}
	for i := s.pos; i < len(s.toks); i++ {
		if s.toks[i].is("map") {
			return ""
		}
	}
	return s.next().text
}

var statementStart = map[string]bool{
	"accept": true, "drop": true, "reject": true, "jump": true, "goto": true, "return": true, "continue": true,
	"queue": true, "dnat": true, "snat": true, "masquerade": true, "redirect": true, "tproxy": true,
	"counter": true, "log": true, "limit": true, "comment": true, "notrack": true, "xt": true,
	"meta": true, "ip": true, "ip6": true, "tcp": true, "udp": true, "th": true, "ct": true, "fib": true,
	"iifname": true, "oifname": true, "iif": true, "oif": true, "icmp": true, "icmpv6": true,
}

// skipUntilStatement skips an expression that is not modeled. It reports whether the skipped part
// holds a rate or count limit.
func (s *tokenStream) skipUntilStatement() bool {
	limited := false
	for !s.eof() {
		t := s.peek()
		if t.is("{") {
			start := s.pos
			s.skipBlock()
			for _, in := range s.toks[start:min(s.pos, len(s.toks))] {
				if in.is("limit") || in.is("over") {
					limited = true
				}
			}
			continue
		}
		if t.kind == tokWord && statementStart[t.text] {
			return limited
		}
		s.pos++
	}
	return limited
}

type selSpec struct {
	sel   selector
	proto string
}

var metaSelectors = map[string]selector{
	"iifname": selIif, "iif": selIif, "oifname": selOif, "oif": selOif, "l4proto": selProto,
	"nfproto": selFamily, "protocol": selFamily, "mark": selMark,
}

// selector parses the left side of a match, such as "tcp dport" or "ct original proto-dst".
func (s *tokenStream) selector() (selSpec, bool) {
	t := s.next()
	if t.kind != tokWord {
		return selSpec{}, false
	}
	switch t.text {
	case "iifname", "iif":
		return selSpec{sel: selIif}, true
	case "oifname", "oif":
		return selSpec{sel: selOif}, true
	case "mark":
		return selSpec{sel: selMark}, true
	case "meta":
		return selSpec{sel: metaSelectors[s.next().text]}, true
	case "ip":
		switch s.next().text {
		case "saddr":
			return selSpec{sel: selSaddr}, true
		case "daddr":
			return selSpec{sel: selDaddr}, true
		case "protocol":
			return selSpec{sel: selProto}, true
		}
		return selSpec{}, true
	case "ip6":
		switch s.next().text {
		case "saddr":
			return selSpec{sel: selSaddr6}, true
		case "daddr":
			return selSpec{sel: selDaddr6}, true
		case "nexthdr":
			return selSpec{sel: selProto}, true
		}
		return selSpec{}, true
	case "tcp", "udp", "udplite", "sctp", "dccp", "th":
		proto := t.text
		if proto == "th" {
			proto = ""
		}
		switch s.next().text {
		case "dport":
			return selSpec{sel: selDport, proto: proto}, true
		case "sport":
			return selSpec{sel: selSport, proto: proto}, true
		case "flags":
			return selSpec{sel: selTCPFlags, proto: proto}, true
		}
		return selSpec{proto: proto}, true
	case "icmp", "icmpv6", "igmp", "arp", "esp", "ah":
		s.next()
		return selSpec{sel: selNever}, true
	case "ct":
		switch key := s.next().text; key {
		case "state":
			return selSpec{sel: selCTState}, true
		case "status":
			return selSpec{sel: selCTStatus}, true
		case "direction":
			return selSpec{sel: selCTDirection}, true
		case "mark":
			return selSpec{sel: selMark}, true
		case "original":
			if s.peek().is("ip") || s.peek().is("ip6") {
				s.pos++
			}
			switch s.next().text {
			case "proto-dst":
				return selSpec{sel: selCTOrigDport}, true
			case "daddr":
				return selSpec{sel: selCTOrigDaddr}, true
			case "saddr":
				return selSpec{sel: selSaddr}, true
			}
		}
		return selSpec{}, true
	case "fib":
		onDaddr := false
		for !s.eof() {
			switch w := s.next().text; w {
			case "daddr":
				onDaddr = true
			case "type":
				if onDaddr {
					return selSpec{sel: selDaddrType}, true
				}
				return selSpec{sel: selSaddrType}, true
			case "oif", "oifname", "check":
				return selSpec{sel: selReversePath}, true
			case "saddr", "iif", "iifname", "mark", ".":
			default:
				return selSpec{}, true
			}
		}
		return selSpec{}, true
	}
	return selSpec{}, false
}

// expression parses one match or verdict map. A statement that sets a value returns no match.
func (s *tokenStream) expression() (*match, *verdictMap, bool) {
	var m match
	known := true
	for {
		spec, ok := s.selector()
		if !ok {
			return nil, nil, false
		}
		if spec.sel == selUnknown {
			known = false
		}
		m.sels = append(m.sels, spec.sel)
		if spec.proto != "" {
			m.proto = spec.proto
		}
		if !s.accept(".") {
			break
		}
	}
	if s.accept("set") {
		s.setsMark = s.setsMark || m.sels[0] == selMark
		s.skipUntilStatement()
		return nil, nil, true
	}
	if !known {
		s.skipUntilStatement()
		return &match{sels: []selector{selUnknown}, proto: m.proto}, nil, true
	}
	if m.sels[0] == selNever {
		s.skipValue()
		out := never
		return &out, nil, true
	}
	if m.sels[0] == selTCPFlags {
		out := s.tcpFlags(m.proto)
		return &out, nil, true
	}

	if s.peek().is("&") || s.peek().is("and") {
		s.pos += 2
		if m.sels[0] != selMark {
			s.skipUntilStatement()
			out := unmodeled
			return &out, nil, true
		}
	}
	var cmp string
	switch t := s.peek(); t.text {
	case "!=", "!":
		m.neg = true
		s.pos++
	case "==", "=":
		s.pos++
	case "<", ">", "<=", ">=":
		cmp = t.text
		s.pos++
	}
	isMap := s.accept("vmap")
	switch t := s.peek(); {
	case t.is("{"):
		s.pos++
		m.elems = s.elements()
	case t.kind == tokWord && strings.HasPrefix(t.text, "@"):
		s.pos++
		m.set = strings.TrimPrefix(t.text, "@")
	default:
		el := element{parts: []string{s.next().text}}
		for s.accept(".") {
			el.parts = append(el.parts, s.next().text)
		}
		m.elems = append(m.elems, el)
		for s.accept(",") {
			m.elems = append(m.elems, element{parts: []string{s.next().text}})
		}
	}
	if cmp != "" {
		m.elems = compareRange(cmp, m.elems)
	}
	if isMap {
		return nil, &verdictMap{match: m}, true
	}
	return &m, nil, true
}

// compareRange turns "> 1023" into the range it stands for.
func compareRange(cmp string, elems []element) []element {
	if len(elems) != 1 || len(elems[0].parts) != 1 {
		return elems
	}
	n, ok := parsePort(elems[0].parts[0])
	if !ok {
		return elems
	}
	lo, hi := 0, 65535
	switch cmp {
	case "<":
		hi = n - 1
	case "<=":
		hi = n
	case ">":
		lo = n + 1
	case ">=":
		lo = n
	}
	return []element{{parts: []string{strconv.Itoa(lo) + "-" + strconv.Itoa(hi)}}}
}

// skipValue skips the operator and value of a match that never holds.
func (s *tokenStream) skipValue() {
	if t := s.peek(); t.is("!=") || t.is("==") || t.is("!") {
		s.pos++
	}
	if s.peek().is("{") {
		s.skipBlock()
		return
	}
	s.pos++
	for s.accept(",") {
		s.pos++
	}
}

// tcpFlags parses the operand of "tcp flags" and decides it for a SYN packet.
func (s *tokenStream) tcpFlags(proto string) match {
	var mask, want []string
	masked, neg := false, false
	flagList := func() []string {
		var out []string
		closer := ""
		if s.accept("(") {
			closer = ")"
		} else if s.accept("{") {
			closer = "}"
		}
		for !s.eof() {
			t := s.peek()
			if closer != "" && t.is(closer) {
				s.pos++
				break
			}
			if t.is("|") || t.is(",") {
				s.pos++
				continue
			}
			if !tcpFlagNames[t.text] {
				if n, err := strconv.ParseUint(t.text, 0, 16); err != nil || n != 0 {
					break
				}
				s.pos++
				continue
			}
			out = append(out, t.text)
			s.pos++
		}
		return out
	}
	if s.accept("&") {
		masked = true
		mask = flagList()
	}
	if t := s.peek(); t.is("!=") || t.is("!") {
		neg = true
		s.pos++
	} else if t.is("==") {
		s.pos++
	}
	want = flagList()
	if s.accept("/") {
		masked = true
		mask = flagList()
	}
	m := synMatch(mask, want, masked)
	m.proto = proto
	m.neg = neg
	return m
}

var tcpFlagNames = map[string]bool{"fin": true, "syn": true, "rst": true, "psh": true, "ack": true, "urg": true, "ecn": true, "ece": true, "cwr": true}

// synMatch returns a match that holds when a SYN packet satisfies flags & mask == want.
func synMatch(mask, want []string, masked bool) match {
	has := func(list []string, f string) bool {
		for _, x := range list {
			if strings.EqualFold(x, f) {
				return true
			}
		}
		return false
	}
	hit := has(want, "syn")
	if masked {
		hit = has(mask, "syn") == has(want, "syn") && (len(want) == 0 || (len(want) == 1 && has(want, "syn")))
	}
	v := "none"
	if hit {
		v = "syn"
	}
	return match{sels: []selector{selTCPFlags}, elems: []element{{parts: []string{v}}}}
}

// ruleText renders a rule without its counters.
func ruleText(toks []token) string {
	var b strings.Builder
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.is("counter") {
			for i+2 < len(toks) && (toks[i+1].is("packets") || toks[i+1].is("bytes")) {
				i += 2
			}
			continue
		}
		if t.kind == tokNewline {
			continue
		}
		if b.Len() > 0 && !t.is(",") {
			b.WriteByte(' ')
		}
		if t.kind == tokString {
			b.WriteString(`"` + t.text + `"`)
		} else {
			b.WriteString(t.text)
		}
	}
	return b.String()
}
