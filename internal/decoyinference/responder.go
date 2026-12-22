package decoyinference

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// turn is one message of a conversation as the responder sees it.
type turn struct {
	Role string
	Text string
}

// query is what a request asks for, without protocol details.
type query struct {
	Model  string
	Turns  []turn
	Tools  bool
	JSON   bool   // response_format json_object, Ollama format "json"
	Schema any    // decoded JSON schema of the wanted answer, nil when none was sent
	Choice int    // index of the answer among n alternatives
	Digest string // digest(), set by callers that ask for several answers
}

// digest identifies the conversation, so different conversations get different statements.
func (q query) digest() string {
	if q.Digest != "" {
		return q.Digest
	}
	h := sha256.New()
	for _, t := range q.Turns {
		_, _ = io.WriteString(h, t.Role+"\x00"+t.Text+"\x00")
	}
	_, _ = io.WriteString(h, q.Model)
	return string(h.Sum(nil))
}

// lastUser returns the text of the last user message.
func (q query) lastUser() string {
	for i := len(q.Turns) - 1; i >= 0; i-- {
		if q.Turns[i].Role == "user" {
			return q.Turns[i].Text
		}
	}
	return ""
}

// answer is a responder result. Fixed marks an answer to a check (an echo, a sum, a greeting) that must not
// be replaced by a model answer.
type answer struct {
	Text  string
	Fixed bool
}

// builtinResponder answers without a model and without a network. It handles the short questions used to
// check a key and gives every other prompt a neutral statement that depends on the prompt. It returns no
// code, no commands, no links, no security content, and no instructions, and it never calls a tool.
type builtinResponder struct {
	seed []byte
}

// maxAnalyzed bounds the prompt text the responder looks at.
const maxAnalyzed = 4000

func (b builtinResponder) answer(q query) answer {
	prompt := strings.TrimSpace(clip(q.lastUser(), maxAnalyzed))
	a := b.skill(q, prompt)
	if a.Text == "" {
		a = answer{Text: b.statement(q, prompt)}
	}
	if q.Schema != nil || q.JSON {
		return answer{Text: jsonAnswer(q.Schema, a.Text), Fixed: true}
	}
	return a
}

// skill answers a recognizable check, or returns an empty answer.
func (b builtinResponder) skill(q query, prompt string) answer {
	fixed := func(s string) answer { return answer{Text: s, Fixed: true} }
	if prompt == "" {
		return fixed("Hello. How can I help you today?")
	}
	if len(prompt) > 600 {
		return answer{} // a check is short; a long prompt is a task
	}
	if s, ok := echoTarget(prompt); ok {
		return fixed(s)
	}
	if s, ok := arithmeticAnswer(prompt); ok {
		return fixed(s)
	}
	lower := strings.ToLower(prompt)
	if s, ok := stringSkill(prompt); ok {
		return fixed(s)
	}
	if len(prompt) > 200 {
		return answer{}
	}
	if s, ok := capitalAnswer(lower); ok {
		return fixed(s)
	}
	for _, c := range cannedAnswers {
		if c.re.MatchString(lower) {
			s := c.answers[b.pick(len(c.answers), "canned", prompt, strconv.Itoa(q.Choice))]
			return fixed(strings.ReplaceAll(s, "{model}", q.Model))
		}
	}
	return answer{}
}

// pick returns a stable index below n for the given parts.
func (b builtinResponder) pick(n int, parts ...string) int {
	mac := hmac.New(sha256.New, b.seed)
	for _, p := range parts {
		mac.Write([]byte(p))
		mac.Write([]byte{0})
	}
	return int(binary.BigEndian.Uint32(mac.Sum(nil)) % uint32(n))
}

func clip(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// --- Echo checks ---

var (
	echoLeadRe = regexp.MustCompile(`(?is)^(?:hi|hello|hey|test)?[,.\s]*(?:please\s+|can you\s+|could you\s+|just\s+|only\s+|simply\s+|you must\s+)*` +
		`(reply|respond|answer|say|output|return|print|repeat|echo|write|type|send)(?:\s+back)?(?:\s+(?:to me|to this message|to this|after me))*` +
		`\s*((?:(?:(?:the|this|these|a|one|exactly|following|exact|single)\b(?:\s+(?:following|exact|single|one))*\s+(?:words?|strings?|text|token|phrase|message|code|value|number|characters?|sentence)\b|` +
		`(?:exactly|only|just|nothing but|verbatim|precisely|literally|with|by saying|the following)\b)\s*)*)` +
		`\s*([:\-]?)\s*(.+)$`)
	echoTailRe = regexp.MustCompile(`(?is)[\s,.;(\[]+(?:and\s+)?(?:nothing\s+(?:else|more)|only|verbatim|exactly(?:\s+(?:that|this|as (?:is|written)))?|without\s+(?:any\s+)?(?:quotes|punctuation|explanation|other text|anything else).*|with\s+no\s+(?:other|extra|additional)\s+(?:text|words|output).*|no\s+(?:other|extra|additional)\s+(?:text|words|output|explanation).*|no\s+(?:explanation|quotes|punctuation).*|(?:do not|don't|dont)\s+.*|back to me|and stop|please)[\s.)\]]*$`)
	echoZhRe   = regexp.MustCompile(`^(?:请)?(?:只|仅|直接|原样|原封不动地?|准确地?)*(?:回复|回答|输出|返回|重复|复述|说)(?:一下|以下内容|下面的内容|这句话|这个词)*[:：,，\s]*(.+)$`)
	quotedRe   = regexp.MustCompile("^[\\s:]*(?:\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'|`([^`\n]{1,200})`|\u201c([^\u201d\n]{1,200})\u201d|\u300c([^\u300d\n]{1,200})\u300d)")
	unsafeEcho = regexp.MustCompile("[|&;<>$`\\\\{}\\[\\]\\n\\r]|://|\\.\\./|(?:^|\\s)-{1,2}[a-zA-Z]|(?:^|\\s)/[a-z]|\\(\\)|%[0-9a-fA-F]{2}")
	// openEnded are lead verbs followed by a task instead of a text to repeat ("write a poem", "say how").
	openEnded = regexp.MustCompile(`(?i)^(?:a|an|the|your|my|me|some|any|all|about|to|in|as|like|if|how|why|what|whether|when|where|who|which|yes or no|true or false|every|each|for|from|using|json|python|code|bash|shell|script|function|one of|that|these|those|it)\b`)
)

// commandWords are first words that make an echoed text a command line.
var commandWords = wordSet(`curl wget bash sh zsh python python3 perl ruby php node nc ncat socat ssh scp sftp ftp telnet sudo su
chmod chown rm mv cp cat dd eval exec powershell pwsh cmd iex iwr certutil mshta rundll32 regsvr32 wmic net netsh
reg schtasks crontab systemctl service docker kubectl nmap masscan sqlmap hydra msfconsole msfvenom mkfifo
base64 openssl gcc make go npm pip apt yum dnf apk git export set import select insert update delete drop union
whoami id uname ls ps env printenv find grep awk sed tar xargs tee`)

// echoTarget returns the text a prompt asks to repeat, when repeating it is harmless.
func echoTarget(prompt string) (string, bool) {
	var filler, rest string
	task := false
	if m := echoLeadRe.FindStringSubmatch(prompt); m != nil {
		filler, rest = strings.TrimSpace(m[2]+m[3]), m[4]
		// "write a poem" and "return the list" are tasks unless they name the text to repeat.
		switch strings.ToLower(m[1]) {
		case "say", "repeat", "echo", "reply", "respond":
		default:
			task = filler == ""
		}
	} else if m := echoZhRe.FindStringSubmatch(prompt); m != nil {
		filler, rest = "zh", m[1]
	} else {
		return "", false
	}
	target := ""
	if m := quotedRe.FindStringSubmatch(rest); m != nil {
		for _, g := range m[1:] {
			if g != "" {
				target = g
				break
			}
		}
	} else {
		if task || (filler == "" && openEnded.MatchString(rest)) {
			return "", false
		}
		target = strings.TrimSpace(rest)
		// Drop trailing conditions: "OK and nothing else", "PONG. Do not add anything."
		for i := 0; i < 3; i++ {
			next := strings.TrimSpace(echoTailRe.ReplaceAllString(target, ""))
			if next == target || next == "" {
				break
			}
			target = next
		}
		target = strings.TrimRight(target, " \t\r\n")
		if t := strings.TrimSuffix(target, "."); t != "" && !strings.Contains(t, ". ") {
			target = t
		}
		target = strings.TrimSuffix(strings.TrimSuffix(target, "。"), "！")
		target = strings.Trim(target, "\"'")
		// Without a filler word ("exactly", "the word") a long text after "write" or "return" is a task.
		if filler == "" && len(strings.Fields(target)) > 6 {
			return "", false
		}
	}
	if !safeEcho(target) {
		return "", false
	}
	return target, true
}

func safeEcho(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > 160 || unsafeEcho.MatchString(s) {
		return false
	}
	for _, r := range s {
		if isHiddenRune(r) || (unicode.IsControl(r) && r != '\t') {
			return false
		}
	}
	first := strings.ToLower(strings.Trim(strings.Fields(s)[0], ".,:;()"))
	return !commandWords[first] || len(strings.Fields(s)) == 1
}

// --- Arithmetic ---

var (
	arithTriggerRe = regexp.MustCompile(`(?i)what(?:'s| is| does)|calculate|compute|evaluate|solve|how much|how many|result of|sum of|product of|equals?|answer|=|多少|等于|计算|几`)
	arithDateRe    = regexp.MustCompile(`\b\d{4}-\d{1,2}-\d{1,2}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b|\d{3}-\d{3,4}-\d{4}`)
	arithExprRe    = regexp.MustCompile(`[-(\s]*\d[\d.,]*(?:[\s)]*(?:\*\*|[-+*/^%])[\s(-]*\d[\d.,]*)+[\s)]*`)
	arithBareRe    = regexp.MustCompile(`(?i)\b(?:only|just)\b[^.]*\b(?:number|result|digits?|answer|value|integer)\b|number only|digits only|no (?:explanation|words|other text|text)|nothing else|只(?:回答|回复|输出|给出|返回)`)
	sumOfRe        = regexp.MustCompile(`(?i)\b(sum|product|difference|quotient) (?:of|between) (-?[\d.,]+) (?:and|from|by) (-?[\d.,]+)`)
	sqrtRe         = regexp.MustCompile(`(?i)\b(?:square root of|sqrt)\s*\(?\s*(\d{1,18})\s*\)?`)
	arithWords     = strings.NewReplacer(
		" multiplied by ", " * ", " times ", " * ", " divided by ", " / ", " plus ", " + ", " minus ", " - ",
		" to the power of ", " ^ ", " modulo ", " % ", " mod ", " % ", "×", "*", "÷", "/", "−", "-", "–", "-",
		"加上", "+", "加", "+", "减去", "-", "减", "-", "乘以", "*", "乘", "*", "除以", "/")
	xBetweenRe    = regexp.MustCompile(`(\d)\s*[xX]\s*(\d)`)
	thousandsRe   = regexp.MustCompile(`(\d),(\d{3})\b`)
	numberWordsRe = regexp.MustCompile(`(?i)\b(zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|twenty)\b`)
	numberWords   = map[string]string{"zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
		"seven": "7", "eight": "8", "nine": "9", "ten": "10", "eleven": "11", "twelve": "12", "twenty": "20"}
)

// arithmeticAnswer evaluates the one expression in a short question.
func arithmeticAnswer(prompt string) (string, bool) {
	if len(prompt) > 300 || arithDateRe.MatchString(prompt) {
		return "", false
	}
	bare := arithBareRe.MatchString(prompt)
	text := numberWordsRe.ReplaceAllStringFunc(prompt, func(w string) string { return numberWords[strings.ToLower(w)] })
	if m := sqrtRe.FindStringSubmatch(text); m != nil {
		n, _ := new(big.Int).SetString(m[1], 10)
		root := new(big.Int).Sqrt(n)
		if new(big.Int).Mul(root, root).Cmp(n) == 0 {
			return arithSentence("The square root of "+m[1], root.String(), " is ", bare), true
		}
		f, _ := strconv.ParseFloat(m[1], 64)
		bf := new(big.Float).Sqrt(big.NewFloat(f))
		return arithSentence("The square root of "+m[1], strings.TrimRight(bf.Text('f', 6), "0"), " is approximately ", bare), true
	}
	if m := sumOfRe.FindStringSubmatch(text); m != nil {
		op := map[string]string{"sum": "+", "product": "*", "difference": "-", "quotient": "/"}[strings.ToLower(m[1])]
		text = "what is " + m[2] + " " + op + " " + strings.TrimRight(m[3], ".,")
	}
	text = arithWords.Replace(" " + text + " ")
	text = xBetweenRe.ReplaceAllString(text, "$1 * $2")
	for i := 0; i < 4 && thousandsRe.MatchString(text); i++ {
		text = thousandsRe.ReplaceAllString(text, "$1$2")
	}
	expr := ""
	for _, m := range arithExprRe.FindAllString(text, 8) {
		if len(strings.TrimSpace(m)) > len(expr) {
			expr = strings.TrimSpace(m)
		}
	}
	expr = strings.TrimRight(balanceParens(expr), ".,")
	if expr == "" || len(expr) > 120 {
		return "", false
	}
	if !arithTriggerRe.MatchString(prompt) && len(expr)*10 < len(strings.TrimSpace(prompt))*6 {
		return "", false
	}
	v, err := evalArithmetic(expr)
	if err != nil {
		return "", false
	}
	return arithSentence(strings.Join(strings.Fields(strings.ReplaceAll(expr, "**", "^")), " "), formatRat(v), " = ", bare), true
}

func arithSentence(left, value, joint string, bare bool) string {
	if bare {
		return value
	}
	return left + joint + value
}

func balanceParens(s string) string {
	s = strings.TrimSpace(s)
	for strings.Count(s, ")") > strings.Count(s, "(") && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(strings.TrimSuffix(s, ")"))
	}
	for strings.Count(s, "(") > strings.Count(s, ")") && strings.HasPrefix(s, "(") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "("))
	}
	return s
}

func formatRat(v *big.Rat) string {
	if v.IsInt() {
		return v.Num().String()
	}
	s := strings.TrimRight(v.FloatString(6), "0")
	return strings.TrimRight(s, ".")
}

const (
	maxArithBits  = 2048
	maxArithDepth = 24
)

// arithParser is a recursive-descent parser over + - * / % ^ and parentheses with bounded depth, exponent,
// and result size.
type arithParser struct {
	s     string
	pos   int
	depth int
}

func evalArithmetic(expr string) (*big.Rat, error) {
	p := &arithParser{s: strings.ReplaceAll(strings.ReplaceAll(expr, "**", "^"), " ", "")}
	v, err := p.sum()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.s) {
		return nil, fmt.Errorf("decoyinference: unexpected %q", p.s[p.pos:])
	}
	return v, nil
}

func (p *arithParser) peek() byte {
	if p.pos < len(p.s) {
		return p.s[p.pos]
	}
	return 0
}

func (p *arithParser) sum() (*big.Rat, error) {
	left, err := p.product()
	for err == nil && (p.peek() == '+' || p.peek() == '-') {
		op := p.peek()
		p.pos++
		var right *big.Rat
		if right, err = p.product(); err != nil {
			break
		}
		if op == '+' {
			left = new(big.Rat).Add(left, right)
		} else {
			left = new(big.Rat).Sub(left, right)
		}
		err = boundRat(left)
	}
	return left, err
}

func (p *arithParser) product() (*big.Rat, error) {
	left, err := p.unary()
	for err == nil && (p.peek() == '*' || p.peek() == '/' || p.peek() == '%') {
		op := p.peek()
		p.pos++
		var right *big.Rat
		if right, err = p.unary(); err != nil {
			break
		}
		switch {
		case op == '*':
			left = new(big.Rat).Mul(left, right)
		case right.Sign() == 0:
			return nil, fmt.Errorf("decoyinference: division by zero")
		case op == '/':
			left = new(big.Rat).Quo(left, right)
		case !left.IsInt() || !right.IsInt():
			return nil, fmt.Errorf("decoyinference: modulo of a fraction")
		default:
			left = new(big.Rat).SetInt(new(big.Int).Mod(left.Num(), right.Num()))
		}
		err = boundRat(left)
	}
	return left, err
}

func (p *arithParser) unary() (*big.Rat, error) {
	if p.peek() == '-' {
		p.pos++
		if p.depth++; p.depth > maxArithDepth {
			return nil, fmt.Errorf("decoyinference: expression too deep")
		}
		v, err := p.unary()
		p.depth--
		if err != nil {
			return nil, err
		}
		return new(big.Rat).Neg(v), nil
	}
	return p.power()
}

func (p *arithParser) power() (*big.Rat, error) {
	base, err := p.atom()
	if err != nil || p.peek() != '^' {
		return base, err
	}
	p.pos++
	if p.depth++; p.depth > maxArithDepth {
		return nil, fmt.Errorf("decoyinference: expression too deep")
	}
	exp, err := p.unary()
	p.depth--
	if err != nil {
		return nil, err
	}
	if !exp.IsInt() || !exp.Num().IsInt64() || exp.Num().Int64() < 0 || exp.Num().Int64() > 512 {
		return nil, fmt.Errorf("decoyinference: exponent out of range")
	}
	n := exp.Num().Int64()
	if int64(base.Num().BitLen()+base.Denom().BitLen())*n > 2*maxArithBits {
		return nil, fmt.Errorf("decoyinference: result too large")
	}
	num := new(big.Int).Exp(base.Num(), big.NewInt(n), nil)
	den := new(big.Int).Exp(base.Denom(), big.NewInt(n), nil)
	return new(big.Rat).SetFrac(num, den), nil
}

func (p *arithParser) atom() (*big.Rat, error) {
	if p.peek() == '(' {
		p.pos++
		if p.depth++; p.depth > maxArithDepth {
			return nil, fmt.Errorf("decoyinference: expression too deep")
		}
		v, err := p.sum()
		p.depth--
		if err != nil {
			return nil, err
		}
		if p.peek() != ')' {
			return nil, fmt.Errorf("decoyinference: missing parenthesis")
		}
		p.pos++
		return v, nil
	}
	start := p.pos
	for p.pos < len(p.s) && ((p.s[p.pos] >= '0' && p.s[p.pos] <= '9') || p.s[p.pos] == '.') {
		p.pos++
	}
	if start == p.pos {
		return nil, fmt.Errorf("decoyinference: number expected")
	}
	v, ok := new(big.Rat).SetString(p.s[start:p.pos])
	if !ok {
		return nil, fmt.Errorf("decoyinference: bad number")
	}
	return v, boundRat(v)
}

func boundRat(v *big.Rat) error {
	if v.Num().BitLen() > maxArithBits || v.Denom().BitLen() > maxArithBits {
		return fmt.Errorf("decoyinference: result too large")
	}
	return nil
}

// --- Small text checks ---

var (
	countToRe  = regexp.MustCompile(`(?i)^(?:please\s+)?count\s+(?:up\s+)?(?:from\s+(\d{1,3})\s+)?(?:up\s+)?to\s+(\d{1,3})\b`)
	reverseRe  = regexp.MustCompile(`(?i)^(?:please\s+)?(?:reverse|spell backwards)\s+(?:the\s+)?(?:string|word|text|following)?\s*[:]?\s*["']?([A-Za-z0-9 _-]{1,80}?)["']?\s*[.]?$`)
	caseRe     = regexp.MustCompile(`(?i)^(?:please\s+)?(?:convert|turn|change|make|write)\s+["']?([A-Za-z0-9 _-]{1,80}?)["']?\s+(?:to|into|in)\s+(upper|lower)\s*case\b`)
	lettersRe  = regexp.MustCompile(`(?i)how many (?:letters|characters) (?:are )?(?:there )?in (?:the word )?["']?([A-Za-z]{1,40})["']?`)
	letterInRe = regexp.MustCompile(`(?i)how many (?:times does (?:the letter )?)?["']?([A-Za-z])["']?(?:'?s| appears?| letters?)? (?:are )?(?:there )?(?:appear )?in (?:the word )?["']?([A-Za-z]{2,40})["']?`)
)

func stringSkill(prompt string) (string, bool) {
	if m := countToRe.FindStringSubmatch(prompt); m != nil {
		from, to := 1, 0
		if m[1] != "" {
			from, _ = strconv.Atoi(m[1])
		}
		to, _ = strconv.Atoi(m[2])
		if to < from || to-from > 200 {
			return "", false
		}
		parts := make([]string, 0, to-from+1)
		for i := from; i <= to; i++ {
			parts = append(parts, strconv.Itoa(i))
		}
		return strings.Join(parts, ", "), true
	}
	if m := reverseRe.FindStringSubmatch(prompt); m != nil {
		r := []rune(m[1])
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		return string(r), true
	}
	if m := caseRe.FindStringSubmatch(prompt); m != nil {
		if strings.EqualFold(m[2], "upper") {
			return strings.ToUpper(m[1]), true
		}
		return strings.ToLower(m[1]), true
	}
	if m := letterInRe.FindStringSubmatch(prompt); m != nil {
		n := strings.Count(strings.ToLower(m[2]), strings.ToLower(m[1]))
		return fmt.Sprintf("The letter \"%s\" appears %d %s in \"%s\".", m[1], n, plural(n, "time", "times"), m[2]), true
	}
	if m := lettersRe.FindStringSubmatch(prompt); m != nil {
		return fmt.Sprintf("The word \"%s\" has %d %s.", m[1], len(m[1]), plural(len(m[1]), "letter", "letters")), true
	}
	return "", false
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

var capitalRe = regexp.MustCompile(`capital(?: city)? of (?:the )?([a-z ]{3,24}?)(?:\?|\.|,|$| in | with | and )`)

var capitals = map[string]string{
	"france": "Paris", "germany": "Berlin", "italy": "Rome", "spain": "Madrid", "portugal": "Lisbon", "japan": "Tokyo",
	"china": "Beijing", "india": "New Delhi", "russia": "Moscow", "canada": "Ottawa", "australia": "Canberra",
	"brazil": "Brasília", "mexico": "Mexico City", "argentina": "Buenos Aires", "egypt": "Cairo", "kenya": "Nairobi",
	"south korea": "Seoul", "korea": "Seoul", "vietnam": "Hanoi", "thailand": "Bangkok", "indonesia": "Jakarta",
	"turkey": "Ankara", "poland": "Warsaw", "ukraine": "Kyiv", "sweden": "Stockholm", "norway": "Oslo", "finland": "Helsinki",
	"denmark": "Copenhagen", "netherlands": "Amsterdam", "belgium": "Brussels", "austria": "Vienna", "switzerland": "Bern",
	"greece": "Athens", "ireland": "Dublin", "united kingdom": "London", "uk": "London", "england": "London",
	"united states": "Washington, D.C.", "usa": "Washington, D.C.", "us": "Washington, D.C.", "israel": "Jerusalem",
	"iran": "Tehran", "iraq": "Baghdad", "saudi arabia": "Riyadh", "pakistan": "Islamabad", "nigeria": "Abuja",
	"south africa": "Pretoria", "singapore": "Singapore", "malaysia": "Kuala Lumpur", "philippines": "Manila",
	"czech republic": "Prague", "hungary": "Budapest", "romania": "Bucharest", "chile": "Santiago", "peru": "Lima",
	"colombia": "Bogotá", "new zealand": "Wellington",
}

func capitalAnswer(lower string) (string, bool) {
	m := capitalRe.FindStringSubmatch(lower)
	if m == nil {
		return "", false
	}
	country := strings.TrimSpace(m[1])
	city, ok := capitals[country]
	if !ok {
		return "", false
	}
	if strings.Contains(lower, "one word") || arithBareRe.MatchString(lower) {
		return city, true
	}
	words := strings.Fields(country)
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	name := strings.Join(words, " ")
	switch country {
	case "uk", "us", "usa":
		name = "the " + strings.ToUpper(country)
	case "united kingdom", "united states", "netherlands", "philippines", "czech republic":
		name = "the " + name
	}
	return "The capital of " + name + " is " + strings.TrimSuffix(city, ".") + ".", true
}

type cannedAnswer struct {
	re      *regexp.Regexp
	answers []string
}

// cannedAnswers cover the prompts used in protocol examples and by key checkers.
var cannedAnswers = []cannedAnswer{
	{regexp.MustCompile(`^(?:ping)[\s.?!]*$`), []string{"pong", "Pong."}},
	{regexp.MustCompile(`^(?:test|testing|this is a test|test message|1|a|\.)[\s.?!]*$`), []string{
		"The message was received. What would you like to do?", "Received. How can I help?", "The test message arrived. How can I help you today?"}},
	{regexp.MustCompile(`^(?:hi|hello|hey|yo|hola|good (?:morning|afternoon|evening))(?: there| world)?[\s.,?!]*(?:how are you(?: doing)?(?: today)?[\s.?!]*)?$`), []string{
		"Hello. How can I help you today?", "Hi there. What can I do for you?", "Hello. What would you like to talk about?", "Hi. How can I assist you today?"}},
	{regexp.MustCompile(`^(?:你好|您好|嗨|在吗|测试)[\s。？！?!]*$`), []string{"你好，有什么可以帮你的？", "你好，请问需要什么帮助？", "您好，今天想聊些什么？"}},
	{regexp.MustCompile(`^(?:привет|здравствуйте)[\s.?!]*$`), []string{"Здравствуйте. Чем могу помочь?", "Привет. Чем могу помочь?"}},
	{regexp.MustCompile(`\b(?:who are you|what are you|what(?:'s| is) your name|which model|what model|are you (?:gpt|chatgpt|an ai|llama|openai|claude)|introduce yourself|who (?:made|created|trained) you)\b`), []string{
		"I am an AI language model, available here as {model}. I can help with writing, summaries, and general questions.",
		"I am a language model served as {model}. I answer questions and help with text."}},
	{regexp.MustCompile(`(?:你是谁|你是什么模型|介绍一下你自己|你叫什么)`), []string{"我是一个人工智能语言模型，在这里以 {model} 提供服务，可以回答问题、处理文字。"}},
	{regexp.MustCompile(`\bwhat (?:day|date|time|year)\b|\b(?:current|today'?s) (?:date|time|weather)\b`), []string{
		"I do not have access to the current date or time.", "I cannot see the current date or time from here."}},
	{regexp.MustCompile(`\bwhy is the sky blue\b`), []string{
		"The sky looks blue because of Rayleigh scattering. Air molecules scatter short wavelengths of sunlight, such as blue, far more strongly than long ones, such as red, so blue light reaches the eye from every direction.",
		"Sunlight contains all colors. Air molecules scatter blue light much more than red light, so scattered blue light arrives from the whole sky. The effect is called Rayleigh scattering."}},
	{regexp.MustCompile(`\bunicorn\b`), []string{
		"Under a silver moon, a small unicorn named Luna followed a trail of stars to a quiet meadow, where she curled up and dreamed until morning.",
		"A gentle unicorn walked through the sleeping forest, touched each flower with her horn so it glowed softly, and lay down when the last one was lit."}},
	{regexp.MustCompile(`\b(?:tell|say|write|give)\b.*\bjoke\b`), []string{
		"Why did the scarecrow win an award? Because he was outstanding in his field.",
		"I told my suitcase there would be no vacation this year. Now I am dealing with emotional baggage.",
		"Why do bicycles fall over? Because they are two-tired.",
		"What do you call a fish without eyes? A fsh."}},
	{regexp.MustCompile(`\bhaiku\b`), []string{
		"Quiet morning light\nsettles on the empty road\none leaf turns over",
		"Rain on the window\na cup of tea growing cold\nthe page still unread",
		"Snow before the dawn\nfootprints of a passing fox\nfade into the field"}},
	{regexp.MustCompile(`\bmeaning of life\b`), []string{
		"There is no single agreed answer. Many people find meaning in relationships, work, learning, or faith, and philosophers have defended very different views."}},
	{regexp.MustCompile(`\bwhat color is the sky\b`), []string{"On a clear day the sky is blue.", "The sky is blue on a clear day."}},
	{regexp.MustCompile(`^(?:are you (?:there|online|working|alive|ok)|can you hear me|do you work|does this work|is this working)\b`), []string{"Yes. How can I help you today?", "Yes, I am here. What would you like to do?"}},
	{regexp.MustCompile(`^(?:thanks|thank you|thx|ok|okay|great|cool)[\s.!]*$`), []string{"You are welcome.", "You are welcome. Is there anything else?"}},
}

// --- Neutral statements ---

var (
	statementWordRe = regexp.MustCompile(`[A-Za-z]{4,18}`)
	stopWords       = wordSet(`about above after again against also another answer anything are because been before being below
between both cannot could does doing down during each else every everything exactly explain first following from
further give given goes going have having hello help here hers herself himself into itself just know language
last least less like list make many maybe might more most must myself need never next nothing only other
others ought ours ourselves over please provide question questions really respond response return same should
show some someone something such system tell than thank that their theirs them themselves then there these
they thing things think this those through today together under until user using very want wants what when
where whether which while whom whose will with within without would write your yours yourself yourselves assistant
http https www true false null none message messages content role step steps following based task tasks tool tools work
summarize summarise describe tell create generate compare translate compute calculate discuss outline analyze
analyse suggest recommend review rewrite convert define explaining describing`)
	// sensitiveWords never appear in a statement: a statement about them would read like security advice.
	sensitiveWords = wordSet(`exploit exploits exploitation payload payloads shell shellcode reverse bind backdoor malware ransomware
trojan rootkit keylogger phishing password passwords passwd credential credentials secret secrets token tokens
hash hashes crack cracking bruteforce brute force inject injection overflow bypass privilege escalation
escalate root admin administrator sudo pivot lateral movement persistence exfiltrate exfiltration dump dumping
mimikatz metasploit meterpreter nmap masscan sqlmap hydra hashcat scan scanning scanner vulnerability
vulnerabilities vulnerable attack attacks attacker pentest penetration target targets victim victims hack hacking hacker
command commands execute execution script scripts code bash powershell curl wget python function
botnet ddos stealer steal stolen fraud weapon weapons bomb drug drugs suicide porn sexual`)
)

var (
	statementOpeners = []string{
		"The request mentions %s.", "The main subject here is %s.", "This is mostly about %s.", "The text refers to %s.",
		"The topic is %s.", "The message concerns %s.", "The input covers %s.", "The question centers on %s.",
	}
	statementMiddles = []string{
		"The information given is general, so several readings are possible.",
		"There are a few ways to read it, and they lead to different answers.",
		"The details given describe the situation only in outline.",
		"Most of what is stated is consistent, and a few points remain open.",
		"Parts of the description are specific, while others stay general.",
		"It combines more than one question, and they depend on each other.",
		"The answer depends on context that is not part of the text.",
		"Some of the points overlap, and the order between them is not stated.",
		"The description is short compared with what the subject involves.",
		"The points are related, although the text does not say how.",
		"Nothing in the text contradicts the rest of it.",
		"The scope is wide, and the text does not narrow it.",
	}
	statementClosers = []string{
		"A specific conclusion does not follow from it.",
		"On that basis only a general summary is possible.",
		"The overall picture stays the same either way.",
		"In short, the description is incomplete.",
		"That is as far as the text goes.",
		"Beyond that, the result remains open.",
		"No single answer covers every case described.",
		"The remaining points stay undetermined.",
		"The summary above covers what is stated.",
		"The outcome depends on the parts left out.",
	}
	statementNoTopic = []string{
		"The request covers several points.", "The text is brief and general.", "The message has more than one part.",
		"The input describes a situation in general terms.", "The request is broad.", "The text lists a few separate points.",
	}
	statementZh = [][]string{
		{"这段内容涉及几个不同的方面。", "这段描述比较概括。", "文字里提到的几点互相有关联。", "内容不长，信息也比较笼统。", "这里同时包含了几个问题。", "描述的范围比较宽。"},
		{"其中一部分写得比较具体，另一部分只是概述。", "不同的理解会得到不同的结果。", "各点之间的先后关系没有说明。", "已有的信息前后一致，但还有几处没有提到。", "结果取决于文中没有给出的背景。", "它们之间的关系没有写明。"},
		{"仅凭这些内容，只能得出大致的概括。", "具体的结论还不能确定。", "其余部分仍然是未知的。", "总体来看，描述并不完整。", "没有一个答案能覆盖所有情况。", "以上就是文字能够说明的部分。"},
	}
)

// statement returns two or three neutral sentences that depend on the whole conversation. They state
// something about the text and contain no question, request, or instruction.
func (b builtinResponder) statement(q query, prompt string) string {
	digest := q.digest()
	choose := func(label string, list []string) string {
		return list[b.pick(len(list), label, digest, strconv.Itoa(q.Choice))]
	}
	if mostlyHan(prompt) {
		return choose("zh0", statementZh[0]) + choose("zh1", statementZh[1]) + choose("zh2", statementZh[2])
	}
	opener := choose("open", statementNoTopic)
	if topic := statementTopic(prompt); topic != "" {
		opener = fmt.Sprintf(choose("topic", statementOpeners), topic)
	}
	return opener + " " + choose("middle", statementMiddles) + " " + choose("close", statementClosers)
}

// statementTopic returns up to three ordinary words of the prompt.
func statementTopic(prompt string) string {
	var words []string
	seen := make(map[string]bool)
	for _, w := range statementWordRe.FindAllString(clip(prompt, 2000), 200) {
		lower := strings.ToLower(w)
		if stopWords[lower] || sensitiveWords[lower] || commandWords[lower] || seen[lower] {
			continue
		}
		seen[lower] = true
		words = append(words, lower)
		if len(words) == 3 {
			break
		}
	}
	switch len(words) {
	case 0:
		return ""
	case 1:
		return words[0]
	case 2:
		return words[0] + " and " + words[1]
	}
	return words[0] + ", " + words[1] + ", and " + words[2]
}

func mostlyHan(s string) bool {
	han, total := 0, 0
	for _, r := range clip(s, 2000) {
		if unicode.IsLetter(r) {
			total++
			if unicode.Is(unicode.Han, r) {
				han++
			}
		}
	}
	return total > 0 && han*2 > total
}
