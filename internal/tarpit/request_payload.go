package tarpit

import (
	"math/bits"
	"regexp"
	"slices"
	"strings"
)

// Ordinary requests to a real site hold the words of payloads too: a link has a relative path, the owner opens the database
// information_schema, a dashboard sends SQL, a reader looks for the text of an error. InspectPayload tells such words from
// what nobody sends without attacking. When in doubt it is a word.

// PayloadKinds is a set of kinds of attack.
type PayloadKinds uint8

const (
	kindDatabase PayloadKinds = 1 << iota
	kindFile
	kindShell
	kindMarkup
	kindTemplate
	kindCode
	kindCloud
	// kindPlain is set as well if nothing else was found than what programs put into their own links and calls.
	kindPlain
)

// with returns the kinds of two texts together.
func (k PayloadKinds) with(other PayloadKinds) PayloadKinds {
	if k == 0 || other == 0 {
		return k | other
	}
	return (k|other)&^kindPlain | k&other&kindPlain
}

// differs reports whether each of two texts holds a kind of attack that the other one does not.
func (k PayloadKinds) differs(other PayloadKinds) bool {
	return k&other&kindPlain == 0 && k&^(other|kindPlain) != 0 && other&^(k|kindPlain) != 0
}

func (k PayloadKinds) count() int { return bits.OnesCount8(uint8(k &^ kindPlain)) }

// PayloadWords are words of payloads that ordinary requests hold as well. They count only next to another sign of an attack.
type PayloadWords struct {
	Text, Field uint64 // keys of the text that holds them and of its parameter
	Kinds       PayloadKinds
	AddUp       bool // two parameters hold different kinds, or three the same text
}

// RequestPayload describes what a request in an access log holds of a payload.
type RequestPayload struct {
	// Fuzz and Exploit are what ContainsFuzzMarkers and ContainsExploitMarkers found, unless it was nothing.
	Fuzz, Exploit bool
	// Words is set if an ordinary request can look like this one.
	Words PayloadWords
	// Typed is a key of the text with words of payloads in a field where people type, and TypedKinds are their kinds. The
	// text is not in Words if it only reads like a question about an attack.
	Typed      uint64
	TypedKinds PayloadKinds
}

const (
	// maxWordFields is how many parameters with the same text of a payload make a trial.
	maxWordFields = 3
	// maxRead bounds the text of a query, a path or a name that is compared with patterns, so that long requests do not keep
	// KYUU from the rest of the log. What is read begins readBefore bytes before the first word of a payload.
	maxRead, readBefore = 2 << 10, 256
	// maxQuotes and maxAfterQuote bound what is read behind the quotes of one text.
	maxQuotes, maxAfterQuote = 8, 256

	reSep    = `(?:[/\\]|%2f|%5c)+`
	reUp     = `\.{2,6};?` + reSep
	reSecret = `(?:etc` + reSep + `(?:passwd|shadow)\b|proc` + reSep + `self\b|(?:(?:windows|winnt)` + reSep + `)?(?:(?:win|boot|system)\.ini|system32)\b|` +
		`(?:[\w-]+` + reSep + `)*(?:\.env(?:$|[^\w.-])|wp-config\b|\.htpasswd\b|id_rsa\b|web\.config\b|web-inf\b|\.(?:git|ssh|aws)` + reSep + `))`
	reSystem = `(?:(?:etc|proc|windows|winnt)|usr` + reSep + `(?:local|share|lib)|var` + reSep + `(?:log|www|lib|run)|(?:usr` + reSep + `)?s?bin)` + reSep
	reShell  = `(?:ba|da|z|k|c)?sh\b`
	reFetch  = `(?:\S*busybox )?(?:/usr)?(?:/bin/)?(?:curl|wget) .*?(?:://|\b\d{1,3}(?:\.\d{1,3}){3}\b)`
	reCloud  = `(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200)`
	reWait   = `(?:\b(?:pg_sleep|sleep|benchmark) ?\( ?['"]?\d|waitfor delay ['"])`
	reJoin   = `\bunion(?: all| distinct)?[ (]+select\b[ (]*`
	reText   = `['"][\w'"<]`                              // begins a string; the quote after the words "union select" ends one
	reThen   = `(?:(?:and|or|xor)\b|\|\||&&|[;,+*/%^=-])` // goes on with the query
	reConst  = `(?:-?\d+|['"][^'"&]*['"])`
)

var (
	// reAttack matches what is an attack in every field: a lookup of Log4j, a function for Shellshock, a long way up to the
	// files of the system, a query that writes a script, a command that ends another one and downloads something.
	reAttack = regexp.MustCompile(`\$\{jndi:|^["' ]*\(\) \{|\.\.%c0%af|(?:` + reUp + `){3,}(?:` + reSecret + `|` + reSystem + `)|` +
		`\binto (?:out|dump)file .*?(?:<\?|\.(?:php|jspx?|aspx?|cgi|sh)\b)|^ ?(?:[;|&` + "`" + `]+|\$\() ?` + reFetch)
	// reOutside matches what follows a quote or a number if it goes on with a query of its own.
	reOutside = regexp.MustCompile(`^(?:` + reThen + `.*?)?` + reJoin + `(?:null\b|-?\d|@|0x|` + reText + `|\w+\(|[\w.,*@ ()]+?(?:--|#|\bfrom \w))|^waitfor delay ['"]|` +
		`^` + reThen + `.*?(?:` + reWait + `|\( ?select\b.*?\bfrom\b)`)
	// rePhrase matches words between quotes, as people write them to find exactly these words.
	rePhrase = regexp.MustCompile(`^(?:"\w[^"]*\w"|'\w[^']*\w')(?:$|[ ),.;:?!|&])`)
	reNumber = regexp.MustCompile(`^-?\d+(?:\.\d+)?\)* ?`)
	// reCondition matches a condition there, and reAlways one that compares two constants, as in ' or '1'='1.
	reCondition = regexp.MustCompile(`^(?:or|and|\|\|) ?(?:true\b|false\b|[^& ]+ ?(?:=|<|>|like\b|is\b|in ?\())`)
	reAlways    = regexp.MustCompile(`^(?:or|and|\|\|) ?(?:not ?)?\(*(?:true\b|false\b|` + reConst + `\)* ?(?:=|<|>|!=|like\b|is\b) ?\(*(?:-?\d|['"]))`)

	// reAttackValue matches what is an attack where nobody types: in a path and in other parameters than textFields.
	reAttackValue = regexp.MustCompile(reUp + reSecret + `|` +
		reJoin + `(?:null\b|-?\d+ ?(?:[,;)#]|--|/\*)|@|0x|` + reText + `|\w+\()|(?:^|[,(+*-]|\b(?:select|if|and|or|xor)\b) ?\(*` + reWait + `|\( ?select\b.*?\bfrom ?\(? ?(?:select|information_schema)\b|` +
		`/bin/` + reShell + ` -[ci]\b|-e ?/bin/` + reShell + `|/dev/tcp/|pty\.spawn|eval\(base64_decode|(?:system|passthru)\(\$_|` +
		`(?:^|[;|&` + "`" + `(]) ?(?:cat|head|tail|less|more|nl|tac|type) [^;|&]*?/etc/(?:passwd|shadow)\b|[;|&` + "`" + `(] ?whoami\b|[;|&` + "`" + `(] ?` + reFetch + `|` +
		`^ ?` + reFetch + `.*?(?:[;|` + "`" + `]|&&|\$\()|\{\{7\*7\}\}|(?:^|[\[.&])__proto__[\[\].]|` +
		`['"] ?/?> ?<script|<script[^>]*>[^<]*\b(?:alert|confirm|prompt|eval|fetch|atob|document|window|location)\b|<!entity .*?\b(?:system|public) |` +
		`(?:^|=) ?(?:php://(?:filter|input)|expect://)`)
	// reCloudData matches the address of what a cloud tells its machines, with the passwords.
	reCloudData = regexp.MustCompile(`//` + reCloud + `(?::\d+)?(?:/?$|/(?:latest|metadata|computemetadata|opc|openstack|hetzner|v\d)\b)`)

	// reStatement matches a query that is sent as a whole, as database consoles and dashboards do. An injected one goes on
	// from the query of the site.
	reStatement = regexp.MustCompile(`^[( ]*(?:select|with|show|explain|describe|insert|update|delete|replace|create|alter|drop|call|analyze)[ *]`)
	// reLink matches an address with a query, in which somebody can have typed again.
	reLink = regexp.MustCompile(`^ ?[\w:/.@%~+-]*\?[\w.\[\]%-]+=`)

	payloadWords = []struct {
		kinds PayloadKinds
		words *regexp.Regexp
	}{
		{kindDatabase | kindPlain, regexp.MustCompile(`information_schema`)},
		{kindDatabase, regexp.MustCompile(reJoin + `|waitfor delay|\b(?:pg_)?sleep ?\(|\bbenchmark ?\(`)},
		{kindFile | kindPlain, regexp.MustCompile(`\.\./`)},
		{kindFile, regexp.MustCompile(`\.\.\\|/etc/(?:passwd|shadow)\b|/proc/self/(?:environ|cmdline)`)},
		{kindShell, regexp.MustCompile(`/bin/` + reShell + `|\| ?(?:ba)?sh\b|; ?id ?;(?: |$|[^\w ])|[;|&] ?whoami\b|\bcat [^;|&]*?/etc/|/dev/tcp/|pty\.spawn|\b(?:curl|wget) .*(?:[|;` + "`" + `]|\$\()`)},
		{kindMarkup, regexp.MustCompile(`<script|<!entity `)},
		{kindTemplate, regexp.MustCompile(`\{\{7\*7\}\}|__proto__`)},
		{kindCode, regexp.MustCompile(`php://(?:filter|input)|expect://|eval\(base64_decode|(?:system|passthru)\(\$_`)},
		{kindCloud, regexp.MustCompile(reCloud)},
	}
)

// InspectPayload looks for payloads in a request of an access log.
func InspectPayload(path, query, userAgent string, status int) RequestPayload {
	var p RequestPayload
	weighAlone := func(text string) (bool, PayloadKinds) {
		left := maxRead
		return weigh(payloadForms(text), false, false, &left)
	}
	attack := p.inspectQuery(query)
	if ContainsExploitMarkers(path) {
		inPath, kinds := weighAlone(path)
		// A page that the site has can be about anything.
		if inPath || kinds != 0 && status >= 400 {
			attack, p.Exploit = attack || inPath, true
			p.addWords(kinds, "", path)
		}
	}
	if strings.HasPrefix(userAgent, "() {") || ContainsExploitMarkers(userAgent) {
		if inName, kinds := weighAlone(userAgent); inName || kinds != 0 { // no program has such a name
			attack, p.Exploit = true, true
		}
	}
	if attack {
		p.Words, p.Typed, p.TypedKinds = PayloadWords{}, 0, 0
	}
	return p
}

func hasMarker(text string) bool { return hasFuzzMarker(text) || hasExploitMarker(text) }

// inspectQuery reports whether the query holds an attack, and notes the words of payloads in it otherwise.
func (p *RequestPayload) inspectQuery(query string) bool {
	forms := payloadForms(query)
	p.Fuzz, p.Exploit = slices.ContainsFunc(forms, hasFuzzMarker), slices.ContainsFunc(forms, hasExploitMarker)
	if !p.Fuzz && !p.Exploit {
		return false
	}
	left, texts := maxRead, make(map[uint64]int)
	inspect := func(name, value string, forms []string) bool {
		text := forms[len(forms)-1]
		typed := textFields[strings.ToLower(name)]
		attack, kinds := weigh(forms, typed, name != "" && reLink.MatchString(text), &left)
		if attack || kinds == 0 {
			return attack
		}
		if typed {
			p.Typed, p.TypedKinds = markerHash(value), p.TypedKinds.with(kinds)
			if !slices.ContainsFunc(forms, rePayloadSyntax.MatchString) {
				return false
			}
		}
		texts[markerHash(text)]++
		p.Words.AddUp = p.Words.AddUp || kinds&kindPlain == 0 && texts[markerHash(text)] >= maxWordFields
		p.addWords(kinds, name, text)
		return false
	}
	found := false
	if pairs := strings.Split(query, "&"); len(pairs) <= maxQueryPairs {
		for _, pair := range pairs {
			inPair := payloadForms(pair)
			if !slices.ContainsFunc(inPair, hasMarker) {
				continue
			}
			found = true
			name, value, _ := strings.Cut(pair, "=")
			if inValue := payloadForms(value); slices.ContainsFunc(inValue, hasMarker) {
				inPair = inValue
			} else {
				name, value = "", pair
			}
			if inspect(name, value, inPair) {
				return true
			}
		}
	}
	if !found && inspect("", query, forms) { // there are too many parameters, or none has all of it
		return true
	}
	if p.Words.Kinds == 0 {
		p.Fuzz, p.Exploit = false, false
	}
	return false
}

func (p *RequestPayload) addWords(kinds PayloadKinds, name, text string) {
	if p.Words.Kinds == 0 {
		p.Words.Text, p.Words.Field = markerHash(text), markerHash(name)
	}
	p.Words.AddUp = p.Words.AddUp || p.Words.Kinds.differs(kinds)
	p.Words.Kinds = p.Words.Kinds.with(kinds)
}

// weigh looks at a text in the forms that a server may read out of it. It reports an attack, or else the kinds of attack whose
// words the text holds. Less is an attack in a field where people type, and in a link. It reads at most left bytes and takes
// them off.
func weigh(forms []string, typed, link bool, left *int) (attack bool, kinds PayloadKinds) {
	statement := reStatement.MatchString(forms[len(forms)-1])
	for _, form := range slices.Backward(forms) {
		if *left <= 0 {
			break
		}
		form = fromFirstWord(form, *left)
		*left -= len(form)
		if reAttack.MatchString(form) || !typed && reCloudData.MatchString(form) {
			return true, 0
		}
		if !statement {
			for _, rest := range afterQuotes(form) {
				if reOutside.MatchString(rest) || !typed && !link && reAlways.MatchString(rest) {
					return true, 0
				}
				if reCondition.MatchString(rest) {
					kinds = kinds.with(kindDatabase)
				}
			}
			if !typed && !link {
				number := reNumber.FindString(form)
				if number != "" && reOutside.MatchString(form[len(number):]) || reAttackValue.MatchString(form) {
					return true, 0
				}
			}
		}
		for _, w := range payloadWords {
			if w.words.MatchString(form) {
				kinds = kinds.with(w.kinds)
			}
		}
	}
	if statement && kinds != 0 {
		kinds = kindDatabase | kindPlain // whatever the query looks for
	}
	return false, kinds
}

// fromFirstWord returns at most n bytes of a text, and leaves out what is far before its first word of a payload.
func fromFirstWord(text string, n int) string {
	if len(text) <= n {
		return text
	}
	first := len(text)
	for _, words := range [][]string{fuzzMarkers, exploitMarkers, {"curl ", "wget "}} {
		for _, w := range words {
			if at := strings.Index(text, w); at >= 0 {
				first = min(first, at)
			}
		}
	}
	for _, re := range []*regexp.Regexp{reTautology, reUnion} {
		if at := re.FindStringIndex(text); at != nil {
			first = min(first, at[0])
		}
	}
	from := max(0, first-readBefore)
	return text[from:min(len(text), from+n)]
}

// afterQuotes returns what follows each quote that begins a string, if it goes on as if the quote had ended one: a payload
// ends the string that the site puts it into. In a = "x" and b = "y" the word follows a string that has both quotes, and in a
// search for "union select" it is part of one.
func afterQuotes(text string) []string {
	var out []string
	var quotes [2]int
	for i := 0; i < len(text) && len(out) < maxQuotes; i++ {
		q := strings.IndexByte(`'"`, text[i])
		if q < 0 {
			continue
		}
		if quotes[q]++; quotes[q]%2 == 0 || (i == 0 || strings.IndexByte(" (=~:", text[i-1]) >= 0) && rePhrase.MatchString(text[i:]) {
			continue
		}
		rest := strings.TrimLeft(text[i+1:min(len(text), i+1+maxAfterQuote)], ") ")
		if rest != "" && strings.IndexByte("uaoxw|&;,+*/%^=-", rest[0]) >= 0 {
			out = append(out, rest)
		}
	}
	return out
}

// wordsAddUp reports whether the words of payloads in several requests are a trial of attacks: two kinds, or one text in
// several parameters.
func wordsAddUp(events []historicalProbe) bool {
	var kinds []PayloadKinds
	type use struct{ text, field uint64 }
	uses, fields := make(map[use]bool), make(map[uint64]int)
	for i := range events {
		w := &events[i].words
		if w.Kinds == 0 {
			continue
		}
		if w.AddUp || slices.ContainsFunc(kinds, w.Kinds.differs) {
			return true
		}
		if !slices.Contains(kinds, w.Kinds) {
			kinds = append(kinds, w.Kinds)
		}
		if u := (use{w.Text, w.Field}); w.Kinds&kindPlain == 0 && !uses[u] {
			uses[u] = true
			if fields[w.Text]++; fields[w.Text] >= maxWordFields {
				return true
			}
		}
	}
	return false
}
