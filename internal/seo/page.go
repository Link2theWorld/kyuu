package seo

import (
	"encoding/json"
	"html"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// page is what a program without JavaScript finds in a page.
type page struct {
	at          *url.URL
	lang        string
	title       string
	titles      int
	description string
	robots      []string // the rules of the robots tags, in lower case
	viewport    bool
	canonical   []string
	alternate   map[string]string // hreflang to address
	og          map[string]string
	h1          []string
	headings    int
	images      int
	noAlt       int
	links       []*url.URL
	data        []string // types in the structured data
	badData     int      // blocks of structured data that cannot be read
	named       bool     // structured data gives the name of the site
	dates       bool     // it says when it was written or changed
	text        int      // letters that a person can read
	words       string   // the beginning of them
	scripts     int      // script files and blocks
	emptyRoot   bool     // the element that a script fills is empty
	icon        bool
}

// tag is an element that begins, or one that ends.
type tag struct {
	name string
	end  bool
	attr map[string]string
}

// Elements whose content is no text, up to the tag that ends them.
var rawText = []string{"script", "style", "noscript", "template", "svg", "iframe", "textarea"}

// Roots that the usual frameworks fill with a script.
var roots = []string{"root", "app", "__next", "__nuxt", "gatsby", "svelte", "___gatsby"}

// parse reads the page the way a browser does with broken markup: what cannot be read is skipped.
func parse(raw string, at *url.URL) *page {
	p := &page{at: at, alternate: map[string]string{}, og: map[string]string{}}
	var (
		text  strings.Builder
		in    string // the element whose text is collected: title or h1
		held  strings.Builder
		title bool
		root  = -1 // where the element that a script fills begins in the text
	)
	write := func(s string) {
		if s = html.UnescapeString(s); in != "" {
			held.WriteString(s)
		}
		if in != "title" {
			text.WriteString(s)
			text.WriteByte(' ')
		}
	}
	for raw != "" {
		i := strings.IndexByte(raw, '<')
		if i < 0 {
			write(raw)
			break
		}
		if i > 0 {
			write(raw[:i])
			raw = raw[i:]
		}
		if rest, ok := strings.CutPrefix(raw, "<!--"); ok {
			_, raw, _ = strings.Cut(rest, "-->")
			continue
		}
		t, rest, ok := readTag(raw)
		if !ok {
			write("<")
			raw = raw[1:]
			continue
		}
		raw = rest
		if t.end {
			if t.name == in {
				words := squash(held.String())
				if in == "title" && !title {
					p.title, title = words, true
				} else if in == "h1" {
					p.h1 = append(p.h1, words)
				}
				in = ""
				held.Reset()
			}
			if root >= 0 && (t.name == "div" || t.name == "main") {
				p.emptyRoot = p.emptyRoot || squash(text.String()[root:]) == ""
				root = -1
			}
			continue
		}
		if slices.Contains(rawText, t.name) {
			var inside string
			if inside, raw = untilEnd(raw, t.name); t.name == "script" {
				p.script(t, inside)
			}
			continue
		}
		switch t.name {
		case "title", "h1":
			if t.name == "title" {
				p.titles++
			} else {
				p.headings++
			}
			in = t.name
			held.Reset()
		case "h2", "h3":
			p.headings++
		case "div", "main":
			if root < 0 && slices.Contains(roots, t.attr["id"]) {
				root = text.Len()
			}
		default:
			p.head(t)
		}
	}
	all := squash(text.String())
	for _, r := range all {
		switch {
		case unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul):
			p.text += 2 // it says as much as a few letters
		case unicode.IsLetter(r) || unicode.IsNumber(r):
			p.text++
		}
	}
	p.words = firstRunes(all, 400)
	return p
}

func (p *page) head(t tag) {
	switch t.name {
	case "html":
		p.lang = strings.TrimSpace(t.attr["lang"])
	case "meta":
		name, content := strings.ToLower(t.attr["name"]), squash(t.attr["content"])
		if of := strings.ToLower(t.attr["property"]); of != "" && content != "" {
			if strings.HasPrefix(of, "og:") && p.og[of] == "" {
				p.og[of] = content
			}
			p.dates = p.dates || strings.HasPrefix(of, "article:") && strings.HasSuffix(of, "_time")
		}
		switch name {
		case "description":
			if p.description == "" {
				p.description = content
			}
		case "robots", "googlebot":
			p.robots = append(p.robots, rules(content)...)
		case "viewport":
			p.viewport = true
		case "twitter:card", "twitter:image":
			p.og[name] = content
		}
	case "link":
		rel := strings.Fields(strings.ToLower(t.attr["rel"]))
		to := strings.TrimSpace(t.attr["href"])
		switch {
		case to == "":
		case slices.Contains(rel, "canonical"):
			p.canonical = append(p.canonical, to)
		case slices.Contains(rel, "alternate") && t.attr["hreflang"] != "":
			p.alternate[strings.ToLower(t.attr["hreflang"])] = to
		case slices.Contains(rel, "icon"):
			p.icon = true
		}
	case "a":
		if to, err := p.at.Parse(strings.TrimSpace(t.attr["href"])); err == nil && t.attr["href"] != "" && (to.Scheme == "http" || to.Scheme == "https") {
			to.Fragment = ""
			p.links = append(p.links, to)
		}
	case "img":
		p.images++
		if _, named := t.attr["alt"]; !named {
			p.noAlt++
		}
	case "time":
		p.dates = p.dates || t.attr["datetime"] != ""
	}
}

func (p *page) script(t tag, inside string) {
	kind := strings.ToLower(strings.TrimSpace(t.attr["type"]))
	if kind != "application/ld+json" {
		if kind == "" || kind == "module" || strings.Contains(kind, "javascript") {
			p.scripts++
		}
		return
	}
	var data any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inside)), &data); err != nil {
		p.badData++
		return
	}
	p.dataTypes(data, 0)
}

func (p *page) dataTypes(data any, depth int) {
	if depth > 6 {
		return
	}
	switch v := data.(type) {
	case []any:
		for _, x := range v {
			p.dataTypes(x, depth+1)
		}
	case map[string]any:
		switch kind := v["@type"].(type) {
		case string:
			p.addType(kind)
		case []any:
			for _, x := range kind {
				if s, ok := x.(string); ok {
					p.addType(s)
				}
			}
		}
		p.dates = p.dates || v["datePublished"] != nil || v["dateModified"] != nil
		name, _ := v["name"].(string)
		p.named = p.named || name != "" && v["url"] != nil && v["@type"] == "WebSite"
		for _, x := range v {
			p.dataTypes(x, depth+1)
		}
	}
}

func (p *page) addType(kind string) {
	kind = kind[strings.LastIndexAny(kind, "/:")+1:]
	if len(kind) < 60 && !slices.Contains(p.data, kind) {
		p.data = append(p.data, kind)
	}
}

// rules splits what a robots tag or header says.
func rules(text string) []string {
	var out []string
	for _, x := range strings.Split(strings.ToLower(text), ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// readTag reads the tag at the beginning of raw. It reports false where there is none.
func readTag(raw string) (tag, string, bool) {
	t := tag{attr: map[string]string{}}
	i := 1
	if i < len(raw) && raw[i] == '/' {
		t.end = true
		i++
	}
	if i < len(raw) && (raw[i] == '!' || raw[i] == '?') { // a doctype
		_, rest, _ := strings.Cut(raw, ">")
		return t, rest, true
	}
	from := i
	for i < len(raw) && (raw[i] >= 'a' && raw[i] <= 'z' || raw[i] >= 'A' && raw[i] <= 'Z' || i > from && (raw[i] >= '0' && raw[i] <= '9' || raw[i] == '-' || raw[i] == ':')) {
		i++
	}
	if i == from {
		return t, raw, false
	}
	t.name = strings.ToLower(raw[from:i])
	for i < len(raw) {
		for i < len(raw) && (isSpace(raw[i]) || raw[i] == '/') {
			i++
		}
		if i >= len(raw) {
			break
		}
		if raw[i] == '>' {
			return t, raw[i+1:], true
		}
		from = i
		for i < len(raw) && !isSpace(raw[i]) && raw[i] != '=' && raw[i] != '>' && (raw[i] != '/' || i == from) {
			i++
		}
		name := strings.ToLower(raw[from:i])
		for i < len(raw) && isSpace(raw[i]) {
			i++
		}
		value := ""
		if i < len(raw) && raw[i] == '=' {
			for i++; i < len(raw) && isSpace(raw[i]); i++ {
			}
			if i < len(raw) && (raw[i] == '"' || raw[i] == '\'') {
				end := strings.IndexByte(raw[i+1:], raw[i])
				if end < 0 {
					return t, "", true
				}
				value = raw[i+1 : i+1+end]
				i += end + 2
			} else {
				from = i
				for i < len(raw) && !isSpace(raw[i]) && raw[i] != '>' {
					i++
				}
				value = raw[from:i]
			}
		} else if i < len(raw) && raw[i] != '>' && i == from {
			i++ // a stray character
			continue
		}
		if _, twice := t.attr[name]; !twice && name != "" && len(t.attr) < 60 {
			t.attr[name] = html.UnescapeString(value)
		}
	}
	return t, "", true
}

// untilEnd cuts raw at the tag that ends an element.
func untilEnd(raw, name string) (inside, rest string) {
	for from := 0; ; {
		i := strings.Index(raw[from:], "</")
		if i < 0 {
			return raw, ""
		}
		i += from
		from = i + 2
		after := from + len(name)
		if after > len(raw) || !strings.EqualFold(raw[from:after], name) {
			continue
		}
		if after == len(raw) || raw[after] == '>' || raw[after] == '/' || isSpace(raw[after]) {
			_, rest, _ = strings.Cut(raw[i:], ">")
			return raw[:i], rest
		}
	}
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

func firstRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
