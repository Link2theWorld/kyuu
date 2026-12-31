package tarpit

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	maxLookPages = 8
	maxLookBody  = 1 << 20
	maxLookPage  = 256 << 10
	maxLookFile  = 4 << 20
	maxLookValue = 4 << 10
	// maxLookMissing bounds the page of the site for an address that does not exist.
	maxLookMissing = 64 << 10
)

// Look is what the answers of a website have in common, so that a tarpit next to it can answer the same way. It holds no
// value that the site gave to a visitor: a part that changes between answers is replaced with random characters.
type Look struct {
	Headers []LookField `json:"headers"`
	Cookies []LookField `json:"cookies,omitempty"` // set for a client that sends none of them
	// Pages are the start page and pages that it links to, as everybody sees them. A client that is sent to the tarpit by
	// mistake, or in the middle of its visit, still finds them.
	Pages []LookPage `json:"pages,omitempty"`
	// Missing is the answer to an address that does not exist, or nil when it names the address or changes.
	Missing *LookMissing `json:"missing,omitempty"`
}

// LookPage is one page. Body has the parts of LookField.Value.
type LookPage struct {
	Path        string   `json:"path"`
	ContentType string   `json:"content_type"`
	Body        []string `json:"body"`
}

// LookField is a header, or a cookie with its attributes. Every second part of the value is random, starting with the second.
type LookField struct {
	Name       string   `json:"name"`
	Value      []string `json:"value"`
	Attributes string   `json:"attributes,omitempty"`
}

// LookMissing is a whole answer.
type LookMissing struct {
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
}

// notTheLook are headers that depend on one answer, on the connection, or on what stands in front of the site and adds them
// to the answers of the tarpit as well.
var notTheLook = wordSet(`
	content-type content-length content-encoding content-language content-range content-disposition content-location
	transfer-encoding connection keep-alive trailer upgrade date age expires etag last-modified accept-ranges location refresh
	retry-after set-cookie link alt-svc report-to reporting-endpoints nel www-authenticate cf-ray cf-cache-status x-cache
	x-cache-hits x-served-by x-amz-cf-id x-amz-cf-pop via clear-site-data
`)

// sameSite returns client for one website: it follows a redirect only within it.
func sameSite(client *http.Client, host string) *http.Client {
	c := http.Client{Timeout: 15 * time.Second}
	if client != nil {
		c = *client
	}
	bare := func(h string) string { return strings.TrimPrefix(strings.ToLower(h), "www.") }
	c.Jar = nil // every answer is one to a new visitor
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 4 || bare(req.URL.Hostname()) != bare(host) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return &c
}

type lookAnswer struct {
	status int
	header http.Header
	body   string
	at     *url.URL
}

// LearnLook reads the start page of a website, a few pages it links to and two addresses that do not exist.
func LearnLook(ctx context.Context, client *http.Client, site string) (*Look, error) {
	start, err := url.Parse(strings.TrimSpace(site))
	if err != nil || start.Scheme != "http" && start.Scheme != "https" || start.Host == "" || start.User != nil {
		return nil, fmt.Errorf("tarpit: %q is not the address of a website", core.SanitizeUntrustedText(site, 200))
	}
	client = sameSite(client, start.Hostname())
	get := func(u *url.URL) (lookAnswer, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return lookAnswer{}, err
		}
		req.Header.Set("User-Agent", "kyuu-tarpit-learn")
		req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
		resp, err := client.Do(req)
		if err != nil {
			return lookAnswer{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxLookBody))
		return lookAnswer{resp.StatusCode, resp.Header, string(body), resp.Request.URL}, err
	}

	first, err := get(start)
	if err != nil {
		return nil, fmt.Errorf("tarpit: read the site: %w", err)
	}
	if first.status != http.StatusOK {
		return nil, fmt.Errorf("tarpit: the start page answers %d, not 200", first.status)
	}
	again, err := get(first.at) // one page alone does not show what changes
	if err != nil {
		return nil, fmt.Errorf("tarpit: read the site: %w", err)
	}
	answers := []lookAnswer{first, again}
	pages := lookPage(nil, first.at.Path, first, again)
	for _, u := range linkedPages(first) {
		a, err := get(u)
		if err != nil || a.status != http.StatusOK {
			continue
		}
		answers = append(answers, a)
		if b, err := get(u); err == nil && b.status == http.StatusOK && a.at.Path == u.Path {
			pages = lookPage(pages, u.Path, a, b)
		}
	}
	look := &Look{Headers: commonHeaders(answers), Cookies: commonCookies(answers), Pages: pages}

	var missing []lookAnswer
	for range 2 {
		u := *first.at
		u.Path, u.RawPath, u.RawQuery = "/"+randomLike("kwmzrtbhqpda"), "", ""
		if a, err := get(&u); err == nil && a.status == http.StatusNotFound {
			missing = append(missing, a)
		}
	}
	if len(missing) == 2 && missing[0].body == missing[1].body && len(missing[0].body) <= maxLookMissing {
		look.Missing = &LookMissing{ContentType: missing[0].header.Get("Content-Type"), Body: missing[0].body}
	}
	if err := look.validate(); err != nil {
		return nil, err
	}
	return look, nil
}

// lookPage adds a page that was read twice, unless it is too large or differs in more than single values.
func lookPage(pages []LookPage, at string, a, b lookAnswer) []LookPage {
	if at == "" {
		at = "/"
	}
	body, ok := lookValue([]string{a.body, b.body})
	if !ok || len(a.body) > maxLookPage {
		return pages
	}
	return append(pages, LookPage{Path: at, ContentType: a.header.Get("Content-Type"), Body: body})
}

// page returns the page of the site at a path.
func (l *Look) page(at string) (DeceptionResponse, bool) {
	if l == nil {
		return DeceptionResponse{}, false
	}
	i := slices.IndexFunc(l.Pages, func(p LookPage) bool { return p.Path == at })
	if i < 0 {
		return DeceptionResponse{}, false
	}
	p := l.Pages[i]
	return DeceptionResponse{StatusCode: http.StatusOK, ContentType: p.ContentType, Body: LookField{Value: p.Body}.value(), TemplateID: "tarpit/site-page"}, true
}

var (
	pageLink = regexp.MustCompile(`(?i)<a\s[^>]*?href\s*=\s*["']([^"'#]+)["']`)
	// A link that changes something when it is opened does not belong on a website, but there are some.
	riskyLink = regexp.MustCompile(`(?i)logout|signout|sign-out|log-out|delete|remove|cancel|unsubscribe|add-to|checkout|confirm`)
)

func linkedPages(a lookAnswer) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{a.at.Path: true, "": true}
	for _, m := range pageLink.FindAllStringSubmatch(a.body, 400) {
		u, err := a.at.Parse(strings.TrimSpace(m[1]))
		if err != nil || u.Host != a.at.Host || u.Scheme != a.at.Scheme || u.RawQuery != "" || seen[u.Path] || riskyLink.MatchString(u.Path) {
			continue
		}
		if ext := strings.ToLower(path.Ext(u.Path)); ext != "" && ext != ".html" && ext != ".php" && ext != ".aspx" {
			continue
		}
		seen[u.Path] = true
		if out = append(out, u); len(out) == maxLookPages {
			break
		}
	}
	return out
}

// commonHeaders returns the headers that at least half of the answers have.
func commonHeaders(answers []lookAnswer) []LookField {
	values := make(map[string][]string)
	for _, a := range answers {
		for name, v := range a.header {
			if !notTheLook[strings.ToLower(name)] && len(v) > 0 {
				values[name] = append(values[name], strings.Join(v, ", "))
			}
		}
	}
	return common(values, len(answers))
}

func commonCookies(answers []lookAnswer) []LookField {
	values, attributes := make(map[string][]string), make(map[string]string)
	for _, a := range answers {
		seen := make(map[string]bool)
		for _, raw := range a.header.Values("Set-Cookie") {
			ck, err := http.ParseSetCookie(raw)
			if err != nil || seen[ck.Name] {
				continue
			}
			seen[ck.Name] = true
			values[ck.Name] = append(values[ck.Name], ck.Value)
			if !ck.Expires.IsZero() && ck.MaxAge == 0 {
				ck.MaxAge = max(0, int(time.Until(ck.Expires).Round(time.Hour)/time.Second))
			}
			// The domain of the site is not needed: the tarpit answers on the same one.
			ck.Value, ck.Expires, ck.RawExpires, ck.Domain = "", time.Time{}, "", ""
			_, attributes[ck.Name], _ = strings.Cut(ck.String(), ";")
		}
	}
	out := common(values, len(answers))
	for i := range out {
		out[i].Attributes = strings.TrimSpace(attributes[out[i].Name])
	}
	return out
}

func common(values map[string][]string, answers int) []LookField {
	var out []LookField
	for name, v := range values {
		if 2*len(v) < answers {
			continue
		}
		if parts, ok := lookValue(v); ok {
			out = append(out, LookField{Name: name, Value: parts})
		}
	}
	slices.SortFunc(out, func(a, b LookField) int { return strings.Compare(a.Name, b.Name) })
	return out
}

var lookWord = regexp.MustCompile(`[A-Za-z0-9+/=_%-]+`)

// lookValue splits the values of one header into what they share and what changes. ok is false when they have nothing in
// common, such as a policy that differs from page to page.
func lookValue(values []string) (parts []string, ok bool) {
	model := values[0]
	if slices.IndexFunc(values, func(v string) bool { return v != model }) < 0 {
		return []string{model}, true
	}
	at := lookWord.FindAllStringIndex(model, -1)
	changes := make([]bool, len(at))
	same := make([]int, len(at)) // how much of a word stays, such as the start of nonce-aGVsbG8
	for i, w := range at {
		same[i] = w[1] - w[0]
	}
	between := lookWord.Split(model, -1)
	for _, v := range values[1:] {
		words := lookWord.FindAllString(v, -1)
		if len(words) != len(at) || !slices.Equal(lookWord.Split(v, -1), between) {
			return nil, false
		}
		for i, w := range words {
			was := model[at[i][0]:at[i][1]]
			changes[i] = changes[i] || w != was
			n := 0
			for n < min(len(w), same[i]) && w[n] == was[n] {
				n++
			}
			same[i] = n
		}
	}
	fixed := 0
	for i, w := range at {
		if changes[i] {
			from := w[0] + strings.LastIndexAny(model[w[0]:w[0]+same[i]], "-_=") + 1
			parts = append(parts, model[fixed:from], randomLike(model[from:w[1]]))
			fixed = w[1]
		}
	}
	return append(parts, model[fixed:]), true
}

// randomLike returns random characters in the shape of s: a digit for a digit, a letter for a letter, and hexadecimal
// for hexadecimal. Zeros at the start stay, so 0.0123 is no long time.
func randomLike(s string) string {
	const digits, hex, lower, upper = "0123456789", "0123456789abcdef", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	isHex := len(s) >= 8 && strings.ContainsAny(s, digits) && strings.Trim(s, hex+"-") == ""
	isUpperHex := len(s) >= 8 && strings.ContainsAny(s, digits) && strings.Trim(s, strings.ToUpper(hex)+"-") == ""
	pick := func(from string) byte {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(from))))
		if err != nil {
			return from[0]
		}
		return from[n.Int64()]
	}
	out, zeros := []byte(s), true
	for i, c := range out {
		letterOrDigit := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if zeros = zeros && (c == '0' || !letterOrDigit); zeros || !letterOrDigit {
			continue
		}
		switch {
		case isHex:
			out[i] = pick(hex)
		case isUpperHex:
			out[i] = pick(strings.ToUpper(hex))
		case c <= '9':
			out[i] = pick(digits)
		case c >= 'a':
			out[i] = pick(lower)
		default:
			out[i] = pick(upper)
		}
	}
	return string(out)
}

// value returns the field for one answer.
func (f LookField) value() string {
	var b strings.Builder
	for i, part := range f.Value {
		if i%2 == 1 {
			part = randomLike(part)
		}
		b.WriteString(part)
	}
	return b.String()
}

var headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$")

func (l *Look) validate() error {
	for _, f := range append(slices.Clone(l.Headers), l.Cookies...) {
		all := strings.Join(f.Value, "") + f.Attributes
		if !headerName.MatchString(f.Name) || len(f.Value) == 0 || len(all) > maxLookValue || strings.ContainsFunc(all, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }) {
			return fmt.Errorf("tarpit: %q is no header that can be sent", core.SanitizeUntrustedText(f.Name, 100))
		}
	}
	for _, f := range l.Headers {
		if notTheLook[strings.ToLower(f.Name)] {
			return fmt.Errorf("tarpit: the header %s depends on the answer", f.Name)
		}
	}
	return nil
}

// Summary says what is known about the site.
func (l *Look) Summary() string {
	s := fmt.Sprintf("%d headers, %d cookies, %d pages", len(l.Headers), len(l.Cookies), len(l.Pages))
	if l.Missing != nil {
		s += ", its own page for a wrong address"
	}
	return s
}

// LoadLook reads the file that `kyuu tarpit learn` wrote.
func LoadLook(file string) (*Look, error) {
	fh, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("tarpit: read the look of the site: %w", err)
	}
	defer func() { _ = fh.Close() }()
	raw, err := io.ReadAll(io.LimitReader(fh, maxLookFile+1))
	if err != nil {
		return nil, fmt.Errorf("tarpit: read the look of the site: %w", err)
	}
	if len(raw) > maxLookFile {
		return nil, errors.New("tarpit: the look of the site is too large")
	}
	var l Look
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("tarpit: %s is not written by kyuu tarpit learn: %w", file, err)
	}
	return &l, l.validate()
}

// framework returns the framework of the site, as far as its headers and cookies name one.
func (l *Look) framework() (framework, bool) {
	powered := ""
	for _, h := range l.Headers {
		if strings.EqualFold(h.Name, "X-Powered-By") {
			powered = strings.ToLower(strings.Join(h.Value, ""))
		}
	}
	has := func(names ...string) bool {
		return slices.ContainsFunc(l.Cookies, func(c LookField) bool { return slices.Contains(names, c.Name) })
	}
	id := ""
	switch {
	case has("laravel_session"):
		id = "laravel"
	case has(".AspNetCore.Session", "ASP.NET_SessionId") || strings.Contains(powered, "asp.net"):
		id = "aspnet"
	case has("csrftoken", "sessionid"):
		id = "django"
	case has("connect.sid") || strings.Contains(powered, "express"):
		id = "express"
	case slices.ContainsFunc(l.Cookies, func(c LookField) bool { return strings.HasPrefix(c.Name, "_") && strings.HasSuffix(c.Name, "_session") }):
		id = "rails"
	case slices.ContainsFunc(l.Headers, func(h LookField) bool {
		return strings.EqualFold(h.Name, "Server") && strings.HasPrefix(strings.ToLower(strings.Join(h.Value, "")), "uvicorn")
	}):
		id = "fastapi"
	}
	i := slices.IndexFunc(frameworks, func(f framework) bool { return f.id == id })
	if i < 0 {
		return framework{}, false
	}
	return frameworks[i], true
}

// sessionCookie returns the name of the cookie with the session, or "".
func (l *Look) sessionCookie() string {
	for _, c := range l.Cookies {
		if n := strings.ToLower(c.Name); len(c.Value) > 1 && !strings.Contains(n, "csrf") && !strings.Contains(n, "xsrf") {
			return c.Name
		}
	}
	return ""
}

// wear makes the deployment look like the site.
func (c *TemplateCatalog) wear(l *Look) {
	if l == nil {
		return
	}
	c.look = l
	c.site = c.newSite()
	if name := l.sessionCookie(); name != "" {
		c.site.fw.session = name
	}
}

// dress writes the headers of the site for one answer.
func (l *Look) dress(h http.Header, r *http.Request, signedIn bool) {
	for _, f := range l.Headers {
		h.Set(f.Name, f.value())
	}
	if signedIn {
		return
	}
	for _, f := range l.Cookies {
		if _, err := r.Cookie(f.Name); err != nil {
			line := f.Name + "=" + f.value()
			if f.Attributes != "" {
				line += "; " + f.Attributes
			}
			h.Add("Set-Cookie", line)
		}
	}
}
