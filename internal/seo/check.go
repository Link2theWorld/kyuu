package seo

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPages  = 8 // besides the home page
	atOnce    = 3
	maxListed = 5 // pages named in one item
	budget    = 75 * time.Second
	thin      = 400             // letters, of which one in Chinese, Japanese or Korean counts twice
	slow      = 2 * time.Second // from here, which may be far from the site
)

// Groups of items.
const (
	GroupFind  = "find"  // search engines find and list the site
	GroupRead  = "read"  // what they learn from its pages
	GroupAI    = "ai"    // AI assistants may read and quote it
	GroupShare = "share" // how a link to it looks
)

// States of an item.
const (
	Good   = "good"
	Now    = "now"   // keeps the site or its pages out
	Soon   = "soon"  // costs places or quotes
	Later  = "later" // a small gain
	Unread = "unread"
)

// Reasons why a site cannot be judged.
const (
	WhyUnreachable = "unreachable"
	WhyChallenge   = "challenge" // something in front of the site asks its visitors to prove that they are people
	WhyStatus      = "status"
	WhyElsewhere   = "elsewhere" // it leads to another site
	WhyNotHTML     = "not_html"
)

// Item is the result of one check.
type Item struct {
	ID    string            `json:"id"`
	Group string            `json:"group"`
	State string            `json:"state"`
	Vars  map[string]string `json:"vars,omitempty"`
	Pages []string          `json:"pages,omitempty"` // paths, a few of them
	Count int               `json:"count,omitempty"` // of all pages with it
	Code  string            `json:"code,omitempty"`  // what to put into the site
	Away  bool              `json:"away,omitempty"`  // the server or Cloudflare decides it, not the source code
}

// Crawler is one program that reads websites for a company, and whether robots.txt lets it.
type Crawler struct {
	Agent   string `json:"agent"`
	Company string `json:"company"`
	Use     string `json:"use"` // search, person or train
	Allowed bool   `json:"allowed"`
}

// Report says how a site is found. It has no score: only the search engines know what counts for how much.
type Report struct {
	Site     string    `json:"site"`
	At       time.Time `json:"at"`
	Address  string    `json:"address,omitempty"` // of the home page, after its redirects
	Title    string    `json:"title,omitempty"`
	Failed   string    `json:"failed,omitempty"`
	Status   int       `json:"status,omitempty"` // the answer of the home page, where that is why
	Pages    int       `json:"pages"`
	Items    []Item    `json:"items"`
	Crawlers []Crawler `json:"crawlers,omitempty"`
}

// Uses of a crawler.
const (
	UseSearch = "search" // its search results and answers
	UsePerson = "person" // opens a page because somebody asked about it
	UseTrain  = "train"  // collects text that models learn from
)

// The names that the companies publish.
var crawlers = []Crawler{
	{Agent: "OAI-SearchBot", Company: "OpenAI", Use: UseSearch},
	{Agent: "ChatGPT-User", Company: "OpenAI", Use: UsePerson},
	{Agent: "GPTBot", Company: "OpenAI", Use: UseTrain},
	{Agent: "Claude-SearchBot", Company: "Anthropic", Use: UseSearch},
	{Agent: "Claude-User", Company: "Anthropic", Use: UsePerson},
	{Agent: "ClaudeBot", Company: "Anthropic", Use: UseTrain},
	{Agent: "PerplexityBot", Company: "Perplexity", Use: UseSearch},
	{Agent: "Perplexity-User", Company: "Perplexity", Use: UsePerson},
	{Agent: "Googlebot", Company: "Google", Use: UseSearch},
	{Agent: "Google-Extended", Company: "Google", Use: UseTrain},
	{Agent: "Bingbot", Company: "Microsoft", Use: UseSearch},
	{Agent: "Applebot", Company: "Apple", Use: UseSearch},
	{Agent: "Applebot-Extended", Company: "Apple", Use: UseTrain},
	{Agent: "CCBot", Company: "Common Crawl", Use: UseTrain},
	{Agent: "meta-externalagent", Company: "Meta", Use: UseTrain},
	{Agent: "Amazonbot", Company: "Amazon", Use: UseTrain},
	{Agent: "Bytespider", Company: "ByteDance", Use: UseTrain},
}

// Crawlers returns the crawlers that KYUU asks about.
func Crawlers() []Crawler { return slices.Clone(crawlers) }

var siteName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// SiteName returns the domain in what somebody typed: a name or an address.
func SiteName(text string) (string, error) {
	text = strings.ToLower(strings.TrimSpace(text))
	if at, err := url.Parse(text); err == nil && (at.Scheme == "http" || at.Scheme == "https") {
		text = at.Hostname()
	}
	text = strings.TrimSuffix(strings.TrimSuffix(text, "/"), ".")
	if last := text[strings.LastIndexByte(text, '.')+1:]; len(text) > 253 || !siteName.MatchString(text) || strings.Trim(last, "0123456789") == "" {
		return "", ErrNotSite
	}
	return text, nil
}

// site is what one check read.
type site struct {
	r      *reader
	name   string
	home   *answer
	page   *page
	robots *robots
	pages  []*read // besides the home page
	unsure bool    // https did not answer in time
	report *Report
}

type read struct {
	*answer
	page   *page
	listed bool // in the sitemap
}

// Check reads a site and judges it. The error says that it was not possible to begin or to go on; a site that does not
// answer is a report too.
func Check(ctx context.Context, name string, client *http.Client) (*Report, error) {
	name, err := SiteName(name)
	if err != nil {
		return nil, err
	}
	// When this runs out, the report says what KYUU has read.
	reading, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	s := &site{r: newReader(client), name: name}
	s.report = &Report{Site: name, At: s.r.now().UTC(), Items: []Item{}}
	if !s.open(reading) {
		return s.report, ctx.Err()
	}
	s.frontDoor(reading)
	s.readRobots(reading)
	s.readPages(reading, s.readSitemap(reading))
	s.judgePages()
	s.judgeAI()
	s.missingPage(reading)
	s.icon(reading)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slices.SortStableFunc(s.report.Items, func(a, b Item) int { return cmp.Compare(rank(a.State), rank(b.State)) })
	for i := range s.report.Items {
		item := &s.report.Items[i]
		item.Code, item.Away = s.code(item), item.State != Good && slices.Contains(away, item.ID)
	}
	return s.report, nil
}

// What the source code of a site does not decide.
var away = []string{"https", "https_only", "hops", "one_host", "robots_down", "robots_shut_cf", "ai_shut_cf", "slow"}

func rank(state string) int { return slices.Index([]string{Now, Soon, Later, Unread, Good}, state) }

func (s *site) add(id, group, state string, vars ...string) *Item {
	item := Item{ID: id, Group: group, State: state}
	for i := 0; i+1 < len(vars); i += 2 {
		if item.Vars == nil {
			item.Vars = make(map[string]string)
		}
		item.Vars[vars[i]] = firstRunes(vars[i+1], maxShown)
	}
	s.report.Items = append(s.report.Items, item)
	return &s.report.Items[len(s.report.Items)-1]
}

// late reports that no answer came in time, which says nothing about what it would have been.
func late(err error) bool {
	var slow net.Error
	return errors.As(err, &slow) && slow.Timeout()
}

// when adds an item that is good unless something is wrong.
func (s *site) when(bad bool, id, group, state string, vars ...string) {
	if bad {
		s.add(id, group, state, vars...)
	} else {
		s.add(id, group, Good)
	}
}

func (s *site) fail(why string) bool {
	s.report.Failed = why
	return false
}

// open reads the home page and reports whether there is one to judge.
func (s *site) open(ctx context.Context) bool {
	secure := &url.URL{Scheme: "https", Host: s.name, Path: "/"}
	a, err := s.r.get(ctx, secure)
	if err != nil || busy(a) { // once is no sign of anything
		s.r.wait(ctx)
		if again, err2 := s.r.get(ctx, secure); err2 == nil {
			a, err = again, nil
		}
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, errInside) {
		if plain, err2 := s.r.get(ctx, &url.URL{Scheme: "http", Host: s.name, Path: "/"}); err2 == nil {
			a = plain
			// A server that refuses https has none. One that is slow may have it.
			s.unsure = late(err)
		}
	}
	if a == nil {
		return s.fail(WhyUnreachable)
	}
	if to := leadsTo(a); to != nil {
		if next, err := s.r.get(ctx, to); err == nil && next.ok() {
			next.hops = append(a.hops, next.hops...)
			a = next
		}
	}
	s.home, s.report.Address, s.report.Status = a, a.at.String(), a.status
	switch {
	case bare(a.at.Hostname()) != bare(s.name) && !strings.HasSuffix(bare(a.at.Hostname()), "."+bare(s.name)):
		return s.fail(WhyElsewhere)
	case challenged(a):
		return s.fail(WhyChallenge)
	case !a.ok():
		return s.fail(WhyStatus)
	case !strings.Contains(a.kind(), "html"):
		return s.fail(WhyNotHTML)
	}
	s.report.Status = 0
	text, foreign := legible(a.body)
	s.page = parse(text, a.at)
	if !foreign {
		s.report.Title = firstRunes(s.page.title, 200)
	}
	s.report.Pages = 1
	return true
}

func pageOf(a *answer) *page {
	text, _ := legible(a.body)
	return parse(text, a.at)
}

// leadsTo returns where a page of the same site sends its visitors at once. Such a page stands for the other one, as the
// home page of a site in several languages does.
func leadsTo(a *answer) *url.URL {
	if !a.ok() || !strings.Contains(a.kind(), "html") {
		return nil
	}
	to, err := a.at.Parse(pageOf(a).refresh)
	if err != nil || to.Scheme != "http" && to.Scheme != "https" || bare(to.Hostname()) != bare(a.at.Hostname()) || address(to) == address(a.at) {
		return nil
	}
	to.Fragment = ""
	return to
}

// address is what tells one page from another: not https, and not www.
func address(u *url.URL) string {
	out := bare(u.Host) + cmp.Or(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

// names returns the page that a page says is the one that counts, which can be itself.
func (p *page) names() *url.URL {
	if len(p.canonical) == 0 {
		return nil
	}
	to, err := p.at.Parse(p.canonical[0])
	if err != nil || to.Host == "" {
		return nil
	}
	return to
}

// counts returns the host that the site says is the one that counts.
func (s *site) counts() string {
	if to := s.page.names(); to != nil && bare(to.Host) == bare(s.home.at.Host) {
		return to.Host
	}
	return s.home.at.Host
}

// alike reports whether two addresses show the same page.
func alike(a, b *page) bool {
	return a.words == b.words || a.title != "" && a.title == b.title && 5*max(a.text, b.text) <= 6*min(a.text, b.text)
}

func challenged(a *answer) bool {
	return a.header.Get("Cf-Mitigated") == "challenge" || (a.status == http.StatusForbidden || a.status == http.StatusServiceUnavailable) && strings.Contains(string(a.body), "/cdn-cgi/challenge-platform/")
}

// frontDoor looks at the other addresses of the home page: without https, and with or without www.
func (s *site) frontDoor(ctx context.Context) {
	at := s.home.at
	if at.Scheme != "https" && s.unsure {
		s.add("https", GroupFind, Unread)
	} else if at.Scheme != "https" {
		s.add("https", GroupFind, Now)
	} else {
		s.add("https", GroupFind, Good)
		plain, err := s.r.get(ctx, &url.URL{Scheme: "http", Host: at.Host, Path: "/"})
		if err != nil && ctx.Err() != nil {
			s.add("https_only", GroupFind, Unread)
		} else {
			s.when(err == nil && plain.ok() && plain.at.Scheme == "http", "https_only", GroupFind, Soon)
		}
	}
	s.when(len(s.home.hops) > 3, "hops", GroupFind, Later, "n", strconv.Itoa(len(s.home.hops)-1))
	other := "www." + at.Hostname()
	if strings.HasPrefix(at.Hostname(), "www.") {
		other = bare(at.Hostname())
	}
	if bare(at.Hostname()) != bare(s.name) || strings.Count(bare(s.name), ".") > 1 {
		return // the home page is that of a subdomain, which rarely has a www
	}
	twin, err := s.r.get(ctx, &url.URL{Scheme: at.Scheme, Host: other, Path: "/"})
	if err != nil {
		if ctx.Err() != nil {
			s.add("one_host", GroupFind, Unread)
		}
		return // the other name does not exist, which is fine
	}
	double := twin.ok() && strings.EqualFold(twin.at.Hostname(), other)
	if double {
		// Both answer. That is fine when the page names the one that counts.
		if to := pageOf(twin).names(); to != nil && strings.EqualFold(to.Host, s.counts()) {
			double = false
		}
	}
	s.when(double, "one_host", GroupFind, Soon, "host", at.Hostname(), "other", other)
}

func (s *site) on(p string) *url.URL {
	return &url.URL{Scheme: s.home.at.Scheme, Host: s.home.at.Host, Path: p}
}

func (s *site) readRobots(ctx context.Context) {
	a, err := s.r.get(ctx, s.on("/robots.txt"))
	if err != nil || busy(a) {
		s.r.wait(ctx)
		a, err = s.r.get(ctx, s.on("/robots.txt"))
	}
	switch {
	case err != nil || challenged(a):
		s.add("robots_down", GroupFind, Unread)
		return
	case busy(a):
		s.add("robots_down", GroupFind, Now, "status", strconv.Itoa(a.status))
		return
	case !a.ok():
		s.robots = parseRobots("")
	case bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(a.body, []byte("\ufeff"))), []byte("<")): // whatever its type says
		s.robots = parseRobots("")
		s.add("robots_page", GroupFind, Later)
	default:
		s.robots = parseRobots(string(a.body))
	}
	home := cmp.Or(s.home.at.EscapedPath(), "/")
	var shut []string
	for _, bot := range []string{"Googlebot", "Bingbot"} {
		if ok, _ := s.robots.allows(bot, home); !ok {
			shut = append(shut, bot)
		}
	}
	s.when(len(shut) > 0, s.shutBy("robots_shut"), GroupFind, Now, "bots", strings.Join(shut, ", "))
}

func busy(a *answer) bool { return a.status >= 500 || a.status == http.StatusTooManyRequests }

// shutBy tells the rules that Cloudflare puts in front of a robots.txt from those of the site itself.
func (s *site) shutBy(id string) string {
	if s.robots.cloudflare {
		return id + "_cf"
	}
	return id
}

// locations reads a sitemap up to where it is cut off or broken.
func locations(raw []byte) (pages, maps []string) {
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.Strict = false
	in := ""
	for len(pages)+len(maps) < 50_000 {
		t, err := d.Token()
		if err != nil {
			break
		}
		switch t := t.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "url", "sitemap":
				in = t.Name.Local
			case "loc":
				var to string
				if t.Name.Space != "" && strings.Contains(t.Name.Space, "image") || d.DecodeElement(&to, &t) != nil {
					continue
				}
				if to = strings.TrimSpace(to); in == "sitemap" {
					maps = append(maps, to)
				} else if in == "url" {
					pages = append(pages, to)
				}
			}
		case xml.EndElement:
			if t.Name.Local == in {
				in = ""
			}
		}
	}
	return pages, maps
}

// readSitemap returns the addresses of pages in the sitemap.
func (s *site) readSitemap(ctx context.Context) []*url.URL {
	at := s.on("/sitemap.xml")
	named := false
	if s.robots != nil {
		for _, x := range s.robots.sitemaps {
			if to, err := s.home.at.Parse(x); err == nil && (to.Scheme == "http" || to.Scheme == "https") {
				at, named = to, true
				break
			}
		}
	}
	var (
		found  []*url.URL
		bad    bool
		unread bool
	)
	next := []*url.URL{at}
	for i := 0; i < len(next) && i < 3; i++ {
		a, err := s.r.get(ctx, next[i])
		if late(err) || err == nil && !named && (busy(a) || challenged(a)) {
			unread = true
			continue
		}
		if err != nil || !a.ok() {
			bad = bad || i > 0 || named
			continue
		}
		raw := a.body
		if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
			raw = unpack(raw)
		}
		pages, maps := locations(raw)
		if len(pages)+len(maps) == 0 {
			// A site without a sitemap can answer with its home page.
			bad = bad || named || !strings.Contains(a.kind(), "html")
			continue
		}
		for _, m := range maps {
			if to, err := a.at.Parse(m); err == nil {
				next = append(next, to)
			}
		}
		for _, p := range pages {
			if to, err := a.at.Parse(p); err == nil && to.Host != "" {
				found = append(found, to)
			}
		}
	}
	switch {
	case len(found) > 0:
		s.add("sitemap", GroupFind, Good)
		s.when(!named, "sitemap_named", GroupFind, Later, "at", at.String())
		// The pages of a subdomain may be in it.
		host := s.counts()
		if i := slices.IndexFunc(found, func(u *url.URL) bool {
			return !strings.EqualFold(u.Host, host) && (bare(u.Host) == bare(host) || !strings.HasSuffix(strings.ToLower(u.Host), "."+bare(host)))
		}); i >= 0 {
			s.add("sitemap_host", GroupFind, Soon, "found", found[i].Host, "host", host)
		}
	case unread:
		s.add("sitemap", GroupFind, Unread)
	case bad:
		s.add("sitemap_broken", GroupFind, Soon, "at", at.String())
	default:
		s.add("sitemap", GroupFind, Later)
	}
	return found
}

// unpack opens a sitemap that is a file of gzip.
func unpack(raw []byte) []byte {
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(z, 4*maxBody)) // what was cut off ends with an error
	return out
}

var riskyLink = regexp.MustCompile(`(?i)logout|signout|sign-out|log-out|delete|remove|cancel|unsubscribe|add-to|cart|checkout|confirm|login|signin|wp-admin`)

// Another address of a folder, mostly the home page.
var indexFile = regexp.MustCompile(`(?i)/(index|default)\.(html?|php|aspx)$`)

// readPages reads a few pages: those of the sitemap from all over it, and those that the home page leads to.
func (s *site) readPages(ctx context.Context, listed []*url.URL) {
	seen := map[string]bool{address(s.home.at): true, address(s.on("/")): true}
	var next []*url.URL
	add := func(u *url.URL) {
		ext := strings.ToLower(path.Ext(u.Path))
		page := ext == "" || slices.Contains([]string{".html", ".htm", ".php", ".aspx", ".jsp"}, ext) || strings.ContainsAny(ext, " -_")
		if strings.HasPrefix(u.Path, "/cdn-cgi/") {
			return // Cloudflare puts these there, and they are no pages
		}
		if len(next) < maxPages && bare(u.Host) == bare(s.home.at.Host) && u.RawQuery == "" && page && !riskyLink.MatchString(u.Path) && !indexFile.MatchString(u.Path) && !seen[strings.TrimSuffix(address(u), "/")] {
			seen[strings.TrimSuffix(address(u), "/")] = true
			next = append(next, u)
		}
	}
	const fromMap = maxPages / 2
	for i := range min(fromMap, len(listed)) {
		add(listed[i*len(listed)/min(fromMap, len(listed))])
	}
	inMap := len(next)
	for _, u := range s.page.links {
		add(u)
	}
	got := make([]*read, len(next))
	if real := slices.ContainsFunc(s.page.links, func(u *url.URL) bool {
		return bare(u.Host) == bare(s.home.at.Host) && cmp.Or(u.Path, "/") != cmp.Or(s.home.at.Path, "/")
	}); len(listed) > 2 {
		s.when(!real, "links_none", GroupFind, Now)
	}
	slots := make(chan struct{}, atOnce)
	var wg sync.WaitGroup
	for i, u := range next {
		if ok, _ := s.robots.allows("Googlebot", cmp.Or(u.EscapedPath(), "/")); !ok {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			a, err := s.r.get(ctx, u)
			if err == nil && busy(a) {
				s.r.wait(ctx)
				a, err = s.r.get(ctx, u)
			}
			if err == nil {
				got[i] = &read{answer: a, listed: i < inMap}
				if a.ok() && strings.Contains(a.kind(), "html") {
					got[i].page = pageOf(a)
				}
			}
		})
	}
	wg.Wait()
	gone, dead := []string{}, []string{}
	unread := map[bool]bool{} // by whether they are in the sitemap
	for i, a := range got {
		switch {
		case a == nil || challenged(a.answer) || busy(a.answer):
			unread[i < inMap] = true
			continue
		case a.status == http.StatusNotFound || a.status == http.StatusGone, i < inMap && a.ok() && len(a.hops) > 1:
			if at := show(next[i]); i < inMap {
				gone = append(gone, at)
			} else {
				dead = append(dead, at)
			}
		}
		if a.page != nil && a.page.refresh == "" && !s.known(a) {
			s.pages = append(s.pages, a)
		}
	}
	s.report.Pages += len(s.pages)
	said := func(id string, pages []string, unread bool) {
		if len(pages) == 0 && unread {
			s.add(id, GroupFind, Unread)
		} else {
			s.list(id, GroupFind, Soon, pages)
		}
	}
	if inMap > 0 {
		said("sitemap_dead", gone, unread[true])
	}
	said("links_dead", dead, unread[false])
}

// known reports whether a page is one of those that were read, under another address.
func (s *site) known(r *read) bool {
	return slices.ContainsFunc(s.all(), func(o *read) bool {
		if address(o.at) == address(r.at) {
			return true
		}
		a, b := cmp.Or(r.page.names(), r.at), cmp.Or(o.page.names(), o.at)
		return address(a) == address(b) && alike(r.page, o.page)
	})
}

const maxShown = 2048 // no sitemap has a longer address

// show returns the address of a page on its site, all of it: a person or an AI copies it.
func show(u *url.URL) string {
	at := cmp.Or(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		at += "?" + u.RawQuery
	}
	if len(at) > maxShown {
		return at[:maxShown] + "…"
	}
	return at
}

// list adds an item about pages, which is good when there are none.
func (s *site) list(id, group, state string, pages []string, vars ...string) {
	if len(pages) == 0 {
		s.add(id, group, Good)
		return
	}
	item := s.add(id, group, state, vars...)
	item.Count = len(pages)
	item.Pages = pages[:min(len(pages), maxListed)]
}
