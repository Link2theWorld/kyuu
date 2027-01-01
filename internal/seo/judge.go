package seo

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// all returns the pages that were read, the home page first.
func (s *site) all() []*read {
	return append([]*read{{answer: s.home, page: s.page}}, s.pages...)
}

// rulesOf returns what a page tells search engines, in its head and in its headers.
func rulesOf(r *read) []string {
	out := slices.Clone(r.page.robots)
	for _, h := range r.header.Values("X-Robots-Tag") {
		out = append(out, rules(h)...)
	}
	return out
}

func hidden(r *read) bool {
	return slices.ContainsFunc(rulesOf(r), func(x string) bool { return x == "noindex" || x == "none" })
}

// which returns the paths of the pages with a property.
func which(pages []*read, has func(*read) bool) []string {
	var out []string
	for _, r := range pages {
		if has(r) {
			out = append(out, show(r.at))
		}
	}
	return out
}

// same returns the paths of pages that share a text with another page.
func same(pages []*read, text func(*page) string) []string {
	n := map[string]int{}
	for _, r := range pages {
		n[text(r.page)]++
	}
	return which(pages, func(r *read) bool { x := text(r.page); return x != "" && n[x] > 1 })
}

// Titles that the usual starters come with.
var leftTitle = regexp.MustCompile(`(?i)^(home|index|untitled|document|new tab|(vite|react|next|nuxt|vue|svelte|angular)[ +a-z.]* app|create next app|首页|主页|无标题|网站标题)$`)

// LeftTitle reports whether a title is one that says nothing about its site.
func LeftTitle(title string) bool { return leftTitle.MatchString(title) }

func (s *site) judgePages() {
	pages := s.all()
	s.when(hidden(pages[0]), "noindex_home", GroupFind, Now)
	s.list("noindex", GroupFind, Soon, which(s.pages, func(r *read) bool { return r.listed && hidden(r) }))

	// A page that names another as the one that counts takes itself out.
	var home, away []string
	for _, r := range pages {
		if len(r.page.canonical) == 0 {
			continue
		}
		to, err := r.at.Parse(r.page.canonical[0])
		switch {
		case err != nil || to.Host == "":
		case bare(to.Hostname()) != bare(r.at.Hostname()):
			away = append(away, show(r.at))
		case r.answer != s.home && cmp.Or(to.Path, "/") == "/" && cmp.Or(r.at.Path, "/") != "/" && to.RawQuery == "":
			home = append(home, show(r.at))
		}
	}
	s.list("canonical_away", GroupFind, Now, away)
	s.list("canonical_home", GroupFind, Now, home)
	s.list("canonical", GroupFind, Later, which(pages, func(r *read) bool { return len(r.page.canonical) == 0 }))

	var alone []string
	for _, r := range pages {
		if len(r.page.alternate) == 0 {
			continue
		}
		self := false
		for _, x := range r.page.alternate {
			to, err := r.at.Parse(x)
			self = self || err == nil && strings.TrimSuffix(to.Path, "/") == strings.TrimSuffix(r.at.Path, "/") && strings.EqualFold(to.Host, r.at.Host)
		}
		if !self {
			alone = append(alone, show(r.at))
		}
	}
	s.list("hreflang", GroupFind, Soon, alone)

	title := func(p *page) string { return p.title }
	about := func(p *page) string { return p.description }
	s.list("title", GroupRead, Soon, which(pages, func(r *read) bool { return r.page.title == "" }))
	s.list("title_left", GroupRead, Soon, which(pages, func(r *read) bool { return leftTitle.MatchString(r.page.title) }))
	s.list("title_same", GroupRead, Soon, same(pages, title))
	bare := which(pages, func(r *read) bool { return r.page.description == "" })
	state := Later
	if s.page.description == "" { // of the home page
		state = Soon
	}
	s.list("description", GroupRead, state, bare)
	s.list("description_same", GroupRead, Later, same(pages, about))
	s.list("h1", GroupRead, Later, which(pages, func(r *read) bool {
		return !slices.ContainsFunc(r.page.h1, func(x string) bool { return x != "" }) && !scripted(r.page)
	}))
	s.list("viewport", GroupRead, Soon, which(pages, func(r *read) bool { return !r.page.viewport }))
	s.list("lang", GroupRead, Later, which(pages, func(r *read) bool { return r.page.lang == "" }))
	images := 0
	for _, r := range pages {
		images += r.page.noAlt
	}
	s.list("alt", GroupRead, Later, which(pages, func(r *read) bool { return r.page.noAlt > 0 }), "n", strconv.Itoa(images))

	s.when(!s.page.named, "site_name", GroupRead, Later)

	took := make([]time.Duration, 0, len(pages))
	for _, r := range pages {
		took = append(took, r.took)
	}
	slices.Sort(took)
	middle := took[len(took)/2]
	s.when(middle > slow, "slow", GroupRead, Later, "seconds", fmt.Sprintf("%.1f", middle.Seconds()))

	s.when(s.page.og["og:title"] == "" || s.page.og["og:image"] == "", "share", GroupShare, Later)
}

// scripted reports that a page has its text only after its script ran.
func scripted(p *page) bool {
	return p.scripts > 0 && (p.emptyRoot && p.text < thin || p.headings == 0 && !p.para && p.text < thin/8)
}

func (s *site) judgeAI() {
	pages := s.all()
	s.list("script_only", GroupAI, Now, which(pages, func(r *read) bool { return scripted(r.page) }))
	s.list("nosnippet", GroupAI, Soon, which(pages, func(r *read) bool {
		return slices.ContainsFunc(rulesOf(r), func(x string) bool {
			return x == "nosnippet" || strings.ReplaceAll(x, " ", "") == "max-snippet:0"
		})
	}))
	s.list("data_broken", GroupRead, Soon, which(pages, func(r *read) bool { return r.page.badData > 0 }))
	if s.robots == nil {
		return
	}
	home := cmp.Or(s.home.at.EscapedPath(), "/")
	var shut []string
	for _, c := range crawlers {
		c.Allowed, _ = s.robots.allows(c.Agent, home)
		s.report.Crawlers = append(s.report.Crawlers, c)
		// Google and Bing have an item of their own.
		if !c.Allowed && c.Use != UseTrain && c.Agent != "Googlebot" && c.Agent != "Bingbot" {
			shut = append(shut, c.Agent)
		}
	}
	s.when(len(shut) > 0, s.shutBy("ai_shut"), GroupAI, Now, "bots", strings.Join(shut, ", "))
}

// missingPage asks for a page that cannot exist.
func (s *site) missingPage(ctx context.Context) {
	a, err := s.r.get(ctx, s.on("/kyuu-check-"+strconv.FormatInt(s.r.now().Unix(), 36)))
	if late(err) {
		s.add("missing_page", GroupFind, Unread)
	}
	if err != nil || challenged(a) {
		return
	}
	s.when(a.ok(), "missing_page", GroupFind, Soon)
}

func (s *site) icon(ctx context.Context) {
	if !s.page.icon {
		a, err := s.r.get(ctx, s.on("/favicon.ico"))
		if late(err) {
			s.add("icon", GroupShare, Unread)
			return
		}
		s.when(err == nil && (a.status == http.StatusNotFound || strings.Contains(a.kind(), "html")), "icon", GroupShare, Later)
	}
}

// code returns what to put into the site, where that is the same for everybody but its names.
func (s *site) code(item *Item) string {
	if item.State == Good || item.State == Unread {
		return ""
	}
	host := s.home.at.Scheme + "://" + s.counts()
	page := host + "/"
	if len(item.Pages) > 0 {
		page = host + item.Pages[0]
	}
	switch item.ID {
	case "sitemap_named":
		return "Sitemap: " + item.Vars["at"]
	case "ai_shut", "robots_shut":
		var out strings.Builder
		for _, bot := range strings.Split(item.Vars["bots"], ", ") {
			out.WriteString("User-agent: " + bot + "\n")
		}
		return out.String() + "Allow: /"
	case "canonical", "canonical_away", "canonical_home":
		if strings.ContainsAny(page, "?…") {
			return "" // one page can have many such addresses, and the site knows which one counts
		}
		return `<link rel="canonical" href="` + attr(page) + `">`
	case "viewport":
		return `<meta name="viewport" content="width=device-width, initial-scale=1">`
	case "description":
		return `<meta name="description" content="…">`
	case "share":
		return `<meta property="og:title" content="` + attr(cmp.Or(s.report.Title, s.name)) + `">` + "\n" +
			`<meta property="og:url" content="` + attr(page) + `">` + "\n" + `<meta property="og:image" content="` + attr(host) + `/…">`
	case "site_name":
		about, err := json.MarshalIndent(map[string]any{
			"@context": "https://schema.org", "@type": "WebSite", "name": cmp.Or(s.page.og["og:site_name"], s.report.Title, s.name), "url": page,
		}, "", "  ")
		if err != nil {
			return ""
		}
		return `<script type="application/ld+json">` + "\n" + string(about) + "\n</script>"
	}
	return ""
}

func attr(s string) string {
	return strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;").Replace(s)
}

// Wrong returns the items that ask for a change.
func (r *Report) Wrong() []Item {
	return slices.DeleteFunc(slices.Clone(r.Items), func(x Item) bool { return x.State == Good || x.State == Unread })
}

// URL returns the address of the home page.
func (r *Report) URL() string {
	if at, err := url.Parse(r.Address); err == nil && at.Host != "" {
		return at.String()
	}
	return "https://" + r.Site + "/"
}
