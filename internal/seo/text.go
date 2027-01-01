package seo

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// words say what is wrong and what to change, for the command line and for an AI. The page has its own, in four languages.
var words = map[string][2]string{
	"https":            {"The site has no https", "Get a certificate and serve every page over https"},
	"https_only":       {"The pages also open without https", "Redirect http to https with a 301"},
	"hops":             {"The home page takes {n} redirects", "Lead there in one"},
	"one_host":         {"{host} and {other} both show the site", "Redirect {other} to {host} with a 301"},
	"robots_down":      {"robots.txt cannot be read", "Have the server answer /robots.txt with 200, or with 404 when there is none. While it fails, Google stops reading the site"},
	"robots_page":      {"/robots.txt shows a page", "Put a text file there, or answer 404"},
	"robots_shut":      {"robots.txt keeps {bots} out", "Allow them, at least on the public pages"},
	"robots_shut_cf":   {"robots.txt keeps {bots} out, and Cloudflare writes a part of that file", "Look at the AI crawler settings of the site at Cloudflare first"},
	"sitemap":          {"There is no sitemap", "Make /sitemap.xml with the address of every public page"},
	"sitemap_broken":   {"The sitemap {at} cannot be read", "Have it answer with XML that lists the pages"},
	"sitemap_named":    {"robots.txt does not name the sitemap", "Add a line with its full address"},
	"sitemap_host":     {"The sitemap lists pages of {found}, and the site is {host}", "List the addresses that visitors see"},
	"sitemap_dead":     {"The sitemap lists pages that are gone or moved", "Take them out, or list the new address"},
	"links_dead":       {"Links on the home page lead to missing pages", "Correct or remove them"},
	"missing_page":     {"Pages that do not exist answer with 200", "Answer 404 for them"},
	"noindex_home":     {"The home page asks search engines to leave it out", "Remove noindex from its robots tag or X-Robots-Tag header"},
	"noindex":          {"Pages in the sitemap ask search engines to leave them out", "Remove noindex, or take them out of the sitemap"},
	"canonical":        {"Pages do not say which of their addresses counts", "Add a canonical link with the full address of the page itself"},
	"canonical_away":   {"Pages name another site as the one that counts", "Name the page itself in the canonical link"},
	"canonical_home":   {"Pages name the home page as the one that counts", "Name the page itself in the canonical link"},
	"hreflang":         {"Pages list their translations but not themselves", "Add the page itself to its hreflang links, and x-default"},
	"title":            {"Pages have no title", "Write a title for each that says what is on it"},
	"title_same":       {"Pages share a title", "Give each its own"},
	"description":      {"Pages have no description", "Write one or two sentences for each about what a visitor finds there"},
	"description_same": {"Pages share a description", "Give each its own"},
	"h1":               {"Pages have no main heading", "Use one h1 with the subject of the page"},
	"viewport":         {"Pages are not made for phones", "Add the viewport tag"},
	"lang":             {"Pages do not say their language", "Set lang on the html element"},
	"alt":              {"{n} images have no alternative text", "Describe what is on them, or use alt=\"\" for decoration"},
	"slow":             {"Pages take {seconds} seconds to arrive", "Look at the server, a cache, or a CDN"},
	"share":            {"A shared link shows no title or picture", "Add og:title, og:description and og:image"},
	"icon":             {"The site has no icon", "Add a square icon of at least 48 pixels"},
	"script_only":      {"The text of pages appears only after their script ran", "Render them on the server or at build time. The crawlers of most AI assistants run no scripts"},
	"nosnippet":        {"Pages forbid quotes from them", "Remove nosnippet or max-snippet:0 where answers may quote the page"},
	"site_name":        {"The site does not say its name to search engines", "Add JSON-LD of type WebSite with its name and url to the home page"},
	"title_left":       {"Pages still have the title of the template", "Write a title for each that says what is on it"},
	"links_none":       {"The home page has no links that a crawler can follow", "Use <a href=\"/path\"> for the navigation, with real paths instead of # or a click handler"},
	"data_broken":      {"Structured data cannot be read", "Correct the JSON"},
	"ai_shut":          {"robots.txt keeps the search of AI assistants out: {bots}", "Allow them where answers may name the site"},
	"ai_shut_cf":       {"robots.txt keeps the search of AI assistants out: {bots}. Cloudflare writes a part of that file", "Look at the AI crawler settings of the site at Cloudflare first"},
}

// Say returns what is wrong and what to change.
func (i Item) Say() (wrong, change string) {
	fill := func(s string) string {
		for k, v := range i.Vars {
			s = strings.ReplaceAll(s, "{"+k+"}", v)
		}
		return s
	}
	w := words[i.ID]
	return fill(w[0]), fill(w[1])
}

// Where names the pages of an item.
func (i Item) Where() string {
	if len(i.Pages) == 0 {
		return ""
	}
	out := strings.Join(i.Pages, " ")
	if more := i.Count - len(i.Pages); more > 0 {
		out += " and " + strconv.Itoa(more) + " more"
	}
	return out
}

// Brief is the task for an AI that changes the source code of the site: all that the code decides, or only some of it. It
// holds no text of the pages, as somebody else can have written some of it.
func (r *Report) Brief(only ...string) string {
	var out strings.Builder
	fmt.Fprintf(&out, "Site: %s\n\nWhat to change:\n", r.URL())
	n := 0
	for _, item := range r.Wrong() {
		if item.Away || len(only) > 0 && !slices.Contains(only, item.ID) {
			continue
		}
		wrong, change := item.Say()
		n++
		fmt.Fprintf(&out, "%d. %s. %s.", n, wrong, change)
		if at := item.Where(); at != "" {
			fmt.Fprintf(&out, " Seen on: %s", at)
		}
		out.WriteByte('\n')
	}
	out.WriteString("\n" + Rules)
	return out.String()
}

// Rules hold for every AI that changes a website.
const Rules = `Rules:
- First find out how the site is built: the framework, where the head of the pages is written, and which folder is copied as it is. Use what the framework offers for this, and change a shared layout or template instead of every page.
- Search engines and AI assistants must find what visitors see. No hidden text, no lists of keywords, no pages that exist only for them.
- Never make up facts: no ratings, reviews, prices, numbers, addresses, names or dates that are not in the code already. Leave a field out when you do not know it.
- Structured data says only what the page shows.
- Titles and descriptions are in the language of the page and say what is on it. Write like the rest of the site.
- Change nothing else: no design, no behavior, no dependencies, no formatting of lines that you do not need.
- What the source code cannot change, such as redirects or answers of the server, stays as it is. Name it at the end.
`
