package target

import (
	"html"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Reference limits. They bound work on a hostile page, not the number of requests (see maxEntryBundles).
const (
	maxScriptRefs     = 64
	maxChunkRefs      = 256
	maxRefLength      = 512
	maxInlineMapRefs  = 64
	maxInlineMapBytes = maxSourceMapBytes
)

var (
	htmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	scriptTagRe   = regexp.MustCompile(`(?is)<script\b([^>]{0,1000})>`)
	linkTagRe     = regexp.MustCompile(`(?is)<link\b([^>]{0,1000})>`)
	baseTagRe     = regexp.MustCompile(`(?is)<base\b([^>]{0,1000})>`)
	tagAttrRe     = regexp.MustCompile(`(?i)(?:^|\s)(src|href|rel|as)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)

	// Chunk references in built output: import("./Admin-1a2b.js"), "assets/Admin-1a2b.js" in Vite's
	// dependency map, "static/chunks/pages/admin-1a2b.js" in a Next.js build manifest.
	chunkRefRe = regexp.MustCompile("[\"'`]((?:\\.{1,2}/|/|assets/|static/|chunks/|_next/|js/)[A-Za-z0-9_@%+~\\[\\]()./-]{1,200}\\.m?js)[\"'`]")

	// A comment inside eval'd development modules ends at an escaped quote or newline.
	sourceMapRefRe = regexp.MustCompile(`(?://|/\*)[#@]\s*sourceMappingURL=([^\s'"\\*]+)`)

	interestingChunkRe = regexp.MustCompile(`(?i)(?:admin|internal|config|env|settings|debug|manage|api|staff|billing)`)
	vendorChunkRe      = regexp.MustCompile(`(?i)(?:vendor|polyfill|framework|react|runtime|webpack|chart|icons?|locale|i18n)`)

	// Libraries served as their own file. Their maps hold published open-source code.
	vendorBundleRe = regexp.MustCompile(`(?i)^(?:jquery|bootstrap|popper|swiper|select2|moment|lodash|underscore|vue|react|react-dom|angular|d3|chart|three|htmx|alpine|axios|sweetalert2?|fontawesome|modernizr|slick|datatables|leaflet|owl\.carousel|gsap)(?:[.-](?:v?[0-9][0-9.]*|min|slim|bundle|umd|esm|global|prod|production|runtime|all|pkgd))*\.m?js$`)
)

func tagAttrs(raw string) map[string]string {
	attrs := make(map[string]string, 4)
	for _, m := range tagAttrRe.FindAllStringSubmatch(raw, 16) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue
		}
		attrs[name] = strings.TrimSpace(html.UnescapeString(m[2] + m[3] + m[4]))
	}
	return attrs
}

// extractScriptRefs returns script URLs from script tags, modulepreload links, and script preloads in page order.
// The caller removes HTML comments first.
func extractScriptRefs(page string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(ref string) {
		if ref == "" || len(ref) > maxRefLength || seen[ref] || len(out) >= maxScriptRefs {
			return
		}
		seen[ref] = true
		out = append(out, ref)
	}
	for _, m := range scriptTagRe.FindAllStringSubmatch(page, maxScriptRefs) {
		add(tagAttrs(m[1])["src"])
	}
	for _, m := range linkTagRe.FindAllStringSubmatch(page, 4*maxScriptRefs) {
		attrs := tagAttrs(m[1])
		rel := strings.ToLower(attrs["rel"])
		if rel == "modulepreload" || ((rel == "preload" || rel == "prefetch") && strings.EqualFold(attrs["as"], "script")) {
			add(attrs["href"])
		}
	}
	return out
}

// documentBase returns the URL relative references of page resolve against.
func documentBase(pageURL *url.URL, page string) *url.URL {
	if m := baseTagRe.FindStringSubmatch(page); len(m) == 2 {
		if href := tagAttrs(m[1])["href"]; href != "" && len(href) <= maxRefLength {
			if u, err := pageURL.Parse(href); err == nil {
				return u
			}
		}
	}
	return pageURL
}

// extractChunkRefs returns quoted script paths found in a bundle or an inline script.
func extractChunkRefs(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, m := range chunkRefRe.FindAllStringSubmatch(text, maxChunkRefs) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// resolveChunkRef resolves a chunk path. "./x.js" is relative to the bundle and "/x.js" to the origin;
// "assets/x.js" is relative to the public base, which is the part of the bundle path before "/assets/".
func resolveChunkRef(bundle *url.URL, ref string) *url.URL {
	if strings.HasPrefix(ref, "//") {
		return nil
	}
	if !strings.HasPrefix(ref, "/") && !strings.HasPrefix(ref, ".") {
		first, _, _ := strings.Cut(ref, "/")
		prefix := "/"
		if i := strings.Index(bundle.Path, "/"+first+"/"); i >= 0 {
			prefix = bundle.Path[:i+1]
		}
		ref = prefix + ref
	}
	u, err := bundle.Parse(ref)
	if err != nil {
		return nil
	}
	return u
}

func chunkPriority(u *url.URL) int {
	name := path.Base(u.Path)
	switch {
	case interestingChunkRe.MatchString(name):
		return 0
	case vendorChunkRe.MatchString(name):
		return 2
	default:
		return 1
	}
}

func isVendorBundle(bundlePath string) bool {
	return vendorBundleRe.MatchString(path.Base(bundlePath))
}

// sourceMapRefs returns the inline data: maps of a bundle and the last declared map URL.
func sourceMapRefs(text string) (inline []string, declared string) {
	total := 0
	for rest := text; ; {
		// Locate the marker with a plain search: the regular expression runs only where it can match.
		i := strings.Index(rest, "sourceMappingURL=")
		if i < 0 {
			return inline, declared
		}
		start := i - 8
		if start < 0 {
			start = 0
		}
		end := i + len("sourceMappingURL=")
		for end < len(rest) && !strings.ContainsRune(" \t\r\n'\"\\*", rune(rest[end])) {
			end++
		}
		if m := sourceMapRefRe.FindStringSubmatch(rest[start:end]); len(m) == 2 {
			ref := m[1]
			switch {
			case strings.HasPrefix(strings.ToLower(ref), "data:"):
				if len(inline) < maxInlineMapRefs && total+len(ref) <= maxInlineMapBytes {
					inline = append(inline, ref)
					total += len(ref)
				}
			case len(ref) <= maxRefLength:
				declared = ref
			}
		}
		rest = rest[end:]
	}
}

// detectBundler names the build tool from the layout of the page, to select the matching remediation.
func detectBundler(page string, entries []*url.URL) string {
	lower := strings.ToLower(page)
	switch {
	case strings.Contains(lower, "/_next/static/"):
		return "next"
	case strings.Contains(lower, "/_nuxt/"):
		return "nuxt"
	case strings.Contains(lower, "ng-version=") || strings.Contains(lower, "<app-root"):
		return "angular"
	case strings.Contains(lower, "/static/js/main."):
		return "create-react-app"
	}
	for _, u := range entries {
		if strings.Contains(u.Path, "/assets/index-") {
			return "vite"
		}
	}
	return ""
}
