package seo

import (
	"strings"
)

// robots is a robots.txt, as RFC 9309 reads it.
type robots struct {
	groups   []robotsGroup
	sitemaps []string
	signals  map[string]string // of Content-Signal: search, ai-input, ai-train
	// cloudflare says that Cloudflare put rules of its own in front of those of the site.
	cloudflare bool
}

type robotsGroup struct {
	agents []string // in lower case
	rules  []robotsRule
}

type robotsRule struct {
	allow bool
	path  string
}

func parseRobots(raw string) *robots {
	out := &robots{signals: map[string]string{}}
	for _, mark := range []string{"cloudflare managed content", "cloudflare bot preference sync"} {
		out.cloudflare = out.cloudflare || strings.Contains(strings.ToLower(raw), mark)
	}
	var now *robotsGroup
	open := false // the lines before this one were names of agents
	for line := range strings.Lines(strings.TrimPrefix(raw, "\ufeff")) {
		line, _, _ = strings.Cut(line, "#")
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		switch key {
		case "user-agent":
			if !open {
				out.groups = append(out.groups, robotsGroup{})
				now = &out.groups[len(out.groups)-1]
			}
			now.agents = append(now.agents, strings.ToLower(value))
			open = true
			continue
		case "allow", "disallow":
			if now != nil && value != "" {
				now.rules = append(now.rules, robotsRule{key == "allow", value})
			}
		case "sitemap":
			out.sitemaps = append(out.sitemaps, value)
			continue // belongs to no group and ends none
		case "content-signal":
			for _, x := range strings.Split(value, ",") {
				if k, v, ok := strings.Cut(x, "="); ok {
					out.signals[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
				}
			}
		}
		open = false
	}
	return out
}

// allows says whether an agent may read a path. named reports that the file has rules for this agent by name.
func (r *robots) allows(agent, path string) (ok, named bool) {
	if r == nil {
		return true, false
	}
	agent = strings.ToLower(agent)
	var mine, all []robotsRule
	for _, g := range r.groups {
		for _, a := range g.agents {
			switch a {
			case agent:
				mine, named = append(mine, g.rules...), true
			case "*":
				all = append(all, g.rules...)
			}
		}
	}
	if !named && agent == "applebot" { // Apple reads the rules for Googlebot when there are none for it
		if ok, as := r.allows("googlebot", path); as {
			return ok, false
		}
	}
	if !named {
		mine = all
	}
	best, ok := -1, true
	for _, rule := range mine {
		// The longest rule decides, and of two that are as long the one that allows.
		if n := len(rule.path); robotsMatch(rule.path, path) && (n > best || n == best && rule.allow) {
			best, ok = n, rule.allow
		}
	}
	return ok, named
}

// robotsMatch knows * for any text and $ for the end.
func robotsMatch(rule, path string) bool {
	rule, end := strings.CutSuffix(rule, "$")
	parts := strings.Split(rule, "*")
	if !strings.HasPrefix(path, parts[0]) {
		return false
	}
	path = path[len(parts[0]):]
	for i, part := range parts[1:] {
		if end && i == len(parts)-2 {
			return strings.HasSuffix(path, part)
		}
		at := strings.Index(path, part)
		if at < 0 {
			return false
		}
		path = path[at+len(part):]
	}
	return !end || path == ""
}
