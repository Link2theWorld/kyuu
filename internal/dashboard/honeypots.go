package dashboard

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
)

const (
	honeypotSources    = 100 // listed on the page
	honeypotSamples    = 5   // of each source
	honeypotNotable    = 8   // sources in a summary for an AI, with honeypotBusiest more
	honeypotBusiest    = 3
	honeypotManyDeeds  = 3 // more different deeds do not make a source more important
	honeypotSampleSize = 120
)

// HomeHoneypots is what attackers did on the honeypots of the person in the 24 hours before the audits last read them.
type HomeHoneypots struct {
	Servers []HomeHoneypot       `json:"servers"`
	From    string               `json:"from"` // when the first of Hours begins
	Read    string               `json:"read"`
	Records int                  `json:"records"`
	Count   int                  `json:"count"` // different addresses
	Hours   []int                `json:"hours"`
	Cut     bool                 `json:"cut,omitempty"`
	Did     []HomeHoneypotDeed   `json:"did"` // what most sources did comes first
	Sources []HomeHoneypotSource `json:"sources"`
	More    int                  `json:"more,omitempty"` // addresses that Sources leaves out
	Keys    *HomeKeys            `json:"keys,omitempty"`
	busiest []HomeHoneypotSource // those with the most records
}

// HomeHoneypotDeed counts the addresses that did the same thing.
type HomeHoneypotDeed struct {
	Key     string `json:"key"` // of honeypotDeeds, or deedScan
	Sources int    `json:"sources"`
}

// HomeHoneypot is one server with honeypots.
type HomeHoneypot struct {
	ID      string   `json:"id"`
	Read    string   `json:"read"`
	Records int      `json:"records"`
	Count   int      `json:"count"`
	Hours   []int    `json:"hours"`
	Cut     bool     `json:"cut,omitempty"`     // the logs are longer than what KYUU reads
	Links   []string `json:"links,omitempty"`   // logs behind a link, which KYUU does not read
	Refused bool     `json:"refused,omitempty"` // others than root can change the list of the logs, so KYUU did not read it
	// Baits are the decoys that came with the honeypots: those somebody took, and fake keys given out even when nobody
	// used one.
	Baits []HomeBait `json:"baits,omitempty"`
}

// HomeBait is one kind of decoy of a honeypot: "key" used there, "file" read there, or "away" used elsewhere.
type HomeBait struct {
	Kind    string `json:"n"` // "key" | "file" | "away"
	Sources int    `json:"sources"`
	Last    string `json:"last"`
	Given   int    `json:"given,omitempty"`
	Day     int    `json:"day,omitempty"`
}

// HomeKeys sums up the fake keys of all honeypots.
type HomeKeys struct {
	Given   int          `json:"given"`
	Day     int          `json:"day"`
	Used    int          `json:"used"` // different addresses that used one on a honeypot
	Away    int          `json:"away"` // different addresses that used one elsewhere
	Cut     bool         `json:"cut,omitempty"`
	Counted bool         `json:"counted"` // a server counts the keys given away
	Watched bool         `json:"watched"` // a server watches for use elsewhere
	Uses    []HomeKeyUse `json:"uses"`
	More    int          `json:"more,omitempty"` // addresses that Uses leaves out
}

// HomeKeyUse is one address that used fake keys somewhere else.
type HomeKeyUse struct {
	IP      string   `json:"ip"`
	Servers []string `json:"servers"`
	Count   int      `json:"count"`
	First   string   `json:"first"`
	Last    string   `json:"last"`
	For     []string `json:"for"` // what the key was for; empty when none fits
}

// baitKeys are the names for the use of a key that was bait. An attacker does not choose the names that a honeypot gives.
const baitKeys = `canary|honey_?tokens?`

var (
	baitKeyPattern  = deedPattern(baitKeys)
	baitFilePattern = deedPattern(`decoys?|decoy_?files?`)
)

// honeypotKeyUses says what a fake key was for, by what the listener calls it or, when no name tells, by its port.
var honeypotKeyUses = []struct {
	what  string
	names *regexp.Regexp
	ports []int
}{
	{"mail", deedPattern(`smtp|smtps|imap|pop3|mail`), []int{25, 465, 587, 143, 993}},
	{"database", deedPattern(`pg|postgres|postgresql|mysql|mariadb|mongodb|redis`), []int{5432, 3306, 27017, 6379}},
	{"vpn", deedPattern(`wg|wireguard|openvpn|vpn`), []int{51820, 1194}},
	{"server", deedPattern(`ssh`), []int{22}},
}

func keyUseFor(names []string, ports []int) []string {
	out := []string{}
	for _, k := range honeypotKeyUses {
		if slices.ContainsFunc(names, k.names.MatchString) {
			out = append(out, k.what)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, k := range honeypotKeyUses {
		if slices.ContainsFunc(ports, func(p int) bool { return slices.Contains(k.ports, p) }) {
			out = append(out, k.what)
		}
	}
	return out
}

func honeypotTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTimestampUTC(t, time.Time{})
}

func baitCounts(attackers []core.HoneypotSource, pattern *regexp.Regexp) (int, time.Time) {
	var last time.Time
	n := 0
	for _, a := range attackers {
		if slices.ContainsFunc(a.Names, pattern.MatchString) {
			n++
			if a.Last.After(last) {
				last = a.Last
			}
		}
	}
	return n, last
}

// baitsOf finds the decoys of one reading. It gets the reading after withoutOwn.
func baitsOf(r core.HoneypotReading) []HomeBait {
	if r.Refused {
		return nil
	}
	var out []HomeBait
	keySources, keyLast := baitCounts(r.Attackers, baitKeyPattern)
	if keySources > 0 || r.Keys != nil && r.Keys.Given > 0 {
		b := HomeBait{Kind: "key", Sources: keySources}
		if r.Keys != nil {
			b.Given, b.Day = r.Keys.Given, r.Keys.Day
			if r.Keys.Last.After(keyLast) {
				keyLast = r.Keys.Last
			}
		}
		b.Last = honeypotTime(keyLast)
		out = append(out, b)
	}
	if n, last := baitCounts(r.Attackers, baitFilePattern); n > 0 {
		out = append(out, HomeBait{Kind: "file", Sources: n, Last: honeypotTime(last)})
	}
	if r.Uses != nil {
		var last time.Time
		for _, u := range r.Uses.By {
			if u.Last.After(last) {
				last = u.Last
			}
		}
		out = append(out, HomeBait{Kind: "away", Sources: r.Uses.Sources, Last: honeypotTime(last)})
	}
	return out
}

// HomeHoneypotSource is one address that attacked honeypots.
type HomeHoneypotSource struct {
	IP      string   `json:"ip"`
	Servers []string `json:"servers"`
	Count   int      `json:"count"`
	First   string   `json:"first"`
	Last    string   `json:"last"`
	Ports   []int    `json:"ports"`
	Did     []string `json:"did"` // keys of honeypotDeeds. Empty when none fits.
	Samples []string `json:"samples"`
}

// honeypotDeeds says in plain words what an attacker wanted. Honeypots name things in their own way, so the words are the
// usual ones of tags, events and paths.
var honeypotDeeds = []struct {
	key, says string
	pattern   *regexp.Regexp
}{
	{"commands", "tried to run commands or code", deedPattern(`commands?|cmd|exec|execute|shell|rce|code|cgi-bin|eval-stdin\.php`)},
	{"bait", "used a key that was bait", deedPattern(baitKeys)},
	{"reads", "tried to read files of the server", deedPattern(`traversal|lfi|file_read|\.\./|/etc/passwd|/proc/self`)},
	{"files", "uploaded or downloaded files", deedPattern(`upload(ed|s)?|download(ed|s)?|dropper|malware`)},
	{"tools", "tried to use tools", deedPattern(`mcp|tools?|tool_?calls?|function_?calls?|agents?`)},
	{"infer", "tried to use AI models", deedPattern(`infer|inference|embed|completions?|embeddings?|v1/messages|v1/responses|api/generate|api/chat`)},
	{"models", "looked for AI models", deedPattern(`models?|llms?|ai|ollama|openai|api/tags`)},
	{"secrets", "looked for passwords and keys", deedPattern(`secrets?|credentials?|creds|tokens?|api_?keys?|key_generate|env|\.env[\w.-]*|\.git|\.aws|\.ssh|\.kube|\.docker|id_rsa|passwd|shadow|wp-config[\w.-]*|config\.(json|ya?ml|php|env)|backups?|[\w-]+\.(sql|bak)`)},
	{"login", "tried to sign in or sign up", deedPattern(`log_?in|log-in|sign_?in|sign_?up|wp-login\.php|auth|authentication|brute_?force|passwords?`)},
	{"admin", "looked for admin pages", deedPattern(`admin|administrator|wp-admin|phpmyadmin|pma|actuator|console|manager/html|dashboard`)},
}

// deedScan stands for a visit that shows nothing else.
const deedScan, deedScanSays = "scan", "scanned"

var deedScanPattern = deedPattern(`scan(ner|ning)?|probe|recon|crawl(er)?|connect(ion|ed)?|http|request|visit|get|head|options|robots\.txt|favicon\.ico`)

func deedPattern(words string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(^|[^a-z0-9])(` + words + `)([^a-z0-9]|$)`)
}

// deedsOf finds the deeds in the names and samples of a source.
func deedsOf(names, samples []string) []string {
	texts := slices.Concat(names, samples)
	did := []string{}
	for _, d := range honeypotDeeds {
		if slices.ContainsFunc(texts, d.pattern.MatchString) {
			did = append(did, d.key)
		}
	}
	if len(did) == 0 && slices.ContainsFunc(texts, deedScanPattern.MatchString) {
		did = append(did, deedScan)
	}
	return did
}

// addHoneypots fills in what the audits read about the honeypots, without the addresses of the person.
func (s *Server) addHoneypots(ctx context.Context, out *HomeResponse, facts []core.Fact) error {
	readings, err := s.cfg.Store.Honeypots(ctx)
	if err != nil || len(readings) == 0 {
		return err
	}
	own, err := s.recordOwnPrefixes(ctx, out.Blocking.Owners)
	if err != nil {
		return err
	}
	out.Honeypots = homeHoneypots(readings, append(own, serverAddresses(facts)...))
	for i := range out.Servers {
		srv := &out.Servers[i]
		srv.Pot = slices.ContainsFunc(out.Honeypots.Servers, func(h HomeHoneypot) bool { return h.ID == srv.ID && !h.Refused })
	}
	return nil
}

// serverAddresses lists the addresses under which the servers reach each other. A private one can also be that of a
// network which hides where an attacker came from.
func serverAddresses(facts []core.Fact) []netip.Prefix {
	var out []netip.Prefix
	add := func(raw any) {
		text, _ := raw.(string)
		if _, address, ok := strings.Cut(text, " "); ok { // the network card stands in front
			text = address
		}
		text, _, _ = strings.Cut(text, "/")
		if a, err := netip.ParseAddr(text); err == nil && !a.IsPrivate() {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, f := range facts {
		switch f.Kind {
		case "host.meta":
			add(f.Data["public_ip"])
		case "host.network":
			add(f.Data["login_address"])
			add(f.Data["address"])
			addresses, _ := f.Data["addresses"].([]any)
			for _, a := range addresses {
				add(a)
			}
		}
	}
	return out
}

// homeHoneypots merges the readings of all servers. The sources that did several different things come first, and of these
// the ones that came most often.
func homeHoneypots(readings []core.HoneypotReading, own []netip.Prefix) *HomeHoneypots {
	out := &HomeHoneypots{Servers: []HomeHoneypot{}, Hours: make([]int, core.HoneypotHours), Did: []HomeHoneypotDeed{}, Sources: []HomeHoneypotSource{}}
	var from, read time.Time
	for _, r := range readings {
		if r.From.After(from) {
			from = r.From
		}
		if r.ReadAt.After(read) {
			read = r.ReadAt
		}
	}
	merged := make(map[string]*core.HoneypotSource)
	servers := make(map[string][]string)
	others := make(map[string]bool)
	clean := make([]core.HoneypotReading, 0, len(readings))
	for _, r := range readings {
		r = withoutOwn(r, own)
		clean = append(clean, r)
		id := escapeUntrustedField(r.Server, 64)
		h := HomeHoneypot{ID: id, Read: formatTimestampUTC(r.ReadAt, time.Time{}), Records: r.Records, Count: r.Sources,
			Hours: append([]int{}, r.Hours...), Cut: r.Cut, Refused: r.Refused, Baits: baitsOf(r)}
		for _, link := range r.Links {
			h.Links = append(h.Links, escapeUntrustedField(link, honeypotSampleSize))
		}
		out.Servers = append(out.Servers, h)
		out.Records += r.Records
		out.Count += max(0, r.Sources-len(r.Attackers)-len(r.Others)) // nobody knows whether these came to other servers, too
		for _, address := range r.Others {
			others[address] = true
		}
		out.Cut = out.Cut || r.Cut
		// Servers can have been read in different hours. What came before the first hour of the chart has no bar.
		late := int(from.Sub(r.From) / time.Hour)
		for i, n := range r.Hours {
			if i -= late; i >= 0 && i < len(out.Hours) {
				out.Hours[i] += n
			}
		}
		for _, a := range r.Attackers {
			servers[a.Address] = append(servers[a.Address], id)
			if known := merged[a.Address]; known != nil {
				join(known, a)
			} else {
				merged[a.Address] = &a
			}
		}
	}
	for address := range merged {
		others[address] = true
	}
	out.Count += len(others)
	out.From, out.Read = formatTimestampUTC(from, time.Time{}), formatTimestampUTC(read, time.Time{})
	did := make(map[string]int)
	all := make([]HomeHoneypotSource, 0, len(merged))
	for address, a := range merged {
		source := homeHoneypotSource(a, servers[address])
		for _, key := range source.Did {
			did[key]++
		}
		all = append(all, source)
	}
	for _, key := range slices.SortedFunc(maps.Keys(did), func(a, b string) int { return cmp.Or(cmp.Compare(did[b], did[a]), cmp.Compare(a, b)) }) {
		out.Did = append(out.Did, HomeHoneypotDeed{Key: key, Sources: did[key]})
	}
	often := func(a, b HomeHoneypotSource) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.IP, b.IP))
	}
	slices.SortFunc(all, often)
	out.busiest = slices.Clone(all[:min(len(all), honeypotBusiest)])
	slices.SortFunc(all, func(a, b HomeHoneypotSource) int {
		return cmp.Or(cmp.Compare(min(len(b.Did), honeypotManyDeeds), min(len(a.Did), honeypotManyDeeds)), often(a, b))
	})
	out.Sources = append(out.Sources, all[:min(len(all), honeypotSources)]...)
	out.More = max(0, out.Count-len(out.Sources))
	out.Keys = homeKeys(clean)
	return out
}

// homeKeys follows the fake keys of all servers. It gets the readings after withoutOwn.
func homeKeys(readings []core.HoneypotReading) *HomeKeys {
	out := &HomeKeys{Uses: []HomeKeyUse{}}
	used := make(map[string]bool)
	uses := make(map[string]*core.HoneypotUse)
	servers, what := make(map[string][]string), make(map[string][]string)
	for _, r := range readings {
		if r.Refused {
			continue
		}
		for _, a := range r.Attackers {
			if slices.ContainsFunc(a.Names, baitKeyPattern.MatchString) {
				used[a.Address] = true
			}
		}
		if r.Keys != nil {
			out.Counted = true
			out.Given += r.Keys.Given
			out.Day += r.Keys.Day
			out.Cut = out.Cut || r.Keys.Cut
		}
		if r.Uses == nil {
			continue
		}
		out.Watched = true
		out.Cut = out.Cut || r.Uses.Cut
		out.Away += max(0, r.Uses.Sources-len(r.Uses.By)) // nobody knows whether these came to other servers, too
		for _, u := range r.Uses.By {
			servers[u.Address] = append(servers[u.Address], escapeUntrustedField(r.Server, 64))
			what[u.Address] = union(what[u.Address], keyUseFor(u.Names, u.Ports))
			known := uses[u.Address]
			if known == nil {
				uses[u.Address] = &u
				continue
			}
			known.Count += u.Count
			if u.First.Before(known.First) {
				known.First = u.First
			}
			if u.Last.After(known.Last) {
				known.Last = u.Last
			}
		}
	}
	if !out.Counted && !out.Watched {
		return nil
	}
	out.Used = len(used)
	out.Away += len(uses)
	for address, u := range uses {
		view := HomeKeyUse{IP: address, Servers: servers[address], Count: u.Count, First: honeypotTime(u.First), Last: honeypotTime(u.Last), For: []string{}}
		for _, k := range honeypotKeyUses {
			if slices.Contains(what[address], k.what) {
				view.For = append(view.For, k.what)
			}
		}
		out.Uses = append(out.Uses, view)
	}
	slices.SortFunc(out.Uses, func(a, b HomeKeyUse) int { return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.IP, b.IP)) })
	out.Uses = out.Uses[:min(len(out.Uses), honeypotSources)]
	out.More = max(0, out.Away-len(out.Uses))
	return out
}

func homeHoneypotSource(a *core.HoneypotSource, servers []string) HomeHoneypotSource {
	view := HomeHoneypotSource{IP: a.Address, Servers: servers, Count: a.Count, Ports: append([]int{}, a.Ports...), Samples: []string{},
		First: formatTimestampUTC(a.First, time.Time{}), Last: formatTimestampUTC(a.Last, time.Time{}), Did: deedsOf(a.Names, a.Samples)}
	samples := a.Samples
	if len(samples) == 0 {
		samples = a.Names
	}
	for _, text := range samples {
		// A chat must not make a link of an address that an attacker wrote.
		text = strings.ReplaceAll(text, "://", "[://]")
		view.Samples = append(view.Samples, escapeUntrustedField(text, honeypotSampleSize))
	}
	return view
}

// withoutOwn takes the addresses of the person out of a reading, without changing the reading itself.
func withoutOwn(r core.HoneypotReading, own []netip.Prefix) core.HoneypotReading {
	r.Hours = slices.Clone(r.Hours)
	attackers := r.Attackers
	r.Attackers = nil
	for _, a := range attackers {
		addr, err := netip.ParseAddr(a.Address)
		if err == nil && !slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			r.Attackers = append(r.Attackers, a)
			continue
		}
		r.Sources = max(0, r.Sources-1)
		r.Records = max(0, r.Records-a.Count)
		for i, n := range a.Hours {
			if i < len(r.Hours) {
				r.Hours[i] = max(0, r.Hours[i]-n)
			}
		}
	}
	r.Others = slices.DeleteFunc(slices.Clone(r.Others), func(address string) bool {
		addr, err := netip.ParseAddr(address)
		mine := err != nil || slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(addr) })
		if mine {
			r.Sources = max(0, r.Sources-1)
		}
		return mine
	})
	if r.Uses != nil {
		u := *r.Uses
		u.By = slices.DeleteFunc(slices.Clone(r.Uses.By), func(b core.HoneypotUse) bool {
			addr, err := netip.ParseAddr(b.Address)
			mine := err != nil || slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(addr) })
			if mine {
				u.Sources = max(0, u.Sources-1)
				u.Records = max(0, u.Records-b.Count)
			}
			return mine
		})
		r.Uses = &u
	}
	return r
}

// join adds what the same address did on another server.
func join(to *core.HoneypotSource, more core.HoneypotSource) {
	to.Count += more.Count
	if more.First.Before(to.First) {
		to.First = more.First
	}
	if more.Last.After(to.Last) {
		to.Last = more.Last
	}
	to.Ports = union(to.Ports, more.Ports)
	slices.Sort(to.Ports)
	to.Names = union(to.Names, more.Names)
	to.Samples = union(to.Samples, more.Samples)
	to.Samples = to.Samples[:min(len(to.Samples), honeypotSamples)]
}

func union[T comparable](a, b []T) []T {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// Summary shortens the honeypots for an AI. It is nil when no server has any.
func (h *HomeHoneypots) Summary() *llm.ChatHoneypots {
	if h == nil {
		return nil
	}
	out := &llm.ChatHoneypots{Servers: []string{}, Read: h.Read, Records: h.Records, Sources: h.Count, Did: []llm.ChatHoneypotDeed{}, Notable: []llm.ChatHoneypotSource{}}
	for _, s := range h.Servers {
		if !s.Refused {
			out.Servers = append(out.Servers, s.ID)
		}
	}
	for _, d := range h.Did {
		out.Did = append(out.Did, llm.ChatHoneypotDeed{What: deedsInWords([]string{d.Key})[0], Sources: d.Sources})
	}
	notable := slices.Clone(h.Sources[:min(len(h.Sources), honeypotNotable)])
	for _, s := range h.busiest {
		if !slices.ContainsFunc(notable, func(x HomeHoneypotSource) bool { return x.IP == s.IP }) {
			notable = append(notable, s)
		}
	}
	slices.SortStableFunc(notable, func(a, b HomeHoneypotSource) int { return cmp.Compare(b.Count, a.Count) })
	for _, s := range notable {
		out.Notable = append(out.Notable, llm.ChatHoneypotSource{Address: s.IP, Servers: s.Servers, Count: s.Count, First: s.First, Last: s.Last,
			Did: deedsInWords(s.Did), Samples: s.Samples})
	}
	if h.Keys != nil {
		k := &llm.ChatHoneypotKeys{Used: h.Keys.Used}
		if h.Keys.Counted {
			given, day := h.Keys.Given, h.Keys.Day
			k.Given, k.GivenDay = &given, &day
		}
		if h.Keys.Watched {
			away := h.Keys.Away
			k.UsedElsewhere = &away
		}
		out.Keys = k
	}
	return out
}

func deedsInWords(keys []string) []string {
	out := []string{}
	for _, d := range honeypotDeeds {
		if slices.Contains(keys, d.key) {
			out = append(out, d.says)
		}
	}
	if slices.Contains(keys, deedScan) {
		out = append(out, deedScanSays)
	}
	return out
}
