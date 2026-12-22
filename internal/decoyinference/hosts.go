package decoyinference

import (
	"net/netip"
	"sort"
	"strings"
)

const (
	// maxHostNames bounds the host names stored with one capture; the count goes on to maxHostCount.
	maxHostNames = 64
	maxHostCount = 4096
)

// hostTLDs lists the top-level domains accepted for a bare name. Names in a URL are accepted with any
// ending.
var hostTLDs = wordSet(`com net org edu gov mil int biz pro io ai app dev cloud co tv xyz online site top shop
tech club icu vip website press digital agency systems solutions zone academy aero coop jobs mobi museum
travel asia arpa test example invalid local internal lan corp intranet localdomain
ac ad ae af ag al ao aq ar at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cd cf cg ch
ci ck cl cm cn cr cu cv cw cx cy cz de dj dk dm dz ec ee eg er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh
gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu ie il im iq ir it je jo jp ke kg kh ki km kn kp kr kw ky
kz la lb li lk lr ls lt lu lv ly ma mc me mg mh mm mn mo mp mq mr ms mt mu mv mw mx mz na nc ne nf ng ni nl nr
nu nz om pa pe pf pg ph pk pm pn pr pt pw qa re ro ru rw sa sb sc sd se sg si sj sk sl sm sn sr ss st su sv sx
sy sz tc td tg th tj tk tl tm tn tr tt tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw`)

// weakTLDs are also file extensions, attribute names, or common words. A bare name with one of them needs
// three labels, or an @ before it.
var weakTLDs = wordSet(`py sh rs pl md cc so ps ml tf mk am as do gy id in is my no to name info
store live life world today news blog link click fun space host email network services group company center
support global tel post home`)

func wordSet(s string) map[string]bool {
	out := make(map[string]bool)
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

// hostSet collects distinct hosts.
type hostSet struct {
	seen    map[string]bool
	exclude map[string]bool
}

func newHostSet(exclude ...string) *hostSet {
	h := &hostSet{seen: make(map[string]bool), exclude: make(map[string]bool)}
	for _, e := range exclude {
		if e != "" {
			h.exclude[strings.ToLower(e)] = true
		}
	}
	return h
}

func (h *hostSet) add(raw string) {
	host := strings.ToLower(strings.Trim(raw, ".[]"))
	if host == "" || len(host) > 253 || host == "localhost" || h.exclude[host] || len(h.seen) >= maxHostCount {
		return
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			return
		}
		host = addr.Unmap().String()
	}
	h.seen[host] = true
}

// collect adds the hosts named in one string. It reads the string once, run by run of host characters.
func (h *hostSet) collect(s string) {
	if !strings.ContainsAny(s, ".:") {
		return
	}
	for i := 0; i < len(s) && len(h.seen) < maxHostCount; {
		if s[i] == '[' && strings.HasSuffix(s[:i], "://") {
			if end := strings.IndexByte(clip(s[i:], 64), ']'); end > 0 {
				if _, err := netip.ParseAddr(s[i+1 : i+end]); err == nil {
					h.add(s[i+1 : i+end])
				}
			}
		}
		if !isHostByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isHostByte(s[j]) {
			j++
		}
		if j-i <= 254 {
			h.consider(s, i, j)
		}
		i = j
	}
}

// consider decides whether the run s[i:j] names a host.
func (h *hostSet) consider(s string, i, j int) {
	run := strings.Trim(s[i:j], ".")
	var before, after byte
	if i > 0 {
		before = s[i-1]
	}
	if j < len(s) {
		after = s[j]
	}
	if strings.HasSuffix(s[:i], "://") {
		// In scheme://user:password@host the host follows the @.
		rest := clip(s[j:], 256)
		if at := strings.IndexByte(rest, '@'); at >= 0 && !strings.ContainsAny(rest[:at], "/ \t\r\n\"'<>") {
			return
		}
		h.add(run)
		return
	}
	if after == '@' || run == "" {
		return
	}
	if _, err := netip.ParseAddr(run); err == nil && strings.Count(run, ".") == 3 {
		h.add(run)
		return
	}
	if before == '/' || before == '\\' || before == '$' || run[0] == '-' || after == '(' {
		return // part of a path, a variable, an option, or a method call
	}
	dot := strings.LastIndexByte(run, '.')
	if dot <= 0 {
		return
	}
	tld := run[dot+1:]
	lower := strings.ToLower(tld)
	if tld != lower && tld != strings.ToUpper(tld) {
		return // "works.It" is two sentences
	}
	if !hostTLDs[lower] && !weakTLDs[lower] {
		return
	}
	if weakTLDs[lower] && before != '@' && strings.Count(run, ".") < 2 {
		return
	}
	for _, label := range strings.Split(run[:dot], ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return
		}
	}
	h.add(run)
}

func isHostByte(c byte) bool { return isWordByte(c) || c == '.' || c == '-' }

func isWordByte(c byte) bool {
	return isASCIILetter(c) || (c >= '0' && c <= '9') || c == '_'
}

// names returns the hosts in order, at most maxHostNames, and the number of distinct hosts.
func (h *hostSet) names() ([]string, int) {
	out := make([]string, 0, len(h.seen))
	for name := range h.seen {
		out = append(out, SafeText(name, 253, false))
	}
	sort.Strings(out)
	n := len(out)
	if n > maxHostNames {
		out = out[:maxHostNames]
	}
	return out, n
}
