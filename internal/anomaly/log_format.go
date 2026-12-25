package anomaly

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

const (
	// enoughLines of one kind, and none of another, show that all lines of a log are of that kind.
	enoughLines = 500
	// recentLines is for how many more lines one of another kind counts.
	recentLines = 10000
	// unknownLines without a request that KYUU can read are enough to say that it does not know the log.
	unknownLines = 20
)

// ErrLogFormat is the cause of a LogError when no line of the log could be read as a request from an address.
var ErrLogFormat = errors.New("anomaly: no line has a request and the address that it came from")

var (
	// Common / Combined log format: <who> [<time>] "<method> <uri> <proto>" <status> <size> ["<ref>" "<ua>"]
	reCLFLine = regexp.MustCompile(`^(.*?)\s\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+[^"]*)?"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?(.*)$`)
	// reCLFOther is a line of the same log about something that is no request.
	reCLFOther = regexp.MustCompile(`^(.*?)\s\[\d+/\w+/\d+:[^\]]+\]\s+"[^"]*"\s+\d{3}\s`)
	reKVHost   = regexp.MustCompile(`(?:^|\s)host=([^\s"]+)`)
	reKVCT     = regexp.MustCompile(`(?:^|\s)(?:ct|content_type)="?([^"\s;]+)`)
	// The packages of nginx.org add "$http_x_forwarded_for" to the combined format.
	reForwarded = regexp.MustCompile(`^\s+"([0-9a-fA-F.:, ]+)"`)
)

// lineKind says what a line of an access log begins with. Lines that can be read in more than one way have none.
type lineKind int

const (
	clientFirst   lineKind = iota // the client
	headerFirst                   // the header in which a proxy names the client, with several addresses or none
	siteFirst                     // the site, and then the client
	headerAndPeer                 // the header with several addresses, and then the one that the request came from
	lineKinds
)

// logFormat knows how to read the lines of one access log. Most begin with the client. Others put the site before it, or what
// a proxy says about it. A client can send any name of a site, any user, and any header for the proxy to add to, so whoever
// knows the log can write another address into it. Which address the client did not write follows from the lines before.
type logFormat struct {
	lines int
	last  [lineKinds]int // the number of the last line of each kind
	kind  lineKind       // of the last line that had one
	inRow int            // lines of that kind

	requests, others int // lines that could be read, and those that could not
}

func (f *logFormat) note(kind lineKind) {
	if kind != f.kind {
		f.kind, f.inRow = kind, 0
	}
	f.inRow++
	f.last[kind] = f.lines
}

func (f *logFormat) seen(kind lineKind) bool {
	return f.last[kind] > 0 && f.lines-f.last[kind] < recentLines
}

// always reports that lines of this log are of one kind, whatever a client writes into them.
func (f *logFormat) always(kind lineKind) bool {
	for other := range lineKinds {
		if other != kind && f.seen(other) {
			return false
		}
	}
	return f.kind == kind && f.inRow >= enoughLines
}

// sender is who sent a request.
type sender struct {
	ip     string
	host   string // the site, if the line begins with it
	user   bool   // the client named one
	unsure bool   // someone else may have sent the request
}

func (f *logFormat) parse(line string, fallbackNow time.Time) (parsedAccessLog, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return parsedAccessLog{}, false
	}
	var entry parsedAccessLog
	var ok bool
	if strings.HasPrefix(line, "{") {
		entry, ok = parseJSONAccessLogLine(line, fallbackNow)
	} else {
		entry, ok = f.parseCLF(line, fallbackNow)
	}
	if ok {
		f.requests++
	} else {
		f.others++
	}
	return entry, ok
}

// unknown reports that at least min lines were read and none of them was a request from an address.
func (f *logFormat) unknown(min int) bool { return f.requests == 0 && f.others >= min }

func (f *logFormat) parseCLF(line string, fallbackNow time.Time) (parsedAccessLog, bool) {
	f.lines++
	m := reCLFLine.FindStringSubmatch(line)
	if m == nil {
		if m = reCLFOther.FindStringSubmatch(line); m != nil {
			if from, ok := f.sender(m[1], http.StatusBadRequest); ok && from.ip != "" {
				f.requests++ // a log that KYUU can read, although it has no use for this line
			}
		}
		return parsedAccessLog{}, false
	}
	status, _ := strconv.Atoi(m[5])
	from, ok := f.sender(m[1], status)
	if !ok || from.ip == "" {
		return parsedAccessLog{}, false
	}
	ts := fallbackNow
	for _, layout := range []string{"02/Jan/2006:15:04:05 -0700", time.RFC3339} {
		if parsed, err := time.Parse(layout, m[2]); err == nil {
			ts = parsed.UTC()
			break
		}
	}
	size, _ := strconv.Atoi(m[6]) // "-" without an answer
	path, query := splitPathQuery(m[4])
	ua, extra := m[8], m[9]
	host := from.host
	if hm := reKVHost.FindStringSubmatch(extra); len(hm) >= 2 {
		host = hm[1]
	}
	ct := ""
	if cm := reKVCT.FindStringSubmatch(extra); len(cm) >= 2 {
		ct = cm[1]
	}
	forwarded := ""
	if fm := reForwarded.FindStringSubmatch(extra); len(fm) >= 2 {
		forwarded = forwardedFor(fm[1])
	}
	return parsedAccessLog{
		Timestamp:     ts,
		SourceIP:      from.ip,
		Unsure:        from.unsure,
		HasUser:       from.user,
		Host:          host,
		Method:        m[3],
		Path:          path,
		Query:         query,
		StatusCode:    status,
		ResponseBytes: size,
		UserAgent:     ua,
		Forwarded:     forwarded,
		ContentType:   ct,
		Markers: tarpit.InspectRequest(tarpit.RequestInspection{
			RawTarget: m[4],
			Host:      host,
			Header:    http.Header{"Referer": {m[7]}, "User-Agent": {ua}},
		}),
	}, true
}

// sender reads what a line has before its time: a column or two, which end with the client, and then the names that it gave, of
// which some logs with two columns have only one. It returns false for what no access log has there, and no address if the line
// has none.
func (f *logFormat) sender(head string, status int) (sender, bool) {
	fields := strings.FieldsFunc(head, func(r rune) bool { return r == ' ' || r == '\t' })
	n := 0
	for n < len(fields) && strings.HasSuffix(fields[n], ",") {
		n++
	}
	if n++; n >= len(fields) {
		return sender{}, false
	}
	column, rest := strings.Join(fields[:n], ""), fields[n:]
	peer := ""
	if !strings.HasSuffix(rest[0], ",") {
		peer = normalizeSourceIP(stripHostPort(rest[0]))
	}
	names := rest
	if peer != "" {
		names = rest[1:]
	}
	if strings.HasSuffix(head, " ") && len(names) == 1 {
		names = append(names, " ") // a user can be called that
	}
	if len(names) == 0 || len(names) == 1 && peer == "" {
		return sender{}, false
	}
	user := names[min(1, len(names)-1):]
	s := sender{user: len(user) > 1 || user[0] != "-" && user[0] != `""`}
	// With an address among them, the words of a name may be the end of a line that the client began.
	forged := len(user) > 1 && slices.ContainsFunc(user, func(word string) bool { return word == "-" || addressIn(word) })
	invalid := status == http.StatusBadRequest // as a site or a header with spaces in it is
	learn := func(kind lineKind, clear bool) {
		if clear && !forged && !invalid {
			f.note(kind)
		}
	}

	named, one := lastClient(column), !strings.Contains(column, ",")
	switch {
	case f.always(clientFirst) && one && named != "":
		f.note(clientFirst)
		s.ip = named
	case f.always(siteFirst) && peer != "" && !invalid:
		f.note(siteFirst)
		s.ip, s.host = peer, siteName(column)
	case forged && invalid:
	case peer == "" && one && named == "" && column != "-":
		return sender{}, false
	case peer == "":
		learn(clientFirst, one && named != "")
		learn(headerFirst, !one || named == "")
		s.ip, s.unsure = named, forged || f.seen(headerFirst)
	case one && (named == "" || f.seen(siteFirst) && !f.seen(headerAndPeer)): // some ask for a site by its address
		learn(siteFirst, named == "" && column != "-")
		s.ip, s.host, s.unsure = peer, siteName(column), forged || f.seen(clientFirst) || f.seen(headerFirst)
	default:
		learn(headerAndPeer, !one)
		s.ip, s.unsure = named, true
	}
	return s, true
}

// lastClient returns the last address of a header that is not one of a proxy. A proxy adds the address that it saw at the end.
func lastClient(header string) string {
	last := ""
	for _, entry := range slices.Backward(strings.Split(header, ",")) {
		ip := normalizeSourceIP(stripHostPort(entry))
		if ip == "" {
			break
		}
		last = ip
		if !sharedSource(ip) {
			break
		}
	}
	return last
}

func addressIn(word string) bool {
	return slices.ContainsFunc(strings.Split(word, ","), func(part string) bool { return normalizeSourceIP(stripHostPort(part)) != "" })
}

// siteName returns the site that a line begins with. Nginx logs an underscore for a server that answers to any name.
func siteName(column string) string {
	if column == "-" || column == "_" {
		return ""
	}
	return stripHostPort(column)
}
