package anomaly

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Kinds of sshd log line the watcher keeps.
const (
	sshKindAccepted     = "accepted"
	sshKindInvalidUser  = "invalid_user"
	sshKindFailedAuth   = "failed_auth"
	sshKindPreauthClose = "preauth_close"
	sshKindBannerErr    = "banner_err"
)

// maxSSHRepeatCount caps the N of "message repeated N times" so one line cannot claim an unbounded run.
const maxSSHRepeatCount = 64

// Message formats, from openssh-portable auth.c and packet.c:
//
//	auth_log:              "<Accepted|Failed> <method>[/<submethod>] for [invalid user ]<user> from <ip> port <n> ssh2[: <key info>]"
//	getpwnamallow:         "Invalid user <user> from <ip> port <n>"
//	sshpkt_vfatal:         "Connection closed by|reset by|Disconnected from [authenticating|invalid user <user> ]<ip> port <n>"
//	ssh_packet_read_poll2: "Received disconnect from <ip> port <n>:<reason>: <text sent by the peer>"
//
// The peer chooses the user name, the disconnect text, the identification string and the key ID of an
// offered certificate, and all of them may contain text that looks like another sshd message. Every pattern
// is therefore anchored to the start of the message, and the address is taken from the end of the user name,
// where sshd writes it.
var (
	// reSSHHeader accepts up to five header fields (timestamp, host) before the program tag. A field that ends
	// in a colon is the tag of another program, so its text cannot pose as an sshd line.
	reSSHHeader = regexp.MustCompile(`^(?:<\d{1,3}>)?(?:(\S*[^\s:])\s+){0,5}sshd(?:-session|-auth)?(?:\.pam)?(?:\[\d+\])?:\s+(.*)$`)
	// reSSHHeader5424 is the RFC 5424 form, which has no colon after the tag.
	reSSHHeader5424 = regexp.MustCompile(`^<\d{1,3}>1 (\S+) (\S+) sshd(?:-session|-auth)?(?:\.pam)? \S+ \S+ (?:-|(?:\[[^\]]*\])+) (?:\x{FEFF})?(.*)$`)
	reSSHIdentifier = regexp.MustCompile(`^sshd(?:-session|-auth)?(?:\.pam)?$`)

	reSSHRepeated     = regexp.MustCompile(`^message repeated (\d{1,9}) times: \[ ?(.*)\]$`)
	reSSHAuthResult   = regexp.MustCompile(`^(Accepted|Failed) ([a-z0-9-]+)(/[A-Za-z0-9._-]+)? for (.*)$`)
	reSSHAuthSource   = regexp.MustCompile(` from (\S+) port (\d{1,5}) ssh2`)
	reSSHPlainKeyInfo = regexp.MustCompile(`^: \S+ (?:SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-f:]+|\(null\))$`)
	reSSHInvalidUser  = regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port (\d{1,5}))?(?: \[preauth\])?$`)
	reSSHPreauthClose = regexp.MustCompile(`^(?:Connection closed by|Disconnected from) (authenticating|invalid) user (.*) (\S+) port (\d{1,5}) \[preauth\]$`)
	reSSHReset        = regexp.MustCompile(`^Connection reset by (?:(authenticating|invalid) user (.*) )?(\S+) port (\d{1,5})(?: \[preauth\])?$`)
	reSSHNoIdent      = regexp.MustCompile(`^Did not receive identification string from (\S+)(?: port (\d{1,5}))?$`)
	reSSHBannerErr    = regexp.MustCompile(`^banner exchange: Connection from (\S+) port (\d{1,5})(?::.*)?$`)

	reSyslogPrefix  = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)\s+`)
	reJournalFull   = regexp.MustCompile(`^[A-Z][a-z]{2} (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})?) `)
	reJournalUnix   = regexp.MustCompile(`^(\d{9,11})(?:\.\d{1,9})? `)
	reSyslogPRI     = regexp.MustCompile(`^<\d{1,3}>`)
	sshTimeISOBasic = "2006-01-02T15:04:05Z0700"
)

// sshAuthRecord is one parsed sshd line. user exists only while the line is processed: the source window
// stores a salted digest instead, except for an accepted account.
type sshAuthRecord struct {
	ts      time.Time
	ip      string
	port    int
	kind    string
	method  string
	user    string
	unknown bool   // the server has no such user, or lets nobody sign in as one
	host    string // the computer that logged it, or any other field in front of the program tag
	count   int    // 1, or N for "message repeated N times"
}

// parseSSHAuthLogLine parses one OpenSSH line in syslog, RFC 3339, RFC 5424 or journald (short*, json) form.
func parseSSHAuthLogLine(line string, fallbackNow time.Time) (sshAuthRecord, bool) {
	if !strings.Contains(line, "sshd") {
		return sshAuthRecord{}, false
	}
	var (
		msg, host string
		ts        time.Time
	)
	switch {
	case strings.HasPrefix(line, "{"):
		var ok bool
		if msg, host, ts, ok = parseSSHJournalJSON(line, fallbackNow); !ok {
			return sshAuthRecord{}, false
		}
	default:
		if m := reSSHHeader.FindStringSubmatch(line); m != nil {
			host, msg = m[1], m[2]
			ts = parseSSHTimestamp(line, fallbackNow)
		} else if m := reSSHHeader5424.FindStringSubmatch(line); m != nil {
			host, msg = m[2], m[3]
			ts = parseSSHTimestamp(m[1]+" ", fallbackNow)
		} else {
			return sshAuthRecord{}, false
		}
	}

	rec, ok := parseSSHMessage(msg)
	if !ok {
		return sshAuthRecord{}, false
	}
	rec.ts, rec.host = ts, host
	return rec, true
}

func parseSSHJournalJSON(line string, fallbackNow time.Time) (msg, host string, ts time.Time, ok bool) {
	var entry struct {
		Message    any    `json:"MESSAGE"` // journald writes an array of bytes for non-UTF-8 text; sshd escapes it first
		Identifier string `json:"SYSLOG_IDENTIFIER"`
		Hostname   string `json:"_HOSTNAME"`
		Realtime   string `json:"__REALTIME_TIMESTAMP"`
		// journald sets these itself. Any program can call itself sshd.
		UID     *string `json:"_UID"`
		Command *string `json:"_COMM"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return "", "", time.Time{}, false
	}
	msg, ok = entry.Message.(string)
	if !ok || !reSSHIdentifier.MatchString(entry.Identifier) ||
		entry.UID != nil && *entry.UID != "0" || entry.Command != nil && !strings.HasPrefix(*entry.Command, "sshd") {
		return "", "", time.Time{}, false
	}
	ts = fallbackNow
	if us, err := strconv.ParseInt(entry.Realtime, 10, 64); err == nil && us > 0 {
		ts = time.UnixMicro(us).UTC()
	}
	return strings.TrimSpace(msg), entry.Hostname, ts, true
}

// parseSSHTimestamp reads the leading timestamp of line. Classic syslog and journald "short" and "short-full"
// carry no usable zone and are read as UTC.
func parseSSHTimestamp(line string, fallbackNow time.Time) time.Time {
	line = reSyslogPRI.ReplaceAllString(line, "")
	if sp := strings.IndexByte(line, ' '); sp > 10 {
		for _, layout := range []string{time.RFC3339Nano, sshTimeISOBasic} {
			if parsed, err := time.Parse(layout, line[:sp]); err == nil {
				return parsed.UTC()
			}
		}
	}
	if m := reSyslogPrefix.FindStringSubmatch(line); m != nil {
		if parsed, err := time.Parse("Jan 2 15:04:05", m[1]); err == nil {
			// The line omits the year. It is the last one that does not put the line in the future. In a zone east of UTC
			// the new year begins while it is still December here.
			for year := fallbackNow.Year() + 1; ; year-- {
				ts := time.Date(year, parsed.Month(), parsed.Day(), parsed.Hour(), parsed.Minute(), parsed.Second(), parsed.Nanosecond(), time.UTC)
				if !ts.After(fallbackNow.Add(24 * time.Hour)) {
					return ts
				}
			}
		}
	}
	if m := reJournalFull.FindStringSubmatch(line); m != nil {
		if parsed, err := time.Parse("2006-01-02 15:04:05", m[1]); err == nil {
			return parsed.UTC()
		}
	}
	if m := reJournalUnix.FindStringSubmatch(line); m != nil {
		if sec, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			return time.Unix(sec, 0).UTC()
		}
	}
	return fallbackNow
}

func parseSSHMessage(msg string) (sshAuthRecord, bool) {
	rec := sshAuthRecord{count: 1}
	if m := reSSHRepeated.FindStringSubmatch(msg); m != nil {
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 1 {
			n = 1
		}
		rec.count = minInt(n, maxSSHRepeatCount)
		msg = strings.TrimSpace(m[2])
	}
	msg = strings.TrimPrefix(strings.TrimPrefix(msg, "error: "), "fatal: ")

	var rawIP, rawPort string
	if m := reSSHAuthResult.FindStringSubmatch(msg); m != nil {
		rec.method = m[2] + m[3]
		rec.kind = sshKindFailedAuth
		if m[1] == "Accepted" {
			rec.kind = sshKindAccepted
		} else if m[2] == "none" {
			// Clients open with method "none" to learn which methods the server offers. It is not a guess.
			return sshAuthRecord{}, false
		}
		var ok bool
		if rec.user, rawIP, rawPort, rec.unknown, ok = splitSSHAuthTarget(m[4], sshKeyMethod(rec.method)); !ok {
			return sshAuthRecord{}, false
		}
	} else if m := reSSHInvalidUser.FindStringSubmatch(msg); m != nil {
		rec.kind, rec.unknown, rec.user, rawIP, rawPort = sshKindInvalidUser, true, m[1], m[2], m[3]
	} else if m := reSSHPreauthClose.FindStringSubmatch(msg); m != nil {
		rec.kind, rec.unknown, rec.user, rawIP, rawPort = sshKindPreauthClose, m[1] == "invalid", m[2], m[3], m[4]
	} else if m := reSSHReset.FindStringSubmatch(msg); m != nil {
		rec.kind, rec.unknown, rec.user, rawIP, rawPort = sshKindBannerErr, m[1] == "invalid", m[2], m[3], m[4]
	} else if m := reSSHNoIdent.FindStringSubmatch(msg); m != nil {
		rec.kind, rawIP, rawPort = sshKindBannerErr, m[1], m[2]
	} else if m := reSSHBannerErr.FindStringSubmatch(msg); m != nil {
		rec.kind, rawIP, rawPort = sshKindBannerErr, m[1], m[2]
	} else {
		return sshAuthRecord{}, false
	}

	if rec.ip = normalizeSourceIP(stripHostPort(rawIP)); rec.ip == "" {
		return sshAuthRecord{}, false
	}
	rec.port, _ = strconv.Atoi(rawPort)
	return rec, true
}

// splitSSHAuthTarget separates "[invalid user ]<user> from <ip> port <n> ssh2[: <key info>]".
//
// A user name may contain " from 203.0.113.9 port 22 ssh2", so the last address wins when the text after it is
// empty or a plain key fingerprint: neither can hold peer text. A certificate line ends with the key ID chosen
// by the peer, which may hold a second address. If the account exists on the host its name is not free text and
// the first address is the real one. If it does not exist the line reads two ways and is dropped; sshd logs
// "Invalid user" for the same connection, and that line is unambiguous.
func splitSSHAuthTarget(rest string, keyMethod bool) (user, ip, port string, unknown, ok bool) {
	rest, unknown = strings.CutPrefix(rest, "invalid user ")
	type candidate struct{ user, ip, port, tail string }
	var cands []candidate
	for _, loc := range reSSHAuthSource.FindAllStringSubmatchIndex(rest, -1) {
		tail := rest[loc[1]:]
		if tail != "" && !strings.HasPrefix(tail, ": ") {
			continue
		}
		cands = append(cands, candidate{rest[:loc[0]], rest[loc[2]:loc[3]], rest[loc[4]:loc[5]], tail})
	}
	if len(cands) == 0 {
		return "", "", "", unknown, false
	}
	pick := cands[len(cands)-1]
	if len(cands) > 1 && pick.tail != "" && (!keyMethod || !reSSHPlainKeyInfo.MatchString(pick.tail)) {
		if unknown {
			return "", "", "", unknown, false
		}
		pick = cands[0]
	}
	return pick.user, pick.ip, pick.port, unknown, true
}

// sshKeyMethod reports whether method proves possession of a key or ticket, which repeated tries cannot guess.
func sshKeyMethod(method string) bool {
	name, _, _ := strings.Cut(method, "/")
	switch name {
	case "publickey", "hostbased", "gssapi-with-mic", "gssapi-keyex":
		return true
	}
	return false
}
