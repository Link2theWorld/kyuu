package anomaly

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// LogLine is what a line of a log says about a client.
type LogLine struct {
	At     time.Time
	NoZone bool // the line names no time zone, and At is as if it was in UTC
	IP     string
	Unsure bool // someone else may have sent the request

	// Of an access log.
	Method, Host, Target, UserAgent string
	Status                          int

	// Of an SSH log.
	SSH     bool
	Login   string // password, publickey and others, if the client tried one
	Account string
	In      bool // it got in
	Key     bool // the login needs a key or a ticket, which nobody guesses
	Port    int
	Times   int // how often, for a line about several
}

// FirstLines returns the first parseable line of each log file, so callers can tell how far back logs go.
func (w *LogTailWatcher) FirstLines(ctx context.Context) []LogLine {
	var out []LogLine
	for _, known := range w.files {
		if ctx.Err() != nil {
			break
		}
		if l, ok := w.firstLine(known.path, known.isSSH); ok {
			out = append(out, l)
		}
	}
	return out
}

func (w *LogTailWatcher) firstLine(path string, ssh bool) (LogLine, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return LogLine{}, false
	}
	st := &tailFileState{path: path, isSSH: ssh}
	if !ssh {
		w.learnFormat(st, info, 0)
	}
	f, err := openLog(path, info)
	if err != nil {
		return LogLine{}, false
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReaderSize(io.LimitReader(f, info.Size()), logBuffer)
	for range 64 {
		line, consumed, _, long, err := readBoundedLine(r, maxLogLineBytes, int(info.Size())+1)
		if consumed > 0 && !long {
			if l, ok := st.line(strings.TrimSpace(string(line)), w.clock().UTC()); ok && !l.At.IsZero() {
				return l, true
			}
		}
		if err != nil {
			break
		}
	}
	return LogLine{}, false
}

// Lines reads the logs again from their beginning and calls fn for each line that names a client.
func (w *LogTailWatcher) Lines(ctx context.Context, fn func(LogLine)) error {
	var unread LogErrors
	for _, known := range w.files {
		if err := w.lines(ctx, known.path, known.isSSH, fn); ctx.Err() != nil {
			return ctx.Err()
		} else if err != nil {
			unread = append(unread, LogError{known.path, err})
		}
	}
	if len(unread) > 0 {
		return unread
	}
	return nil
}

func (w *LogTailWatcher) lines(ctx context.Context, path string, ssh bool, fn func(LogLine)) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("anomaly: log path %q is not a regular file", path)
	}
	st := &tailFileState{path: path, isSSH: ssh}
	if !ssh {
		w.learnFormat(st, info, 0)
	}
	f, err := openLog(path, info)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReaderSize(io.LimitReader(f, info.Size()), logBuffer)
	for n := 0; ; n++ {
		if n%1024 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		line, consumed, _, long, err := readBoundedLine(r, maxLogLineBytes, int(info.Size())+1)
		if consumed > 0 && !long {
			if l, ok := st.line(strings.TrimSpace(string(line)), w.clock().UTC()); ok {
				fn(l)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (st *tailFileState) line(text string, now time.Time) (LogLine, bool) {
	if text == "" {
		return LogLine{}, false
	}
	if !st.isSSH {
		e, ok := st.format.parse(text, now)
		target := e.Path
		if e.Query != "" {
			target += "?" + e.Query
		}
		return LogLine{At: e.Timestamp, IP: e.SourceIP, Unsure: e.Unsure, Method: e.Method, Host: e.Host, Target: target, UserAgent: e.UserAgent, Status: e.StatusCode}, ok
	}
	r, ok := parseSSHAuthLogLine(text, now)
	return LogLine{
		At: r.ts, NoZone: noZone(text), IP: r.ip, SSH: true, Login: r.method, Account: r.user,
		In: r.kind == sshKindAccepted, Key: sshKeyMethod(r.method), Port: r.port, Times: r.count,
	}, ok
}

// noZone reports whether the time in front of an SSH line does not say in which zone it is.
func noZone(line string) bool {
	line = reSyslogPRI.ReplaceAllString(line, "")
	return reSyslogPrefix.MatchString(line) || reJournalFull.MatchString(line)
}
