package anomaly

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

// AccessLogSample is one parsed access-log request without header values or query string.
type AccessLogSample struct {
	Timestamp time.Time
	SourceIP  string
	Host      string
	Method    string
	Path      string
	UserAgent string
}

// ReadAccessLogTail parses at most maxBytes from the end of an access log and calls visit for each request. It
// opens the file read-only and keeps no position. Lines that are too long or do not parse are skipped.
func ReadAccessLogTail(path string, maxBytes int64, fallbackNow time.Time, visit func(AccessLogSample)) error {
	// Checked before opening, because opening a FIFO blocks until a writer appears.
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return &os.PathError{Op: "read", Path: path, Err: os.ErrInvalid}
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	start := info.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	lines := bufio.NewReaderSize(io.NewSectionReader(f, start, maxBytes), maxLogLineBytes+2)
	var format logFormat
	for skip := start > 0; ; { // the first line is usually cut off
		line, err := lines.ReadSlice('\n')
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
		if whole := !errors.Is(err, bufio.ErrBufferFull); skip || !whole {
			skip = !whole // up to the end of the line
		} else if text := strings.TrimSuffix(string(line), "\n"); text != "" && len(text) <= maxLogLineBytes {
			if e, ok := format.parse(text, fallbackNow); ok && e.SourceIP != "" {
				visit(AccessLogSample{Timestamp: e.Timestamp, SourceIP: e.SourceIP, Host: e.Host, Method: e.Method, Path: e.Path, UserAgent: e.UserAgent})
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}
