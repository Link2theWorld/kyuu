package anomaly

import (
	"bytes"
	"io"
	"os"
	"time"
)

// AccessLogSample is one parsed access-log request without header values or query string.
type AccessLogSample struct {
	Timestamp time.Time
	SourceIP  string
	Host      string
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
	raw, err := io.ReadAll(io.NewSectionReader(f, start, maxBytes))
	if err != nil {
		return err
	}
	if start > 0 {
		// The first line is usually cut off.
		i := bytes.IndexByte(raw, '\n')
		if i < 0 {
			return nil
		}
		raw = raw[i+1:]
	}
	var format logFormat
	for len(raw) > 0 {
		line := raw
		if i := bytes.IndexByte(raw, '\n'); i >= 0 {
			line, raw = raw[:i], raw[i+1:]
		} else {
			raw = nil
		}
		if len(line) == 0 || len(line) > maxLogLineBytes {
			continue
		}
		if e, ok := format.parse(string(line), fallbackNow); ok && e.SourceIP != "" {
			visit(AccessLogSample{Timestamp: e.Timestamp, SourceIP: e.SourceIP, Host: e.Host, Path: e.Path, UserAgent: e.UserAgent})
		}
	}
	return nil
}
