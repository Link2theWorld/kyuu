package tarpit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"time"
)

const (
	// MaxTraceInput bounds the text one trace reads.
	MaxTraceInput = 8 << 20
	// maxTraceMatches bounds the distinct tracking values one trace returns.
	maxTraceMatches = 2000
	// maxTraceRows bounds the telemetry rows read for one session.
	maxTraceRows = 5000
)

// TrackingMatch is one console tracking value of this deployment found in a text.
type TrackingMatch struct {
	Value   string `json:"value"`
	Session string `json:"session"`
	Record  string `json:"record"`
	Number  int    `json:"number"`
}

// FindTrackingValues returns the distinct console tracking values of the deployment with this seed in text, in
// order of appearance. Case is ignored. It needs no network access and no telemetry.
func FindTrackingValues(seed string, text []byte) []TrackingMatch {
	codec := recordCodec(NewTemplateCatalog(seed))
	seen := make(map[string]bool)
	var out []TrackingMatch
	window := make([]byte, 0, recordTextLen)
	for _, b := range text {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') || b == 'e' || b == 'i' || b == 'o' || b == 'u' {
			window = window[:0]
			continue
		}
		if len(window) == recordTextLen {
			copy(window, window[1:])
			window = window[:recordTextLen-1]
		}
		window = append(window, b)
		if len(window) < recordTextLen {
			continue
		}
		session, kind, index, ok := parseRecordToken(codec, string(window))
		if !ok || seen[string(window)] {
			continue
		}
		value := string(window)
		seen[value] = true
		out = append(out, TrackingMatch{Value: value, Session: fmt.Sprintf("%08x", session), Record: recordKindNames[kind], Number: index + 1})
		window = window[:0]
		if len(out) >= maxTraceMatches {
			break
		}
	}
	return out
}

// ConsoleSessionActivity summarizes the telemetry of one console session.
type ConsoleSessionActivity struct {
	Session   string    `json:"session"`
	SignedIn  time.Time `json:"signed_in,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	SourceIPs []string  `json:"source_ips"`
	User      string    `json:"user_fingerprint,omitempty"`
	Requests  int       `json:"requests"`
	Reads     []string  `json:"reads"`
}

// ReadConsoleSession reads the telemetry rows of one console session from a read-only database snapshot.
// Requests is 0 when the rows have expired or were never recorded.
func ReadConsoleSession(ctx context.Context, dbPath, session string) (ConsoleSessionActivity, error) {
	act := ConsoleSessionActivity{Session: session, SourceIPs: []string{}, Reads: []string{}}
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return act, err
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return act, err
	}
	defer func() { _ = db.Close() }()

	// The pattern matches an unescaped JSON key. The same text inside a client header value has escaped quotes.
	rows, err := db.QueryContext(ctx, `SELECT recorded_at, source_ip, headers_json, signals_json FROM tarpit_telemetry
WHERE headers_json LIKE ? ORDER BY recorded_at ASC, id ASC LIMIT ?`, `%"`+consoleSessionKey+`":"`+session+`"%`, maxTraceRows)
	if err != nil {
		return act, fmt.Errorf("tarpit: read telemetry: %w", err)
	}
	defer func() { _ = rows.Close() }()
	sources, reads := make(map[string]bool), make(map[string]bool)
	for rows.Next() {
		var at, source, headersJSON, signalsJSON string
		if err := rows.Scan(&at, &source, &headersJSON, &signalsJSON); err != nil {
			return act, err
		}
		var headers map[string]string
		var signals []string
		if json.Unmarshal([]byte(headersJSON), &headers) != nil || headers[consoleSessionKey] != session {
			continue
		}
		_ = json.Unmarshal([]byte(signalsJSON), &signals)
		when, err := time.Parse(tarpitTimeLayout, at)
		if err != nil {
			return act, err
		}
		act.Requests++
		act.LastSeen = when
		if !sources[source] {
			sources[source] = true
			act.SourceIPs = append(act.SourceIPs, source)
		}
		if act.User == "" {
			act.User = headers[consoleUserKey]
		}
		for _, sig := range signals {
			if sig == SignalConsoleLogin && act.SignedIn.IsZero() {
				act.SignedIn = when
			}
		}
		if read := headers[consoleReadKey]; read != "" && !reads[read] {
			reads[read] = true
			act.Reads = append(act.Reads, read)
		}
	}
	sort.Strings(act.SourceIPs)
	return act, rows.Err()
}
