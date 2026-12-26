package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// MaxStreamSubscribers caps concurrent SSE browser streams so slow clients cannot exhaust resources.
	MaxStreamSubscribers = 32
	// StreamClientBufferSize caps queued events per SSE subscriber before non-blocking drop-oldest.
	StreamClientBufferSize = 64
	// StreamHistoryCapacity retains recent sanitized events for instant replay on connect or polling fallback.
	StreamHistoryCapacity = 100
	defaultStreamBeat     = 25 * time.Second
)

// StreamEvent is a sanitized telemetry event pushed over GET /api/v1/stream (SSE) and included in DefenseResponse.
type StreamEvent struct {
	ID        string         `json:"id"`
	Seq       uint64         `json:"seq"`
	Kind      string         `json:"kind"` // "connected" | "intrusion" | "anomaly_wake" | "enforcement_update" | "mission_progress" | "audit_complete" | "chat" | "chat_text" | "info"
	Timestamp string         `json:"timestamp"`
	Target    string         `json:"target,omitempty"`
	Severity  string         `json:"severity,omitempty"`
	Summary   string         `json:"summary"`
	Data      map[string]any `json:"data,omitempty"`
}

// EventBus is a bounded, non-blocking fan-out hub for SSE subscribers.
type EventBus struct {
	mu        sync.Mutex
	seq       uint64
	nextSubID uint64
	maxSubs   int
	heartbeat time.Duration
	nowFn     func() time.Time
	history   []StreamEvent
	subs      map[uint64]chan StreamEvent
}

// NewEventBus creates a bounded SSE event hub.
func NewEventBus(nowFn func() time.Time) *EventBus {
	return &EventBus{
		maxSubs:   MaxStreamSubscribers,
		heartbeat: defaultStreamBeat,
		nowFn:     nowFn,
		history:   make([]StreamEvent, 0, 32),
		subs:      make(map[uint64]chan StreamEvent),
	}
}

func (b *EventBus) now() time.Time {
	if b != nil && b.nowFn != nil {
		if t := b.nowFn(); !t.IsZero() {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

// StreamChatText is the kind of an event with what the AI has written of an answer so far. Nobody needs it later: it is
// not kept, and the finished answer comes with the conversation.
const StreamChatText = "chat_text"

// Publish sanitizes ev, stores it in the bounded ring buffer, and fans it out non-blockingly.
func (b *EventBus) Publish(ev StreamEvent) StreamEvent {
	if b == nil {
		return ev
	}
	sanitized := sanitizeStreamEvent(ev, b.now())

	b.mu.Lock()
	if sanitized.Kind == StreamChatText {
		b.sendLocked(sanitized)
		b.mu.Unlock()
		return sanitized
	}
	b.seq++
	sanitized.Seq = b.seq
	if sanitized.ID == "" {
		sanitized.ID = fmt.Sprintf("ev-%d", sanitized.Seq)
	}
	if len(b.history) >= StreamHistoryCapacity {
		copy(b.history, b.history[1:])
		b.history[len(b.history)-1] = sanitized
	} else {
		b.history = append(b.history, sanitized)
	}
	b.sendLocked(sanitized)
	b.mu.Unlock()
	return sanitized
}

func (b *EventBus) sendLocked(ev StreamEvent) {
	for _, ch := range b.subs {
		if ev.Kind == StreamChatText {
			// Live text is replaceable; leave half the buffer free for real events.
			if len(ch) < cap(ch)/2 {
				select {
				case ch <- ev:
				default:
				}
			}
			continue
		}
		select {
		case ch <- ev:
		default:
			// Drop oldest queued event for slow subscriber, then enqueue latest non-blockingly.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// Recent returns up to limit recent events in chronological order (oldest first).
func (b *EventBus) Recent(limit int) []StreamEvent {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(b.history)
	if n == 0 {
		return []StreamEvent{}
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]StreamEvent, limit)
	copy(out, b.history[n-limit:])
	return out
}

// RecentSince returns retained events with Seq > since in chronological order.
func (b *EventBus) RecentSince(since uint64, limit int) []StreamEvent {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []StreamEvent
	for _, ev := range b.history {
		if ev.Seq > since {
			out = append(out, ev)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	if out == nil {
		return []StreamEvent{}
	}
	return out
}

// Subscribe registers a new subscriber channel if under MaxStreamSubscribers.
func (b *EventBus) Subscribe() (uint64, <-chan StreamEvent, bool) {
	if b == nil {
		return 0, nil, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.subs) >= b.maxSubs {
		return 0, nil, false
	}
	b.nextSubID++
	id := b.nextSubID
	ch := make(chan StreamEvent, StreamClientBufferSize)
	b.subs[id] = ch
	return id, ch, true
}

// Unsubscribe removes subscriber id from future fan-out deliveries.
func (b *EventBus) Unsubscribe(id uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	delete(b.subs, id)
	b.mu.Unlock()
}

// SubscriberCount returns the number of active SSE subscribers.
func (b *EventBus) SubscriberCount() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

func sanitizeStreamEvent(ev StreamEvent, now time.Time) StreamEvent {
	kind := sanitizeEventKind(ev.Kind)
	ts := strings.TrimSpace(ev.Timestamp)
	if ts == "" {
		ts = now.UTC().Format(time.RFC3339)
	}
	out := StreamEvent{
		ID:        escapeUntrustedField(ev.ID, 64),
		Seq:       ev.Seq,
		Kind:      kind,
		Timestamp: escapeUntrustedField(ts, 40),
		Target:    escapeUntrustedField(ev.Target, 96),
		Severity:  sanitizeEventSeverity(ev.Severity),
		Summary:   cleanSafeProse(ev.Summary),
	}
	if out.Summary == "" {
		out.Summary = kind
	}
	if len(ev.Data) > 0 {
		sanitized := core.SanitizeEvidence(ev.Data)
		cleaned := make(map[string]any, len(sanitized))
		for k, v := range sanitized {
			safeKey := escapeUntrustedField(k, 48)
			if safeKey == "" {
				continue
			}
			switch tv := v.(type) {
			case string:
				if kind == StreamChatText && safeKey == "text" {
					cleaned[safeKey] = CleanChatText(defangEmbeddedURLs(tv))
				} else {
					cleaned[safeKey] = escapeUntrustedField(defangEmbeddedURLs(tv), 200)
				}
			default:
				cleaned[safeKey] = tv
			}
		}
		if len(cleaned) > 0 {
			out.Data = cleaned
		}
	}
	return out
}

func sanitizeEventKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "connected", "intrusion", "anomaly_wake", "enforcement_update", "mission_progress", "audit_complete", "chat", StreamChatText, "info":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "info"
	}
}

func sanitizeEventSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case string(core.RiskIntrusion):
		return string(core.RiskIntrusion)
	case string(core.RiskCritical):
		return string(core.RiskCritical)
	case string(core.RiskHigh):
		return string(core.RiskHigh)
	case string(core.RiskMedium):
		return string(core.RiskMedium)
	case string(core.RiskLow):
		return string(core.RiskLow)
	case string(core.RiskPass):
		return string(core.RiskPass)
	case string(core.RiskRecon):
		return string(core.RiskRecon)
	default:
		return ""
	}
}

// PublishEvent pushes a sanitized event to connected SSE Web Console subscribers.
func (s *Server) PublishEvent(ev StreamEvent) StreamEvent {
	if s == nil || s.stream == nil {
		return ev
	}
	return s.stream.Publish(ev)
}

// CloseStreams ends the connections that open pages keep for news. The pages connect again by themselves.
func (s *Server) CloseStreams() {
	s.closeOnce.Do(func() { close(s.closing) })
}

func (s *Server) handleAPIStream(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/stream" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.writeJSONError(w, http.StatusInternalServerError, "Streaming unsupported")
		return
	}

	subID, ch, subscribed := s.stream.Subscribe()
	if !subscribed {
		s.writeJSONError(w, http.StatusServiceUnavailable, "Live stream subscriber limit reached")
		return
	}
	defer s.stream.Unsubscribe(subID)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeSSE := func(ev StreamEvent) bool {
		payload, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if ev.Seq > 0 {
			if _, err := fmt.Fprintf(w, "id: %d\n", ev.Seq); err != nil {
				return false
			}
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Kind, payload); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	connected := sanitizeStreamEvent(StreamEvent{
		Kind:      "connected",
		Timestamp: s.now().UTC().Format(time.RFC3339),
		Summary:   s.bundle.msg(KeyStreamConnected),
		Data: map[string]any{
			"interactive": s.interactiveEnabled(),
		},
	}, s.now())
	if !writeSSE(connected) {
		return
	}

	var sinceSeq uint64
	if rawSince := strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("since"), r.Header.Get("Last-Event-ID"))); rawSince != "" {
		if parsed, err := strconv.ParseUint(rawSince, 10, 64); err == nil {
			sinceSeq = parsed
		}
	}
	var backlog []StreamEvent
	if sinceSeq > 0 {
		backlog = s.stream.RecentSince(sinceSeq, 25)
	} else {
		backlog = s.stream.Recent(20)
	}
	for _, ev := range backlog {
		if !writeSSE(ev) {
			return
		}
	}

	beatDur := s.stream.heartbeat
	if beatDur <= 0 {
		beatDur = defaultStreamBeat
	}
	ticker := time.NewTicker(beatDur)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closing:
			return
		case ev := <-ch:
			if !writeSSE(ev) {
				return
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
