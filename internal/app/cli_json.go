package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// Stable, agent-readable CLI exit codes (backwards-compatible with existing `kyuu ci` exit 1 on gate fail).
const (
	ExitOK               = 0
	ExitRuntimeError     = 1
	ExitUsageError       = 2
	ExitApprovalRequired = 3
	ExitFindingsDetected = 4
)

// CLIErrorDetail is the machine-readable error payload emitted on stderr when --json is enabled.
type CLIErrorDetail struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	ExitCode int    `json:"exit_code"`
}

// CLIErrorEnvelope wraps CLIErrorDetail as {"error": {...}}.
type CLIErrorEnvelope struct {
	Error CLIErrorDetail `json:"error"`
}

// WriteJSON encodes v as clean indented JSON without HTML escaping.
func WriteJSON(w io.Writer, v any) error {
	if w == nil {
		return nil
	}
	return writeIndentedJSON(w, v)
}

// WriteJSONError writes a unified structured JSON error envelope to w.
func WriteJSONError(w io.Writer, code string, exitCode int, err error) {
	if w == nil {
		return
	}
	msg := "unknown error"
	if err != nil {
		msg = ui.SanitizeCopy(err.Error())
	}
	if strings.TrimSpace(code) == "" {
		code = "runtime_error"
	}
	_ = writeIndentedJSON(w, CLIErrorEnvelope{
		Error: CLIErrorDetail{
			Code:     code,
			Message:  msg,
			ExitCode: exitCode,
		},
	})
}

var accessErrorText = strings.NewReplacer("connection refused", "", "actively refused it", "", "permission denied", "", "access is denied", "")

// ClassifyCLIError maps an error to a stable machine-readable error code and exit code.
func ClassifyCLIError(err error, defaultExitCode int) (string, int) {
	if err == nil {
		return "", ExitOK
	}
	if defaultExitCode == ExitUsageError {
		return "invalid_usage", ExitUsageError
	}
	if defaultExitCode == ExitApprovalRequired {
		return "approval_required", ExitApprovalRequired
	}
	if defaultExitCode == ExitFindingsDetected {
		return "blocking_findings", ExitFindingsDetected
	}
	var partial *PartialAuditError
	if errors.As(err, &partial) {
		return "partial_failure", ExitRuntimeError
	}
	if errors.Is(err, cloudflare.ErrWAFAntiLockoutBlocked) || errors.Is(err, cloudflare.ErrInvalidWAFRuleSpec) {
		return "policy_refused", ExitRuntimeError
	}
	// A closed port or a missing permission is not a policy decision.
	low := accessErrorText.Replace(strings.ToLower(err.Error()))
	switch {
	case strings.Contains(low, "not found") || strings.Contains(low, "no such file"):
		return "not_found", ExitRuntimeError
	case strings.Contains(low, "approval") && strings.Contains(low, "pending"):
		return "approval_required", ExitApprovalRequired
	case strings.Contains(low, "refused") || strings.Contains(low, "denied") || strings.Contains(low, "disables"):
		return "policy_refused", ExitRuntimeError
	default:
		if defaultExitCode <= 0 {
			defaultExitCode = ExitRuntimeError
		}
		return "runtime_error", defaultExitCode
	}
}

// StreamEvent is one newline-delimited JSON frame emitted under --stream-jsonl.
type StreamEvent struct {
	Seq     int       `json:"seq"`
	TS      time.Time `json:"ts"`
	Command string    `json:"command"`
	Event   string    `json:"event"` // start | phase | progress | finding | notice | action | trace | result | error
	Phase   string    `json:"phase,omitempty"`
	Summary string    `json:"summary,omitempty"`
	Data    any       `json:"data,omitempty"`
}

// JSONLStream writes thread-safe NDJSON progress frames for long-running agent commands.
type JSONLStream struct {
	mu      sync.Mutex
	w       io.Writer
	command string
	clock   func() time.Time
	seq     int
}

// streamOutcome names a finished task in the last frame of a stream.
func streamOutcome(task string, failedSources int) string {
	if failedSources == 0 {
		return task + " complete"
	}
	return fmt.Sprintf("%s incomplete · sources failed %d", task, failedSources)
}

// NewJSONLStream creates an NDJSON emitter writing to w.
func NewJSONLStream(w io.Writer, command string, clock func() time.Time) *JSONLStream {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &JSONLStream{
		w:       w,
		command: strings.TrimSpace(command),
		clock:   clock,
	}
}

// Emit writes one compact JSON line and flushes when supported by the underlying writer.
func (s *JSONLStream) Emit(event, phase, summary string, data any) error {
	if s == nil || s.w == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.seq++
	frame := StreamEvent{
		Seq:     s.seq,
		TS:      s.clock().UTC(),
		Command: s.command,
		Event:   strings.TrimSpace(event),
		Phase:   strings.TrimSpace(phase),
		Summary: ui.SanitizeCopy(strings.TrimSpace(summary)),
		Data:    data,
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if _, err := s.w.Write(raw); err != nil {
		return err
	}
	if fl, ok := s.w.(http.Flusher); ok {
		fl.Flush()
	}
	return nil
}

// ParseFailOnLevel validates an optional --fail-on severity threshold (INTRUSION, CRITICAL, HIGH, MEDIUM, LOW).
func ParseFailOnLevel(raw string) (core.RiskLevel, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case string(core.RiskIntrusion):
		return core.RiskIntrusion, nil
	case string(core.RiskCritical):
		return core.RiskCritical, nil
	case string(core.RiskHigh):
		return core.RiskHigh, nil
	case string(core.RiskMedium):
		return core.RiskMedium, nil
	case string(core.RiskLow):
		return core.RiskLow, nil
	default:
		return "", fmt.Errorf("app: invalid --fail-on %q (want INTRUSION, CRITICAL, HIGH, MEDIUM, or LOW)", raw)
	}
}

// FilterFindingsAtOrAbove returns active findings whose severity weight meets or exceeds threshold.
func FilterFindingsAtOrAbove(findings []core.Finding, threshold core.RiskLevel) []core.Finding {
	if threshold == "" {
		return nil
	}
	minW := threshold.Weight()
	var matched []core.Finding
	for _, f := range findings {
		if f.Status == core.StatusFixed || f.Status == core.StatusAccepted || f.Status == core.StatusAllowlisted {
			continue
		}
		if f.Severity.Weight() >= minW {
			matched = append(matched, f)
		}
	}
	return matched
}

// StreamFindingSummary is a compact, sanitized finding frame payload for --stream-jsonl.
type StreamFindingSummary struct {
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Host     string `json:"host,omitempty"`
	Title    string `json:"title"`
}

func toStreamFindingSummary(f core.Finding) StreamFindingSummary {
	return StreamFindingSummary{
		ID:       f.ShortID(),
		RuleID:   f.RuleID,
		Severity: string(f.Severity),
		Host:     f.Asset.Host,
		Title:    ui.SanitizeCopy(f.Title),
	}
}
