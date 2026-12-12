package exporters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The scanner must fit the entire encoded record, including the line delimiter.
const maxJSONLRecordBytes = 4 << 20

// WriteFindingsJSONL writes sanitized core.Finding records as newline-delimited JSON (JSONL) to w.
// Every record is guaranteed to have a deterministic Fingerprint/ID and secret-free Evidence.
// Records exceeding 4 MiB including the newline are rejected before writing that record.
func WriteFindingsJSONL(w io.Writer, findings []core.Finding) error {
	if w == nil {
		return errors.New("exporters(jsonl): nil writer")
	}
	var lineBuf bytes.Buffer
	for i, f := range findings {
		clean := sanitizeFindingForExport(f)
		if err := core.ValidateEvidence(clean.Evidence); err != nil {
			return fmt.Errorf("exporters(jsonl): record %d failed evidence sanitization: %w", i, err)
		}
		lineBuf.Reset()
		enc := json.NewEncoder(&lineBuf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(clean); err != nil {
			return fmt.Errorf("exporters(jsonl): encode record %d: %w", i, err)
		}
		if n := lineBuf.Len(); n > maxJSONLRecordBytes {
			return fmt.Errorf("exporters(jsonl): record %d is %d bytes including newline, exceeds %d-byte limit", i, n, maxJSONLRecordBytes)
		}
		if _, err := w.Write(lineBuf.Bytes()); err != nil {
			return fmt.Errorf("exporters(jsonl): write record %d: %w", i, err)
		}
	}
	return nil
}

// ExportFindingsJSONLFile atomically writes sanitized core.Finding records as JSONL to path with 0600 permissions.
func ExportFindingsJSONLFile(path string, findings []core.Finding) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("exporters(jsonl): output path cannot be empty")
	}
	var buf bytes.Buffer
	if err := WriteFindingsJSONL(&buf, findings); err != nil {
		return err
	}
	return writeFileAtomic(path, buf.Bytes(), 0o600)
}

// ReadFindingsJSONL parses newline-delimited JSON (JSONL) core.Finding records from r and re-sanitizes Evidence.
func ReadFindingsJSONL(r io.Reader) ([]core.Finding, error) {
	if r == nil {
		return nil, errors.New("exporters(jsonl): nil reader")
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxJSONLRecordBytes)

	var out []core.Finding
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var f core.Finding
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			return nil, fmt.Errorf("exporters(jsonl): parse line %d: %w", lineNum, err)
		}
		f.EnsureFingerprint("")
		f.Evidence = core.SanitizeEvidence(f.Evidence)
		out = append(out, f)
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("exporters(jsonl): line %d exceeds %d-byte limit including newline: %w", lineNum+1, maxJSONLRecordBytes, err)
		}
		return nil, fmt.Errorf("exporters(jsonl): scan: %w", err)
	}
	return out, nil
}
