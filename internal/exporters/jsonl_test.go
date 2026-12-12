package exporters

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestJSONLRecordSizeLimit(t *testing.T) {
	const limit = 4 << 20
	// Measure the framing, including the newline, then pad the record to the limit.
	atLimit := core.Finding{Evidence: map[string]any{"details": "x"}}
	var out bytes.Buffer
	if err := WriteFindingsJSONL(&out, []core.Finding{atLimit}); err != nil {
		t.Fatal(err)
	}
	atLimit.Module = strings.Repeat("m", limit-out.Len())
	// Both values are one byte, but escaping the newline adds a byte on disk.
	overLimit := atLimit
	overLimit.Evidence = map[string]any{"details": "\n"}
	out.Reset()
	err := WriteFindingsJSONL(&out, []core.Finding{atLimit, overLimit})
	if err == nil || !strings.Contains(err.Error(), "record 1") || !strings.Contains(err.Error(), strconv.Itoa(limit)) {
		t.Fatalf("expected an error identifying the second record and byte limit, got %v", err)
	}
	if out.Len() != limit || out.Bytes()[limit-1] != '\n' {
		t.Fatalf("expected only the complete first record, got %d bytes", out.Len())
	}
	got, err := ReadFindingsJSONL(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Module != atLimit.Module || got[0].Evidence["details"] != "x" {
		t.Fatal("record at the byte limit did not round-trip")
	}

	// A leading space keeps the JSON valid but puts the newline one byte over.
	oversized := io.MultiReader(strings.NewReader(" "), &out)
	_, err = ReadFindingsJSONL(oversized)
	if err == nil || !strings.Contains(err.Error(), "line 1") || !strings.Contains(err.Error(), strconv.Itoa(limit)) {
		t.Fatalf("expected an error identifying the oversized line and byte limit, got %v", err)
	}
}
