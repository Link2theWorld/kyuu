package target

import "testing"

func TestBoundedDiscardWriterCapsBytesAndReportsTruncation(t *testing.T) {
	w := newBoundedDiscardWriter(8)
	if n, err := w.Write([]byte("12345")); err != nil || n != 5 {
		t.Fatalf("initial Write=(%d,%v), want (5,nil)", n, err)
	}
	if w.Truncated() {
		t.Fatal("writer reported truncation before reaching cap")
	}
	if n, err := w.Write([]byte("6789abcdef")); err != nil || n != 10 {
		t.Fatalf("overflow Write=(%d,%v), want (10,nil)", n, err)
	}
	if !w.Truncated() {
		t.Fatal("writer did not report truncation after exceeding cap")
	}
	if got := w.String(); got != "12345678" {
		t.Fatalf("bounded writer contents=%q, want first 8 bytes", got)
	}
	if n, err := w.Write([]byte("more")); err != nil || n != 4 {
		t.Fatalf("post-cap Write=(%d,%v), want (4,nil)", n, err)
	}
	if got := w.String(); got != "12345678" {
		t.Fatalf("post-cap contents mutated to %q", got)
	}
}
