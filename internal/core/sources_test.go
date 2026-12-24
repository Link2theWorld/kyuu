package core

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSourceFailureLabel(t *testing.T) {
	for _, tc := range []struct {
		kind, id, want string
	}{
		{SourceKindTarget, "web-2", "target web-2"},
		{SourceKindAD, "corp", "ad domain corp"},
		{SourceKindCloudflare, "cloudflare", "cloudflare"},
		{SourceKindTrust, "global", "trusted keys"},
		{SourceKindOffline, "/srv/snapshots", "offline facts /srv/snapshots"},
		{SourceKindEastWest, "node-1", "east-west node-1"},
		{"plugin", "x\n1", "plugin x 1"},
	} {
		if got := NewSourceFailure(tc.kind, tc.id, "", errors.New("boom")).Label(); got != tc.want {
			t.Errorf("Label(%s, %q) = %q, want %q", tc.kind, tc.id, got, tc.want)
		}
	}
}

func TestSourceErrorText(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{
		{"control characters", "dial ssh 192.0.2.30:22:\n\tconnect:\x1b[31m refused‮", "dial ssh 192.0.2.30:22: connect: [31m refused"},
		{"url query", `Get "https://api.example.com/v1/zones?token=abc&page=2": EOF`, `Get "https://api.example.com/v1/zones": EOF`},
		{"url credentials", "dial postgres://kyuu:hunter2pass@db.example.com:5432/app: refused", "dial postgres://kyuu:[REDACTED:sha256:"},
	} {
		if got := SourceErrorText(tc.in); !strings.HasPrefix(got, tc.want) || strings.Contains(got, "hunter2pass") {
			t.Errorf("%s: got %q, want prefix %q", tc.name, got, tc.want)
		}
	}

	token := "ghp_" + strings.Repeat("a", 24)
	if got := SourceErrorText("github: 401 for " + token); strings.Contains(got, token) || !strings.HasPrefix(got, "[REDACTED:sha256:") {
		t.Errorf("token not redacted: %q", got)
	}

	long := SourceErrorText("stat " + strings.Repeat("/very/long/path", 20) + ": no such file or directory")
	if n := utf8.RuneCountInString(long); n != maxSourceErrorRunes || !strings.HasPrefix(long, "stat /very") || !strings.HasSuffix(long, ": no such file or directory") {
		t.Errorf("long error: %d runes, %q", n, long)
	}

	f := NewSourceFailure(SourceKindTarget, "web-2", "ssh", nil)
	if f.Error != "unknown error" || f.Collector != "ssh" {
		t.Errorf("nil error: %+v", f)
	}
}
