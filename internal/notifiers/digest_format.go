package notifiers

import (
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// cleanDigest returns what the channels get of d. The names in it can come from a server.
func cleanDigest(d *core.DigestNotice, minimal bool) core.DigestNotice {
	if d == nil {
		return core.DigestNotice{}
	}
	out := core.DigestNotice{Language: d.Language, Title: CleanCopy(d.Title)}
	lines := d.Count
	if !minimal {
		out.Text, out.By, lines = CleanCopy(DefangURLsInText(d.Text)), d.By, d.Lines
	}
	for _, line := range lines {
		out.Lines = append(out.Lines, CleanCopy(DefangURLsInText(line)))
	}
	return out
}

// formatDigest is the daily summary: what an AI wrote, if it did, and the lines of KYUU.
func formatDigest(out *RenderedNotification, d *core.DigestNotice, minimal bool) {
	clean := cleanDigest(d, minimal)
	out.Title = clean.Title
	if clean.Text != "" {
		out.SummaryLines = append(out.SummaryLines, clean.Text, "")
	}
	out.SummaryLines = append(out.SummaryLines, clean.Lines...)
	out.PlainText = strings.Join(slices.Concat([]string{out.Title, ""}, out.SummaryLines), "\n")
}
