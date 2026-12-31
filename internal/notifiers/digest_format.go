package notifiers

import (
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// formatDigest is the daily summary: what an AI wrote, if it did, and the lines of KYUU.
func formatDigest(out *RenderedNotification, d *core.DigestNotice, minimal bool) {
	if d == nil {
		d = &core.DigestNotice{}
	}
	text, lines := d.Text, d.Lines
	if minimal {
		text, lines = "", d.Count
	}
	out.Title = CleanCopy(d.Title)
	if text != "" {
		out.SummaryLines = append(out.SummaryLines, CleanCopy(DefangURLsInText(text)), "")
	}
	for _, line := range lines {
		out.SummaryLines = append(out.SummaryLines, CleanCopy(DefangURLsInText(line)))
	}
	out.PlainText = strings.Join(slices.Concat([]string{out.Title, ""}, out.SummaryLines), "\n")
}
