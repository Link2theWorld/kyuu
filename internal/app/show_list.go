package app

import (
	"context"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// FindingList is what kyuu show prints without an ID.
type FindingList struct {
	Findings []core.Finding `json:"findings"`

	// Audited is false when no audit stored results yet.
	Audited bool `json:"audited"`
	// FailedSources and Unread list what the last audit did not read.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
	Unread        []core.UnreadPart    `json:"unread,omitempty"`
}

// RunShowList prints the active findings with the IDs that kyuu show takes. A list that misses sources
// comes with a *PartialAuditError.
func RunShowList(ctx context.Context, g GlobalOptions) (*FindingList, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	cov, err := resultStore{st, cfg}.Coverage(ctx)
	if err != nil {
		return nil, err
	}
	findings, err := st.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
	if err != nil {
		return nil, err
	}
	for i := range findings {
		findings[i].Evidence = core.SanitizeEvidence(findings[i].Evidence)
	}
	list := &FindingList{Findings: findings, Audited: cov.Audited, FailedSources: cov.FailedSources, Unread: cov.Unread}
	if g.JSON {
		if err := writeIndentedJSON(g.stdout(), list); err != nil {
			return nil, err
		}
	} else {
		if list.Audited {
			r := NewRenderer(g, false)
			_, _ = fmt.Fprint(g.stdout(), r.RenderSourceFailures(list.FailedSources), r.RenderUnread(list.Unread))
			if len(findings) == 0 {
				_, _ = fmt.Fprintln(g.stdout(), " "+r.RenderNoFindings(list.FailedSources))
			}
		}
		// The logs may have shown something before the first audit.
		printFindings(g.stdout(), findings)
	}
	return list, coverageError(list.Audited, list.FailedSources)
}

// printFindings lists findings with the IDs that kyuu show takes.
func printFindings(out io.Writer, findings []core.Finding) {
	for i, f := range findings {
		_, _ = fmt.Fprintf(out, " %2d. %s  %-8s  %-56s  %-7s  %s\n",
			i+1, f.ShortID(), f.Severity, ui.TruncateTitle(f.Title, 56), f.Asset.Host, f.Asset.Scope)
	}
}
