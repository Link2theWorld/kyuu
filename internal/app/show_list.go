package app

import (
	"context"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// RunShowList prints the active findings of the last audit with the IDs that kyuu show takes. A list that misses
// sources comes with a *PartialAuditError.
func RunShowList(ctx context.Context, g GlobalOptions) ([]core.Finding, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	findings, err := st.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
	if err != nil {
		return nil, err
	}
	for i := range findings {
		findings[i].Evidence = core.SanitizeEvidence(findings[i].Evidence)
	}
	if g.JSON {
		return findings, writeIndentedJSON(g.stdout(), findings)
	}
	printFindings(g.stdout(), findings)
	return findings, nil
}

// printFindings lists findings with the IDs that kyuu show takes.
func printFindings(out io.Writer, findings []core.Finding) {
	for i, f := range findings {
		_, _ = fmt.Fprintf(out, " %2d. %s  %-8s  %-56s  %-7s  %s\n",
			i+1, f.ShortID(), f.Severity, ui.TruncateTitle(f.Title, 56), f.Asset.Host, f.Asset.Scope)
	}
}
