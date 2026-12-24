package fixlab

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/remediation"
)

//go:generate env FIXLAB_PUBLISH=1 go test -count=1 -run TestPublished .

// fix is a template in the table. untried says why the lab does not try it.
type fix struct{ template, title, untried string }

// fixes lists the templates in the order of the table.
var fixes = []fix{
	{template: remediation.TemplateZT02ClosePort, title: "Close a port to the internet"},
	{template: remediation.TemplateZT02SSHRestrictTailscale, title: "Close SSH to the internet behind a private tunnel"},
	{template: remediation.TemplateZT02SSHKeysOnly, title: "Log in with keys only"},
}

// Table renders the results for docs/FIXES.md.
func Table(results []Result) string {
	var b strings.Builder
	b.WriteString(`# Fixes tried on real systems

Generated from ` + "`internal/fixlab/results`" + ` by ` + "`go generate ./internal/fixlab`" + `. Each cell is one run of the [fix lab](FIXLAB.md) on a server with the problem: audit, fix, audit again, restart, undo.
`)
	for _, fix := range fixes {
		fmt.Fprintf(&b, "\n## %s\n\n`%s`\n", fix.title, fix.template)
		if fix.untried != "" {
			fmt.Fprintf(&b, "\nNot tried: %s.\n", fix.untried)
			continue
		}
		b.WriteString("\n| Server |")
		for _, sys := range Systems {
			fmt.Fprintf(&b, " %s |", sys.Name)
		}
		b.WriteString("\n| --- |" + strings.Repeat(" --- |", len(Systems)) + "\n")
		var reasons []string
		for i, r := range results {
			if r.Template != fix.template || i > 0 && results[i-1].Template == r.Template && results[i-1].Setup == r.Setup {
				continue
			}
			fmt.Fprintf(&b, "| %s |", r.About)
			for _, sys := range Systems {
				cell := "–"
				if j := slices.IndexFunc(results, func(o Result) bool { return o.Template == r.Template && o.Setup == r.Setup && o.System == sys.ID }); j >= 0 {
					cell = results[j].cell(&reasons)
				}
				fmt.Fprintf(&b, " %s |", cell)
			}
			b.WriteString("\n")
		}
		if len(reasons) > 0 {
			b.WriteString("\n")
		}
		for i, reason := range reasons {
			fmt.Fprintf(&b, "%d. %s\n", i+1, reason)
		}
	}
	return b.String()
}

// cell is the outcome in the table. A reason is a footnote below it.
func (r Result) cell(reasons *[]string) string {
	footnote := func(reason string) string {
		i := slices.Index(*reasons, reason)
		if i < 0 {
			i = len(*reasons)
			*reasons = append(*reasons, reason)
		}
		return fmt.Sprintf("<sup>%d</sup>", i+1)
	}
	switch {
	case r.Status == NotApplicable:
		return "n/a" + footnote(r.Detail)
	case r.Status == Fail:
		return "✗" + footnote("Failed at: "+r.Step)
	case len(r.Commands) == 0:
		return "no commands" + footnote(remediation.Notes()[r.Withheld])
	}
	return "✓ " + r.Variant
}

// Tested returns internal/remediation/tested.json: the systems on which every run of a fix passed, by template and
// variant.
func Tested(results []Result) string {
	out := map[string]map[string][]string{}
	for _, sys := range Systems {
		passed := map[[2]string]bool{}
		for _, r := range results {
			if key := [2]string{r.Template, r.Variant}; r.System == sys.ID && len(r.Commands) > 0 {
				all, seen := passed[key]
				passed[key] = r.Status == Pass && (all || !seen)
			}
		}
		for key, all := range passed {
			if !all {
				continue
			}
			if out[key[0]] == nil {
				out[key[0]] = map[string][]string{}
			}
			out[key[0]][key[1]] = append(out[key[0]][key[1]], sys.Name)
		}
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	return string(raw) + "\n"
}
