package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/seo"
)

const siteHelp = `Usage:
  kyuu site check <domain> [--json]
  kyuu site brief <domain>

Commands:
  check       Read a website as a crawler does, and list what keeps it out of search results and out of the
              answers of AI assistants
  brief       Print the same as a task for an AI that writes code. In the folder with the source code:
              kyuu site brief example.com | claude

KYUU reads robots.txt, the sitemap and at most nine pages. The console can also have Claude Code or Codex change
the source code: Assets, Sites.
`

func runSiteCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	usage := func(err error) int {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		return usage(err)
	}
	if showHelp || len(subArgs) == 0 || subArgs[0] == "help" {
		printTopicHelp(stdout, "site")
		return app.ExitOK
	}
	sub := subArgs[0]
	if sub != "check" && sub != "brief" {
		return usage(fmt.Errorf("unknown site subcommand %q (want 'check' or 'brief')", sub))
	}
	fs := flag.NewFlagSet("site "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	pos, helpReq, err := parseInterspersedFlags(fs, subArgs[1:])
	if err != nil {
		return usage(err)
	}
	if helpReq {
		printTopicHelp(stdout, "site")
		return app.ExitOK
	}
	if len(pos) != 1 {
		return usage(fmt.Errorf("kyuu site %s takes one domain", sub))
	}
	name, err := seo.SiteName(pos[0])
	if err != nil {
		return usage(err)
	}
	report, err := seo.Check(ctx, name, nil)
	if err == nil && sub == "brief" && report.Failed != "" {
		err = errors.New(siteUnseen(report))
	}
	if err == nil && !g.JSON {
		if sub == "brief" {
			_, _ = fmt.Fprint(stdout, report.Brief())
		} else {
			printSite(stdout, report)
		}
	}
	return finishCmd(*g, stdout, stderr, report, err)
}

func siteUnseen(r *seo.Report) string {
	switch r.Failed {
	case seo.WhyChallenge:
		return "the site asks for proof of a human, so KYUU saw no page"
	case seo.WhyStatus:
		return fmt.Sprintf("the site answered %d, so KYUU saw no page", r.Status)
	case seo.WhyElsewhere:
		return "the domain leads to another site: " + r.Address
	case seo.WhyNotHTML:
		return "the home page is no web page"
	}
	return "the site does not open"
}

func printSite(w io.Writer, r *seo.Report) {
	if r.Failed != "" {
		_, _ = fmt.Fprintf(w, "%s: %s\n", r.Site, siteUnseen(r))
		return
	}
	wrong := r.Wrong()
	_, _ = fmt.Fprintf(w, "%s · %d pages read · %d things to improve\n", r.URL(), r.Pages, len(wrong))
	for _, c := range r.Crawlers {
		if c.Use == seo.UseSearch && !c.Allowed {
			_, _ = fmt.Fprintf(w, "  kept out by robots.txt: %s (%s)\n", c.Agent, c.Company)
		}
	}
	for _, item := range wrong {
		what, change := item.Say()
		_, _ = fmt.Fprintf(w, "\n[%s] %s\n  %s\n", item.State, what, change)
		if where := item.Where(); where != "" {
			_, _ = fmt.Fprintf(w, "  %s\n", where)
		}
	}
	if unread := len(r.Items) - len(wrong); unread > 0 {
		n := 0
		for _, item := range r.Items {
			if item.State == seo.Unread {
				n++
			}
		}
		if n > 0 {
			_, _ = fmt.Fprintf(w, "\n%d not read\n", n)
		}
	}
}
