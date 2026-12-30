package app

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// AppList is what kyuu show --apps prints.
type AppList struct {
	Applications []cloud.AppAccess `json:"applications"`

	// Audited is false when no audit stored results yet.
	Audited bool `json:"audited"`
	// FailedSources lists the application lists and sign-in logs that the last audit could not read.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
}

// StoredApps returns the applications of the identity services that the last audits read, in the order in which to
// replace their keys after a theft.
func StoredApps(ctx context.Context, st *store.Store) ([]cloud.AppAccess, error) {
	gone, err := st.Uncovered(ctx)
	if err != nil {
		return nil, err
	}
	var facts []core.Fact
	for _, kind := range []string{cloud.FactKindIdPApp, cloud.FactKindAppNetworks} {
		found, err := st.ListFacts(ctx, "", kind)
		if err != nil {
			return nil, err
		}
		facts = append(facts, found...)
	}
	return cloud.AppInventory(slices.DeleteFunc(facts, func(f core.Fact) bool { return slices.Contains(gone, f.TargetID) })), nil
}

// RunShowApps prints the applications that can sign in to the identity services by themselves.
func RunShowApps(ctx context.Context, g GlobalOptions) (*AppList, error) {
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
	apps, err := StoredApps(ctx, st)
	if err != nil {
		return nil, err
	}
	list := &AppList{Applications: apps, Audited: cov.Audited}
	for _, f := range cov.FailedSources {
		if f.Kind == cloud.SourceKindIdPApps || f.Kind == cloud.SourceKindIdPSignIns {
			list.FailedSources = append(list.FailedSources, f)
		}
	}
	if g.JSON {
		if err := writeIndentedJSON(g.stdout(), list); err != nil {
			return nil, err
		}
		return list, coverageError(list.Audited, list.FailedSources)
	}
	_, _ = fmt.Fprint(g.stdout(), NewRenderer(g, false).RenderSourceFailures(list.FailedSources))
	printApps(g.stdout(), apps, g.nowUTC())
	on := func(enabled func(core.IdPConfig) bool) bool { return slices.ContainsFunc(cfg.Cloud.IdPs, enabled) }
	if !on(func(c core.IdPConfig) bool { return c.AppInventory.Enabled }) {
		_, _ = fmt.Fprintln(g.stdout(), " Permissions and keys not read · cloud.idps[].app_inventory.enabled is off")
	}
	if !on(func(c core.IdPConfig) bool { return c.SignInLogs.Enabled && c.SignInLogs.ServicePrincipalsBeta }) {
		_, _ = fmt.Fprintln(g.stdout(), " Last sign-ins not read · cloud.idps[].sign_in_logs.service_principals_beta is off")
	}
	return list, coverageError(list.Audited, list.FailedSources)
}

func printApps(w io.Writer, apps []cloud.AppAccess, now time.Time) {
	if len(apps) == 0 {
		_, _ = fmt.Fprintln(w, " No applications")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, " APPLICATION\tRUN BY\tPERMISSIONS\tKEYS\tLAST SIGN-IN")
	for _, a := range apps {
		name := core.SanitizeUntrustedText(a.Name, 40)
		if a.TurnedOff {
			name += " (off)"
		}
		last := "-"
		if a.LastSignInAt != nil {
			last = a.LastSignInAt.Local().Format("2006-01-02 15:04")
		}
		_, _ = fmt.Fprintf(tw, " %s\t%s\t%s\t%s\t%s\n", name, appRunBy(a), appPermissions(a), appKeys(a, now), last)
	}
	_ = tw.Flush()
}

func appRunBy(a cloud.AppAccess) string {
	switch {
	case a.External:
		return core.SanitizeUntrustedText(cmp.Or(a.Vendor, "another tenant"), 32)
	case a.Read:
		return "this tenant"
	}
	return "not read"
}

// appPermissions names up to three permissions, the widest first.
func appPermissions(a cloud.AppAccess) string {
	switch {
	case !a.Read:
		return "not read"
	case len(a.Permissions) == 0:
		return "-"
	}
	const listed = 3
	text := strings.Join(a.Permissions[:min(len(a.Permissions), listed)], ", ")
	if more := len(a.Permissions) - listed; more > 0 {
		text += fmt.Sprintf(" +%d", more)
	}
	return text
}

func appKeys(a cloud.AppAccess, now time.Time) string {
	if !a.Read {
		return "not read"
	}
	expired := 0
	for _, k := range a.Keys {
		if k.Expires != nil && k.Expires.Before(now) {
			expired++
		}
	}
	text := fmt.Sprint(len(a.Keys))
	if expired > 0 {
		text += fmt.Sprintf(" (%d expired)", expired)
	}
	if a.External {
		if len(a.Keys) == 0 {
			return "at the vendor"
		}
		return "at the vendor, here " + text
	}
	return text
}
