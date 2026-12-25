package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// audits stores the results of one audit after the other.
type audits struct {
	*testing.T
	st  *Store
	now time.Time
}

func newAudits(t *testing.T) *audits {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &audits{T: t, st: st, now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
}

func (a *audits) run(version string, seen ...core.Finding) {
	a.Helper()
	a.now = a.now.Add(time.Hour)
	if _, err := a.st.UpsertRunFindings(context.Background(), seen, Run{Kind: RunAudit, Version: version, Time: a.now}); err != nil {
		a.Fatal(err)
	}
}

func (a *audits) stored(f core.Finding) *core.Finding {
	a.Helper()
	got, err := a.st.GetFinding(context.Background(), f.Fingerprint)
	if err == ErrNotFound {
		return nil
	}
	if err != nil {
		a.Fatal(err)
	}
	return got
}

func (a *audits) want(when string, f core.Finding, status core.FindingStatus) *core.Finding {
	a.Helper()
	got := a.stored(f)
	switch {
	case got == nil && status != "":
		a.Errorf("%s: %s is gone, want %s", when, f.Title, status)
	case got != nil && got.Status != status:
		a.Errorf("%s: %s is %s, want %q", when, f.Title, got.Status, status)
	}
	return got
}

// hole is a finding about a program that is told apart from others about it by key.
func hole(program, key string, severity core.RiskLevel) core.Finding {
	f := core.Finding{
		RuleID: "nday.vuln_package", Module: "nday", Title: program + " " + key, Severity: severity,
		Asset: core.Asset{ID: "web-1:pkg:" + program, Host: "web-1", Scope: core.AssetScopeHost},
	}
	f.EnsureFingerprint(key)
	return f
}

// A new version of KYUU may tell findings apart in another way, or no longer report one. Nobody fixed those that it
// does not see any more.
func TestAnotherVersionDoesNotFix(t *testing.T) {
	ctx := context.Background()
	a := newAudits(t)
	one, two := hole("nginx", "CVE-1", core.RiskHigh), hole("nginx", "CVE-2", core.RiskMedium)
	ticket, dropped, same := hole("curl", "CVE-3", core.RiskHigh), hole("perl", "CVE-4", core.RiskLow), hole("sudo", "", core.RiskHigh)
	accepted, waiting := hole("bash", "CVE-5", core.RiskMedium), hole("bash", "CVE-6", core.RiskMedium)
	falseAlarm := hole("zlib", "CVE-7", core.RiskHigh)
	a.run("0.7.1", one, two, ticket, dropped, same, accepted, waiting, falseAlarm)
	first := a.now
	expires := a.now.Add(90 * 24 * time.Hour)
	for _, err := range []error{
		a.st.MarkFindingTicketed(ctx, ticket.Fingerprint, "https://linear.example.com/1"),
		a.st.AcceptFinding(ctx, accepted.Fingerprint, expires),
		a.st.AllowlistFinding(ctx, falseAlarm.Fingerprint, nil),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}

	nginx, curl, bash, zlib := hole("nginx", "", core.RiskHigh), hole("curl", "", core.RiskHigh), hole("bash", "", core.RiskMedium), hole("zlib", "", core.RiskHigh)
	a.run("0.8.0", nginx, curl, same, bash, zlib)
	for _, f := range []core.Finding{one, two, ticket, dropped, accepted, waiting, falseAlarm} {
		a.want("after the update", f, "")
	}
	if got := a.want("the same problem under another number", nginx, core.StatusNew); got != nil && !got.FirstSeenAt.Equal(first) {
		t.Errorf("nginx was first seen at %s, want %s", got.FirstSeenAt, first)
	}
	if got := a.want("the problem of a ticket", curl, core.StatusTicketed); got != nil && got.TicketURL != "https://linear.example.com/1" {
		t.Errorf("curl lost its ticket: %q", got.TicketURL)
	}
	a.want("one of two holes was accepted", bash, core.StatusNew)
	a.want("ignored for good", zlib, core.StatusAllowlisted)
	a.want("unchanged", same, core.StatusNew)

	a.run("0.8.0", nginx, curl, bash, zlib)
	a.want("the same version does not see it any more", same, core.StatusFixed)
	a.run("0.8.1", nginx, curl, bash, zlib)
	a.run("0.8.1", nginx, bash, zlib)
	a.want("the next version saw it before it went", curl, core.StatusFixed)
}

// A database of version 0.7.1 does not say which version saw a finding.
func TestFindingsWithoutAVersion(t *testing.T) {
	a := newAudits(t)
	old := hole("nginx", "CVE-1", core.RiskHigh)
	if _, err := a.st.UpsertScanFindings(context.Background(), []core.Finding{old}, a.now); err != nil {
		t.Fatal(err)
	}
	a.run("0.8.0")
	a.want("after the update", old, "")
}

// Who accepts a finding accepts it as it is.
func TestAcceptedFindingGetsWorse(t *testing.T) {
	ctx := context.Background()
	a := newAudits(t)
	program, kev := hole("nginx", "", core.RiskMedium), hole("sudo", "", core.RiskHigh)
	at := func(f core.Finding, severity core.RiskLevel) core.Finding { f.Severity = severity; return f }
	a.run("0.8.0", program, kev)
	if err := a.st.AcceptFinding(ctx, program.Fingerprint, a.now.Add(90*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := a.st.AllowlistFinding(ctx, kev.Fingerprint, nil); err != nil {
		t.Fatal(err)
	}
	a.run("0.8.0", at(program, core.RiskLow), kev)
	a.want("less than before", program, core.StatusAccepted)
	a.run("0.8.0", program, kev)
	a.want("as it was accepted", program, core.StatusAccepted)
	kev.Vuln = &core.VulnIntel{CVE: "CVE-2026-1", KEV: true}
	a.run("0.8.0", at(program, core.RiskHigh), kev)
	if got := a.want("worse than what was accepted", program, core.StatusNew); got != nil && got.ExpiresAt != nil {
		t.Errorf("an open finding expires at %s", got.ExpiresAt)
	}
	a.want("attackers use it by now", kev, core.StatusNew)
}

// A run that could not look at everything says nothing about the rest, whatever version it is of.
func TestAnotherVersionThatReadLess(t *testing.T) {
	ctx := context.Background()
	a := newAudits(t)
	seen, unread, added := hole("nginx", "conf", core.RiskHigh), hole("nginx", "site", core.RiskHigh), hole("nginx", "module", core.RiskHigh)
	a.run("0.8.0", seen, unread)
	if err := a.st.AcceptFinding(ctx, unread.Fingerprint, a.now.Add(90*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	keep := func(f core.Finding, _ time.Time) bool { return f.Fingerprint == unread.Fingerprint }
	if _, err := a.st.UpsertRunFindings(ctx, []core.Finding{seen, added}, Run{Kind: RunAudit, Version: "0.8.1", Time: a.now.Add(time.Hour), Keep: keep}); err != nil {
		t.Fatal(err)
	}
	a.want("not read this time", unread, core.StatusAccepted)
	a.want("another problem of the same program", added, core.StatusNew)
}

// What an audit of the new version no longer finds can still be there for a mission.
func TestMissionOfAnotherVersion(t *testing.T) {
	ctx := context.Background()
	a := newAudits(t)
	f := hole("nginx", "", core.RiskHigh)
	a.run("0.8.0", f)
	mission := func(seen ...core.Finding) {
		t.Helper()
		a.now = a.now.Add(time.Hour)
		if _, err := a.st.UpsertRunFindings(ctx, seen, Run{Kind: RunMission, Version: "0.8.1", Time: a.now}); err != nil {
			t.Fatal(err)
		}
	}
	mission(f)
	a.run("0.8.1")
	a.want("a mission of this version saw it", f, core.StatusNew)
	if audited, err := a.st.ListFindings(ctx, FindingFilter{ActiveOnly: true, SeenByRun: RunAudit}); err != nil || len(audited) != 0 {
		t.Errorf("seen by an audit: %v, %v", audited, err)
	}
	mission()
	a.want("neither sees it", f, core.StatusFixed)
}

// Who accepted all the holes of a program accepted the worst of them.
func TestSuccessorOfAcceptedFindings(t *testing.T) {
	ctx := context.Background()
	a := newAudits(t)
	low, high := hole("nginx", "CVE-1", core.RiskLow), hole("nginx", "CVE-2", core.RiskHigh)
	high.Vuln = &core.VulnIntel{CVE: "CVE-2", KEV: true}
	a.run("0.8.0", low, high)
	soon, late := a.now.Add(10*24*time.Hour), a.now.Add(90*24*time.Hour)
	for fp, until := range map[string]time.Time{low.Fingerprint: soon, high.Fingerprint: late} {
		if err := a.st.AcceptFinding(ctx, fp, until); err != nil {
			t.Fatal(err)
		}
	}
	one := hole("nginx", "", core.RiskHigh)
	one.Vuln = high.Vuln
	a.run("0.8.1", one)
	if got := a.want("both were accepted", one, core.StatusAccepted); got != nil && (got.ExpiresAt == nil || !got.ExpiresAt.Equal(soon)) {
		t.Errorf("accepted until %v, want %s", got.ExpiresAt, soon)
	}
}
