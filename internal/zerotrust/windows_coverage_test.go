package zerotrust_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

var allLaws = []core.ZeroTrustLawID{core.LawZT01, core.LawZT02, core.LawZT03, core.LawZT04, core.LawZT05, core.LawZT06}

// collectWindowsFixture collects a kyuu-windows/1 fixture directory as target tid.
func collectWindowsFixture(t *testing.T, tid, dir string) []core.Fact {
	t.Helper()
	cfg := core.DefaultConfig()
	tc := core.TargetConfig{ID: tid, Type: core.TargetTypeFixture, FixturePath: dir}
	cfg.Targets = []core.TargetConfig{tc}
	facts, err := collectors.NewFixtureCollector(&cfg).Collect(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// jsonRoundTrip returns facts with Data decoded from JSON, as the state store returns them.
func jsonRoundTrip(t *testing.T, facts []core.Fact) []core.Fact {
	t.Helper()
	out := make([]core.Fact, len(facts))
	for i, f := range facts {
		raw, err := json.Marshal(f.Data)
		if err != nil {
			t.Fatal(err)
		}
		var data map[string]any
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		f.Data = data
		out[i] = f
	}
	return out
}

func zeroTrustBoth(eval core.EvalContext, findings []core.Finding) map[string]core.ZeroTrustScore {
	return map[string]core.ZeroTrustScore{
		"v0.1": zerotrust.EvaluateZeroTrust(eval, findings),
		"v2":   ztv2.EvaluateAllLaws(context.Background(), eval, findings),
	}
}

// A host where no Windows section could be read must not make any law pass.
func TestWindowsUnavailableCollectionAssessesNothing(t *testing.T) {
	facts := collectWindowsFixture(t, "win-02", filepath.Join("testdata", "win-unavailable"))
	for variant, fs := range map[string][]core.Fact{"collected": facts, "stored": jsonRoundTrip(t, facts)} {
		findings := evaluateAll(t, fs, coverageNow)
		for name, zt := range zeroTrustBoth(core.NewEvalContext(fs, nil, coverageNow), findings) {
			if zt.Summary() != "N/A · 0/6" {
				t.Errorf("%s %s: zero trust %s, want N/A · 0/6", variant, name, zt.Summary())
			}
			for _, l := range zt.Laws {
				if l.Status != core.ZTNotAssessed || l.Summary != zerotrust.NotAssessedLabel {
					t.Errorf("%s %s: %s = %s %q, want Not assessed", variant, name, l.ID, l.Status, l.Summary)
				}
			}
		}
	}
}

// A fully inspected host keeps its result; partially collected hosts are counted after it.
func TestWindowsPartialHostsNotedNextToInspectedHost(t *testing.T) {
	linux := []core.Fact{
		core.NewFact("ssh", "lin-01", "host.meta", "lin-01", map[string]any{"host_id": "lin-01", "os_id": "debian"}),
	}
	win02 := collectWindowsFixture(t, "win-02", filepath.Join("testdata", "win-unavailable"))
	win03 := collectWindowsFixture(t, "win-03", filepath.Join("testdata", "win-unavailable"))
	facts := append(append(append([]core.Fact(nil), linux...), win02...), win03...)
	findings := evaluateAll(t, facts, coverageNow)
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %v", ruleAssets(findings))
	}
	eval := core.NewEvalContext(facts, nil, coverageNow)
	want := map[string]map[core.ZeroTrustLawID]string{
		"v0.1": {
			core.LawZT01: "No exposed passwords or keys found on hosts or in repositories · 2 hosts partially collected",
			core.LawZT02: "All management plane endpoints isolated · 2 hosts partially collected",
		},
		"v2": {
			core.LawZT01: "No exposed passwords or keys found on hosts or in repositories (partial scope) · 2 hosts partially collected",
			core.LawZT02: "All management plane endpoints isolated · 2 hosts partially collected",
		},
	}
	for name, zt := range zeroTrustBoth(eval, findings) {
		for _, id := range allLaws {
			l := lawByID(t, zt, id)
			summary, assessed := want[name][id]
			if !assessed {
				if l.Status != core.ZTNotAssessed {
					t.Errorf("%s %s = %s %q, want Not assessed", name, id, l.Status, l.Summary)
				}
				continue
			}
			if l.Summary != summary || l.Score == nil || *l.Score != 100 {
				t.Errorf("%s %s = %s %q, want %q", name, id, l.Status, l.Summary, summary)
			}
		}
	}

	one := zerotrust.EvaluateZeroTrust(core.NewEvalContext(append(append([]core.Fact(nil), linux...), win02...), nil, coverageNow), nil)
	if l := lawByID(t, one, core.LawZT01); l.Summary != "No exposed passwords or keys found on hosts or in repositories · 1 host partially collected" {
		t.Errorf("ZT-01 with one partial host = %q", l.Summary)
	}
}

// A host that was not searched for .env and Compose files is not said to have no exposed passwords.
func TestHostNotSearchedForFiles(t *testing.T) {
	host := func(id string, meta map[string]any) core.Fact {
		meta["os_id"] = "debian"
		return core.NewFact("ssh", id, "host.meta", id, meta)
	}
	unsearched := host("web-1", map[string]any{core.HostMetaFilesUncollected: true})
	for name, c := range map[string]struct {
		facts []core.Fact
		want  string
	}{
		"alone":                     {[]core.Fact{unsearched}, zerotrust.NotAssessedLabel},
		"next to one with a search": {[]core.Fact{unsearched, host("web-2", map[string]any{})}, " · 1 host partially collected"},
	} {
		for engine, zt := range zeroTrustBoth(core.NewEvalContext(c.facts, nil, coverageNow), nil) {
			if l := lawByID(t, zt, core.LawZT01); !strings.HasSuffix(l.Summary, c.want) {
				t.Errorf("%s, %s: %q, want %q", engine, name, l.Summary, c.want)
			}
		}
	}
}

// windowsCollectionFacts returns the host.meta and windows.collection facts of a Windows host. Every
// section is "ok" unless sections overrides its fields; a nil entry leaves the section out.
func windowsCollectionFacts(tid string, sections map[string]map[string]any) []core.Fact {
	list := make([]map[string]any, 0, len(collectors.WindowsSections))
	for _, name := range collectors.WindowsSections {
		sec, ok := sections[name]
		if !ok {
			sec = map[string]any{"state": "ok"}
		}
		if sec == nil {
			continue
		}
		entry := map[string]any{"name": name, "state": "ok", "detail": "", "records": 0, "truncated": false}
		for k, v := range sec {
			entry[k] = v
		}
		list = append(list, entry)
	}
	return []core.Fact{
		core.NewFact("ssh", tid, "host.meta", tid, map[string]any{"host_id": tid, "os_id": "windows", "platform": core.PlatformWindows}),
		core.NewFact("ssh", tid, collectors.FactWindowsCollection, tid, map[string]any{"format": "kyuu-windows/1", "sections": list}),
	}
}

func TestWindowsCoverageBySection(t *testing.T) {
	const tid = "win-04"
	cases := []struct {
		name     string
		facts    []core.Fact
		excluded []core.ZeroTrustLawID
	}{
		{name: "complete", facts: windowsCollectionFacts(tid, nil)},
		{
			name:     "credential files partial",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_credential_files": {"state": "partial", "detail": "requires_admin"}}),
			excluded: []core.ZeroTrustLawID{core.LawZT01},
		},
		{
			name:     "credential files truncated",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_credential_files": {"truncated": true}}),
			excluded: []core.ZeroTrustLawID{core.LawZT01},
		},
		{
			name:     "listening sockets missing",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_listening": nil}),
			excluded: []core.ZeroTrustLawID{core.LawZT02},
		},
		{
			name:     "firewall denied",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_firewall": {"state": "denied"}}),
			excluded: []core.ZeroTrustLawID{core.LawZT02},
		},
		{
			name:     "smb partial",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_smb": {"state": "partial"}}),
			excluded: []core.ZeroTrustLawID{core.LawZT05},
		},
		{
			name:     "services error",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_services": {"state": "error"}}),
			excluded: []core.ZeroTrustLawID{core.LawZT02, core.LawZT06},
		},
		{
			name:     "defender unavailable",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_defender": {"state": "unavailable"}}),
			excluded: []core.ZeroTrustLawID{core.LawZT06},
		},
		{
			name:     "users partial",
			facts:    windowsCollectionFacts(tid, map[string]map[string]any{"win_users": {"state": "partial", "detail": "group:S-1-5-32-544"}}),
			excluded: []core.ZeroTrustLawID{core.LawZT06},
		},
		{
			name: "winrm, network and software partial",
			facts: windowsCollectionFacts(tid, map[string]map[string]any{
				"win_winrm": {"state": "partial"}, "win_network": {"state": "partial"}, "win_software": {"state": "partial"},
			}),
		},
		{
			name:     "no collection record",
			facts:    windowsCollectionFacts(tid, nil)[:1],
			excluded: []core.ZeroTrustLawID{core.LawZT01, core.LawZT02, core.LawZT05, core.LawZT06},
		},
		{
			name: "observed from outside",
			facts: []core.Fact{
				core.NewFact(core.CollectorTargetL0, tid, "host.meta", tid, map[string]any{"host_id": tid, "os_id": "unknown"}),
			},
		},
	}
	for _, tc := range cases {
		for variant, fs := range map[string][]core.Fact{"collected": tc.facts, "stored": jsonRoundTrip(t, tc.facts)} {
			eval := core.NewEvalContext(fs, nil, coverageNow)
			excluded := make(map[core.ZeroTrustLawID]bool)
			for _, id := range tc.excluded {
				excluded[id] = true
			}
			for _, id := range allLaws {
				cov, n := zerotrust.CoverageFor(eval, id)
				want := 0
				if excluded[id] {
					want = 1
				}
				if n != want {
					t.Errorf("%s (%s) %s: %d partial hosts, want %d", tc.name, variant, id, n, want)
				}
				if want == 0 && len(cov.Facts) != len(fs) {
					t.Errorf("%s (%s) %s: kept %d of %d facts", tc.name, variant, id, len(cov.Facts), len(fs))
				}
				if want == 1 && len(cov.TargetFacts(tid, "host.meta")) != 0 {
					t.Errorf("%s (%s) %s: host facts of a partial host kept", tc.name, variant, id)
				}
			}
		}
	}
}

// Facts observed from outside a partially collected host still count; facts from inside do not.
func TestWindowsCoverageKeepsExternalFacts(t *testing.T) {
	const tid = "win-05"
	facts := windowsCollectionFacts(tid, map[string]map[string]any{"win_listening": {"state": "denied"}})
	facts = append(facts,
		core.NewFact("ssh", tid, "host.user", "alice", map[string]any{"name": "alice"}),
		core.NewFact(core.CollectorTargetL0, tid, "external.exposure", "l0_external_probe:198.51.100.7", map[string]any{
			"public_ip": "198.51.100.7", "source": "l0_external_probe", "open_ports": []int{443},
		}),
	)
	eval := core.NewEvalContext(facts, nil, coverageNow)
	cov, n := zerotrust.CoverageFor(eval, core.LawZT02)
	if n != 1 || len(cov.Facts) != 1 || cov.Facts[0].Kind != "external.exposure" {
		t.Fatalf("coverage kept %d facts (%d partial hosts): %+v", len(cov.Facts), n, cov.Facts)
	}
	for name, zt := range zeroTrustBoth(eval, nil) {
		l := lawByID(t, zt, core.LawZT02)
		if l.Status != core.ZTPass || l.Summary != "No reachable management ports found · 1 host partially collected" {
			t.Errorf("%s ZT-02 = %s %q", name, l.Status, l.Summary)
		}
	}
}

// A management endpoint that looks isolated does not count as isolated when the firewall data of its
// host is incomplete; exposed endpoints are still scored monotonically and annotated as partial.
func TestWindowsPartialHostIsolationNotCounted(t *testing.T) {
	const tid = "win-06"
	buildEval := func(sections map[string]map[string]any, includeExposed bool) (core.EvalContext, []core.Finding) {
		facts := windowsCollectionFacts(tid, sections)
		facts[0] = core.NewFact("ssh", tid, "host.meta", tid, map[string]any{
			"host_id": tid, "os_id": "windows", "platform": core.PlatformWindows, "public_ip": "203.0.113.60",
		})
		if includeExposed {
			facts = append(facts,
				winSock(tid, "0.0.0.0", 5985, "system", "winrm", map[string]any{"firewall_allowed": true, "firewall_basis": "default_allow"}),
			)
		}
		facts = append(facts,
			winSock(tid, "0.0.0.0", 3389, "svchost", "rdp", map[string]any{"firewall_allowed": false, "firewall_basis": "default_block"}),
		)
		findings := evaluateAll(t, facts, coverageNow)
		return core.NewEvalContext(facts, nil, coverageNow), findings
	}
	show := func(a core.ZeroTrustLawAssessment) string {
		if a.Score == nil {
			return fmt.Sprintf("%s %q", a.Status, a.Summary)
		}
		return fmt.Sprintf("%s %d %q", a.Status, *a.Score, a.Summary)
	}

	completeEval, completeFindings := buildEval(nil, true)
	if got := ruleAssets(completeFindings); len(got) != 1 || len(findingsByRule(completeFindings, zerotrust.RuleZT02PublicWinRM)) != 1 {
		t.Fatalf("findings = %v", got)
	}
	complete := lawByID(t, zerotrust.EvaluateZeroTrust(completeEval, completeFindings), core.LawZT02)
	if complete.Status != core.ZTPartial || complete.Score == nil || *complete.Score != 75 || complete.Summary != "1 public management endpoint exposed" {
		t.Fatalf("complete collection: ZT-02 = %s", show(complete))
	}

	partialSections := map[string]map[string]any{"win_firewall": {"state": "partial", "detail": "address_filter"}}
	partialEval, partialFindings := buildEval(partialSections, true)
	cov, partialHosts := zerotrust.CoverageFor(partialEval, core.LawZT02)
	if partialHosts != 1 || len(cov.FactsOfKind("host.socket")) != 0 {
		t.Fatalf("partial firewall coverage kept %d sockets (%d partial hosts), want 0 sockets and 1 partial host",
			len(cov.FactsOfKind("host.socket")), partialHosts)
	}
	partial := lawByID(t, zerotrust.EvaluateZeroTrust(partialEval, partialFindings), core.LawZT02)
	if partial.Status != core.ZTPartial || partial.Score == nil || *partial.Score != 75 ||
		partial.Summary != "1 public management endpoint exposed · 1 host partially collected" {
		t.Fatalf("partial firewall data: ZT-02 = %s", show(partial))
	}

	// Without an exposed endpoint, complete firewall data passes ZT-02 while partial firewall data must stay Not assessed.
	cleanCompleteEval, cleanCompleteFindings := buildEval(nil, false)
	if len(cleanCompleteFindings) != 0 {
		t.Fatalf("expected 0 findings for blocked-only complete host, got %v", ruleAssets(cleanCompleteFindings))
	}
	cleanComplete := lawByID(t, zerotrust.EvaluateZeroTrust(cleanCompleteEval, cleanCompleteFindings), core.LawZT02)
	if cleanComplete.Status != core.ZTPass || cleanComplete.Score == nil || *cleanComplete.Score != 100 ||
		cleanComplete.Summary != "All management plane endpoints isolated" {
		t.Fatalf("clean complete collection: ZT-02 = %s", show(cleanComplete))
	}

	cleanPartialEval, cleanPartialFindings := buildEval(partialSections, false)
	cleanPartial := lawByID(t, zerotrust.EvaluateZeroTrust(cleanPartialEval, cleanPartialFindings), core.LawZT02)
	if cleanPartial.Status != core.ZTNotAssessed || cleanPartial.Score != nil || cleanPartial.Summary != zerotrust.NotAssessedLabel {
		t.Fatalf("clean partial firewall data must not pass ZT-02: got %s", show(cleanPartial))
	}
}

// completeWindowsFixture returns a directory holding the win-01 collector output with every section
// "ok". In win-01 itself win_acl is partial: two ACLs could not be read.
func completeWindowsFixture(t *testing.T) string {
	t.Helper()
	return windowsFixtureWithACLStatus(t, "ok|")
}

// windowsFixtureWithACLStatus returns a directory holding the win-01 collector output with the
// win_acl status replaced by status ("<state>|<detail>"), every other section "ok".
func windowsFixtureWithACLStatus(t *testing.T, status string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "demo", "windows_fixtures", "win-01", "collector_output.txt"))
	if err != nil {
		t.Fatal(err)
	}
	out := strings.Replace(string(raw), "status|partial|denied\n===KYUU_END===", "status|"+status+"\n===KYUU_END===", 1)
	if out == string(raw) {
		t.Fatal("win_acl status of win-01 not found")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "collector_output.txt"), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Without partially collected Windows hosts the evaluation context is passed through untouched.
func TestWindowsCoverageLeavesOtherHostsAlone(t *testing.T) {
	_, golden := loadGoldenEvalContext(t)
	complete := core.NewEvalContext(collectWindowsFixture(t, "win-01", completeWindowsFixture(t)), nil, coverageNow)
	for name, eval := range map[string]core.EvalContext{"linux golden set": golden, "windows fixture": complete} {
		for _, id := range allLaws {
			cov, n := zerotrust.CoverageFor(eval, id)
			if n != 0 || len(cov.Facts) != len(eval.Facts) {
				t.Errorf("%s %s: %d partial hosts, kept %d of %d facts", name, id, n, len(cov.Facts), len(eval.Facts))
			}
		}
	}
}

// A program a service or task runs whose presence could not be checked leaves the services and
// tasks sections complete and win_acl partial ("unchecked"), as the collector reports it: the host
// still counts for ZT-02, which reads the services for the firewall service state, not for the
// programs they run, and is left out of ZT-06, which needs to know who may replace those programs.
func TestWindowsCoverageUncheckedCommand(t *testing.T) {
	facts := collectWindowsFixture(t, "win-01", windowsFixtureWithACLStatus(t, "partial|unchecked"))
	for variant, fs := range map[string][]core.Fact{"collected": facts, "stored": jsonRoundTrip(t, facts)} {
		eval := core.NewEvalContext(fs, nil, coverageNow)
		for _, id := range allLaws {
			want := 0
			if id == core.LawZT06 {
				want = 1
			}
			if _, n := zerotrust.CoverageFor(eval, id); n != want {
				t.Errorf("%s %s: %d partial hosts, want %d", variant, id, n, want)
			}
		}
	}
}

// The ACLs win-01 could not read leave it out of ZT-06 only.
func TestWindowsCoverageFixturePartialACL(t *testing.T) {
	eval := core.NewEvalContext(collectWindowsFixture(t, "win-01", "../../demo/windows_fixtures/win-01"), nil, coverageNow)
	for _, id := range allLaws {
		want := 0
		if id == core.LawZT06 {
			want = 1
		}
		if _, n := zerotrust.CoverageFor(eval, id); n != want {
			t.Errorf("%s: %d partial hosts, want %d", id, n, want)
		}
	}
}
