package nday

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// TestAIServiceManifestDependenciesReachNDayMatching checks that the PyPI litellm and open-webui packages and the
// npm MCP Inspector package, read from repository manifests, are matched against OSV advisories.
func TestAIServiceManifestDependenciesReachNDayMatching(t *testing.T) {
	syncDir := t.TempDir()
	overlay := `{"schema_version":"osv-sync-1","generated_at":"2026-12-09T00:00:00Z","vulnerabilities":[
	  {"id":"GHSA-test-llm2","aliases":["CVE-2099-1011"],"summary":"gateway admin bypass",
	   "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	   "affected":[{"package":{"ecosystem":"PyPI","name":"litellm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.56.0"}]}]}]},
	  {"id":"GHSA-test-webui2","aliases":["CVE-2099-1012"],"summary":"chat ui code execution",
	   "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	   "affected":[{"package":{"ecosystem":"PyPI","name":"open-webui"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.6.0"}]}]}]},
	  {"id":"GHSA-test-insp1","aliases":["CVE-2099-1013"],"summary":"inspector proxy command execution",
	   "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}],
	   "affected":[{"package":{"ecosystem":"npm","name":"@modelcontextprotocol/inspector"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.14.1"}]}]}]}]}`
	if err := os.WriteFile(filepath.Join(syncDir, "osv_sync.json"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := LoadIntelDB(filepath.Join("..", "..", "demo", "intel"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UseSyncDir(syncDir); err != nil {
		t.Fatal(err)
	}

	deps := collectors.ParseRequirementsTxt("/srv/ai/requirements.txt", "litellm[proxy]==1.55.3\nopen_webui==0.5.20\n")
	deps = append(deps, collectors.ParsePackageJSON("/srv/mcp/package.json",
		`{"devDependencies": {"@modelcontextprotocol/inspector": "^0.14.0"}}`)...)
	facts := []core.Fact{
		core.NewFact("ssh", "gpu-01", "host.meta", "gpu-01", map[string]any{"host_id": "gpu-01", "public_ip": "203.0.113.50"}),
	}
	for _, d := range deps {
		facts = append(facts, core.NewFact("ssh", "gpu-01", collectors.FactRepoDependency, d.ManifestPath+":"+d.Package, map[string]any{
			"manifest_path": d.ManifestPath, "ecosystem": d.Ecosystem, "scope": d.Scope, "package": d.Package, "version": d.Version,
		}))
	}

	eval := core.NewEvalContext(facts, nil, time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC))
	reg := core.NewRegistry()
	if err := RegisterAll(reg, db); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("%s: %v", r.ID(), err)
		}
		for _, f := range fs {
			if f.Vuln != nil {
				got = append(got, f.RuleID+" "+f.Vuln.Package+" "+f.Vuln.InstalledVersion+" "+f.Vuln.CVE)
			}
		}
	}
	sort.Strings(got)
	want := []string{
		RuleVulnDependencyID + " @modelcontextprotocol/inspector 0.14.0 CVE-2099-1013",
		RuleVulnDependencyID + " litellm 1.55.3 CVE-2099-1011",
		RuleVulnDependencyID + " open-webui 0.5.20 CVE-2099-1012",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("N-day findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
