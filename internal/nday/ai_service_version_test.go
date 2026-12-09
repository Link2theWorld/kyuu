package nday

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestAIServiceVersionsReachNDayMatching(t *testing.T) {
	syncDir := t.TempDir()
	overlay := `{"schema_version":"osv-sync-1","generated_at":"2026-12-09T00:00:00Z","vulnerabilities":[
	  {"id":"GHSA-test-webui1","aliases":["CVE-2099-1002"],"summary":"chat ui code execution",
	   "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	   "affected":[{"package":{"ecosystem":"PyPI","name":"open-webui"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.6.0"}]}]}]}]}`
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

	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	socket := func(port int, service, pkg, version string) core.Fact {
		return core.NewFact("target.l0", "gpu-01", "host.socket", "tcp:203.0.113.30:"+service, map[string]any{
			"proto": "tcp", "bind_address": "203.0.113.30", "port": port, "process": service,
			"service": service, "package": pkg, "version": version, "external_verified": true,
		})
	}
	facts := []core.Fact{
		socket(3000, "open-webui", "open-webui", "0.5.20"),
		socket(11434, "ollama", "github.com/ollama/ollama", ""),
		socket(80, "http", "nginx", "1.18.0"),
	}
	eval := core.NewEvalContext(facts, nil, now)
	reg := core.NewRegistry()
	if err := RegisterAll(reg, db); err != nil {
		t.Fatal(err)
	}
	var hits []core.Finding
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("%s: %v", r.ID(), err)
		}
		for _, f := range fs {
			if f.Vuln != nil {
				hits = append(hits, f)
			}
		}
	}
	if len(hits) != 1 {
		t.Fatalf("expected one N-day finding, got %d: %+v", len(hits), hits)
	}
	v := hits[0].Vuln
	if v.Package != "open-webui" || v.CVE != "CVE-2099-1002" || v.InstalledVersion != "0.5.20" || v.FixedVersion != "0.6.0" {
		t.Fatalf("unexpected finding %+v", v)
	}
	if got := hits[0].Evidence["reachability"]; got != string(core.ReachPublicVerified) {
		t.Fatalf("reachability = %v, want %s", got, core.ReachPublicVerified)
	}
}
