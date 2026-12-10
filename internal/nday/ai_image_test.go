package nday

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestAIContainerImageVersionsReachNDayMatching(t *testing.T) {
	syncDir := t.TempDir()
	overlay := `{"schema_version":"osv-sync-1","generated_at":"2026-12-09T00:00:00Z","vulnerabilities":[
	  {"id":"GHSA-test-llm1","aliases":["CVE-2099-1001"],"summary":"gateway auth bypass",
	   "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	   "affected":[{"package":{"ecosystem":"PyPI","name":"litellm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.56.0"}]}]}]}]}`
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
	facts := []core.Fact{
		core.NewFact("ssh", "gpu-01", "host.meta", "gpu-01", map[string]any{"host_id": "gpu-01", "public_ip": "203.0.113.40", "ecosystem": "Debian:12"}),
		core.NewFact("ssh", "gpu-01", "host.socket", "tcp:0.0.0.0:4000:docker-proxy", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 4000, "process": "docker-proxy",
		}),
		core.NewFact("ssh", "gpu-01", "container.runtime", "litellm", map[string]any{
			"name": "litellm", "image": "ghcr.io/berriai/litellm:main-v1.55.3", "ports": []string{"0.0.0.0:4000->4000/tcp"},
		}),
		core.NewFact("ssh", "gpu-01", "container.runtime", "webui", map[string]any{
			"name": "webui", "image": "ghcr.io/open-webui/open-webui:main", "ports": []string{"127.0.0.1:3000->8080/tcp"},
		}),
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
			if f.Vuln != nil && f.Vuln.Package == "litellm" {
				hits = append(hits, f)
			}
		}
	}
	if len(hits) != 1 || hits[0].Vuln.CVE != "CVE-2099-1001" || hits[0].Vuln.InstalledVersion != "1.55.3" || hits[0].Vuln.FixedVersion != "1.56.0" {
		t.Fatalf("expected one litellm N-day finding from the image tag, got %+v", hits)
	}
}
