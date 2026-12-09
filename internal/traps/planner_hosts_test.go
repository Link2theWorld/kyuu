package traps

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// sameDecoyPathSpecs places a decoy .env at one path on web-a and on web-b, and a runbook on web-b only.
func sameDecoyPathSpecs(envPath, docPath, callbackURL string) []core.TrapSpec {
	return []core.TrapSpec{
		{PluginID: PluginIDFakeEnv, TargetID: "web-a", Host: "web-a", Location: envPath, CallbackURL: callbackURL},
		{PluginID: PluginIDFakeEnv, TargetID: "web-b", Host: "web-b", Location: envPath, CallbackURL: callbackURL},
		{PluginID: PluginIDFakeOpsDoc, TargetID: "web-b", Host: "web-b", Location: docPath, CallbackURL: callbackURL},
	}
}

func runBundleScript(t *testing.T, outDir, host, script string) {
	t.Helper()
	if out, err := exec.Command("sh", filepath.Join(outDir, host, script)).CombinedOutput(); err != nil {
		t.Fatalf("%s/%s: %v\n%s", host, script, err, out)
	}
}

func envFileValue(content, key string) string {
	for _, line := range strings.Split(content, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return v
		}
	}
	return ""
}

func TestPlanBundle_SamePathOnTwoHosts_OneSubdirectoryPerHost(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	sandbox := t.TempDir()
	envPath := filepath.Join(sandbox, "srv", "app", ".env.prod.bak")
	docPath := filepath.Join(sandbox, "srv", "app", "OPS-DB-RECOVERY.md")
	outDir := filepath.Join(t.TempDir(), "bundle")

	bundle, err := PlanBundle(ctx, PlanOptions{
		Store:       st,
		Ledger:      ledger,
		Actor:       "alice",
		Specs:       sameDecoyPathSpecs(envPath, docPath, ""),
		CallbackURL: "https://canary.example.com",
		OutputDir:   outDir,
		Now:         time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	if len(bundle.Traps) != 3 || len(bundle.Files) != 3 || len(bundle.Hosts) != 2 {
		t.Fatalf("expected 3 traps, 3 files, 2 hosts; got %d, %d, %d", len(bundle.Traps), len(bundle.Files), len(bundle.Hosts))
	}
	if bundle.DeployScript != "" || bundle.RollbackScript != "" || bundle.DiffPreview != "" {
		t.Fatal("a bundle spanning several hosts carries its scripts and preview per host only")
	}
	hostA, hostB := bundle.Hosts[0], bundle.Hosts[1]
	if hostA.ID != "web-a" || hostB.ID != "web-b" ||
		strings.Join(hostA.TrapIDs, ",") != bundle.Traps[0].ID ||
		strings.Join(hostB.TrapIDs, ",") != bundle.Traps[1].ID+","+bundle.Traps[2].ID ||
		len(hostA.Files) != 1 || len(hostB.Files) != 2 {
		t.Fatalf("unexpected host grouping: %+v", bundle.Hosts)
	}

	// Top level: manifest.json and one subdirectory per host.
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "manifest.json,web-a,web-b" {
		t.Fatalf("unexpected bundle top level: %v", names)
	}

	tokensByHost := map[string][]string{
		"web-a": {bundle.Traps[0].TokenID},
		"web-b": {bundle.Traps[1].TokenID, bundle.Traps[2].TokenID},
	}
	for _, h := range bundle.Hosts {
		dir := filepath.Join(outDir, h.ID)
		for _, name := range []string{"deploy.sh", "rollback.sh"} {
			if out, err := exec.Command("sh", "-n", filepath.Join(dir, name)).CombinedOutput(); err != nil {
				t.Fatalf("sh -n %s/%s: %v\n%s", h.ID, name, err, out)
			}
		}
		for name, want := range map[string]string{"deploy.sh": h.DeployScript, "rollback.sh": h.RollbackScript, "diff.patch": h.DiffPreview} {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != want {
				t.Fatalf("%s/%s does not match the bundle (err=%v)", h.ID, name, err)
			}
		}
		for owner, tokens := range tokensByHost {
			for _, tok := range tokens {
				if strings.Contains(h.DeployScript, tok) != (owner == h.ID) {
					t.Fatalf("%s/deploy.sh and the decoy token of %s: contains=%v", h.ID, owner, owner != h.ID)
				}
			}
		}
		for _, f := range h.Files {
			got, err := os.ReadFile(filepath.Join(dir, "files", filepath.FromSlash(strings.TrimPrefix(f.Path, "/"))))
			if err != nil || string(got) != f.Content {
				t.Fatalf("%s/files is missing %s (err=%v)", h.ID, f.Path, err)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "web-a", "files", strings.TrimPrefix(docPath, "/"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("web-a/files holds the runbook planned for web-b: %v", err)
	}

	// manifest.json lists every trap with its host subdirectory and no live URL.
	raw, err := os.ReadFile(filepath.Join(outDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "https://") || strings.Contains(string(raw), "http://") {
		t.Fatalf("manifest.json leaked a live URL:\n%s", raw)
	}
	var manifest struct {
		BundleID string `json:"bundle_id"`
		Traps    []struct {
			ID       string `json:"id"`
			TargetID string `json:"target_id"`
			HostDir  string `json:"host_dir"`
		} `json:"traps"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.BundleID != bundle.ID || len(manifest.Traps) != 3 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	for i, mt := range manifest.Traps {
		if mt.ID != bundle.Traps[i].ID || mt.HostDir != bundle.Traps[i].TargetID {
			t.Fatalf("manifest trap %d: %+v, want host_dir %q", i, mt, bundle.Traps[i].TargetID)
		}
	}

	// Each host's deploy.sh places only that host's decoys, and its rollback.sh removes them.
	runBundleScript(t, outDir, "web-a", "deploy.sh")
	env, err := os.ReadFile(envPath)
	if err != nil || !strings.Contains(string(env), bundle.Traps[0].TokenID) || strings.Contains(string(env), bundle.Traps[1].TokenID) {
		t.Fatalf("web-a/deploy.sh placed the wrong .env (err=%v)", err)
	}
	if _, err := os.Stat(docPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("web-a/deploy.sh placed the runbook planned for web-b: %v", err)
	}
	runBundleScript(t, outDir, "web-a", "rollback.sh")
	if _, err := os.Stat(envPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("web-a/rollback.sh left the decoy .env: %v", err)
	}
	runBundleScript(t, outDir, "web-b", "deploy.sh")
	env, err = os.ReadFile(envPath)
	if err != nil || !strings.Contains(string(env), bundle.Traps[1].TokenID) || strings.Contains(string(env), bundle.Traps[0].TokenID) {
		t.Fatalf("web-b/deploy.sh placed the wrong .env (err=%v)", err)
	}
	if _, err := os.Stat(docPath); err != nil {
		t.Fatalf("web-b/deploy.sh did not place its runbook: %v", err)
	}
	runBundleScript(t, outDir, "web-b", "rollback.sh")
	for _, p := range []string{envPath, docPath} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("web-b/rollback.sh left %s: %v", p, err)
		}
	}

	stored, err := st.ListTraps(ctx, "", true)
	if err != nil || len(stored) != 3 {
		t.Fatalf("expected 3 stored traps, got %d (err=%v)", len(stored), err)
	}
	perTarget := make(map[string]int)
	for _, s := range stored {
		perTarget[s.TargetID]++
	}
	if perTarget["web-a"] != 1 || perTarget["web-b"] != 2 {
		t.Fatalf("unexpected stored targets: %v", perTarget)
	}
	ledgerEntries, err := ledger.List()
	if err != nil || len(ledgerEntries) != 1 {
		t.Fatalf("expected 1 ledger entry per plan, got %d (err=%v)", len(ledgerEntries), err)
	}
	if e := ledgerEntries[0]; e.Action != "trap.bundle.plan" || e.Target != "web-a,web-b" ||
		e.Details["bundle_id"] != bundle.ID || e.Details["trap_count"] != "3" || e.Details["file_count"] != "3" {
		t.Fatalf("unexpected ledger entry: %+v", e)
	}
}

func TestPlanBundle_HostSubdirectoryNamesAreChecked(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		ids     [2]string
		wantErr string
	}{
		{"parent", [2]string{"../x", "web-b"}, "not a safe directory name"},
		{"separator", [2]string{"a/b", "web-b"}, "not a safe directory name"},
		{"dot name", [2]string{".hidden", "web-b"}, "not a safe directory name"},
		{"leading dash", [2]string{"-rf", "web-b"}, "not a safe directory name"},
		{"space", [2]string{"web 01", "web-b"}, "not a safe directory name"},
		{"manifest", [2]string{"manifest.json", "web-b"}, "not a safe directory name"},
		{"case only", [2]string{"Web-01", "web-01"}, "differ only in case"},
		{"no host", [2]string{"", "web-b"}, "no target ID or host"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.Open(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(t.TempDir(), "bundle")
			_, err = PlanBundle(ctx, PlanOptions{
				Store:  st,
				Ledger: ledger,
				Specs: []core.TrapSpec{
					{PluginID: PluginIDFakeEnv, TargetID: tc.ids[0], Location: "/srv/app/.env.prod.bak"},
					{PluginID: PluginIDFakeEnv, TargetID: tc.ids[1], Location: "/srv/app/.env.prod.bak"},
				},
				CallbackURL: "https://canary.example.com",
				OutputDir:   outDir,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if stored, _ := st.ListTraps(ctx, "", false); len(stored) != 0 {
				t.Fatalf("a refused bundle stored %d traps", len(stored))
			}
			if entries, _ := ledger.List(); len(entries) != 0 {
				t.Fatalf("a refused bundle appended %d ledger entries", len(entries))
			}
			if _, err := os.Stat(outDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused bundle wrote %s: %v", outDir, err)
			}
		})
	}

	// A path still may not repeat within one host.
	_, err := PlanBundle(ctx, PlanOptions{
		Specs: []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak"},
			{PluginID: PluginIDFakeEnv, TargetID: "web-b", Location: "/srv/app/.env.prod.bak"},
			{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak"},
		},
		CallbackURL: "https://canary.example.com",
	})
	if err == nil || !strings.Contains(err.Error(), `duplicate target file path "/srv/app/.env.prod.bak"`) {
		t.Fatalf("expected a duplicate path error within web-a, got %v", err)
	}
}

func TestPlanBundle_ExistingFilesStayOutOfOtherHostsPreviews(t *testing.T) {
	bundle, err := PlanBundle(context.Background(), PlanOptions{
		Specs:       sameDecoyPathSpecs("/srv/app/.env.prod.bak", "/srv/app/OPS-DB-RECOVERY.md", ""),
		CallbackURL: "https://canary.example.com",
		ExistingFiles: map[string]string{
			"/srv/app/.env.prod.bak":      "APP_ENV=staging\nSHARED_PATH_MARKER=1\n",
			"/srv/app/OPS-DB-RECOVERY.md": "# Recovery\nRUNBOOK_MARKER=1\n",
		},
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	if len(bundle.Hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %+v", bundle.Hosts)
	}
	a, b := bundle.Hosts[0].DiffPreview, bundle.Hosts[1].DiffPreview
	// The .env path is planned on both hosts, so whose content the entry holds is unknown: neither preview shows it.
	if strings.Contains(a, "SHARED_PATH_MARKER") || strings.Contains(b, "SHARED_PATH_MARKER") {
		t.Fatalf("existing content of a path planned on two hosts reached a preview:\nweb-a:\n%s\nweb-b:\n%s", a, b)
	}
	// The runbook path is planned on web-b only.
	if !strings.Contains(b, "-RUNBOOK_MARKER=1") || strings.Contains(a, "RUNBOOK_MARKER") {
		t.Fatalf("existing runbook content must show in web-b's preview only:\nweb-a:\n%s\nweb-b:\n%s", a, b)
	}
}

func TestPlanBundle_DecoyUseOnEachHostIsAttributedToThatHost(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, err := NewReceiver(ReceiverConfig{Store: st, HMACSecret: []byte("kyuu-test-hmac-secret-32-bytes-ok")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	sandbox := t.TempDir()
	envPath := filepath.Join(sandbox, "srv", "app", ".env.prod.bak")
	docPath := filepath.Join(sandbox, "srv", "app", "OPS-DB-RECOVERY.md")
	outDir := filepath.Join(t.TempDir(), "bundle")
	if _, err := PlanBundle(ctx, PlanOptions{
		Store:     st,
		Specs:     sameDecoyPathSpecs(envPath, docPath, srv.URL),
		OutputDir: outDir,
	}); err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}

	for i, host := range []string{"web-b", "web-a"} {
		// Deploy the host's own bundle and use the decoy credential an intruder would find there.
		runBundleScript(t, outDir, host, "deploy.sh")
		env, err := os.ReadFile(envPath)
		if err != nil {
			t.Fatal(err)
		}
		runBundleScript(t, outDir, host, "rollback.sh")
		endpoint, key := envFileValue(string(env), "INTERNAL_VAULT_ENDPOINT"), envFileValue(string(env), "INTERNAL_VAULT_API_KEY")
		if !strings.HasPrefix(endpoint, srv.URL+"/") || key == "" {
			t.Fatalf("%s decoy .env has no usable endpoint or key", host)
		}
		req, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()

		alerts := rec.ActiveIntrusions()
		if len(alerts) != i+1 {
			t.Fatalf("expected %d intrusion alerts, got %d", i+1, len(alerts))
		}
		alert := alerts[i]
		if alert.Trap.TargetID != host || alert.Title != "Decoy used · "+host {
			t.Fatalf("decoy used on %s attributed to %q (%q)", host, alert.Trap.TargetID, alert.Title)
		}
		c, ok := containment.CandidateFromIntrusion(alert, containment.CandidateContext{})
		if !ok || c.TargetID != host || c.Block == nil || c.Block.TargetID != host {
			t.Fatalf("containment for a decoy used on %s: ok=%v %+v", host, ok, c)
		}
	}
}
