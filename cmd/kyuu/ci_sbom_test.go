package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/ci"
)

func TestCISBOMSeparatesProjectAndGenerator(t *testing.T) {
	dir := t.TempDir()
	mod := "module example.org/shop\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.3\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0600); err != nil {
		t.Fatal(err)
	}
	run := func() []byte {
		t.Helper()
		var out, stderr bytes.Buffer
		if code := Execute(context.Background(), []string{"ci", "--repo", dir, "--sbom", "-"}, nil, &out, &stderr); code != 0 {
			t.Fatalf("ci --sbom exited %d: %s", code, stderr.String())
		}
		return out.Bytes()
	}
	raw := run()
	if !bytes.Equal(raw, run()) {
		t.Fatal("SBOM changed across runs")
	}
	var bom ci.CycloneDXBOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	root := bom.Metadata.Component
	const ref = "pkg:golang/example.org/shop"
	if root.Name != "example.org/shop" || root.PURL != ref || root.BOMRef != ref || bom.Dependencies[0].Ref != ref {
		t.Errorf("inconsistent module identity: %+v, %+v", root, bom.Dependencies)
	}
	if root.Version != "" || len(root.Licenses) != 0 || bytes.Contains(raw, []byte(`"version": ""`)) {
		t.Errorf("unexpected project metadata: %+v", root)
	}
	if tool := bom.Metadata.Tools.Components[0]; tool.Name != "kyuu" || tool.Version != version {
		t.Errorf("unexpected tool: %+v", tool)
	}
	if dep := bom.Components[0]; dep.Version != "v1.2.3" || dep.PURL != "pkg:golang/example.org/lib@v1.2.3" {
		t.Errorf("unexpected dependency: %+v", dep)
	}
}
