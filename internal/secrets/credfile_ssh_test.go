//go:build unix

package secrets_test

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile/credfiletest"
)

// TestCredentialFilesSSHPathMatchesScanner runs the read-only collector script against the
// synthetic host, parses its output the way the SSH collector does, and checks that the
// credential file facts and findings match the in-process scanner.
func TestCredentialFilesSSHPathMatchesScanner(t *testing.T) {
	root := filepath.Join(t.TempDir(), "credhost")
	m := credfiletest.Materialize(t, root)
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "kyuu-readonly-collect.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", script, "--fixture-root", root)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("collector script: %v", err)
	}
	for _, v := range m.Secrets {
		if strings.Contains(string(out), v) {
			t.Fatal("collector output contains a credential value")
		}
	}

	sshFacts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "credhost", Type: core.TargetTypeSSH}, string(out))
	if err != nil {
		t.Fatalf("parse collector output: %v", err)
	}
	scanFacts := credHostFacts(t, root, core.TargetTypeFixture)

	credData := func(facts []core.Fact) (map[string]map[string]any, []core.Fact) {
		byPath := make(map[string]map[string]any)
		var kept []core.Fact
		for _, f := range facts {
			if f.Kind != credfile.FactKindCredentialFile {
				continue
			}
			kept = append(kept, f)
			raw, _ := json.Marshal(f.Data)
			var d map[string]any
			_ = json.Unmarshal(raw, &d)
			delete(d, "estimated_age_days") // relative to each collector's clock
			delete(d, "group_name")         // only the collector of a host reads the groups
			byPath[f.Key] = d
		}
		return byPath, kept
	}
	sshData, sshCred := credData(sshFacts)
	scanData, _ := credData(scanFacts)
	if len(sshData) != 18 || !reflect.DeepEqual(sshData, scanData) {
		t.Fatalf("SSH path and scanner disagree: %d vs %d files", len(sshData), len(scanData))
	}

	// Same host facts, credential facts from the SSH path: identical findings.
	var hostOnly []core.Fact
	for _, f := range scanFacts {
		if f.Kind != credfile.FactKindCredentialFile {
			hostOnly = append(hostOnly, f)
		}
	}
	fromSSH := evaluateSecrets(t, append(append([]core.Fact{}, hostOnly...), sshCred...), nil)
	fromScan := evaluateSecrets(t, scanFacts, nil)
	assertNoSecrets(t, "findings (ssh)", fromSSH, m.Secrets)
	if got, want := fingerprints(fromSSH), fingerprints(fromScan); len(got) != 2 || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("finding fingerprints differ:\n%v\n%v", got, want)
	}
}
